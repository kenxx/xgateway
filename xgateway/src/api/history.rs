//! Lightweight, immutable rule identities retained beyond daemon restarts.
//! This archive contains rule text and target names, never nodes or credentials.
use super::persistence::{ApiError, ControlStore};
use anyhow::{Context, Result, bail};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const RETENTION_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_GENERATION_BYTES: usize = 8 * 1024 * 1024;
const MAX_GENERATIONS: usize = 16_384;

#[derive(Serialize, Deserialize)]
struct ArchivedGeneration {
    generation: u32,
    rule_labels: Vec<String>,
    target_names: BTreeMap<u16, String>,
}
#[derive(Clone)]
struct ArchiveClock {
    utc: i64,
    boot_id: String,
    boottime_ms: u64,
}
impl ArchiveClock {
    fn current(utc: i64) -> Result<Self> {
        let mut value = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("read rule archive monotonic clock");
        }
        let seconds = u64::try_from(value.tv_sec).context("negative boottime")?;
        let boottime_ms = seconds
            .checked_mul(1000)
            .and_then(|value_ms| value_ms.checked_add(value.tv_nsec as u64 / 1_000_000))
            .context("boottime overflow")?;
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .context("read archive boot identity")?
            .trim()
            .to_owned();
        Ok(Self {
            utc,
            boot_id,
            boottime_ms,
        })
    }
}

pub fn migrate_in_transaction(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch("CREATE TABLE IF NOT EXISTS rule_archive_schema_version(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS rule_generation_archive(
            generation INTEGER PRIMARY KEY,digest TEXT NOT NULL,document TEXT NOT NULL,bytes INTEGER NOT NULL,
            created_at INTEGER NOT NULL,last_referenced_at INTEGER NOT NULL,unreferenced_at INTEGER,
            unreferenced_boot TEXT,unreferenced_boottime_ms TEXT
        );")?;
    match tx
        .query_row(
            "SELECT version FROM rule_archive_schema_version WHERE singleton=1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
    {
        None => {
            tx.execute("INSERT INTO rule_archive_schema_version VALUES(1,1)", [])?;
        }
        Some(1) => {}
        Some(version) => bail!("unsupported rule archive schema version: {version}"),
    }
    Ok(())
}

/// Join configuration intent persistence before publishing this generation to
/// packets. Once recorded, a generation's rule identities cannot be replaced.
pub fn archive_in_transaction(
    tx: &Transaction<'_>,
    generation: u32,
    rule_labels: &[String],
    target_names: &BTreeMap<u16, String>,
    now: i64,
) -> Result<()> {
    archive_with_limits(
        tx,
        generation,
        rule_labels,
        target_names,
        now,
        MAX_ARCHIVE_BYTES,
        MAX_GENERATIONS,
    )
}
fn archive_with_limits(
    tx: &Transaction<'_>,
    generation: u32,
    rule_labels: &[String],
    target_names: &BTreeMap<u16, String>,
    now: i64,
    max_bytes: usize,
    max_generations: usize,
) -> Result<()> {
    if generation == 0 || rule_labels.is_empty() || rule_labels.len() > 65_536 {
        return Err(ApiError::new(
            "invalid_argument",
            "invalid archived generation or rule count",
            400,
        )
        .into());
    }
    let archive = ArchivedGeneration {
        generation,
        rule_labels: rule_labels.to_vec(),
        target_names: target_names.clone(),
    };
    let document = serde_json::to_string(&archive)?;
    if document.len() > MAX_GENERATION_BYTES {
        return Err(ApiError::new("resource_limit","rule generation archive entry exceeds budget",429).with_details(json!({"resource":"rule_archive","maximum_entry_bytes":MAX_GENERATION_BYTES.to_string()})).into());
    }
    let digest = format!("{:x}", Sha256::digest(document.as_bytes()));
    let existing = tx
        .query_row(
            "SELECT digest FROM rule_generation_archive WHERE generation=?1",
            [generation],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if let Some(existing) = existing {
        if existing != digest {
            return Err(ApiError::new(
                "generation_conflict",
                "archived generation has a different immutable rule identity",
                409,
            )
            .with_details(json!({"generation":generation}))
            .into());
        }
        tx.execute("UPDATE rule_generation_archive SET last_referenced_at=MAX(last_referenced_at,?2),unreferenced_at=NULL,unreferenced_boot=NULL,unreferenced_boottime_ms=NULL WHERE generation=?1",params![generation,now])?;
        return Ok(());
    }
    let (used, count) = tx.query_row(
        "SELECT COALESCE(SUM(bytes),0),COUNT(*) FROM rule_generation_archive",
        [],
        |row| Ok((row.get::<_, u64>(0)?, row.get::<_, usize>(1)?)),
    )?;
    if count >= max_generations || document.len() as u64 > (max_bytes as u64).saturating_sub(used) {
        return Err(ApiError::new("resource_limit","retained rule archive budget exhausted",429).with_details(json!({"resource":"rule_archive","retained_bytes":used.to_string(),"budget_bytes":max_bytes.to_string(),"retained_generations":count,"generation_limit":max_generations})).into());
    }
    tx.execute("INSERT INTO rule_generation_archive(generation,digest,document,bytes,created_at,last_referenced_at) VALUES(?1,?2,?3,?4,?5,?5)",params![generation,digest,document,document.len(),now])?;
    Ok(())
}

impl ControlStore {
    pub async fn archive_generation(
        &self,
        generation: u32,
        rule_labels: Vec<String>,
        target_names: BTreeMap<u16, String>,
        now: i64,
    ) -> Result<()> {
        self.store()
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                archive_in_transaction(&tx, generation, &rule_labels, &target_names, now)?;
                tx.commit()?;
                Ok(())
            })
            .await
    }
    pub async fn load_archived_rules(&self, generation: u32) -> Result<Option<Vec<Value>>> {
        let document = self.load_archived_document(generation).await?;
        tokio::task::spawn_blocking(move || {
            document
                .map(|document| {
                    let archive: ArchivedGeneration = serde_json::from_str(&document)?;
                    Ok(archive
                        .rule_labels
                        .iter()
                        .enumerate()
                        .map(|(index, text)| rule_row(archive.generation, index as u16, text))
                        .collect())
                })
                .transpose()
        })
        .await
        .context("decode archived rule metadata task failed")?
    }
    pub async fn load_archived_target_names(
        &self,
        generation: u32,
    ) -> Result<Option<BTreeMap<u16, String>>> {
        let document = self.load_archived_document(generation).await?;
        tokio::task::spawn_blocking(move || {
            document
                .map(|document| {
                    Ok(serde_json::from_str::<ArchivedGeneration>(&document)?.target_names)
                })
                .transpose()
        })
        .await
        .context("decode archived target names task failed")?
    }
    async fn load_archived_document(&self, generation: u32) -> Result<Option<String>> {
        self.store()
            .with_connection(move |connection| {
                let document = connection
                    .query_row(
                        "SELECT document FROM rule_generation_archive WHERE generation=?1",
                        [generation],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                Ok(document)
            })
            .await
    }
    pub async fn touch_generation(&self, generation: u32, now: i64) -> Result<()> {
        self.store().with_connection(move|connection|{
            connection.execute("UPDATE rule_generation_archive SET last_referenced_at=MAX(last_referenced_at,?2),unreferenced_at=NULL,unreferenced_boot=NULL,unreferenced_boottime_ms=NULL WHERE generation=?1",params![generation,now])?;Ok(())
        }).await
    }
    /// Call only after a complete owner scan proves this generation absent.
    pub async fn mark_generation_unreferenced(&self, generation: u32, now: i64) -> Result<()> {
        let clock = ArchiveClock::current(now)?;
        self.store().with_connection(move|connection|{
            connection.execute("UPDATE rule_generation_archive SET unreferenced_at=?2,unreferenced_boot=?3,unreferenced_boottime_ms=?4 WHERE generation=?1 AND (unreferenced_at IS NULL OR unreferenced_boot!=?3)",params![generation,clock.utc,clock.boot_id,clock.boottime_ms.to_string()])?;Ok(())
        }).await
    }
    /// Incomplete FLOW scans never authorize deletion. A reboot restarts the
    /// 24-hour absence interval conservatively; UTC jumps cannot shorten it.
    pub async fn sync_archived_references(
        &self,
        current: u32,
        references: BTreeSet<u32>,
        references_complete: bool,
        now: i64,
    ) -> Result<Vec<u32>> {
        self.sync_archived_references_at(
            current,
            references,
            references_complete,
            ArchiveClock::current(now)?,
        )
        .await
    }
    async fn sync_archived_references_at(
        &self,
        current: u32,
        references: BTreeSet<u32>,
        references_complete: bool,
        clock: ArchiveClock,
    ) -> Result<Vec<u32>> {
        self.store().with_connection(move|connection|{
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let entries={let mut statement=tx.prepare("SELECT generation,unreferenced_boot,unreferenced_boottime_ms FROM rule_generation_archive ORDER BY generation")?;
                statement.query_map([],|row|Ok((row.get::<_,u32>(0)?,row.get::<_,Option<String>>(1)?,row.get::<_,Option<String>>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?};
            let mut deleted=Vec::new();
            for (generation,boot,since) in entries {
                if !references_complete || generation==current || references.contains(&generation) {
                    tx.execute("UPDATE rule_generation_archive SET last_referenced_at=MAX(last_referenced_at,?2),unreferenced_at=NULL,unreferenced_boot=NULL,unreferenced_boottime_ms=NULL WHERE generation=?1",params![generation,clock.utc])?;
                }else if boot.as_deref()==Some(clock.boot_id.as_str()) && since.is_some() {
                    let since:u64=since.context("archive absence timestamp missing")?.parse()?;
                    if clock.boottime_ms.saturating_sub(since)>=RETENTION_MS {
                        tx.execute("DELETE FROM rule_generation_archive WHERE generation=?1",[generation])?;deleted.push(generation);
                    }
                }else {
                    tx.execute("UPDATE rule_generation_archive SET unreferenced_at=?2,unreferenced_boot=?3,unreferenced_boottime_ms=?4 WHERE generation=?1",params![generation,clock.utc,clock.boot_id,clock.boottime_ms.to_string()])?;
                }
            }
            tx.commit()?;Ok(deleted)
        }).await
    }
}
fn rule_row(generation: u32, index: u16, text: &str) -> Value {
    let raw_kind = text.split(',').next().unwrap_or("").trim();
    let kind = match raw_kind {
        "DOMAIN" => "domain",
        "DOMAIN-SUFFIX" => "domain_suffix",
        "DOMAIN-KEYWORD" => "domain_keyword",
        "DOMAIN-REGEX" => "domain_regex",
        "IP-CIDR" => "ip_cidr",
        "GEOIP" => "geoip",
        "GEOSITE" => "geosite",
        "RULE-SET" => "rule_set",
        "MATCH" => "final",
        _ => "unknown",
    };
    let name = text.rsplit(',').next().unwrap_or("").trim();
    let target = match name {
        "DIRECT" => json!({"type":"direct"}),
        "REJECT" => json!({"type":"reject"}),
        _ => json!({"type":"group","name":name}),
    };
    json!({"config_generation":generation,"index":index,"text":text,"kind":kind,"target":target,"counters":null})
}

#[cfg(test)]
mod tests {
    use super::super::persistence::{NewIntent, NewOperation, OperationStatus};
    use super::*;
    use crate::store::Store;
    async fn memory() -> ControlStore {
        ControlStore::open(Store::open(":memory:").await.unwrap())
            .await
            .unwrap()
    }
    fn labels() -> Vec<String> {
        vec![
            "DOMAIN-SUFFIX,example.com,proxy".into(),
            "IP-CIDR,10.0.0.0/8,REJECT".into(),
            "MATCH,DIRECT".into(),
        ]
    }
    fn targets() -> BTreeMap<u16, String> {
        BTreeMap::from([(2, "proxy".into())])
    }
    fn clock(boot: &str, ms: u64, utc: i64) -> ArchiveClock {
        ArchiveClock {
            utc,
            boot_id: boot.into(),
            boottime_ms: ms,
        }
    }
    #[tokio::test]
    async fn archived_rules_survive_reopen_without_node_secrets_or_live_counters() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("archive.db");
        let store = ControlStore::open(Store::open(&path).await.unwrap())
            .await
            .unwrap();
        store
            .archive_generation(42, labels(), targets(), 100)
            .await
            .unwrap();
        drop(store);
        let store = ControlStore::open(Store::open(&path).await.unwrap())
            .await
            .unwrap();
        let rows = store.load_archived_rules(42).await.unwrap().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["config_generation"], 42);
        assert_eq!(rows[0]["index"], 0);
        assert_eq!(rows[0]["kind"], "domain_suffix");
        assert_eq!(rows[0]["target"], json!({"type":"group","name":"proxy"}));
        assert_eq!(rows[1]["target"], json!({"type":"reject"}));
        assert_eq!(rows[2]["kind"], "final");
        assert!(rows[0]["counters"].is_null());
        assert!(!serde_json::to_string(&rows).unwrap().contains("password"));
        assert!(store.load_archived_rules(99).await.unwrap().is_none());
    }
    #[tokio::test]
    async fn archived_generation_is_immutable_even_if_it_never_became_current() {
        let store = memory().await;
        store
            .archive_generation(2, labels(), targets(), 100)
            .await
            .unwrap();
        store
            .archive_generation(2, labels(), targets(), 101)
            .await
            .unwrap();
        let mut modified = labels();
        modified[0] = "DOMAIN-SUFFIX,example.com,REJECT".into();
        let error = store
            .archive_generation(2, modified, targets(), 102)
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<ApiError>().unwrap().code,
            "generation_conflict"
        );
        assert_eq!(
            store.load_archived_rules(2).await.unwrap().unwrap()[0]["target"]["name"],
            "proxy"
        );
        let mut renamed = targets();
        renamed.insert(2, "other".into());
        assert!(
            store
                .archive_generation(2, labels(), renamed, 103)
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn archive_and_config_intent_commit_together_and_failed_generation_remains() {
        let store = memory().await;
        let target = store.reserve_generation(1).await.unwrap();
        let request = NewIntent {
            domain: "config".into(),
            kind: "config".into(),
            action: "config.reloaded".into(),
            operation_id: None,
            expected_generation: 1,
            target_generation: Some(target),
            advance_revision: true,
            actor: "system:test".into(),
            credential_revision: None,
            request_id: None,
            target: Value::Null,
            before: Value::Null,
            after: Value::Null,
            event_type: Some("config.reloaded".into()),
            now: 100,
        };
        assert!(
            store
                .prepare_intent_with(request.clone(), move |tx| -> Result<()> {
                    archive_in_transaction(tx, target, &labels(), &targets(), 100)?;
                    bail!("failed before publication")
                })
                .await
                .is_err()
        );
        assert!(store.load_archived_rules(target).await.unwrap().is_none());
        let (intent, ()) = store
            .prepare_intent_with(request, move |tx| {
                archive_in_transaction(tx, target, &labels(), &targets(), 100)
            })
            .await
            .unwrap();
        store
            .fail_intent(
                &intent.id,
                ApiError::new("internal", "kernel publication rolled back", 500),
                101,
            )
            .await
            .unwrap();
        assert_eq!(store.metadata().await.unwrap().config_generation, 1);
        assert!(store.load_archived_rules(target).await.unwrap().is_some());
        assert_eq!(store.reserve_generation(1).await.unwrap(), 3);
    }
    #[tokio::test]
    async fn gc_preserves_referenced_and_incomplete_observations_for_24_hours_after_absence() {
        let store = memory().await;
        store
            .archive_generation(1, labels(), targets(), 100)
            .await
            .unwrap();
        store
            .archive_generation(2, labels(), targets(), 100)
            .await
            .unwrap();
        store
            .sync_archived_references_at(2, BTreeSet::from([1]), true, clock("boot-a", 0, 100))
            .await
            .unwrap();
        store
            .sync_archived_references_at(2, BTreeSet::new(), true, clock("boot-a", 1_000, 101))
            .await
            .unwrap();
        assert!(
            store
                .sync_archived_references_at(
                    2,
                    BTreeSet::new(),
                    true,
                    clock("boot-a", RETENTION_MS, 101 + 86_400)
                )
                .await
                .unwrap()
                .is_empty()
        );
        // Incomplete scan resets absence evidence, even after the old deadline.
        assert!(
            store
                .sync_archived_references_at(
                    2,
                    BTreeSet::new(),
                    false,
                    clock("boot-a", RETENTION_MS + 1_000, 101 + 86_400)
                )
                .await
                .unwrap()
                .is_empty()
        );
        store
            .sync_archived_references_at(
                2,
                BTreeSet::new(),
                true,
                clock("boot-a", RETENTION_MS + 2_000, 102 + 86_400),
            )
            .await
            .unwrap();
        let deleted = store
            .sync_archived_references_at(
                2,
                BTreeSet::new(),
                true,
                clock("boot-a", 2 * RETENTION_MS + 2_000, 102 + 2 * 86_400),
            )
            .await
            .unwrap();
        assert_eq!(deleted, vec![1]);
        assert!(store.load_archived_rules(2).await.unwrap().is_some());
    }
    #[tokio::test]
    async fn utc_jumps_and_reboots_do_not_shorten_monotonic_absence_retention() {
        let store = memory().await;
        store
            .archive_generation(1, labels(), targets(), 100)
            .await
            .unwrap();
        store
            .sync_archived_references_at(2, BTreeSet::new(), true, clock("boot-a", 1_000, 100))
            .await
            .unwrap();
        assert!(
            store
                .sync_archived_references_at(
                    2,
                    BTreeSet::new(),
                    true,
                    clock("boot-a", 2_000, 100 + 10 * 86_400)
                )
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .sync_archived_references_at(
                    2,
                    BTreeSet::new(),
                    true,
                    clock("boot-b", 10, 100 + 20 * 86_400)
                )
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .sync_archived_references_at(
                    2,
                    BTreeSet::new(),
                    true,
                    clock("boot-b", RETENTION_MS, 100 + 21 * 86_400)
                )
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .sync_archived_references_at(
                    2,
                    BTreeSet::new(),
                    true,
                    clock("boot-b", RETENTION_MS + 10, 100 + 21 * 86_400)
                )
                .await
                .unwrap(),
            vec![1]
        );
    }
    #[tokio::test]
    async fn budget_rejects_new_archives_without_evicting_protected_history() {
        let store = memory().await;
        store
            .archive_generation(1, labels(), targets(), 100)
            .await
            .unwrap();
        let error = store
            .store()
            .with_connection(|connection| {
                let tx = connection.transaction()?;
                archive_with_limits(&tx, 2, &labels(), &targets(), 101, MAX_ARCHIVE_BYTES, 1)?;
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<ApiError>().unwrap().code,
            "resource_limit"
        );
        assert!(store.load_archived_rules(1).await.unwrap().is_some());
        assert!(store.load_archived_rules(2).await.unwrap().is_none());
        let error = store
            .store()
            .with_connection(|connection| {
                let tx = connection.transaction()?;
                archive_with_limits(&tx, 2, &labels(), &targets(), 101, 1, MAX_GENERATIONS)?;
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<ApiError>().unwrap().code,
            "resource_limit"
        );
    }
    #[tokio::test]
    async fn failed_operation_keeps_confirmed_partial_result_and_original_error() {
        let store = memory().await;
        let op = store
            .accept_operation(NewOperation {
                operation_type: "host.reconcile".into(),
                actor: "api:admin".into(),
                credential_revision: None,
                request_id: "request".into(),
                base_generation: 1,
                idempotency_key: None,
                signature: "signature".into(),
                now: 100,
            })
            .await
            .unwrap()
            .operation;
        store
            .start_operation(&op.id, "executing", 100)
            .await
            .unwrap();
        let partial = json!({"partial":true,"confirmed_effects":["route installed"],"steps":[{"status":"succeeded"},{"status":"failed"}]});
        let error = ApiError::new("dependency_unavailable", "nft command failed", 503)
            .with_details(json!({"partial_result":partial,"unknown_effects":["nft installation"]}));
        let failed = store
            .finish_operation(&op.id, Err(error.clone()), 101)
            .await
            .unwrap();
        assert_eq!(failed.status, OperationStatus::Failed);
        assert_eq!(failed.result, Some(partial));
        assert_eq!(failed.error, Some(error));
        assert!(failed.finished_at.is_some());
    }
}
