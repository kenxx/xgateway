//! Immutable generation insertion and retained-history storage quotas.

use super::models::ArchivedGeneration;
use crate::api::persistence::{ApiError, ControlStore};
use anyhow::Result;
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(super) const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_GENERATION_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_GENERATIONS: usize = 16_384;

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
pub(super) fn archive_with_limits(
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
    let digest: String = Sha256::digest(document.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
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
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )?;
    let used = u64::try_from(used)?;
    let count = usize::try_from(count)?;
    if count >= max_generations || document.len() as u64 > (max_bytes as u64).saturating_sub(used) {
        return Err(ApiError::new("resource_limit","retained rule archive budget exhausted",429).with_details(json!({"resource":"rule_archive","retained_bytes":used.to_string(),"budget_bytes":max_bytes.to_string(),"retained_generations":count,"generation_limit":max_generations})).into());
    }
    tx.execute("INSERT INTO rule_generation_archive(generation,digest,document,bytes,created_at,last_referenced_at) VALUES(?1,?2,?3,?4,?5,?5)",params![generation,digest,document,i64::try_from(document.len())?,now])?;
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
}
