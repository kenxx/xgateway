use super::{
    archive::{MAX_ARCHIVE_BYTES, MAX_GENERATIONS, archive_with_limits},
    clock::ArchiveClock,
    references::RETENTION_MS,
};
use crate::api::persistence::{ApiError, ControlStore};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

use super::archive_in_transaction;
use crate::api::persistence::{NewIntent, NewOperation, OperationStatus};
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
