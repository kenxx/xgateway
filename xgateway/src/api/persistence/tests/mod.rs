//! Existing persistence coverage, grouped by durable-state responsibility.

use super::retention::RETENTION_SECONDS;
use super::*;
use crate::store::Store;
use anyhow::{Result, bail};
use serde_json::{Value, json};

mod capacity;
mod events;
mod generations;
mod intents;
mod multi_connection;
mod operations;
mod pagination;
mod selections;

async fn memory() -> ControlStore {
    ControlStore::open(Store::open(":memory:").await.unwrap())
        .await
        .unwrap()
}
fn operation(key: Option<&str>, now: i64) -> NewOperation {
    NewOperation {
        operation_type: "selection.set".into(),
        actor: "api:admin".into(),
        credential_revision: Some("cred_1".into()),
        request_id: "req_1".into(),
        base_generation: 1,
        idempotency_key: key.map(str::to_owned),
        signature: "signature".into(),
        now,
    }
}
async fn pending(store: &ControlStore, key: Option<&str>, now: i64) -> Operation {
    let op = store
        .accept_operation(operation(key, now))
        .await
        .unwrap()
        .operation;
    store
        .start_operation(&op.id, "committing", now)
        .await
        .unwrap()
}
fn intent(domain: &str, now: i64) -> NewIntent {
    NewIntent {
        domain: domain.into(),
        kind: "host".into(),
        action: "host.reconciled".into(),
        operation_id: None,
        expected_generation: 1,
        target_generation: None,
        advance_revision: true,
        actor: "system:test".into(),
        credential_revision: None,
        request_id: None,
        target: json!({"host":"test"}),
        before: json!({"in_sync":false}),
        after: json!({"in_sync":true}),
        event_type: Some("host.reconciled".into()),
        now,
    }
}
fn code(error: anyhow::Error) -> String {
    error.downcast_ref::<ApiError>().unwrap().code.clone()
}
