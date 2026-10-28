//! Operation state transitions and actor-scoped request idempotency.

use super::{
    AcceptedOperation, ApiError, ControlStore, NewIntent, NewOperation, Operation, OperationStatus,
    audit::insert_change,
    events::advance_frontier,
    schema::read_metadata,
    util::{random_id, timestamp},
};
use anyhow::{Context, Result, bail};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

impl ControlStore {
    /// Persist an accepted operation and its idempotency binding atomically.
    /// A replay is returned before resource/version checks performed by callers.
    pub async fn accept_operation(&self, request: NewOperation) -> Result<AcceptedOperation> {
        validate_key(request.idempotency_key.as_deref())?;
        self.store.with_connection(move |connection| {
            let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            // Principal names survive daemon restarts and credential rotation.
            // A credential revision is audited separately and cannot scope this
            // durable index because auth's HMAC revision may change per process.
            let principal = request.actor.clone();
            if let Some(key) = &request.idempotency_key {
                let existing = tx.query_row(
                    "SELECT operation_id,signature FROM control_idempotency WHERE actor=?1 AND idempotency_key=?2",
                    params![principal, key], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))
                ).optional()?;
                if let Some((id, signature)) = existing {
                    if signature != request.signature {
                        return Err(ApiError::new("idempotency_conflict", "idempotency key was used for a different request", 409).into());
                    }
                    let operation = read_operation(&tx, &id)?.context("idempotency binding has no operation")?;
                    tx.commit()?;
                    return Ok(AcceptedOperation { operation, replayed: true });
                }
            }
            super::retention::ensure_history_capacity(&tx)?;
            let operation = Operation {
                id: random_id("op"), operation_type: request.operation_type,
                status: OperationStatus::Pending, phase: "queued".into(), actor: request.actor.clone(),
                request_id: request.request_id, created_at: timestamp(request.now)?, started_at: None,
                finished_at: None, base_generation: request.base_generation, target_generation: None,
                result: None, error: None,
            };
            tx.execute("INSERT INTO control_operation(id,actor,credential_revision,created_unix,status,document) VALUES(?1,?2,?3,?4,'pending',?5)",
                params![operation.id, operation.actor, request.credential_revision, request.now, serde_json::to_string(&operation)?])?;
            if let Some(key) = request.idempotency_key {
                tx.execute("INSERT INTO control_idempotency VALUES(?1,?2,?3,?4)", params![principal, key, request.signature, operation.id])?;
            }
            tx.commit()?;
            Ok(AcceptedOperation { operation, replayed: false })
        }).await
    }

    pub async fn operation(&self, id: &str) -> Result<Option<Operation>> {
        let id = id.to_owned();
        self.store
            .with_connection(move |connection| read_operation(connection, &id))
            .await
    }

    /// Lookup a retry before acquiring a new execution-queue slot. Creation must
    /// still use `accept_operation`, whose transaction handles concurrent misses.
    pub async fn replay_operation(
        &self,
        actor: &str,
        key: &str,
        signature: &str,
    ) -> Result<Option<AcceptedOperation>> {
        validate_key(Some(key))?;
        let actor = actor.to_owned();
        let key = key.to_owned();
        let signature = signature.to_owned();
        self.store.with_connection(move |connection| {
            let existing=connection.query_row("SELECT operation_id,signature FROM control_idempotency WHERE actor=?1 AND idempotency_key=?2",params![actor,key],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))).optional()?;
            let Some((id,stored_signature))=existing else{return Ok(None)};
            if stored_signature!=signature {
                return Err(ApiError::new("idempotency_conflict","idempotency key was used for a different request",409).into());
            }
            let operation=read_operation(connection,&id)?.context("idempotency binding has no operation")?;
            Ok(Some(AcceptedOperation{operation,replayed:true}))
        }).await
    }

    pub async fn start_operation(&self, id: &str, phase: &str, now: i64) -> Result<Operation> {
        let id = id.to_owned();
        let phase = phase.to_owned();
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let mut operation = require_operation(&tx, &id)?;
                if operation.status != OperationStatus::Pending {
                    return Err(ApiError::new(
                        "operation_in_progress",
                        "operation has already started or finished",
                        409,
                    )
                    .into());
                }
                operation.status = OperationStatus::Running;
                operation.phase = phase;
                operation.started_at = Some(timestamp(now)?);
                write_operation(&tx, &operation, None)?;
                tx.commit()?;
                Ok(operation)
            })
            .await
    }

    pub async fn set_phase(&self, id: &str, phase: &str) -> Result<Operation> {
        let id = id.to_owned();
        let phase = phase.to_owned();
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let mut operation = require_operation(&tx, &id)?;
                if operation.status != OperationStatus::Running {
                    bail!("only a running operation can change phase");
                }
                operation.phase = phase;
                write_operation(&tx, &operation, None)?;
                tx.commit()?;
                Ok(operation)
            })
            .await
    }

    pub async fn finish_operation(
        &self,
        id: &str,
        result: std::result::Result<Value, ApiError>,
        now: i64,
    ) -> Result<Operation> {
        let id = id.to_owned();
        self.store.with_connection(move |connection| {
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM control_intent WHERE operation_id=?1 AND state='pending')",[&id],|r|r.get::<_,bool>(0))? {
                return Err(ApiError::new("not_ready", "operation has an unresolved publication intent",503).into());
            }
            let operation=finish_operation_in_transaction(&tx,&id,result,now)?;
            advance_frontier(&tx)?; tx.commit()?; Ok(operation)
        }).await
    }

    /// Unowned tasks are interrupted on restart. Recoverable intents remain
    /// fenced until their corresponding runtime owner confirms or rolls back.
    pub async fn recover_interrupted(&self, now: i64) -> Result<Vec<Operation>> {
        self.store.with_connection(move |connection| {
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let ids={ let mut statement=tx.prepare("SELECT id FROM control_operation WHERE status IN ('pending','running') AND NOT EXISTS(SELECT 1 FROM control_intent WHERE operation_id=control_operation.id AND state='pending')")?;
                statement.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()? };
            let mut operations=Vec::new();
            for id in ids {operations.push(finish_operation_in_transaction(&tx,&id,Err(ApiError::new("interrupted","daemon stopped before operation completion",503).with_details(json!({"confirmed_effects":[],"unknown_effects":["operation completion"]}))),now)?);}
            advance_frontier(&tx)?;tx.commit()?;Ok(operations)
        }).await
    }
}

fn read_operation(connection: &rusqlite::Connection, id: &str) -> Result<Option<Operation>> {
    connection
        .query_row(
            "SELECT document FROM control_operation WHERE id=?1",
            [id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .map(|document| Ok(serde_json::from_str(&document)?))
        .transpose()
}
pub(super) fn require_operation(connection: &rusqlite::Connection, id: &str) -> Result<Operation> {
    read_operation(connection, id)?
        .ok_or_else(|| ApiError::new("not_found", "operation not found", 404).into())
}
pub(super) fn write_operation(
    tx: &Transaction<'_>,
    operation: &Operation,
    finished_unix: Option<i64>,
) -> Result<()> {
    let status = match operation.status {
        OperationStatus::Pending => "pending",
        OperationStatus::Running => "running",
        OperationStatus::Succeeded => "succeeded",
        OperationStatus::Failed => "failed",
    };
    tx.execute("UPDATE control_operation SET status=?2,finished_unix=COALESCE(?3,finished_unix),document=?4 WHERE id=?1",params![operation.id,status,finished_unix,serde_json::to_string(operation)?])?;
    Ok(())
}
pub(super) fn finish_operation_in_transaction(
    tx: &Transaction<'_>,
    id: &str,
    result: std::result::Result<Value, ApiError>,
    now: i64,
) -> Result<Operation> {
    let mut operation = require_operation(tx, id)?;
    if operation.status.is_terminal() {
        return Err(
            ApiError::new("operation_in_progress", "operation already finished", 409).into(),
        );
    }
    match result {
        Ok(result) => {
            operation.status = OperationStatus::Succeeded;
            operation.result = Some(result);
        }
        Err(error) => {
            operation.status = OperationStatus::Failed;
            operation.result = error.details.get("partial_result").cloned();
            operation.error = Some(error);
        }
    }
    operation.phase = "done".into();
    operation.finished_at = Some(timestamp(now)?);
    write_operation(tx, &operation, Some(now))?;
    let metadata = read_metadata(tx)?;
    let credential_revision = tx.query_row(
        "SELECT credential_revision FROM control_operation WHERE id=?1",
        [id],
        |r| r.get(0),
    )?;
    insert_change(
        tx,
        &NewIntent {
            domain: "operation".into(),
            kind: "operation".into(),
            action: "operation.finished".into(),
            operation_id: Some(id.to_owned()),
            expected_generation: metadata.config_generation,
            target_generation: None,
            advance_revision: false,
            actor: operation.actor.clone(),
            credential_revision,
            request_id: Some(operation.request_id.clone()),
            target: json!({"operation_id":id}),
            before: Value::Null,
            after: json!({"status":operation.status}),
            event_type: Some("operation.finished".into()),
            now,
        },
        metadata.control_revision,
        if operation.status == OperationStatus::Succeeded {
            "applied"
        } else {
            "failed"
        },
        operation.error.clone(),
        true,
    )?;
    Ok(operation)
}

fn validate_key(key: Option<&str>) -> Result<()> {
    if key.is_some_and(|key| {
        key.is_empty() || key.len() > 128 || !key.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    }) {
        return Err(ApiError::new(
            "invalid_argument",
            "Idempotency-Key must contain 1..128 visible ASCII characters",
            400,
        )
        .into());
    }
    Ok(())
}

/// Hashes a semantic request representation. `wait` and request IDs are excluded;
/// object key order and query order are canonical, while array order is retained.
pub fn canonical_request_signature(
    method: &str,
    path: &str,
    query: &[(String, String)],
    body: &Value,
) -> String {
    let mut query = query
        .iter()
        .filter(|(key, _)| key != "wait")
        .cloned()
        .collect::<Vec<_>>();
    query.sort();
    let canonical = json!({"method":method.to_ascii_uppercase(),"path":path,"query":query,"body":canonical_json(body)});
    Sha256::digest(serde_json::to_vec(&canonical).expect("JSON value serialization cannot fail"))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn canonical_json(value: &Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, value)| (key.clone(), canonical_json(value)))
                .collect::<BTreeMap<_, _>>()
                .into_iter()
                .collect(),
        ),
        Value::Array(array) => Value::Array(array.iter().map(canonical_json).collect()),
        _ => value.clone(),
    }
}
