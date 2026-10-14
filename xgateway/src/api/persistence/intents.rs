//! Durable publication intents, domain fences and owner-confirmed recovery.

use super::{
    ApiError, CommitIntent, ControlStore, NewIntent, Operation,
    audit::{insert_change, resolve_intent_change},
    events::advance_frontier,
    operations::{finish_operation_in_transaction, require_operation, write_operation},
    schema::read_metadata,
    selections::publish_selection,
    util::{random_id, timestamp},
};
use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::Value;
use serde_json::json;

impl ControlStore {
    pub async fn prepare_intent(&self, request: NewIntent) -> Result<CommitIntent> {
        self.prepare_intent_with(request, |_| Ok(()))
            .await
            .map(|(intent, ())| intent)
    }

    /// Fast fence check for diagnostics and no-op paths. Actual state mutations
    /// must still prepare their intent transactionally to close the later race.
    pub async fn ensure_domain_ready(&self, domain: &str) -> Result<()> {
        let domain = domain.to_owned();
        self.store.with_connection(move|connection|{
            let blocked=connection.query_row("SELECT EXISTS(SELECT 1 FROM control_intent WHERE state='pending' AND (domain=?1 OR domain='config' OR ?1='config'))",[domain],|row|row.get::<_,bool>(0))?;
            if blocked{return Err(ApiError::new("not_ready","control domain has an unresolved publication intent",503).into());}
            Ok(())
        }).await
    }

    pub async fn prepare_intent_with<T, F>(
        &self,
        request: NewIntent,
        effect: F,
    ) -> Result<(CommitIntent, T)>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
    {
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let intent = prepare_intent_in_transaction(&tx, &request)?;
                let value = effect(&tx)?;
                tx.commit()?;
                Ok((intent, value))
            })
            .await
    }

    /// Call only after the responsible runtime owner has confirmed publication.
    pub async fn publish_intent(
        &self,
        id: &str,
        result: Value,
        now: i64,
    ) -> Result<Option<Operation>> {
        self.publish_intent_with(id, result, now, |_| Ok(())).await
    }

    /// Durable cleanup joins the revision, operation, audit and ready barrier.
    pub async fn publish_intent_with<F>(
        &self,
        id: &str,
        result: Value,
        now: i64,
        effect: F,
    ) -> Result<Option<Operation>>
    where
        F: FnOnce(&Transaction<'_>) -> Result<()> + Send + 'static,
    {
        let id = id.to_owned();
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let intent = require_pending_intent(&tx, &id)?;
                let generation = intent.target_generation.unwrap_or(intent.base_generation);
                if intent.target_generation.is_some() {
                    let current = read_metadata(&tx)?.config_generation;
                    if current != intent.base_generation {
                        return Err(ApiError::new(
                            "generation_conflict",
                            "configuration changed before publication confirmation",
                            409,
                        )
                        .into());
                    }
                    tx.execute(
                        "UPDATE control_metadata SET config_generation=?1 WHERE singleton=1",
                        [generation],
                    )?;
                    tx.execute(
                        "DELETE FROM control_generation_reservation WHERE base_generation<?1",
                        [generation],
                    )?;
                }
                let current = read_metadata(&tx)?.control_revision;
                if intent.control_revision > current {
                    tx.execute(
                        "UPDATE control_metadata SET control_revision=?1 WHERE singleton=1",
                        [intent.control_revision.to_string()],
                    )?;
                }
                publish_selection(&tx, &intent, now)?;
                effect(&tx)?;
                tx.execute(
                    "UPDATE control_intent SET state='published',finished_unix=?2 WHERE id=?1",
                    params![id, now],
                )?;
                resolve_intent_change(&tx, &intent, "applied", None)?;
                let operation = if let Some(op_id) = intent.operation_id {
                    let mut operation = require_operation(&tx, &op_id)?;
                    operation.target_generation = intent.target_generation;
                    write_operation(&tx, &operation, None)?;
                    Some(finish_operation_in_transaction(
                        &tx,
                        &op_id,
                        Ok(result),
                        now,
                    )?)
                } else {
                    None
                };
                advance_frontier(&tx)?;
                tx.commit()?;
                Ok(operation)
            })
            .await
    }

    /// The owner must undo any persisted desired-state effect before this call,
    /// preferably using `fail_intent_with` to include that rollback atomically.
    pub async fn fail_intent(
        &self,
        id: &str,
        error: ApiError,
        now: i64,
    ) -> Result<Option<Operation>> {
        self.fail_intent_with(id, error, now, |_| Ok(())).await
    }
    pub async fn fail_intent_with<F>(
        &self,
        id: &str,
        error: ApiError,
        now: i64,
        rollback: F,
    ) -> Result<Option<Operation>>
    where
        F: FnOnce(&Transaction<'_>) -> Result<()> + Send + 'static,
    {
        let id = id.to_owned();
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let intent = require_pending_intent(&tx, &id)?;
                rollback(&tx)?;
                tx.execute(
                    "DELETE FROM control_selection_pending WHERE intent_id=?1",
                    [&id],
                )?;
                tx.execute(
                    "UPDATE control_intent SET state='failed',finished_unix=?2 WHERE id=?1",
                    params![id, now],
                )?;
                resolve_intent_change(&tx, &intent, "failed", Some(error.clone()))?;
                let operation = if let Some(op_id) = intent.operation_id {
                    Some(finish_operation_in_transaction(
                        &tx,
                        &op_id,
                        Err(error),
                        now,
                    )?)
                } else {
                    None
                };
                advance_frontier(&tx)?;
                tx.commit()?;
                Ok(operation)
            })
            .await
    }

    pub async fn pending_intents(&self) -> Result<Vec<CommitIntent>> {
        self.store.with_connection(|connection| {
            let mut statement=connection.prepare("SELECT document FROM control_intent WHERE state='pending' ORDER BY created_unix,id")?;
            let rows=statement.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows.into_iter().map(|document|Ok(serde_json::from_str(&document)?)).collect()
        }).await
    }
}

/// Shared by DHCP's owner transaction, so its guard and control audit cannot
/// commit independently. The caller must commit before publishing runtime state.
pub fn prepare_intent_in_transaction(
    tx: &Transaction<'_>,
    request: &NewIntent,
) -> Result<CommitIntent> {
    let metadata = read_metadata(tx)?;
    if metadata.config_generation != request.expected_generation {
        return Err(ApiError::new(
            "generation_conflict",
            "configuration generation changed",
            409,
        )
        .with_details(
            json!({"expected":request.expected_generation,"actual":metadata.config_generation}),
        )
        .into());
    }
    if let Some(target) = request.target_generation {
        let reserved_base = tx
            .query_row(
                "SELECT base_generation FROM control_generation_reservation WHERE generation=?1",
                [target],
                |row| row.get::<_, u32>(0),
            )
            .optional()?;
        if target <= metadata.config_generation
            || reserved_base != Some(request.expected_generation)
        {
            return Err(ApiError::new(
                "generation_conflict",
                "target generation was not reserved for this configuration base",
                409,
            )
            .into());
        }
        tx.execute(
            "DELETE FROM control_generation_reservation WHERE generation=?1",
            [target],
        )?;
    }
    let blocked=tx.query_row("SELECT EXISTS(SELECT 1 FROM control_intent WHERE state='pending' AND (domain=?1 OR domain='config' OR ?1='config'))",[&request.domain],|r|r.get::<_,bool>(0))?;
    if blocked {
        return Err(ApiError::new(
            "not_ready",
            "control domain has an unresolved publication intent",
            503,
        )
        .into());
    }
    if let Some(operation_id) = &request.operation_id {
        let operation = require_operation(tx, operation_id)?;
        if operation.status.is_terminal() {
            return Err(
                ApiError::new("operation_in_progress", "operation already finished", 409).into(),
            );
        }
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM control_intent WHERE operation_id=?1 AND state='pending')",
            [operation_id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(ApiError::new(
                "not_ready",
                "operation already owns an unresolved intent",
                503,
            )
            .into());
        }
    }
    let allocated: u64 = tx
        .query_row(
            "SELECT allocated_revision FROM control_metadata WHERE singleton=1",
            [],
            |r| r.get::<_, String>(0),
        )?
        .parse()?;
    let revision = if request.advance_revision {
        allocated
            .checked_add(1)
            .context("control revision exhausted")?
    } else {
        metadata.control_revision
    };
    if request.advance_revision {
        tx.execute(
            "UPDATE control_metadata SET allocated_revision=?1 WHERE singleton=1",
            [revision.to_string()],
        )?;
    }
    let change = insert_change(tx, request, revision, "pending", None, false)?;
    let intent = CommitIntent {
        id: random_id("intent"),
        domain: request.domain.clone(),
        kind: request.kind.clone(),
        operation_id: request.operation_id.clone(),
        base_generation: request.expected_generation,
        target_generation: request.target_generation,
        control_revision: revision,
        change_id: change.id.parse()?,
        before: request.before.clone(),
        after: request.after.clone(),
        created_at: timestamp(request.now)?,
    };
    tx.execute("INSERT INTO control_intent(id,domain,operation_id,state,created_unix,document) VALUES(?1,?2,?3,'pending',?4,?5)",params![intent.id,intent.domain,intent.operation_id,request.now,serde_json::to_string(&intent)?])?;
    Ok(intent)
}

fn require_pending_intent(connection: &rusqlite::Connection, id: &str) -> Result<CommitIntent> {
    let row = connection
        .query_row(
            "SELECT state,document FROM control_intent WHERE id=?1",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    let (state, document) =
        row.ok_or_else(|| ApiError::new("not_found", "intent not found", 404))?;
    if state != "pending" {
        return Err(
            ApiError::new("operation_in_progress", "intent is already resolved", 409).into(),
        );
    }
    Ok(serde_json::from_str(&document)?)
}
