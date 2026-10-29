//! Audit changes and their atomic event-outbox records.

use super::{
    ApiError, Change, CommitIntent, ControlStore, NewIntent,
    events::{advance_frontier, check_event_range},
    schema::read_metadata,
    util::{timestamp, to_sql_id},
};
use anyhow::Result;
use rusqlite::{Transaction, params};
use serde_json::{Value, json};

impl ControlStore {
    pub async fn changes(
        &self,
        after: u64,
        through: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Change>> {
        if !(1..=1000).contains(&limit) {
            return Err(ApiError::new("invalid_argument", "limit must be 1..1000", 400).into());
        }
        self.store.with_connection(move|connection|{
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;let metadata=read_metadata(&tx)?;check_event_range(&metadata,after)?;
            let through=through.unwrap_or(metadata.published_frontier).min(metadata.published_frontier);
            let mut statement=tx.prepare("SELECT document FROM control_change WHERE id>?1 AND id<=?2 ORDER BY id LIMIT ?3")?;
            let documents=statement.query_map(params![to_sql_id(after)?,to_sql_id(through)?,i64::try_from(limit)?],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            documents.into_iter().map(|document|Ok(serde_json::from_str(&document)?)).collect()
        }).await
    }

    pub async fn append_change(
        &self,
        request: NewIntent,
        outcome: &str,
        error: Option<ApiError>,
    ) -> Result<Change> {
        let outcome = outcome.to_owned();
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                super::retention::ensure_history_capacity(&tx)?;
                let metadata = read_metadata(&tx)?;
                let change = insert_change(
                    &tx,
                    &request,
                    metadata.control_revision,
                    &outcome,
                    error,
                    true,
                )?;
                advance_frontier(&tx)?;
                tx.commit()?;
                Ok(change)
            })
            .await
    }
}

pub(super) fn insert_change(
    tx: &Transaction<'_>,
    request: &NewIntent,
    revision: u64,
    outcome: &str,
    error: Option<ApiError>,
    ready: bool,
) -> Result<Change> {
    let mut change = Change {
        id: String::new(),
        time: timestamp(request.now)?,
        kind: request.kind.clone(),
        action: request.action.clone(),
        actor: request.actor.clone(),
        credential_revision: request.credential_revision.clone(),
        request_id: request.request_id.clone(),
        operation_id: request.operation_id.clone(),
        config_generation: request
            .target_generation
            .unwrap_or(request.expected_generation),
        control_revision: revision.to_string(),
        target: request.target.clone(),
        before: request.before.clone(),
        after: request.after.clone(),
        outcome: outcome.to_owned(),
        error,
    };
    tx.execute(
        "INSERT INTO control_change(created_unix,document) VALUES(?1,'')",
        [request.now],
    )?;
    change.id = tx.last_insert_rowid().to_string();
    tx.execute(
        "UPDATE control_change SET document=?2 WHERE id=?1",
        params![change.id, serde_json::to_string(&change)?],
    )?;
    let state = if ready {
        if request.event_type.is_some() {
            "ready"
        } else {
            "suppressed"
        }
    } else {
        "pending"
    };
    tx.execute(
        "INSERT INTO control_outbox VALUES(?1,?2,?3,?4)",
        params![
            change.id,
            state,
            request.event_type,
            serde_json::to_string(&event_data(&change))?
        ],
    )?;
    Ok(change)
}
fn event_data(change: &Change) -> Value {
    json!({"change_id":change.id,"operation_id":change.operation_id,"config_generation":change.config_generation,"control_revision":change.control_revision,"target":change.target,"after":change.after,"outcome":change.outcome,"error":change.error,"time":change.time})
}
pub(super) fn resolve_intent_change(
    tx: &Transaction<'_>,
    intent: &CommitIntent,
    outcome: &str,
    error: Option<ApiError>,
) -> Result<()> {
    let document = tx.query_row(
        "SELECT document FROM control_change WHERE id=?1",
        [to_sql_id(intent.change_id)?],
        |r| r.get::<_, String>(0),
    )?;
    let mut change: Change = serde_json::from_str(&document)?;
    change.outcome = outcome.to_owned();
    change.error = error;
    if outcome == "failed" {
        let metadata = read_metadata(tx)?;
        change.config_generation = metadata.config_generation;
        change.control_revision = metadata.control_revision.to_string();
    }
    tx.execute(
        "UPDATE control_change SET document=?2 WHERE id=?1",
        params![
            to_sql_id(intent.change_id)?,
            serde_json::to_string(&change)?
        ],
    )?;
    tx.execute("UPDATE control_outbox SET state=CASE WHEN event_type IS NULL THEN 'suppressed' ELSE 'ready' END,data=?2 WHERE change_id=?1",params![to_sql_id(intent.change_id)?,serde_json::to_string(&event_data(&change))?])?;
    Ok(())
}
