//! Bounded history retention. Durable state and unpublished events are never evicted.

use super::{ControlStore, schema::read_metadata, util::to_sql_id};
use anyhow::{Context, Result};
use rusqlite::{Connection, Transaction, params};

pub(super) const RETENTION_SECONDS: i64 = 90 * 24 * 60 * 60;
const MAX_PRUNE_ROWS: i64 = 1000;
const ROW_OVERHEAD: i64 = 128;

#[derive(Clone, Copy)]
pub(super) struct AuditLimits {
    pub high_bytes: i64,
    pub low_bytes: i64,
    pub high_rows: i64,
    pub low_rows: i64,
}
const LIMITS: AuditLimits = AuditLimits {
    high_bytes: 64 * 1024 * 1024,
    low_bytes: 48 * 1024 * 1024,
    high_rows: 100_000,
    low_rows: 75_000,
};

/// Account document bytes incrementally instead of rescanning large JSON history
/// on every write. The whole-database page budget also covers indexes/free pages.
/// These additive tables/indexes retain compatibility with control schema v2.
pub(super) fn install_usage(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS control_history_usage (
            table_name TEXT PRIMARY KEY, rows INTEGER NOT NULL, bytes INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS control_intent_operation ON control_intent(operation_id,state);
         CREATE INDEX IF NOT EXISTS control_intent_retention ON control_intent(finished_unix);
         CREATE INDEX IF NOT EXISTS control_idempotency_operation ON control_idempotency(operation_id);",
    )?;
    for (table, document) in [
        ("control_operation", "document"),
        ("control_change", "document"),
        ("control_outbox", "data"),
        ("control_intent", "document"),
    ] {
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM control_history_usage WHERE table_name=?1)",
            [table],
            |row| row.get(0),
        )?;
        if !exists {
            tx.execute_batch(&format!(
                "INSERT INTO control_history_usage SELECT '{table}',COUNT(*),
                 COALESCE(SUM(length(CAST({document} AS BLOB))+{ROW_OVERHEAD}),0) FROM {table};"
            ))?;
        }
        tx.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS {table}_usage_insert AFTER INSERT ON {table} BEGIN
                UPDATE control_history_usage SET rows=rows+1,
                    bytes=bytes+length(CAST(NEW.{document} AS BLOB))+{ROW_OVERHEAD}
                WHERE table_name='{table}'; END;
             CREATE TRIGGER IF NOT EXISTS {table}_usage_delete AFTER DELETE ON {table} BEGIN
                UPDATE control_history_usage SET rows=rows-1,
                    bytes=bytes-length(CAST(OLD.{document} AS BLOB))-{ROW_OVERHEAD}
                WHERE table_name='{table}'; END;
             CREATE TRIGGER IF NOT EXISTS {table}_usage_update AFTER UPDATE OF {document} ON {table} BEGIN
                UPDATE control_history_usage SET bytes=bytes+length(CAST(NEW.{document} AS BLOB))
                    -length(CAST(OLD.{document} AS BLOB)) WHERE table_name='{table}'; END;"
        ))?;
    }
    Ok(())
}

impl ControlStore {
    /// Age is an upper bound, not a promise to retain unlimited audit data.
    /// Byte/row pressure can expire completed history earlier. Active replay
    /// pins protect their remaining prefix until their normal 60-second expiry.
    pub async fn prune(&self, now: i64) -> Result<usize> {
        self.store
            .with_connection(move |connection| prune_for_capacity(connection, now, false))
            .await
    }
}

/// Called between writer transactions by the database capacity controller.
/// Work is bounded per pass; callers can schedule further passes under pressure.
pub(crate) fn prune_for_capacity(
    connection: &mut Connection,
    now: i64,
    pressure: bool,
) -> Result<usize> {
    let limits = if pressure {
        AuditLimits {
            low_bytes: 24 * 1024 * 1024,
            low_rows: 25_000,
            ..LIMITS
        }
    } else {
        LIMITS
    };
    prune_with_limits(connection, now, pressure, limits)
}

pub(super) fn prune_with_limits(
    connection: &mut Connection,
    now: i64,
    pressure: bool,
    limits: AuditLimits,
) -> Result<usize> {
    // Store opens before ControlStore installs its schema.
    if !connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='control_history_usage')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(0);
    }
    let cutoff = now
        .checked_sub(RETENTION_SECONDS)
        .context("retention timestamp underflow")?;
    let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM control_history_pin WHERE expires_unix<=?1",
        [now],
    )?;
    let (mut rows, mut bytes): (i64, i64) = tx.query_row(
        "SELECT COALESCE(SUM(rows),0),COALESCE(SUM(bytes),0) FROM control_history_usage",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let trim = pressure || rows >= limits.high_rows || bytes >= limits.high_bytes;
    let excess =
        |rows: i64, bytes: i64| trim && (rows > limits.low_rows || bytes > limits.low_bytes);
    let metadata = read_metadata(&tx)?;
    let pin_lower: Option<i64> =
        tx.query_row("SELECT MIN(lower_id) FROM control_history_pin", [], |row| {
            row.get(0)
        })?;
    let pending: Option<i64> = tx.query_row(
        "SELECT MIN(change_id) FROM control_outbox WHERE state='pending'",
        [],
        |row| row.get(0),
    )?;
    let mut upper = to_sql_id(metadata.published_frontier)?;
    if let Some(lower) = pin_lower {
        upper = upper.min(lower);
    }
    if let Some(pending) = pending {
        upper = upper.min(pending - 1);
    }
    let candidates = {
        let mut statement = tx.prepare(
            "SELECT c.id,c.created_unix,length(CAST(c.document AS BLOB))+?4+
                COALESCE(length(CAST(o.data AS BLOB))+?4,0),1+(o.change_id IS NOT NULL)
             FROM control_change c LEFT JOIN control_outbox o ON o.change_id=c.id
             WHERE c.id>?1 AND c.id<=?2 ORDER BY c.id LIMIT ?3",
        )?;
        statement
            .query_map(
                params![
                    to_sql_id(metadata.pruned_through)?,
                    upper,
                    MAX_PRUNE_ROWS,
                    ROW_OVERHEAD
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut last = to_sql_id(metadata.pruned_through)?;
    let mut count = 0usize;
    for (id, created, size, row_count) in candidates {
        if created >= cutoff && !excess(rows, bytes) {
            break;
        }
        last = id;
        rows -= row_count;
        bytes -= size;
        count += 1;
    }
    if last > to_sql_id(metadata.pruned_through)? {
        tx.execute("DELETE FROM control_outbox WHERE change_id<=?1", [last])?;
        tx.execute("DELETE FROM control_change WHERE id<=?1", [last])?;
        tx.execute(
            "UPDATE control_metadata SET pruned_through=?1 WHERE singleton=1",
            [last],
        )?;
    }
    // Finalized intents are audit history. Recovery consults pending intents and
    // runtime_effective; neither is touched. Do not break selection publication.
    let intents = {
        let mut statement = tx.prepare(
            "SELECT id,finished_unix,length(CAST(document AS BLOB))+?2 FROM control_intent
             WHERE state!='pending' AND finished_unix IS NOT NULL
               AND NOT EXISTS(SELECT 1 FROM control_selection_pending WHERE intent_id=control_intent.id)
             ORDER BY finished_unix LIMIT ?1",
        )?;
        statement
            .query_map(params![MAX_PRUNE_ROWS, ROW_OVERHEAD], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (id, finished, size) in intents {
        if finished >= cutoff && !excess(rows, bytes) {
            break;
        }
        tx.execute("DELETE FROM control_intent WHERE id=?1", [id])?;
        rows -= 1;
        bytes -= size;
        count += 1;
    }
    let operations = {
        let mut statement = tx.prepare(
            "SELECT id,finished_unix,length(CAST(document AS BLOB))+?2 FROM control_operation
             WHERE status IN ('succeeded','failed') AND finished_unix IS NOT NULL
               AND NOT EXISTS(SELECT 1 FROM control_intent WHERE operation_id=control_operation.id AND state='pending')
             ORDER BY finished_unix LIMIT ?1",
        )?;
        statement
            .query_map(params![MAX_PRUNE_ROWS, ROW_OVERHEAD], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (id, finished, size) in operations {
        if finished >= cutoff && !excess(rows, bytes) {
            break;
        }
        tx.execute(
            "DELETE FROM control_idempotency WHERE operation_id=?1",
            [&id],
        )?;
        tx.execute("DELETE FROM control_operation WHERE id=?1", [id])?;
        rows -= 1;
        bytes -= size;
        count += 1;
    }
    tx.commit()?;
    Ok(count)
}

/// Stop accepting new optional management work if pins/pending publication hold
/// too much history. Already accepted operations and DHCP persistence retain
/// their write access; the writer's capacity maintenance retries reclamation.
pub(super) fn ensure_history_capacity(connection: &Connection) -> Result<()> {
    crate::store::ensure_optional_history_capacity(connection).map_err(|error| {
        super::ApiError::new(
            "resource_limit",
            "database storage capacity exhausted; retry after storage maintenance",
            429,
        )
        .with_details(serde_json::json!({"resource":"database_storage",
            "reason":error.to_string(),"retry_after_seconds":60}))
    })?;
    let (rows, bytes): (i64, i64) = connection.query_row(
        "SELECT COALESCE(SUM(rows),0),COALESCE(SUM(bytes),0) FROM control_history_usage",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if rows >= LIMITS.high_rows || bytes >= LIMITS.high_bytes {
        return Err(super::ApiError::new(
            "resource_limit",
            "control history capacity exhausted; retry after history maintenance",
            429,
        )
        .with_details(serde_json::json!({"resource":"control_history",
            "retained_bytes":bytes.to_string(),"byte_limit":LIMITS.high_bytes.to_string(),
            "retained_rows":rows,"row_limit":LIMITS.high_rows,"retry_after_seconds":60}))
        .into());
    }
    Ok(())
}
