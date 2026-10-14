//! Bounded retention that respects pending publication and active replay pins.

use super::{ControlStore, schema::read_metadata, util::to_sql_id};
use anyhow::{Context, Result};
use rusqlite::params;

pub(super) const RETENTION_SECONDS: i64 = 90 * 24 * 60 * 60;
const MAX_PRUNE_ROWS: usize = 1000;

impl ControlStore {
    /// Bounded retention work. Pending intents and outbox items are never pruned;
    /// active replay/list pins protect their complete remaining range.
    pub async fn prune(&self, now: i64) -> Result<usize> {
        let cutoff = now
            .checked_sub(RETENTION_SECONDS)
            .context("retention timestamp underflow")?;
        self.store.with_connection(move|connection|{
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute("DELETE FROM control_history_pin WHERE expires_unix<=?1",[now])?;
            let metadata=read_metadata(&tx)?;
            let pin_lower=tx.query_row("SELECT MIN(lower_id) FROM control_history_pin",[],|r|r.get::<_,Option<i64>>(0))?;
            let upper=pin_lower.map_or(metadata.published_frontier,|lower|metadata.published_frontier.min(lower as u64));
            let candidates={let mut statement=tx.prepare("SELECT id,created_unix FROM control_change WHERE id>?1 AND id<=?2 ORDER BY id LIMIT ?3")?;
                statement.query_map(params![to_sql_id(metadata.pruned_through)?,to_sql_id(upper)?,MAX_PRUNE_ROWS],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?};
            let mut last=metadata.pruned_through;let mut count=0;
            for (id,created) in candidates {if created>=cutoff{break;}last=id as u64;count+=1;}
            if last>metadata.pruned_through {
                tx.execute("DELETE FROM control_outbox WHERE change_id<=?1",[to_sql_id(last)?])?;
                tx.execute("DELETE FROM control_change WHERE id<=?1",[to_sql_id(last)?])?;
                tx.execute("UPDATE control_metadata SET pruned_through=?1 WHERE singleton=1",[to_sql_id(last)?])?;
            }
            let operation_ids={let mut statement=tx.prepare("SELECT id FROM control_operation WHERE finished_unix<?1 AND NOT EXISTS(SELECT 1 FROM control_intent WHERE operation_id=control_operation.id AND state='pending') LIMIT ?2")?;
                statement.query_map(params![cutoff,MAX_PRUNE_ROWS],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?};
            for id in operation_ids {tx.execute("DELETE FROM control_idempotency WHERE operation_id=?1",[&id])?;tx.execute("DELETE FROM control_operation WHERE id=?1",[id])?;count+=1;}
            tx.execute("DELETE FROM control_intent WHERE id IN (SELECT id FROM control_intent WHERE state!='pending' AND finished_unix<?1 LIMIT ?2)",params![cutoff,MAX_PRUNE_ROWS])?;
            tx.commit()?;Ok(count)
        }).await
    }
}
