//! Runtime reference tracking and monotonic absence-based archive retention.

use super::clock::ArchiveClock;
use crate::api::persistence::ControlStore;
use anyhow::{Context, Result};
use rusqlite::params;
use std::collections::BTreeSet;

pub(super) const RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

impl ControlStore {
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
    pub(super) async fn sync_archived_references_at(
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
