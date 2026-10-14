//! Non-reusable configuration generation reservations.

use super::{ApiError, ControlStore, schema::read_metadata};
use anyhow::Result;
use rusqlite::params;
use serde_json::json;

impl ControlStore {
    /// Allocate before any kernel publication. Failed commits permanently spend
    /// their generation so surviving FLOW entries never get a reused identity.
    pub async fn reserve_generation(&self, expected_current: u32) -> Result<u32> {
        self.store.with_connection(move|connection|{
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let metadata=read_metadata(&tx)?;
            if metadata.config_generation!=expected_current{return Err(ApiError::new("generation_conflict","configuration generation changed",409).with_details(json!({"expected":expected_current,"actual":metadata.config_generation})).into());}
            let allocated=tx.query_row("SELECT allocated_generation FROM control_generation_counter WHERE singleton=1",[],|row|row.get::<_,u32>(0))?;
            let generation=allocated.max(metadata.config_generation).checked_add(1).ok_or_else(||ApiError::new("resource_limit","configuration generation exhausted",429))?;
            tx.execute("UPDATE control_generation_counter SET allocated_generation=?1 WHERE singleton=1",[generation])?;
            tx.execute("INSERT INTO control_generation_reservation(generation,base_generation) VALUES(?1,?2)",params![generation,expected_current])?;
            tx.commit()?;Ok(generation)
        }).await
    }

    /// Release an unused token after preparation failure. The allocation high
    /// watermark remains spent, so this generation can never be handed out again.
    pub async fn discard_generation_reservation(&self, generation: u32) -> Result<()> {
        self.store
            .with_connection(move |connection| {
                connection.execute(
                    "DELETE FROM control_generation_reservation WHERE generation=?1",
                    [generation],
                )?;
                Ok(())
            })
            .await
    }
}
