//! SQLite schema migration, shared store access and published metadata.

use super::{ControlMetadata, ControlStore, util::random_id};
use crate::store::Store;
use anyhow::{Result, bail};
use rusqlite::OptionalExtension;

impl ControlStore {
    pub async fn open(store: Store) -> Result<Self> {
        store.with_connection(|connection| {
            // Management intents must reach stable storage before kernel/socket
            // side effects. WAL NORMAL alone permits losing the last committed
            // intent across a machine crash.
            connection.pragma_update(None, "synchronous", "FULL")?;
            let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch("CREATE TABLE IF NOT EXISTS control_schema_version (singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL)")?;
            match tx.query_row("SELECT version FROM control_schema_version WHERE singleton=1", [], |row|row.get::<_,i64>(0)).optional()? {
                None => { tx.execute("INSERT INTO control_schema_version VALUES(1,2)",[])?; }
                Some(1 | 2) => {}
                Some(version) => bail!("unsupported control SQLite schema version: {version}; expected 2"),
            }
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS control_metadata (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    config_generation INTEGER NOT NULL,
                    control_revision TEXT NOT NULL,
                    allocated_revision TEXT NOT NULL,
                    event_epoch TEXT NOT NULL,
                    published_frontier INTEGER NOT NULL,
                    pruned_through INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_operation (
                    id TEXT PRIMARY KEY, actor TEXT NOT NULL, credential_revision TEXT,
                    created_unix INTEGER NOT NULL, finished_unix INTEGER,
                    status TEXT NOT NULL, document TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS control_operation_retention ON control_operation(finished_unix);
                 CREATE TABLE IF NOT EXISTS control_idempotency (
                    actor TEXT NOT NULL, idempotency_key TEXT NOT NULL, signature TEXT NOT NULL,
                    operation_id TEXT NOT NULL REFERENCES control_operation(id) ON DELETE CASCADE,
                    PRIMARY KEY(actor,idempotency_key)
                 );
                 CREATE TABLE IF NOT EXISTS control_change (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, created_unix INTEGER NOT NULL,
                    document TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_outbox (
                    change_id INTEGER PRIMARY KEY REFERENCES control_change(id) ON DELETE CASCADE,
                    state TEXT NOT NULL CHECK(state IN ('pending','ready','suppressed')),
                    event_type TEXT, data TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS control_outbox_pending
                    ON control_outbox(change_id) WHERE state='pending';
                 CREATE TABLE IF NOT EXISTS control_intent (
                    id TEXT PRIMARY KEY, domain TEXT NOT NULL, operation_id TEXT,
                    state TEXT NOT NULL CHECK(state IN ('pending','published','failed')),
                    created_unix INTEGER NOT NULL, finished_unix INTEGER, document TEXT NOT NULL
                 );
                 CREATE UNIQUE INDEX IF NOT EXISTS control_intent_domain_pending
                    ON control_intent(domain) WHERE state='pending';
                 CREATE TABLE IF NOT EXISTS control_selection_revision (
                    group_name TEXT PRIMARY KEY, revision TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_selection_pending (
                    intent_id TEXT PRIMARY KEY REFERENCES control_intent(id),
                    group_name TEXT NOT NULL, member TEXT
                 );
                 CREATE TABLE IF NOT EXISTS control_history_pin (
                    id TEXT PRIMARY KEY, lower_id INTEGER NOT NULL, upper_id INTEGER NOT NULL,
                    expires_unix INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_generation_counter (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), allocated_generation INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_generation_reservation (
                    generation INTEGER PRIMARY KEY, base_generation INTEGER NOT NULL
                 );"
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO control_metadata VALUES(1,1,'0','0',?1,0,0)",
                [random_id("events")],
            )?;
            tx.execute("INSERT OR IGNORE INTO control_generation_counter SELECT 1,MAX(config_generation,COALESCE((SELECT MAX(json_extract(document,'$.target_generation')) FROM control_intent),0)) FROM control_metadata WHERE singleton=1",[])?;
            tx.execute("UPDATE control_schema_version SET version=2 WHERE singleton=1",[])?;
            super::retention::install_usage(&tx)?;
            crate::api::history::migrate_in_transaction(&tx)?;
            tx.commit()?;
            Ok(())
        }).await?;
        Ok(Self { store })
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub async fn metadata(&self) -> Result<ControlMetadata> {
        self.store
            .with_connection(|connection| read_metadata(connection))
            .await
    }
}

pub(super) fn read_metadata(connection: &rusqlite::Connection) -> Result<ControlMetadata> {
    let (generation,revision,epoch,frontier,pruned)=connection.query_row("SELECT config_generation,control_revision,event_epoch,published_frontier,pruned_through FROM control_metadata WHERE singleton=1",[],|r|Ok((r.get::<_,u32>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?)))?;
    Ok(ControlMetadata {
        config_generation: generation,
        control_revision: revision.parse()?,
        event_epoch: epoch,
        published_frontier: frontier.try_into()?,
        pruned_through: pruned.try_into()?,
    })
}
