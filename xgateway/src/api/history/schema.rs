//! Rule archive schema and version compatibility.

use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, Transaction};

pub fn migrate_in_transaction(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch("CREATE TABLE IF NOT EXISTS rule_archive_schema_version(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS rule_generation_archive(
            generation INTEGER PRIMARY KEY,digest TEXT NOT NULL,document TEXT NOT NULL,bytes INTEGER NOT NULL,
            created_at INTEGER NOT NULL,last_referenced_at INTEGER NOT NULL,unreferenced_at INTEGER,
            unreferenced_boot TEXT,unreferenced_boottime_ms TEXT
        );")?;
    match tx
        .query_row(
            "SELECT version FROM rule_archive_schema_version WHERE singleton=1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
    {
        None => {
            tx.execute("INSERT INTO rule_archive_schema_version VALUES(1,1)", [])?;
        }
        Some(1) => {}
        Some(version) => bail!("unsupported rule archive schema version: {version}"),
    }
    Ok(())
}
