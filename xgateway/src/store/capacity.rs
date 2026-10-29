//! A disk target for disposable history, never a SQLITE_FULL limit on leases.
use anyhow::{Result, ensure};
use rusqlite::Connection;
use serde::Serialize;
use std::{path::Path, time::Duration};

const MIB: u64 = 1024 * 1024;
const VACUUM_PAGES: u64 = 256;

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub target: u64,
    pub pressure: u64,
    pub trim_to: u64,
    pub wal: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            target: 200 * MIB,
            pressure: 160 * MIB,
            trim_to: 128 * MIB,
            wal: 8 * MIB,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct StorageUsage {
    pub target_bytes: u64,
    pub pressure_bytes: u64,
    pub trim_to_bytes: u64,
    pub database_bytes: u64,
    pub wal_bytes: u64,
    pub disk_bytes: u64,
    pub live_bytes: u64,
    pub reusable_bytes: u64,
    pub pressure: bool,
    pub target_exceeded: bool,
    pub incremental_vacuum: bool,
    pub maintenance_required: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct StorageMaintenance {
    pub before: StorageUsage,
    pub after: StorageUsage,
    pub history_rows_removed: usize,
    pub checkpoint_busy: bool,
}

fn pragma_u64(connection: &Connection, name: &str) -> Result<u64> {
    let value: i64 = connection.pragma_query_value(None, name, |row| row.get(0))?;
    Ok(u64::try_from(value)?)
}

pub(super) fn configure(connection: &Connection) -> Result<()> {
    connection.pragma_update(None, "cache_size", -8192)?;
    connection.pragma_update(None, "journal_size_limit", (4 * MIB) as i64)?;
    let mode = pragma_u64(connection, "auto_vacuum")?;
    if mode == 0 {
        let pages = pragma_u64(connection, "page_count")?;
        let size = pragma_u64(connection, "page_size")?;
        if pages.saturating_mul(size) <= 16 * MIB {
            connection.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
            // Existing files need their pointer-map pages built. Do not rebuild
            // an arbitrarily large legacy database during gateway startup.
            if pages != 0 {
                connection.execute_batch("VACUUM")?;
            }
        }
    }
    Ok(())
}

fn file_size(path: &Path) -> Result<u64> {
    match std::fs::metadata(path) {
        Ok(value) => Ok(value.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn usage(
    connection: &Connection,
    path: Option<&Path>,
    limits: Limits,
) -> Result<StorageUsage> {
    let pages = pragma_u64(connection, "page_count")?;
    let free = pragma_u64(connection, "freelist_count")?;
    let size = pragma_u64(connection, "page_size")?;
    let mode = pragma_u64(connection, "auto_vacuum")?;
    let live_bytes = pages.saturating_sub(free).saturating_mul(size);
    let reusable_bytes = free.saturating_mul(size);
    let (database_bytes, wal_bytes) = if let Some(path) = path {
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        (file_size(path)?, file_size(Path::new(&wal))?)
    } else {
        (pages.saturating_mul(size), 0)
    };
    let disk_bytes = database_bytes.saturating_add(wal_bytes);
    Ok(StorageUsage {
        target_bytes: limits.target,
        pressure_bytes: limits.pressure,
        trim_to_bytes: limits.trim_to,
        database_bytes,
        wal_bytes,
        disk_bytes,
        live_bytes,
        reusable_bytes,
        pressure: live_bytes >= limits.pressure
            || disk_bytes >= limits.target
            || wal_bytes > limits.wal,
        target_exceeded: disk_bytes > limits.target,
        incremental_vacuum: mode == 2,
        maintenance_required: mode != 2 && reusable_bytes != 0,
    })
}

/// Gate new management history, including writes inside an existing transaction.
/// Accepted-operation completions and critical gateway state do not use this gate.
pub(crate) fn ensure_optional_history_capacity(connection: &Connection) -> Result<()> {
    ensure_optional_history_capacity_with_limits(connection, Limits::default())
}

fn ensure_optional_history_capacity_with_limits(
    connection: &Connection,
    limits: Limits,
) -> Result<()> {
    let path = connection
        .path()
        .filter(|path| !path.is_empty())
        .map(Path::new);
    let current = usage(connection, path, limits)?;
    // Leave transaction headroom. A pinned reader may prevent checkpointing even
    // when logical history remains below its own quota; stop adding optional work.
    let reserve = limits.target.min(MIB);
    ensure!(
        current.live_bytes.saturating_add(reserve) <= limits.target
            && current.disk_bytes.saturating_add(reserve) <= limits.target
            && current.wal_bytes <= limits.wal,
        "storage_pressure: new optional history deferred (live={} disk={} wal={} target={}); accepted operations and gateway state remain available",
        current.live_bytes,
        current.disk_bytes,
        current.wal_bytes,
        limits.target
    );
    Ok(())
}

pub(super) fn maintain(
    connection: &mut Connection,
    path: Option<&Path>,
    limits: Limits,
    now: i64,
) -> Result<StorageMaintenance> {
    maintain_to(connection, path, limits, now, None)
}

fn maintain_to(
    connection: &mut Connection,
    path: Option<&Path>,
    limits: Limits,
    now: i64,
    admission_target: Option<u64>,
) -> Result<StorageMaintenance> {
    ensure!(
        connection.is_autocommit(),
        "storage maintenance requires a completed transaction"
    );
    let before = usage(connection, path, limits)?;
    let mut removed = crate::api::persistence::prune_for_capacity(connection, now, false)?;
    if before.live_bytes >= limits.pressure || admission_target.is_some() {
        // Finite work per call; a backlog drains over subsequent writes/ticks.
        for _ in 0..8 {
            let audit = crate::api::persistence::prune_for_capacity(connection, now, true)?;
            let traffic = crate::traffic::prune_for_capacity(connection, 4096)?;
            removed += audit + traffic;
            if usage(connection, path, limits)?.live_bytes
                <= admission_target.unwrap_or(limits.trim_to)
                || audit + traffic == 0
            {
                break;
            }
        }
    }
    let reclaimable = usage(connection, path, limits)?;
    if reclaimable.incremental_vacuum && reclaimable.reusable_bytes != 0 {
        // This PRAGMA yields a row per reclaimed page. execute_batch only
        // steps it once, which would silently reclaim just one page per pass.
        let mut statement =
            connection.prepare(&format!("PRAGMA incremental_vacuum({VACUUM_PAGES})"))?;
        let mut rows = statement.query([])?;
        while rows.next()?.is_some() {}
    }
    let (busy, log, checkpointed): (i64, i64, i64) =
        connection.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    let mut checkpoint_busy = busy != 0 || log > checkpointed;
    if !checkpoint_busy && usage(connection, path, limits)?.wal_bytes > limits.wal {
        // A report can race with checkpointing. Never wait for a reader while
        // holding the DHCP writer; report pressure and retry on the next tick.
        connection.busy_timeout(Duration::ZERO)?;
        let result = connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            row.get::<_, i64>(0)
        });
        connection.busy_timeout(Duration::from_secs(5))?;
        checkpoint_busy = result? != 0;
    }
    let after = usage(connection, path, limits)?;
    Ok(StorageMaintenance {
        before,
        after,
        history_rows_removed: removed,
        checkpoint_busy,
    })
}

pub(super) fn admit_history(
    connection: &mut Connection,
    path: Option<&Path>,
    limits: Limits,
    now: i64,
    reserve: u64,
) -> Result<()> {
    ensure!(
        reserve <= limits.target,
        "storage_pressure: traffic batch exceeds the database budget"
    );
    let current = usage(connection, path, limits)?;
    let projected_pressure = current.live_bytes.saturating_add(reserve) > limits.pressure;
    if current.pressure || projected_pressure {
        let target = projected_pressure.then_some(limits.trim_to.min(limits.target - reserve));
        maintain_to(connection, path, limits, now, target)?;
    }
    let current = usage(connection, path, limits)?;
    ensure!(
        reserve <= limits.target
            && current.live_bytes.saturating_add(reserve) <= limits.target
            // Reusing a database page still appends a WAL frame. Reserve the
            // full write burst on disk until its later checkpoint completes.
            && current.disk_bytes.saturating_add(reserve) <= limits.target
            && current.wal_bytes <= limits.wal,
        "storage_pressure: optional traffic collection deferred (live={} disk={} target={} reserve={}); cumulative counters retained",
        current.live_bytes,
        current.disk_bytes,
        limits.target,
        reserve
    );
    Ok(())
}

#[cfg(test)]
#[path = "capacity_tests.rs"]
mod tests;
