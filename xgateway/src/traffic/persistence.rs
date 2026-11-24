use super::*;
use anyhow::{Context, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

// Bound cleanup work per sample, including upgrades from longer retention.
const PRUNE_ROWS: i64 = 4096;

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub minutes: i64,
    pub hours: i64,
    pub clients: i64,
    pub totals: i64,
    pub checkpoints: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            minutes: 120_000,
            hours: 50_000,
            clients: 16_384,
            totals: 65_536,
            // Complete snapshots contain at most 16K each of client L3,
            // destination L3 and proxy sources. Leave room for fixture/legacy callers without a snapshot.
            checkpoints: 65_538,
        }
    }
}

pub(crate) fn schema(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS traffic_clients (
        client_id TEXT PRIMARY KEY, lan TEXT NOT NULL, ip TEXT NOT NULL, mac TEXT,
        user_id TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
        UNIQUE(lan,ip));
      CREATE TABLE IF NOT EXISTS traffic_checkpoints (
        epoch TEXT NOT NULL, source TEXT NOT NULL, upload TEXT NOT NULL,
        download TEXT NOT NULL, captured_at INTEGER NOT NULL, PRIMARY KEY(epoch,source));
      CREATE INDEX IF NOT EXISTS traffic_checkpoint_time ON traffic_checkpoints(captured_at);
      CREATE TABLE IF NOT EXISTS traffic_totals (
        client_id TEXT NOT NULL REFERENCES traffic_clients(client_id),
        node TEXT NOT NULL, user_id TEXT NOT NULL,
        upload TEXT NOT NULL, download TEXT NOT NULL,
        PRIMARY KEY(client_id,node,user_id));
      CREATE TABLE IF NOT EXISTS traffic_minutes (
        minute INTEGER NOT NULL, client_id TEXT NOT NULL REFERENCES traffic_clients(client_id),
        node TEXT NOT NULL, user_id TEXT NOT NULL,
        upload TEXT NOT NULL, download TEXT NOT NULL,
        PRIMARY KEY(minute,client_id,node,user_id));
      CREATE INDEX IF NOT EXISTS traffic_client_minutes ON traffic_minutes(client_id,minute);
      CREATE INDEX IF NOT EXISTS traffic_node_minutes ON traffic_minutes(node,minute);
      CREATE TABLE IF NOT EXISTS traffic_hours (
        minute INTEGER NOT NULL, client_id TEXT NOT NULL REFERENCES traffic_clients(client_id),
        node TEXT NOT NULL, user_id TEXT NOT NULL, upload TEXT NOT NULL, download TEXT NOT NULL,
        PRIMARY KEY(minute,client_id,node,user_id));
      CREATE INDEX IF NOT EXISTS traffic_client_hours ON traffic_hours(client_id,minute);
      CREATE TABLE IF NOT EXISTS traffic_health (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), collected_at INTEGER NOT NULL,
        attachments_complete INTEGER NOT NULL,
        l3_lost_upload TEXT NOT NULL, l3_lost_download TEXT NOT NULL,
        proxy_lost_upload TEXT NOT NULL, proxy_lost_download TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS traffic_capacity (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        minute_pruned_through INTEGER NOT NULL, hour_pruned_through INTEGER NOT NULL,
        attribution_limited INTEGER NOT NULL);
      INSERT OR IGNORE INTO traffic_capacity VALUES(1,-1,-1,0);",
    )?;
    destinations::schema(tx)?;
    Ok(())
}

pub(super) fn difference(
    tx: &Transaction<'_>,
    epoch: &str,
    source: &str,
    upload: u64,
    download: u64,
    at: i64,
) -> Result<(u64, u64)> {
    let previous = tx
        .prepare_cached(
            "SELECT upload,download FROM traffic_checkpoints WHERE epoch=?1 AND source=?2",
        )?
        .query_row(params![epoch, source], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .optional()?
        .map(|(u, d)| Ok::<_, anyhow::Error>((u.parse::<u64>()?, d.parse::<u64>()?)))
        .transpose()?;
    let delta = previous.map_or((upload, download), |(u, d)| {
        (upload.wrapping_sub(u), download.wrapping_sub(d))
    });
    tx.prepare_cached("INSERT INTO traffic_checkpoints VALUES (?1,?2,?3,?4,?5)
        ON CONFLICT(epoch,source) DO UPDATE SET upload=excluded.upload,download=excluded.download,captured_at=excluded.captured_at")?.execute(
        params![epoch,source,upload.to_string(),download.to_string(),at])?;
    Ok(delta)
}

fn add(
    tx: &Transaction<'_>,
    client: &str,
    node: &str,
    user: &str,
    bucket: Option<(i64, bool)>,
    up: u64,
    down: u64,
) -> Result<()> {
    let minute = bucket.map(|(at, _)| at);
    let (read, write) = match bucket {
        Some((_, false)) => (
            "SELECT upload,download FROM traffic_minutes WHERE client_id=?1 AND node=?2 AND user_id=?3 AND minute=?4",
            "INSERT INTO traffic_minutes(client_id,node,user_id,minute,upload,download) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(minute,client_id,node,user_id) DO UPDATE SET upload=excluded.upload,download=excluded.download"),
        Some((_, true)) => (
            "SELECT upload,download FROM traffic_hours WHERE client_id=?1 AND node=?2 AND user_id=?3 AND minute=?4",
            "INSERT INTO traffic_hours(client_id,node,user_id,minute,upload,download) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(minute,client_id,node,user_id) DO UPDATE SET upload=excluded.upload,download=excluded.download"),
        None => (
            "SELECT upload,download FROM traffic_totals WHERE client_id=?1 AND node=?2 AND user_id=?3 AND ?4 IS NULL",
            "INSERT INTO traffic_totals(client_id,node,user_id,upload,download) SELECT ?1,?2,?3,?5,?6 WHERE ?4 IS NULL
             ON CONFLICT(client_id,node,user_id) DO UPDATE SET upload=excluded.upload,download=excluded.download"),
    };
    let previous = tx
        .prepare_cached(read)?
        .query_row(params![client, node, user, minute], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .optional()?;
    let (old_up, old_down) = if let Some((u, d)) = previous {
        (u.parse::<u128>()?, d.parse::<u128>()?)
    } else {
        (0, 0)
    };
    tx.prepare_cached(write)?.execute(params![
        client,
        node,
        user,
        minute,
        (old_up + u128::from(up)).to_string(),
        (old_down + u128::from(down)).to_string()
    ])?;
    Ok(())
}

pub(super) fn record(connection: &mut Connection, batch: Batch) -> Result<()> {
    record_with_limits(connection, batch, Limits::default())
}

pub(super) fn record_with_limits(
    connection: &mut Connection,
    batch: Batch,
    limits: Limits,
) -> Result<()> {
    ensure!(
        !batch.epoch.is_empty() && batch.at >= 0,
        "invalid traffic sample epoch/time"
    );
    let tx = connection.transaction()?;
    let at = batch.at;
    let budget = PRUNE_ROWS.max((batch.readings.len() + batch.destinations.len()) as i64);
    record_sample(&tx, &batch, limits)?;
    prune_expired(&tx, at)?;
    enforce_limits(&tx, limits, budget)?;
    tx.commit()?;
    Ok(())
}

/// Replay samples in their original time buckets with a single durable commit.
pub(super) fn record_many(
    connection: &mut Connection,
    batches: &[Batch],
    maintain: bool,
) -> Result<()> {
    let tx = connection.transaction()?;
    let limits = Limits::default();
    for batch in batches {
        record_sample(&tx, batch, limits)?;
    }
    if maintain && let Some(last) = batches.last() {
        prune_expired(&tx, last.at)?;
    }
    let budget = PRUNE_ROWS.max(
        batches
            .iter()
            .map(|batch| (batch.readings.len() + batch.destinations.len()) as i64)
            .sum(),
    );
    enforce_limits(&tx, limits, budget)?;
    tx.commit()?;
    Ok(())
}

fn enforce_limits(tx: &Transaction<'_>, limits: Limits, budget: i64) -> Result<()> {
    enforce_history_limit(tx, "traffic_minutes", limits.minutes, budget)?;
    enforce_history_limit(tx, "traffic_hours", limits.hours, budget)?;
    enforce_history_limit(tx, "traffic_destination_minutes", limits.minutes, budget)?;
    enforce_history_limit(tx, "traffic_destination_hours", limits.hours, budget)?;
    Ok(())
}

fn record_sample(tx: &Transaction<'_>, batch: &Batch, limits: Limits) -> Result<()> {
    // A daemon epoch is never resumed after another daemon starts. Within the
    // current epoch only a complete capture can prove a source has retired.
    tx.execute(
        "DELETE FROM traffic_checkpoints WHERE epoch!=?1",
        [&batch.epoch],
    )?;
    if let Some(active) = &batch.active_sources {
        ensure!(
            active.len() as i64 + 2 + i64::from(batch.destination_lost.is_some())
                <= limits.checkpoints,
            "traffic source snapshot exceeds checkpoint capacity"
        );
        ensure!(
            batch
                .readings
                .iter()
                .all(|reading| active.contains(&reading.source)),
            "traffic reading missing from complete source snapshot"
        );
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS traffic_active_sources(source TEXT PRIMARY KEY);
             DELETE FROM traffic_active_sources;",
        )?;
        {
            let mut insert = tx.prepare_cached("INSERT INTO traffic_active_sources VALUES(?1)")?;
            for source in active {
                insert.execute([source])?;
            }
        }
        tx.execute(
            "DELETE FROM traffic_checkpoints WHERE epoch=?1
             AND source NOT IN ('overflow:l3','overflow:proxy','overflow:destination')
             AND source NOT IN (SELECT source FROM traffic_active_sources)",
            [&batch.epoch],
        )?;
    }
    let l3 = difference(
        tx,
        &batch.epoch,
        "overflow:l3",
        batch.l3_lost.0,
        batch.l3_lost.1,
        batch.at,
    )?;
    let proxy = difference(
        tx,
        &batch.epoch,
        "overflow:proxy",
        batch.proxy_lost.0,
        batch.proxy_lost.1,
        batch.at,
    )?;
    let mut clients = count(tx, "traffic_clients")?;
    let mut totals = count(tx, "traffic_totals")?;
    let mut checkpoint_count = count(tx, "traffic_checkpoints")?;
    let mut capacity_lost = Totals::default();
    let minute = batch.at - batch.at % 60;
    for reading in &batch.readings {
        let ip = reading
            .ip
            .parse::<std::net::Ipv4Addr>()
            .context("invalid traffic client address")?
            .to_string();
        crate::store::validate_lan_id(&reading.lan)?;
        ensure!(
            reading.lan.len() <= 256
                && reading.source.len() <= 256
                && reading
                    .node
                    .as_ref()
                    .is_none_or(|n| !n.is_empty() && n.len() <= 256)
                && reading
                    .user_id
                    .as_ref()
                    .is_none_or(|user| user.len() <= 256),
            "invalid or oversized traffic identity"
        );
        let id = client_id(&reading.lan, &ip);
        let user = reading.user_id.as_deref().unwrap_or("");
        let checkpoint_exists: bool = tx
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM traffic_checkpoints WHERE epoch=?1 AND source=?2)",
            )?
            .query_row(params![batch.epoch, reading.source], |row| row.get(0))?;
        if !checkpoint_exists {
            // Never evict a live cumulative checkpoint: doing so would count
            // its lifetime bytes again. Optional collection fails explicitly
            // instead, retaining counters for a later successful retry.
            ensure!(
                checkpoint_count < limits.checkpoints,
                "traffic checkpoint capacity exhausted"
            );
            checkpoint_count += 1;
        }
        let (up, down) = difference(
            tx,
            &batch.epoch,
            &reading.source,
            reading.upload,
            reading.download,
            batch.at,
        )?;
        if up == 0 && down == 0 {
            continue;
        }
        let node = reading.node.as_deref().unwrap_or("");
        let client_exists: bool = tx
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM traffic_clients WHERE client_id=?1)")?
            .query_row([&id], |row| row.get(0))?;
        let total_exists: bool = tx.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM traffic_totals WHERE client_id=?1 AND node=?2 AND user_id=?3)")?.query_row(
            params![id, node, user], |row| row.get(0),
        )?;
        if (!client_exists && clients >= limits.clients)
            || (!total_exists && totals >= limits.totals)
        {
            // Preserve admitted lifetime identities forever. New dimensions
            // beyond the budget retain their bytes in explicit unattributed
            // counters; their source checkpoint still makes retries idempotent.
            if node.is_empty() {
                capacity_lost.upload += u128::from(up);
                capacity_lost.download += u128::from(down);
            } else {
                capacity_lost.proxy_upload += u128::from(up);
                capacity_lost.proxy_download += u128::from(down);
            }
            tx.execute(
                "UPDATE traffic_capacity SET attribution_limited=1 WHERE singleton=1",
                [],
            )?;
            continue;
        }
        clients += i64::from(!client_exists);
        totals += i64::from(!total_exists);
        tx.prepare_cached(
            "INSERT INTO traffic_clients VALUES (?1,?2,?3,?4,?5,?6,?6)
            ON CONFLICT(client_id) DO UPDATE SET mac=COALESCE(excluded.mac,traffic_clients.mac),
            user_id=excluded.user_id,last_seen=MAX(traffic_clients.last_seen,excluded.last_seen)",
        )?
        .execute(params![
            id,
            reading.lan,
            ip,
            reading.mac,
            reading.user_id,
            batch.at
        ])?;
        add(tx, &id, node, user, Some((minute, false)), up, down)?;
        add(
            tx,
            &id,
            node,
            user,
            Some((minute - minute % 3600, true)),
            up,
            down,
        )?;
        add(tx, &id, node, user, None, up, down)?;
    }
    destinations::record(tx, batch, limits.checkpoints)?;
    let previous:Option<(String,String,String,String)>=tx.query_row(
        "SELECT l3_lost_upload,l3_lost_download,proxy_lost_upload,proxy_lost_download FROM traffic_health WHERE singleton=1",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    let previous = previous.unwrap_or_else(|| ("0".into(), "0".into(), "0".into(), "0".into()));
    tx.execute("INSERT INTO traffic_health VALUES(1,?1,?2,?3,?4,?5,?6)
        ON CONFLICT(singleton) DO UPDATE SET collected_at=excluded.collected_at,attachments_complete=excluded.attachments_complete,
        l3_lost_upload=excluded.l3_lost_upload,l3_lost_download=excluded.l3_lost_download,
        proxy_lost_upload=excluded.proxy_lost_upload,proxy_lost_download=excluded.proxy_lost_download",
        params![batch.at,batch.attachments_complete,
            (previous.0.parse::<u128>()?+u128::from(l3.0)+capacity_lost.upload).to_string(),(previous.1.parse::<u128>()?+u128::from(l3.1)+capacity_lost.download).to_string(),
            (previous.2.parse::<u128>()?+u128::from(proxy.0)+capacity_lost.proxy_upload).to_string(),(previous.3.parse::<u128>()?+u128::from(proxy.1)+capacity_lost.proxy_download).to_string()])?;
    Ok(())
}

pub(super) fn prune_expired(tx: &Transaction<'_>, at: i64) -> Result<()> {
    let minute = at - at % 60;
    // Keep minutes for 48 hours and hours for 31 days independently of queries.
    // A backlog drains in bounded batches; lifetime counters are never pruned.
    tx.execute(
        "DELETE FROM traffic_minutes WHERE rowid IN
         (SELECT rowid FROM traffic_minutes WHERE minute < ?1 ORDER BY minute LIMIT ?2)",
        [minute - MINUTE_RETENTION_SECONDS, PRUNE_ROWS],
    )?;
    tx.execute(
        "DELETE FROM traffic_hours WHERE rowid IN
         (SELECT rowid FROM traffic_hours WHERE minute < ?1 ORDER BY minute LIMIT ?2)",
        [minute - minute % 3600 - RETENTION_SECONDS, PRUNE_ROWS],
    )?;
    for (table, cutoff) in [
        (
            "traffic_destination_minutes",
            minute - MINUTE_RETENTION_SECONDS,
        ),
        (
            "traffic_destination_hours",
            minute - minute % 3600 - RETENTION_SECONDS,
        ),
    ] {
        tx.execute(
            &format!(
                "DELETE FROM {table} WHERE rowid IN
            (SELECT rowid FROM {table} WHERE minute < ?1 ORDER BY minute LIMIT ?2)"
            ),
            [cutoff, PRUNE_ROWS],
        )?;
    }
    destinations::prune_coverage(tx, minute - minute % 3600 - RETENTION_SECONDS)?;
    Ok(())
}

fn count(connection: &Connection, table: &str) -> Result<i64> {
    Ok(
        connection.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })?,
    )
}

fn enforce_history_limit(
    connection: &Connection,
    table: &str,
    limit: i64,
    budget: i64,
) -> Result<()> {
    let excess = count(connection, table)?.saturating_sub(limit).max(0);
    if excess > 0 {
        prune_oldest(connection, table, excess.min(budget))?;
    }
    Ok(())
}

fn prune_oldest(connection: &Connection, table: &str, rows: i64) -> Result<usize> {
    let cutoff: Option<i64> = connection.query_row(
        &format!("SELECT MAX(minute) FROM (SELECT minute FROM {table} ORDER BY minute LIMIT ?1)"),
        [rows],
        |row| row.get(0),
    )?;
    let Some(cutoff) = cutoff else { return Ok(0) };
    let removed = connection.execute(
        &format!("DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} ORDER BY minute LIMIT ?1)"),
        [rows],
    )?;
    let field = if table.ends_with("minutes") {
        "minute_pruned_through"
    } else {
        "hour_pruned_through"
    };
    connection.execute(
        &format!("UPDATE traffic_capacity SET {field}=MAX({field},?1) WHERE singleton=1"),
        [cutoff],
    )?;
    Ok(removed)
}

/// Optional history is sacrificed before lifetime or essential gateway state.
/// The caller bounds both the number of passes and each transaction's work.
pub(crate) fn prune_for_capacity(connection: &mut Connection, max_rows: usize) -> Result<usize> {
    if !connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='traffic_capacity')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(0);
    }
    let tx = connection.transaction()?;
    let max_rows = i64::try_from(max_rows)?;
    let mut removed = 0;
    // High-cardinality destination detail yields to the existing client history.
    for table in [
        "traffic_destination_minutes",
        "traffic_destination_hours",
        "traffic_minutes",
        "traffic_hours",
    ] {
        if (removed as i64) < max_rows {
            removed += prune_oldest(&tx, table, max_rows - removed as i64)?;
        }
    }
    tx.commit()?;
    Ok(removed)
}
