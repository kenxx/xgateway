use super::*;
use anyhow::{Context, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

// Bound cleanup work per sample, including upgrades from longer retention.
const PRUNE_ROWS: i64 = 4096;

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
        proxy_lost_upload TEXT NOT NULL, proxy_lost_download TEXT NOT NULL);",
    )?;
    Ok(())
}

fn difference(
    tx: &Transaction<'_>,
    epoch: &str,
    source: &str,
    upload: u64,
    download: u64,
    at: i64,
) -> Result<(u64, u64)> {
    let previous = tx
        .query_row(
            "SELECT upload,download FROM traffic_checkpoints WHERE epoch=?1 AND source=?2",
            params![epoch, source],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
        .map(|(u, d)| Ok::<_, anyhow::Error>((u.parse::<u64>()?, d.parse::<u64>()?)))
        .transpose()?;
    let delta = previous.map_or((upload, download), |(u, d)| {
        (upload.wrapping_sub(u), download.wrapping_sub(d))
    });
    tx.execute("INSERT INTO traffic_checkpoints VALUES (?1,?2,?3,?4,?5)
        ON CONFLICT(epoch,source) DO UPDATE SET upload=excluded.upload,download=excluded.download,captured_at=excluded.captured_at",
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
    let (read, write) = if let Some((_, hourly)) = bucket {
        let table = if hourly {
            "traffic_hours"
        } else {
            "traffic_minutes"
        };
        (format!("SELECT upload,download FROM {table} WHERE client_id=?1 AND node=?2 AND user_id=?3 AND minute=?4"),
         format!("INSERT INTO {table}(client_id,node,user_id,minute,upload,download) VALUES (?1,?2,?3,?4,?5,?6)
          ON CONFLICT(minute,client_id,node,user_id) DO UPDATE SET upload=excluded.upload,download=excluded.download"))
    } else {
        ("SELECT upload,download FROM traffic_totals WHERE client_id=?1 AND node=?2 AND user_id=?3 AND ?4 IS NULL".to_owned(),
         "INSERT INTO traffic_totals(client_id,node,user_id,upload,download) SELECT ?1,?2,?3,?5,?6 WHERE ?4 IS NULL
          ON CONFLICT(client_id,node,user_id) DO UPDATE SET upload=excluded.upload,download=excluded.download".to_owned())
    };
    let previous = tx
        .query_row(&read, params![client, node, user, minute], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .optional()?;
    let (old_up, old_down) = if let Some((u, d)) = previous {
        (u.parse::<u128>()?, d.parse::<u128>()?)
    } else {
        (0, 0)
    };
    tx.execute(
        &write,
        params![
            client,
            node,
            user,
            minute,
            (old_up + u128::from(up)).to_string(),
            (old_down + u128::from(down)).to_string()
        ],
    )?;
    Ok(())
}

pub(super) fn record(connection: &mut Connection, batch: Batch) -> Result<()> {
    ensure!(
        !batch.epoch.is_empty() && batch.at >= 0,
        "invalid traffic sample epoch/time"
    );
    let tx = connection.transaction()?;
    let minute = batch.at - batch.at % 60;
    for reading in batch.readings {
        let ip = reading
            .ip
            .parse::<std::net::Ipv4Addr>()
            .context("invalid traffic client address")?
            .to_string();
        crate::store::validate_lan_id(&reading.lan)?;
        ensure!(
            reading.node.as_ref().is_none_or(|n| !n.is_empty()),
            "empty proxy node"
        );
        let id = client_id(&reading.lan, &ip);
        let user = reading.user_id.as_deref().unwrap_or("");
        let (up, down) = difference(
            &tx,
            &batch.epoch,
            &reading.source,
            reading.upload,
            reading.download,
            batch.at,
        )?;
        if up == 0 && down == 0 {
            continue;
        }
        tx.execute(
            "INSERT INTO traffic_clients VALUES (?1,?2,?3,?4,?5,?6,?6)
            ON CONFLICT(client_id) DO UPDATE SET mac=COALESCE(excluded.mac,traffic_clients.mac),
            user_id=excluded.user_id,last_seen=MAX(traffic_clients.last_seen,excluded.last_seen)",
            params![id, reading.lan, ip, reading.mac, reading.user_id, batch.at],
        )?;
        let node = reading.node.as_deref().unwrap_or("");
        add(&tx, &id, node, user, Some((minute, false)), up, down)?;
        add(
            &tx,
            &id,
            node,
            user,
            Some((minute - minute % 3600, true)),
            up,
            down,
        )?;
        add(&tx, &id, node, user, None, up, down)?;
    }
    let l3 = difference(
        &tx,
        &batch.epoch,
        "overflow:l3",
        batch.l3_lost.0,
        batch.l3_lost.1,
        batch.at,
    )?;
    let proxy = difference(
        &tx,
        &batch.epoch,
        "overflow:proxy",
        batch.proxy_lost.0,
        batch.proxy_lost.1,
        batch.at,
    )?;
    let previous:Option<(String,String,String,String)>=tx.query_row(
        "SELECT l3_lost_upload,l3_lost_download,proxy_lost_upload,proxy_lost_download FROM traffic_health WHERE singleton=1",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    let previous = previous.unwrap_or_else(|| ("0".into(), "0".into(), "0".into(), "0".into()));
    tx.execute("INSERT INTO traffic_health VALUES(1,?1,?2,?3,?4,?5,?6)
        ON CONFLICT(singleton) DO UPDATE SET collected_at=excluded.collected_at,attachments_complete=excluded.attachments_complete,
        l3_lost_upload=excluded.l3_lost_upload,l3_lost_download=excluded.l3_lost_download,
        proxy_lost_upload=excluded.proxy_lost_upload,proxy_lost_download=excluded.proxy_lost_download",
        params![batch.at,batch.attachments_complete,
            (previous.0.parse::<u128>()?+u128::from(l3.0)).to_string(),(previous.1.parse::<u128>()?+u128::from(l3.1)).to_string(),
            (previous.2.parse::<u128>()?+u128::from(proxy.0)).to_string(),(previous.3.parse::<u128>()?+u128::from(proxy.1)).to_string()])?;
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
    tx.execute(
        "DELETE FROM traffic_checkpoints WHERE rowid IN
         (SELECT rowid FROM traffic_checkpoints WHERE captured_at < ?1 ORDER BY captured_at LIMIT ?2)",
        [batch.at - RETENTION_SECONDS, PRUNE_ROWS],
    )?;
    tx.commit()?;
    Ok(())
}
