//! Bounded destination history. These L3 bytes are a breakdown, never added to client totals.
use super::*;
use anyhow::ensure;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

mod coverage;

type Key = (i64, String, String, String, String);

#[derive(Default)]
pub(super) struct Pending {
    deltas: BTreeMap<Key, (u128, u128)>,
    lost: (u128, u128),
    started_at: Option<i64>,
    coverage: coverage::Pending,
}

pub(super) fn schema(tx: &Transaction<'_>) -> Result<()> {
    for table in ["traffic_destination_minutes", "traffic_destination_hours"] {
        tx.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {table} (
            minute INTEGER NOT NULL, lan TEXT NOT NULL, ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL, domain TEXT NOT NULL,
            upload TEXT NOT NULL, download TEXT NOT NULL,
            PRIMARY KEY(minute,lan,ip,destination_ip,domain));"
        ))?;
    }
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS traffic_destination_health (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), started_at INTEGER NOT NULL,
        lost_upload TEXT NOT NULL, lost_download TEXT NOT NULL);",
    )?;
    coverage::schema(tx)?;
    Ok(())
}

pub(super) fn validate(batch: &Batch) -> Result<()> {
    ensure!(
        batch.destinations.len() <= 16_384,
        "destination reading capacity exceeded"
    );
    for r in &batch.destinations {
        r.ip.parse::<std::net::Ipv4Addr>()?;
        r.destination_ip.parse::<std::net::Ipv4Addr>()?;
        if let Some(lan) = &r.lan {
            crate::store::validate_lan_id(lan)?;
        }
        ensure!(
            r.lan.as_ref().is_none_or(|lan| lan.len() <= 256)
                && r.source.len() <= 256
                && r.domain.as_ref().is_none_or(|d| !d.is_empty()
                    && d.len() <= 253
                    && !d.chars().any(char::is_control)),
            "invalid destination identity"
        );
        ensure!(
            batch
                .active_sources
                .as_ref()
                .is_none_or(|s| s.contains(&r.source)),
            "destination reading missing from source snapshot"
        );
    }
    Ok(())
}

pub(super) fn record(tx: &Transaction<'_>, batch: &Batch, limit: i64) -> Result<()> {
    if batch.destination_lost.is_none() && batch.destinations.is_empty() {
        return Ok(());
    }
    let destination_lost = batch.destination_lost.unwrap_or_default();
    let sources = std::iter::once("overflow:destination")
        .chain(batch.destinations.iter().map(|r| r.source.as_str()));
    let existing: i64 =
        tx.query_row("SELECT COUNT(*) FROM traffic_checkpoints", [], |r| r.get(0))?;
    let mut added = 0;
    for source in sources {
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM traffic_checkpoints WHERE epoch=?1 AND source=?2)",
            params![batch.epoch, source],
            |r| r.get(0),
        )?;
        added += i64::from(!exists);
    }
    ensure!(
        existing + added <= limit,
        "destination checkpoint capacity exhausted"
    );
    let lost = persistence::difference(
        tx,
        &batch.epoch,
        "overflow:destination",
        destination_lost.0,
        destination_lost.1,
        batch.at,
    )?;
    let mut lost = (u128::from(lost.0), u128::from(lost.1));
    for r in &batch.destinations {
        let (up, down) =
            persistence::difference(tx, &batch.epoch, &r.source, r.upload, r.download, batch.at)?;
        let Some(lan) = &r.lan else {
            lost.0 += u128::from(up);
            lost.1 += u128::from(down);
            continue;
        };
        if up == 0 && down == 0 {
            continue;
        }
        for (table, interval) in [
            ("traffic_destination_minutes", 60),
            ("traffic_destination_hours", 3600),
        ] {
            let at = batch.at - batch.at % interval;
            let domain = r.domain.as_deref().unwrap_or("");
            let old: Option<(String, String)> = tx
                .prepare_cached(&format!(
                    "SELECT upload,download FROM {table}
                WHERE minute=?1 AND lan=?2 AND ip=?3 AND destination_ip=?4 AND domain=?5"
                ))?
                .query_row(params![at, lan, r.ip, r.destination_ip, domain], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .optional()?;
            let (old_up, old_down) = old.unwrap_or_else(|| ("0".into(), "0".into()));
            tx.prepare_cached(&format!("INSERT INTO {table} VALUES(?1,?2,?3,?4,?5,?6,?7)
                ON CONFLICT(minute,lan,ip,destination_ip,domain) DO UPDATE SET upload=excluded.upload,download=excluded.download"))?
                .execute(params![at,lan,r.ip,r.destination_ip,domain,
                    (old_up.parse::<u128>()? + u128::from(up)).to_string(), (old_down.parse::<u128>()? + u128::from(down)).to_string()])?;
        }
    }
    let previous: Option<(String, String)> = tx
        .query_row(
            "SELECT lost_upload,lost_download FROM traffic_destination_health WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (up, down) = previous.unwrap_or_else(|| ("0".into(), "0".into()));
    tx.execute("INSERT INTO traffic_destination_health VALUES(1,?1,?2,?3)
        ON CONFLICT(singleton) DO UPDATE SET lost_upload=excluded.lost_upload,lost_download=excluded.lost_download",
        params![batch.at, (up.parse::<u128>()? + lost.0).to_string(), (down.parse::<u128>()? + lost.1).to_string()])?;
    coverage::record(tx, batch, lost == (0, 0))?;

    Ok(())
}

pub(super) fn prepare(connection: &Connection, batches: &[Batch]) -> Result<Pending> {
    let mut pending = Pending::default();
    let Some(first) = batches.first() else {
        return Ok(pending);
    };

    let mut checkpoints = BTreeMap::new();
    let mut previous = coverage::latest(connection)?;
    for batch in batches {
        if batch.destination_lost.is_none() && batch.destinations.is_empty() {
            continue;
        }
        pending.started_at.get_or_insert(batch.at);
        let mut lossless = true;
        let destination_lost = batch.destination_lost.unwrap_or_default();
        for (source, up, down, reading) in std::iter::once((
            "overflow:destination",
            destination_lost.0,
            destination_lost.1,
            None,
        ))
        .chain(
            batch
                .destinations
                .iter()
                .map(|r| (r.source.as_str(), r.upload, r.download, Some(r))),
        ) {
            if !checkpoints.contains_key(source) {
                let old: Option<(String,String)> = connection.prepare_cached("SELECT upload,download FROM traffic_checkpoints WHERE epoch=?1 AND source=?2")?
                    .query_row(params![first.epoch,source], |r| Ok((r.get(0)?,r.get(1)?))).optional()?;
                checkpoints.insert(
                    source.to_owned(),
                    old.map(|(u, d)| {
                        Ok::<_, anyhow::Error>((u.parse::<u64>()?, d.parse::<u64>()?))
                    })
                    .transpose()?
                    .unwrap_or_default(),
                );
            }
            let old = checkpoints.insert(source.to_owned(), (up, down)).unwrap();
            let delta = (
                u128::from(up.wrapping_sub(old.0)),
                u128::from(down.wrapping_sub(old.1)),
            );
            if let Some(r) = reading
                && let Some(lan) = &r.lan
            {
                let key = (
                    batch.at - batch.at % 60,
                    lan.clone(),
                    r.ip.clone(),
                    r.destination_ip.clone(),
                    r.domain.clone().unwrap_or_default(),
                );
                let value = pending.deltas.entry(key).or_default();
                value.0 += delta.0;
                value.1 += delta.1;
            } else {
                pending.lost.0 += delta.0;
                pending.lost.1 += delta.1;
                lossless &= delta == (0, 0);
            }
        }
        pending.coverage.observe(&mut previous, batch, lossless);
    }
    Ok(pending)
}

pub(super) fn read(connection: &Connection, q: &TrafficQuery, pending: &Pending) -> Result<Value> {
    let mut rows = BTreeMap::<(String, String, String, String), (u128, u128)>::new();
    let mut add = |minute: i64,
                   lan: String,
                   ip: String,
                   target: String,
                   domain: String,
                   up: u128,
                   down: u128| {
        if minute < q.from
            || minute >= q.to
            || q.lan.as_ref().is_some_and(|v| v != &lan)
            || q.ip.as_ref().is_some_and(|v| v != &ip)
            || q.client
                .as_ref()
                .is_some_and(|v| *v != client_id(&lan, &ip))
            || q.node.is_some()
            || q.user.is_some()
            || q.destination_ip.as_ref().is_some_and(|v| v != &target)
            || q.domain.as_ref().is_some_and(|v| v != &domain)
        {
            return;
        }
        let entry = rows.entry((lan, ip, target, domain)).or_default();
        entry.0 += up;
        entry.1 += down;
    };
    let source = if q.interval >= 3600 {
        "(SELECT * FROM traffic_destination_hours WHERE minute>=?3 AND minute<?4
        UNION ALL SELECT * FROM traffic_destination_minutes WHERE minute<?3 OR minute>=?4)"
    } else {
        "traffic_destination_minutes"
    };
    let mut statement = connection.prepare(&format!(
        "SELECT minute,lan,ip,destination_ip,domain,upload,download FROM {source}
        WHERE minute>=?1 AND minute<?2 AND ?3 IS NOT NULL AND ?4 IS NOT NULL"
    ))?;
    let mut stored = statement.query(params![
        q.from,
        q.to,
        (q.from + 3599) / 3600 * 3600,
        q.to / 3600 * 3600
    ])?;
    while let Some(r) = stored.next()? {
        add(
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get::<_, String>(5)?.parse()?,
            r.get::<_, String>(6)?.parse()?,
        );
    }
    for ((at, lan, ip, target, domain), &(up, down)) in &pending.deltas {
        add(
            *at,
            lan.clone(),
            ip.clone(),
            target.clone(),
            domain.clone(),
            up,
            down,
        );
    }
    let mut total = (0u128, 0u128);
    let mut rows = rows.into_iter().filter(|(_,v)| *v != (0,0)).map(|((lan,ip,target,domain),(up,down))| {
        total.0 += up; total.1 += down;
        (up+down,json!({"client_id":client_id(&lan,&ip),"lan_id":lan,"ip":ip,"destination_ip":target,
            "domain":(!domain.is_empty()).then_some(&domain),"domain_source":(!domain.is_empty()).then_some("dns_mapping_observed_at_collection"),
            "upload_bytes":up.to_string(),"download_bytes":down.to_string(),"total_bytes":(up+down).to_string()}))
    }).collect::<Vec<_>>();
    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.to_string().cmp(&b.1.to_string()))
    });
    let count = rows.len();
    let health: Option<(i64,String,String)> = connection.query_row("SELECT started_at,lost_upload,lost_download FROM traffic_destination_health WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let (started, up, down) = health.map_or(
        (pending.started_at, "0".into(), "0".into()),
        |(at, up, down)| (Some(at), up, down),
    );
    let lost = (
        up.parse::<u128>()? + pending.lost.0,
        down.parse::<u128>()? + pending.lost.1,
    );
    let complete = pending.coverage.covers(connection, q.from, q.to)?;
    Ok(
        json!({"items":rows.into_iter().take(q.top).map(|(_,v)|v).collect::<Vec<_>>(),"count":count,"truncated":count>q.top,
        "upload_bytes":total.0.to_string(),"download_bytes":total.1.to_string(),"total_bytes":(total.0+total.1).to_string(),
        "started_at":started,"unattributed_upload_bytes":lost.0.to_string(),"unattributed_download_bytes":lost.1.to_string(),
        "available":q.node.is_none() && q.user.is_none(),"complete":complete}),
    )
}

pub(super) use coverage::prune as prune_coverage;
