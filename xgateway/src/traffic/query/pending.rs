//! Overlay uncommitted cumulative samples without using the database writer.
use super::*;

pub(super) fn apply(
    connection: &Connection,
    q: &TrafficQuery,
    output: &mut Aggregation,
    status: &mut Value,
    batches: &[Batch],
    history: bool,
    now: i64,
) -> Result<()> {
    let Some(first) = batches.first() else {
        return Ok(());
    };
    let limits = persistence::Limits::default();
    let mut checkpoints = BTreeMap::<String, (u64, u64)>::new();
    // Only fetch identities used by this small pending window, not every
    // checkpoint or history row in the database.
    let sources = batches
        .iter()
        .flat_map(|batch| batch.readings.iter().map(|r| r.source.as_str()))
        .chain(["overflow:l3", "overflow:proxy"])
        .collect::<BTreeSet<_>>();
    let mut statement = connection.prepare_cached(
        "SELECT upload,download FROM traffic_checkpoints WHERE epoch=?1 AND source=?2",
    )?;
    for source in sources {
        if let Some((up, down)) = statement
            .query_row(params![first.epoch, source], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .optional()?
        {
            checkpoints.insert(source.to_owned(), (up.parse()?, down.parse()?));
        }
    }
    let mut clients: i64 =
        connection.query_row("SELECT COUNT(*) FROM traffic_clients", [], |r| r.get(0))?;
    let mut totals: i64 =
        connection.query_row("SELECT COUNT(*) FROM traffic_totals", [], |r| r.get(0))?;
    let mut admitted_clients = BTreeSet::new();
    let mut admitted_totals = BTreeSet::new();
    let mut metadata = BTreeMap::<String, Value>::new();
    for batch in batches {
        if let Some(active) = &batch.active_sources {
            checkpoints.retain(|source, _| {
                (source == "overflow:l3" || source == "overflow:proxy") || active.contains(source)
            });
        }
        for (source, value, fields) in [
            (
                "overflow:l3",
                batch.l3_lost,
                [
                    "l3_unattributed_upload_bytes",
                    "l3_unattributed_download_bytes",
                ],
            ),
            (
                "overflow:proxy",
                batch.proxy_lost,
                [
                    "proxy_unattributed_upload_bytes",
                    "proxy_unattributed_download_bytes",
                ],
            ),
        ] {
            let delta = difference(&mut checkpoints, source, value);
            add_lost(status, fields, delta)?;
        }
        for reading in &batch.readings {
            let (up, down) = difference(
                &mut checkpoints,
                &reading.source,
                (reading.upload, reading.download),
            );
            if up == 0 && down == 0 {
                continue;
            }
            let ip = reading.ip.parse::<std::net::Ipv4Addr>()?.to_string();
            let id = client_id(&reading.lan, &ip);
            let node = reading.node.as_deref().unwrap_or("");
            let user = reading.user_id.as_deref().unwrap_or("");
            let identity = (id.clone(), node.to_owned(), user.to_owned());
            let client_exists = admitted_clients.contains(&id)
                || connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM traffic_clients WHERE client_id=?1)",
                    [&id],
                    |r| r.get::<_, bool>(0),
                )?;
            let total_exists = admitted_totals.contains(&identity) || connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM traffic_totals WHERE client_id=?1 AND node=?2 AND user_id=?3)",
                params![id, node, user], |r| r.get::<_, bool>(0))?;
            if (!client_exists && clients >= limits.clients)
                || (!total_exists && totals >= limits.totals)
            {
                status["attribution_limited"] = json!(true);
                let fields = if node.is_empty() {
                    [
                        "l3_unattributed_upload_bytes",
                        "l3_unattributed_download_bytes",
                    ]
                } else {
                    [
                        "proxy_unattributed_upload_bytes",
                        "proxy_unattributed_download_bytes",
                    ]
                };
                add_lost(status, fields, (up, down))?;
                continue;
            }
            clients += i64::from(!client_exists);
            totals += i64::from(!total_exists);
            admitted_clients.insert(id.clone());
            admitted_totals.insert(identity);
            if let std::collections::btree_map::Entry::Vacant(entry) = metadata.entry(id.clone()) {
                let existing = connection.query_row(
                    "SELECT mac,user_id,first_seen,last_seen FROM traffic_clients WHERE client_id=?1",
                    [&id], |row| Ok((row.get::<_,Option<String>>(0)?, row.get::<_,Option<String>>(1)?,
                        row.get::<_,i64>(2)?, row.get::<_,i64>(3)?))).optional()?;
                let (mac, user_id, first_seen, last_seen) =
                    existing.unwrap_or((None, None, batch.at, batch.at));
                entry.insert(json!({"client_id":id,"lan_id":reading.lan,"ip":ip,"mac":mac,
                    "user_id":user_id,"identity_kind":"lan_ip","first_seen_at":first_seen,"last_seen_at":last_seen}));
            }
            let client_metadata = metadata.get_mut(&id).unwrap();
            if let Some(mac) = &reading.mac {
                client_metadata["mac"] = json!(mac);
            }
            client_metadata["user_id"] = json!(reading.user_id);
            client_metadata["last_seen_at"] = json!(
                client_metadata["last_seen_at"]
                    .as_i64()
                    .unwrap()
                    .max(batch.at)
            );
            if q.lan.as_ref().is_some_and(|v| *v != reading.lan)
                || q.ip.as_ref().is_some_and(|v| *v != ip)
                || q.client.as_ref().is_some_and(|v| *v != id)
                || q.node.as_ref().is_some_and(|v| v != node)
                || q.user.as_ref().is_some_and(|v| v != user)
            {
                continue;
            }
            let value = if node.is_empty() {
                Totals {
                    upload: up.into(),
                    download: down.into(),
                    ..Default::default()
                }
            } else {
                Totals {
                    proxy_upload: up.into(),
                    proxy_download: down.into(),
                    ..Default::default()
                }
            };
            let client = output.clients.entry(id.clone()).or_insert_with(|| Client {
                metadata: client_metadata.clone(),
                ..Default::default()
            });
            client.lifetime.add(value);
            output.lifetime.add(value);
            if !node.is_empty() {
                output
                    .nodes
                    .entry(node.to_owned())
                    .or_default()
                    .lifetime
                    .add(value);
            }
            let minute = batch.at - batch.at % 60;
            if history && minute >= q.from && minute < q.to {
                client.period.add(value);
                output.period.add(value);
                output
                    .series
                    .entry(minute - minute % q.interval)
                    .or_default()
                    .add(value);
                if !node.is_empty() {
                    output
                        .nodes
                        .entry(node.to_owned())
                        .or_default()
                        .period
                        .add(value);
                }
            }
        }
        status["last_collected_at"] = json!(batch.at);
        status["attachments_complete"] = json!(batch.attachments_complete);
    }
    for (id, mut value) in metadata {
        if let Some(client) = output.clients.get_mut(&id) {
            if q.user.is_some() {
                value["user_id"] = json!(q.user);
            }
            client.metadata = value;
        }
    }
    let at = batches.last().unwrap().at;
    // Fresh capture must not hide a writer that has stopped committing.
    status["stale"] = json!(now - at > 15 || now - first.at > FLUSH_SECONDS as i64 + 15);
    status["complete"] = json!(
        status["attachments_complete"] == true
            && status["attribution_limited"] != true
            && [
                "l3_unattributed_upload_bytes",
                "l3_unattributed_download_bytes",
                "proxy_unattributed_upload_bytes",
                "proxy_unattributed_download_bytes"
            ]
            .iter()
            .all(|key| status[*key] == "0")
    );
    Ok(())
}

fn difference(
    checkpoints: &mut BTreeMap<String, (u64, u64)>,
    source: &str,
    value: (u64, u64),
) -> (u64, u64) {
    checkpoints
        .insert(source.to_owned(), value)
        .map_or(value, |old| {
            (value.0.wrapping_sub(old.0), value.1.wrapping_sub(old.1))
        })
}

fn add_lost(status: &mut Value, fields: [&str; 2], delta: (u64, u64)) -> Result<()> {
    for (field, amount) in fields.into_iter().zip([delta.0, delta.1]) {
        let old = status[field].as_str().unwrap_or("0").parse::<u128>()?;
        status[field] = json!((old + u128::from(amount)).to_string());
    }
    Ok(())
}
