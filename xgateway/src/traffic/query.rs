pub(super) mod pending;
use super::*;
use crate::api::views::ViewError;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Debug)]
pub struct TrafficQuery {
    pub from: i64,
    pub to: i64,
    pub interval: i64,
    pub top: usize,
    pub lan: Option<String>,
    pub ip: Option<String>,
    pub client: Option<String>,
    pub node: Option<String>,
    pub user: Option<String>,
    pub destination_ip: Option<String>,
    pub domain: Option<String>,
}
impl TrafficQuery {
    pub fn parse(
        query: &BTreeMap<String, String>,
        now: i64,
    ) -> std::result::Result<Self, ViewError> {
        let allowed = [
            "from",
            "to",
            "interval",
            "top",
            "lan",
            "ip",
            "client_id",
            "node",
            "user_id",
            "destination_ip",
            "domain",
        ];
        if query.keys().any(|k| !allowed.contains(&k.as_str())) {
            return Err(ViewError::invalid("unknown traffic query parameter"));
        }
        let integer = |key: &str, default: i64| {
            query.get(key).map_or(Ok(default), |v| {
                v.parse::<i64>()
                    .map_err(|_| ViewError::invalid(format!("invalid {key}")))
            })
        };
        let from = integer("from", now - 86400)?;
        let to = integer("to", now + 1)?;
        let interval = integer("interval", 3600)?;
        let top = integer("top", 100)?;
        if from < 0 || to <= from || to > now + 60 || to - from > RETENTION_SECONDS {
            return Err(ViewError::invalid(
                "traffic range must be positive, no more than 31 days, and not in the future",
            ));
        }
        // Retention deletes whole hour buckets. Do not present an expired
        // interval as a complete zero-traffic report.
        let oldest_hour = (now - RETENTION_SECONDS).max(0) / 3600 * 3600;
        if from < oldest_hour {
            return Err(ViewError::invalid(
                "traffic history is retained for at most 31 days",
            ));
        }
        if ![60, 300, 900, 3600, 86400].contains(&interval) || !(1..=1000).contains(&top) {
            return Err(ViewError::invalid(
                "use interval 60/300/900/3600/86400, at most 1440 points and top 1..1000",
            ));
        }
        let mut from = from - from % 60;
        let mut to = to;
        let minute_cutoff = (now - MINUTE_RETENTION_SECONDS).max(0) / 60 * 60;
        if from < minute_cutoff {
            if interval < 3600 {
                return Err(ViewError::invalid(
                    "minute history is retained for 48 hours; use interval 3600 or 86400 for older data",
                ));
            }
            // Old partial hours no longer have minute detail. Include the whole
            // boundary hour and return the effective bounds instead of losing bytes.
            from -= from % 3600;
            if to % 3600 != 0 && to - to % 3600 < minute_cutoff {
                to = (to + 3599) / 3600 * 3600;
            }
        }
        if (to - (from - from % interval) + interval - 1) / interval > 1440 {
            return Err(ViewError::invalid(
                "traffic history exceeds 1440 points; increase interval",
            ));
        }
        if let Some(ip) = query.get("ip") {
            ip.parse::<std::net::Ipv4Addr>()
                .map_err(|_| ViewError::invalid("invalid client IPv4 address"))?;
        }
        if let Some(ip) = query.get("destination_ip") {
            ip.parse::<std::net::Ipv4Addr>()
                .map_err(|_| ViewError::invalid("invalid destination IPv4 address"))?;
        }
        if let Some(domain) = query.get("domain")
            && (domain.trim_end_matches('.').is_empty()
                || domain.len() > 253
                || domain.chars().any(char::is_control))
        {
            return Err(ViewError::invalid("invalid domain"));
        }
        for key in ["lan", "client_id", "node", "user_id"] {
            if query
                .get(key)
                .is_some_and(|v| v.is_empty() || v.len() > 256 || v.chars().any(char::is_control))
            {
                return Err(ViewError::invalid(format!("invalid {key}")));
            }
        }
        Ok(Self {
            from,
            to,
            interval,
            top: top as usize,
            lan: query.get("lan").cloned(),
            ip: query.get("ip").cloned(),
            client: query.get("client_id").cloned(),
            node: query.get("node").cloned(),
            user: query.get("user_id").cloned(),
            destination_ip: query.get("destination_ip").cloned(),
            domain: query
                .get("domain")
                .map(|d| d.trim_end_matches('.').to_ascii_lowercase()),
        })
    }
}

#[derive(Default)]
struct Client {
    metadata: Value,
    period: Totals,
    lifetime: Totals,
}
#[derive(Default)]
struct Node {
    period: Totals,
    lifetime: Totals,
}
#[derive(Default)]
struct Aggregation {
    clients: BTreeMap<String, Client>,
    nodes: BTreeMap<String, Node>,
    period: Totals,
    lifetime: Totals,
    series: BTreeMap<i64, Totals>,
}

const FILTER: &str = "(?1 IS NULL OR c.lan=?1) AND (?2 IS NULL OR c.ip=?2)
    AND (?3 IS NULL OR c.client_id=?3) AND (?4 IS NULL OR t.node=?4)
    AND (?5 IS NULL OR t.user_id=?5)";

fn aggregate(connection: &Connection, q: &TrafficQuery, history: bool) -> Result<Aggregation> {
    let mut output = Aggregation::default();
    for period in [false, true] {
        if period && !history {
            continue;
        }
        // Complete hours use rollups; partial boundary hours use original
        // minutes, keeping arbitrary time ranges exact to the minute.
        let source = if period && q.interval >= 3600 {
            "(SELECT * FROM traffic_hours WHERE minute>=?8 AND minute<?9
              UNION ALL SELECT * FROM traffic_minutes WHERE minute<?8 OR minute>=?9)"
        } else if period {
            "traffic_minutes"
        } else {
            "traffic_totals"
        };
        let time = if period { "t.minute" } else { "0" };
        let time_filter = if period {
            "AND t.minute>=?6 AND t.minute<?7"
        } else {
            "AND ?6 IS NOT NULL AND ?7 IS NOT NULL"
        };
        let sql=format!("SELECT c.client_id,c.lan,c.ip,c.mac,c.user_id,c.first_seen,c.last_seen,
            t.node,t.upload,t.download,{time} FROM {source} t JOIN traffic_clients c USING(client_id)
            WHERE {FILTER} {time_filter} AND ?8 IS NOT NULL AND ?9 IS NOT NULL");
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query(params![
            q.lan,
            q.ip,
            q.client,
            q.node,
            q.user,
            q.from,
            q.to,
            (q.from + 3599) / 3600 * 3600,
            q.to / 3600 * 3600
        ])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let node: String = row.get(7)?;
            let up: u128 = row.get::<_, String>(8)?.parse()?;
            let down: u128 = row.get::<_, String>(9)?.parse()?;
            let counters = if node.is_empty() {
                Totals {
                    upload: up,
                    download: down,
                    ..Default::default()
                }
            } else {
                Totals {
                    proxy_upload: up,
                    proxy_download: down,
                    ..Default::default()
                }
            };
            let client = match output.clients.entry(id.clone()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let metadata = json!({"client_id":id,"lan_id":row.get::<_,String>(1)?,"ip":row.get::<_,String>(2)?,
                        "mac":row.get::<_,Option<String>>(3)?,"user_id":if q.user.is_some() {q.user.clone()}else{row.get::<_,Option<String>>(4)?},
                        "identity_kind":"lan_ip","first_seen_at":row.get::<_,i64>(5)?,"last_seen_at":row.get::<_,i64>(6)?});
                    entry.insert(Client {
                        metadata,
                        ..Default::default()
                    })
                }
            };
            if period {
                client.period.add(counters);
                output.period.add(counters);
            } else {
                client.lifetime.add(counters);
                output.lifetime.add(counters);
            }
            if !node.is_empty() {
                let item = output.nodes.entry(node).or_default();
                if period {
                    item.period.add(counters);
                } else {
                    item.lifetime.add(counters);
                }
            }
            if period {
                let minute: i64 = row.get(10)?;
                output
                    .series
                    .entry(minute - minute % q.interval)
                    .or_default()
                    .add(counters);
            }
        }
    }
    Ok(output)
}

fn health(connection: &Connection, now: i64) -> Result<Value> {
    let row=connection.query_row("SELECT collected_at,attachments_complete,l3_lost_upload,l3_lost_download,proxy_lost_upload,proxy_lost_download
        FROM traffic_health WHERE singleton=1",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,bool>(1)?,
        r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).optional()?;
    let mut status = if let Some((at, attached, lu, ld, pu, pd)) = row {
        json!({"last_collected_at":at,
        "stale":now-at>15,"attachments_complete":attached,
        "complete":attached && [lu.as_str(),ld.as_str(),pu.as_str(),pd.as_str()].iter().all(|v|*v=="0"),
        "l3_unattributed_upload_bytes":lu,"l3_unattributed_download_bytes":ld,
        "proxy_unattributed_upload_bytes":pu,"proxy_unattributed_download_bytes":pd})
    } else {
        json!({"last_collected_at":null,"stale":true,"attachments_complete":false,"complete":false,
        "l3_unattributed_upload_bytes":"0","l3_unattributed_download_bytes":"0",
        "proxy_unattributed_upload_bytes":"0","proxy_unattributed_download_bytes":"0"})
    };
    let (minute, hour, limited): (i64, i64, bool) = connection.query_row(
        "SELECT minute_pruned_through,hour_pruned_through,attribution_limited FROM traffic_capacity WHERE singleton=1",
        [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    status["minute_pruned_through"] = json!((minute >= 0).then_some(minute));
    status["hour_pruned_through"] = json!((hour >= 0).then_some(hour));
    status["attribution_limited"] = json!(limited);
    Ok(status)
}

fn history_complete(status: &Value, q: &TrafficQuery) -> bool {
    let minute = status["minute_pruned_through"].as_i64().unwrap_or(-1);
    let hour = status["hour_pruned_through"].as_i64().unwrap_or(-1);
    if q.interval < 3600 {
        return q.from > minute;
    }
    let first_hour = (q.from + 3599) / 3600 * 3600;
    let last_hour = q.to / 3600 * 3600;
    (first_hour >= last_hour || first_hour > hour)
        && (q.from >= first_hour || q.from > minute)
        && (last_hour >= q.to || q.from.max(last_hour) > minute)
}

pub(super) fn read(
    connection: &Connection,
    q: &TrafficQuery,
    overlay: &pending::Overlay,
) -> Result<Value> {
    let tx = connection;
    let mut aggregated = aggregate(tx, q, true)?;
    let mut status = health(tx, chrono::Utc::now().timestamp())?;
    overlay.apply(
        q,
        &mut aggregated,
        &mut status,
        true,
        chrono::Utc::now().timestamp(),
    )?;
    let mut clients = aggregated
        .clients
        .into_values()
        .map(|client| {
            let mut value = client.metadata;
            value["counters"] = client.period.json();
            value["lifetime"] = client.lifetime.json();
            let bytes = if q.node.is_some() {
                client.period.proxy_upload + client.period.proxy_download
            } else {
                client.period.upload + client.period.download
            };
            (bytes, value)
        })
        .collect::<Vec<_>>();
    clients.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1["client_id"].as_str().cmp(&b.1["client_id"].as_str()))
    });
    let mut nodes = aggregated
        .nodes
        .into_iter()
        .map(|(name, node)| {
            (
                node.period.proxy_upload + node.period.proxy_download,
                json!({"name":name,"counters":node.period.json(),"lifetime":node.lifetime.json()}),
            )
        })
        .collect::<Vec<_>>();
    nodes.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1["name"].as_str().cmp(&b.1["name"].as_str()))
    });
    let client_count = clients.len();
    let node_count = nodes.len();
    // Empty buckets are explicit, so a graph cannot bridge a zero-traffic gap.
    let mut series = Vec::new();
    let mut bucket = q.from - q.from % q.interval;
    while bucket < q.to {
        let mut value = aggregated
            .series
            .get(&bucket)
            .copied()
            .unwrap_or_default()
            .json();
        value["at"] = json!(bucket);
        series.push(value);
        bucket += q.interval;
    }
    let history_complete = history_complete(&status, q);
    let mut destinations = destinations::read(tx, q, &overlay.destinations)?;
    destinations["complete"] = json!(
        destinations["complete"] == true
            && history_complete
            && status["stale"] == false
            && status["attachments_complete"] == true
            && destinations["available"] == true
    );
    status["history_complete"] = json!(history_complete);
    status["complete"] = json!(status["complete"] == true && history_complete);
    Ok(
        json!({"from":q.from,"to":q.to,"interval_seconds":q.interval,"retention_days":RETENTION_DAYS,
        "minute_retention_hours":MINUTE_RETENTION_HOURS,
        "sample_seconds":SAMPLE_SECONDS,"identity_kind":"lan_ip",
        "measures":{"total":"lan_ipv4_l3","proxy":"client_payload","node":"client_payload"},
        "destinations":destinations,
        "status":status,"totals":aggregated.period.json(),"lifetime":aggregated.lifetime.json(),"series":series,
        "clients":clients.into_iter().take(q.top).map(|(_,v)|v).collect::<Vec<_>>(),
        "nodes":nodes.into_iter().take(q.top).map(|(_,v)|v).collect::<Vec<_>>(),
        "client_count":client_count,"node_count":node_count,"clients_truncated":client_count>q.top,"nodes_truncated":node_count>q.top}),
    )
}

pub(super) fn metrics(
    connection: &Connection,
    now: i64,
    overlay: &pending::Overlay,
) -> Result<String> {
    use crate::metrics::sample;
    let tx = connection;
    let q = TrafficQuery::parse(&BTreeMap::new(), now).map_err(|e| anyhow::anyhow!(e.message))?;
    let mut aggregated = aggregate(tx, &q, false)?;
    let mut status = health(tx, now)?;
    let persisted_at = status["last_collected_at"].as_i64().unwrap_or(0);
    overlay.apply(&q, &mut aggregated, &mut status, false, now)?;
    let mut text = String::new();
    for (name, help) in [
        (
            "xgateway_client_l3_bytes_total",
            "Persistent LAN-side client IPv4 bytes, excluding LAN/local DNS traffic.",
        ),
        (
            "xgateway_client_proxy_payload_bytes_total",
            "Persistent client payload through actual proxy nodes; excludes DIRECT members.",
        ),
        (
            "xgateway_node_proxy_payload_bytes_total",
            "Persistent client payload attributed to the selected proxy node name.",
        ),
    ] {
        text.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n"));
    }
    for client in aggregated.clients.into_values() {
        if client.metadata["last_seen_at"].as_i64().unwrap_or(0) < now - RETENTION_SECONDS {
            continue;
        }
        let labels = [
            (
                "lan_id",
                client.metadata["lan_id"].as_str().unwrap_or("").to_owned(),
            ),
            (
                "client_id",
                client.metadata["client_id"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned(),
            ),
            (
                "ip",
                client.metadata["ip"].as_str().unwrap_or("").to_owned(),
            ),
        ];
        for (direction, l3, proxy) in [
            (
                "upload",
                client.lifetime.upload,
                client.lifetime.proxy_upload,
            ),
            (
                "download",
                client.lifetime.download,
                client.lifetime.proxy_download,
            ),
        ] {
            let mut labels = labels.to_vec();
            labels.push(("direction", direction.into()));
            sample(&mut text, "xgateway_client_l3_bytes_total", &labels, l3);
            sample(
                &mut text,
                "xgateway_client_proxy_payload_bytes_total",
                &labels,
                proxy,
            );
        }
    }
    for (name, node) in aggregated.nodes {
        for (direction, value) in [
            ("upload", node.lifetime.proxy_upload),
            ("download", node.lifetime.proxy_download),
        ] {
            sample(
                &mut text,
                "xgateway_node_proxy_payload_bytes_total",
                &[("node", name.clone()), ("direction", direction.into())],
                value,
            );
        }
    }
    sample(
        &mut text,
        "xgateway_traffic_last_persisted_timestamp_seconds",
        &[],
        persisted_at,
    );
    sample(
        &mut text,
        "xgateway_traffic_pending_samples",
        &[],
        overlay.samples,
    );
    text.push_str("# TYPE xgateway_traffic_unattributed_bytes_total counter\n");
    for (measure, direction, field) in [
        ("l3", "upload", "l3_unattributed_upload_bytes"),
        ("l3", "download", "l3_unattributed_download_bytes"),
        ("proxy_payload", "upload", "proxy_unattributed_upload_bytes"),
        (
            "proxy_payload",
            "download",
            "proxy_unattributed_download_bytes",
        ),
    ] {
        sample(
            &mut text,
            "xgateway_traffic_unattributed_bytes_total",
            &[("measure", measure.into()), ("direction", direction.into())],
            status[field].as_str().unwrap_or("0"),
        );
    }
    sample(
        &mut text,
        "xgateway_traffic_last_success_timestamp_seconds",
        &[],
        status["last_collected_at"].as_i64().unwrap_or(0),
    );
    sample(
        &mut text,
        "xgateway_traffic_collection_up",
        &[],
        u8::from(status["stale"] == false && status["attachments_complete"] == true),
    );
    sample(
        &mut text,
        "xgateway_traffic_attribution_complete",
        &[],
        u8::from(status["complete"] == true),
    );
    sample(
        &mut text,
        "xgateway_traffic_retention_days",
        &[],
        RETENTION_DAYS,
    );
    sample(
        &mut text,
        "xgateway_traffic_minute_retention_hours",
        &[],
        MINUTE_RETENTION_HOURS,
    );
    sample(
        &mut text,
        "xgateway_traffic_attribution_capacity_limited",
        &[],
        u8::from(status["attribution_limited"] == true),
    );
    for (resolution, field) in [
        ("minute", "minute_pruned_through"),
        ("hour", "hour_pruned_through"),
    ] {
        sample(
            &mut text,
            "xgateway_traffic_capacity_pruned_through_timestamp_seconds",
            &[("resolution", resolution.into())],
            status[field].as_i64().unwrap_or(0),
        );
    }
    Ok(text)
}
