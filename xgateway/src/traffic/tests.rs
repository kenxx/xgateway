use super::*;

const NOW: i64 = 1_800_000_000;

fn reading(
    source: &str,
    lan: &str,
    ip: &str,
    node: Option<&str>,
    upload: u64,
    download: u64,
) -> Reading {
    Reading {
        source: source.into(),
        lan: lan.into(),
        ip: ip.into(),
        mac: Some("02:00:00:00:00:01".into()),
        node: node.map(str::to_owned),
        user_id: None,
        upload,
        download,
    }
}

fn batch(epoch: &str, at: i64, readings: Vec<Reading>) -> Batch {
    Batch {
        epoch: epoch.into(),
        at,
        readings,
        attachments_complete: true,
        ..Default::default()
    }
}

fn query(from: i64, to: i64) -> TrafficQuery {
    TrafficQuery::parse(
        &BTreeMap::from([
            ("from".into(), from.to_string()),
            ("to".into(), to.to_string()),
        ]),
        to,
    )
    .unwrap()
}

#[tokio::test]
async fn retries_reopens_and_epochs_preserve_lifetime_without_double_counting() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("traffic.db");
    let store = Store::open(&path).await.unwrap();
    let first = || {
        batch(
            "boot-one",
            NOW,
            vec![
                reading("l3:1", "office", "10.0.0.2", None, 100, 300),
                reading("proxy:1", "office", "10.0.0.2", Some("node-a"), 60, 200),
            ],
        )
    };
    store.record_traffic(first()).await.unwrap();
    store.record_traffic(first()).await.unwrap();
    drop(store);
    let store = Store::open(&path).await.unwrap();
    store.record_traffic(first()).await.unwrap();
    store
        .record_traffic(batch(
            "boot-two",
            NOW + 60,
            vec![
                reading("l3:1", "office", "10.0.0.2", None, 20, 80),
                reading("proxy:1", "office", "10.0.0.2", Some("node-a"), 10, 50),
            ],
        ))
        .await
        .unwrap();
    let report = store.traffic(query(NOW, NOW + 120)).await.unwrap();
    assert_eq!(report["totals"]["upload_bytes"], "120");
    assert_eq!(report["totals"]["download_bytes"], "380");
    assert_eq!(report["totals"]["proxy_upload_bytes"], "70");
    assert_eq!(
        report["nodes"][0]["lifetime"]["proxy_download_bytes"],
        "250"
    );
    assert_eq!(
        report["clients"][0]["client_id"],
        client_id("office", "10.0.0.2")
    );
    assert!(report["clients"][0]["user_id"].is_null());
    assert_eq!(report["lifetime"], report["totals"]);
    let mut view = report;
    view["meta"] = json!({"instance_id":"fixture","config_generation":1,"control_revision":"1",
        "observed_at":"2026-10-22T00:00:00Z","updating":false});
    assert!(crate::api::openapi::validate_fixture(&view, "Traffic"));
}

#[tokio::test]
async fn retention_prunes_history_but_keeps_cumulative_and_exact_decimal_values() {
    let store = Store::open(":memory:").await.unwrap();
    store
        .record_traffic(batch(
            "old",
            NOW - RETENTION_SECONDS - 120,
            vec![reading("old-ip", "office", "10.0.0.2", None, u64::MAX, 2)],
        ))
        .await
        .unwrap();
    store
        .record_traffic(batch(
            "current",
            NOW,
            vec![reading("new-ip", "office", "10.0.0.2", None, 5, 9)],
        ))
        .await
        .unwrap();
    let report = store.traffic(query(NOW - 3600, NOW + 1)).await.unwrap();
    assert_eq!(report["totals"]["upload_bytes"], "5");
    assert_eq!(
        report["lifetime"]["upload_bytes"],
        (u128::from(u64::MAX) + 5).to_string()
    );
    let count = store
        .with_connection(|connection| {
            Ok(connection.query_row(
                "SELECT COUNT(*) FROM traffic_minutes WHERE minute < ?1",
                [NOW - RETENTION_SECONDS],
                |row| row.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(count, 0);
    let metrics = store.traffic_metrics(NOW).await.unwrap();
    assert!(metrics.contains("xgateway_client_l3_bytes_total{"));
    assert!(metrics.contains("18446744073709551620"));
    assert!(metrics.contains("xgateway_traffic_retention_days 31"));
}

#[tokio::test]
async fn scopes_lans_nodes_and_future_users_without_rewriting_history() {
    let store = Store::open(":memory:").await.unwrap();
    let mut user_a = reading("p:a", "office", "10.0.0.2", Some("node-a"), 10, 20);
    user_a.user_id = Some("user-a".into());
    store
        .record_traffic(batch(
            "one",
            NOW,
            vec![
                user_a,
                reading("p:b", "guest", "10.0.0.2", Some("node-b"), 30, 40),
            ],
        ))
        .await
        .unwrap();
    let mut user_b = reading("p:c", "office", "10.0.0.2", Some("node-a"), 50, 60);
    user_b.user_id = Some("user-b".into());
    store
        .record_traffic(batch("one", NOW + 60, vec![user_b]))
        .await
        .unwrap();
    let mut q = query(NOW, NOW + 120);
    q.user = Some("user-a".into());
    let report = store.traffic(q).await.unwrap();
    assert_eq!(report["totals"]["proxy_total_bytes"], "30");
    assert_eq!(report["clients"][0]["user_id"], "user-a");
    assert_eq!(report["node_count"], 1);
    let report = store.traffic(query(NOW, NOW + 120)).await.unwrap();
    assert_eq!(report["client_count"], 2);
    assert_eq!(report["node_count"], 2);
    assert_ne!(
        client_id("office", "10.0.0.2"),
        client_id("guest", "10.0.0.2")
    );
}

#[test]
fn meter_retains_closed_sessions_until_ack_and_never_reuses_a_checkpoint() {
    let meter = ProxyMeter::default();
    let ip = "10.0.0.2".parse().unwrap();
    let counter = meter.counter(ip, "node");
    counter.record(17, true);
    let captured = meter.snapshot();
    meter.acknowledge(&captured);
    assert_eq!(meter.snapshot().len(), 1);
    counter.record(3, false);
    drop(counter);
    meter.acknowledge(&captured);
    assert_eq!(meter.snapshot()[0].download, 3);
    let final_sample = meter.snapshot();
    meter.acknowledge(&final_sample);
    assert!(meter.snapshot().is_empty());
    let replacement = meter.counter(ip, "node");
    replacement.record(5, true);
    assert_ne!(meter.snapshot()[0].source, final_sample[0].source);
}

#[tokio::test]
async fn failed_transaction_keeps_checkpoints_and_totals_unchanged() {
    let store = Store::open(":memory:").await.unwrap();
    let good = reading("l3", "office", "10.0.0.2", None, 100, 200);
    let bad = reading("bad", "office", "not-an-ip", None, 1, 1);
    assert!(
        store
            .record_traffic(batch("epoch", NOW, vec![good.clone(), bad]))
            .await
            .is_err()
    );
    store
        .record_traffic(batch("epoch", NOW, vec![good]))
        .await
        .unwrap();
    let report = store.traffic(query(NOW, NOW + 1)).await.unwrap();
    assert_eq!(report["totals"]["total_bytes"], "300");
}

#[tokio::test]
async fn idle_samples_do_not_refresh_last_seen_or_create_empty_history() {
    let store = Store::open(":memory:").await.unwrap();
    let value = reading("l3", "office", "10.0.0.2", None, 1, 2);
    store
        .record_traffic(batch("epoch", NOW, vec![value.clone()]))
        .await
        .unwrap();
    store
        .record_traffic(batch("epoch", NOW + 120, vec![value]))
        .await
        .unwrap();
    let report = store.traffic(query(NOW, NOW + 180)).await.unwrap();
    assert_eq!(report["clients"][0]["last_seen_at"], NOW);
}

#[tokio::test]
async fn hourly_rollups_match_minutes_across_partial_boundaries() {
    let store = Store::open(":memory:").await.unwrap();
    for offset in [0, 60, 3540, 3600, 3660, 7140, 7200] {
        store
            .record_traffic(batch(
                "epoch",
                NOW + offset,
                vec![reading(
                    &format!("s:{offset}"),
                    "office",
                    "10.0.0.2",
                    None,
                    10,
                    20,
                )],
            ))
            .await
            .unwrap();
    }
    let q = query(NOW + 60, NOW + 7200);
    let hourly = store.traffic(q.clone()).await.unwrap();
    let mut minute = q;
    minute.interval = 60;
    let minute = store.traffic(minute).await.unwrap();
    assert_eq!(hourly["totals"], minute["totals"]);
    assert_eq!(hourly["totals"]["total_bytes"], "150");
}

#[test]
fn validates_range_filters_and_graph_size() {
    for pairs in [
        vec![("interval", "0")],
        vec![("interval", "60"), ("from", "1")],
        vec![("ip", "::1")],
        vec![("top", "1001")],
        vec![("unknown", "x")],
    ] {
        let parameters = pairs
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        assert!(TrafficQuery::parse(&parameters, NOW).is_err());
    }
}
