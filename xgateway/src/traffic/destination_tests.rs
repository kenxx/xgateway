use super::*;

const AT: i64 = 1_800_000_000;

fn sample(at: i64, epoch: &str, up: u64, down: u64, domain: Option<&str>) -> Batch {
    Batch {
        epoch: epoch.into(),
        at,
        attachments_complete: true,
        destination_lost: Some((0, 0)),
        destinations: vec![DestinationReading {
            source: "destination:1".into(),
            lan: Some("office".into()),
            ip: "10.0.0.2".into(),
            destination_ip: "203.0.113.10".into(),
            domain: domain.map(str::to_owned),
            upload: up,
            download: down,
        }],
        active_sources: Some(BTreeSet::from(["destination:1".into()])),
        ..Default::default()
    }
}

fn query(extra: &[(&str, &str)]) -> TrafficQuery {
    let mut values = BTreeMap::from([
        ("from".into(), AT.to_string()),
        ("to".into(), (AT + 7200).to_string()),
        ("interval".into(), "60".into()),
    ]);
    values.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    TrafficQuery::parse(&values, AT + 7200).unwrap()
}

#[tokio::test]
async fn destination_pending_flush_retry_restart_and_dns_changes_preserve_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("traffic.db");
    let store = Store::open(&path).await.unwrap();
    let a = sample(AT, "one", 100, 200, Some("one.test"));
    store.sample_traffic(a.clone()).await.unwrap();
    store
        .sample_traffic(sample(AT + 5, "one", 150, 300, Some("two.test")))
        .await
        .unwrap();
    let before = store.traffic(query(&[])).await.unwrap();
    assert_eq!(before["destinations"]["upload_bytes"], "150");
    assert_eq!(before["destinations"]["download_bytes"], "300");
    assert_eq!(
        before["totals"]["total_bytes"], "0",
        "breakdown never inflates client totals"
    );
    assert_eq!(before["destinations"]["count"], 2);
    store.flush_traffic().await.unwrap();
    let after = store.traffic(query(&[])).await.unwrap();
    assert_eq!(
        before["destinations"]["items"],
        after["destinations"]["items"]
    );
    store
        .record_traffic(sample(AT + 10, "one", 150, 300, None))
        .await
        .unwrap();
    assert_eq!(
        store.traffic(query(&[])).await.unwrap()["destinations"]["total_bytes"],
        "450"
    );
    drop(store);
    let store = Store::open(&path).await.unwrap();
    store
        .record_traffic(sample(AT + 20, "two", 1, 2, None))
        .await
        .unwrap();
    let report = store.traffic(query(&[])).await.unwrap();
    assert_eq!(report["destinations"]["total_bytes"], "453");
    assert_eq!(report["destinations"]["started_at"], AT);
    assert!(
        report["destinations"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["domain"].is_null() && r["domain_source"].is_null())
    );
}

#[tokio::test]
async fn destination_filters_rankings_and_hour_boundaries_match_pending_and_disk() {
    let store = Store::open(":memory:").await.unwrap();
    let a = sample(AT, "boot", 100, 200, Some("one.test"));
    store.record_traffic(a).await.unwrap();
    let mut b = sample(AT + 60, "boot", 150, 300, Some("two.test"));
    let mut other = b.destinations[0].clone();
    other.source = "destination:2".into();
    other.ip = "10.0.0.3".into();
    other.upload = 500;
    b.destinations.push(other);
    b.active_sources = None;
    store.sample_traffic(b).await.unwrap();
    for (filter, expected, count) in [
        (vec![], "1250", 3),
        (vec![("domain", "ONE.TEST.")], "300", 1),
        (vec![("ip", "10.0.0.2")], "450", 2),
        (vec![("lan", "other")], "0", 0),
        (vec![("destination_ip", "203.0.113.11")], "0", 0),
        (
            vec![
                ("lan", "office"),
                ("ip", "10.0.0.2"),
                ("destination_ip", "203.0.113.10"),
                ("domain", "two.test"),
            ],
            "150",
            1,
        ),
    ] {
        let before = store.traffic(query(&filter)).await.unwrap();
        assert_eq!(before["destinations"]["total_bytes"], expected);
        assert_eq!(before["destinations"]["count"], count);
    }
    let top = store.traffic(query(&[("top", "1")])).await.unwrap();
    assert_eq!(top["destinations"]["items"][0]["ip"], "10.0.0.3");
    assert_eq!(top["destinations"]["truncated"], true);
    assert_eq!(top["destinations"]["total_bytes"], "1250");
    let id = client_id("office", "10.0.0.2");
    assert_eq!(
        store.traffic(query(&[("client_id", &id)])).await.unwrap()["destinations"]["total_bytes"],
        "450"
    );
    for filter in [[("node", "proxy")], [("user_id", "future")]] {
        let unavailable = store.traffic(query(&filter)).await.unwrap();
        let destinations = &unavailable["destinations"];
        assert_eq!(destinations["available"], false);
        assert_eq!(destinations["complete"], false);
        assert_eq!(destinations["count"], 0);
        assert_eq!(destinations["total_bytes"], "0");
    }
    let before = store.traffic(query(&[])).await.unwrap();
    store.flush_traffic().await.unwrap();
    assert_eq!(
        before["destinations"]["items"],
        store.traffic(query(&[])).await.unwrap()["destinations"]["items"]
    );
    let hours = store.traffic(query(&[("interval", "3600")])).await.unwrap();
    assert_eq!(
        hours["destinations"]["items"],
        before["destinations"]["items"]
    );
}

#[tokio::test]
async fn destination_overflow_and_pruning_are_explicit_and_do_not_affect_client_totals() {
    let store = Store::open(":memory:").await.unwrap();
    let mut batch = sample(AT, "boot", u64::MAX, 1, Some("one.test"));
    batch.destination_lost = Some((100, 200));
    store.sample_traffic(batch.clone()).await.unwrap();
    let pending = store.traffic(query(&[])).await.unwrap();
    assert_eq!(
        pending["destinations"]["total_bytes"],
        "18446744073709551616"
    );
    assert_eq!(
        pending["destinations"]["unattributed_download_bytes"],
        "200"
    );
    assert_eq!(pending["destinations"]["complete"], false);
    store.flush_traffic().await.unwrap();
    store.record_traffic(batch.clone()).await.unwrap();
    assert_eq!(
        store.traffic(query(&[])).await.unwrap()["destinations"]["unattributed_download_bytes"],
        "200"
    );
    batch.at += 60;
    batch.destinations[0].upload = 1;
    batch.destinations[0].download = 2;
    store
        .with_connection(move |c| {
            persistence::record_with_limits(
                c,
                batch,
                persistence::Limits {
                    minutes: 1,
                    hours: 1,
                    ..Default::default()
                },
            )
        })
        .await
        .unwrap();
    let report = store.traffic(query(&[])).await.unwrap();
    assert_eq!(report["destinations"]["count"], 1);
    assert_eq!(report["status"]["history_complete"], false);
    assert_eq!(report["totals"]["total_bytes"], "0");
}

#[test]
fn destination_query_rejects_invalid_filters() {
    for (key, value) in [
        ("destination_ip", "bad"),
        ("domain", ""),
        ("domain", "a\n.test"),
    ] {
        assert!(TrafficQuery::parse(&BTreeMap::from([(key.into(), value.into())]), AT).is_err());
    }
}

#[tokio::test]
async fn destination_write_failure_rolls_back_checkpoints_and_retries_pending_bytes() {
    let store = Store::open(":memory:").await.unwrap();
    store
        .sample_traffic(sample(AT, "boot", 10, 20, None))
        .await
        .unwrap();
    store
        .with_connection(|c| {
            c.execute_batch(
                "CREATE TRIGGER reject_destination BEFORE INSERT ON traffic_destination_hours
            BEGIN SELECT RAISE(ABORT,'test destination failure'); END;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(store.flush_traffic().await.is_err());
    let report = store.traffic(query(&[])).await.unwrap();
    assert_eq!(report["destinations"]["total_bytes"], "30");
    store
        .with_connection(|c| {
            assert_eq!(
                c.query_row("SELECT COUNT(*) FROM traffic_checkpoints", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            c.execute_batch("DROP TRIGGER reject_destination")?;
            Ok(())
        })
        .await
        .unwrap();
    store.flush_traffic().await.unwrap();
    assert_eq!(
        store.traffic(query(&[])).await.unwrap()["destinations"]["total_bytes"],
        "30"
    );
}

#[tokio::test]
async fn destination_unbound_interfaces_keep_monotonic_loss_when_rebound() {
    let store = Store::open(":memory:").await.unwrap();
    let mut unbound = sample(AT, "boot", 10, 20, None);
    unbound.destinations[0].lan = None;
    store.sample_traffic(unbound).await.unwrap();
    let rebound = sample(AT + 5, "boot", 15, 30, None);
    store.sample_traffic(rebound).await.unwrap();
    let before = store.traffic(query(&[])).await.unwrap();
    assert_eq!(before["destinations"]["unattributed_upload_bytes"], "10");
    assert_eq!(before["destinations"]["unattributed_download_bytes"], "20");
    assert_eq!(before["destinations"]["total_bytes"], "15");
    store.flush_traffic().await.unwrap();
    let after = store.traffic(query(&[])).await.unwrap();
    assert_eq!(before["destinations"], after["destinations"]);
}

#[tokio::test]
async fn destination_coverage_uses_the_query_range_and_survives_flush_and_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("coverage.db");
    let store = Store::open(&path).await.unwrap();
    let mut lost = sample(AT, "boot", 10, 20, None);
    lost.destination_lost = Some((1, 2));
    store.record_traffic(lost).await.unwrap();
    for elapsed in [55, 60, 65] {
        let mut reading = sample(AT + elapsed, "boot", 30, 40, None);
        reading.destination_lost = Some((1, 2));
        store.sample_traffic(reading).await.unwrap();
    }
    let mut clean = query(&[]);
    clean.from = AT + 60;
    clean.to = AT + 66;
    let mut gap = clean.clone();
    gap.from = AT;
    let clean_pending = store.traffic(clean.clone()).await.unwrap();
    assert_eq!(clean_pending["destinations"]["complete"], true);
    assert_eq!(
        clean_pending["destinations"]["unattributed_upload_bytes"],
        "1"
    );
    assert_eq!(
        store.traffic(gap.clone()).await.unwrap()["destinations"]["complete"],
        false
    );
    store.flush_traffic().await.unwrap();
    drop(store);
    let store = Store::open(&path).await.unwrap();
    assert_eq!(
        store.traffic(clean.clone()).await.unwrap()["destinations"],
        clean_pending["destinations"]
    );
    assert_eq!(
        store.traffic(gap).await.unwrap()["destinations"]["complete"],
        false
    );
    store
        .record_traffic(sample(AT + 70, "restart", 3, 4, None))
        .await
        .unwrap();
    store
        .record_traffic(sample(AT + 75, "restart", 8, 9, None))
        .await
        .unwrap();
    clean.to = AT + 76;
    assert_eq!(
        store.traffic(clean).await.unwrap()["destinations"]["complete"],
        false
    );
}

#[tokio::test]
async fn destination_top_breaks_ties_consistently_without_losing_totals() {
    let store = Store::open(":memory:").await.unwrap();
    let mut batch = sample(AT, "tie", 12, 3, Some("z.test"));
    for (source, domain, ip) in [
        ("destination:2", "b.test", "10.0.0.3"),
        ("destination:3", "a.test", "10.0.0.2"),
    ] {
        let mut reading = batch.destinations[0].clone();
        reading.source = source.into();
        reading.domain = Some(domain.into());
        reading.ip = ip.into();
        batch.destinations.push(reading);
    }
    batch.active_sources = None;
    store.sample_traffic(batch).await.unwrap();
    let q = query(&[("top", "1")]);
    let pending = store.traffic(q.clone()).await.unwrap();
    let destinations = &pending["destinations"];
    assert_eq!(destinations["count"], 3);
    assert_eq!(destinations["total_bytes"], "45");
    assert_eq!(destinations["truncated"], true);
    assert_eq!(destinations["items"].as_array().unwrap().len(), 1);
    assert_eq!(destinations["items"][0]["domain"], "a.test");
    store.flush_traffic().await.unwrap();
    assert_eq!(
        store.traffic(q).await.unwrap()["destinations"],
        *destinations
    );
}

#[tokio::test]
async fn destination_hour_query_uses_minutes_only_at_partial_edges() {
    let store = Store::open(":memory:").await.unwrap();
    for (offset, upload) in [
        (0, 90),
        (60, 2),
        (3600, 3),
        (3660, 4),
        (7200, 5),
        (7260, 80),
    ] {
        // Independent counters give each stored interval an exact delta.
        store
            .record_traffic(sample(
                AT + offset,
                &format!("epoch-{offset}"),
                upload,
                0,
                Some("edge.test"),
            ))
            .await
            .unwrap();
    }
    let mut q = query(&[("interval", "3600"), ("domain", "edge.test")]);
    q.from = AT + 60;
    q.to = AT + 7260;
    let report = store.traffic(q).await.unwrap();
    assert_eq!(report["destinations"]["count"], 1);
    assert_eq!(report["destinations"]["total_bytes"], "14");
}
