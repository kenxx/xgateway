use super::*;
use std::time::Duration;

const AT: i64 = 1_800_000_000;

fn reading(source: &str, node: Option<&str>, up: u64, down: u64) -> Reading {
    Reading {
        source: source.into(),
        lan: "office".into(),
        ip: "10.0.0.2".into(),
        mac: None,
        node: node.map(str::to_owned),
        user_id: None,
        upload: up,
        download: down,
    }
}
fn batch(at: i64, readings: Vec<Reading>) -> Batch {
    Batch {
        epoch: "boot".into(),
        at,
        readings,
        attachments_complete: true,
        ..Default::default()
    }
}
fn proxy_batch(at: i64, meter: &ProxyMeter) -> Batch {
    let mut batch = batch(
        at,
        meter
            .snapshot()
            .into_iter()
            .map(|sample| Reading {
                source: sample.source,
                lan: "office".into(),
                ip: sample.ip.to_string(),
                mac: None,
                node: Some(sample.node),
                user_id: None,
                upload: sample.upload,
                download: sample.download,
            })
            .collect(),
    );
    batch.active_sources = Some(batch.readings.iter().map(|v| v.source.clone()).collect());
    batch
}
fn query(parameters: &[(&str, &str)]) -> TrafficQuery {
    let mut q = BTreeMap::from([
        ("from".into(), AT.to_string()),
        ("to".into(), (AT + 7200).to_string()),
        ("interval".into(), "60".into()),
    ]);
    q.extend(
        parameters
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string())),
    );
    TrafficQuery::parse(&q, AT + 7200).unwrap()
}

#[tokio::test]
async fn pending_reports_match_commits_across_minutes_filters_and_overflow() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(directory.path().join("traffic.db"))
        .await
        .unwrap();
    store
        .record_traffic(batch(AT, vec![reading("l3", None, 100, 200)]))
        .await
        .unwrap();
    let mut old_user = reading("proxy-a", Some("node-a"), 20, 40);
    old_user.user_id = Some("alice".into());
    let mut new_user = reading("proxy-b", Some("node-b"), 30, 60);
    new_user.user_id = Some("bob".into());
    assert!(
        store
            .sample_traffic(batch(
                AT + 55,
                vec![reading("l3", None, 150, 300), old_user]
            ))
            .await
            .unwrap()
            .unwrap()
            .proxy
            .is_empty()
    );
    let mut next = batch(AT + 65, vec![reading("l3", None, 180, 350), new_user]);
    next.l3_lost = (3, 4);
    store.sample_traffic(next).await.unwrap();
    let mut reports = Vec::new();
    for filters in [
        &[][..],
        &[("node", "node-a")],
        &[("user_id", "alice")],
        &[("user_id", "bob")],
        &[("ip", "10.0.0.3")],
        &[("interval", "3600")],
    ] {
        let q = query(filters);
        reports.push((q.clone(), store.traffic(q).await.unwrap()));
    }
    assert_eq!(reports[0].1["series"][0]["upload_bytes"], "150");
    assert_eq!(reports[0].1["series"][1]["upload_bytes"], "30");
    assert_eq!(reports[0].1["totals"]["proxy_upload_bytes"], "50");
    let metrics = store.traffic_metrics(AT + 70).await.unwrap();
    store.flush_traffic().await.unwrap();
    for (q, before) in reports {
        assert_eq!(before, store.traffic(q).await.unwrap());
    }
    let after = store.traffic_metrics(AT + 70).await.unwrap();
    // Pending gauges intentionally change; every byte counter must agree.
    let counters = |text: &str| {
        text.lines()
            .filter(|line| line.contains("bytes_total{"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(counters(&metrics), counters(&after));
    assert!(store.traffic_buffer.lock().await.pending.is_empty());
}

#[tokio::test(start_paused = true)]
async fn sampling_does_not_write_until_deadline_and_commits_every_thirty_seconds() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(directory.path().join("traffic.db"))
        .await
        .unwrap();
    let version = || {
        let store = store.clone();
        async move {
            store
                .with_traffic_reader(|connection| {
                    Ok(connection
                        .pragma_query_value(None, "data_version", |row| row.get::<_, i64>(0))?)
                })
                .await
                .unwrap()
        }
    };
    let initial = version().await;
    let mut previous: Option<Arc<CommittedTraffic>> = None;
    for step in 0..=12 {
        if step != 0 {
            tokio::time::advance(Duration::from_secs(5)).await;
        }
        let committed = store
            .sample_traffic(batch(
                AT + step * 5,
                vec![reading("l3", None, (step as u64 + 1) * 10, 0)],
            ))
            .await
            .unwrap();
        let changed = match (&previous, &committed) {
            (None, None) => false,
            (Some(previous), Some(committed)) => !Arc::ptr_eq(previous, committed),
            _ => true,
        };
        assert_eq!(changed, step == 6 || step == 12);
        previous = committed;
        let expected_commits = step / 6;
        assert_eq!(version().await, initial + expected_commits);
    }
}

#[tokio::test(start_paused = true)]
async fn capacity_flush_receipts_retire_only_durable_proxy_counters() {
    let store = Store::open(":memory:").await.unwrap();
    let meter = ProxyMeter::default();
    let first = meter.counter("10.0.0.1".parse().unwrap(), "node");
    first.record(10, true);
    // The initial counter has the shortest IPv4 and source identity in this
    // fixture. Calculate a lower bound per row and create only enough rows
    // to exceed the real two-sample reserve limit, not an arbitrary 10,000.
    let empty = reserve(&[batch(AT, vec![])]);
    let per_counter = reserve(&[proxy_batch(AT, &meter)]) - empty;
    let base = reserve(&[]);
    let count = ((MAX_BUFFER_RESERVE - 2 * empty + base) / (2 * per_counter) + 1) as usize;
    let mut counters = vec![first];
    counters.extend((1..count).map(|index| {
        let ip = std::net::Ipv4Addr::from(0x0a00_0001 + index as u32);
        let counter = meter.counter(ip.into(), "node");
        counter.record(10, true);
        counter
    }));
    let initial = proxy_batch(AT, &meter);
    let initial_reserve = reserve(std::slice::from_ref(&initial));
    assert!(initial_reserve <= MAX_BUFFER_RESERVE);
    assert!(initial_reserve * 2 - base > MAX_BUFFER_RESERVE);
    assert!(memory_bytes(&initial) * 2 <= MAX_BUFFER_BYTES);
    assert!(store.sample_traffic(initial).await.unwrap().is_none());
    counters[0].record(3, true);
    drop(counters);
    tokio::time::advance(Duration::from_secs(5)).await;
    store
        .with_connection(|connection| {
            connection.execute_batch(
                "CREATE TRIGGER fail_capacity_flush BEFORE INSERT ON traffic_checkpoints
                 BEGIN SELECT RAISE(ABORT,'injected write failure'); END;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(
        store
            .sample_traffic(proxy_batch(AT + 5, &meter))
            .await
            .is_err()
    );
    assert!(store.traffic_buffer.lock().await.committed.is_none());
    assert_eq!(meter.snapshot().len(), count);
    store
        .with_connection(|connection| {
            connection.execute_batch("DROP TRIGGER fail_capacity_flush")?;
            Ok(())
        })
        .await
        .unwrap();
    let early = store
        .sample_traffic(proxy_batch(AT + 5, &meter))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(store.traffic_buffer.lock().await.pending.len(), 1);
    early.acknowledge("another-boot", &meter);
    assert_eq!(meter.snapshot().len(), count);
    early.acknowledge("boot", &meter);
    assert_eq!(meter.snapshot().len(), 1);
    assert_eq!(
        meter.snapshot()[0].upload,
        13,
        "uncommitted bytes stay alive"
    );

    let new_ip = "10.1.0.1".parse().unwrap();
    let new_counter = meter.counter(new_ip, "new-node");
    new_counter.record(7, true);
    drop(new_counter);
    tokio::time::advance(Duration::from_secs(30)).await;
    let timed = store
        .sample_traffic(proxy_batch(AT + 35, &meter))
        .await
        .unwrap()
        .unwrap();
    timed.acknowledge("boot", &meter);
    assert!(meter.snapshot().is_empty());
    assert_eq!(meter.lost(), (0, 0));
    let new_client = client_id("office", "10.1.0.1");
    let attributed: String = store
        .with_connection(move |connection| {
            Ok(connection.query_row(
                "SELECT upload FROM traffic_totals WHERE client_id=?1 AND node='new-node'",
                [new_client],
                |row| row.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(attributed, "7");

    let replacement = meter.counter("10.0.0.1".parse().unwrap(), "node");
    replacement.record(10, true);
    drop(replacement);
    early.acknowledge("boot", &meter);
    assert_eq!(
        meter.snapshot().len(),
        1,
        "old receipts cannot retire a new incarnation"
    );
}

#[tokio::test]
async fn direct_commits_leave_receipts_for_the_next_collection() {
    let store = Store::open(":memory:").await.unwrap();
    let meter = ProxyMeter::default();
    let counter = meter.counter("10.0.0.2".parse().unwrap(), "node");
    counter.record(11, true);
    store.record_traffic(proxy_batch(AT, &meter)).await.unwrap();
    drop(counter);
    let committed = store
        .sample_traffic(proxy_batch(AT + 5, &meter))
        .await
        .unwrap()
        .unwrap();
    committed.acknowledge("boot", &meter);
    assert!(meter.snapshot().is_empty());
    // The repeated pending sample has the same source/checkpoint and adds no bytes.
    store.flush_traffic().await.unwrap();
    let report = store.traffic(query(&[])).await.unwrap();
    assert_eq!(report["lifetime"]["proxy_upload_bytes"], "11");
}

#[tokio::test]
async fn failed_flush_rolls_back_keeps_all_samples_and_retries_exactly_once() {
    let store = Store::open(":memory:").await.unwrap();
    store
        .sample_traffic(batch(AT + 55, vec![reading("l3", None, 10, 20)]))
        .await
        .unwrap();
    store
        .sample_traffic(batch(AT + 65, vec![reading("l3", None, 30, 50)]))
        .await
        .unwrap();
    let before = store.traffic(query(&[])).await.unwrap();
    store
        .with_connection(|connection| {
            connection.execute_batch(
                "CREATE TRIGGER fail_traffic BEFORE INSERT ON traffic_minutes
         WHEN NEW.minute % 3600 = 60 BEGIN SELECT RAISE(ABORT,'injected write failure'); END;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(store.flush_traffic().await.is_err());
    assert_eq!(store.traffic_buffer.lock().await.pending.len(), 2);
    let stored: i64 =
        store
            .with_connection(|connection| {
                Ok(connection
                    .query_row("SELECT COUNT(*) FROM traffic_totals", [], |row| row.get(0))?)
            })
            .await
            .unwrap();
    assert_eq!(
        stored, 0,
        "failed second bucket must roll back the first bucket too"
    );
    assert_eq!(before, store.traffic(query(&[])).await.unwrap());
    store
        .with_connection(|connection| {
            connection.execute_batch("DROP TRIGGER fail_traffic")?;
            Ok(())
        })
        .await
        .unwrap();
    store.flush_traffic().await.unwrap();
    store.flush_traffic().await.unwrap();
    assert_eq!(before, store.traffic(query(&[])).await.unwrap());
}

#[tokio::test]
async fn retirement_and_counter_wrap_match_durable_replay() {
    let store = Store::open(":memory:").await.unwrap();
    store
        .record_traffic(batch(AT, vec![reading("l3", None, u64::MAX - 2, 0)]))
        .await
        .unwrap();
    let mut sample = batch(AT + 5, vec![reading("l3", None, 4, 0)]);
    sample.active_sources = Some(BTreeSet::from(["l3".into()]));
    store.sample_traffic(sample).await.unwrap();
    let mut retired = batch(AT + 10, vec![]);
    retired.active_sources = Some(BTreeSet::new());
    store.sample_traffic(retired).await.unwrap();
    let mut returned = batch(AT + 15, vec![reading("l3", None, 3, 0)]);
    returned.active_sources = Some(BTreeSet::from(["l3".into()]));
    store.sample_traffic(returned).await.unwrap();
    let before = store.traffic(query(&[])).await.unwrap();
    store.flush_traffic().await.unwrap();
    assert_eq!(before, store.traffic(query(&[])).await.unwrap());
    assert_eq!(
        before["lifetime"]["upload_bytes"],
        (u128::from(u64::MAX) + 8).to_string()
    );
}

#[tokio::test]
async fn invalid_samples_do_not_poison_pending_flushes() {
    let store = Store::open(":memory:").await.unwrap();
    store
        .sample_traffic(batch(AT, vec![reading("l3", None, 10, 20)]))
        .await
        .unwrap();
    let mut invalid = batch(AT + 5, vec![reading("bad", None, 100, 200)]);
    invalid.readings[0].ip = "invalid-ip".into();
    assert!(store.sample_traffic(invalid).await.is_err());
    assert_eq!(store.traffic_buffer.lock().await.pending.len(), 1);
    store.flush_traffic().await.unwrap();
    assert_eq!(
        store.traffic(query(&[])).await.unwrap()["lifetime"]["upload_bytes"],
        "10"
    );
}

#[tokio::test]
async fn stale_writer_is_reported_even_when_sampling_continues() {
    let store = Store::open(":memory:").await.unwrap();
    store
        .sample_traffic(batch(AT, vec![reading("l3", None, 10, 0)]))
        .await
        .unwrap();
    store
        .sample_traffic(batch(AT + 50, vec![reading("l3", None, 20, 0)]))
        .await
        .unwrap();
    let metrics = store.traffic_metrics(AT + 50).await.unwrap();
    assert!(metrics.contains("xgateway_traffic_collection_up 0\n"));
    assert!(metrics.contains("xgateway_traffic_pending_samples 2\n"));
    assert!(metrics.contains("xgateway_traffic_last_persisted_timestamp_seconds 0\n"));
}

#[tokio::test]
async fn cancelled_flush_still_finishes_commit_and_clears_the_buffer() {
    let store = Store::open(":memory:").await.unwrap();
    let meter = ProxyMeter::default();
    let counter = meter.counter("10.0.0.2".parse().unwrap(), "node");
    counter.record(100, true);
    drop(counter);
    store.sample_traffic(proxy_batch(AT, &meter)).await.unwrap();
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder_store = store.clone();
    let holder = tokio::spawn(async move {
        holder_store
            .with_connection(move |_| {
                let _ = locked_tx.send(());
                release_rx.recv_timeout(Duration::from_secs(5))?;
                Ok(())
            })
            .await
    });
    locked_rx.await.unwrap();
    let flush_store = store.clone();
    let flush = tokio::spawn(async move { flush_store.flush_traffic().await });
    tokio::time::timeout(Duration::from_secs(2), async {
        while store.traffic_buffer.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    flush.abort();
    assert!(flush.await.unwrap_err().is_cancelled());
    release_tx.send(()).unwrap();
    holder.await.unwrap().unwrap();
    let report = store.traffic(query(&[])).await.unwrap();
    assert_eq!(report["lifetime"]["proxy_upload_bytes"], "100");
    assert!(store.traffic_buffer.lock().await.pending.is_empty());
    let receipt = store
        .sample_traffic(proxy_batch(AT, &meter))
        .await
        .unwrap()
        .unwrap();
    receipt.acknowledge("boot", &meter);
    assert!(meter.snapshot().is_empty());
    store.flush_traffic().await.unwrap();
    assert_eq!(report, store.traffic(query(&[])).await.unwrap());
}

#[tokio::test]
async fn sustained_write_failure_does_not_grow_the_buffer_without_bound() {
    let store = Store::open(":memory:").await.unwrap();
    store
        .with_connection(|connection| {
            connection.execute_batch(
                "CREATE TRIGGER fail_traffic BEFORE INSERT ON traffic_health
         BEGIN SELECT RAISE(ABORT,'injected write failure'); END;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    for step in 0..MAX_BUFFER_SAMPLES {
        store
            .sample_traffic(batch(
                AT + step as i64 * 5,
                vec![reading("l3", None, step as u64 + 1, 0)],
            ))
            .await
            .unwrap();
    }
    for _ in 0..5 {
        assert!(
            store
                .sample_traffic(batch(AT + 400, vec![reading("l3", None, 100, 0)]))
                .await
                .is_err()
        );
        assert_eq!(
            store.traffic_buffer.lock().await.pending.len(),
            MAX_BUFFER_SAMPLES
        );
    }
    store
        .with_connection(|connection| {
            connection.execute_batch("DROP TRIGGER fail_traffic")?;
            Ok(())
        })
        .await
        .unwrap();
    store.flush_traffic().await.unwrap();
    // Bytes that were not admitted remain in the owner's cumulative counter.
    store
        .sample_traffic(batch(AT + 405, vec![reading("l3", None, 100, 0)]))
        .await
        .unwrap();
    store.flush_traffic().await.unwrap();
    assert_eq!(
        store.traffic(query(&[])).await.unwrap()["lifetime"]["upload_bytes"],
        "100"
    );
}

#[tokio::test]
async fn expiry_cleanup_runs_every_five_minutes_instead_of_every_sample() {
    let store = Store::open(":memory:").await.unwrap();
    store
        .record_traffic(batch(
            AT - MINUTE_RETENTION_SECONDS + 60,
            vec![reading("old", None, 1, 0)],
        ))
        .await
        .unwrap();
    for seconds in [0, 120, 300] {
        store
            .sample_traffic(batch(
                AT + seconds,
                vec![reading("new", None, seconds as u64 + 1, 0)],
            ))
            .await
            .unwrap();
        store.flush_traffic().await.unwrap();
        let old_rows: i64 = store
            .with_connection(|connection| {
                Ok(connection.query_row(
                    "SELECT COUNT(*) FROM traffic_minutes WHERE minute < ?1",
                    [AT],
                    |row| row.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(old_rows, i64::from(seconds < 300));
    }
}

#[tokio::test]
async fn lifetime_admission_limits_are_identical_before_and_after_flush() {
    let store = Store::open(":memory:").await.unwrap();
    store.with_connection(|connection| {
        connection.execute(
            "WITH RECURSIVE clients(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM clients WHERE n<16383)
             INSERT INTO traffic_clients SELECT 'client-'||n,'legacy','ip-'||n,NULL,NULL,?1,?1 FROM clients", [AT])?;
        Ok(())
    }).await.unwrap();
    store
        .sample_traffic(batch(AT + 5, vec![reading("new", None, 100, 200)]))
        .await
        .unwrap();
    let before = store.traffic(query(&[])).await.unwrap();
    assert_eq!(before["status"]["attribution_limited"], true);
    assert_eq!(before["status"]["l3_unattributed_upload_bytes"], "100");
    assert_eq!(before["lifetime"]["upload_bytes"], "0");
    store.flush_traffic().await.unwrap();
    assert_eq!(before, store.traffic(query(&[])).await.unwrap());
}

#[tokio::test]
async fn queued_reports_do_not_block_sampling_or_commits() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(directory.path().join("traffic.db"))
        .await
        .unwrap();
    store
        .sample_traffic(batch(AT, vec![reading("l3", None, 100, 0)]))
        .await
        .unwrap();
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder_store = store.clone();
    let holder = tokio::spawn(async move {
        holder_store
            .with_traffic_reader(move |_| {
                let _ = locked_tx.send(());
                release_rx.recv_timeout(Duration::from_secs(5))?;
                Ok(())
            })
            .await
    });
    locked_rx.await.unwrap();
    let report_store = store.clone();
    let report = tokio::spawn(async move { report_store.traffic(query(&[])).await });
    tokio::task::yield_now().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        store
            .sample_traffic(batch(AT + 5, vec![reading("l3", None, 150, 0)]))
            .await
            .unwrap();
        store.flush_traffic().await.unwrap();
    })
    .await
    .expect("queued reports blocked the writer");
    release_tx.send(()).unwrap();
    holder.await.unwrap().unwrap();
    assert_eq!(
        report.await.unwrap().unwrap()["lifetime"]["upload_bytes"],
        "150"
    );
}

#[tokio::test]
async fn reports_and_metrics_share_a_prepared_overlay_until_the_next_sample() {
    let store = Store::open(":memory:").await.unwrap();
    store
        .sample_traffic(batch(AT, vec![reading("l3", None, 10, 20)]))
        .await
        .unwrap();
    store.traffic(query(&[])).await.unwrap();
    let snapshot = store.traffic_buffer.lock().await.snapshot();
    let first = snapshot
        .cached
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .value
        .clone();
    // Control metadata reads use the same Store helper as actual writes.
    store
        .with_connection(|connection| {
            connection.query_row("SELECT COUNT(*) FROM traffic_clients", [], |row| {
                row.get::<_, i64>(0)
            })?;
            Ok(())
        })
        .await
        .unwrap();
    store.traffic_metrics(AT).await.unwrap();
    let again = snapshot
        .cached
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .value
        .clone();
    assert!(Arc::ptr_eq(&first, &again));
    store
        .sample_traffic(batch(AT + 5, vec![reading("l3", None, 30, 50)]))
        .await
        .unwrap();
    let next = store.traffic_buffer.lock().await.snapshot();
    assert!(!Arc::ptr_eq(&snapshot, &next));
    let before = store.traffic(query(&[])).await.unwrap();
    assert_eq!(before["lifetime"]["upload_bytes"], "30");
    store.flush_traffic().await.unwrap();
    assert_eq!(before, store.traffic(query(&[])).await.unwrap());
}

#[tokio::test]
async fn prepared_overlay_observes_database_changes_with_no_new_sample() {
    let directory = tempfile::tempdir().unwrap();
    for path in [
        std::path::PathBuf::from(":memory:"),
        directory.path().join("traffic.db"),
    ] {
        let store = Store::open(&path).await.unwrap();
        let mut initial = reading("l3", None, 10, 0);
        initial.mac = Some("initial".into());
        store
            .record_traffic(batch(AT, vec![initial]))
            .await
            .unwrap();
        store
            .sample_traffic(batch(AT + 5, vec![reading("l3", None, 30, 0)]))
            .await
            .unwrap();
        assert_eq!(
            store.traffic(query(&[])).await.unwrap()["clients"][0]["mac"],
            "initial"
        );
        if path == std::path::Path::new(":memory:") {
            store
                .with_connection(|connection| {
                    connection.execute("UPDATE traffic_clients SET mac='changed'", [])?;
                    Ok(())
                })
                .await
                .unwrap();
        } else {
            // An external SQLite connection does not bump Store's revision.
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute("UPDATE traffic_clients SET mac='changed'", [])
                .unwrap();
        }
        let before = store.traffic(query(&[])).await.unwrap();
        assert_eq!(before["clients"][0]["mac"], "changed");
        assert_eq!(before["lifetime"]["upload_bytes"], "30");
        store.flush_traffic().await.unwrap();
        assert_eq!(before, store.traffic(query(&[])).await.unwrap());
    }
}

#[tokio::test]
async fn coalesced_overlay_preserves_minute_user_attribution_and_multiple_wraps() {
    let store = Store::open(":memory:").await.unwrap();
    for (at, user, upload) in [
        (AT + 55, "alice", u64::MAX),
        (AT + 65, "bob", 0),
        (AT + 75, "alice", u64::MAX),
    ] {
        let mut value = reading("proxy", Some("node-a"), upload, 0);
        value.user_id = Some(user.into());
        store.sample_traffic(batch(at, vec![value])).await.unwrap();
    }
    let mut reports = Vec::new();
    for filter in [&[][..], &[("user_id", "alice")], &[("user_id", "bob")]] {
        let q = query(filter);
        reports.push((q.clone(), store.traffic(q).await.unwrap()));
    }
    assert_eq!(
        reports[0].1["lifetime"]["proxy_upload_bytes"],
        (u128::from(u64::MAX) * 2 + 1).to_string()
    );
    assert_eq!(reports[2].1["lifetime"]["proxy_upload_bytes"], "1");
    store.flush_traffic().await.unwrap();
    for (q, before) in reports {
        assert_eq!(before, store.traffic(q).await.unwrap());
    }
}

#[tokio::test]
async fn cached_overlay_and_database_snapshot_remain_consistent_during_external_commits() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("traffic.db");
    let store = Store::open(&path).await.unwrap();
    store
        .record_traffic(batch(AT, vec![reading("l3", None, 1, 0)]))
        .await
        .unwrap();
    store
        .sample_traffic(batch(AT + 5, vec![reading("l3", None, 10_000, 0)]))
        .await
        .unwrap();
    store.traffic(query(&[])).await.unwrap();
    let writer = tokio::task::spawn_blocking(move || {
        let mut connection = rusqlite::Connection::open(path).unwrap();
        connection.busy_timeout(Duration::from_secs(5)).unwrap();
        for upload in 2..=200 {
            let tx = connection.transaction().unwrap();
            tx.execute(
                "UPDATE traffic_checkpoints SET upload=?1 WHERE source='l3'",
                [upload.to_string()],
            )
            .unwrap();
            tx.execute("UPDATE traffic_totals SET upload=?1", [upload.to_string()])
                .unwrap();
            tx.commit().unwrap();
        }
    });
    for _ in 0..200 {
        assert_eq!(
            store.traffic(query(&[])).await.unwrap()["lifetime"]["upload_bytes"],
            "10000"
        );
    }
    writer.await.unwrap();
    store.flush_traffic().await.unwrap();
    assert_eq!(
        store.traffic(query(&[])).await.unwrap()["lifetime"]["upload_bytes"],
        "10000"
    );
}

#[test]
fn client_identity_encoding_preserves_existing_database_keys() {
    assert_eq!(
        client_id("office", "10.0.0.2"),
        "cip_af303bfa448346d34a7a5f9b9f5358a23b6b0e0c3f9647dfc5cf39f34413ccfa"
    );
}
