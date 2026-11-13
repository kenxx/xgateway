use super::*;

#[test]
fn event_cursor_has_one_wire_encoding_and_rejects_duplicate_epochs() {
    let cursor = EventCursor {
        epoch: "events_test".into(),
        sequence: u64::MAX,
    };
    let wire = format!("events_test:{}", u64::MAX);
    assert_eq!(cursor.to_string(), wire);
    assert_eq!(EventCursor::parse(&wire).unwrap(), cursor);
    assert_eq!(serde_json::to_value(&cursor).unwrap(), json!(wire));
    assert_eq!(
        serde_json::from_value::<EventCursor>(json!(wire)).unwrap(),
        cursor
    );
    for invalid in [
        "events_test:events_test:1",
        "events_test:+1",
        ":1",
        "events_test:",
        "events_test:18446744073709551616",
    ] {
        assert_eq!(EventCursor::parse(invalid).unwrap_err().http_status, 400);
    }
}

#[tokio::test]
async fn repeated_pure_reads_do_not_run_history_retention() {
    let directory = tempfile::tempdir().unwrap();
    let store = ControlStore::open(
        Store::open(directory.path().join("reads.db"))
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    store
        .append_change(intent("host:old", 100), "observed", None)
        .await
        .unwrap();
    for _ in 0..96 {
        let metadata = store.metadata().await.unwrap();
        assert_eq!(metadata.pruned_through, 0);
    }
    assert_eq!(store.events_after(0, vec![]).await.unwrap().len(), 1);
    // Retention still runs explicitly; only unrelated reads lost that side effect.
    assert_eq!(store.prune(crate::api::now()).await.unwrap(), 1);
}

#[tokio::test]
async fn replay_epoch_range_filters_and_suppressed_rows_preserve_checkpoint() {
    let store = memory().await;
    let mut request = intent("host:nft", 100);
    request.event_type = None;
    store
        .append_change(request, "observed", None)
        .await
        .unwrap();
    store
        .append_change(intent("host:route", 101), "observed", None)
        .await
        .unwrap();
    let metadata = store.metadata().await.unwrap();
    assert_eq!(metadata.published_frontier, 2);
    let replay = store
        .open_replay(
            Some(&metadata.event_epoch),
            Some(0),
            vec!["selection".into()],
            102,
        )
        .await
        .unwrap();
    assert!(replay.events.is_empty());
    assert_eq!(replay.frontier, 2);
    assert_eq!(
        code(
            store
                .open_replay(Some("wrong"), Some(0), vec![], 102)
                .await
                .unwrap_err()
        ),
        "event_epoch_mismatch"
    );
    assert_eq!(
        code(store.events_after(3, vec![]).await.unwrap_err()),
        "invalid_argument"
    );
}

#[tokio::test]
async fn replay_pin_blocks_pruning_and_exact_pruned_frontier_is_valid() {
    let store = memory().await;
    store
        .append_change(intent("host:nft", 100), "observed", None)
        .await
        .unwrap();
    store
        .append_change(intent("host:route", 101), "observed", None)
        .await
        .unwrap();
    let now = RETENTION_SECONDS + 200;
    let replay = store.open_replay(None, Some(0), vec![], now).await.unwrap();
    assert_eq!(store.prune(now).await.unwrap(), 0);
    store.release_pin(&replay.pin_id).await.unwrap();
    assert_eq!(store.prune(now).await.unwrap(), 2);
    let metadata = store.metadata().await.unwrap();
    assert_eq!(metadata.pruned_through, 2);
    assert_eq!(metadata.published_frontier, 2);
    assert_eq!(
        code(store.events_after(1, vec![]).await.unwrap_err()),
        "event_history_expired"
    );
    assert!(store.events_after(2, vec![]).await.unwrap().is_empty());
    store
        .append_change(intent("host:sysctl", now), "observed", None)
        .await
        .unwrap();
    assert_eq!(store.events_after(2, vec![]).await.unwrap().len(), 1);
}

#[tokio::test]
async fn expired_pins_release_retention_and_pending_records_are_not_pruned() {
    let store = memory().await;
    let old = pending(&store, Some("old"), 100).await;
    store
        .finish_operation(&old.id, Ok(Value::Null), 101)
        .await
        .unwrap();
    let running = pending(&store, Some("running"), 100).await;
    let pending_intent = store
        .prepare_intent(intent("host:pending", 102))
        .await
        .unwrap();
    let now = RETENTION_SECONDS + 200;
    let replay = store.open_replay(None, Some(0), vec![], now).await.unwrap();
    assert!(!replay.pin_id.is_empty());
    store.prune(now + 60).await.unwrap();
    assert!(store.operation(&old.id).await.unwrap().is_none());
    assert!(store.operation(&running.id).await.unwrap().is_some());
    assert_eq!(
        store.pending_intents().await.unwrap()[0].id,
        pending_intent.id
    );
    let replacement = store
        .accept_operation(operation(Some("old"), now + 61))
        .await
        .unwrap();
    assert!(!replacement.replayed);
    assert_ne!(replacement.operation.id, old.id);
}
