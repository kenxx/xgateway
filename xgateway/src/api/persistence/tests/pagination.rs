use super::*;

async fn memory() -> ControlStore {
    ControlStore::open(Store::open(":memory:").await.unwrap())
        .await
        .unwrap()
}
fn change(now: i64, event: Option<&str>) -> NewIntent {
    NewIntent {
        domain: "test".into(),
        kind: "host".into(),
        action: "host.drift".into(),
        operation_id: None,
        expected_generation: 1,
        target_generation: None,
        advance_revision: false,
        actor: "system:test".into(),
        credential_revision: None,
        request_id: None,
        target: Value::Null,
        before: Value::Null,
        after: Value::Null,
        event_type: event.map(str::to_owned),
        now,
    }
}

#[tokio::test]
async fn frozen_replay_pages_do_not_include_later_events_and_filters_advance() {
    let store = memory().await;
    for i in 0..7 {
        store
            .append_change(
                change(100 + i, if i % 2 == 0 { Some("host.drift") } else { None }),
                "applied",
                None,
            )
            .await
            .unwrap();
    }
    let replay = store.open_replay(None, Some(0), vec![], 120).await.unwrap();
    assert_eq!(replay.frontier, 7);
    store
        .append_change(change(121, Some("host.reconciled")), "applied", None)
        .await
        .unwrap();
    let first = store
        .replay_page(&replay.pin_id, 0, vec!["selection".into()], 2, 122)
        .await
        .unwrap();
    assert!(first.events.is_empty());
    assert_eq!(first.through, 2);
    assert_eq!(first.frontier, 7);
    assert!(!first.complete);
    let second = store
        .replay_page(&replay.pin_id, first.through, vec![], 2, 123)
        .await
        .unwrap();
    assert_eq!(second.through, 4);
    assert_eq!(second.events.len(), 1);
    let third = store
        .replay_page(&replay.pin_id, second.through, vec![], 100, 124)
        .await
        .unwrap();
    assert_eq!(third.through, 7);
    assert!(third.complete);
    assert_eq!(third.events.len(), 2);
    let live = store
        .events_page(third.through, vec![], 100, 125)
        .await
        .unwrap();
    assert_eq!(live.events.len(), 1);
    assert_eq!(live.through, 8);
}

#[tokio::test]
async fn expired_replay_and_outside_range_cursors_fail_explicitly() {
    let store = memory().await;
    store
        .append_change(change(100, Some("host.drift")), "applied", None)
        .await
        .unwrap();
    let replay = store.open_replay(None, Some(0), vec![], 101).await.unwrap();
    let error = store
        .replay_page(&replay.pin_id, 2, vec![], 10, 102)
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<ApiError>().unwrap().code,
        "invalid_argument"
    );
    let error = store
        .replay_page(&replay.pin_id, 0, vec![], 10, 161)
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<ApiError>().unwrap().code,
        "cursor_expired"
    );
    store.release_pin(&replay.pin_id).await.unwrap();
    assert!(
        store
            .replay_page(&replay.pin_id, 0, vec![], 10, 102)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn changes_are_keyset_ordered_with_a_fixed_high_watermark() {
    let store = memory().await;
    for i in 0..4 {
        store
            .append_change(change(100 + i, Some("host.drift")), "applied", None)
            .await
            .unwrap();
    }
    let watermark = store.metadata().await.unwrap().published_frontier;
    let first = store.changes(0, Some(watermark), 2).await.unwrap();
    assert_eq!(first[0].id, "1");
    assert_eq!(first[1].id, "2");
    store
        .append_change(change(110, Some("host.drift")), "applied", None)
        .await
        .unwrap();
    let second = store.changes(2, Some(watermark), 2).await.unwrap();
    assert_eq!(second[0].id, "3");
    assert_eq!(second[1].id, "4");
    assert!(
        store
            .changes(4, Some(watermark), 2)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(store.changes(0, None, 0).await.is_err());
}

#[tokio::test]
async fn epoch_is_database_specific_and_future_schema_is_rejected() {
    let store = memory().await;
    let other = memory().await;
    assert_ne!(
        store.metadata().await.unwrap().event_epoch,
        other.metadata().await.unwrap().event_epoch
    );
    let raw = store.store().clone();
    raw.with_connection(|connection| {
        connection.execute("UPDATE control_schema_version SET version=3", [])?;
        Ok(())
    })
    .await
    .unwrap();
    assert!(ControlStore::open(raw).await.is_err());
}

#[tokio::test]
async fn token_rotation_retains_the_named_idempotency_principal() {
    let store = memory().await;
    let request = NewOperation {
        operation_type: "test".into(),
        actor: "api:admin".into(),
        credential_revision: Some("cred_1".into()),
        request_id: "req".into(),
        base_generation: 1,
        idempotency_key: Some("key".into()),
        signature: "same".into(),
        now: 100,
    };
    let first = store.accept_operation(request.clone()).await.unwrap();
    let next = store
        .accept_operation(NewOperation {
            credential_revision: Some("cred_2".into()),
            ..request
        })
        .await
        .unwrap();
    assert!(next.replayed);
    assert_eq!(first.operation.id, next.operation.id);
}
