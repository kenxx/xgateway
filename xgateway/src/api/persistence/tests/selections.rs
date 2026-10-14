use super::*;

#[tokio::test]
async fn selections_publish_revision_audit_and_outbox_together() {
    let store = memory().await;
    let op = pending(&store, None, 100).await;
    let intent = store
        .prepare_selection(SelectionMutation {
            group: "proxy".into(),
            member: Some("hk".into()),
            expected_generation: 1,
            expected_revision: 0,
            operation_id: op.id.clone(),
            now: 101,
        })
        .await
        .unwrap();
    assert_eq!(
        store.selection("proxy").await.unwrap(),
        SelectionState {
            member: None,
            revision: 0
        }
    );
    assert_eq!(store.metadata().await.unwrap().control_revision, 0);
    assert_eq!(store.metadata().await.unwrap().published_frontier, 0);
    assert!(store.events_after(0, vec![]).await.unwrap().is_empty());
    let completed = store
        .publish_intent(&intent.id, json!({"selected":"hk"}), 102)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(completed.status, OperationStatus::Succeeded);
    assert_eq!(
        store.selection("proxy").await.unwrap(),
        SelectionState {
            member: Some("hk".into()),
            revision: 1
        }
    );
    assert_eq!(store.metadata().await.unwrap().control_revision, 1);
    let events = store.events_after(0, vec![]).await.unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, "selection.changed");
    assert_eq!(events[0].data["outcome"], "applied");
}

#[tokio::test]
async fn same_control_domain_is_fenced_but_unrelated_domains_progress() {
    let store = memory().await;
    let first = store.prepare_intent(intent("host:nft", 100)).await.unwrap();
    assert_eq!(
        code(store.ensure_domain_ready("host:nft").await.unwrap_err()),
        "not_ready"
    );
    assert_eq!(
        code(store.ensure_domain_ready("config").await.unwrap_err()),
        "not_ready"
    );
    store.ensure_domain_ready("selection:other").await.unwrap();
    assert_eq!(
        code(
            store
                .prepare_intent(intent("host:nft", 101))
                .await
                .unwrap_err()
        ),
        "not_ready"
    );
    let second = store
        .prepare_intent(intent("selection:other", 101))
        .await
        .unwrap();
    store
        .publish_intent(&second.id, Value::Null, 102)
        .await
        .unwrap();
    assert_eq!(store.metadata().await.unwrap().control_revision, 2);
    assert_eq!(store.metadata().await.unwrap().published_frontier, 0);
    assert!(store.events_after(0, vec![]).await.unwrap().is_empty());
    store
        .publish_intent(&first.id, Value::Null, 103)
        .await
        .unwrap();
    assert_eq!(store.metadata().await.unwrap().control_revision, 2);
    assert_eq!(store.metadata().await.unwrap().published_frontier, 2);
    let events = store.events_after(0, vec![]).await.unwrap();
    assert!(events[0].id.ends_with(":1"));
    assert!(events[1].id.ends_with(":2"));
}

#[tokio::test]
async fn failed_intent_unblocks_frontier_without_publishing_selection() {
    let store = memory().await;
    let op = pending(&store, None, 100).await;
    let intent = store
        .prepare_selection(SelectionMutation {
            group: "proxy".into(),
            member: Some("hk".into()),
            expected_generation: 1,
            expected_revision: 0,
            operation_id: op.id,
            now: 101,
        })
        .await
        .unwrap();
    store
        .fail_intent(
            &intent.id,
            ApiError::new("dependency_unavailable", "publication failed", 503),
            102,
        )
        .await
        .unwrap();
    assert_eq!(store.selection("proxy").await.unwrap().member, None);
    assert_eq!(store.metadata().await.unwrap().control_revision, 0);
    assert_eq!(
        store.events_after(0, vec![]).await.unwrap()[0].data["outcome"],
        "failed"
    );
    let next = store
        .prepare_intent(intent_for_selection(103))
        .await
        .unwrap();
    assert_eq!(next.control_revision, 2);
}
fn intent_for_selection(now: i64) -> NewIntent {
    intent("selection:proxy", now)
}

#[tokio::test]
async fn selection_cas_and_delete_preserve_nonreused_revision() {
    let store = memory().await;
    let op = pending(&store, None, 100).await;
    let first = store
        .prepare_selection(SelectionMutation {
            group: "proxy".into(),
            member: Some("hk".into()),
            expected_generation: 1,
            expected_revision: 0,
            operation_id: op.id,
            now: 101,
        })
        .await
        .unwrap();
    store
        .publish_intent(&first.id, Value::Null, 102)
        .await
        .unwrap();
    let op = pending(&store, None, 103).await;
    let request = SelectionMutation {
        group: "proxy".into(),
        member: None,
        expected_generation: 1,
        expected_revision: 0,
        operation_id: op.id.clone(),
        now: 104,
    };
    assert_eq!(
        code(store.prepare_selection(request.clone()).await.unwrap_err()),
        "selection_conflict"
    );
    let deleted = store
        .prepare_selection(SelectionMutation {
            expected_revision: 1,
            ..request
        })
        .await
        .unwrap();
    store
        .publish_intent(&deleted.id, Value::Null, 105)
        .await
        .unwrap();
    assert_eq!(
        store.selection("proxy").await.unwrap(),
        SelectionState {
            member: None,
            revision: 2
        }
    );
    assert!(store.store().load_selections().await.unwrap().is_empty());
}

#[tokio::test]
async fn selection_noop_does_not_advance_group_or_global_revision() {
    let store = memory().await;
    let other = store
        .prepare_intent(intent("host:other", 100))
        .await
        .unwrap();
    store
        .publish_intent(&other.id, Value::Null, 101)
        .await
        .unwrap();
    let op = pending(&store, None, 102).await;
    let noop = store
        .prepare_selection(SelectionMutation {
            group: "proxy".into(),
            member: None,
            expected_generation: 1,
            expected_revision: 0,
            operation_id: op.id,
            now: 103,
        })
        .await
        .unwrap();
    store
        .publish_intent(&noop.id, Value::Null, 104)
        .await
        .unwrap();
    assert_eq!(store.metadata().await.unwrap().control_revision, 1);
    assert_eq!(store.selection("proxy").await.unwrap().revision, 0);
}
