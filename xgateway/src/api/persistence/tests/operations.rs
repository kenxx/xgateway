use super::*;

#[test]
fn canonical_signature_ignores_wait_and_object_order() {
    let a = canonical_request_signature(
        "post",
        "/api/v1/config/reload",
        &[("wait".into(), "30".into()), ("a".into(), "b".into())],
        &json!({"z":1,"a":{"b":2,"a":3}}),
    );
    let b = canonical_request_signature(
        "POST",
        "/api/v1/config/reload",
        &[("a".into(), "b".into())],
        &json!({"a":{"a":3,"b":2},"z":1}),
    );
    assert_eq!(a, b);
    assert_ne!(
        canonical_request_signature("POST", "/test", &[], &json!({"ordered":[1,2]})),
        canonical_request_signature("POST", "/test", &[], &json!({"ordered":[2,1]}))
    );
    assert_eq!(
        a,
        "4e55a762666ffe0b9a4476a39267ad59194bfa1a89b0acf267cfbad5844e4c58"
    );
    assert_ne!(
        a,
        canonical_request_signature("DELETE", "/api/v1/config/reload", &[], &Value::Null)
    );
}

#[tokio::test]
async fn atomic_concurrent_idempotency_has_one_operation() {
    let store = memory().await;
    let mut tasks = Vec::new();
    for _ in 0..32 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .accept_operation(operation(Some("key"), 100))
                .await
                .unwrap()
        }));
    }
    let mut ids = std::collections::HashSet::new();
    let mut new = 0;
    for task in tasks {
        let result = task.await.unwrap();
        ids.insert(result.operation.id);
        new += usize::from(!result.replayed);
    }
    assert_eq!(ids.len(), 1);
    assert_eq!(new, 1);
}

#[tokio::test]
async fn idempotency_is_actor_scoped_and_signatures_conflict() {
    let store = memory().await;
    let original = store
        .accept_operation(operation(Some("key"), 100))
        .await
        .unwrap();
    let mut conflicting = operation(Some("key"), 101);
    conflicting.signature = "other".into();
    assert_eq!(
        code(store.accept_operation(conflicting).await.unwrap_err()),
        "idempotency_conflict"
    );
    let mut other = operation(Some("key"), 101);
    other.actor = "api:reader".into();
    assert_ne!(
        store.accept_operation(other).await.unwrap().operation.id,
        original.operation.id
    );
}

#[tokio::test]
async fn idempotency_replays_terminal_failure_before_resource_checks() {
    let store = memory().await;
    let op = pending(&store, Some("key"), 100).await;
    let completed = store
        .finish_operation(
            &op.id,
            Err(ApiError::new("not_found", "old session disappeared", 404)),
            101,
        )
        .await
        .unwrap();
    let replay = store
        .accept_operation(operation(Some("key"), 102))
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation, completed);
}

#[tokio::test]
async fn fast_retry_lookup_needs_no_execution_slot_and_preserves_conflicts() {
    let store = memory().await;
    assert!(
        store
            .replay_operation("api:admin", "key", "signature")
            .await
            .unwrap()
            .is_none()
    );
    let first = store
        .accept_operation(operation(Some("key"), 100))
        .await
        .unwrap();
    let replay = store
        .replay_operation("api:admin", "key", "signature")
        .await
        .unwrap()
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation.id, first.operation.id);
    assert_eq!(
        code(
            store
                .replay_operation("api:admin", "key", "different")
                .await
                .unwrap_err()
        ),
        "idempotency_conflict"
    );
    assert!(
        store
            .replay_operation("api:other", "key", "signature")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn operations_enforce_terminal_state_and_final_timestamps() {
    let store = memory().await;
    let op = pending(&store, None, 100).await;
    assert!(
        store
            .start_operation(&op.id, "executing", 101)
            .await
            .is_err()
    );
    let finished = store
        .finish_operation(&op.id, Ok(json!({"done":true})), 102)
        .await
        .unwrap();
    assert_eq!(finished.status, OperationStatus::Succeeded);
    assert_eq!(
        finished.finished_at.as_deref(),
        Some("1970-01-01T00:01:42Z")
    );
    assert!(store.set_phase(&op.id, "executing").await.is_err());
    assert!(
        store
            .finish_operation(&op.id, Ok(Value::Null), 103)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn invalid_key_does_not_create_operation() {
    let store = memory().await;
    for key in ["", "with space", "nonasciié", "\n"] {
        assert_eq!(
            code(
                store
                    .accept_operation(operation(Some(key), 100))
                    .await
                    .unwrap_err()
            ),
            "invalid_argument"
        );
    }
    assert!(
        store
            .accept_operation(operation(Some(&"a".repeat(129)), 100))
            .await
            .is_err()
    );
}
