//! Existing operations HTTP contract tests.
use super::*;
#[tokio::test]
async fn write_wait_returns_terminal_json_and_failed_operation_still_http_200() {
    let fixture = fixture().await;
    let router = router(fixture.app.clone(), false);
    let (status, body) = json_response(
        router.clone(),
        request(
            Method::POST,
            "/api/v1/config/validate?wait=1",
            Some(ADMIN),
            Some("{}"),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "succeeded");
    assert_eq!(body["result"]["actor"], "api:admin");
    fixture.backend.fail.store(true, Ordering::SeqCst);
    let (status, failed) = json_response(
        router.clone(),
        request(
            Method::POST,
            "/api/v1/config/validate?wait=1",
            Some(ADMIN),
            Some("{}"),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["error"]["http_status"], 503);
    let (status, polled) = json_response(
        router,
        request(
            Method::GET,
            &format!("/api/v1/operations/{}", failed["id"].as_str().unwrap()),
            Some(READ),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(polled, failed);
}
#[tokio::test]
async fn wait_zero_returns_location_and_disconnect_does_not_cancel_job() {
    let fixture = fixture().await;
    let gate = Arc::new(tokio::sync::Notify::new());
    *fixture.backend.execution_gate.lock().unwrap() = Some(gate.clone());
    let router = router(fixture.app, false);
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/api/v1/config/validate",
            Some(ADMIN),
            Some("{}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let location = response.headers()["location"].to_str().unwrap().to_owned();
    assert_eq!(response.headers()["retry-after"], "1");
    drop(response);
    let read = || {
        json_response(
            router.clone(),
            request(Method::GET, &location, Some(READ), None, None),
        )
    };
    let (status, pending) = read().await;
    assert_eq!(status, StatusCode::OK);
    assert!(matches!(
        pending["status"].as_str(),
        Some("pending" | "running")
    ));
    gate.notify_one();
    let body = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let (status, body) = read().await;
            assert_eq!(status, StatusCode::OK);
            if !matches!(body["status"].as_str(), Some("pending" | "running")) {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("operation should reach a durable terminal state");
    assert_eq!(body["status"], "succeeded");
    assert_eq!(fixture.backend.executions.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn semantic_idempotency_ignores_wait_and_json_order_but_conflicting_body_rejects() {
    let fixture = fixture().await;
    let router = router(fixture.app, false);
    let (status, first) = json_response(
        router.clone(),
        request(
            Method::PUT,
            "/api/v1/groups/proxy/selection?wait=1",
            Some(ADMIN),
            Some(r#"{"member":"hk1","expected_generation":1,"expected_selection_revision":"0"}"#),
            Some("selection-key"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, second) = json_response(
        router.clone(),
        request(
            Method::PUT,
            "/api/v1/groups/proxy/selection?wait=0",
            Some(ADMIN),
            Some(r#"{"expected_selection_revision":"0","expected_generation":1,"member":"hk1"}"#),
            Some("selection-key"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["id"], second["id"]);
    assert_eq!(fixture.backend.executions.load(Ordering::SeqCst), 1);
    let (status, conflict) = json_response(
        router,
        request(
            Method::PUT,
            "/api/v1/groups/proxy/selection",
            Some(ADMIN),
            Some(r#"{"member":"jp1","expected_generation":1,"expected_selection_revision":"0"}"#),
            Some("selection-key"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["error"]["code"], "idempotency_conflict");
}
#[tokio::test]
async fn idempotency_retry_bypasses_full_execution_queue() {
    let fixture = fixture().await;
    let router = router(fixture.app.clone(), false);
    let (status, first) = json_response(
        router.clone(),
        request(
            Method::POST,
            "/api/v1/config/validate?wait=1",
            Some(ADMIN),
            Some("{}"),
            Some("full-queue-key"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let _all_slots = fixture.app.reserve_job_slots().unwrap();
    let (status, replay) = json_response(
        router.clone(),
        request(
            Method::POST,
            "/api/v1/config/validate",
            Some(ADMIN),
            Some("{}"),
            Some("full-queue-key"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["id"], first["id"]);
    let (status, body) = json_response(
        router,
        request(
            Method::POST,
            "/api/v1/config/validate",
            Some(ADMIN),
            Some("{}"),
            Some("different-key"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["code"], "resource_limit");
    assert_eq!(fixture.backend.executions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn prepared_session_filter_is_frozen_and_retries_use_original_request_signature() {
    let fixture = fixture().await;
    let router = router(fixture.app, false);
    let body =
        r#"{"dry_run":false,"filter":{"target":"proxy"},"expected_generation":1,"max_sessions":3}"#;
    let (status, first) = json_response(
        router.clone(),
        request(
            Method::POST,
            "/api/v1/flows/terminate?wait=1",
            Some(ADMIN),
            Some(body),
            Some("filter-key"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        first["result"]["body"]["_accepted_ids"],
        json!(["frozen_session_1"])
    );
    fixture.backend.generation.store(2, Ordering::SeqCst);
    let (status, second) = json_response(
        router.clone(),
        request(
            Method::POST,
            "/api/v1/flows/terminate",
            Some(ADMIN),
            Some(body),
            Some("filter-key"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["id"], first["id"]);
    assert_eq!(
        second["result"]["body"]["_accepted_ids"],
        json!(["frozen_session_1"])
    );
    assert_eq!(fixture.backend.prepared.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.backend.executions.load(Ordering::SeqCst), 1);
    let (status, _) = json_response(
        router,
        request(
            Method::POST,
            "/api/v1/flows/terminate",
            Some(ADMIN),
            Some(r#"{"dry_run":true,"ids":["a"],"_accepted_ids":["b"]}"#),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn failed_acceptance_preparation_has_no_durable_operation_or_execution() {
    let fixture = fixture().await;
    fixture.backend.prepare_fail.store(true, Ordering::SeqCst);
    let (status, body) = json_response(
        router(fixture.app, false),
        request(
            Method::POST,
            "/api/v1/config/validate",
            Some(ADMIN),
            Some("{}"),
            Some("prepare-key"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "generation_conflict");
    assert_eq!(fixture.backend.executions.load(Ordering::SeqCst), 0);
    let count = fixture
        .control
        .store()
        .with_connection(|connection| {
            Ok(
                connection.query_row("SELECT COUNT(*) FROM control_operation", [], |row| {
                    row.get::<_, i64>(0)
                })?,
            )
        })
        .await
        .unwrap();
    assert_eq!(count, 0);
}
