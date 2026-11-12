//! Existing request HTTP contract tests.
use super::*;
#[tokio::test]
async fn duplicate_json_unknown_fields_duplicate_queries_and_bad_wait_reject_before_acceptance() {
    let fixture = fixture().await;
    let router = router(fixture.app, false);
    for (path, body) in [
        ("/api/v1/config/validate", r#"{"unknown":1}"#),
        (
            "/api/v1/config/reload",
            r#"{"candidate_id":"a","candidate_id":"b","expected_generation":1}"#,
        ),
        (
            "/api/v1/flows/terminate",
            r#"{"dry_run":true,"filter":{"target":"a","target":"b"}}"#,
        ),
        ("/api/v1/config/validate?wait=1&wait=1", "{}"),
        ("/api/v1/config/validate?wait=30s", "{}"),
        ("/api/v1/config/validate?wait=31", "{}"),
    ] {
        let (status, _) = json_response(
            router.clone(),
            request(Method::POST, path, Some(ADMIN), Some(body), None),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {body}");
    }
    assert_eq!(fixture.backend.executions.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn request_body_limits_and_content_type_are_enforced() {
    let fixture = fixture().await;
    let router = router(fixture.app, false);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/config/validate")
        .header("authorization", format!("Bearer {ADMIN}"))
        .header("x-request-id", "test-request")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _) = json_response(router.clone(), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let large = "a".repeat(256 * 1024 + 1);
    let (status, _) = json_response(
        router,
        request(
            Method::POST,
            "/api/v1/config/validate",
            Some(ADMIN),
            Some(&large),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(start_paused = true)]
async fn stalled_request_body_returns_a_documented_error_without_acceptance() {
    let fixture = fixture().await;
    let body = Body::from_stream(futures::stream::pending::<
        std::result::Result<bytes::Bytes, std::io::Error>,
    >());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/config/validate")
        .header("authorization", format!("Bearer {ADMIN}"))
        .header("x-request-id", "test-request")
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let (status, value) = json_response(router(fixture.app, false), req).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(value["error"]["code"], "request_timeout");
    assert!(crate::api::openapi::validate_fixture(&value, "Error"));
    assert!(
        crate::api::openapi::document()["paths"]["/config/validate"]["post"]["responses"]["408"]
            .is_object()
    );
    assert_eq!(fixture.backend.executions.load(Ordering::SeqCst), 0);
}
