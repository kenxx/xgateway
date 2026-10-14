//! Existing auth HTTP contract tests.
use super::*;
use crate::api::server::metrics_router;
#[tokio::test]
async fn bearer_auth_and_role_boundaries_apply_to_http_reads_writes_and_diagnostics() {
    let fixture = fixture().await;
    let router = router(fixture.app, false);
    for token in [None, Some("invalid")] {
        let (status, body) = json_response(
            router.clone(),
            request(Method::GET, "/api/v1/system", token, None, None),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"]["code"], "unauthorized");
    }
    let (status, body) = json_response(
        router.clone(),
        request(Method::GET, "/api/v1/system", Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["meta"]["config_generation"], 1);
    let (status, _) = json_response(
        router.clone(),
        request(
            Method::POST,
            "/api/v1/config/validate",
            Some(READ),
            Some("{}"),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = json_response(
        router,
        request(
            Method::GET,
            "/api/v1/rules/match?domain=example.com&resolve=true",
            Some(READ),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
#[tokio::test]
async fn metrics_auth_is_independent_and_metrics_listener_exposes_no_api() {
    let fixture = fixture().await;
    let router = metrics_router(fixture.app.clone(), true);
    let response = router
        .clone()
        .oneshot(request(Method::GET, "/metrics", None, None, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = router
        .oneshot(request(Method::GET, "/metrics", Some(READ), None, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024).await.unwrap();
    assert!(body.starts_with(b"xgateway_test"));
    let response = metrics_router(fixture.app.clone(), false)
        .oneshot(request(Method::GET, "/metrics", None, None, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = metrics_router(fixture.app, false)
        .oneshot(request(
            Method::GET,
            "/api/v1/system",
            Some(ADMIN),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
