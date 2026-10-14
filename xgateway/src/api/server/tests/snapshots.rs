//! Existing snapshots HTTP contract tests.
use super::*;
#[tokio::test]
async fn frozen_pages_hold_generation_and_bind_actor_path_query_and_signature() {
    let fixture = fixture().await;
    let router = router(fixture.app, false);
    let (status, first) = json_response(
        router.clone(),
        request(Method::GET, "/api/v1/flows?limit=1", Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["items"][0]["id"], "session_0");
    let cursor = first["next_cursor"].as_str().unwrap();
    fixture.backend.generation.store(2, Ordering::SeqCst);
    let path = format!("/api/v1/flows?limit=2&cursor={cursor}");
    let (status, second) = json_response(
        router.clone(),
        request(Method::GET, &path, Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["items"].as_array().unwrap().len(), 2);
    assert_eq!(second["meta"]["config_generation"], 1);
    assert!(second["next_cursor"].is_null());
    let (status, _) = json_response(
        router.clone(),
        request(Method::GET, &path, Some(ADMIN), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let bad_path = format!("/api/v1/nodes?cursor={cursor}");
    let (status, _) = json_response(
        router.clone(),
        request(Method::GET, &bad_path, Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let tampered = format!("/api/v1/flows?cursor={cursor}x");
    let (status, _) = json_response(
        router,
        request(Method::GET, &tampered, Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
