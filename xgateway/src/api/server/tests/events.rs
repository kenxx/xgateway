//! Existing events HTTP contract tests.
use super::*;
use crate::api::persistence::NewIntent;
use http_body_util::BodyExt;
#[tokio::test]
async fn sse_rejects_wrong_epoch_and_future_cursor_before_streaming() {
    let fixture = fixture().await;
    let router = router(fixture.app.clone(), false);
    for (id, expected) in [
        ("wrong:0".to_owned(), StatusCode::CONFLICT),
        (
            format!(
                "{}:1",
                fixture.control.metadata().await.unwrap().event_epoch
            ),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let mut req = request(Method::GET, "/api/v1/events", Some(READ), None, None);
        req.headers_mut()
            .insert("last-event-id", id.parse().unwrap());
        let (status, _) = json_response(router.clone(), req).await;
        assert_eq!(status, expected);
    }
}
async fn sse_text_until(body: &mut Body, needle: &str) -> String {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut text = String::new();
        while !text.contains(needle) {
            let frame = body.frame().await.expect("SSE ended").unwrap();
            if let Ok(data) = frame.into_data() {
                text.push_str(std::str::from_utf8(&data).unwrap());
            }
        }
        text
    })
    .await
    .expect("SSE output timeout")
}
#[tokio::test]
async fn sse_replays_ordered_control_events_and_reports_full_epoch_watermark() {
    let fixture = fixture().await;
    fixture
        .control
        .append_change(
            NewIntent {
                domain: "host".into(),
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
                after: json!({"in_sync":false}),
                event_type: Some("host.drift".into()),
                now: crate::api::now(),
            },
            "applied",
            None,
        )
        .await
        .unwrap();
    let epoch = fixture.control.metadata().await.unwrap().event_epoch;
    let mut req = request(
        Method::GET,
        "/api/v1/events?types=host",
        Some(READ),
        None,
        None,
    );
    req.headers_mut()
        .insert("last-event-id", format!("{epoch}:0").parse().unwrap());
    let response = router(fixture.app, false).oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let mut body = response.into_body();
    let text = sse_text_until(&mut body, "stream.ready").await;
    assert!(text.contains("host.drift"));
    assert!(text.contains(&format!("{epoch}:1")));
}
