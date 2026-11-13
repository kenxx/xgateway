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
    let ids = text
        .lines()
        .filter_map(|line| line.strip_prefix("id:"))
        .map(str::trim)
        .collect::<Vec<_>>();
    assert_eq!(ids, vec![format!("{epoch}:1"), format!("{epoch}:1")]);
}

async fn append_host_event(control: &ControlStore) {
    control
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
}

async fn subscribe(router: &Router, last: Option<&str>) -> Body {
    let mut req = request(
        Method::GET,
        "/api/v1/events?types=host",
        Some(READ),
        None,
        None,
    );
    if let Some(last) = last {
        req.headers_mut()
            .insert("last-event-id", last.parse().unwrap());
    }
    let response = router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body()
}

fn event_id(text: &str) -> &str {
    text.lines()
        .find_map(|line| line.strip_prefix("id:"))
        .unwrap()
        .trim()
}

#[tokio::test]
async fn live_business_cursor_can_resume_before_the_checkpoint() {
    let fixture = fixture().await;
    let router = router(fixture.app.clone(), false);
    let epoch = fixture.control.metadata().await.unwrap().event_epoch;
    let mut body = subscribe(&router, None).await;
    sse_text_until(&mut body, "stream.ready").await;
    append_host_event(&fixture.control).await;
    let event = sse_text_until(&mut body, "host.drift").await;
    let last = event_id(&event);
    assert_eq!(last, format!("{epoch}:1"));
    // Drop immediately after the business frame, without reading its checkpoint.
    drop(body);
    append_host_event(&fixture.control).await;
    let mut resumed = subscribe(&router, Some(last)).await;
    let next = sse_text_until(&mut resumed, "host.drift").await;
    assert_eq!(event_id(&next), format!("{epoch}:2"));
}

#[tokio::test]
async fn paged_replay_business_cursor_can_resume_before_ready() {
    let fixture = fixture().await;
    for _ in 0..513 {
        append_host_event(&fixture.control).await;
    }
    let router = router(fixture.app.clone(), false);
    let epoch = fixture.control.metadata().await.unwrap().event_epoch;
    let mut body = subscribe(&router, Some(&format!("{epoch}:0"))).await;
    let mut last = String::new();
    for sequence in 1..=513 {
        let event = sse_text_until(&mut body, "host.drift").await;
        last = event_id(&event).to_owned();
        assert_eq!(last, format!("{epoch}:{sequence}"));
    }
    drop(body);
    let mut resumed = subscribe(&router, Some(&last)).await;
    let ready = sse_text_until(&mut resumed, "stream.ready").await;
    assert!(!ready.contains("host.drift"));
    assert_eq!(event_id(&ready), format!("{epoch}:513"));
}

#[tokio::test]
async fn idle_subscribers_share_polling_and_stop_it_when_dropped() {
    let fixture = fixture().await;
    let router = router(fixture.app.clone(), false);
    let mut bodies = Vec::new();
    for _ in 0..4 {
        let mut body = subscribe(&router, None).await;
        sse_text_until(&mut body, "stream.ready").await;
        bodies.push(body);
    }
    let before = fixture.app.event_poll_count();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let polls = fixture.app.event_poll_count() - before;
    assert!(
        (1..=4).contains(&polls),
        "idle polls must be shared, got {polls}"
    );
    drop(bodies);
    // Allow a query already running on the blocking pool to finish.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let stopped = fixture.app.event_poll_count();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fixture.app.event_poll_count(), stopped);
    // A later subscriber starts a new poller after the previous one shut down.
    let mut body = subscribe(&router, None).await;
    sse_text_until(&mut body, "stream.ready").await;
    append_host_event(&fixture.control).await;
    assert!(
        sse_text_until(&mut body, "host.drift")
            .await
            .contains("host.drift")
    );
}

#[tokio::test]
async fn idle_stream_closes_when_its_token_is_revoked() {
    let fixture = fixture().await;
    let router = router(fixture.app.clone(), false);
    let mut body = subscribe(&router, None).await;
    sse_text_until(&mut body, "stream.ready").await;
    let waiting = tokio::spawn(async move { body.frame().await });
    tokio::task::yield_now().await;
    fixture.app.tokens.store(Arc::new(TokenSet::default()));
    assert!(
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
}
