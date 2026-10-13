//! End-to-end HTTP contract tests against a deterministic core backend.
use super::{
    ApiResult, Backend, Command,
    auth::{TokenSet, TokenSnapshot},
    persistence::{ApiError, ControlStore, NewIntent},
    server::{App, bind_unix, metrics_router, router, serve_tcp, serve_unix},
    snapshots::SnapshotCache,
    views::{ReadMeta, ReadView},
};
use crate::{
    config::{ApiRole, Config},
    rules::Rules,
    store::Store,
};
use arc_swap::ArcSwap;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use futures::{FutureExt, future::BoxFuture};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};
use tower::ServiceExt;

const ADMIN: &str = "0123456789abcdef0123456789abcdef-admin";
const READ: &str = "abcdef0123456789abcdef0123456789-reader";
struct MockBackend {
    config: Arc<Config>,
    rules: Arc<Rules>,
    generation: AtomicU32,
    executions: AtomicUsize,
    prepared: AtomicUsize,
    prepare_fail: AtomicBool,
    delay_ms: AtomicU64,
    fail: AtomicBool,
}
impl MockBackend {
    fn new() -> Self {
        let config = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
        let rules =
            Rules::compile(&["MATCH,DIRECT".into()], &BTreeMap::new(), &BTreeMap::new()).unwrap();
        Self {
            config: Arc::new(config),
            rules: Arc::new(rules),
            generation: AtomicU32::new(1),
            executions: AtomicUsize::new(0),
            prepared: AtomicUsize::new(0),
            prepare_fail: AtomicBool::new(false),
            delay_ms: AtomicU64::new(0),
            fail: AtomicBool::new(false),
        }
    }
}
impl Backend for MockBackend {
    fn prepare_command(&self, path: String, mut body: Value) -> BoxFuture<'_, ApiResult<Value>> {
        async move {
            self.prepared.fetch_add(1, Ordering::SeqCst);
            if self.prepare_fail.load(Ordering::SeqCst) {
                return Err(ApiError::new(
                    "generation_conflict",
                    "changed before acceptance",
                    409,
                ));
            }
            if path == "/flows/terminate" && body.get("filter").is_some() {
                body["_accepted_ids"] = json!([format!(
                    "frozen_session_{}",
                    self.generation.load(Ordering::SeqCst)
                )]);
            }
            Ok(body)
        }
        .boxed()
    }
    fn read_view(
        &self,
        _endpoint: String,
        _query: BTreeMap<String, String>,
    ) -> BoxFuture<'_, ApiResult<ReadView>> {
        async move {
            let generation=self.generation.load(Ordering::SeqCst);
            let mut view=ReadView::new(ReadMeta{instance_id:"inst_test".into(),config_generation:generation,control_revision:0,observed_at:"2026-10-13T00:00:00Z".into(),updating:false},self.config.clone(),self.rules.clone(),BTreeMap::new());
            view.system=json!({"version":"test","status":"ready"});view.health=json!({"status":"ok"});
            view.flows=(0..3).map(|id|json!({"id":format!("session_{id}"),"kind":"proxy_session","config_generation":generation,"protocol":"tcp","state":"active","target":"proxy","can_terminate":true})).collect();
            Ok(view)
        }.boxed()
    }
    fn execute(&self, command: Command) -> BoxFuture<'_, ApiResult<Value>> {
        async move {
            self.executions.fetch_add(1,Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(self.delay_ms.load(Ordering::SeqCst))).await;
            if self.fail.load(Ordering::SeqCst){return Err(ApiError::new("dependency_unavailable","mock failure",503));}
            Ok(json!({"method":command.method,"path":command.path,"actor":command.identity.actor,"body":command.body}))
        }.boxed()
    }
    fn resolve_preview(
        &self,
        _domain: String,
        _expected_generation: u32,
        _expected_revision: u64,
    ) -> BoxFuture<'_, ApiResult<crate::dns::DnsPreviewAnswer>> {
        async {
            Ok(crate::dns::DnsPreviewAnswer {
                upstream: "test".into(),
                addresses: vec![Ipv4Addr::new(1, 1, 1, 1)],
                truncated: false,
                transport_attempts: Vec::new(),
                transport_attempts_truncated: false,
            })
        }
        .boxed()
    }
    fn metrics(&self) -> BoxFuture<'_, ApiResult<String>> {
        async { Ok("xgateway_test 1\n".into()) }.boxed()
    }
}
struct Fixture {
    app: App,
    backend: Arc<MockBackend>,
    control: ControlStore,
}
async fn fixture() -> Fixture {
    let backend = Arc::new(MockBackend::new());
    let control = ControlStore::open(Store::open(":memory:").await.unwrap())
        .await
        .unwrap();
    let snapshots = [
        TokenSnapshot::from_frozen(
            "admin".into(),
            ApiRole::Admin,
            PathBuf::from("/test/admin"),
            ADMIN.as_bytes().to_vec(),
        )
        .unwrap(),
        TokenSnapshot::from_frozen(
            "read".into(),
            ApiRole::Read,
            PathBuf::from("/test/read"),
            READ.as_bytes().to_vec(),
        )
        .unwrap(),
    ];
    let tokens = Arc::new(ArcSwap::from_pointee(
        TokenSet::from_snapshots(&snapshots).unwrap(),
    ));
    let app = App::new(
        backend.clone(),
        control.clone(),
        tokens,
        SnapshotCache::new("inst_test"),
    );
    Fixture {
        app,
        backend,
        control,
    }
}
fn request(
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    key: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("x-request-id", "test-request");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(key) = key {
        builder = builder.header("idempotency-key", key);
    }
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    builder
        .body(Body::from(body.unwrap_or("").to_owned()))
        .unwrap()
}
async fn json_response(router: Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = router.oneshot(request).await.unwrap();
    let status = response.status();
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["x-request-id"], "test-request");
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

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
    fixture.backend.delay_ms.store(80, Ordering::SeqCst);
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
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (status, body) = json_response(
        router,
        request(Method::GET, &location, Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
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
                now: super::now(),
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
#[tokio::test]
async fn actual_tcp_listener_serves_authenticated_http_and_shuts_down() {
    let fixture = fixture().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_tcp(listener, fixture.app, rx));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = client
        .get(format!("http://{address}/api/v1/system"))
        .bearer_auth(READ)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap()["version"],
        "test"
    );
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
#[tokio::test]
async fn actual_unix_listener_checks_peer_root_and_uses_same_http_contract() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let fixture = fixture().await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let listener = bind_unix(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_unix(listener, fixture.app, rx));
    let client = reqwest::Client::builder()
        .unix_socket(path.as_path())
        .no_proxy()
        .build()
        .unwrap();
    let response = client
        .get("http://localhost/api/v1/system")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.bytes().await.unwrap();
    let response = client
        .post("http://localhost/api/v1/config/validate?wait=1")
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap()["actor"],
        "unix:0"
    );
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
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
async fn tcp_shutdown_closes_an_open_sse_stream() {
    let fixture = fixture().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_tcp(listener, fixture.app, rx));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut response = client
        .get(format!("http://{address}/api/v1/events"))
        .bearer_auth(READ)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let first = tokio::time::timeout(Duration::from_secs(2), response.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        std::str::from_utf8(&first)
            .unwrap()
            .contains("stream.ready")
    );
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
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
