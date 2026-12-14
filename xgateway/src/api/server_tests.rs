//! End-to-end HTTP contract tests against a deterministic core backend.
use super::{
    ApiResult, Backend, Command,
    auth::{TokenSet, TokenSnapshot},
    persistence::{ApiError, ControlStore},
    server::{App, router},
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
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};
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
    read_fail: AtomicBool,
    execution_gate: std::sync::Mutex<Option<Arc<tokio::sync::Notify>>>,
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
            read_fail: AtomicBool::new(false),
            execution_gate: Default::default(),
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
            if self.read_fail.load(Ordering::SeqCst) { return Err(ApiError::new("not_ready", "capture unavailable", 503)); }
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
            let gate = self.execution_gate.lock().unwrap().clone();
            if let Some(gate) = gate { gate.notified().await; }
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

#[path = "server/tests/auth.rs"]
mod auth_contract;
#[path = "server/tests/events.rs"]
mod events_contract;
#[path = "server/tests/operations.rs"]
mod operations_contract;
#[path = "server/tests/request.rs"]
mod request_contract;
#[path = "server/tests/snapshots.rs"]
mod snapshots_contract;
#[path = "server/tests/transport.rs"]
mod transport_contract;

#[tokio::test]
async fn signed_cursor_continues_without_live_capture_or_metadata_reads() {
    let fixture = fixture().await;
    let app = router(fixture.app.clone(), false);
    let (status, first) = json_response(
        app.clone(),
        request(Method::GET, "/api/v1/flows?limit=1", Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cursor = first["next_cursor"].as_str().unwrap();
    fixture.backend.read_fail.store(true, Ordering::SeqCst);
    fixture
        .control
        .store()
        .with_connection(|connection| {
            connection.execute_batch("DROP TABLE control_metadata")?;
            Ok(())
        })
        .await
        .unwrap();
    let (status, next) = json_response(
        app.clone(),
        request(
            Method::GET,
            &format!("/api/v1/flows?limit=1&cursor={cursor}"),
            Some(READ),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(next["meta"], first["meta"]);
    assert_eq!(next["items"][0]["id"], "session_1");
    let (status, _) = json_response(
        app,
        request(
            Method::GET,
            &format!("/api/v1/flows?limit=1&protocol=udp&cursor={cursor}"),
            Some(READ),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
