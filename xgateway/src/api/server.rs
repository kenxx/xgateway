//! Shared HTTP/UDS routing, bounded jobs and durable replay.
use super::{
    Backend, Command,
    auth::{Identity, TokenSet},
    candidates::opaque_id,
    map_error, now,
    persistence::{ApiError, ControlStore, NewOperation, canonical_request_signature},
    snapshots::SnapshotCache,
    views::{CapturedList, MatchQuery, ViewError},
};
use crate::config::ApiRole;
use arc_swap::ArcSwap;
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::any,
};
use futures::Stream;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    path::Path,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    net::{TcpListener, UnixListener},
    sync::{Semaphore, watch},
    task::JoinSet,
};
use tower::ServiceExt;

#[derive(Clone)]
pub struct App {
    pub backend: Arc<dyn Backend>,
    pub control: ControlStore,
    pub tokens: Arc<ArcSwap<TokenSet>>,
    pub snapshots: Arc<SnapshotCache>,
    jobs: Arc<Semaphore>,
    streams: Arc<Mutex<BTreeMap<String, usize>>>,
    stopping: Arc<AtomicBool>,
}
impl App {
    #[cfg(test)]
    pub(super) fn reserve_job_slots(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::TryAcquireError> {
        self.jobs.clone().try_acquire_many_owned(64)
    }
    pub fn new(
        backend: Arc<dyn Backend>,
        control: ControlStore,
        tokens: Arc<ArcSwap<TokenSet>>,
        snapshots: SnapshotCache,
    ) -> Self {
        Self {
            backend,
            control,
            tokens,
            snapshots: Arc::new(snapshots),
            jobs: Arc::new(Semaphore::new(64)),
            streams: Arc::new(Mutex::new(BTreeMap::new())),
            stopping: Arc::new(AtomicBool::new(false)),
        }
    }
}
#[derive(Clone)]
struct Transport {
    app: App,
    unix: bool,
    metrics_only: bool,
    metrics_auth: bool,
}
pub fn router(app: App, unix: bool) -> Router {
    Router::new().fallback(any(dispatch)).with_state(Transport {
        app,
        unix,
        metrics_only: false,
        metrics_auth: true,
    })
}
pub fn metrics_router(app: App, authenticated: bool) -> Router {
    Router::new().fallback(any(dispatch)).with_state(Transport {
        app,
        unix: false,
        metrics_only: true,
        metrics_auth: authenticated,
    })
}
fn fail(error: ApiError, id: &str) -> Response {
    let status =
        StatusCode::from_u16(error.http_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status,axum::Json(json!({"error":{"code":error.code,"message":error.message,"details":error.details,"request_id":id}}))).into_response()
}
fn response(value: Value, status: StatusCode) -> Response {
    (status, axum::Json(value)).into_response()
}
fn view_error(error: ViewError) -> ApiError {
    ApiError::new(error.code, error.message, error.status).with_details(error.details)
}
fn visible(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}
fn query_component(value: &str) -> Result<String, ApiError> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(invalid("invalid query escape"));
                }
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .map_err(|_| invalid("invalid query escape"))?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| invalid("invalid query escape"))?);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    let out = String::from_utf8(out).map_err(|_| invalid("invalid query UTF8"))?;
    if out.contains('\0') {
        return Err(invalid("invalid query value"));
    }
    Ok(out)
}
fn query(uri: &axum::http::Uri) -> Result<BTreeMap<String, String>, ApiError> {
    let mut query = BTreeMap::new();
    if let Some(raw) = uri.query().filter(|q| !q.is_empty()) {
        for part in raw.split('&') {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            let name = query_component(name)?;
            let value = query_component(value)?;
            if name.is_empty() || query.insert(name, value).is_some() {
                return Err(invalid("empty or duplicate query parameter"));
            }
        }
    }
    Ok(query)
}
fn decode_path(path: &str) -> Result<String, ApiError> {
    let mut output = Vec::new();
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ApiError::new(
                    "invalid_argument",
                    "invalid path escape",
                    400,
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| ApiError::new("invalid_argument", "invalid path", 400))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| ApiError::new("invalid_argument", "invalid path escape", 400))?;
            if matches!(byte, b'/' | b'\\' | 0) {
                return Err(ApiError::new(
                    "invalid_argument",
                    "invalid resource name",
                    400,
                ));
            }
            output.push(byte);
            i += 3;
        } else {
            output.push(bytes[i]);
            i += 1;
        }
    }
    let path = String::from_utf8(output)
        .map_err(|_| ApiError::new("invalid_argument", "invalid path encoding", 400))?;
    if path.contains('\\') || path.split('/').any(|part| matches!(part, "." | "..")) {
        return Err(ApiError::new(
            "invalid_argument",
            "invalid resource name",
            400,
        ));
    }
    Ok(path)
}
async fn dispatch(State(transport): State<Transport>, request: Request) -> Response {
    let raw_request_id = request.headers().get("x-request-id");
    let supplied = raw_request_id.and_then(|v| v.to_str().ok());
    let invalid_request_id =
        raw_request_id.is_some() && supplied.is_none() || supplied.is_some_and(|s| !visible(s));
    let request_id = supplied
        .filter(|s| visible(s))
        .map(str::to_owned)
        .unwrap_or_else(|| opaque_id("req"));
    let mut result = if invalid_request_id {
        fail(
            ApiError::new("invalid_argument", "invalid request ID", 400),
            &request_id,
        )
    } else {
        match handle(&transport, request, &request_id).await {
            Ok(response) => response,
            Err(error) => fail(error, &request_id),
        }
    };
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        result.headers_mut().insert("x-request-id", value);
    }
    result
        .headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    result
}
async fn handle(transport: &Transport, request: Request, id: &str) -> Result<Response, ApiError> {
    if transport.app.stopping.load(Ordering::Acquire) {
        return Err(ApiError::new(
            "not_ready",
            "management service is stopping",
            503,
        ));
    }
    for name in [
        "authorization",
        "x-request-id",
        "idempotency-key",
        "content-type",
        "last-event-id",
    ] {
        if request.headers().get_all(name).iter().count() > 1 {
            return Err(ApiError::new(
                "invalid_argument",
                "duplicate request header",
                400,
            ));
        }
    }
    let App {
        backend,
        control,
        tokens,
        snapshots,
        ..
    } = &transport.app;
    let method = request.method().clone();
    let path = decode_path(request.uri().path())?;
    let mut query = query(request.uri())?;
    let is_metrics = path == "/metrics" && method == Method::GET;
    let identity = if transport.unix {
        Identity::root()
    } else if is_metrics && transport.metrics_only && !transport.metrics_auth {
        Identity {
            actor: "metrics:anonymous".into(),
            role: ApiRole::Read,
            credential_revision: "anonymous".into(),
        }
    } else {
        let header = request
            .headers()
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .ok_or_else(|| ApiError::new("unauthorized", "Bearer token required", 401))?;
        tokens
            .load()
            .authenticate_header(header)
            .ok_or_else(|| ApiError::new("unauthorized", "invalid Bearer token", 401))?
    };
    if transport.metrics_only {
        if !is_metrics {
            return Err(ApiError::new("not_found", "resource not found", 404));
        }
        return Ok((
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4",
            )],
            backend.metrics().await?,
        )
            .into_response());
    }
    let endpoint = path
        .strip_prefix("/api/v1")
        .filter(|p| p.starts_with('/'))
        .ok_or_else(|| ApiError::new("not_found", "resource not found", 404))?;
    if method == Method::GET {
        if endpoint == "/events" {
            return event_stream(
                transport,
                identity,
                query,
                request
                    .headers()
                    .get("last-event-id")
                    .map(|h| h.to_str().map_err(|_| invalid("invalid event ID header")))
                    .transpose()?,
            )
            .await;
        }
        if let Some(operation_id) = endpoint.strip_prefix("/operations/") {
            if !query.is_empty() {
                return Err(ApiError::new(
                    "invalid_argument",
                    "unknown query parameter",
                    400,
                ));
            }
            let operation = control
                .operation(operation_id)
                .await
                .map_err(map_error)?
                .ok_or_else(|| ApiError::new("not_found", "operation not found", 404))?;
            return Ok(response(
                serde_json::to_value(operation)
                    .map_err(|_| ApiError::new("internal", "serialize operation", 500))?,
                StatusCode::OK,
            ));
        }
        let view = backend.read_view(endpoint.into(), query.clone()).await?;
        let pagination_requested = query.contains_key("limit") || query.contains_key("cursor");
        let limit = take_limit(&mut query)?;
        let cursor = query.remove("cursor");
        if endpoint == "/changes" {
            validate_change_query(&query)?;
            let captured = if cursor.is_none() {
                let meta = control.metadata().await.map_err(map_error)?;
                let replay = control
                    .open_replay(None, Some(meta.pruned_through), Vec::new(), now())
                    .await
                    .map_err(map_error)?;
                let pin = ReplayLease {
                    control: control.clone(),
                    pin: Some(replay.pin_id.clone()),
                };
                let started = tokio::time::Instant::now();
                let mut rows = Vec::new();
                let mut position = meta.pruned_through;
                let mut visited = 0usize;
                let mut complete = false;
                let mut reason = None;
                while position < replay.frontier {
                    if rows.len() >= 10_000 {
                        reason = Some("row_limit".into());
                        break;
                    }
                    if visited >= 50_000 {
                        reason = Some("visit_limit".into());
                        break;
                    }
                    let remaining = Duration::from_millis(100).saturating_sub(started.elapsed());
                    if remaining.is_zero() {
                        reason = Some("time_budget".into());
                        break;
                    }
                    let count = (50_000 - visited).min(1000);
                    let page = match tokio::time::timeout(
                        remaining,
                        control.changes(position, Some(replay.frontier), count),
                    )
                    .await
                    {
                        Ok(result) => result.map_err(map_error)?,
                        Err(_) => {
                            reason = Some("time_budget".into());
                            break;
                        }
                    };
                    if page.is_empty() {
                        complete = true;
                        break;
                    }
                    for row in page {
                        visited += 1;
                        position = row.id.parse().map_err(|_| {
                            ApiError::new("internal", "invalid audit sequence", 500)
                        })?;
                        let value = serde_json::to_value(row)
                            .map_err(|_| ApiError::new("internal", "serialize audit", 500))?;
                        if change_matches(&value, &query)? {
                            rows.push(value);
                        }
                        if rows.len() >= 10_000 {
                            break;
                        }
                    }
                    if position >= replay.frontier {
                        complete = true;
                        break;
                    }
                }
                if position >= replay.frontier {
                    complete = true;
                }
                if !complete && reason.is_none() {
                    reason = Some("row_limit".into());
                }
                // All returned pages are now an immutable in-memory snapshot.
                control
                    .release_pin(&replay.pin_id)
                    .await
                    .map_err(map_error)?;
                drop(pin);
                Some(CapturedList {
                    items: rows,
                    consistency: "database_snapshot",
                    complete,
                    truncation_reason: reason,
                    extra: json!({"high_watermark":replay.frontier.to_string(),"visited_rows":visited}),
                })
            } else {
                None
            };
            let value = snapshots
                .page(
                    &identity.actor,
                    endpoint,
                    &query,
                    limit,
                    cursor.as_deref(),
                    captured,
                    &view.meta,
                )
                .map_err(view_error)?;
            return Ok(response(value, StatusCode::OK));
        }
        if endpoint == "/rules/match" && query.get("resolve").is_some_and(|v| v == "true") {
            if pagination_requested {
                return Err(invalid("pagination not supported for resource"));
            }
            if !identity.permits(ApiRole::Admin) {
                return Err(ApiError::new(
                    "forbidden",
                    "active diagnostic requires admin",
                    403,
                ));
            }
            let parsed = MatchQuery::parse(&query).map_err(view_error)?;
            let domain = parsed
                .domain
                .clone()
                .ok_or_else(|| ApiError::new("invalid_argument", "domain required", 400))?;
            let answer = backend
                .resolve_preview(
                    domain,
                    view.meta.config_generation,
                    view.meta.control_revision,
                )
                .await?;
            return Ok(response(
                view.match_resolved(
                    &parsed,
                    &answer.addresses,
                    answer.truncated,
                    dns_preview_diagnostic(&answer),
                )
                .map_err(view_error)?,
                StatusCode::OK,
            ));
        }
        let lists = [
            "/groups",
            "/nodes",
            "/rules",
            "/rule-providers",
            "/flows",
            "/dns/mappings",
            "/dns/cache",
            "/dns/upstreams",
            "/dhcp/leases",
        ];
        let value = if lists.contains(&endpoint) {
            let captured = if cursor.is_none() {
                Some(view.list(endpoint, &query).map_err(view_error)?)
            } else {
                None
            };
            snapshots
                .page(
                    &identity.actor,
                    endpoint,
                    &query,
                    limit,
                    cursor.as_deref(),
                    captured,
                    &view.meta,
                )
                .map_err(view_error)?
        } else {
            if pagination_requested {
                return Err(ApiError::new(
                    "invalid_argument",
                    "pagination not supported for resource",
                    400,
                ));
            }
            view.object(endpoint, &query).map_err(view_error)?
        };
        let status = if endpoint == "/system/health" && value["status"] == "failed" {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        };
        return Ok(response(value, status));
    }
    if !identity.permits(ApiRole::Admin) {
        return Err(ApiError::new("forbidden", "admin role required", 403));
    }
    let operation_type = operation_type(&method, endpoint)
        .ok_or_else(|| ApiError::new("not_found", "resource not found", 404))?;
    let wait = query
        .remove("wait")
        .map(|w| {
            w.parse::<u64>()
                .map_err(|_| ApiError::new("invalid_argument", "wait must be seconds", 400))
        })
        .transpose()?
        .unwrap_or(0);
    if wait > 30 {
        return Err(ApiError::new(
            "invalid_argument",
            "wait must be 0..30 seconds",
            400,
        ));
    }
    let key = request
        .headers()
        .get("idempotency-key")
        .map(|h| h.to_str().map(str::to_owned))
        .transpose()
        .map_err(|_| ApiError::new("invalid_argument", "invalid idempotency key", 400))?;
    if key.as_deref().is_some_and(|k| !visible(k)) {
        return Err(ApiError::new(
            "invalid_argument",
            "invalid idempotency key",
            400,
        ));
    }
    let content_type = request
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned);
    let bytes = tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(request.into_body(), 256 * 1024),
    )
    .await
    .map_err(|_| ApiError::new("request_timeout", "request body timed out", 408))?
    .map_err(|_| ApiError::new("invalid_argument", "request body too large", 400))?;
    if !bytes.is_empty()
        && content_type.as_deref().and_then(|v| v.split(';').next()) != Some("application/json")
    {
        return Err(ApiError::new(
            "invalid_argument",
            "application/json required",
            400,
        ));
    }
    let mut body = if bytes.is_empty() {
        json!({})
    } else {
        strict_json(&bytes)?
    };
    validate_write(&method, endpoint, &query, &body)?;
    // Canonical typed arguments are also the idempotency semantics.
    if endpoint == "/dns/cache"
        && let Some(domain) = query.get_mut("domain")
    {
        *domain = super::views::normalize_domain(domain).map_err(view_error)?;
    }
    for name in ["expected_generation", "expected_selection_revision"] {
        if let Some(value) = query.get_mut(name) {
            *value = value
                .parse::<u64>()
                .expect("validated numeric query")
                .to_string();
        }
    }
    if let Some(value) = body.get_mut("expected_selection_revision") {
        *value = json!(
            value
                .as_str()
                .expect("validated revision")
                .parse::<u64>()
                .expect("validated revision")
                .to_string()
        );
    }
    let pairs = query
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect::<Vec<_>>();
    let signature = canonical_request_signature(method.as_str(), endpoint, &pairs, &body);
    let replay = if let Some(key) = &key {
        control
            .replay_operation(&identity.actor, key, &signature)
            .await
            .map_err(map_error)?
    } else {
        None
    };
    let mut permit = None;
    let accepted = if let Some(replay) = replay {
        replay
    } else {
        permit = Some(
            transport
                .app
                .jobs
                .clone()
                .try_acquire_owned()
                .map_err(|_| ApiError::new("resource_limit", "control queue full", 429))?,
        );
        // Internal preparation freezes filter IDs before acceptance. The idempotency
        // signature above remains tied to the client's original semantic request.
        body = backend.prepare_command(endpoint.into(), body).await?;
        let meta = control.metadata().await.map_err(map_error)?;
        control
            .accept_operation(NewOperation {
                operation_type: operation_type.into(),
                actor: identity.actor.clone(),
                credential_revision: Some(identity.credential_revision.clone()),
                request_id: id.into(),
                base_generation: meta.config_generation,
                idempotency_key: key,
                signature,
                now: now(),
            })
            .await
            .map_err(map_error)?
    };
    let operation_id = accepted.operation.id.clone();
    if !accepted.replayed {
        let job_permit = permit
            .take()
            .expect("new operation has a reserved job slot");
        let command = Command {
            method: method.to_string(),
            path: endpoint.into(),
            query,
            body,
            identity,
            operation: accepted.operation.clone(),
        };
        let backend = backend.clone();
        let control = control.clone();
        let operation_id = operation_id.clone();
        tokio::spawn(async move {
            let _permit = job_permit;
            if control
                .start_operation(&operation_id, "preparing", now())
                .await
                .is_err()
            {
                return;
            }
            let result = backend.execute(command).await;
            // Publication may finish the operation with its intent/outbox transaction.
            if control
                .operation(&operation_id)
                .await
                .ok()
                .flatten()
                .is_some_and(|operation| operation.status.is_terminal())
            {
                return;
            }
            if let Err(error) = control.finish_operation(&operation_id, result, now()).await {
                tracing::error!(operation_id,error_type=%std::any::type_name_of_val(&error),"cannot finish management operation");
            }
        });
    }
    // A concurrent replay may have reserved a slot, but never needs to keep it.
    drop(permit);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
    let operation = loop {
        let operation = control
            .operation(&operation_id)
            .await
            .map_err(map_error)?
            .ok_or_else(|| ApiError::new("internal", "operation record missing", 500))?;
        if operation.status.is_terminal() || tokio::time::Instant::now() >= deadline {
            break operation;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let status = if operation.status.is_terminal() {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    let mut response = response(
        serde_json::to_value(operation)
            .map_err(|_| ApiError::new("internal", "serialize operation", 500))?,
        status,
    );
    if status == StatusCode::ACCEPTED {
        response.headers_mut().insert(
            "location",
            HeaderValue::from_str(&format!("/api/v1/operations/{operation_id}"))
                .expect("generated ID"),
        );
        response
            .headers_mut()
            .insert("retry-after", HeaderValue::from_static("1"));
    }
    Ok(response)
}

fn dns_preview_diagnostic(answer: &crate::dns::DnsPreviewAnswer) -> Value {
    let used_nodes = answer
        .transport_attempts
        .iter()
        .filter_map(|attempt| attempt.node.as_deref())
        .collect::<std::collections::BTreeSet<_>>();
    json!({"upstream":answer.upstream,"used_nodes":used_nodes,"transport_attempts":answer.transport_attempts,
        "transport_attempts_truncated":answer.transport_attempts_truncated})
}
fn take_limit(query: &mut BTreeMap<String, String>) -> Result<usize, ApiError> {
    let limit = query
        .remove("limit")
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| ApiError::new("invalid_argument", "invalid limit", 400))
        })
        .transpose()?
        .unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::new(
            "invalid_argument",
            "limit must be 1..1000",
            400,
        ));
    }
    Ok(limit)
}
fn operation_type(method: &Method, path: &str) -> Option<&'static str> {
    if path.ends_with('/') || path.contains("//") {
        return None;
    }
    let parts = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
    if ((path.starts_with("/groups/")
        || path.starts_with("/nodes/")
        || path.starts_with("/rule-providers/"))
        && path != "/rule-providers/update"
        && parts.len() != 3)
        || ((path.starts_with("/flows/") || path.starts_with("/dhcp/leases/"))
            && path != "/flows/terminate"
            && parts.len() != if path.starts_with("/dhcp/") { 3 } else { 2 })
    {
        return None;
    }
    match (method.as_str(), path) {
        ("POST", "/config/validate") => Some("config.validate"),
        ("POST", "/config/reload") => Some("config.reload"),
        ("POST", "/system/host/reconcile") => Some("host.reconcile"),
        ("POST", "/rule-providers/update") => Some("rule_provider.update"),
        ("POST", "/flows/terminate") => Some("flow.terminate"),
        ("DELETE", "/dns/cache") => Some("dns.cache_clear"),
        ("PUT", p) | ("DELETE", p) if p.starts_with("/groups/") && p.ends_with("/selection") => {
            Some("selection.changed")
        }
        ("POST", p) if p.starts_with("/groups/") && p.ends_with("/healthcheck") => {
            Some("group.healthcheck")
        }
        ("POST", p) if p.starts_with("/nodes/") && p.ends_with("/healthcheck") => {
            Some("node.healthcheck")
        }
        ("POST", p) if p.starts_with("/rule-providers/") && p.ends_with("/update") => {
            Some("rule_provider.update")
        }
        ("DELETE", p) if p.starts_with("/flows/") => Some("flow.terminate"),
        ("DELETE", p) if p.starts_with("/dhcp/leases/") => Some("dhcp.revoke"),
        _ => None,
    }
}
fn invalid(message: &str) -> ApiError {
    ApiError::new("invalid_argument", message, 400)
}
fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u64>().is_ok()
}
fn validate_write(
    method: &Method,
    path: &str,
    query: &BTreeMap<String, String>,
    body: &Value,
) -> Result<(), ApiError> {
    let (allowed, required, query_allowed, query_required): (&[&str], &[&str], &[&str], &[&str]) =
        match (path, method.as_str()) {
            ("/config/validate", _) => (&[], &[], &[], &[]),
            ("/config/reload", _) => (
                &["candidate_id", "expected_generation"],
                &["candidate_id", "expected_generation"],
                &[],
                &[],
            ),
            ("/system/host/reconcile", _) => (
                &["dry_run", "expected_generation"],
                &["dry_run", "expected_generation"],
                &[],
                &[],
            ),
            ("/flows/terminate", _) => (
                &[
                    "dry_run",
                    "ids",
                    "filter",
                    "expected_generation",
                    "max_sessions",
                    "all",
                ],
                &["dry_run"],
                &[],
                &[],
            ),
            ("/dns/cache", _) => (&[], &[], &["domain", "type", "all"], &[]),
            (p, "DELETE") if p.starts_with("/dhcp/leases/") => {
                (&[], &[], &["expected_lease_id"], &["expected_lease_id"])
            }
            (p, "DELETE") if p.starts_with("/groups/") => (
                &[],
                &[],
                &["expected_generation", "expected_selection_revision"],
                &["expected_generation", "expected_selection_revision"],
            ),
            (p, "PUT") if p.starts_with("/groups/") => (
                &[
                    "member",
                    "expected_generation",
                    "expected_selection_revision",
                ],
                &[
                    "member",
                    "expected_generation",
                    "expected_selection_revision",
                ],
                &[],
                &[],
            ),
            (p, "DELETE") if p.starts_with("/flows/") => (&[], &[], &[], &[]),
            _ => (&["expected_generation"], &["expected_generation"], &[], &[]),
        };
    let object = body
        .as_object()
        .ok_or_else(|| invalid("body must be an object"))?;
    if object.keys().any(|key| !allowed.contains(&key.as_str()))
        || required.iter().any(|key| !object.contains_key(*key))
        || query
            .keys()
            .any(|key| !query_allowed.contains(&key.as_str()))
        || query_required
            .iter()
            .any(|key| query.get(*key).is_none_or(String::is_empty))
    {
        return Err(invalid("unknown or missing parameter"));
    }
    for key in ["expected_generation", "max_sessions"] {
        if object
            .get(key)
            .is_some_and(|v| v.as_u64().is_none_or(|v| v > u64::from(u32::MAX)))
        {
            return Err(invalid("u32 integer parameter required"));
        }
    }
    if query
        .get("expected_generation")
        .is_some_and(|v| !decimal(v) || v.parse::<u32>().is_err())
    {
        return Err(invalid("u32 generation required"));
    }
    for key in ["dry_run", "all"] {
        if object.get(key).is_some_and(|v| !v.is_boolean()) {
            return Err(invalid("boolean parameter required"));
        }
    }
    if query
        .get("all")
        .is_some_and(|v| !matches!(v.as_str(), "true" | "false"))
    {
        return Err(invalid("all must be true or false"));
    }
    for key in ["member", "candidate_id", "expected_selection_revision"] {
        if object
            .get(key)
            .is_some_and(|v| v.as_str().is_none_or(str::is_empty))
        {
            return Err(invalid("nonempty string parameter required"));
        }
    }
    if object
        .get("expected_selection_revision")
        .and_then(Value::as_str)
        .is_some_and(|v| !decimal(v))
        || query
            .get("expected_selection_revision")
            .is_some_and(|v| !decimal(v))
    {
        return Err(invalid("selection revision must be a decimal string"));
    }
    if path == "/dns/cache" {
        if let Some(domain) = query.get("domain") {
            if domain.is_empty() || query.contains_key("all") {
                return Err(invalid("domain and all cannot be combined"));
            }
            super::views::normalize_domain(domain).map_err(view_error)?;
        } else if query.get("all").map(String::as_str) != Some("true") || query.contains_key("type")
        {
            return Err(invalid(
                "cache clear without domain requires all=true and no type",
            ));
        }
        if query
            .get("type")
            .is_some_and(|value| value.parse::<hickory_proto::rr::RecordType>().is_err())
        {
            return Err(invalid("invalid DNS record type"));
        }
    }
    if path == "/flows/terminate" {
        match (object.get("ids"), object.get("filter")) {
            (Some(ids), None) => {
                if ["expected_generation", "max_sessions", "all"]
                    .iter()
                    .any(|key| object.contains_key(*key))
                {
                    return Err(invalid("IDs mode cannot contain filter options"));
                }
                let ids = ids
                    .as_array()
                    .ok_or_else(|| invalid("ids must be an array"))?;
                if ids.is_empty() || ids.len() > 1000 {
                    return Err(invalid("ids must contain 1..1000 entries"));
                }
                let mut seen = std::collections::BTreeSet::new();
                for id in ids {
                    let id = id
                        .as_str()
                        .filter(|id| !id.is_empty() && id.len() <= 256)
                        .ok_or_else(|| invalid("session IDs must be nonempty strings"))?;
                    if !seen.insert(id) {
                        return Err(invalid("duplicate session ID"));
                    }
                }
            }
            (None, Some(filter)) => {
                let filter = filter
                    .as_object()
                    .ok_or_else(|| invalid("filter must be an object"))?;
                let max = object
                    .get("max_sessions")
                    .and_then(Value::as_u64)
                    .filter(|v| (1..=1000).contains(v))
                    .ok_or_else(|| invalid("filter mode needs max_sessions in 1..1000"))?;
                let _ = max;
                if !object.contains_key("expected_generation") {
                    return Err(invalid("filter mode needs expected_generation"));
                }
                if filter.is_empty() && object.get("all") != Some(&Value::Bool(true)) {
                    return Err(invalid("empty filter requires all=true"));
                }
                if !filter.is_empty() && object.contains_key("all") {
                    return Err(invalid("all is only allowed with an empty filter"));
                }
                for (key, value) in filter {
                    match key.as_str() {
                        "kind" => {
                            if value.as_str() != Some("proxy_session") {
                                return Err(invalid("termination filters require proxy sessions"));
                            }
                        }
                        "protocol" => {
                            if !matches!(value.as_str(), Some("tcp" | "udp")) {
                                return Err(invalid("invalid protocol filter"));
                            }
                        }
                        "state" => {
                            if !matches!(
                                value.as_str(),
                                Some("connecting" | "active" | "terminating" | "closed")
                            ) {
                                return Err(invalid("invalid state filter"));
                            }
                        }
                        "client_ip" | "destination_ip" => {
                            if value
                                .as_str()
                                .is_none_or(|v| v.parse::<std::net::Ipv4Addr>().is_err())
                            {
                                return Err(invalid("IPv4 filter required"));
                            }
                        }
                        "target" | "node" => {
                            if value.as_str().is_none_or(str::is_empty) {
                                return Err(invalid("nonempty name filter required"));
                            }
                        }
                        "stale" => {
                            if !value.is_boolean() {
                                return Err(invalid("stale filter must be boolean"));
                            }
                        }
                        "config_generation" => {
                            if value.as_u64().is_none_or(|v| v > u64::from(u32::MAX)) {
                                return Err(invalid("u32 generation filter required"));
                            }
                        }
                        _ => return Err(invalid("unknown flow termination filter")),
                    }
                }
            }
            _ => return Err(invalid("exactly one of ids or filter is required")),
        }
    }
    Ok(())
}
/// serde_json's ordinary Value parser accepts duplicate keys. Management does not.
fn strict_json(bytes: &[u8]) -> Result<Value, ApiError> {
    struct Strict(Value);
    impl<'de> serde::Deserialize<'de> for Strict {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Strict;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("JSON")
                }
                fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Strict, E> {
                    Ok(Strict(json!(v)))
                }
                fn visit_none<E: serde::de::Error>(self) -> Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut a: A,
                ) -> Result<Strict, A::Error> {
                    let mut values = vec![];
                    while let Some(Strict(value)) = a.next_element()? {
                        values.push(value);
                    }
                    Ok(Strict(Value::Array(values)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut a: A,
                ) -> Result<Strict, A::Error> {
                    let mut values = serde_json::Map::new();
                    while let Some((key, Strict(value))) = a.next_entry::<String, Strict>()? {
                        if values.insert(key, value).is_some() {
                            return Err(serde::de::Error::custom("duplicate JSON key"));
                        }
                    }
                    Ok(Strict(Value::Object(values)))
                }
            }
            d.deserialize_any(Visitor)
        }
    }
    serde_json::from_slice::<Strict>(bytes)
        .map(|v| v.0)
        .map_err(|_| ApiError::new("invalid_argument", "invalid JSON or duplicate key", 400))
}
fn validate_change_query(query: &BTreeMap<String, String>) -> Result<(), ApiError> {
    let kinds = [
        "config",
        "selection",
        "provider",
        "node",
        "host",
        "flow",
        "dns",
        "dhcp",
        "operation",
    ];
    for (key, value) in query {
        match key.as_str() {
            "kind" => {
                if !kinds.contains(&value.as_str()) {
                    return Err(invalid("invalid change kind"));
                }
            }
            "actor" | "operation_id" => {
                if value.is_empty() {
                    return Err(invalid("empty change filter"));
                }
            }
            "since" | "until" => {
                chrono::DateTime::parse_from_rfc3339(value)
                    .map_err(|_| invalid("time must be RFC3339"))?;
            }
            _ => return Err(invalid("unknown change filter")),
        }
    }
    if let (Some(since), Some(until)) = (query.get("since"), query.get("until"))
        && chrono::DateTime::parse_from_rfc3339(since).unwrap()
            >= chrono::DateTime::parse_from_rfc3339(until).unwrap()
    {
        return Err(invalid("since must precede until"));
    }
    Ok(())
}
fn change_matches(row: &Value, query: &BTreeMap<String, String>) -> Result<bool, ApiError> {
    for (key, value) in query {
        match key.as_str() {
            "kind" | "actor" | "operation_id" => {
                if row[key] != *value {
                    return Ok(false);
                }
            }
            "since" => {
                if chrono::DateTime::parse_from_rfc3339(row["time"].as_str().unwrap_or(""))
                    .map_err(|_| ApiError::new("internal", "invalid audit time", 500))?
                    < chrono::DateTime::parse_from_rfc3339(value)
                        .map_err(|_| invalid("invalid time"))?
                {
                    return Ok(false);
                }
            }
            "until" => {
                if chrono::DateTime::parse_from_rfc3339(row["time"].as_str().unwrap_or(""))
                    .map_err(|_| ApiError::new("internal", "invalid audit time", 500))?
                    >= chrono::DateTime::parse_from_rfc3339(value)
                        .map_err(|_| invalid("invalid time"))?
                {
                    return Ok(false);
                }
            }
            _ => {
                return Err(ApiError::new(
                    "invalid_argument",
                    "unknown change filter",
                    400,
                ));
            }
        }
    }
    Ok(true)
}

struct ReplayLease {
    control: ControlStore,
    pin: Option<String>,
}
impl Drop for ReplayLease {
    fn drop(&mut self) {
        if let Some(pin) = self.pin.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let control = self.control.clone();
            runtime.spawn(async move {
                let _ = control.release_pin(&pin).await;
            });
        }
    }
}
struct StreamLease {
    principal: String,
    streams: Arc<Mutex<BTreeMap<String, usize>>>,
}
impl Drop for StreamLease {
    fn drop(&mut self) {
        if let Ok(mut streams) = self.streams.lock()
            && let Some(n) = streams.get_mut(&self.principal)
        {
            *n -= 1;
            if *n == 0 {
                streams.remove(&self.principal);
            }
        }
    }
}
async fn event_stream(
    transport: &Transport,
    identity: Identity,
    mut query: BTreeMap<String, String>,
    last: Option<&str>,
) -> Result<Response, ApiError> {
    let types = query
        .remove("types")
        .map(|v| v.split(',').map(str::to_owned).collect::<Vec<_>>())
        .unwrap_or_default();
    let families = [
        "config",
        "provider",
        "selection",
        "node",
        "host",
        "flow",
        "dns",
        "dhcp",
        "operation",
    ];
    if !query.is_empty() || types.iter().any(|v| !families.contains(&v.as_str())) {
        return Err(ApiError::new("invalid_argument", "unknown event type", 400));
    }
    let (epoch, last) = match last {
        Some(last) => {
            let (epoch, id) = last
                .split_once(':')
                .ok_or_else(|| ApiError::new("invalid_argument", "invalid event ID", 400))?;
            (
                Some(epoch),
                Some(
                    id.parse::<u64>()
                        .map_err(|_| ApiError::new("invalid_argument", "invalid event ID", 400))?,
                ),
            )
        }
        None => (None, None),
    };
    let lease = {
        let mut streams = transport
            .app
            .streams
            .lock()
            .map_err(|_| ApiError::new("internal", "stream state unavailable", 500))?;
        if streams.values().sum::<usize>() >= 128
            || streams.get(&identity.actor).copied().unwrap_or(0) >= 4
        {
            return Err(ApiError::new(
                "resource_limit",
                "event stream quota full",
                429,
            ));
        }
        *streams.entry(identity.actor.clone()).or_default() += 1;
        StreamLease {
            principal: identity.actor.clone(),
            streams: transport.app.streams.clone(),
        }
    };
    // The quota lease is released if replay preparation fails. No mutex crosses await.
    let replay = transport
        .app
        .control
        .open_replay(epoch, last, types.clone(), now())
        .await
        .map_err(map_error)?;
    let app = transport.app.clone();
    let stream = event_generator(app, identity, types, replay, lease);
    Ok(Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .event(Event::default().event("heartbeat").data("{}")),
        )
        .into_response())
}
fn event_generator(
    app: App,
    identity: Identity,
    types: Vec<String>,
    replay: super::persistence::ReplaySnapshot,
    lease: StreamLease,
) -> impl Stream<Item = Result<Event, Infallible>> + Send + 'static {
    struct Cursor {
        app: App,
        identity: Identity,
        types: Vec<String>,
        epoch: String,
        position: u64,
        watermark: u64,
        pin: ReplayLease,
        queue: std::collections::VecDeque<Event>,
        ready: bool,
        started: tokio::time::Instant,
        _lease: StreamLease,
        closed: bool,
        overflow: bool,
    }
    let overflow = replay
        .events
        .iter()
        .map(|event| event.data.to_string().len())
        .sum::<usize>()
        > 1024 * 1024;
    let mut queue = std::collections::VecDeque::new();
    for event in replay.events.iter().filter(|_| !overflow) {
        queue.push_back(
            Event::default()
                .event(&event.event_type)
                .id(format!("{}:{}", replay.event_epoch, event.id))
                .json_data(&event.data)
                .expect("serializable event"),
        );
    }
    let state = Cursor {
        app: app.clone(),
        identity,
        types,
        epoch: replay.event_epoch,
        position: replay.through,
        watermark: replay.frontier,
        pin: ReplayLease {
            control: app.control.clone(),
            pin: Some(replay.pin_id),
        },
        queue,
        ready: replay.complete,
        started: tokio::time::Instant::now(),
        _lease: lease,
        closed: false,
        overflow,
    };
    futures::stream::unfold(state, |mut state| async move {
        loop {
            if state.closed || state.app.stopping.load(Ordering::Acquire) {
                return None;
            }
            if !state.app.tokens.load().valid_identity(&state.identity) {
                return None;
            }
            if state.overflow {
                state.closed = true;
                return Some((
                    Ok(Event::default().event("resync-required").data("{}")),
                    state,
                ));
            }
            if let Some(event) = state.queue.pop_front() {
                return Some((Ok(event), state));
            }
            if let Some(pin) = state.pin.pin.clone() {
                if state.started.elapsed() > Duration::from_secs(30) {
                    state.closed = true;
                    return Some((
                        Ok(Event::default().event("resync-required").data("{}")),
                        state,
                    ));
                }
                if state.ready {
                    let _ = state.app.control.release_pin(&pin).await;
                    state.pin.pin = None;
                    let event=Event::default().event("stream.ready").id(format!("{}:{}",state.epoch,state.watermark))
                        .json_data(json!({"event_epoch":state.epoch,"watermark":state.watermark.to_string()})).expect("ready");
                    return Some((Ok(event), state));
                }
                match state
                    .app
                    .control
                    .replay_page(&pin, state.position, state.types.clone(), 512, now())
                    .await
                {
                    Ok(page) => {
                        if page
                            .events
                            .iter()
                            .map(|event| event.data.to_string().len())
                            .sum::<usize>()
                            > 1024 * 1024
                        {
                            state.closed = true;
                            return Some((
                                Ok(Event::default().event("resync-required").data("{}")),
                                state,
                            ));
                        }
                        state.position = page.through;
                        state.ready = page.complete;
                        for event in page.events {
                            state.queue.push_back(
                                Event::default()
                                    .event(event.event_type)
                                    .id(format!("{}:{}", state.epoch, event.id))
                                    .json_data(event.data)
                                    .expect("event"),
                            );
                        }
                    }
                    Err(_) => {
                        state.closed = true;
                        return Some((
                            Ok(Event::default().event("resync-required").data("{}")),
                            state,
                        ));
                    }
                }
            } else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                match state
                    .app
                    .control
                    .events_page(state.position, state.types.clone(), 512, now())
                    .await
                {
                    Ok(page) => {
                        let bytes = page
                            .events
                            .iter()
                            .map(|e| e.data.to_string().len())
                            .sum::<usize>();
                        if !page.complete || bytes > 1024 * 1024 {
                            state.closed = true;
                            return Some((
                                Ok(Event::default().event("resync-required").data("{}")),
                                state,
                            ));
                        }
                        if page.through > state.position {
                            state.position = page.through;
                            for event in page.events {
                                state.queue.push_back(
                                    Event::default()
                                        .event(event.event_type)
                                        .id(format!("{}:{}", state.epoch, event.id))
                                        .json_data(event.data)
                                        .expect("event"),
                                );
                            }
                            state.queue.push_back(
                                Event::default()
                                    .event("stream.checkpoint")
                                    .id(format!("{}:{}", state.epoch, state.position))
                                    .data("{}"),
                            );
                        }
                    }
                    Err(_) => {
                        state.closed = true;
                        return Some((
                            Ok(Event::default().event("resync-required").data("{}")),
                            state,
                        ));
                    }
                }
            }
        }
    })
}

/// Reset the write deadline on progress; idle SSE connections have no write deadline.
struct DeadlineIo<S> {
    inner: S,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl<S> DeadlineIo<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            deadline: None,
        }
    }
    fn pending_write(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let sleep = self
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_secs(10))));
        if std::future::Future::poll(sleep.as_mut(), cx).is_ready() {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "management socket write timed out",
            )))
        } else {
            Poll::Pending
        }
    }
}
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for DeadlineIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}
impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for DeadlineIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(result) => {
                this.deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => match this.pending_write(cx) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Pending,
            },
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(result) => {
                this.deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => this.pending_write(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
async fn connection<S>(socket: S, router: Router, mut shutdown_rx: watch::Receiver<bool>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service =
        hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
            let router = router.clone();
            async move { router.oneshot(request.map(Body::new)).await }
        });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .max_buf_size(16 * 1024);
    let conn = builder.serve_connection(
        hyper_util::rt::TokioIo::new(DeadlineIo::new(socket)),
        service,
    );
    tokio::pin!(conn);
    tokio::select! {
        _=&mut conn=>{},
        _=async{while !*shutdown_rx.borrow(){if shutdown_rx.changed().await.is_err(){break;}}}=>{
            conn.as_mut().graceful_shutdown();
            let _=tokio::time::timeout(Duration::from_secs(2),&mut conn).await;
        }
    }
}
async fn finish_connections(connections: &mut JoinSet<()>) {
    let drained = tokio::time::timeout(Duration::from_secs(3), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
}
pub async fn serve_tcp(
    listener: TcpListener,
    app: App,
    shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_tcp_router(listener, app.clone(), router(app, false), shutdown_rx).await
}
pub async fn serve_metrics(
    listener: TcpListener,
    app: App,
    authenticated: bool,
    shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_tcp_router(
        listener,
        app.clone(),
        metrics_router(app, authenticated),
        shutdown_rx,
    )
    .await
}
async fn serve_tcp_router(
    listener: TcpListener,
    app: App,
    router: Router,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut connections = JoinSet::new();
    while !*shutdown_rx.borrow() {
        tokio::select! {
            changed=shutdown_rx.changed()=>{if changed.is_err()||*shutdown_rx.borrow(){break;}},
            result=connections.join_next(),if !connections.is_empty()=>{let _=result;},
            accepted=listener.accept(),if connections.len()<128=>{
                let(socket,_)=accepted?;socket.set_nodelay(true)?;
                connections.spawn(connection(socket,router.clone(),shutdown_rx.clone()));
            }
        }
    }
    app.stopping.store(true, Ordering::Release);
    finish_connections(&mut connections).await;
    Ok(())
}
pub fn bind_unix(path: &Path) -> anyhow::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    anyhow::ensure!(
        unsafe { libc::geteuid() } == 0,
        "Unix management listener requires root ownership"
    );
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        anyhow::ensure!(
            metadata.file_type().is_socket() && metadata.uid() == 0,
            "UDS path is not an owned socket"
        );
        // Only ECONNREFUSED proves a stale socket. A live or inaccessible owner is preserved.
        match UnixStream::connect(path) {
            Ok(_) => anyhow::bail!("Unix management socket is already active"),
            Err(error) if error.raw_os_error() == Some(libc::ECONNREFUSED) => {}
            Err(error) => return Err(error.into()),
        }
        let rechecked = std::fs::symlink_metadata(path)?;
        anyhow::ensure!(
            rechecked.dev() == metadata.dev() && rechecked.ino() == metadata.ino(),
            "Unix socket changed during stale check"
        );
        std::fs::remove_file(path)?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(path)?;
    // Filesystem socket ownership is established before callers start serving.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
pub async fn serve_unix(
    listener: UnixListener,
    app: App,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut connections = JoinSet::new();
    while !*shutdown_rx.borrow() {
        tokio::select! {
            changed=shutdown_rx.changed()=>{if changed.is_err()||*shutdown_rx.borrow(){break;}},
            result=connections.join_next(),if !connections.is_empty()=>{let _=result;},
            accepted=listener.accept(),if connections.len()<128=>{
                let(socket,_)=accepted?;
                if super::auth::unix_identity(socket.peer_cred()?.uid()).is_none(){continue;}
                connections.spawn(connection(socket,router(app.clone(),true),shutdown_rx.clone()));
            }
        }
    }
    app.stopping.store(true, Ordering::Release);
    finish_connections(&mut connections).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostic_response_preserves_actual_attempts_separately_from_rule_preview() {
        use crate::dns::{DnsPreviewAnswer, DnsPreviewAttempt};
        let attempt = |node: &str, status| DnsPreviewAttempt {
            server: "1.1.1.1:53".parse().unwrap(),
            protocol: "udp",
            via: "dns-proxy".into(),
            node: Some(node.into()),
            node_definition_id: Some(format!("ndef_{node}")),
            status,
            error_code: if status == "failed" {
                Some("transport_failed")
            } else {
                None
            },
        };
        let answer = DnsPreviewAnswer {
            upstream: "global".into(),
            addresses: vec!["203.0.113.1".parse().unwrap()],
            truncated: false,
            transport_attempts: vec![
                attempt("jp1", "failed"),
                attempt("hk1", "succeeded"),
                attempt("hk1", "succeeded"),
            ],
            transport_attempts_truncated: false,
        };
        let value = dns_preview_diagnostic(&answer);
        assert_eq!(value["upstream"], "global");
        assert_eq!(value["used_nodes"], json!(["hk1", "jp1"]));
        assert_eq!(value["transport_attempts"].as_array().unwrap().len(), 3);
        assert_eq!(value["transport_attempts"][0]["node"], "jp1");
        assert_eq!(
            value["transport_attempts"][0]["error_code"],
            "transport_failed"
        );
        assert_eq!(
            value["transport_attempts"][1]["node_definition_id"],
            "ndef_hk1"
        );
        assert!(!value["transport_attempts_truncated"].as_bool().unwrap());
        assert!(value.get("node_preview").is_none());
        let direct = DnsPreviewAnswer {
            transport_attempts: vec![DnsPreviewAttempt {
                server: "1.1.1.1:53".parse().unwrap(),
                protocol: "tcp",
                via: "DIRECT".into(),
                node: None,
                node_definition_id: None,
                status: "succeeded",
                error_code: None,
            }],
            ..answer
        };
        assert_eq!(dns_preview_diagnostic(&direct)["used_nodes"], json!([]));
    }
    #[test]
    fn nested_duplicate_json_and_invalid_keys_rejected() {
        assert!(strict_json(br#"{"a":{"b":1,"b":2}}"#).is_err());
        assert!(strict_json(br#"{"a":[{"b":1,"b":2}]}"#).is_err());
        assert_eq!(
            strict_json(br#"{"a":[null,true,1]}"#).unwrap(),
            json!({"a":[null,true,1]})
        );
    }
    #[test]
    fn routes_and_write_conditions_are_explicit() {
        assert!(operation_type(&Method::GET, "/config/reload").is_none());
        assert!(
            validate_write(
                &Method::POST,
                "/config/reload",
                &BTreeMap::new(),
                &json!({"candidate_id":"x"})
            )
            .is_err()
        );
        assert!(
            validate_write(
                &Method::POST,
                "/config/reload",
                &BTreeMap::new(),
                &json!({"candidate_id":"x","expected_generation":1,"secret":"x"})
            )
            .is_err()
        );
        assert!(decode_path("/api/v1/groups/a%2Fb").is_err());
    }
    #[test]
    fn strict_query_and_batch_conditions_are_checked_before_acceptance() {
        for uri in [
            "/api/v1/system?x=%ZZ",
            "/api/v1/system?x=%FF",
            "/api/v1/system?x=1&x=2",
            "/api/v1/system?=x",
        ] {
            assert!(query(&uri.parse().unwrap()).is_err());
        }
        assert_eq!(
            query(&"/api/v1/changes?actor=api%3Aadmin".parse().unwrap()).unwrap()["actor"],
            "api:admin"
        );
        assert!(
            validate_write(
                &Method::DELETE,
                "/dhcp/leases/aa:bb:cc:dd:ee:ff",
                &BTreeMap::new(),
                &json!({})
            )
            .is_err()
        );
        assert!(
            validate_write(
                &Method::DELETE,
                "/groups/proxy/selection",
                &BTreeMap::new(),
                &json!({})
            )
            .is_err()
        );
        for body in [
            json!({"dry_run":true}),
            json!({"dry_run":true,"ids":[]}),
            json!({"dry_run":true,"ids":["x","x"]}),
            json!({"dry_run":true,"ids":["x"],"expected_generation":1}),
            json!({"dry_run":true,"filter":{},"max_sessions":1,"expected_generation":1}),
            json!({"dry_run":true,"filter":{"stale":"true"},"max_sessions":1,"expected_generation":1}),
            json!({"dry_run":true,"filter":{"unknown":true},"max_sessions":1,"expected_generation":1}),
        ] {
            assert!(
                validate_write(&Method::POST, "/flows/terminate", &BTreeMap::new(), &body).is_err(),
                "{body}"
            );
        }
        assert!(
            validate_write(
                &Method::POST,
                "/flows/terminate",
                &BTreeMap::new(),
                &json!({"dry_run":true,"ids":["sess_x"]})
            )
            .is_ok()
        );
        assert!(validate_write(&Method::POST,"/flows/terminate",&BTreeMap::new(),&json!({"dry_run":true,"filter":{},"all":true,"expected_generation":1,"max_sessions":1000})).is_ok());
        assert!(operation_type(&Method::POST, "/rule-providers/update").is_some());
        assert!(operation_type(&Method::PUT, "/groups/a/b/selection").is_none());
        assert!(
            validate_write(
                &Method::POST,
                "/config/reload",
                &BTreeMap::new(),
                &json!({"candidate_id":"x","expected_generation":4294967296u64})
            )
            .is_err()
        );
    }
    #[tokio::test]
    async fn unix_binding_preserves_live_owner_and_replaces_stale_socket() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = bind_unix(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(bind_unix(&path).is_err());
        assert!(path.exists());
        drop(listener);
        assert!(bind_unix(&path).is_ok());
        let file = dir.path().join("ordinary");
        std::fs::write(&file, "preserved").unwrap();
        assert!(bind_unix(&file).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "preserved");
    }
    #[tokio::test]
    async fn stalled_socket_write_has_a_deadline() {
        use tokio::io::AsyncWriteExt;
        let (socket, _peer) = tokio::io::duplex(1);
        let mut io = DeadlineIo::new(socket);
        io.write_all(b"x").await.unwrap();
        io.deadline = Some(Box::pin(tokio::time::sleep(Duration::ZERO)));
        let error = tokio::time::timeout(Duration::from_secs(1), io.write_all(b"y"))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }
}
