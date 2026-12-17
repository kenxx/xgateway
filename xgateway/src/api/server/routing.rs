//! Transport authentication and dispatch into read/write endpoint groups.
use super::super::{auth::Identity, candidates::opaque_id, persistence::ApiError};
use super::{
    App, operations, read,
    request::{decode_path, query, visible},
    response::{fail, snapshot_quota_retry_after},
    static_ui,
};
use crate::config::ApiRole;
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, Method},
    response::{IntoResponse, Response},
    routing::any,
};
use std::sync::atomic::Ordering;
#[derive(Clone)]
pub(super) struct Transport {
    pub(super) app: App,
    pub(super) unix: bool,
    pub(super) metrics_only: bool,
    pub(super) metrics_auth: bool,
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
        let uri = request.uri().clone();
        match handle(&transport, request, &request_id).await {
            Ok(response) => response,
            Err(error) => {
                if let Some(retry_after_seconds) = snapshot_quota_retry_after(&error) {
                    tracing::warn!(
                        request_id = %request_id,
                        endpoint = %uri.path(),
                        snapshot_count = error.details["snapshot_count"].as_u64().unwrap_or_default(),
                        retry_after_seconds,
                        "principal snapshot quota exhausted"
                    );
                }
                fail(error, &request_id)
            }
        }
    };
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        result.headers_mut().insert("x-request-id", value);
    }
    // API/error envelopes always disable caching; static assets set their own
    // cache policy before returning from the dispatch boundary.
    if !result.headers().contains_key("cache-control") {
        result
            .headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-store"));
    }
    static_ui::security_headers(result.headers_mut());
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
    let backend = &transport.app.backend;
    let tokens = &transport.app.tokens;
    let method = request.method().clone();
    let path = decode_path(request.uri().path())?;
    if !transport.unix
        && !transport.metrics_only
        && path != "/api"
        && !path.starts_with("/api/")
        && path != "/metrics"
        && let Some(directory) = &transport.app.ui_directory
    {
        return Ok(static_ui::serve(directory.clone(), path, method).await);
    }
    let query = query(request.uri())?;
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
        read::handle(transport, identity, endpoint, query, request).await
    } else {
        operations::handle(transport, identity, endpoint, query, request, id).await
    }
}
