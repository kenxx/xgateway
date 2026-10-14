//! Durable operation acceptance, semantic replay and bounded execution jobs.
use super::super::{
    Command,
    auth::Identity,
    map_error, now,
    persistence::{ApiError, NewOperation, canonical_request_signature},
};
use super::{
    request::{strict_json, visible},
    response::{response, view_error},
    routing::Transport,
    write_validation::{operation_type, validate_write},
};
use crate::config::ApiRole;
use axum::{
    body::to_bytes,
    extract::Request,
    http::{HeaderValue, StatusCode},
    response::Response,
};
use serde_json::json;
use std::{collections::BTreeMap, time::Duration};

pub(super) async fn handle(
    transport: &Transport,
    identity: Identity,
    endpoint: &str,
    mut query: BTreeMap<String, String>,
    request: Request,
    id: &str,
) -> Result<Response, ApiError> {
    let backend = &transport.app.backend;
    let control = &transport.app.control;
    let method = request.method().clone();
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
        *domain = super::super::views::normalize_domain(domain).map_err(view_error)?;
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
