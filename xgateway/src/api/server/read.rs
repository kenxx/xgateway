//! Captured reads, pagination and explicit DNS diagnostics.
use super::super::{auth::Identity, map_error, persistence::ApiError, views::MatchQuery};
use super::{
    audit,
    events::event_stream,
    request::take_limit,
    response::{invalid, response, view_error},
    routing::Transport,
};
use crate::config::ApiRole;
use axum::{extract::Request, http::StatusCode, response::Response};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) async fn handle(
    transport: &Transport,
    identity: Identity,
    endpoint: &str,
    mut query: BTreeMap<String, String>,
    request: Request,
) -> Result<Response, ApiError> {
    let backend = &transport.app.backend;
    let control = &transport.app.control;
    let snapshots = &transport.app.snapshots;
    if endpoint == "/auth" {
        if !query.is_empty() {
            return Err(invalid("unknown query parameter"));
        }
        return Ok(response(
            json!({"actor":identity.actor,"role":identity.role}),
            StatusCode::OK,
        ));
    }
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
    let pagination_requested = query.contains_key("limit") || query.contains_key("cursor");
    let limit = take_limit(&mut query)?;
    let cursor = query.remove("cursor");
    // The cursor authenticates the endpoint, actor, query and captured metadata.
    // No database or runtime capture is needed to serve a continuation.
    if let Some(cursor) = &cursor {
        let value = snapshots
            .continue_page(&identity.actor, endpoint, &query, limit, cursor)
            .map_err(view_error)?;
        return Ok(response(value, StatusCode::OK));
    }
    let view = backend.read_view(endpoint.into(), query.clone()).await?;
    if endpoint == "/changes" {
        return audit::page(
            transport,
            &identity,
            endpoint,
            &query,
            limit,
            cursor.as_deref(),
            &view.meta,
        )
        .await;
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
    Ok(response(value, status))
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
}
