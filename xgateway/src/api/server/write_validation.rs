//! Endpoint-specific mutation routes and typed preconditions.
use super::super::persistence::ApiError;
use super::response::{invalid, view_error};
use axum::http::Method;
use serde_json::Value;
use std::collections::BTreeMap;
pub(super) fn operation_type(method: &Method, path: &str) -> Option<&'static str> {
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
fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u64>().is_ok()
}
pub(super) fn validate_write(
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
            (p, "DELETE") if p.starts_with("/dhcp/leases/") => (
                &[],
                &[],
                &["lan", "expected_lease_id"],
                &["expected_lease_id"],
            ),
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
    if query.get("lan").is_some_and(String::is_empty) {
        return Err(invalid("LAN name must not be empty"));
    }
    if path == "/dns/cache" {
        if let Some(domain) = query.get("domain") {
            if domain.is_empty() || query.contains_key("all") {
                return Err(invalid("domain and all cannot be combined"));
            }
            super::super::views::normalize_domain(domain).map_err(view_error)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::server::request::{decode_path, query};
    use serde_json::json;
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
}
