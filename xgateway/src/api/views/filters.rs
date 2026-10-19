//! Captured collection filtering and deterministic ordering.
use super::{
    Query,
    query::{domain_suffix, normalize_domain},
};
use serde_json::Value;
use std::net::Ipv4Addr;
pub fn flow_matches(row: &Value, query: &Query, generation: u32) -> bool {
    matches_filters("/flows", row, query, generation)
}
pub(super) fn matches_filters(endpoint: &str, row: &Value, query: &Query, generation: u32) -> bool {
    query.iter().all(|(key, value)| {
        let field = match (endpoint, key.as_str()) {
            (_, "limit" | "cursor" | "generation" | "status") => return true,
            ("/flows", "client_ip") => &row["client"]["ip"],
            ("/flows", "destination_ip") => &row["destination"]["ip"],
            ("/flows", "stale") => {
                return row["config_generation"]
                    .as_u64()
                    .map(|number| number != u64::from(generation))
                    == Some(value == "true");
            }
            ("/flows", "state") => &row["state"],
            ("/nodes", "up") => &row["health"]["up"],
            ("/nodes", "health") => return row["health"]["up"].is_null(),
            (_, "target") => {
                return row["target"]["name"] == *value
                    || row["target"]["type"]
                        .as_str()
                        .is_some_and(|kind| kind.eq_ignore_ascii_case(value));
            }
            (_, "domain") => {
                return normalize_domain(value).ok().is_some_and(|suffix| {
                    row["domain"]
                        .as_str()
                        .is_some_and(|domain| domain_suffix(domain, &suffix))
                });
            }
            ("/dhcp/leases", "lan") => &row["lan_id"],
            (_, "mac") => {
                return crate::store::normalize_mac(value)
                    .ok()
                    .is_some_and(|mac| row["mac"] == mac);
            }
            _ => &row[key],
        };
        if let Some(text) = field.as_str() {
            text == value
        } else if let Some(flag) = field.as_bool() {
            flag == (value == "true")
        } else if let Some(number) = field.as_u64() {
            value.parse::<u64>() == Ok(number)
        } else {
            false
        }
    }) && (endpoint != "/flows" || query.contains_key("state") || row["state"] != "closed")
}
pub(super) fn sort_rows(endpoint: &str, rows: &mut [Value]) {
    match endpoint {
        "/flows" => rows.sort_by(|left, right| {
            left["created_at"]
                .as_str()
                .unwrap_or("\u{10ffff}")
                .cmp(right["created_at"].as_str().unwrap_or("\u{10ffff}"))
                .then_with(|| left["id"].as_str().cmp(&right["id"].as_str()))
        }),
        "/dns/mappings" => rows.sort_by_key(|row| {
            row["ip"]
                .as_str()
                .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
        }),
        "/dns/cache" => rows.sort_by_key(|row| {
            (
                row["domain"].as_str().unwrap_or_default().to_owned(),
                row["type"].to_string(),
                row["class"].to_string(),
                row["upstream"].to_string(),
                format!(
                    "{}:{}:{}:{}",
                    row["recursion_desired"],
                    row["checking_disabled"],
                    row["dnssec_ok"],
                    row["edns_present"]
                ),
            )
        }),
        "/dhcp/leases" => rows.sort_by_key(|row| {
            (
                row["lan_id"].as_str().unwrap_or_default().to_owned(),
                row["ip"]
                    .as_str()
                    .and_then(|ip| ip.parse::<Ipv4Addr>().ok()),
                row["kind"].as_str().unwrap_or_default().to_owned(),
                row["lease_id"].to_string(),
            )
        }),
        _ => {}
    }
}
