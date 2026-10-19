//! Validated management command argument extraction.

use super::*;

pub(super) fn body_string<'a>(body: &'a Value, key: &str) -> Result<&'a str> {
    body[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new("invalid_argument", format!("{key} required"), 400).into())
}
pub(super) fn body_u32(body: &Value, key: &str) -> Result<u32> {
    body[key]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| ApiError::new("invalid_argument", format!("{key} must be u32"), 400).into())
}
pub(super) fn query_string<'a>(query: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    query
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| ApiError::new("invalid_argument", format!("{key} required"), 400).into())
}
pub(super) fn query_u32(query: &BTreeMap<String, String>, key: &str) -> Result<u32> {
    query_string(query, key)?
        .parse()
        .map_err(|_| ApiError::new("invalid_argument", format!("{key} must be u32"), 400).into())
}

/// A missing scope is compatible only with a single configured LAN.
pub(super) fn revoke_lan<'a>(
    config: &'a Config,
    query: &'a BTreeMap<String, String>,
) -> ApiResult<&'a str> {
    match query.get("lan") {
        Some(name) if config.lan(name).is_some() => Ok(name.as_str()),
        Some(_) => Err(ApiError::new("invalid_argument", "unknown LAN name", 400)),
        None if config.lans.len() == 1 => Ok(config.lans[0].name.as_str()),
        None => Err(ApiError::new(
            "invalid_argument",
            "lan is required when multiple LANs are configured",
            400,
        )
        .with_details(json!({"lans":config.lans.iter().map(|lan| &lan.name).collect::<Vec<_>>()}))),
    }
}
