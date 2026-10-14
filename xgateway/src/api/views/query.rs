//! Typed query validation and normalized DNS name boundaries.
use super::{Query, ViewError};
use std::net::Ipv4Addr;
pub fn normalize_domain(value: &str) -> Result<String, ViewError> {
    let value = value.trim_end_matches('.');
    let normalized = idna::domain_to_ascii(value)
        .map_err(|_| ViewError::invalid("invalid domain name"))?
        .to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label
                    .bytes()
                    .any(|byte| !(byte.is_ascii_alphanumeric() || b"-_".contains(&byte)))
        })
    {
        return Err(ViewError::invalid("invalid domain name"));
    }
    Ok(normalized)
}
pub fn domain_suffix(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}
pub(super) fn validate_query(query: &Query, allowed: &[&str]) -> Result<(), ViewError> {
    if let Some(key) = query
        .keys()
        .find(|key| !allowed.contains(&key.as_str()) && !matches!(key.as_str(), "limit" | "cursor"))
    {
        return Err(ViewError::invalid(format!("unknown query parameter {key}")));
    }
    Ok(())
}
pub(super) fn enum_query(query: &Query, key: &str, allowed: &[&str]) -> Result<(), ViewError> {
    if query
        .get(key)
        .is_some_and(|value| !allowed.contains(&value.as_str()))
    {
        return Err(ViewError::invalid(format!("invalid {key}")));
    }
    Ok(())
}
pub(super) fn bool_query(query: &Query, key: &str) -> Result<Option<bool>, ViewError> {
    query
        .get(key)
        .map(|value| match value.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(ViewError::invalid(format!("{key} must be true or false"))),
        })
        .transpose()
}
pub(super) fn integer_query(query: &Query, key: &str) -> Result<Option<u32>, ViewError> {
    query
        .get(key)
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|_| ViewError::invalid(format!("invalid {key}")))
        })
        .transpose()
}
pub(super) fn parse_generation(query: &Query) -> Result<Option<u32>, ViewError> {
    integer_query(query, "generation")
}
pub(super) fn ipv4_query(query: &Query, key: &str) -> Result<Option<Ipv4Addr>, ViewError> {
    query
        .get(key)
        .map(|value| {
            value
                .parse()
                .map_err(|_| ViewError::invalid(format!("invalid {key}")))
        })
        .transpose()
}
pub(super) fn domain_query(query: &Query, key: &str) -> Result<Option<String>, ViewError> {
    query
        .get(key)
        .map(|value| normalize_domain(value))
        .transpose()
}
