//! Canonical DNS names shared by routing rules and management queries.
use anyhow::{Result, bail};

pub(crate) fn normalize_domain(value: &str) -> Result<String> {
    let normalized = idna::domain_to_ascii(value.trim_end_matches('.'))
        .map_err(|_| anyhow::anyhow!("invalid domain name"))?
        .to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        })
    {
        bail!("invalid domain name");
    }
    Ok(normalized)
}
