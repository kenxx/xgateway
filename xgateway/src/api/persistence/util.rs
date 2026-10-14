//! Encodings shared by durable identities, timestamps and SQL sequence values.

use anyhow::{Context, Result};

pub(super) fn timestamp(now: i64) -> Result<String> {
    Ok(chrono::DateTime::from_timestamp(now, 0)
        .context("timestamp outside supported UTC range")?
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}
pub(super) fn random_id(prefix: &str) -> String {
    format!("{prefix}_{:032x}", rand::random::<u128>())
}
pub(super) fn to_sql_id(id: u64) -> Result<i64> {
    id.try_into()
        .context("sequence exceeds SQLite integer range")
}
