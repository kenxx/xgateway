//! Management API v1, matching the reviewed v0.2 design.
pub mod auth;
pub mod candidates;
pub mod commands;
pub mod history;
pub mod host;
pub mod openapi;
pub mod operation_runner;
pub mod persistence;
pub mod server;
#[cfg(test)]
mod server_tests;
pub mod snapshots;
pub mod views;

use auth::Identity;
use futures::future::BoxFuture;
use persistence::{ApiError, Operation};
use serde_json::Value;
use std::collections::BTreeMap;

pub type ApiResult<T> = std::result::Result<T, ApiError>;
#[derive(Clone)]
pub struct Command {
    pub control: commands::ControlCommand,
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub body: Value,
    pub identity: Identity,
    pub operation: Operation,
}

/// HTTP is a client of the core owners, never a second map/network writer.
pub trait Backend: Send + Sync {
    fn read_view(
        &self,
        endpoint: String,
        query: BTreeMap<String, String>,
    ) -> BoxFuture<'_, ApiResult<views::ReadView>>;
    fn execute(&self, command: Command) -> BoxFuture<'_, ApiResult<Value>>;
    fn prepare_command(&self, _path: String, body: Value) -> BoxFuture<'_, ApiResult<Value>> {
        Box::pin(async move { Ok(body) })
    }
    fn resolve_preview(
        &self,
        domain: String,
        expected_generation: u32,
        expected_revision: u64,
    ) -> BoxFuture<'_, ApiResult<crate::dns::DnsPreviewAnswer>>;
    fn metrics(&self) -> BoxFuture<'_, ApiResult<String>>;
}

pub fn map_error(error: anyhow::Error) -> ApiError {
    map_error_ref(&error)
}

pub fn map_error_ref(error: &anyhow::Error) -> ApiError {
    if let Some(error) = error.downcast_ref::<ApiError>() {
        return error.clone();
    }
    let text = error.to_string();
    for (code, status) in [
        ("source_changed", 409),
        ("generation_conflict", 409),
        ("candidate_expired", 410),
        ("candidate_consumed", 409),
        ("resource_limit", 429),
        ("restart_required", 422),
        ("termination_guard_full", 503),
        ("feature_unavailable", 501),
        ("not_ready", 503),
        ("lease_conflict", 409),
        ("lease_static", 409),
        ("session_instance_expired", 410),
        ("cannot_terminate_direct", 422),
        ("cannot_terminate_observation", 422),
        ("session_not_found", 404),
        ("lease_not_found", 404),
    ] {
        if text.contains(code) {
            return ApiError::new(code, code.replace('_', " "), status);
        }
    }
    tracing::error!(error_type=%std::any::type_name_of_val(&error),"management operation failed");
    ApiError::new("internal", "management operation failed", 500)
}
pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 15)] as char);
    }
    encoded
}

#[cfg(test)]
#[test]
fn sha256_hex_matches_persisted_lowercase_encoding() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
