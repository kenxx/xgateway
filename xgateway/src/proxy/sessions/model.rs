//! Immutable session attribution and public query/result types.
use crate::{config::NodeConfig, group::ResolvedTarget};
use serde::Serialize;
use std::{hash::BuildHasher, net::SocketAddr, sync::LazyLock};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionProtocol {
    Tcp,
    Udp,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionState {
    Connecting,
    Active,
    Terminating,
    Closed,
}

/// Attribution is captured once. Missing historical evidence stays unknown.
#[derive(Clone, Debug, Default, Serialize)]
pub struct SessionAttribution {
    pub config_generation: Option<u32>,
    pub rule_index: Option<u32>,
    pub rule_text: Option<String>,
    pub domain: Option<String>,
    pub domain_source: Option<String>,
    pub node_definition_id: String,
    /// Kernel evidence captured by select_flow. Registration rejects a racing
    /// new incarnation instead of mixing its cookie with an old rule/node.
    #[serde(skip)]
    pub expected_flow_cookie: Option<u64>,
}

/// A process-keyed digest distinguishes secret versions without exposing a
/// plain password hash. Definition IDs are opaque and scoped to this daemon.
pub fn node_definition_id(node: &NodeConfig) -> String {
    static KEY: LazyLock<std::collections::hash_map::RandomState> =
        LazyLock::new(std::collections::hash_map::RandomState::new);
    let data = (
        &node.name,
        &node.node_type,
        &node.address,
        &node.method,
        &node.password,
    );
    format!("ndef_{:016x}", KEY.hash_one(data))
}

/// Builtin choices have stable identities without inventing an SS definition.
pub fn resolved_target_definition_id(target: &ResolvedTarget) -> String {
    match target {
        ResolvedTarget::Direct => "builtin:DIRECT".into(),
        ResolvedTarget::Reject => "builtin:REJECT".into(),
        ResolvedTarget::Proxy(node) => node_definition_id(node),
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionSnapshot {
    pub id: String,
    pub protocol: SessionProtocol,
    pub client: SocketAddr,
    pub destination: SocketAddr,
    pub target: u16,
    pub group: String,
    pub node: String,
    pub attribution: SessionAttribution,
    pub state: SessionState,
    pub created_at_ms: u64,
    pub last_activity_at_ms: u64,
    pub closed_at_ms: Option<u64>,
    pub payload_from_client_total: u64,
    pub payload_to_client_total: u64,
    pub flow_cookie: Option<u64>,
    pub can_terminate: bool,
    pub termination_unavailable_reason: Option<String>,
}
pub struct SessionScan {
    pub items: Vec<SessionSnapshot>,
    pub complete: bool,
    pub examined: usize,
    pub truncated_reason: Option<&'static str>,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct SessionCountersSnapshot {
    pub created_total: u64,
    pub closed_total: u64,
    pub open: u64,
    pub payload_from_client_total: u64,
    pub payload_to_client_total: u64,
}
#[derive(Clone, Debug)]
pub struct NamedSessionCountersSnapshot {
    pub kind: &'static str,
    pub name: String,
    pub counters: SessionCountersSnapshot,
}
#[derive(Clone, Debug, Serialize)]
pub struct AttributedSessionCountersSnapshot {
    pub config_generation: Option<u32>,
    pub rule_index: Option<u32>,
    pub group: String,
    pub node: String,
    pub node_definition_id: String,
    pub counters: SessionCountersSnapshot,
}
#[derive(Clone, Debug, Serialize)]
pub struct TerminationResult {
    pub id: String,
    pub protocol: SessionProtocol,
    pub state: SessionState,
    pub already_closed: bool,
    pub guard_installed: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionLookupError {
    InstanceExpired,
    NotFound,
}
impl std::fmt::Display for SessionLookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InstanceExpired => "session_instance_expired",
            Self::NotFound => "session_not_found",
        })
    }
}
impl std::error::Error for SessionLookupError {}
