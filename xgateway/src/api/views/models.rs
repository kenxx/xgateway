//! Immutable capture types shared by collection and preview renderers.
use crate::{config::Config, rules::Rules};
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
pub type Query = BTreeMap<String, String>;

#[derive(Clone, Debug, Serialize)]
pub struct ReadMeta {
    pub instance_id: String,
    pub config_generation: u32,
    #[serde(serialize_with = "decimal")]
    pub control_revision: u64,
    pub observed_at: String,
    pub updating: bool,
}
fn decimal<S: serde::Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&value.to_string())
}

#[derive(Clone, Debug)]
pub struct ViewError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Value,
}
impl ViewError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: Value::Null,
        }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_argument", message)
    }
}
impl std::fmt::Display for ViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ViewError {}

#[derive(Clone, Debug)]
pub struct GroupSnapshot {
    pub selected: Option<String>,
    pub auto_timing: Option<crate::group::AutoTiming>,
    pub selected_source: String,
    pub selection_revision: u64,
    pub listen_port: Option<u16>,
    pub proxy_sessions_open: u64,
    pub flow_observations: Option<usize>,
}
impl Default for GroupSnapshot {
    fn default() -> Self {
        Self {
            selected: None,
            auto_timing: None,
            selected_source: "default".into(),
            selection_revision: 0,
            listen_port: None,
            proxy_sessions_open: 0,
            flow_observations: None,
        }
    }
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct NodeHealthSnapshot {
    pub up: Option<bool>,
    pub latency_ms: Option<u64>,
    /// Preserve submillisecond evidence for selection; the wire DTO uses ms.
    #[serde(skip)]
    pub latency: Option<Duration>,
    pub consecutive_failures: u32,
    pub last_checked_at: Option<String>,
    pub next_check_at: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CapturedList {
    pub items: Vec<Value>,
    pub consistency: &'static str,
    pub complete: bool,
    pub truncation_reason: Option<String>,
    pub extra: Value,
}
impl CapturedList {
    pub fn new(items: Vec<Value>, consistency: &'static str) -> Self {
        Self {
            items,
            consistency,
            complete: true,
            truncation_reason: None,
            extra: json!({}),
        }
    }
}

pub struct ReadView {
    pub meta: ReadMeta,
    pub config: Arc<Config>,
    pub rules: Arc<Rules>,
    pub historical_rules: BTreeMap<u32, Arc<crate::rules::RuleMetadata>>,
    pub historical_rule_rows: BTreeMap<u32, Vec<Value>>,
    pub targets: BTreeMap<u16, String>,
    pub groups: BTreeMap<String, GroupSnapshot>,
    pub node_health: BTreeMap<String, NodeHealthSnapshot>,
    pub node_definition_ids: BTreeMap<String, String>,
    /// Payload totals keyed by immutable node definition identity.
    pub node_counters: BTreeMap<String, (u64, u64)>,
    pub proxy_counters_complete: bool,
    pub node_sessions_open: BTreeMap<String, u64>,
    pub system: Value,
    pub health: Value,
    pub host: Value,
    pub config_summary: Value,
    pub persistent_overrides: Value,
    pub stats: Value,
    pub traffic: Value,
    pub providers: Vec<Value>,
    pub flows: Vec<Value>,
    pub dns_mappings: Vec<Value>,
    pub dns_cache: Vec<Value>,
    pub dns_upstreams: Vec<Value>,
    pub dhcp_leases: Vec<Value>,
    pub dhcp_pool: Value,
    pub dhcp_pools: Vec<Value>,
    pub draining_groups: Vec<Value>,
    pub draining_nodes: Vec<Value>,
    pub rule_counters: BTreeMap<(u32, u16), Value>,
    /// Collection limitations reported by the bridge, keyed by endpoint.
    pub scan_limits: BTreeMap<String, String>,
}
impl ReadView {
    pub fn new(
        meta: ReadMeta,
        config: Arc<Config>,
        rules: Arc<Rules>,
        targets: BTreeMap<u16, String>,
    ) -> Self {
        Self {
            meta,
            config,
            rules,
            targets,
            historical_rules: BTreeMap::new(),
            historical_rule_rows: BTreeMap::new(),
            groups: BTreeMap::new(),
            node_health: BTreeMap::new(),
            node_definition_ids: BTreeMap::new(),
            node_counters: BTreeMap::new(),
            proxy_counters_complete: true,
            node_sessions_open: BTreeMap::new(),
            system: json!({}),
            health: json!({}),
            host: json!({}),
            config_summary: json!({}),
            persistent_overrides: json!({}),
            stats: json!({}),
            traffic: json!({}),
            providers: vec![],
            flows: vec![],
            dns_mappings: vec![],
            dns_cache: vec![],
            dns_upstreams: vec![],
            dhcp_leases: vec![],
            dhcp_pool: Value::Null,
            dhcp_pools: vec![],
            draining_groups: vec![],
            draining_nodes: vec![],
            rule_counters: BTreeMap::new(),
            scan_limits: BTreeMap::new(),
        }
    }
}
