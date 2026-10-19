//! Serializable host observations and explicitly typed repair plans.
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SysctlObservation {
    pub key: String,
    pub expected: String,
    pub actual: Option<String>,
    pub original: Option<String>,
    pub in_sync: Option<bool>,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct HostSnapshot {
    pub checked_at: String,
    pub config_generation: u32,
    pub in_sync: Option<bool>,
    pub sysctl: Vec<SysctlObservation>,
    pub lan_interfaces: Vec<Value>,
    pub policy_routing: Value,
    pub nftables: Value,
    pub tc: Vec<Value>,
    pub termination_enforcement: Value,
    pub bpf_maps: Vec<Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostAction {
    Sysctl {
        key: String,
        path: String,
        before: Option<String>,
        after: String,
    },
    Nftables {
        table: String,
        before: Option<String>,
        after: String,
    },
    PolicyRule {
        table: u32,
        fwmark: u32,
        priority: u32,
    },
    LocalRoute {
        table: u32,
    },
    TcAttach {
        interface: String,
    },
    LanAddress {
        interface: String,
        address: String,
    },
    LanLinkUp {
        interface: String,
    },
}
#[derive(Clone, Debug, Serialize)]
pub struct HostPlan {
    pub dry_run: bool,
    pub config_generation: u32,
    pub in_sync: Option<bool>,
    pub planned: Vec<HostAction>,
    pub applied: Vec<Value>,
    pub failed: Vec<Value>,
    pub change_ids: Vec<String>,
}
