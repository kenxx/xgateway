//! Aya control for the classifier and persistent TCP termination protection.
//! Loading, map updates and attachment remain separate operations; attachment is
//! the final startup step after routes and transparent listeners are ready.
use aya::{Ebpf, programs::tc::SchedClassifierLink};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    path::PathBuf,
};
use xgateway_common::{CidrEntry, CidrPrefix, Config, MAX_GROUPS};

mod attachment;
mod batch;
mod control;
mod dns;
mod flows;
mod lifecycle;
mod migration;
mod policy;
mod protection;
mod query;
mod sampling;
mod schema;
mod telemetry;

pub use flows::LifecycleReferences;
pub use migration::migrate_guardian_pins;
pub use policy::validate_config;
pub use sampling::MapSample;
pub use telemetry::{BpfHostMetadata, BpfInterfaceMetadata, BpfMapMetadata, BpfProgramMetadata};

pub struct Bpf {
    // Rust drops fields in declaration order; remove the link before map fds.
    links: BTreeMap<String, SchedClassifierLink>,
    egress_links: BTreeMap<String, SchedClassifierLink>,
    ebpf: Ebpf,
    cidr: BTreeMap<CidrPrefix, CidrEntry>,
    group_ports: [u16; MAX_GROUPS as usize],
    lan_configs: BTreeMap<u32, Config>,
    lan_interfaces: BTreeMap<String, u32>,
    lan_prefixes: BTreeSet<CidrPrefix>,
    guard_pin_root: PathBuf,
    guard_links: BTreeMap<String, SchedClassifierLink>,
    attached_interfaces: BTreeSet<String>,
    owner: u64,
    history_scan: batch::GenerationScan,
    flow_cleanup_cursor: batch::BatchCursor<xgateway_common::FlowEntry>,
    dns_cleanup_cursor: batch::BatchCursor<xgateway_common::DnsEntry, u32>,
    guard_reclaim_cursor: batch::BatchCursor<xgateway_common::TcpGuard>,
    session_reclaim_cursor: batch::BatchCursor<xgateway_common::FlowEntry>,
    _owner_lock: File,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cleanup {
    pub dns: usize,
    pub flows: usize,
}

#[cfg(test)]
mod tests;
