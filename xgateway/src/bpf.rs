//! Aya control for the classifier and persistent TCP termination protection.
//! Loading, map updates and attachment remain separate operations; attachment is
//! the final startup step after routes and transparent listeners are ready.
use aya::{Ebpf, programs::tc::SchedClassifierLink};
use std::{collections::BTreeMap, fs::File, path::PathBuf};
use xgateway_common::{CidrEntry, CidrPrefix, MAX_GROUPS};

mod attachment;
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

pub use migration::migrate_guardian_pins;
pub use policy::validate_config;
pub use sampling::MapSample;
pub use telemetry::{BpfHostMetadata, BpfMapMetadata, BpfProgramMetadata};

pub struct Bpf {
    // Rust drops fields in declaration order; remove the link before map fds.
    link: Option<SchedClassifierLink>,
    ebpf: Ebpf,
    cidr: BTreeMap<CidrPrefix, CidrEntry>,
    group_ports: [u16; MAX_GROUPS as usize],
    guard_pin_root: PathBuf,
    guard_link: Option<SchedClassifierLink>,
    attached_interface: Option<String>,
    owner: u64,
    _owner_lock: File,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cleanup {
    pub dns: usize,
    pub flows: usize,
}

#[cfg(test)]
mod tests;
