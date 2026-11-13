//! Authoritative transparent proxy sessions. Kernel FLOW entries are a cache;
//! an accepted socket/UDP association remains here until its unique owner ends.
mod flow_control;
mod model;
mod owner;
mod registry;
mod snapshot;
mod termination;

pub use flow_control::{FlowControl, FlowIdentity, UnmanagedFlows};
pub use model::{
    AttributedSessionCountersSnapshot, NamedSessionCountersSnapshot, SessionAttribution,
    SessionCountersSnapshot, SessionLookupError, SessionProtocol, SessionScan, SessionSnapshot,
    SessionState, TerminationResult, node_definition_id, resolved_target_definition_id,
};
pub(super) use owner::{SessionHandle, SessionOwner, SessionTask};
pub use termination::BatchReservation;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, watch};

#[derive(Default)]
struct Counters {
    created: AtomicU64,
    closed: AtomicU64,
    upload: AtomicU64,
    download: AtomicU64,
}
impl Counters {
    fn snapshot(&self) -> SessionCountersSnapshot {
        let created = self.created.load(Ordering::Relaxed);
        let closed = self.closed.load(Ordering::Relaxed);
        SessionCountersSnapshot {
            created_total: created,
            closed_total: closed,
            open: created.saturating_sub(closed),
            payload_from_client_total: self.upload.load(Ordering::Relaxed),
            payload_to_client_total: self.download.load(Ordering::Relaxed),
        }
    }
}
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CounterKey {
    generation: Option<u32>,
    rule_index: Option<u32>,
    group: String,
    node: String,
    definition: String,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Tuple {
    protocol: SessionProtocol,
    client: SocketAddr,
    destination: SocketAddr,
}
struct Lifecycle {
    state: SessionState,
    closed: Option<Instant>,
    closed_ms: Option<u64>,
    closing: bool,
}
#[derive(Clone, Copy)]
struct Preparation {
    batch: u64,
    installed_new: bool,
    finalize_on_close: bool,
}
struct Entry {
    id: String,
    tuple: Tuple,
    target: u16,
    group: String,
    node: String,
    attribution: SessionAttribution,
    identity: Option<FlowIdentity>,
    control: Arc<dyn FlowControl>,
    created_ms: u64,
    last_ms: AtomicU64,
    upload: AtomicU64,
    download: AtomicU64,
    global_counters: Arc<Counters>,
    attributed_counters: Arc<Counters>,
    named_counters: [Arc<Counters>; 2],
    traffic_counters: Option<Arc<crate::traffic::ProxyCounters>>,
    lifecycle: Mutex<Lifecycle>,
    cancel: watch::Sender<bool>,
    closed: Notify,
    termination_lock: tokio::sync::Mutex<()>,
    preparation: Mutex<Option<Preparation>>,
    termination_started: AtomicBool,
    termination_complete: AtomicBool,
    retained_closed: AtomicBool,
    registry: std::sync::Weak<SessionRegistry>,
}
#[derive(Default)]
struct Rows {
    entries: BTreeMap<String, Arc<Entry>>,
    owners: HashMap<Tuple, String>,
    blocked_targets: BTreeSet<u16>,
    closed_order: BTreeSet<(Instant, String)>,
    last_capacity_eviction: Option<Instant>,
}

pub struct SessionRegistry {
    pub traffic: crate::traffic::ProxyMeter,
    instance: String,
    next: AtomicU64,
    next_batch: AtomicU64,
    rows: Mutex<Rows>,
    retention: Duration,
    max_live: usize,
    max_closed: usize,
    tcp_open: AtomicU64,
    udp_open: AtomicU64,
    attributed_counters: Mutex<super::counter_history::CounterHistory<CounterKey, Counters>>,
    named_counters: Mutex<BTreeMap<(&'static str, String), Arc<Counters>>>,
    name_overflow: Arc<Counters>,
    counters: Arc<Counters>,
}

/// Exact live attribution used by lifecycle management. Unlike presentation
/// snapshots this never stops at a row limit or consults kernel capabilities.
#[derive(Default)]
pub struct SessionReferences {
    pub targets: BTreeSet<u16>,
    pub generations: BTreeSet<u32>,
    pub unknown_generation: bool,
}
impl Rows {
    /// Tuple ownership is authoritative even while old entries are retained.
    fn owned_entries(&self) -> impl Iterator<Item = &Arc<Entry>> {
        self.owners.values().filter_map(|id| self.entries.get(id))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests;
