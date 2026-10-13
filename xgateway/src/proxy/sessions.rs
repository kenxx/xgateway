//! Authoritative transparent proxy sessions. Kernel FLOW entries are a cache;
//! an accepted socket/UDP association remains here until its unique owner ends.
use crate::config::NodeConfig;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    future::Future,
    hash::BuildHasher,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, watch};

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlowIdentity {
    pub protocol: SessionProtocol,
    pub client: SocketAddr,
    pub destination: SocketAddr,
    pub target: u16,
    pub cookie: u64,
}

/// Calls must compare the incarnation inside the kernel, rather than perform
/// a user-space lookup followed by an unconditional delete. A true TCP
/// capability also asserts a pinned protection hook survives daemon exit.
pub trait FlowControl: Send + Sync {
    fn flow_cookie(
        &self,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
    ) -> Result<Option<u64>>;
    /// Validate captured selection evidence before claiming immutable kernel
    /// metadata. Kernel adapters override this to compare and register inside
    /// one short control section; a mismatch must have no claim side effects.
    fn claim_flow_cookie(
        &self,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
        expected_cookie: Option<u64>,
    ) -> Result<Option<u64>> {
        let cookie = self
            .flow_cookie(protocol, client, destination, target)?
            .filter(|cookie| *cookie != 0);
        if expected_cookie.is_some_and(|expected| cookie != Some(expected)) {
            bail!("flow_incarnation_changed: retry node selection with current flow")
        }
        Ok(cookie)
    }
    fn tcp_termination_supported(&self) -> bool {
        false
    }
    fn udp_termination_supported(&self) -> bool {
        false
    }
    fn prepare_tcp_termination(&self, _identity: &FlowIdentity) -> Result<()> {
        bail!("feature_unavailable: continuous TCP protection is unavailable")
    }
    /// True means this call installed a new guard. False means the same
    /// incarnation was already reserved; that guard belongs to its old owner.
    fn prepare_tcp_termination_owned(&self, identity: &FlowIdentity) -> Result<bool> {
        self.prepare_tcp_termination(identity)?;
        Ok(true)
    }
    /// Roll back only a TERMINATING reservation, comparing owner and cookie.
    /// A CLOSED guard must never be released by this method.
    fn cancel_tcp_reservation(&self, _identity: &FlowIdentity) -> Result<bool> {
        bail!("feature_unavailable: safe TCP reservation rollback is unavailable")
    }
    fn invalidate_flow(&self, _identity: &FlowIdentity) -> Result<bool> {
        bail!("feature_unavailable: atomic flow invalidation is unavailable")
    }
    /// Release immutable socket metadata on a natural TCP close while leaving
    /// the packet cache intact. This too must compare the kernel cookie.
    fn release_session(&self, _identity: &FlowIdentity) -> Result<bool> {
        Ok(false)
    }
    fn finish_tcp_termination(&self, _identity: &FlowIdentity) -> Result<()> {
        bail!("feature_unavailable: continuous TCP protection is unavailable")
    }
}
#[derive(Default)]
pub struct UnmanagedFlows;
impl FlowControl for UnmanagedFlows {
    fn flow_cookie(
        &self,
        _: SessionProtocol,
        _: SocketAddr,
        _: SocketAddr,
        _: u16,
    ) -> Result<Option<u64>> {
        Ok(None)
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
#[derive(Clone, Debug, Serialize)]
pub struct AttributedSessionCountersSnapshot {
    pub config_generation: Option<u32>,
    pub rule_index: Option<u32>,
    pub group: String,
    pub node: String,
    pub node_definition_id: String,
    pub counters: SessionCountersSnapshot,
}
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
    attributed_counters: Arc<Counters>,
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
    instance: String,
    next: AtomicU64,
    next_batch: AtomicU64,
    rows: Mutex<Rows>,
    retention: Duration,
    max_live: usize,
    max_closed: usize,
    tcp_open: AtomicU64,
    udp_open: AtomicU64,
    attributed_counters: Mutex<BTreeMap<CounterKey, Arc<Counters>>>,
    created: AtomicU64,
    closed: AtomicU64,
    upload: AtomicU64,
    download: AtomicU64,
}
impl SessionRegistry {
    pub fn new(instance_id: impl Into<String>) -> Arc<Self> {
        Self::with_limits(instance_id, 32_768, Duration::from_secs(60))
    }
    pub fn with_limits(
        instance_id: impl Into<String>,
        max_live: usize,
        retention: Duration,
    ) -> Arc<Self> {
        let instance = instance_id.into();
        assert!(!instance.is_empty(), "instance ID must be nonempty");
        Arc::new(Self {
            instance,
            next: AtomicU64::new(1),
            next_batch: AtomicU64::new(1),
            rows: Mutex::default(),
            retention,
            max_live,
            max_closed: 32_768,
            tcp_open: AtomicU64::new(0),
            udp_open: AtomicU64::new(0),
            attributed_counters: Mutex::default(),
            created: AtomicU64::new(0),
            closed: AtomicU64::new(0),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
        })
    }
    pub fn instance_id(&self) -> &str {
        &self.instance
    }
    pub fn counters(&self) -> SessionCountersSnapshot {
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
    /// Actual owned sockets/associations, including connecting and terminating
    /// I/O until its owner acknowledges closure; independent of FLOW scans.
    pub fn protocol_open(&self) -> (u64, u64) {
        (
            self.tcp_open.load(Ordering::Relaxed),
            self.udp_open.load(Ordering::Relaxed),
        )
    }
    pub fn attributed_counters(&self) -> Vec<AttributedSessionCountersSnapshot> {
        self.attributed_counters
            .lock()
            .unwrap()
            .iter()
            .map(|(key, counters)| AttributedSessionCountersSnapshot {
                config_generation: key.generation,
                rule_index: key.rule_index,
                group: key.group.clone(),
                node: key.node.clone(),
                node_definition_id: key.definition.clone(),
                counters: counters.snapshot(),
            })
            .collect()
    }
    pub fn prune(&self) {
        self.prune_rows(&mut self.rows.lock().unwrap());
    }
    fn prune_rows(&self, rows: &mut Rows) {
        while rows.closed_order.first().is_some_and(|(closed, _)| {
            closed.elapsed() >= self.retention || rows.closed_order.len() > self.max_closed
        }) {
            if let Some((closed, id)) = rows.closed_order.pop_first() {
                if closed.elapsed() < self.retention {
                    rows.last_capacity_eviction = Some(Instant::now());
                }
                rows.entries.remove(&id);
            }
        }
    }
    /// Failed rollback can retain protection before an operation has a durable
    /// intent. Health reporting must account for this in-memory repair state.
    /// Serialize a drain freeze with registration and tuple supersession.
    /// Existing owners keep relaying until their explicit termination succeeds.
    pub fn block_target(&self, target: u16) {
        self.rows.lock().unwrap().blocked_targets.insert(target);
    }
    pub fn unblock_target(&self, target: u16) {
        self.rows.lock().unwrap().blocked_targets.remove(&target);
    }
    pub fn target_blocked(&self, target: u16) -> bool {
        self.rows.lock().unwrap().blocked_targets.contains(&target)
    }
    pub fn target_session_ids(&self, target: u16) -> Vec<String> {
        let rows = self.rows.lock().unwrap();
        rows.owners
            .values()
            .filter_map(|id| rows.entries.get(id))
            .filter(|entry| entry.target == target)
            .map(|entry| entry.id.clone())
            .collect()
    }
    pub fn orphaned_reservations(&self) -> usize {
        let rows = self.rows.lock().unwrap();
        rows.owners
            .values()
            .filter_map(|id| rows.entries.get(id))
            .filter(|entry| {
                entry
                    .preparation
                    .lock()
                    .unwrap()
                    .is_some_and(|preparation| {
                        preparation.batch == 0 && !preparation.finalize_on_close
                    })
            })
            .count()
    }
    pub fn registered_cookies(&self) -> BTreeSet<u64> {
        let rows = self.rows.lock().unwrap();
        rows.owners
            .values()
            .filter_map(|id| rows.entries.get(id))
            .filter(|entry| entry.lifecycle.lock().unwrap().state != SessionState::Closed)
            .filter_map(|entry| entry.identity.as_ref().map(|identity| identity.cookie))
            .collect()
    }
    pub fn bounded_snapshot(&self, include_closed: bool, limit: usize) -> SessionScan {
        self.bounded_snapshot_state(None, include_closed, limit)
    }
    pub fn bounded_snapshot_state(
        &self,
        state: Option<SessionState>,
        include_closed: bool,
        limit: usize,
    ) -> SessionScan {
        let started = Instant::now();
        let mut rows = self.rows.lock().unwrap();
        self.prune_rows(&mut rows);
        let mut selected = Vec::with_capacity(limit.min(10_000));
        let mut examined = 0;
        let mut reason = if include_closed
            && rows
                .last_capacity_eviction
                .is_some_and(|at| at.elapsed() < self.retention)
        {
            Some("closed_retention_capacity")
        } else {
            None
        };
        for entry in rows.entries.values() {
            if started.elapsed() >= Duration::from_millis(100) {
                reason = Some("time_budget");
                break;
            }
            if examined >= 50_000 {
                reason = Some("key_limit");
                break;
            }
            examined += 1;
            let actual = entry.lifecycle.lock().unwrap().state;
            if (!include_closed && actual == SessionState::Closed)
                || state.is_some_and(|state| state != actual)
            {
                continue;
            }
            if selected.len() >= limit.min(10_000) {
                reason = Some("row_limit");
                break;
            }
            selected.push(entry.clone());
        }
        drop(rows);
        let mut items = Vec::with_capacity(selected.len());
        for entry in selected {
            if started.elapsed() >= Duration::from_millis(100) {
                reason = Some("time_budget");
                break;
            }
            let snapshot = entry.snapshot();
            if (!include_closed && snapshot.state == SessionState::Closed)
                || state.is_some_and(|state| state != snapshot.state)
            {
                continue;
            }
            items.push(snapshot);
        }
        SessionScan {
            items,
            complete: reason.is_none(),
            examined,
            truncated_reason: reason,
        }
    }
    pub fn bounded_snapshot_filter(
        &self,
        include_closed: bool,
        limit: usize,
        filter: impl Fn(&SessionSnapshot) -> bool,
    ) -> SessionScan {
        let started = Instant::now();
        let mut rows = self.rows.lock().unwrap();
        self.prune_rows(&mut rows);
        let mut reason = if include_closed
            && rows
                .last_capacity_eviction
                .is_some_and(|at| at.elapsed() < self.retention)
        {
            Some("closed_retention_capacity")
        } else {
            None
        };
        let mut candidates = Vec::with_capacity(rows.entries.len().min(50_000));
        let mut examined = 0;
        for entry in rows.entries.values() {
            if started.elapsed() >= Duration::from_millis(100) {
                reason = Some("time_budget");
                break;
            }
            if examined >= 50_000 {
                reason = Some("key_limit");
                break;
            }
            examined += 1;
            if !include_closed && entry.lifecycle.lock().unwrap().state == SessionState::Closed {
                continue;
            }
            candidates.push(entry.clone());
        }
        drop(rows);
        let mut items = Vec::with_capacity(limit.min(10_000));
        for entry in candidates {
            if started.elapsed() >= Duration::from_millis(100) {
                reason = Some("time_budget");
                break;
            }
            let snapshot = entry.snapshot();
            if (!include_closed && snapshot.state == SessionState::Closed) || !filter(&snapshot) {
                continue;
            }
            if items.len() >= limit.min(10_000) {
                reason = Some("row_limit");
                break;
            }
            items.push(snapshot);
        }
        SessionScan {
            items,
            complete: reason.is_none(),
            examined,
            truncated_reason: reason,
        }
    }
    pub fn snapshot(&self, include_closed: bool) -> Vec<SessionSnapshot> {
        self.prune();
        let entries: Vec<_> = self
            .rows
            .lock()
            .unwrap()
            .entries
            .values()
            .cloned()
            .collect();
        entries
            .into_iter()
            .filter_map(|entry| {
                let snapshot = entry.snapshot();
                (include_closed || snapshot.state != SessionState::Closed).then_some(snapshot)
            })
            .collect()
    }
    fn entry(&self, id: &str) -> std::result::Result<Arc<Entry>, SessionLookupError> {
        let prefix = format!("sess_{}_", self.instance);
        if id.starts_with("sess_")
            && id
                .rsplit_once('_')
                .is_some_and(|(instance, _)| instance != prefix.strip_suffix('_').unwrap())
        {
            return Err(SessionLookupError::InstanceExpired);
        }
        self.prune();
        self.rows
            .lock()
            .unwrap()
            .entries
            .get(id)
            .cloned()
            .ok_or(SessionLookupError::NotFound)
    }
    pub fn get(&self, id: &str) -> std::result::Result<SessionSnapshot, SessionLookupError> {
        Ok(self.entry(id)?.snapshot())
    }
    pub async fn prepare_termination_batch(&self, ids: &[String]) -> Result<BatchReservation> {
        let mut entries = BTreeMap::new();
        for id in ids {
            if entries.insert(id.clone(), self.entry(id)?).is_some() {
                bail!("invalid_request: duplicate session ID")
            }
        }
        let batch = self
            .next_batch
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                next.checked_add(1)
            })
            .map_err(|_| anyhow::anyhow!("termination_reservation_id_exhausted"))?;
        let mut reservation = BatchReservation {
            batch,
            entries: Vec::with_capacity(entries.len()),
        };
        // A stable ID order prevents overlapping batches from acquiring owner
        // state in incompatible orders. No cancellation happens in this loop.
        for entry in entries.values() {
            let _serial = entry.termination_lock.lock().await;
            if entry.termination_started.load(Ordering::Acquire) {
                continue;
            }
            let life = entry.lifecycle.lock().unwrap();
            if life.state == SessionState::Closed {
                continue;
            }
            let identity = entry
                .identity
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("feature_unavailable: flow cookie unavailable"))?;
            let supported = match entry.tuple.protocol {
                SessionProtocol::Tcp => entry.control.tcp_termination_supported(),
                SessionProtocol::Udp => entry.control.udp_termination_supported(),
            };
            if !supported {
                bail!("feature_unavailable: session termination unavailable")
            }
            let mut preparation = entry.preparation.lock().unwrap();
            if let Some(previous) = *preparation {
                if previous.batch != 0 {
                    bail!("termination_reservation_conflict")
                }
                // Adopt a rollback that previously failed. It remains frozen
                // and may only be released by a successful CAS or termination.
                *preparation = Some(Preparation { batch, ..previous });
                reservation.entries.push(entry.clone());
                drop(preparation);
                drop(life);
                continue;
            }
            *preparation = Some(Preparation {
                batch,
                installed_new: false,
                finalize_on_close: false,
            });
            reservation.entries.push(entry.clone());
            drop(preparation);
            drop(life);
            // The kernel metadata claim proves that the session being
            // prepared still owns this incarnation, including after LRU loss.
            entry.control.claim_flow_cookie(
                identity.protocol,
                identity.client,
                identity.destination,
                identity.target,
                Some(identity.cookie),
            )?;
            let installed = if entry.tuple.protocol == SessionProtocol::Tcp {
                entry.control.prepare_tcp_termination_owned(identity)?
            } else {
                false
            };
            if let Some(preparation) = entry.preparation.lock().unwrap().as_mut() {
                preparation.installed_new = installed;
            }
        }
        Ok(reservation)
    }
    pub async fn terminate(&self, id: &str) -> Result<TerminationResult> {
        let entry = self.entry(id)?;
        let _serial = entry.termination_lock.lock().await;
        let started = entry.termination_started.load(Ordering::Acquire);
        let complete = entry.termination_complete.load(Ordering::Acquire);
        let closed = entry.lifecycle.lock().unwrap().state == SessionState::Closed;
        if closed && (!started || complete) {
            return Ok(TerminationResult {
                id: id.into(),
                protocol: entry.tuple.protocol,
                state: SessionState::Closed,
                already_closed: true,
                guard_installed: started && entry.tuple.protocol == SessionProtocol::Tcp,
            });
        }
        let identity = entry
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("feature_unavailable: flow cookie unavailable"))?;
        if !started {
            let supported = match entry.tuple.protocol {
                SessionProtocol::Tcp => entry.control.tcp_termination_supported(),
                SessionProtocol::Udp => entry.control.udp_termination_supported(),
            };
            if !supported {
                bail!("feature_unavailable: session termination unavailable")
            }
            // This call precedes any cancellation or state change: capacity or
            // stale-incarnation failures leave the live connection untouched.
            let mut preparation = entry.preparation.lock().unwrap();
            if entry.tuple.protocol == SessionProtocol::Tcp && preparation.is_none() {
                entry.control.prepare_tcp_termination(identity)?;
            }
            entry.termination_started.store(true, Ordering::Release);
            // From this point rollback cannot undo the protection, even if
            // the API operation or its batch handle is later dropped.
            *preparation = None;
            drop(preparation);
            {
                let mut life = entry.lifecycle.lock().unwrap();
                if life.state != SessionState::Closed {
                    life.state = SessionState::Terminating;
                }
            }
            entry.cancel.send_replace(true);
        }
        loop {
            let notified = entry.closed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if entry.lifecycle.lock().unwrap().state == SessionState::Closed {
                break;
            }
            notified.await;
        }
        // The unique owner acknowledges only after its I/O future (including
        // sockets, queued sends and pending callbacks) has been dropped.
        entry.control.invalidate_flow(identity)?;
        if entry.tuple.protocol == SessionProtocol::Tcp {
            entry.control.finish_tcp_termination(identity)?;
        }
        entry.termination_complete.store(true, Ordering::Release);
        self.release_owner(&entry);
        Ok(TerminationResult {
            id: id.into(),
            protocol: entry.tuple.protocol,
            state: SessionState::Closed,
            already_closed: false,
            guard_installed: entry.tuple.protocol == SessionProtocol::Tcp,
        })
    }
    pub async fn terminate_batch(
        &self,
        ids: &[String],
    ) -> Vec<(String, Result<TerminationResult>)> {
        let mut results = Vec::with_capacity(ids.len());
        for id in ids {
            results.push((id.clone(), self.terminate(id).await));
        }
        results
    }
    fn release_owner(&self, entry: &Entry) {
        let mut rows = self.rows.lock().unwrap();
        if rows
            .owners
            .get(&entry.tuple)
            .is_some_and(|id| id == &entry.id)
        {
            rows.owners.remove(&entry.tuple);
        }
        let closed = entry.lifecycle.lock().unwrap().closed;
        if let Some(closed) = closed
            && !entry.retained_closed.swap(true, Ordering::AcqRel)
        {
            rows.closed_order.insert((closed, entry.id.clone()));
            self.prune_rows(&mut rows);
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn register(
        self: &Arc<Self>,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
        group: &str,
        node: &NodeConfig,
        mut attribution: SessionAttribution,
        control: Arc<dyn FlowControl>,
    ) -> Result<SessionOwner> {
        self.prune();
        {
            let rows = self.rows.lock().unwrap();
            if rows.blocked_targets.contains(&target) {
                bail!("proxy_target_draining")
            }
            if rows.owners.len() >= self.max_live {
                bail!("proxy_session_capacity_exhausted")
            }
        }
        let cookie = control
            .claim_flow_cookie(
                protocol,
                client,
                destination,
                target,
                attribution.expected_flow_cookie,
            )?
            .filter(|cookie| *cookie != 0);
        if attribution
            .expected_flow_cookie
            .is_some_and(|expected| cookie != Some(expected))
        {
            bail!("flow_incarnation_changed: retry node selection with current flow")
        }
        let identity = cookie.map(|cookie| FlowIdentity {
            protocol,
            client,
            destination,
            target,
            cookie,
        });
        let tuple = Tuple {
            protocol,
            client,
            destination,
        };
        let mut rows = self.rows.lock().unwrap();
        if rows.blocked_targets.contains(&target) {
            // A drain may have started while the kernel claim was in flight.
            // Clean a claim only when no existing registry owner uses it.
            let held = rows
                .owners
                .get(&tuple)
                .and_then(|id| rows.entries.get(id))
                .is_some_and(|owner| {
                    owner.identity.as_ref().map(|identity| identity.cookie) == cookie
                });
            drop(rows);
            if !held && let Some(identity) = &identity {
                let _ = control.release_session(identity);
            }
            bail!("proxy_target_draining")
        }
        if let Some(previous) = rows.owners.get(&tuple).and_then(|id| rows.entries.get(id)) {
            if previous.preparation.lock().unwrap().is_some() {
                bail!("session tuple has a termination reservation")
            }
            if previous.termination_started.load(Ordering::Acquire)
                && !previous.termination_complete.load(Ordering::Acquire)
            {
                bail!("session tuple is being terminated")
            }
            if previous.identity.as_ref().map(|identity| identity.cookie) == cookie {
                bail!("session tuple already has an owner")
            }
            // A new kernel incarnation supersedes the old actor. Late old
            // callbacks stop being owners immediately and cannot touch it.
            previous.cancel.send_replace(true);
        }
        if rows.owners.len() >= self.max_live && !rows.owners.contains_key(&tuple) {
            drop(rows);
            if let Some(identity) = &identity {
                let _ = control.release_session(identity);
            }
            bail!("proxy_session_capacity_exhausted")
        }
        let ordinal = self
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| anyhow::anyhow!("proxy_session_id_exhausted"))?;
        let id = format!("sess_{}_{ordinal}", self.instance);
        let (cancel, _) = watch::channel(false);
        if attribution.node_definition_id.is_empty() {
            attribution.node_definition_id = node_definition_id(node);
        }
        let counter_key = CounterKey {
            generation: attribution.config_generation,
            rule_index: attribution.rule_index,
            group: group.into(),
            node: node.name.clone(),
            definition: attribution.node_definition_id.clone(),
        };
        let attributed_counters = self
            .attributed_counters
            .lock()
            .unwrap()
            .entry(counter_key)
            .or_default()
            .clone();
        attributed_counters.created.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let entry = Arc::new(Entry {
            id: id.clone(),
            tuple: tuple.clone(),
            target,
            group: group.into(),
            node: node.name.clone(),
            attribution,
            identity,
            control,
            created_ms: now,
            last_ms: AtomicU64::new(now),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            attributed_counters,
            lifecycle: Mutex::new(Lifecycle {
                state: SessionState::Connecting,
                closed: None,
                closed_ms: None,
                closing: false,
            }),
            cancel,
            closed: Notify::new(),
            termination_lock: tokio::sync::Mutex::new(()),
            preparation: Mutex::new(None),
            termination_started: AtomicBool::new(false),
            termination_complete: AtomicBool::new(false),
            retained_closed: AtomicBool::new(false),
            registry: Arc::downgrade(self),
        });
        rows.owners.insert(tuple, id.clone());
        rows.entries.insert(id, entry.clone());
        self.created.fetch_add(1, Ordering::Relaxed);
        match protocol {
            SessionProtocol::Tcp => &self.tcp_open,
            SessionProtocol::Udp => &self.udp_open,
        }
        .fetch_add(1, Ordering::Relaxed);
        Ok(SessionOwner { entry })
    }
}
impl Entry {
    fn begin_closing(&self) {
        self.lifecycle.lock().unwrap().closing = true;
    }
    fn finish_protected_close(&self) -> Result<()> {
        let identity = self
            .identity
            .as_ref()
            .context("flow cookie unavailable during protected close")?;
        self.control.invalidate_flow(identity)?;
        self.control.finish_tcp_termination(identity)?;
        self.termination_complete.store(true, Ordering::Release);
        if let Some(registry) = self.registry.upgrade() {
            registry.release_owner(self);
        }
        Ok(())
    }
    fn release_natural_owner(&self) {
        if let Some(identity) = &self.identity {
            match self.tuple.protocol {
                SessionProtocol::Udp => {
                    let _ = self.control.invalidate_flow(identity);
                }
                SessionProtocol::Tcp => {
                    let _ = self.control.release_session(identity);
                }
            }
        }
        if let Some(registry) = self.registry.upgrade() {
            registry.release_owner(self);
        }
    }
    fn snapshot(&self) -> SessionSnapshot {
        let life = self.lifecycle.lock().unwrap();
        let supported = match self.tuple.protocol {
            SessionProtocol::Tcp => self.control.tcp_termination_supported(),
            SessionProtocol::Udp => self.control.udp_termination_supported(),
        };
        let reason = if self.identity.is_none() {
            Some("flow_cookie_unavailable")
        } else if !supported {
            Some(match self.tuple.protocol {
                SessionProtocol::Tcp => "continuous_tcp_guard_not_enabled",
                SessionProtocol::Udp => "atomic_udp_invalidation_not_enabled",
            })
        } else {
            None
        };
        SessionSnapshot {
            id: self.id.clone(),
            protocol: self.tuple.protocol,
            client: self.tuple.client,
            destination: self.tuple.destination,
            target: self.target,
            group: self.group.clone(),
            node: self.node.clone(),
            attribution: self.attribution.clone(),
            state: life.state,
            created_at_ms: self.created_ms,
            last_activity_at_ms: self.last_ms.load(Ordering::Relaxed),
            closed_at_ms: life.closed_ms,
            payload_from_client_total: self.upload.load(Ordering::Relaxed),
            payload_to_client_total: self.download.load(Ordering::Relaxed),
            flow_cookie: self.identity.as_ref().map(|identity| identity.cookie),
            can_terminate: reason.is_none() && life.state != SessionState::Closed,
            termination_unavailable_reason: reason.map(str::to_owned),
        }
    }
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// Owns this batch's newly installed guards until each session begins its
/// termination. Dropping it rolls back unstarted guards; completed guards and
/// reservations belonging to another batch are never weakened.
pub struct BatchReservation {
    batch: u64,
    entries: Vec<Arc<Entry>>,
}
impl BatchReservation {
    pub fn cancel_unstarted(&mut self) -> Result<()> {
        self.rollback(false)
    }
    fn rollback(&mut self, orphan_on_error: bool) -> Result<()> {
        let mut first_error = None;
        for entry in self.entries.iter().rev() {
            let life = entry.lifecycle.lock().unwrap();
            let mut preparation = entry.preparation.lock().unwrap();
            let Some(current) = *preparation else {
                continue;
            };
            if current.batch != self.batch {
                continue;
            }
            if entry.termination_started.load(Ordering::Acquire) {
                *preparation = None;
                continue;
            }
            if current.installed_new && entry.tuple.protocol == SessionProtocol::Tcp {
                if life.closing {
                    // reserve invalidates the cached FLOW cookie. Once socket
                    // closure starts, releasing its guard could expose old
                    // non-SYN packets to DIRECT recovery. Keep protection and
                    // complete CLOSED after the owner acknowledges I/O drop.
                    entry.termination_started.store(true, Ordering::Release);
                    if life.state == SessionState::Closed {
                        *preparation = None;
                        drop(life);
                        drop(preparation);
                        if let Err(error) = entry.finish_protected_close()
                            && first_error.is_none()
                        {
                            first_error = Some(error);
                        }
                    } else {
                        *preparation = Some(Preparation {
                            batch: 0,
                            installed_new: false,
                            finalize_on_close: true,
                        });
                    }
                    continue;
                }
                // begin_closing uses this same lifecycle mutex, so a rollback
                // can only release while the old downstream socket is alive.
                // Kernel rollback restores its original FLOW before release.
                if let Some(identity) = &entry.identity {
                    let cancelled =
                        entry
                            .control
                            .cancel_tcp_reservation(identity)
                            .and_then(|released| {
                                if released {
                                    Ok(())
                                } else {
                                    bail!("reservation rollback did not release its guard")
                                }
                            });
                    if let Err(error) = cancelled {
                        if orphan_on_error {
                            *preparation = Some(Preparation {
                                batch: 0,
                                ..current
                            });
                        }
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                        continue;
                    }
                }
            }
            *preparation = None;
            drop(preparation);
            let closed = life.state == SessionState::Closed;
            drop(life);
            if closed {
                entry.release_natural_owner();
            }
        }
        match first_error {
            Some(error) => Err(error.context("termination_reservation_rollback_failed")),
            None => Ok(()),
        }
    }
}
impl Drop for BatchReservation {
    fn drop(&mut self) {
        if let Err(error) = self.rollback(true) {
            tracing::error!(%error,"TCP batch reservation rollback failed; protection retained");
        }
    }
}

#[derive(Clone)]
pub(super) struct SessionHandle {
    entry: Arc<Entry>,
}
impl SessionHandle {
    pub fn begin_closing(&self) {
        self.entry.begin_closing();
    }
    pub fn active(&self) {
        let mut life = self.entry.lifecycle.lock().unwrap();
        if life.state == SessionState::Connecting {
            life.state = SessionState::Active;
        }
    }
    pub fn accepting(&self) -> bool {
        if *self.entry.cancel.borrow() {
            return false;
        }
        let Some(registry) = self.entry.registry.upgrade() else {
            return false;
        };
        let rows = registry.rows.lock().unwrap();
        rows.owners
            .get(&self.entry.tuple)
            .is_some_and(|id| id == &self.entry.id)
    }
    pub fn accepting_current_flow(&self) -> bool {
        if !self.accepting() {
            return false;
        }
        let current = self.entry.control.flow_cookie(
            self.entry.tuple.protocol,
            self.entry.tuple.client,
            self.entry.tuple.destination,
            self.entry.target,
        );
        match current {
            Ok(cookie) => {
                cookie.filter(|cookie| *cookie != 0)
                    == self.entry.identity.as_ref().map(|identity| identity.cookie)
            }
            Err(_) => false,
        }
    }
    pub fn upload(&self, length: usize) {
        self.record(length, true)
    }
    pub fn download(&self, length: usize) {
        self.record(length, false)
    }
    fn record(&self, length: usize, upload: bool) {
        self.entry.last_ms.fetch_max(now_ms(), Ordering::Relaxed);
        let counter = if upload {
            &self.entry.upload
        } else {
            &self.entry.download
        };
        counter.fetch_add(length as u64, Ordering::Relaxed);
        let counter = if upload {
            &self.entry.attributed_counters.upload
        } else {
            &self.entry.attributed_counters.download
        };
        counter.fetch_add(length as u64, Ordering::Relaxed);
        if let Some(registry) = self.entry.registry.upgrade() {
            let counter = if upload {
                &registry.upload
            } else {
                &registry.download
            };
            counter.fetch_add(length as u64, Ordering::Relaxed);
        }
    }
}
pub(super) struct SessionOwner {
    entry: Arc<Entry>,
}
impl SessionOwner {
    pub fn begin_closing(&self) {
        self.entry.begin_closing();
    }
    pub fn handle(&self) -> SessionHandle {
        SessionHandle {
            entry: self.entry.clone(),
        }
    }
    pub fn cancelled(&self) -> watch::Receiver<bool> {
        self.entry.cancel.subscribe()
    }
}
impl Drop for SessionOwner {
    fn drop(&mut self) {
        let mut life = self.entry.lifecycle.lock().unwrap();
        if life.state == SessionState::Closed {
            return;
        }
        life.closing = true;
        life.state = SessionState::Closed;
        life.closed = Some(Instant::now());
        life.closed_ms = Some(now_ms());
        drop(life);
        self.entry
            .attributed_counters
            .closed
            .fetch_add(1, Ordering::Relaxed);
        if let Some(registry) = self.entry.registry.upgrade() {
            registry.closed.fetch_add(1, Ordering::Relaxed);
            match self.entry.tuple.protocol {
                SessionProtocol::Tcp => &registry.tcp_open,
                SessionProtocol::Udp => &registry.udp_open,
            }
            .fetch_sub(1, Ordering::Relaxed);
            let mut preparation = self.entry.preparation.lock().unwrap();
            let finalize = preparation.is_some_and(|prep| prep.finalize_on_close);
            let natural =
                !self.entry.termination_started.load(Ordering::Acquire) && preparation.is_none();
            if finalize {
                *preparation = None;
            }
            drop(preparation);
            if finalize {
                if let Err(error) = self.entry.finish_protected_close() {
                    tracing::error!(%error,"reserved TCP closed before cancellation; guard remains protected");
                }
            } else if natural {
                self.entry.release_natural_owner();
            }
        }
        self.entry.closed.notify_waiters();
    }
}

/// Explicit destruction order is essential: JoinSet abort drops pending I/O
/// first and acknowledges owner closure only after every socket/future is gone.
pub(super) struct SessionTask<F> {
    io: Option<Pin<Box<F>>>,
    owner: Option<SessionOwner>,
}
impl<F: Future<Output = Result<()>>> SessionTask<F> {
    pub fn new(owner: SessionOwner, io: F) -> Self {
        Self {
            io: Some(Box::pin(io)),
            owner: Some(owner),
        }
    }
    pub async fn run(mut self) -> Result<()> {
        let mut cancelled = self.owner.as_ref().unwrap().cancelled();
        if *cancelled.borrow() {
            return Ok(());
        }
        tokio::select! { biased;
            _ = cancelled.changed() => Ok(()),
            result = self.io.as_mut().unwrap() => result,
        }
    }
}
impl<F> Drop for SessionTask<F> {
    fn drop(&mut self) {
        if let Some(owner) = &self.owner {
            owner.begin_closing();
        }
        drop(self.io.take());
        drop(self.owner.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::time::timeout;

    #[derive(Default)]
    struct TestFlows {
        cookie: AtomicU64,
        capacity: AtomicUsize,
        finish_failures: AtomicUsize,
        cancel_failures: AtomicUsize,
        events: Arc<Mutex<Vec<&'static str>>>,
        deleted: AtomicU64,
        reserved: Mutex<BTreeSet<u64>>,
        guard_closed: Mutex<BTreeSet<u64>>,
    }
    impl TestFlows {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                cookie: AtomicU64::new(11),
                capacity: AtomicUsize::new(4),
                ..Default::default()
            })
        }
    }
    impl FlowControl for TestFlows {
        fn flow_cookie(
            &self,
            _: SessionProtocol,
            _: SocketAddr,
            _: SocketAddr,
            _: u16,
        ) -> Result<Option<u64>> {
            Ok(Some(self.cookie.load(Ordering::Acquire)))
        }
        fn tcp_termination_supported(&self) -> bool {
            true
        }
        fn udp_termination_supported(&self) -> bool {
            true
        }
        fn prepare_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
            if self.capacity.load(Ordering::Acquire) == 0 {
                bail!("guard_capacity_exhausted")
            }
            if identity.cookie != self.cookie.load(Ordering::Acquire) {
                bail!("stale_flow_cookie")
            }
            self.events.lock().unwrap().push("guard");
            self.reserved.lock().unwrap().insert(identity.cookie);
            Ok(())
        }
        fn prepare_tcp_termination_owned(&self, identity: &FlowIdentity) -> Result<bool> {
            if self.reserved.lock().unwrap().contains(&identity.cookie) {
                return Ok(false);
            }
            self.prepare_tcp_termination(identity)?;
            Ok(true)
        }
        fn cancel_tcp_reservation(&self, identity: &FlowIdentity) -> Result<bool> {
            if self
                .cancel_failures
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                bail!("temporary rollback failure")
            }
            if self.guard_closed.lock().unwrap().contains(&identity.cookie) {
                return Ok(false);
            }
            self.events.lock().unwrap().push("rollback");
            Ok(self.reserved.lock().unwrap().remove(&identity.cookie))
        }
        fn invalidate_flow(&self, identity: &FlowIdentity) -> Result<bool> {
            self.events.lock().unwrap().push("invalidate");
            let matched = identity.cookie == self.cookie.load(Ordering::Acquire);
            if matched {
                self.deleted.store(identity.cookie, Ordering::Release);
            }
            Ok(matched)
        }
        fn finish_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
            if self
                .finish_failures
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                bail!("temporary_finish_failure")
            }
            self.events.lock().unwrap().push("guard_closed");
            self.guard_closed.lock().unwrap().insert(identity.cookie);
            Ok(())
        }
    }
    fn node() -> NodeConfig {
        NodeConfig {
            name: "node".into(),
            node_type: "ss2022".into(),
            address: "127.0.0.1:8388".into(),
            method: "2022-blake3-aes-128-gcm".into(),
            password: "secret".into(),
        }
    }
    fn register(
        registry: &Arc<SessionRegistry>,
        protocol: SessionProtocol,
        control: Arc<dyn FlowControl>,
        port: u16,
    ) -> SessionOwner {
        registry
            .register(
                protocol,
                SocketAddr::from(([10, 0, 0, 2], port)),
                "203.0.113.2:443".parse().unwrap(),
                3,
                "proxy",
                &node(),
                SessionAttribution {
                    config_generation: Some(7),
                    rule_index: Some(3),
                    rule_text: Some("MATCH,proxy".into()),
                    domain: Some("example.org".into()),
                    ..Default::default()
                },
                control,
            )
            .unwrap()
    }
    struct SocketDrop(Arc<Mutex<Vec<&'static str>>>);
    impl Drop for SocketDrop {
        fn drop(&mut self) {
            self.0.lock().unwrap().push("socket_drop");
        }
    }
    async fn actor(
        owner: SessionOwner,
        events: Arc<Mutex<Vec<&'static str>>>,
    ) -> tokio::task::JoinHandle<Result<()>> {
        let (started, ready) = tokio::sync::oneshot::channel();
        let handle = owner.handle();
        let task = tokio::spawn(
            SessionTask::new(owner, async move {
                let _socket = SocketDrop(events);
                handle.active();
                started.send(()).unwrap();
                std::future::pending::<Result<()>>().await
            })
            .run(),
        );
        ready.await.unwrap();
        task
    }
    #[tokio::test]
    async fn tcp_guard_precedes_cancellation_and_closed_guard_follows_socket_drop() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("instance");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 1);
        let id = owner.entry.id.clone();
        let task = actor(owner, control.events.clone()).await;
        let result = timeout(Duration::from_secs(1), registry.terminate(&id))
            .await
            .unwrap()
            .unwrap();
        task.await.unwrap().unwrap();
        assert!(!result.already_closed && result.guard_installed);
        assert_eq!(
            *control.events.lock().unwrap(),
            ["guard", "socket_drop", "invalidate", "guard_closed"]
        );
        assert_eq!(registry.counters().open, 0);
        assert!(registry.terminate(&id).await.unwrap().already_closed);
    }
    #[tokio::test]
    async fn guard_capacity_failure_keeps_task_and_counters_live() {
        let control = TestFlows::new();
        control.capacity.store(0, Ordering::Release);
        let registry = SessionRegistry::new("capacity");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 2);
        let id = owner.entry.id.clone();
        let task = actor(owner, control.events.clone()).await;
        assert!(
            registry
                .terminate(&id)
                .await
                .unwrap_err()
                .to_string()
                .contains("guard_capacity")
        );
        assert!(!task.is_finished());
        assert!(control.events.lock().unwrap().is_empty());
        assert_eq!(registry.get(&id).unwrap().state, SessionState::Active);
        assert_eq!(registry.counters().open, 1);
        task.abort();
        let _ = task.await;
    }
    #[tokio::test]
    async fn flow_lru_loss_does_not_erase_registry_or_historical_attribution() {
        let registry = SessionRegistry::new("lru");
        let control = TestFlows::new();
        let owner = register(&registry, SessionProtocol::Udp, control.clone(), 3);
        let id = owner.entry.id.clone();
        owner.handle().active();
        owner.handle().upload(12);
        owner.handle().download(33);
        control.cookie.store(0, Ordering::Release); // LRU entry unavailable.
        let row = registry.get(&id).unwrap();
        assert_eq!(row.flow_cookie, Some(11));
        assert_eq!(row.attribution.config_generation, Some(7));
        assert_eq!(row.attribution.rule_text.as_deref(), Some("MATCH,proxy"));
        assert_eq!(
            (row.payload_from_client_total, row.payload_to_client_total),
            (12, 33)
        );
        assert_eq!(registry.snapshot(false).len(), 1);
        drop(owner);
        assert_eq!(control.deleted.load(Ordering::Acquire), 0);
    }
    #[tokio::test]
    async fn old_incarnation_drop_and_delete_cannot_remove_new_tuple_owner() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("aba");
        let old = register(&registry, SessionProtocol::Udp, control.clone(), 4);
        let old_id = old.entry.id.clone();
        let old_handle = old.handle();
        control.cookie.store(12, Ordering::Release);
        let new = register(&registry, SessionProtocol::Udp, control.clone(), 4);
        let new_id = new.entry.id.clone();
        let new_handle = new.handle();
        assert_ne!(old_id, new_id);
        assert!(!old_handle.accepting());
        assert!(new_handle.accepting());
        drop(old);
        assert!(new_handle.accepting());
        assert_eq!(control.deleted.load(Ordering::Acquire), 0);
        assert!(registry.terminate(&old_id).await.unwrap().already_closed);
        assert!(new_handle.accepting());
        drop(new);
        assert_eq!(control.deleted.load(Ordering::Acquire), 12);
    }
    #[tokio::test]
    async fn interrupted_cleanup_blocks_new_owner_until_retry_finishes_protection() {
        let control = TestFlows::new();
        control.finish_failures.store(1, Ordering::Release);
        let registry = SessionRegistry::new("retry");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 5);
        let id = owner.entry.id.clone();
        let task = actor(owner, control.events.clone()).await;
        assert!(registry.terminate(&id).await.is_err());
        task.await.unwrap().unwrap();
        control.cookie.store(12, Ordering::Release);
        assert!(
            registry
                .register(
                    SessionProtocol::Tcp,
                    SocketAddr::from(([10, 0, 0, 2], 5)),
                    "203.0.113.2:443".parse().unwrap(),
                    3,
                    "proxy",
                    &node(),
                    Default::default(),
                    control.clone()
                )
                .is_err()
        );
        assert!(!registry.terminate(&id).await.unwrap().already_closed);
        let new = register(&registry, SessionProtocol::Tcp, control.clone(), 5);
        assert!(new.handle().accepting());
    }
    #[tokio::test]
    async fn session_ids_are_instance_scoped_retained_briefly_and_never_reused() {
        let control = TestFlows::new();
        let registry =
            SessionRegistry::with_limits("inst_with_separator", 1, Duration::from_millis(1));
        let owner = register(&registry, SessionProtocol::Udp, control.clone(), 6);
        let old_id = owner.entry.id.clone();
        assert!(
            registry
                .register(
                    SessionProtocol::Udp,
                    SocketAddr::from(([10, 0, 0, 2], 7)),
                    "203.0.113.2:443".parse().unwrap(),
                    3,
                    "proxy",
                    &node(),
                    Default::default(),
                    control.clone()
                )
                .is_err()
        );
        drop(owner);
        assert_eq!(registry.snapshot(true).len(), 1);
        tokio::time::sleep(Duration::from_millis(3)).await;
        assert_eq!(
            registry.get(&old_id).unwrap_err(),
            SessionLookupError::NotFound
        );
        let owner = register(&registry, SessionProtocol::Udp, control, 6);
        assert_ne!(owner.entry.id, old_id);
        assert_eq!(
            SessionRegistry::new("inst")
                .get(&owner.entry.id)
                .unwrap_err(),
            SessionLookupError::InstanceExpired
        );
        let counters = registry.counters();
        assert_eq!(
            (counters.created_total, counters.closed_total, counters.open),
            (2, 1, 1)
        );
    }
    #[test]
    fn definition_ids_hide_plain_secret_digest_and_change_with_definition() {
        let first = node();
        let mut changed = node();
        changed.password.push('2');
        assert_eq!(node_definition_id(&first), node_definition_id(&first));
        assert_ne!(node_definition_id(&first), node_definition_id(&changed));
        assert!(node_definition_id(&first).starts_with("ndef_"));
        assert!(!node_definition_id(&first).contains("secret"));
    }
    #[tokio::test]
    async fn joinset_abort_acknowledges_only_after_owned_io_is_destroyed() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("abort");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 8);
        let id = owner.entry.id.clone();
        let task = actor(owner, control.events.clone()).await;
        task.abort();
        let _ = task.await;
        assert_eq!(registry.get(&id).unwrap().state, SessionState::Closed);
        assert_eq!(*control.events.lock().unwrap(), ["socket_drop"]);
        assert_eq!(registry.counters().closed_total, 1);
    }
    #[test]
    fn cumulative_session_stats_keep_old_generation_and_secret_definition_after_rows_expire() {
        let registry = SessionRegistry::with_limits("counterversions", 8, Duration::ZERO);
        let control = TestFlows::new();
        let first = register(&registry, SessionProtocol::Udp, control.clone(), 10);
        let first_def = first.entry.attribution.node_definition_id.clone();
        first.handle().upload(10);
        first.handle().download(5);
        let mut changed = node();
        changed.password.push('x');
        let second = registry
            .register(
                SessionProtocol::Udp,
                SocketAddr::from(([10, 0, 0, 2], 11)),
                "203.0.113.2:443".parse().unwrap(),
                3,
                "proxy",
                &changed,
                SessionAttribution {
                    config_generation: Some(8),
                    rule_index: Some(3),
                    ..Default::default()
                },
                control,
            )
            .unwrap();
        second.handle().upload(20);
        second.handle().download(25);
        drop(first);
        registry.prune();
        assert_eq!(registry.snapshot(true).len(), 1);
        let counters = registry.attributed_counters();
        assert_eq!(counters.len(), 2);
        let old = counters
            .iter()
            .find(|row| row.config_generation == Some(7))
            .unwrap();
        let new = counters
            .iter()
            .find(|row| row.config_generation == Some(8))
            .unwrap();
        assert_eq!(old.node_definition_id, first_def);
        assert_ne!(old.node_definition_id, new.node_definition_id);
        assert_eq!(
            (
                old.counters.created_total,
                old.counters.closed_total,
                old.counters.open
            ),
            (1, 1, 0)
        );
        assert_eq!(
            (
                old.counters.payload_from_client_total,
                old.counters.payload_to_client_total
            ),
            (10, 5)
        );
        assert_eq!(
            (
                new.counters.payload_from_client_total,
                new.counters.payload_to_client_total
            ),
            (20, 25)
        );
    }
    #[test]
    fn bounded_snapshots_filter_state_and_report_row_limit_without_losing_open_gauges() {
        let registry = SessionRegistry::new("bounded");
        let control = TestFlows::new();
        let tcp = register(&registry, SessionProtocol::Tcp, control.clone(), 20);
        let udp1 = register(&registry, SessionProtocol::Udp, control.clone(), 21);
        let udp2 = register(&registry, SessionProtocol::Udp, control, 22);
        assert_eq!(registry.protocol_open(), (1, 2));
        let limited = registry.bounded_snapshot(false, 2);
        assert_eq!(limited.items.len(), 2);
        assert!(!limited.complete);
        assert_eq!(limited.truncated_reason, Some("row_limit"));
        drop(tcp);
        assert_eq!(registry.protocol_open(), (0, 2));
        let closed = registry.bounded_snapshot_state(Some(SessionState::Closed), true, 1);
        assert!(closed.complete);
        assert_eq!(closed.items.len(), 1);
        assert_eq!(closed.items[0].protocol, SessionProtocol::Tcp);
        let live = registry.bounded_snapshot(false, 10);
        assert!(live.complete);
        assert_eq!(live.items.len(), 2);
        assert!(registry.registered_cookies().contains(&11));
        drop(udp1);
        drop(udp2);
        assert_eq!(registry.protocol_open(), (0, 0));
        assert!(registry.registered_cookies().is_empty());
    }
    #[test]
    fn recent_closed_capacity_is_bounded_and_exposes_incomplete_history() {
        let mut registry = SessionRegistry::new("closedcapacity");
        Arc::get_mut(&mut registry).unwrap().max_closed = 2;
        let control = TestFlows::new();
        let first = register(&registry, SessionProtocol::Tcp, control.clone(), 23);
        let old_id = first.entry.id.clone();
        drop(first);
        drop(register(
            &registry,
            SessionProtocol::Tcp,
            control.clone(),
            24,
        ));
        drop(register(&registry, SessionProtocol::Tcp, control, 25));
        assert_eq!(
            registry.get(&old_id).unwrap_err(),
            SessionLookupError::NotFound
        );
        let scan = registry.bounded_snapshot(true, 10);
        assert_eq!(scan.items.len(), 2);
        assert!(!scan.complete);
        assert_eq!(scan.truncated_reason, Some("closed_retention_capacity"));
        assert!(registry.bounded_snapshot(false, 10).complete);
        assert_eq!(registry.counters().created_total, 3);
        assert_eq!(registry.counters().closed_total, 3);
        assert!(registry.registered_cookies().is_empty());
    }
    #[test]
    fn registration_rejects_changed_incarnation_before_assigning_old_rule_to_new_cookie() {
        let registry = SessionRegistry::new("selectionrace");
        let control = TestFlows::new();
        let result = registry.register(
            SessionProtocol::Udp,
            "10.0.0.2:26".parse().unwrap(),
            "203.0.113.2:443".parse().unwrap(),
            3,
            "proxy",
            &node(),
            SessionAttribution {
                config_generation: Some(7),
                rule_index: Some(3),
                expected_flow_cookie: Some(10),
                ..Default::default()
            },
            control.clone(),
        );
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("flow_incarnation_changed")
        );
        assert!(registry.snapshot(true).is_empty());
        assert_eq!(registry.counters().created_total, 0);
        assert_eq!(registry.protocol_open(), (0, 0));
        assert_eq!(control.cookie.load(Ordering::Acquire), 11);
    }
    #[tokio::test]
    async fn batch_handle_drop_rolls_back_without_cancelling_actor_or_another_batch() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("batchownership");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 30);
        let id = owner.entry.id.clone();
        let task = actor(owner, control.events.clone()).await;
        let reservation = registry
            .prepare_termination_batch(std::slice::from_ref(&id))
            .await
            .unwrap();
        assert_eq!(*control.events.lock().unwrap(), ["guard"]);
        assert!(
            registry
                .prepare_termination_batch(std::slice::from_ref(&id))
                .await
                .is_err()
        );
        assert_eq!(*control.events.lock().unwrap(), ["guard"]);
        assert!(!task.is_finished());
        drop(reservation);
        assert_eq!(*control.events.lock().unwrap(), ["guard", "rollback"]);
        assert!(!task.is_finished());
        registry.terminate(&id).await.unwrap();
        task.await.unwrap().unwrap();
        assert!(control.guard_closed.lock().unwrap().contains(&11));
    }
    #[tokio::test]
    async fn successful_batch_termination_transfers_ownership_and_drop_keeps_closed_guard() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("batchpermanent");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 31);
        let id = owner.entry.id.clone();
        let task = actor(owner, control.events.clone()).await;
        let reservation = registry
            .prepare_termination_batch(std::slice::from_ref(&id))
            .await
            .unwrap();
        registry.terminate(&id).await.unwrap();
        drop(reservation);
        task.await.unwrap().unwrap();
        assert_eq!(
            *control.events.lock().unwrap(),
            ["guard", "socket_drop", "invalidate", "guard_closed"]
        );
        assert!(control.guard_closed.lock().unwrap().contains(&11));
    }
    #[tokio::test]
    async fn batch_drop_does_not_release_preexisting_kernel_reservation() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("batchpreexisting");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 32);
        let id = owner.entry.id.clone();
        control.reserved.lock().unwrap().insert(11);
        let reservation = registry
            .prepare_termination_batch(std::slice::from_ref(&id))
            .await
            .unwrap();
        drop(reservation);
        assert!(control.events.lock().unwrap().is_empty());
        assert!(control.reserved.lock().unwrap().contains(&11));
        drop(owner);
    }
    #[tokio::test]
    async fn natural_close_during_reservation_retains_metadata_until_rollback() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("batchnaturalclose");
        let owner = register(&registry, SessionProtocol::Udp, control.clone(), 33);
        let id = owner.entry.id.clone();
        let reservation = registry
            .prepare_termination_batch(std::slice::from_ref(&id))
            .await
            .unwrap();
        drop(owner);
        assert_eq!(registry.get(&id).unwrap().state, SessionState::Closed);
        assert_eq!(control.deleted.load(Ordering::Acquire), 0);
        assert!(
            registry
                .rows
                .lock()
                .unwrap()
                .owners
                .values()
                .any(|owner| owner == &id)
        );
        drop(reservation);
        assert_eq!(control.deleted.load(Ordering::Acquire), 11);
        assert!(registry.rows.lock().unwrap().owners.is_empty());
    }
    #[test]
    fn bounded_filter_applies_predicate_before_row_limit() {
        let registry = SessionRegistry::new("filterbeforelimit");
        let control = TestFlows::new();
        let first = register(&registry, SessionProtocol::Tcp, control.clone(), 34);
        let second = register(&registry, SessionProtocol::Udp, control, 35);
        let scan =
            registry.bounded_snapshot_filter(false, 1, |row| row.protocol == SessionProtocol::Udp);
        assert!(scan.complete);
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].protocol, SessionProtocol::Udp);
        drop(first);
        drop(second);
    }
    #[tokio::test]
    async fn tcp_natural_close_while_reserved_keeps_closed_guard_instead_of_releasing_to_direct() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("batchtcpclosed");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 40);
        let id = owner.entry.id.clone();
        let reservation = registry
            .prepare_termination_batch(std::slice::from_ref(&id))
            .await
            .unwrap();
        drop(owner);
        assert_eq!(*control.events.lock().unwrap(), ["guard"]);
        drop(reservation);
        assert_eq!(
            *control.events.lock().unwrap(),
            ["guard", "invalidate", "guard_closed"]
        );
        assert!(control.guard_closed.lock().unwrap().contains(&11));
        assert!(registry.terminate(&id).await.unwrap().guard_installed);
    }
    #[tokio::test]
    async fn rollback_during_closing_waits_for_io_ack_before_closed_guard_publication() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("batchtcpclosing");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 41);
        let id = owner.entry.id.clone();
        let reservation = registry
            .prepare_termination_batch(std::slice::from_ref(&id))
            .await
            .unwrap();
        owner.begin_closing();
        drop(reservation);
        assert_eq!(*control.events.lock().unwrap(), ["guard"]);
        assert!(!control.guard_closed.lock().unwrap().contains(&11));
        drop(owner);
        assert_eq!(
            *control.events.lock().unwrap(),
            ["guard", "invalidate", "guard_closed"]
        );
        assert!(registry.terminate(&id).await.unwrap().guard_installed);
    }
    #[tokio::test]
    async fn failed_raii_rollback_keeps_protection_and_next_batch_can_adopt_it() {
        let control = TestFlows::new();
        let registry = SessionRegistry::new("batchorphan");
        let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 42);
        let id = owner.entry.id.clone();
        let reservation = registry
            .prepare_termination_batch(std::slice::from_ref(&id))
            .await
            .unwrap();
        control.cancel_failures.store(1, Ordering::Release);
        drop(reservation);
        assert!(control.reserved.lock().unwrap().contains(&11));
        assert_eq!(registry.orphaned_reservations(), 1);
        assert!(!*owner.cancelled().borrow());
        let mut recovered = registry
            .prepare_termination_batch(std::slice::from_ref(&id))
            .await
            .unwrap();
        recovered.cancel_unstarted().unwrap();
        drop(recovered);
        assert_eq!(registry.orphaned_reservations(), 0);
        assert!(!control.reserved.lock().unwrap().contains(&11));
        assert!(!*owner.cancelled().borrow());
        drop(owner);
    }
    #[test]
    fn batch_preparation_future_and_reservation_are_send_for_operation_workers() {
        fn assert_send<T: Send>(_: T) {}
        fn assert_type_send<T: Send>() {}
        let registry = SessionRegistry::new("batchsend");
        let ids = Vec::new();
        assert_send(registry.prepare_termination_batch(&ids));
        assert_type_send::<BatchReservation>();
    }
    #[test]
    fn blocked_target_rejects_tcp_udp_and_supersession_without_cancelling_old_owner() {
        for protocol in [SessionProtocol::Tcp, SessionProtocol::Udp] {
            let registry = SessionRegistry::new(format!("drain{protocol:?}"));
            let control = TestFlows::new();
            let old = register(&registry, protocol, control.clone(), 50);
            let id = old.entry.id.clone();
            registry.block_target(3);
            control.cookie.store(12, Ordering::Release);
            assert!(
                registry
                    .register(
                        protocol,
                        "10.0.0.2:50".parse().unwrap(),
                        "203.0.113.2:443".parse().unwrap(),
                        3,
                        "proxy",
                        &node(),
                        Default::default(),
                        control.clone()
                    )
                    .is_err()
            );
            assert!(
                registry
                    .register(
                        protocol,
                        "10.0.0.2:51".parse().unwrap(),
                        "203.0.113.2:443".parse().unwrap(),
                        3,
                        "proxy",
                        &node(),
                        Default::default(),
                        control.clone()
                    )
                    .is_err()
            );
            assert!(!*old.cancelled().borrow());
            assert!(old.handle().accepting());
            assert_eq!(registry.target_session_ids(3), [id]);
            registry.unblock_target(3);
            let new = register(&registry, protocol, control, 50);
            assert!(*old.cancelled().borrow());
            assert!(new.handle().accepting());
            drop(old);
            drop(new);
        }
    }
}
