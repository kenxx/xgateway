//! Proxy group selection and shared target health. Selection is performed only
//! when opening a connection; a proxy target's `Arc` belongs to that connection.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::Ipv4Addr,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, bail};
use futures::{StreamExt, stream::FuturesUnordered};
use tokio::sync::watch;

use crate::{
    config::{GroupConfig, GroupKind, LbStrategy, NodeConfig, valid_proxy_name},
    store::Store,
};

const RING_REPLICAS: usize = 128;
const RECOVERY_PROBE_URL: &str = "http://www.gstatic.com/generate_204";
const RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(300);

/// The terminal result of resolving a group, including its nested groups.
/// Builtins are decisions, rather than synthetic Shadowsocks node definitions.
#[derive(Clone, Debug)]
pub enum ResolvedTarget {
    Direct,
    Reject,
    Proxy(Arc<NodeConfig>),
}

impl ResolvedTarget {
    pub fn name(&self) -> &str {
        match self {
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::Proxy(node) => &node.name,
        }
    }

    pub fn node(&self) -> Option<&Arc<NodeConfig>> {
        match self {
            Self::Proxy(node) => Some(node),
            Self::Direct | Self::Reject => None,
        }
    }

    /// Probe results belong to the captured immutable node definition. Builtin
    /// definitions never change, while replacing an SS node invalidates it.
    pub fn same_definition(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Direct, Self::Direct) | (Self::Reject, Self::Reject) => true,
            (Self::Proxy(left), Self::Proxy(right)) => Arc::ptr_eq(left, right),
            _ => false,
        }
    }
}

/// The transport supplies HTTP first-byte measurements over SS2022 or a direct
/// connection. Shared targets are probed once, at the shortest interval.
pub trait HealthProbe: Send + Sync {
    fn probe<'a>(
        &'a self,
        node: Arc<NodeConfig>,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Duration>> + Send + 'a>>;

    fn probe_direct<'a>(
        &'a self,
        _url: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Duration>> + Send + 'a>> {
        Box::pin(async { bail!("direct health probes are unsupported by this transport") })
    }

    fn probe_target<'a>(
        &'a self,
        target: ResolvedTarget,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Duration>> + Send + 'a>> {
        match target {
            ResolvedTarget::Direct => self.probe_direct(url),
            ResolvedTarget::Reject => Box::pin(async { bail!("REJECT has no health probe") }),
            ResolvedTarget::Proxy(node) => self.probe(node, url),
        }
    }

    /// Transports with multiple phases can override this to report which phase
    /// exhausted the shared deadline. Other implementations remain bounded.
    fn probe_target_with_timeout<'a>(
        &'a self,
        target: ResolvedTarget,
        url: &'a str,
        deadline: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Duration>> + Send + 'a>> {
        Box::pin(async move {
            tokio::time::timeout(deadline, self.probe_target(target, url))
                .await
                .context(crate::proxy::TransportStage::Probe)?
        })
    }
}

#[derive(Clone, Debug)]
pub struct HealthOptions {
    pub failure_threshold: u32,
    pub minimum_dwell: Duration,
    pub probe_timeout: Duration,
    pub maximum_backoff: Duration,
}

impl Default for HealthOptions {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            minimum_dwell: Duration::from_secs(30),
            probe_timeout: Duration::from_secs(10),
            maximum_backoff: Duration::from_secs(3600),
        }
    }
}

#[derive(Clone, Debug)]
pub struct NodeHealth {
    pub available: bool,
    pub latency: Option<Duration>,
    pub consecutive_failures: u32,
    pub last_checked_at: Option<SystemTime>,
    pub last_error: Option<String>,
}

/// Monotonic evidence captured alongside the choice and target health.
#[derive(Clone, Copy, Debug)]
pub struct AutoTiming {
    pub switched_at: Instant,
    pub observed_at: Instant,
    pub minimum_dwell: Duration,
}

#[derive(Clone, Debug)]
pub struct SelectionObservation {
    pub selected: Option<String>,
    pub source: &'static str,
    pub timing: AutoTiming,
}

pub struct GroupObservations {
    pub selections: HashMap<String, SelectionObservation>,
    pub health: HashMap<String, (NodeHealth, SystemTime)>,
}

pub(crate) struct AutoCandidate<'a> {
    pub member: &'a str,
    pub rejected: bool,
    pub latency: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AutoChoiceError {
    Unavailable,
    MissingTiming,
}

/// Both live routing and previews apply this decision to immutable candidates.
/// Only the caller that opens a connection commits the resulting member.
pub(crate) fn auto_choice(
    candidates: &[AutoCandidate<'_>],
    selected: Option<&str>,
    timing: Option<AutoTiming>,
    tolerance: Duration,
) -> std::result::Result<usize, AutoChoiceError> {
    let best = candidates
        .iter()
        .enumerate()
        .min_by_key(|(_, candidate)| (candidate.rejected, candidate.latency))
        .map(|(index, _)| index)
        .ok_or(AutoChoiceError::Unavailable)?;
    let Some(current) = selected.and_then(|selected| {
        candidates
            .iter()
            .position(|candidate| candidate.member == selected)
    }) else {
        return Ok(best);
    };
    if current == best {
        return Ok(current);
    }
    let current_candidate = &candidates[current];
    let best_candidate = &candidates[best];
    // REJECT is a last resort; recovering a real transport bypasses dwell.
    if current_candidate.rejected && !best_candidate.rejected {
        return Ok(best);
    }
    if current_candidate.rejected != best_candidate.rejected
        || current_candidate
            .latency
            .saturating_sub(best_candidate.latency)
            <= tolerance
    {
        return Ok(current);
    }
    let timing = timing.ok_or(AutoChoiceError::MissingTiming)?;
    if timing
        .observed_at
        .saturating_duration_since(timing.switched_at)
        >= timing.minimum_dwell
    {
        Ok(best)
    } else {
        Ok(current)
    }
}

#[derive(Clone)]
struct HealthState {
    value: NodeHealth,
    next_probe: Instant,
    in_flight: bool,
}

impl HealthState {
    fn new(now: Instant) -> Self {
        Self {
            value: NodeHealth {
                available: true,
                latency: None,
                consecutive_failures: 0,
                last_checked_at: None,
                last_error: None,
            },
            next_probe: now,
            in_flight: false,
        }
    }
}

#[derive(Clone)]
struct GroupState {
    selected: Option<String>,
    explicit_override: bool,
    switched_at: Instant,
    round_robin: u64,
    ring: Arc<[(u64, usize)]>,
}

#[derive(Clone)]
struct ProbeSchedule {
    url: String,
    interval: Duration,
}

#[derive(Clone)]
struct Inner {
    nodes: HashMap<String, Arc<NodeConfig>>,
    groups: HashMap<String, Arc<GroupConfig>>,
    group_states: HashMap<String, GroupState>,
    health: HashMap<String, HealthState>,
    schedules: HashMap<String, ProbeSchedule>,
}

/// A reusable, thread-safe selector. Reload changes only future selections.
pub struct GroupManager {
    inner: Mutex<Inner>,
    #[cfg(test)]
    reload_lock: tokio::sync::Mutex<()>,
    #[cfg(test)]
    store: Option<Store>,
    options: HealthOptions,
}

impl GroupManager {
    pub(crate) fn memory_usage(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::size_of::<Self>()
            + std::mem::size_of::<Inner>()
            + inner.nodes.capacity() * (std::mem::size_of::<(String, Arc<NodeConfig>)>() + 1)
            + inner.groups.capacity() * (std::mem::size_of::<(String, Arc<GroupConfig>)>() + 1)
            + inner.group_states.capacity() * (std::mem::size_of::<(String, GroupState)>() + 1)
            + inner.health.capacity() * (std::mem::size_of::<(String, HealthState)>() + 1)
            + inner.schedules.capacity() * (std::mem::size_of::<(String, ProbeSchedule)>() + 1)
            + inner
                .nodes
                .iter()
                .map(|(name, node)| {
                    name.capacity() + serde_json::to_vec(node.as_ref()).map_or(0, |v| v.len()) * 2
                })
                .sum::<usize>()
            + inner
                .groups
                .iter()
                .map(|(name, group)| {
                    name.capacity()
                        + std::mem::size_of::<GroupConfig>()
                        + 2 * std::mem::size_of::<usize>()
                        + serde_json::to_vec(group.as_ref()).map_or(0, |v| v.len()) * 2
                })
                .sum::<usize>()
    }
    /// A diagnostic owns its own RR, selection and health state. Immutable
    /// node definitions may be shared, but no write reaches the live manager.
    pub fn diagnostic_clone(&self) -> Self {
        let inner = self
            .inner
            .lock()
            .expect("group state mutex poisoned")
            .clone();
        Self {
            inner: Mutex::new(inner),
            #[cfg(test)]
            reload_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            store: None,
            options: self.options.clone(),
        }
    }

    pub fn new(groups: &[GroupConfig], nodes: &[NodeConfig]) -> Result<Self> {
        Self::new_with_options(groups, nodes, HealthOptions::default())
    }

    pub fn new_with_options(
        groups: &[GroupConfig],
        nodes: &[NodeConfig],
        options: HealthOptions,
    ) -> Result<Self> {
        validate_options(&options)?;
        Ok(Self {
            inner: Mutex::new(build_inner(groups, nodes, &HashMap::new(), Instant::now())?),
            #[cfg(test)]
            reload_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            store: None,
            options,
        })
    }

    pub async fn with_store(
        groups: &[GroupConfig],
        nodes: &[NodeConfig],
        store: Store,
    ) -> Result<Self> {
        Self::with_store_and_options(groups, nodes, store, HealthOptions::default()).await
    }

    pub async fn with_store_and_options(
        groups: &[GroupConfig],
        nodes: &[NodeConfig],
        store: Store,
        options: HealthOptions,
    ) -> Result<Self> {
        validate_options(&options)?;
        let persisted = store.load_selections().await?;
        let inner = build_inner(groups, nodes, &persisted, Instant::now())?;
        // Startup may still fail or recover a different frozen configuration.
        // Only a successful configuration publication may remove stale rows.
        Ok(Self {
            inner: Mutex::new(inner),
            #[cfg(test)]
            reload_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            store: Some(store),
            options,
        })
    }

    pub fn select_node(
        &self,
        group: &str,
        client: Ipv4Addr,
        destination: Ipv4Addr,
        domain: Option<&str>,
    ) -> Result<Arc<NodeConfig>> {
        match self.select_target(group, client, destination, domain)? {
            ResolvedTarget::Proxy(node) => Ok(node),
            target => bail!("group resolved to builtin target {}", target.name()),
        }
    }

    pub fn select_target(
        &self,
        group: &str,
        client: Ipv4Addr,
        destination: Ipv4Addr,
        domain: Option<&str>,
    ) -> Result<ResolvedTarget> {
        self.select_target_at(group, client, destination, domain, Instant::now())
    }

    #[cfg(test)]
    fn select_node_at(
        &self,
        group: &str,
        client: Ipv4Addr,
        destination: Ipv4Addr,
        domain: Option<&str>,
        now: Instant,
    ) -> Result<Arc<NodeConfig>> {
        match self.select_target_at(group, client, destination, domain, now)? {
            ResolvedTarget::Proxy(node) => Ok(node),
            target => bail!("group resolved to builtin target {}", target.name()),
        }
    }

    fn select_target_at(
        &self,
        group: &str,
        client: Ipv4Addr,
        destination: Ipv4Addr,
        domain: Option<&str>,
        now: Instant,
    ) -> Result<ResolvedTarget> {
        let mut inner = self.inner.lock().expect("group state mutex poisoned");
        if !inner.groups.contains_key(group) {
            bail!("unknown proxy group {group:?}");
        }
        let key = connection_hash(client, destination, domain);
        resolve(&mut inner, group, key, now, true, &self.options)
            .with_context(|| format!("no usable target in proxy group {group:?}"))
    }

    /// A valid explicit API override survives changes to the YAML default.
    /// The daemon publishes prepared snapshots through its control transaction.
    #[cfg(test)]
    pub async fn reload(&self, groups: &[GroupConfig], nodes: &[NodeConfig]) -> Result<()> {
        let _reload = self.reload_lock.lock().await;
        let now = Instant::now();
        let mut replacement = build_inner(groups, nodes, &HashMap::new(), now)?;
        {
            let current = self.inner.lock().expect("group state mutex poisoned");
            preserve_group_state(&current, &mut replacement);
        }
        if let Some(store) = &self.store {
            store
                .replace_selections(select_choices(&replacement), unix_seconds())
                .await?;
        }
        let mut current = self.inner.lock().expect("group state mutex poisoned");
        // Health reports may arrive while SQLite is writing. Carry forward the
        // latest report only for the same node configuration.
        for (name, new_node) in &mut replacement.nodes {
            if let Some(old_node) = current.nodes.get(name)
                && same_node(old_node, new_node)
            {
                *new_node = old_node.clone();
                if let Some(health) = current.health.get(name) {
                    replacement.health.insert(name.clone(), health.clone());
                }
            }
        }
        preserve_direct_health(&current, &mut replacement, false);
        // Preserve counters and auto decisions made during the SQLite await.
        preserve_group_state(&current, &mut replacement);
        *current = replacement;
        Ok(())
    }

    /// Build an independent user-state snapshot for an atomic runtime reload.
    /// Existing sessions keep their original manager and selected node. This
    /// method does not modify the live manager or write SQLite.
    pub fn prepare_reload(&self, groups: &[GroupConfig], nodes: &[NodeConfig]) -> Result<Self> {
        let mut replacement = build_inner(groups, nodes, &HashMap::new(), Instant::now())?;
        let current = self.inner.lock().expect("group state mutex poisoned");
        preserve_group_state(&current, &mut replacement);
        for (name, node) in &mut replacement.nodes {
            if let Some(old_node) = current.nodes.get(name)
                && same_node(old_node, node)
            {
                *node = old_node.clone();
                if let Some(health) = current.health.get(name) {
                    let mut health = health.clone();
                    // A measurement owned by the old manager cannot complete
                    // into this snapshot. Allow the new scheduler to probe it.
                    health.in_flight = false;
                    replacement.health.insert(name.clone(), health);
                }
            }
        }
        preserve_direct_health(&current, &mut replacement, true);
        Ok(Self {
            inner: Mutex::new(replacement),
            #[cfg(test)]
            reload_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            store: self.store.clone(),
            options: self.options.clone(),
        })
    }

    /// Legacy persistence fixture. Production selection writes belong to the
    /// control publication transaction, including stale override cleanup.
    #[cfg(test)]
    pub async fn persist_choices(&self) -> Result<()> {
        let choices = {
            let inner = self.inner.lock().expect("group state mutex poisoned");
            select_choices(&inner)
        };
        if let Some(store) = &self.store {
            store.replace_selections(choices, unix_seconds()).await?;
        }
        Ok(())
    }

    pub fn health(&self, node: &str) -> Option<NodeHealth> {
        self.inner
            .lock()
            .expect("group state mutex poisoned")
            .health
            .get(node)
            .map(|state| state.value.clone())
    }

    pub fn selected_member(&self, group: &str) -> Option<String> {
        self.inner
            .lock()
            .expect("group state mutex poisoned")
            .group_states
            .get(group)
            .and_then(|state| state.selected.clone())
    }

    /// Publish a selection whose durable transaction is owned by the caller.
    /// This method deliberately performs no SQLite writes.
    pub fn set_selection_in_memory(&self, group: &str, member: Option<&str>) -> Result<()> {
        let mut inner = self.inner.lock().expect("group state mutex poisoned");
        let config = inner.groups.get(group).context("unknown proxy group")?;
        let GroupKind::Select { members, default } = &config.kind else {
            bail!("proxy group is not selectable");
        };
        let selected = match member {
            Some(member) if members.iter().any(|item| item == member) => member.to_owned(),
            Some(_) => bail!("unknown member in proxy group"),
            None => default.clone(),
        };
        let state = inner
            .group_states
            .get_mut(group)
            .expect("validated group state");
        state.selected = Some(selected);
        state.explicit_override = member.is_some();
        state.switched_at = Instant::now();
        Ok(())
    }

    pub fn selected_source(&self, group: &str) -> &'static str {
        let inner = self.inner.lock().expect("group state mutex poisoned");
        if inner
            .group_states
            .get(group)
            .is_some_and(|state| state.explicit_override)
        {
            "api"
        } else {
            "default"
        }
    }

    /// Capture all decisions under one lock for one HTTP read request.
    pub fn selection_snapshot(&self) -> HashMap<String, (Option<String>, &'static str)> {
        self.inner
            .lock()
            .expect("group state mutex poisoned")
            .group_states
            .iter()
            .map(|(name, state)| {
                (
                    name.clone(),
                    (
                        state.selected.clone(),
                        if state.explicit_override {
                            "api"
                        } else {
                            "default"
                        },
                    ),
                )
            })
            .collect()
    }

    /// Capture selection, dwell evidence and health atomically for previews.
    pub fn observation_snapshot(&self) -> GroupObservations {
        self.observation_snapshot_at(None)
    }

    fn observation_snapshot_at(&self, now: Option<Instant>) -> GroupObservations {
        let inner = self.inner.lock().expect("group state mutex poisoned");
        let now = now.unwrap_or_else(Instant::now);
        let wall = SystemTime::now();
        GroupObservations {
            selections: inner
                .group_states
                .iter()
                .map(|(name, state)| {
                    (
                        name.clone(),
                        SelectionObservation {
                            selected: state.selected.clone(),
                            source: if state.explicit_override {
                                "api"
                            } else {
                                "default"
                            },
                            timing: AutoTiming {
                                switched_at: state.switched_at,
                                observed_at: now,
                                minimum_dwell: self.options.minimum_dwell,
                            },
                        },
                    )
                })
                .collect(),
            health: inner
                .health
                .iter()
                .map(|(name, state)| {
                    (
                        name.clone(),
                        (
                            state.value.clone(),
                            wall + state.next_probe.saturating_duration_since(now),
                        ),
                    )
                })
                .collect(),
        }
    }

    pub fn explicit_choices(&self) -> HashMap<String, String> {
        select_choices(&self.inner.lock().expect("group state mutex poisoned"))
    }

    /// Capture probe definitions without advancing any load-balancer cursor.
    pub fn probe_nodes(&self, group: &str) -> Result<Vec<(Arc<NodeConfig>, String)>> {
        Ok(self
            .probe_targets(group)?
            .into_iter()
            .filter_map(|(target, url)| target.node().cloned().map(|node| (node, url)))
            .collect())
    }

    /// REJECT is a successful terminal policy decision and has no transport to
    /// measure. DIRECT participates in the same shared probe state as nodes.
    pub fn probe_targets(&self, group: &str) -> Result<Vec<(ResolvedTarget, String)>> {
        let inner = self.inner.lock().expect("group state mutex poisoned");
        if !inner.groups.contains_key(group) {
            bail!("unknown proxy group");
        }
        let mut names: Vec<_> = leaf_targets(group, &inner.groups, &inner.nodes)
            .into_iter()
            .collect();
        names.sort();
        Ok(names
            .into_iter()
            .map(|name| {
                let url = inner.schedules.get(&name).map_or_else(
                    || RECOVERY_PROBE_URL.to_owned(),
                    |schedule| schedule.url.clone(),
                );
                (
                    probe_target(&inner, &name).expect("validated probe target"),
                    url,
                )
            })
            .collect())
    }

    pub fn node_for_probe(&self, name: &str) -> Result<(Arc<NodeConfig>, String)> {
        let (target, url) = self.target_for_probe(name)?;
        match target {
            ResolvedTarget::Proxy(node) => Ok((node, url)),
            target => bail!("{} is a builtin, rather than a proxy node", target.name()),
        }
    }

    pub fn target_for_probe(&self, name: &str) -> Result<(ResolvedTarget, String)> {
        let inner = self.inner.lock().expect("group state mutex poisoned");
        let target = probe_target(&inner, name).context("unknown or unprobeable target")?;
        let url = inner.schedules.get(name).map_or_else(
            || RECOVERY_PROBE_URL.to_owned(),
            |schedule| schedule.url.clone(),
        );
        Ok((target, url))
    }

    pub fn node_health(&self) -> HashMap<String, NodeHealth> {
        self.inner
            .lock()
            .expect("group state mutex poisoned")
            .health
            .iter()
            .map(|(name, state)| (name.clone(), state.value.clone()))
            .collect()
    }

    pub fn health_snapshot(&self) -> HashMap<String, (NodeHealth, SystemTime)> {
        let now = Instant::now();
        let wall = SystemTime::now();
        self.inner
            .lock()
            .expect("group state mutex poisoned")
            .health
            .iter()
            .map(|(name, state)| {
                (
                    name.clone(),
                    (
                        state.value.clone(),
                        wall + state.next_probe.saturating_duration_since(now),
                    ),
                )
            })
            .collect()
    }

    pub fn passive_success(&self, node: &str) {
        let mut inner = self.inner.lock().expect("group state mutex poisoned");
        if let Some(health) = inner.health.get_mut(node) {
            health.value.available = true;
            health.value.consecutive_failures = 0;
            health.value.last_checked_at = Some(SystemTime::now());
            health.value.last_error = None;
        }
    }

    pub fn passive_failure(&self, node: &str) {
        let mut inner = self.inner.lock().expect("group state mutex poisoned");
        self.failure_at(&mut inner, node, Instant::now());
    }

    pub fn passive_failure_with_error(&self, node: &str, error: &anyhow::Error) {
        if crate::resources::is_local_resource_error(error) {
            return;
        }
        let mut inner = self.inner.lock().expect("group state mutex poisoned");
        self.failure_with_reason_at(
            &mut inner,
            node,
            Instant::now(),
            crate::proxy::health_error_message(error),
        );
    }

    pub fn report_probe(&self, node: &str, result: Result<Duration>) {
        let mut inner = self.inner.lock().expect("group state mutex poisoned");
        self.probe_result_at(&mut inner, node, result, Instant::now());
    }

    /// One shared scheduler measures each transport target once. Shutdown cancels
    /// pending measurements and clears their in-flight flags for later restart.
    pub async fn run_health_checks(
        self: Arc<Self>,
        probe: Arc<dyn HealthProbe>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut pending = FuturesUnordered::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { break; }
                }
                _ = tick.tick() => {
                    for (target, url) in self.due_targets(Instant::now()) {
                        let probe = probe.clone();
                        let timeout = self.options.probe_timeout;
                        pending.push(async move {
                            let result = probe.probe_target_with_timeout(target.clone(), &url, timeout).await;
                            (target, result)
                        });
                    }
                }
                Some((target, result)) = pending.next(), if !pending.is_empty() => {
                    let mut inner = self.inner.lock().expect("group state mutex poisoned");
                    if probe_target(&inner, target.name()).is_some_and(|live| live.same_definition(&target)) {
                        self.probe_result_at(&mut inner, target.name(), result, Instant::now());
                    }
                }
            }
        }
        // Dropping pending futures closes probe transports.
        drop(pending);
        let mut inner = self.inner.lock().expect("group state mutex poisoned");
        for state in inner.health.values_mut() {
            state.in_flight = false;
        }
    }

    #[cfg(test)]
    fn due_probes(&self, now: Instant) -> Vec<(Arc<NodeConfig>, String)> {
        self.due_targets(now)
            .into_iter()
            .filter_map(|(target, url)| target.node().cloned().map(|node| (node, url)))
            .collect()
    }

    fn due_targets(&self, now: Instant) -> Vec<(ResolvedTarget, String)> {
        let mut inner = self.inner.lock().expect("group state mutex poisoned");
        let mut due = Vec::new();
        let ready: Vec<_> = inner
            .health
            .iter()
            .filter(|(name, health)| {
                // Select groups never change member automatically, but a
                // tripped member still needs an executor for its recovery.
                (inner.schedules.contains_key(*name) || !health.value.available)
                    && !health.in_flight
                    && health.next_probe <= now
            })
            .map(|(name, _)| {
                let url = inner
                    .schedules
                    .get(name)
                    .map_or(RECOVERY_PROBE_URL, |s| &s.url);
                (name.clone(), url.to_owned())
            })
            .collect();
        for (name, url) in ready {
            inner
                .health
                .get_mut(&name)
                .expect("known health state")
                .in_flight = true;
            due.push((
                probe_target(&inner, &name).expect("validated probe target"),
                url,
            ));
        }
        due
    }

    fn failure_at(&self, inner: &mut Inner, node: &str, now: Instant) {
        self.failure_with_reason_at(
            inner,
            node,
            now,
            "node transport failed (no cause supplied)".into(),
        );
    }

    fn failure_with_reason_at(&self, inner: &mut Inner, node: &str, now: Instant, reason: String) {
        let interval = inner
            .schedules
            .get(node)
            .map_or(RECOVERY_PROBE_INTERVAL, |s| s.interval);
        if let Some(state) = inner.health.get_mut(node) {
            state.value.consecutive_failures = state.value.consecutive_failures.saturating_add(1);
            state.value.last_checked_at = Some(SystemTime::now());
            state.value.last_error = Some(reason);
            if state.value.consecutive_failures >= self.options.failure_threshold {
                state.value.available = false;
                let exponent = state
                    .value
                    .consecutive_failures
                    .saturating_sub(self.options.failure_threshold)
                    .min(20);
                let backoff = interval
                    .saturating_mul(1_u32 << exponent)
                    .min(self.options.maximum_backoff.max(interval));
                state.next_probe = now + backoff;
            }
        }
    }

    fn probe_result_at(
        &self,
        inner: &mut Inner,
        node: &str,
        result: Result<Duration>,
        now: Instant,
    ) {
        let interval = inner
            .schedules
            .get(node)
            .map_or(RECOVERY_PROBE_INTERVAL, |s| s.interval);
        if let Some(state) = inner.health.get_mut(node) {
            state.in_flight = false;
            state.next_probe = now + interval;
        }
        match result {
            Ok(latency) => {
                if let Some(state) = inner.health.get_mut(node) {
                    state.value.available = true;
                    state.value.consecutive_failures = 0;
                    state.value.latency = Some(latency);
                    state.value.last_checked_at = Some(SystemTime::now());
                    state.value.last_error = None;
                }
            }
            // Local admission/resource failure says nothing about the remote
            // target. Keep its previous health and retry on the normal schedule.
            Err(error) if crate::resources::is_local_resource_error(&error) => {}
            Err(error) => self.failure_with_reason_at(
                inner,
                node,
                now,
                crate::proxy::health_error_message(&error),
            ),
        }
    }
}

fn validate_options(options: &HealthOptions) -> Result<()> {
    if options.failure_threshold == 0 {
        bail!("health failure threshold must be positive");
    }
    if options.probe_timeout.is_zero() {
        bail!("health probe timeout must be positive");
    }
    Ok(())
}

fn build_inner(
    groups: &[GroupConfig],
    nodes: &[NodeConfig],
    persisted: &HashMap<String, String>,
    now: Instant,
) -> Result<Inner> {
    let mut node_map = HashMap::new();
    for node in nodes {
        if !valid_proxy_name(&node.name)
            || node_map
                .insert(node.name.clone(), Arc::new(node.clone()))
                .is_some()
        {
            bail!("empty or duplicate node name {:?}", node.name);
        }
    }
    let mut group_map = HashMap::new();
    for group in groups {
        if !valid_proxy_name(&group.name)
            || node_map.contains_key(&group.name)
            || group_map
                .insert(group.name.clone(), Arc::new(group.clone()))
                .is_some()
        {
            bail!("empty, duplicate, or colliding group name {:?}", group.name);
        }
        let members = members(&group.kind);
        if members.is_empty() {
            bail!("group {:?} has no members", group.name);
        }
        let mut unique = HashSet::new();
        for member in members {
            if !unique.insert(member) {
                bail!("duplicate member {member:?} in group {:?}", group.name);
            }
        }
        if let GroupKind::Select { default, .. } = &group.kind
            && !members.contains(default)
        {
            bail!(
                "select default {default:?} is not a member of {:?}",
                group.name
            );
        }
        if let Some(schedule) = schedule(&group.kind)
            && (schedule.interval.is_zero() || schedule.url.is_empty())
        {
            bail!(
                "group {:?} requires a nonempty probe URL and positive interval",
                group.name
            );
        }
    }
    for group in groups {
        for member in members(&group.kind) {
            if !matches!(member.as_str(), "DIRECT" | "REJECT")
                && !node_map.contains_key(member)
                && !group_map.contains_key(member)
            {
                bail!("unknown member {member:?} in group {:?}", group.name);
            }
        }
    }
    let mut complete = HashSet::new();
    for group in groups {
        check_cycle(&group.name, &group_map, &mut Vec::new(), &mut complete)?;
    }
    let mut health: HashMap<_, _> = node_map
        .keys()
        .map(|name| (name.clone(), HealthState::new(now)))
        .collect();
    if groups
        .iter()
        .any(|group| members(&group.kind).iter().any(|member| member == "DIRECT"))
    {
        health.insert("DIRECT".to_owned(), HealthState::new(now));
    }
    let mut group_states = HashMap::new();
    let mut schedules = HashMap::<String, ProbeSchedule>::new();
    for group in groups {
        let selected = match &group.kind {
            GroupKind::Select { members, default } => Some(
                persisted
                    .get(&group.name)
                    .filter(|member| members.contains(member))
                    .unwrap_or(default)
                    .clone(),
            ),
            _ => None,
        };
        group_states.insert(
            group.name.clone(),
            GroupState {
                selected,
                explicit_override: matches!(&group.kind, GroupKind::Select { members, .. }
                    if persisted.get(&group.name).is_some_and(|member| members.contains(member))),
                switched_at: now,
                round_robin: 0,
                ring: if matches!(
                    group.kind,
                    GroupKind::Lb {
                        strategy: LbStrategy::ConsistentHashing,
                        ..
                    }
                ) {
                    make_ring(members(&group.kind))
                } else {
                    Arc::from([])
                },
            },
        );
        if let Some(schedule) = schedule(&group.kind) {
            for target in leaf_targets(&group.name, &group_map, &node_map) {
                let entry = schedules.entry(target).or_insert_with(|| schedule.clone());
                if schedule.interval < entry.interval {
                    *entry = schedule.clone();
                }
            }
        }
    }
    Ok(Inner {
        nodes: node_map,
        groups: group_map,
        group_states,
        health,
        schedules,
    })
}

fn preserve_direct_health(current: &Inner, replacement: &mut Inner, clear_in_flight: bool) {
    if replacement.health.contains_key("DIRECT")
        && let Some(health) = current.health.get("DIRECT")
    {
        let mut health = health.clone();
        if clear_in_flight {
            health.in_flight = false;
        }
        replacement.health.insert("DIRECT".to_owned(), health);
    }
}

fn probe_target(inner: &Inner, name: &str) -> Option<ResolvedTarget> {
    if name == "DIRECT" && inner.health.contains_key("DIRECT") {
        Some(ResolvedTarget::Direct)
    } else {
        inner.nodes.get(name).cloned().map(ResolvedTarget::Proxy)
    }
}

fn preserve_group_state(current: &Inner, replacement: &mut Inner) {
    for (name, config) in &replacement.groups {
        let Some(previous) = current.groups.get(name) else {
            continue;
        };
        let previous_state = &current.group_states[name];
        let new_state = replacement
            .group_states
            .get_mut(name)
            .expect("validated group state");
        match (&previous.kind, &config.kind) {
            (GroupKind::Select { .. }, GroupKind::Select { members, .. }) => {
                if previous_state.explicit_override
                    && previous_state
                        .selected
                        .as_ref()
                        .is_some_and(|member| members.contains(member))
                {
                    new_state.selected = previous_state.selected.clone();
                    new_state.explicit_override = true;
                }
            }
            (GroupKind::Auto { .. }, GroupKind::Auto { members, .. }) => {
                if previous_state
                    .selected
                    .as_ref()
                    .is_some_and(|member| members.contains(member))
                {
                    new_state.selected = previous_state.selected.clone();
                    new_state.switched_at = previous_state.switched_at;
                }
            }
            (
                GroupKind::Lb {
                    strategy: LbStrategy::RoundRobin,
                    ..
                },
                GroupKind::Lb {
                    strategy: LbStrategy::RoundRobin,
                    ..
                },
            ) => {
                new_state.round_robin = previous_state.round_robin;
            }
            _ => {}
        }
    }
}

fn same_node(left: &NodeConfig, right: &NodeConfig) -> bool {
    left.name == right.name
        && left.node_type == right.node_type
        && left.address == right.address
        && left.method == right.method
        && left.password == right.password
}

fn select_choices(inner: &Inner) -> HashMap<String, String> {
    inner
        .groups
        .iter()
        .filter_map(|(name, group)| match group.kind {
            GroupKind::Select { .. } if inner.group_states[name].explicit_override => inner
                .group_states[name]
                .selected
                .clone()
                .map(|member| (name.clone(), member)),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}

fn members(kind: &GroupKind) -> &[String] {
    match kind {
        GroupKind::Select { members, .. }
        | GroupKind::Auto { members, .. }
        | GroupKind::Fallback { members, .. }
        | GroupKind::Lb { members, .. } => members,
    }
}

fn schedule(kind: &GroupKind) -> Option<ProbeSchedule> {
    match kind {
        GroupKind::Auto { url, interval, .. }
        | GroupKind::Fallback { url, interval, .. }
        | GroupKind::Lb { url, interval, .. } => Some(ProbeSchedule {
            url: url.clone(),
            interval: *interval,
        }),
        GroupKind::Select { .. } => None,
    }
}

fn check_cycle(
    name: &str,
    groups: &HashMap<String, Arc<GroupConfig>>,
    visiting: &mut Vec<String>,
    complete: &mut HashSet<String>,
) -> Result<()> {
    if complete.contains(name) {
        return Ok(());
    }
    if visiting.iter().any(|member| member == name) {
        visiting.push(name.to_owned());
        bail!("proxy group cycle: {}", visiting.join(" -> "));
    }
    let Some(group) = groups.get(name) else {
        return Ok(());
    };
    visiting.push(name.to_owned());
    for member in members(&group.kind) {
        check_cycle(member, groups, visiting, complete)?;
    }
    visiting.pop();
    complete.insert(name.to_owned());
    Ok(())
}

fn leaf_targets(
    name: &str,
    groups: &HashMap<String, Arc<GroupConfig>>,
    nodes: &HashMap<String, Arc<NodeConfig>>,
) -> HashSet<String> {
    let mut result = HashSet::new();
    let mut stack = vec![name];
    let mut visited = HashSet::new();
    while let Some(member) = stack.pop() {
        if !visited.insert(member) {
            continue;
        }
        if member == "DIRECT" || nodes.contains_key(member) {
            result.insert(member.to_owned());
        } else if let Some(group) = groups.get(member) {
            stack.extend(members(&group.kind).iter().map(String::as_str));
        }
    }
    result
}

fn resolve(
    inner: &mut Inner,
    name: &str,
    key: u64,
    now: Instant,
    consume: bool,
    options: &HealthOptions,
) -> Result<ResolvedTarget> {
    // Health and definitions remain fixed under the manager mutex. Cache both
    // available and unavailable pure resolutions so shared subgroups in a DAG
    // are visited once. Committing visits only the selected acyclic path; its
    // ancestor state changes cannot invalidate a descendant's cached peek.
    let mut peeks = HashMap::new();
    resolve_with_peeks(inner, name, key, now, consume, options, &mut peeks)
}

type PeekCache = HashMap<String, std::result::Result<ResolvedTarget, String>>;

fn resolve_with_peeks(
    inner: &mut Inner,
    name: &str,
    key: u64,
    now: Instant,
    consume: bool,
    options: &HealthOptions,
    peeks: &mut PeekCache,
) -> Result<ResolvedTarget> {
    if !consume && let Some(result) = peeks.get(name) {
        return result.clone().map_err(anyhow::Error::msg);
    }
    let result = resolve_uncached(inner, name, key, now, consume, options, peeks);
    if !consume {
        peeks.insert(
            name.to_owned(),
            result
                .as_ref()
                .cloned()
                .map_err(|error| format!("{error:#}")),
        );
    }
    result
}

fn resolve_uncached(
    inner: &mut Inner,
    name: &str,
    key: u64,
    now: Instant,
    consume: bool,
    options: &HealthOptions,
    peeks: &mut PeekCache,
) -> Result<ResolvedTarget> {
    if name == "REJECT" {
        return Ok(ResolvedTarget::Reject);
    }
    if name == "DIRECT" {
        if inner
            .health
            .get(name)
            .is_some_and(|health| health.value.available)
        {
            return Ok(ResolvedTarget::Direct);
        }
        bail!("DIRECT is unavailable");
    }
    if let Some(node) = inner.nodes.get(name) {
        if inner.health[name].value.available {
            return Ok(ResolvedTarget::Proxy(node.clone()));
        }
        bail!("node {name:?} is unavailable");
    }
    // Definitions are immutable; cloning an Arc leaves the member list shared
    // while recursive selection mutates only the scheduler/health state.
    let config = inner
        .groups
        .get(name)
        .context("unknown proxy member")?
        .clone();
    match &config.kind {
        GroupKind::Select { .. } => {
            let selected = inner.group_states[name]
                .selected
                .clone()
                .expect("validated select default");
            resolve_with_peeks(inner, &selected, key, now, consume, options, peeks)
        }
        GroupKind::Fallback { members, .. } => {
            for member in members {
                if let Ok(target) =
                    resolve_with_peeks(inner, member, key, now, false, options, peeks)
                {
                    if consume {
                        inner
                            .group_states
                            .get_mut(name)
                            .expect("group state")
                            .selected = Some(member.clone());
                        return resolve_with_peeks(inner, member, key, now, true, options, peeks);
                    }
                    return Ok(target);
                }
            }
            bail!("all fallback members are unavailable");
        }
        GroupKind::Auto {
            members, tolerance, ..
        } => {
            let mut candidates = Vec::new();
            for member in members {
                if let Ok(target) =
                    resolve_with_peeks(inner, member, key, now, false, options, peeks)
                {
                    let rejected = matches!(target, ResolvedTarget::Reject);
                    let latency = inner
                        .health
                        .get(target.name())
                        .and_then(|health| health.value.latency)
                        .unwrap_or(Duration::MAX);
                    candidates.push((member, rejected, latency, target));
                }
            }
            let state = &inner.group_states[name];
            let ranks = candidates
                .iter()
                .map(|(member, rejected, latency, _)| AutoCandidate {
                    member,
                    rejected: *rejected,
                    latency: *latency,
                })
                .collect::<Vec<_>>();
            let selected = auto_choice(
                &ranks,
                state.selected.as_deref(),
                Some(AutoTiming {
                    switched_at: state.switched_at,
                    observed_at: now,
                    minimum_dwell: options.minimum_dwell,
                }),
                *tolerance,
            )
            .map_err(|_| anyhow::anyhow!("all auto members are unavailable"))?;
            let selected = &candidates[selected];
            if !consume {
                return Ok(selected.3.clone());
            }
            let selected = selected.0.clone();
            let state = inner.group_states.get_mut(name).expect("group state");
            if state.selected.as_ref() != Some(&selected) {
                state.selected = Some(selected.clone());
                state.switched_at = now;
            }
            resolve_with_peeks(inner, &selected, key, now, true, options, peeks)
        }
        GroupKind::Lb {
            members,
            strategy: LbStrategy::RoundRobin,
            ..
        } => {
            let counter = inner.group_states[name].round_robin;
            for offset in 0..members.len() {
                let index = (counter as usize % members.len() + offset) % members.len();
                let member = &members[index];
                if let Ok(target) =
                    resolve_with_peeks(inner, member, key, now, false, options, peeks)
                {
                    if !consume {
                        return Ok(target);
                    }
                    let state = inner.group_states.get_mut(name).expect("group state");
                    state.round_robin = counter.wrapping_add(offset as u64).wrapping_add(1);
                    state.selected = Some(member.clone());
                    return resolve_with_peeks(inner, member, key, now, true, options, peeks);
                }
            }
            bail!("all round-robin members are unavailable");
        }
        GroupKind::Lb {
            members,
            strategy: LbStrategy::ConsistentHashing,
            ..
        } => {
            let ring = inner.group_states[name].ring.clone();
            let start = ring.partition_point(|(token, _)| *token < key) % ring.len();
            let mut attempted = HashSet::new();
            for offset in 0..ring.len() {
                let index = ring[(start + offset) % ring.len()].1;
                let member = &members[index];
                if attempted.insert(index)
                    && let Ok(target) =
                        resolve_with_peeks(inner, member, key, now, false, options, peeks)
                {
                    if !consume {
                        return Ok(target);
                    }
                    inner
                        .group_states
                        .get_mut(name)
                        .expect("group state")
                        .selected = Some(member.clone());
                    return resolve_with_peeks(inner, member, key, now, true, options, peeks);
                }
            }
            bail!("all consistent-hashing members are unavailable");
        }
    }
}

pub(crate) fn make_ring(members: &[String]) -> Arc<[(u64, usize)]> {
    let mut ring = Vec::with_capacity(members.len() * RING_REPLICAS);
    for (index, member) in members.iter().enumerate() {
        for replica in 0..RING_REPLICAS {
            let mut input = member.as_bytes().to_vec();
            input.push(0);
            input.extend_from_slice(&(replica as u32).to_be_bytes());
            ring.push((stable_hash(&input), index));
        }
    }
    // Preserve the old name-based tie break even if two tokens collide.
    ring.sort_unstable_by(|a, b| (a.0, &members[a.1]).cmp(&(b.0, &members[b.1])));
    ring.into()
}

pub(crate) fn connection_hash(
    client: Ipv4Addr,
    destination: Ipv4Addr,
    domain: Option<&str>,
) -> u64 {
    let mut input = client.octets().to_vec();
    if let Some(domain) = domain.filter(|domain| !domain.is_empty()) {
        input.push(1);
        input.extend_from_slice(domain.trim_end_matches('.').to_ascii_lowercase().as_bytes());
    } else {
        input.push(0);
        input.extend_from_slice(&destination.octets());
    }
    stable_hash(&input)
}

fn stable_hash(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in bytes {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51afd7ed558ccd);
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xc4ceb9fe1a85ec53);
    hash ^ (hash >> 33)
}

#[cfg(test)]
mod tests;
