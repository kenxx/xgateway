//! Registration, tuple ownership, drain freezes, and cumulative accounting.
use super::{
    AttributedSessionCountersSnapshot, CounterKey, Counters, Entry, FlowControl, FlowIdentity,
    Lifecycle, NamedSessionCountersSnapshot, SessionAttribution, SessionCountersSnapshot,
    SessionOwner, SessionProtocol, SessionRegistry, SessionState, Tuple, now_ms,
};
#[cfg(test)]
use crate::config::NodeConfig;
use crate::group::ResolvedTarget;
use anyhow::{Result, bail};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, watch};

impl SessionRegistry {
    pub fn lifecycle_references(&self) -> super::SessionReferences {
        let rows = self.rows.lock().unwrap();
        let mut references = super::SessionReferences::default();
        for entry in rows.entries.values() {
            if entry.lifecycle.lock().unwrap().state == SessionState::Closed {
                continue;
            }
            references.targets.insert(entry.target);
            if let Some(generation) = entry.attribution.config_generation {
                references.generations.insert(generation);
            } else {
                references.unknown_generation = true;
            }
        }
        references
    }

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
            traffic: Default::default(),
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
            named_counters: Mutex::default(),
            name_overflow: Arc::default(),
            counters: Arc::default(),
        })
    }

    pub fn instance_id(&self) -> &str {
        &self.instance
    }

    pub fn counters(&self) -> SessionCountersSnapshot {
        self.counters.snapshot()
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
        let mut history = self.attributed_counters.lock().unwrap();
        history.compact();
        history
            .entries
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

    /// Open counts remain exact because referenced counters are never evicted.
    /// Cumulative per-definition totals become partial after retired detail
    /// has been compacted; process totals from `counters()` remain exact.
    pub fn attributed_counters_complete(&self) -> bool {
        self.attributed_counter_evictions() == 0
    }

    pub fn attributed_counter_evictions(&self) -> u64 {
        self.attributed_counters.lock().unwrap().evicted
    }

    /// Compatibility name totals have their own fixed budget. Existing names
    /// keep exact lifetime totals through definition-history compaction.
    /// New names beyond the budget go to an explicit unattributed counter.
    pub(super) fn named_counter(&self, kind: &'static str, name: &str) -> Arc<Counters> {
        let mut names = self.named_counters.lock().unwrap();
        let key = (kind, name.to_owned());
        if let Some(counters) = names.get(&key) {
            return counters.clone();
        }
        if names.len() >= 8192 {
            return self.name_overflow.clone();
        }
        names.entry(key).or_default().clone()
    }

    pub fn named_counters(&self) -> Vec<NamedSessionCountersSnapshot> {
        self.named_counters
            .lock()
            .unwrap()
            .iter()
            .map(|((kind, name), counters)| NamedSessionCountersSnapshot {
                kind,
                name: name.clone(),
                counters: counters.snapshot(),
            })
            .collect()
    }

    pub fn name_overflow(&self) -> SessionCountersSnapshot {
        self.name_overflow.snapshot()
    }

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
        rows.owned_entries()
            .filter(|entry| entry.target == target)
            .map(|entry| entry.id.clone())
            .collect()
    }

    /// Failed rollback retains protection until a subsequent operation repairs it.
    pub fn orphaned_reservations(&self) -> usize {
        let rows = self.rows.lock().unwrap();
        rows.owned_entries()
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
        rows.owned_entries()
            .filter(|entry| entry.lifecycle.lock().unwrap().state != SessionState::Closed)
            .filter_map(|entry| entry.identity.as_ref().map(|identity| identity.cookie))
            .collect()
    }

    pub(super) fn release_owner(&self, entry: &Entry) {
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
            self.prune_rows(&mut rows, Instant::now());
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::proxy) fn register(
        self: &Arc<Self>,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
        group: &str,
        node: &NodeConfig,
        attribution: SessionAttribution,
        control: Arc<dyn FlowControl>,
    ) -> Result<SessionOwner> {
        self.register_target(
            protocol,
            client,
            destination,
            target,
            group,
            &ResolvedTarget::Proxy(Arc::new(node.clone())),
            attribution,
            control,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::proxy) fn register_target(
        self: &Arc<Self>,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
        group: &str,
        member: &ResolvedTarget,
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
            attribution.node_definition_id = super::resolved_target_definition_id(member);
        }
        let counter_key = CounterKey {
            generation: attribution.config_generation,
            rule_index: attribution.rule_index,
            group: group.into(),
            node: member.name().into(),
            definition: attribution.node_definition_id.clone(),
        };
        let attributed_counters = self
            .attributed_counters
            .lock()
            .unwrap()
            .counter(counter_key);
        attributed_counters.created.fetch_add(1, Ordering::Relaxed);
        let named_counters = [
            self.named_counter("group", group),
            self.named_counter("node", member.name()),
        ];
        for counters in &named_counters {
            counters.created.fetch_add(1, Ordering::Relaxed);
        }
        let now = now_ms();
        let traffic_counters = matches!(member, ResolvedTarget::Proxy(_))
            .then(|| self.traffic.counter(client.ip(), member.name()));
        let entry = Arc::new(Entry {
            id: id.clone(),
            tuple: tuple.clone(),
            target,
            group: group.into(),
            node: member.name().into(),
            attribution,
            identity,
            control,
            created_ms: now,
            last_ms: AtomicU64::new(now),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            global_counters: self.counters.clone(),
            attributed_counters,
            named_counters,
            traffic_counters,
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
        self.counters.created.fetch_add(1, Ordering::Relaxed);
        match protocol {
            SessionProtocol::Tcp => &self.tcp_open,
            SessionProtocol::Udp => &self.udp_open,
        }
        .fetch_add(1, Ordering::Relaxed);
        Ok(SessionOwner { entry })
    }
}
