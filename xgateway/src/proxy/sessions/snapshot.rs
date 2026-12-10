//! Retention and bounded queries over immutable session history.
use super::{
    Entry, Rows, SessionLookupError, SessionProtocol, SessionRegistry, SessionScan,
    SessionSnapshot, SessionState,
};
use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

impl SessionRegistry {
    pub fn prune(&self) {
        self.prune_rows(&mut self.rows.lock().unwrap(), Instant::now());
    }

    pub(super) fn prune_rows(&self, rows: &mut Rows, now: Instant) {
        while rows.closed_order.first().is_some_and(|(closed, _)| {
            now.saturating_duration_since(*closed) >= self.retention
                || rows.closed_order.len() > self.max_closed
        }) {
            if let Some((closed, id)) = rows.closed_order.pop_first() {
                if now.saturating_duration_since(closed) < self.retention {
                    rows.last_capacity_eviction = Some(now);
                }
                rows.entries.remove(&id);
            }
        }
    }

    /// Read only live generation identities; avoid the public row projection's
    /// 10,000-row cap and per-session string/counter snapshots during GC.
    pub fn generation_references(&self) -> (std::collections::BTreeSet<u32>, bool) {
        let rows = self.rows.lock().unwrap();
        let started = Instant::now();
        let mut generations = std::collections::BTreeSet::new();
        let mut complete = true;
        for entry in rows.entries.values() {
            if started.elapsed() >= Duration::from_millis(20) {
                return (generations, false);
            }
            if entry.lifecycle.lock().unwrap().state == SessionState::Closed {
                continue;
            }
            if let Some(generation) = entry.attribution.config_generation {
                generations.insert(generation);
            } else {
                complete = false;
            }
        }
        (generations, complete)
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
        self.prune_rows(&mut rows, Instant::now());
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
        self.prune_rows(&mut rows, Instant::now());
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

    pub(super) fn entry(&self, id: &str) -> std::result::Result<Arc<Entry>, SessionLookupError> {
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
}

impl Entry {
    pub(super) fn snapshot(&self) -> SessionSnapshot {
        let life = self.lifecycle.lock().unwrap();
        let supported = self.termination_supported();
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
