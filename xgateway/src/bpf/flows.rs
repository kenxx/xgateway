//! Flow cache and live-session identity, with bounded kernel batch scans.
use super::{
    Bpf, Cleanup, MapSample,
    batch::{MapBatches, scan_budget},
    sampling::bounded_sample,
    schema::map_data,
};

use anyhow::{Context, Result, ensure};
use aya::maps::HashMap;
use std::collections::BTreeSet;
use xgateway_common::{
    CONTROL_EVICT, CONTROL_EXPIRE, CONTROL_INVALIDATE, CONTROL_REGISTER, CONTROL_UNREGISTER,
    FlowCommand, FlowEntry, FlowKey, GUARD_TERMINATING, TcpGuard,
};

/// Compact reference evidence for retirement, not a display sample. The
/// caller must serialize all userspace map writers for the entire sweep.
#[derive(Default)]
pub struct LifecycleReferences {
    pub targets: BTreeSet<u16>,
    pub generations: BTreeSet<u32>,
}

impl LifecycleReferences {
    fn observe(&mut self, target: u16, generation: u32) {
        self.targets.insert(target);
        if generation != 0 {
            self.generations.insert(generation);
        }
    }
}

impl Bpf {
    /// DNS and registered socket metadata are sources from which the packet
    /// path can recreate FLOW. Read them before FLOW while retaining the BPF
    /// mutex: userspace alone creates those sources, and kernel mutations can
    /// only remove them or copy their attribution into FLOW. Current CONFIG
    /// and CIDR cover newly classified packets during the sweep. Thus a kernel
    /// LRU eviction/recovery cannot hide an old generation or retired target.
    /// Each hash bucket is visited once, using batches rather than per-key
    /// syscalls. Map capacities bound the work; this is not a time budget.
    pub fn lifecycle_references(&self, now_ns: u64) -> Result<LifecycleReferences> {
        let mut references = LifecycleReferences::default();
        for config in self.lan_configs.values() {
            references.observe(config.default_target, config.generation);
        }
        for entry in self.cidr.values() {
            references.observe(entry.target, entry.generation);
        }
        self.visit_dns(|_, entry| {
            if entry.expire_ns > now_ns {
                references.observe(entry.target, entry.generation);
            }
        })?;
        // Cancelling a pending guard can restore its original FLOW. Closed
        // guards cannot resurrect attribution and must not pin generations.
        for row in MapBatches::<TcpGuard>::new(map_data(
            self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?,
        )?) {
            let (_, guard) = row?;
            if guard.state() == GUARD_TERMINATING {
                references.observe(guard.target, guard.generation);
            }
        }
        for name in ["SESSION_META", "FLOW"] {
            let rows = MapBatches::<FlowEntry>::new(map_data(
                self.ebpf.map(name).context("lifecycle map missing")?,
            )?);
            for row in rows {
                let (_, flow) = row?;
                if flow.cookie != 0 {
                    references.observe(flow.target, flow.generation);
                }
            }
        }
        Ok(references)
    }

    /// A retired group must lose stale kernel DNS sources before its ID is
    /// reused. Reverse-DNS metadata and the kernel LRU have independent
    /// eviction orders, so a successful DNS reload alone does not prove this.
    pub fn withdraw_target_dns(&mut self, target: u16) -> Result<()> {
        ensure!(
            self.lan_configs
                .values()
                .all(|config| config.default_target != target)
                && self.cidr.values().all(|entry| entry.target != target),
            "cannot retire a target still referenced by active routing"
        );
        let mut keys = Vec::new();
        self.visit_dns(|key, entry| {
            if entry.target == target {
                keys.push(key);
            }
        })?;
        let mut dns = HashMap::<_, u32, xgateway_common::DnsEntry>::try_from(
            self.ebpf.map_mut("DNS_IP").context("DNS_IP missing")?,
        )?;
        for key in keys {
            dns.remove(&key)?;
        }
        Ok(())
    }

    /// Include socket proofs even if their expendable FLOW entry was evicted.
    /// Only the selected target's rows are retained in userspace.
    pub fn target_tcp_flows(&self, target: u16) -> Result<Vec<(FlowKey, FlowEntry)>> {
        let mut entries = std::collections::HashMap::new();
        for row in MapBatches::<TcpGuard>::new(map_data(
            self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?,
        )?) {
            let (key, guard) = row?;
            if key.proto == 6 && guard.target == target && guard.state() == GUARD_TERMINATING {
                entries.insert(key, guard.recovery());
            }
        }
        for name in ["SESSION_META", "FLOW"] {
            for row in MapBatches::<FlowEntry>::new(map_data(
                self.ebpf.map(name).context("lifecycle map missing")?,
            )?) {
                let (key, flow) = row?;
                if key.proto == 6 && flow.cookie != 0 && flow.target == target {
                    entries.insert(key, flow);
                }
            }
        }
        Ok(entries.into_iter().collect())
    }

    pub fn flows(&self) -> Result<Vec<(FlowKey, FlowEntry)>> {
        self.flow_batches()?
            .filter_map(|entry| match entry {
                Ok((key, value)) if value.cookie != 0 => Some(Ok((key, value))),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .collect()
    }

    pub fn group_has_flows(&self, target: u16) -> Result<bool> {
        for entry in self.flow_batches()? {
            let (_, value) = entry?;
            if value.target == target && value.cookie != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn flow_batches(&self) -> Result<MapBatches<'_, FlowEntry>> {
        Ok(MapBatches::new(map_data(
            self.ebpf.map("FLOW").context("FLOW map missing")?,
        )?))
    }

    /// Forced drain expiry invalidates old flow targets before a group ID can be
    /// reused. Call while the old group listeners and port are still present.
    pub fn remove_target_flows(&mut self, target: u16) -> Result<usize> {
        let entries: Vec<_> = self
            .flow_batches()?
            .filter_map(|row| match row {
                Ok((key, value)) if value.cookie != 0 && value.target == target => {
                    Some(Ok((key, value)))
                }
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<Result<_>>()?;
        let mut removed = 0;
        for (key, value) in entries {
            if self.invalidate_flow(key, value.cookie)? {
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub fn cleanup(&mut self, now_ns: u64, tcp_idle_ns: u64, udp_idle_ns: u64) -> Result<Cleanup> {
        let mut result = Cleanup {
            dns: self.expire_dns(now_ns)?,
            flows: 0,
        };
        let expired: Vec<_> = scan_budget(
            map_data(self.ebpf.map("FLOW").context("FLOW map missing")?)?,
            &mut self.flow_cleanup_cursor,
            1024,
        )?
        .into_iter()
        .filter(|(key, value)| {
            value.cookie != 0 && value.expired(key.proto, now_ns, tcp_idle_ns, udp_idle_ns)
        })
        .take(128)
        .collect();
        for (key, old) in expired {
            if self.expire_flow_cache(key, old, now_ns, tcp_idle_ns, udp_idle_ns)? {
                // Expiring an observation does not release live session proof.
                result.flows += 1;
            }
        }
        self.reclaim_guards()?;
        Ok(result)
    }

    pub fn flow_identity(&self, key: FlowKey) -> Result<Option<FlowEntry>> {
        for name in ["FLOW", "SESSION_META"] {
            let map = HashMap::<_, FlowKey, FlowEntry>::try_from(
                self.ebpf.map(name).context("flow map missing")?,
            )?;
            match map.get(&key, 0) {
                Ok(value) if value.cookie != 0 => return Ok(Some(value)),
                Ok(_) => (),
                Err(aya::maps::MapError::KeyNotFound) => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(None)
    }

    /// Register the accepted/created proxy session's immutable rule metadata.
    /// Live sessions retain it independently of the FLOW LRU map.
    pub fn register_session(&mut self, key: FlowKey, cookie: u64) -> Result<()> {
        let status = self.command(FlowCommand {
            key,
            cookie,
            owner: self.owner,
            operation: CONTROL_REGISTER,
            ..FlowCommand::default()
        })?;
        ensure!(
            status == 0,
            "session metadata registration rejected: {status}"
        );
        Ok(())
    }

    pub fn unregister_session(&mut self, key: FlowKey, cookie: u64) -> Result<bool> {
        let status = self.command(FlowCommand {
            key,
            cookie,
            owner: self.owner,
            operation: CONTROL_UNREGISTER,
            ..FlowCommand::default()
        })?;
        ensure!(status <= 1, "session metadata release rejected: {status}");
        Ok(status == 0)
    }

    /// Invalidate only the expendable FLOW cache, preserving live session proof.
    pub fn evict_flow_cache(&mut self, key: FlowKey, cookie: u64) -> Result<bool> {
        let status = self.command(FlowCommand {
            key,
            cookie,
            owner: self.owner,
            operation: CONTROL_EVICT,
            ..FlowCommand::default()
        })?;
        ensure!(status <= 1, "flow cache eviction rejected: {status}");
        Ok(status == 0)
    }

    /// Compare both incarnation and the sampled deadline in the packet lock.
    pub fn expire_flow_cache(
        &mut self,
        key: FlowKey,
        expected: FlowEntry,
        now_ns: u64,
        tcp_idle_ns: u64,
        udp_idle_ns: u64,
    ) -> Result<bool> {
        let status = self.command(FlowCommand {
            key,
            cookie: expected.cookie,
            owner: self.owner,
            operation: CONTROL_EXPIRE,
            expected_last_seen_ns: expected.last_seen_ns,
            now_ns,
            tcp_idle_ns,
            udp_idle_ns,
            ..FlowCommand::default()
        })?;
        ensure!(status <= 1, "flow expiry rejected: {status}");
        Ok(status == 0)
    }

    pub fn invalidate_flow(&mut self, key: FlowKey, cookie: u64) -> Result<bool> {
        ensure!(cookie != 0, "zero flow incarnation");
        let status = self.command(FlowCommand {
            key,
            cookie,
            owner: self.owner,
            operation: CONTROL_INVALIDATE,
            ..FlowCommand::default()
        })?;
        ensure!(
            status == 0 || status == 1,
            "kernel invalidation rejected: {status}"
        );
        Ok(status == 0)
    }

    /// Dynamic map scans always stop. The collected rows are samples, not an
    /// atomic map image; deleted GET_NEXT_KEY cursors may restart iteration.
    pub fn generation_references(
        &mut self,
        generation: u32,
    ) -> Result<(std::collections::BTreeSet<u32>, bool)> {
        let flow = map_data(self.ebpf.map("FLOW").context("FLOW map missing")?)?;
        let sessions = map_data(
            self.ebpf
                .map("SESSION_META")
                .context("SESSION_META map missing")?,
        )?;
        self.history_scan.progress(generation, flow, sessions)
    }

    pub fn bounded_flows(&self, limit: usize) -> Result<MapSample<(FlowKey, FlowEntry)>> {
        bounded_sample(self.flow_batches()?, limit, |(_, value)| value.cookie != 0)
    }
}
