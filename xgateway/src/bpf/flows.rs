//! Flow cache and live-session identity, with bounded kernel batch scans.
use super::{
    Bpf, Cleanup, MapSample,
    batch::{MapBatches, scan_budget},
    sampling::bounded_sample,
    schema::map_data,
};
use anyhow::{Context, Result, ensure};
use aya::maps::HashMap;
use xgateway_common::{
    CONTROL_EVICT, CONTROL_EXPIRE, CONTROL_INVALIDATE, CONTROL_REGISTER, CONTROL_UNREGISTER,
    FlowCommand, FlowEntry, FlowKey,
};

impl Bpf {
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
            .flows()?
            .into_iter()
            .filter(|(_, value)| value.target == target)
            .collect();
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
