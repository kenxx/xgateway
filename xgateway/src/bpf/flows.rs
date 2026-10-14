//! Flow cache and live-session identity, with bounded kernel batch scans.
use super::{Bpf, Cleanup, MapSample, sampling::bounded_sample, schema::map_data};
use anyhow::{Context, Result, ensure};
use aya::maps::{HashMap, MapData};
use std::os::fd::{AsFd, AsRawFd};
use xgateway_common::{
    CONTROL_EVICT, CONTROL_INVALIDATE, CONTROL_REGISTER, CONTROL_UNREGISTER, FlowCommand,
    FlowEntry, FlowKey,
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

    fn flow_batches(&self) -> Result<FlowBatches<'_>> {
        Ok(FlowBatches {
            map: map_data(self.ebpf.map("FLOW").context("FLOW map missing")?)?,
            cursor: 0,
            started: false,
            done: false,
            rows: std::collections::VecDeque::new(),
        })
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
        let expired: Vec<_> = self
            .flows()?
            .into_iter()
            .filter(|(key, value)| value.expired(key.proto, now_ns, tcp_idle_ns, udp_idle_ns))
            .collect();
        for (key, old) in expired {
            // Kernel CAS protects against a new incarnation; refreshed cookies
            // retain the same identity, so recheck timestamp before invalidating.
            if self
                .flow_identity(key)?
                .is_some_and(|current| current == old)
                && self.evict_flow_cache(key, old.cookie)?
            {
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
    pub fn bounded_flows(&self, limit: usize) -> Result<MapSample<(FlowKey, FlowEntry)>> {
        bounded_sample(self.flow_batches()?, limit, |(_, value)| value.cookie != 0)
    }
}

/// Hash batch cursors are bucket positions, not the last key. Concurrent LRU
/// eviction cannot restart a scan at its first key and stall the control plane.
struct FlowBatches<'a> {
    map: &'a MapData,
    cursor: u64,
    started: bool,
    done: bool,
    rows: std::collections::VecDeque<(FlowKey, FlowEntry)>,
}
impl Iterator for FlowBatches<'_> {
    type Item = Result<(FlowKey, FlowEntry)>;
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(row) = self.rows.pop_front() {
            return Some(Ok(row));
        }
        if self.done {
            return None;
        }
        #[repr(C)]
        struct Batch {
            in_batch: u64,
            out_batch: u64,
            keys: u64,
            values: u64,
            count: u32,
            map_fd: u32,
            elem_flags: u64,
            flags: u64,
        }
        let mut keys = vec![FlowKey::default(); 256];
        let mut values = vec![FlowEntry::default(); 256];
        loop {
            let mut output = 0u64;
            let mut attr = Batch {
                in_batch: if self.started {
                    (&self.cursor as *const u64) as u64
                } else {
                    0
                },
                out_batch: (&mut output as *mut u64) as u64,
                keys: keys.as_mut_ptr() as u64,
                values: values.as_mut_ptr() as u64,
                count: keys.len() as u32,
                map_fd: self.map.fd().as_fd().as_raw_fd() as u32,
                elem_flags: 0,
                flags: 0,
            };
            let result = unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    24u32,
                    &mut attr as *mut Batch,
                    std::mem::size_of::<Batch>(),
                )
            };
            let error = std::io::Error::last_os_error();
            if result != 0 && error.raw_os_error() == Some(libc::ENOSPC) && keys.len() < 262_144 {
                // A bucket must fit in one batch; grow for a pathological collision.
                keys.resize(keys.len() * 2, FlowKey::default());
                values.resize(keys.len(), FlowEntry::default());
                continue;
            }
            if result != 0 && error.raw_os_error() != Some(libc::ENOENT) {
                self.done = true;
                return Some(Err(error).context("bounded FLOW batch lookup"));
            }
            self.done = result != 0;
            self.cursor = output;
            self.started = true;
            let count = (attr.count as usize).min(keys.len());
            for index in 0..count {
                self.rows.push_back((keys[index], values[index]));
            }
            if let Some(row) = self.rows.pop_front() {
                return Some(Ok(row));
            }
            // A successful empty batch without progress would otherwise loop.
            self.done = true;
            return None;
        }
    }
}
