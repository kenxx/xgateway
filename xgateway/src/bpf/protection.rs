//! TCP guard reservation, termination and abandoned-owner recovery.
use super::{Bpf, MapSample, batch::scan_budget, sampling::bounded_sample, schema::map_data};
use anyhow::{Context, Result, anyhow, ensure};
use aya::maps::{Array, HashMap};
use xgateway_common::{
    CONTROL_CANCEL, CONTROL_CLOSE, CONTROL_OWNER, CONTROL_RECLAIM, CONTROL_RECLAIM_SESSION,
    CONTROL_RECOVER, CONTROL_RESERVE, FlowCommand, FlowKey, GUARD_RELEASED, GUARD_TERMINATING,
    TcpGuard,
};

impl Bpf {
    pub fn reserve_tcp_guard(&mut self, key: FlowKey, cookie: u64) -> Result<()> {
        self.reserve_tcp_guard_new(key, cookie).map(|_| ())
    }

    /// True only when this call installs a new reservation; repeated prepare
    /// does not transfer ownership of an earlier batch's reservation.
    pub fn reserve_tcp_guard_new(&mut self, key: FlowKey, cookie: u64) -> Result<bool> {
        self.prepare_tcp_guard_batch()?;
        self.reserve_tcp_guard_new_prepared(key, cookie)
    }

    /// Run once while retaining the BPF mutex for the whole reservation batch.
    pub fn prepare_tcp_guard_batch(&mut self) -> Result<()> {
        ensure!(
            self.tcp_termination_supported(),
            "persistent TCP protection is not attached"
        );
        self.reclaim_guards()
    }

    pub fn reserve_tcp_guard_new_prepared(&mut self, key: FlowKey, cookie: u64) -> Result<bool> {
        let status = self.command(FlowCommand {
            key,
            cookie,
            owner: self.owner,
            operation: CONTROL_RESERVE,
            ..FlowCommand::default()
        })?;
        match status {
            0 => Ok(true),
            5 => Ok(false),
            1 => Err(anyhow!("stale flow incarnation")),
            2 => Err(anyhow!("TCP termination guard capacity exhausted")),
            _ => Err(anyhow!("kernel guard reservation rejected: {status}")),
        }
    }

    pub fn cancel_tcp_guard(&mut self, key: FlowKey, cookie: u64) -> Result<bool> {
        let status = self.command(FlowCommand {
            key,
            cookie,
            owner: self.owner,
            operation: CONTROL_CANCEL,
            ..FlowCommand::default()
        })?;
        ensure!(
            status <= 1,
            "kernel guard cancellation could not restore old FLOW: {status}"
        );
        Ok(status == 0)
    }

    pub fn close_tcp_guard(&mut self, key: FlowKey, cookie: u64) -> Result<()> {
        let status = self.command(FlowCommand {
            key,
            cookie,
            owner: self.owner,
            operation: CONTROL_CLOSE,
            ..FlowCommand::default()
        })?;
        ensure!(status == 0, "stale guard owner or incarnation: {status}");
        Ok(())
    }

    pub fn tcp_termination_supported(&self) -> bool {
        !self.attached_interfaces.is_empty()
            && self.attached_interfaces.iter().all(|interface| {
                self.interface_metadata(interface).is_ok_and(|metadata| {
                    metadata.classifier_attached && metadata.protection_attached
                })
            })
    }

    pub fn tcp_guards(&self) -> Result<Vec<(FlowKey, TcpGuard)>> {
        let map = HashMap::<_, FlowKey, TcpGuard>::try_from(
            self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?,
        )?;
        map.iter().map(|entry| entry.map_err(Into::into)).collect()
    }

    pub(super) fn reclaim_guards(&mut self) -> Result<()> {
        // Count all examined entries, including live ones. Bucket cursors and
        // queued batch rows survive between ticks; no per-flow full-map scan.
        let guards = scan_budget(
            map_data(self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?)?,
            &mut self.guard_reclaim_cursor,
            1024,
        )?;
        for (key, _) in guards
            .into_iter()
            .filter(|(_, guard)| guard.state() == GUARD_RELEASED)
            .take(128)
        {
            self.command(FlowCommand {
                key,
                owner: self.owner,
                operation: CONTROL_RECLAIM,
                ..FlowCommand::default()
            })?;
        }
        let sessions = scan_budget(
            map_data(
                self.ebpf
                    .map("SESSION_META")
                    .context("SESSION_META missing")?,
            )?,
            &mut self.session_reclaim_cursor,
            1024,
        )?;
        for (key, _) in sessions
            .into_iter()
            .filter(|(_, value)| value.cookie == 0)
            .take(128)
        {
            self.command(FlowCommand {
                key,
                owner: self.owner,
                operation: CONTROL_RECLAIM_SESSION,
                ..FlowCommand::default()
            })?;
        }
        Ok(())
    }

    pub fn bounded_tcp_guards(&self, limit: usize) -> Result<MapSample<(FlowKey, TcpGuard)>> {
        let map = HashMap::<_, FlowKey, TcpGuard>::try_from(
            self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?,
        )?;
        bounded_sample(map.iter(), limit, |(_, guard)| {
            guard.state() != GUARD_RELEASED
        })
    }

    pub(super) fn initialize_owner(&mut self) -> Result<()> {
        ensure!(
            self.command(FlowCommand {
                operation: CONTROL_OWNER,
                ..FlowCommand::default()
            })? == 0,
            "allocate protection owner"
        );
        self.owner = Array::<_, u64>::try_from(self.ebpf.map("OWNER").context("OWNER missing")?)?
            .get(&0, 0)?;
        ensure!(self.owner != 0, "protection owner allocation exhausted");
        let guards = self.tcp_guards()?;
        for (key, guard) in guards {
            if guard.state() == GUARD_TERMINATING && guard.owner != self.owner {
                ensure!(
                    self.command(FlowCommand {
                        key,
                        cookie: guard.cookie(),
                        owner: self.owner,
                        previous_owner: guard.owner,
                        operation: CONTROL_RECOVER,
                        ..FlowCommand::default()
                    })? == 0,
                    "recover abandoned termination guard"
                );
            }
        }
        Ok(())
    }
}
