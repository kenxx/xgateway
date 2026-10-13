//! Aya map control, process classifier and persistent TCP termination protection. `attach` is deliberately a
//! separate final startup step, after routes and transparent listeners exist.
use anyhow::{Context, Result, anyhow, ensure};
use aya::{
    Ebpf, EbpfLoader,
    maps::{
        Array, HashMap, MapData, PerCpuArray, PerCpuHashMap,
        lpm_trie::{Key, LpmTrie},
    },
    programs::{
        MultiProgLink, SchedClassifier, SocketFilter, TcAttachType,
        links::{FdLink, LinkOrder, PinnedLink},
        tc::{SchedClassifierLink, TcAttachOptions},
    },
};
use std::{
    borrow::BorrowMut,
    collections::BTreeMap,
    fs::{File, OpenOptions},
    net::Ipv4Addr,
    os::fd::{AsFd, AsRawFd},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use xgateway_common::LocalTcpKey;
use xgateway_common::{
    CONTROL_CANCEL, CONTROL_CLOSE, CONTROL_EVICT, CONTROL_INVALIDATE, CONTROL_OWNER,
    CONTROL_RECLAIM, CONTROL_RECLAIM_SESSION, CONTROL_RECOVER, CONTROL_REGISTER, CONTROL_RESERVE,
    CONTROL_UNREGISTER, CidrEntry, CidrPrefix, Config, DIRECT, DnsEntry, FlowCommand, FlowEntry,
    FlowKey, GUARD_RELEASED, GUARD_TERMINATING, MAX_GROUPS, REJECT, Stats, StatsKey, TcpGuard,
    group_socket_mark, group_target, target_group,
};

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

impl Bpf {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
        let namespace = std::fs::metadata("/proc/self/ns/net")?.ino();
        let pin_base = std::env::var_os("XGATEWAY_GUARD_PIN_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/sys/fs/bpf"));
        let guard_pin_root = pin_base.join(format!("xgateway-guard-v2-{namespace}"));
        std::fs::create_dir_all(&guard_pin_root)
            .context("create bpffs TCP protection directory (mount bpffs at /sys/fs/bpf)")?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create("/run/xgateway")
            .context("create gateway runtime directory")?;
        let owner_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(format!("/run/xgateway/guard-v2-{namespace}.lock"))?;
        ensure!(
            unsafe { libc::flock(owner_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "another gateway owns TCP protection in this network namespace"
        );
        let ebpf = EbpfLoader::new()
            .map_pin_path(&guard_pin_root)
            .load_file(path.as_ref())
            .with_context(|| format!("load eBPF object {}", path.as_ref().display()))?;
        for name in [
            "CONFIG",
            "FLOW_LOCK",
            "GROUP_PORT",
            "CIDR",
            "DNS_IP",
            "FLOW",
            "STATS",
            "STATS_LOST",
            "TCP_GUARD",
            "GUARD_META",
            "CONTROL",
            "OWNER",
            "SESSION_META",
            "LOCAL_TCP",
        ] {
            ensure!(ebpf.map(name).is_some(), "missing eBPF map {name}");
        }
        for (name, key_size, value_size, max_entries, map_flags) in [
            ("TCP_GUARD", 16, 32, xgateway_common::GUARD_CAPACITY, 1),
            ("GUARD_META", 4, 16, 1, 0),
        ] {
            let data = map_data(ebpf.map(name).context("pinned map missing")?)?;
            let info = data.info()?;
            ensure!(
                info.map_type()?
                    == if name == "TCP_GUARD" {
                        aya::maps::MapType::Hash
                    } else {
                        aya::maps::MapType::Array
                    },
                "persistent map {name} type incompatible"
            );
            ensure!(
                (
                    info.key_size(),
                    info.value_size(),
                    info.max_entries(),
                    info.map_flags()
                ) == (key_size, value_size, max_entries, map_flags),
                "persistent map {name} schema incompatible; protection must be migrated before startup"
            );
        }
        let mut result = Self {
            link: None,
            ebpf,
            cidr: BTreeMap::new(),
            group_ports: [0; MAX_GROUPS as usize],
            guard_pin_root,
            guard_link: None,
            attached_interface: None,
            owner: 0,
            _owner_lock: owner_lock,
        };
        let control: &mut SocketFilter = result
            .ebpf
            .program_mut("xgateway_control")
            .context("missing xgateway_control")?
            .try_into()?;
        control
            .load()
            .context("verify kernel flow control program")?;
        ensure!(
            result.command(FlowCommand {
                operation: CONTROL_OWNER,
                ..FlowCommand::default()
            })? == 0,
            "allocate protection owner"
        );
        result.owner =
            Array::<_, u64>::try_from(result.ebpf.map("OWNER").context("OWNER missing")?)?
                .get(&0, 0)?;
        ensure!(result.owner != 0, "protection owner allocation exhausted");
        let guards = result.tcp_guards()?;
        for (key, guard) in guards {
            if guard.state() == GUARD_TERMINATING && guard.owner != result.owner {
                ensure!(
                    result.command(FlowCommand {
                        key,
                        cookie: guard.cookie(),
                        owner: result.owner,
                        previous_owner: guard.owner,
                        operation: CONTROL_RECOVER,
                        _pad: 0
                    })? == 0,
                    "recover abandoned termination guard"
                );
            }
        }
        Ok(result)
    }

    pub fn set_config(&mut self, mut config: Config) -> Result<()> {
        validate_config(&config)?;
        config._pad = 0;
        Array::<_, Config>::try_from(self.ebpf.map_mut("CONFIG").context("CONFIG map missing")?)?
            .set(0, config, 0)
            .context("write CONFIG")
    }

    pub fn set_group_port(&mut self, group: u32, port: u16) -> Result<()> {
        ensure!(
            group < MAX_GROUPS,
            "group index {group} exceeds map capacity"
        );
        Array::<_, u16>::try_from(
            self.ebpf
                .map_mut("GROUP_PORT")
                .context("GROUP_PORT map missing")?,
        )?
        .set(group, port, 0)
        .context("write GROUP_PORT")?;
        self.group_ports[group as usize] = port;
        Ok(())
    }

    pub fn set_local_tcp_endpoints(&mut self, endpoints: &[(Ipv4Addr, u16)]) -> Result<()> {
        let mut keys = std::collections::HashSet::new();
        for (address, port) in endpoints {
            ensure!(
                !address.is_unspecified() && *port != 0,
                "local TCP exemptions require concrete address and port"
            );
            keys.insert(LocalTcpKey {
                address: xgateway_common::ipv4_key(address.octets()),
                port: *port,
                _pad: 0,
            });
        }
        ensure!(
            keys.len() <= 4096,
            "too many local management TCP endpoints"
        );
        let mut map = HashMap::<_, LocalTcpKey, u32>::try_from(
            self.ebpf
                .map_mut("LOCAL_TCP")
                .context("LOCAL_TCP missing")?,
        )?;
        let old = map.keys().collect::<std::result::Result<Vec<_>, _>>()?;
        // Remove revoked addresses first; a failed update cannot expand a bypass.
        for key in old {
            if !keys.contains(&key) {
                map.remove(&key)?;
            }
        }
        for key in keys {
            map.insert(key, 1, 0)?;
        }
        Ok(())
    }
    /// Add/replace entries before deleting old prefixes to avoid a gap. On map
    /// syscall failure, restore the previous map content before reporting error.
    pub fn apply_cidr(&mut self, entries: &[(CidrPrefix, CidrEntry)]) -> Result<()> {
        let next = validate_cidrs(entries)?;
        let mut map = LpmTrie::<_, u32, CidrEntry>::try_from(
            self.ebpf.map_mut("CIDR").context("CIDR map missing")?,
        )?;
        apply_cidr_update(&mut map, &self.cidr, &next)?;
        self.cidr = next;
        Ok(())
    }

    pub fn upsert_dns(&mut self, ip: u32, entry: DnsEntry) -> Result<()> {
        ensure!(
            valid_target(entry.target),
            "invalid DNS target {}",
            entry.target
        );
        ensure!(
            entry.generation != 0,
            "DNS attribution generation must be nonzero"
        );
        HashMap::<_, u32, DnsEntry>::try_from(
            self.ebpf.map_mut("DNS_IP").context("DNS_IP map missing")?,
        )?
        .insert(ip, entry, 0)
        .context("write DNS_IP")
    }

    pub fn dns_entries(&self) -> Result<Vec<(u32, DnsEntry)>> {
        let map = HashMap::<_, u32, DnsEntry>::try_from(
            self.ebpf.map("DNS_IP").context("DNS_IP map missing")?,
        )?;
        map.iter().map(|entry| entry.map_err(Into::into)).collect()
    }

    /// In-place overwrite: no DNS map clear and no FLOW changes during reload.
    pub fn reclassify_dns(&mut self, entries: &[(u32, DnsEntry)]) -> Result<()> {
        for (_, entry) in entries {
            ensure!(
                valid_target(entry.target),
                "invalid DNS target {}",
                entry.target
            );
            ensure!(
                entry.generation != 0,
                "DNS attribution generation must be nonzero"
            );
        }
        let mut map = HashMap::<_, u32, DnsEntry>::try_from(
            self.ebpf.map_mut("DNS_IP").context("DNS_IP map missing")?,
        )?;
        for (ip, entry) in entries {
            let entry = *entry;
            map.insert(*ip, entry, 0).context("reclassify DNS_IP")?;
        }
        Ok(())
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
        let mut result = Cleanup::default();
        {
            let mut map = HashMap::<_, u32, DnsEntry>::try_from(
                self.ebpf.map_mut("DNS_IP").context("DNS_IP map missing")?,
            )?;
            let expired: Vec<_> = map
                .iter()
                .filter_map(|entry| match entry {
                    Ok((key, value)) if value.expire_ns <= now_ns => Some(Ok((key, value))),
                    Ok(_) => None,
                    Err(e) => Some(Err(e)),
                })
                .collect::<Result<_, _>>()?;
            for (key, old) in expired {
                // Refresh may have happened during iteration; retain new data.
                if map.get(&key, 0).is_ok_and(|current| current == old) {
                    match map.remove(&key) {
                        Ok(()) => result.dns += 1,
                        Err(aya::maps::MapError::KeyNotFound) => (),
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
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

    pub fn stats(&self) -> Result<Vec<(StatsKey, Stats)>> {
        let map = PerCpuHashMap::<_, StatsKey, Stats>::try_from(
            self.ebpf.map("STATS").context("STATS map missing")?,
        )?;
        map.iter()
            .map(|entry| {
                let (key, values) = entry?;
                let mut total = Stats::default();
                for value in values.iter() {
                    total.packets = total.packets.saturating_add(value.packets);
                    total.bytes = total.bytes.saturating_add(value.bytes);
                    total.flows_created = total.flows_created.saturating_add(value.flows_created);
                }
                Ok((key, total))
            })
            .collect()
    }

    pub fn stats_lost(&self) -> Result<Stats> {
        let map = PerCpuArray::<_, Stats>::try_from(
            self.ebpf.map("STATS_LOST").context("STATS_LOST missing")?,
        )?;
        let values = map.get(&0, 0)?;
        let mut total = Stats::default();
        for value in values.iter() {
            total.packets = total.packets.saturating_add(value.packets);
            total.bytes = total.bytes.saturating_add(value.bytes);
            total.flows_created = total.flows_created.saturating_add(value.flows_created);
        }
        Ok(total)
    }
    pub fn classifier_attached(&self) -> bool {
        self.link
            .as_ref()
            .and_then(|link| link_info(link).ok())
            .is_some_and(|link| link.ifindex != 0)
    }
    pub fn host_metadata(&self) -> Result<BpfHostMetadata> {
        let classifier = self.link.as_ref().map(link_info).transpose()?;
        let protection = self.guard_link.as_ref().map(link_info).transpose()?;
        let attached = if let Some(interface) = &self.attached_interface {
            SchedClassifier::query_tcx(interface, TcAttachType::Ingress)?.1
        } else {
            Vec::new()
        };
        let mut programs = Vec::new();
        for (name, program) in self.ebpf.programs() {
            if let Ok(info) = program.info() {
                programs.push(BpfProgramMetadata {
                    name: name.to_owned(),
                    id: info.id(),
                    tag: format!("{:016x}", info.tag()),
                });
            }
        }
        // On restart the protection program belongs to the previous Ebpf object.
        if let Some(link) = &protection
            && !programs.iter().any(|program| program.id == link.prog_id)
            && let Some(info) = attached.iter().find(|program| program.id() == link.prog_id)
        {
            programs.push(BpfProgramMetadata {
                name: "xgateway_guard".into(),
                id: info.id(),
                tag: format!("{:016x}", info.tag()),
            });
        }
        let mut maps = Vec::new();
        for (name, map) in self.ebpf.maps() {
            let info = map_data(map)?.info()?;
            maps.push(BpfMapMetadata {
                name: name.to_owned(),
                id: info.id(),
                map_type: format!("{:?}", info.map_type()?),
                key_size: info.key_size(),
                value_size: info.value_size(),
                max_entries: info.max_entries(),
                map_flags: info.map_flags(),
                pinned: name == "TCP_GUARD" || name == "GUARD_META",
                logical_entries: match name {
                    "CIDR" => Some(self.cidr.len()),
                    "GROUP_PORT" => {
                        Some(self.group_ports.iter().filter(|port| **port != 0).count())
                    }
                    "CONFIG" | "OWNER" | "GUARD_META" | "STATS_LOST" => Some(1),
                    _ => None,
                },
            });
        }
        Ok(BpfHostMetadata {
            classifier_attached: classifier
                .as_ref()
                .is_some_and(|link| attached.iter().any(|program| program.id() == link.prog_id)),
            protection_attached: protection
                .as_ref()
                .is_some_and(|link| attached.iter().any(|program| program.id() == link.prog_id)),
            classifier_link_id: classifier.as_ref().map(|link| link.id),
            protection_link_id: protection.as_ref().map(|link| link.id),
            protection_pin: self
                .attached_interface
                .as_ref()
                .map(|interface| self.guard_pin_root.join(format!("guard-{interface}"))),
            programs,
            maps,
        })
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
    pub fn reserve_tcp_guard(&mut self, key: FlowKey, cookie: u64) -> Result<()> {
        self.reserve_tcp_guard_new(key, cookie).map(|_| ())
    }
    /// True only when this call installs a new reservation; repeated prepare
    /// does not transfer ownership of an earlier batch's reservation.
    pub fn reserve_tcp_guard_new(&mut self, key: FlowKey, cookie: u64) -> Result<bool> {
        ensure!(
            self.tcp_termination_supported(),
            "persistent TCP protection is not attached"
        );
        self.reclaim_guards()?;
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
        let Some(classifier) = &self.link else {
            return false;
        };
        let Some(guard) = &self.guard_link else {
            return false;
        };
        link_info(classifier)
            .ok()
            .zip(link_info(guard).ok())
            .is_some_and(|(classifier, guard)| {
                classifier.ifindex != 0 && classifier.ifindex == guard.ifindex
            })
    }
    pub fn udp_termination_supported(&self) -> bool {
        self.link
            .as_ref()
            .and_then(|link| link_info(link).ok())
            .is_some_and(|info| info.ifindex != 0)
    }
    pub fn tcp_guards(&self) -> Result<Vec<(FlowKey, TcpGuard)>> {
        let map = HashMap::<_, FlowKey, TcpGuard>::try_from(
            self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?,
        )?;
        map.iter().map(|entry| entry.map_err(Into::into)).collect()
    }
    fn reclaim_guards(&mut self) -> Result<()> {
        for (key, guard) in self.tcp_guards()? {
            if guard.state() == GUARD_RELEASED {
                self.command(FlowCommand {
                    key,
                    owner: self.owner,
                    operation: CONTROL_RECLAIM,
                    ..FlowCommand::default()
                })?;
            }
        }
        let map = HashMap::<_, FlowKey, FlowEntry>::try_from(
            self.ebpf
                .map("SESSION_META")
                .context("SESSION_META missing")?,
        )?;
        let released: Vec<_> = map
            .iter()
            .filter_map(|entry| match entry {
                Ok((key, value)) if value.cookie == 0 => Some(Ok(key)),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .take(10_000)
            .collect::<std::result::Result<_, _>>()?;
        for key in released {
            self.command(FlowCommand {
                key,
                owner: self.owner,
                operation: CONTROL_RECLAIM_SESSION,
                ..FlowCommand::default()
            })?;
        }
        Ok(())
    }
    fn command(&mut self, mut command: FlowCommand) -> Result<u32> {
        command._pad = 0;
        Array::<_, FlowCommand>::try_from(
            self.ebpf.map_mut("CONTROL").context("CONTROL missing")?,
        )?
        .set(0, command, 0)?;
        let program: &SocketFilter = self
            .ebpf
            .program("xgateway_control")
            .context("control missing")?
            .try_into()?;
        let fd = program.fd()?.as_fd().as_raw_fd();
        for _ in 0..128 {
            let status = program_test_run(fd, &[0u8; 64])?;
            if status != 6 {
                return Ok(status);
            }
            std::thread::yield_now();
        }
        Err(anyhow!("kernel flow control busy; no mutation performed"))
    }

    /// Dynamic map scans always stop. The collected rows are samples, not an
    /// atomic map image; deleted GET_NEXT_KEY cursors may restart iteration.
    pub fn bounded_flows(&self, limit: usize) -> Result<MapSample<(FlowKey, FlowEntry)>> {
        bounded_sample(self.flow_batches()?, limit, |(_, value)| value.cookie != 0)
    }
    pub fn bounded_dns(&self, limit: usize) -> Result<MapSample<(u32, DnsEntry)>> {
        let map = HashMap::<_, u32, DnsEntry>::try_from(
            self.ebpf.map("DNS_IP").context("DNS_IP missing")?,
        )?;
        bounded_sample(map.iter(), limit, |_| true)
    }
    pub fn bounded_tcp_guards(&self, limit: usize) -> Result<MapSample<(FlowKey, TcpGuard)>> {
        let map = HashMap::<_, FlowKey, TcpGuard>::try_from(
            self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?,
        )?;
        bounded_sample(map.iter(), limit, |(_, guard)| {
            guard.state() != GUARD_RELEASED
        })
    }
    pub fn bounded_stats(&self, limit: usize) -> Result<MapSample<(StatsKey, Stats)>> {
        let map = PerCpuHashMap::<_, StatsKey, Stats>::try_from(
            self.ebpf.map("STATS").context("STATS missing")?,
        )?;
        let entries = map.iter().map(|entry| {
            entry.map(|(key, values)| {
                let mut total = Stats::default();
                for value in values.iter() {
                    total.packets = total.packets.saturating_add(value.packets);
                    total.bytes = total.bytes.saturating_add(value.bytes);
                    total.flows_created = total.flows_created.saturating_add(value.flows_created);
                }
                (key, total)
            })
        });
        bounded_sample(entries, limit, |_| true)
    }

    pub fn attach(&mut self, interface: &str) -> Result<()> {
        ensure!(self.link.is_none(), "tcx already attached");
        self.reconcile_attachment(interface)
    }
    /// Repair only owned links, preserving every map. Publish and pin the new
    /// guardian before replacing the previous pin/reference.
    pub fn reconcile_attachment(&mut self, interface: &str) -> Result<()> {
        let name = std::ffi::CString::new(interface)?;
        let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
        ensure!(ifindex != 0, "LAN interface {interface} is unavailable");
        let pin = self.guard_pin_root.join(format!("guard-{interface}"));
        let pending = self
            .guard_pin_root
            .join(format!("guard-{interface}-pending"));
        if self.guard_link.is_none() && pin.exists() {
            let fd: FdLink = PinnedLink::from_pin(&pin)?.into();
            self.guard_link = Some(fd.try_into()?);
        }
        let guard_map = map_data(self.ebpf.map("TCP_GUARD").context("TCP_GUARD missing")?)?
            .info()?
            .id();
        if pending.exists() {
            let fd: FdLink = PinnedLink::from_pin(&pending)?.into();
            let link: SchedClassifierLink = fd.try_into()?;
            let metadata = link_info(&link)?;
            if metadata.ifindex == 0 {
                std::fs::remove_file(&pending)?;
                drop(link);
            } else {
                ensure!(
                    metadata.ifindex == ifindex,
                    "pending guardian belongs to another interface"
                );
                let attached = SchedClassifier::query_tcx(interface, TcAttachType::Ingress)?.1;
                let program = attached
                    .iter()
                    .find(|program| program.id() == metadata.prog_id)
                    .context("pending guardian is not attached")?;
                ensure!(
                    program
                        .map_ids()?
                        .is_some_and(|ids| ids.contains(&guard_map)),
                    "pending guardian uses a different protection map"
                );
                std::fs::rename(&pending, &pin).context("publish recovered guardian pin")?;
                self.guard_link = Some(link);
            }
        }
        let attached = SchedClassifier::query_tcx(interface, TcAttachType::Ingress)?.1;
        let guardian_live = if let Some(link) = &self.guard_link {
            let metadata = link_info(link)?;
            ensure!(
                metadata.ifindex == 0 || metadata.ifindex == ifindex,
                "guardian belongs to another interface"
            );
            if metadata.ifindex == ifindex {
                let program = attached
                    .iter()
                    .find(|program| program.id() == metadata.prog_id)
                    .context("guardian attachment is inconsistent")?;
                ensure!(
                    program
                        .map_ids()?
                        .is_some_and(|ids| ids.contains(&guard_map)),
                    "guardian refers to a different protection map"
                );
                true
            } else {
                false
            }
        } else {
            false
        };
        if !guardian_live {
            let program: &mut SchedClassifier = self
                .ebpf
                .program_mut("xgateway_guard")
                .context("guard program missing")?
                .try_into()?;
            if program.info().is_err() {
                program.load().context("verify TCP protection program")?;
            }
            let id = program.attach_with_options(
                interface,
                TcAttachType::Ingress,
                TcAttachOptions::TcxOrder(LinkOrder::last()),
            )?;
            let fd: FdLink = program.take_link(id)?.try_into()?;
            let pinned = fd.pin(&pending).context("pin repaired TCP protection")?;
            let fd: FdLink = pinned.into();
            let link: SchedClassifierLink = fd.try_into()?;
            // Atomic bpffs rename publishes the new pin. If interrupted, the
            // pending pin survives and the next reconciliation adopts it.
            std::fs::rename(&pending, &pin).context("publish repaired TCP protection pin")?;
            self.guard_link = Some(link);
        }
        let attached = SchedClassifier::query_tcx(interface, TcAttachType::Ingress)?.1;
        let guard_id = link_info(self.guard_link.as_ref().context("guardian missing")?)?.prog_id;
        let classifier_live = if let Some(link) = &self.link {
            let info = link_info(link)?;
            ensure!(
                info.ifindex == 0 || info.ifindex == ifindex,
                "classifier belongs to another interface"
            );
            let ordinary = attached
                .iter()
                .position(|program| program.id() == info.prog_id);
            let protection = attached.iter().position(|program| program.id() == guard_id);
            info.ifindex == ifindex
                && ordinary
                    .zip(protection)
                    .is_some_and(|(ordinary, protection)| ordinary < protection)
        } else {
            false
        };
        if !classifier_live {
            self.link.take();
            let program: &mut SchedClassifier = self
                .ebpf
                .program_mut("xgateway_ingress")
                .context("ingress program missing")?
                .try_into()?;
            if program.info().is_err() {
                program.load().context("verify TCP/UDP classifier")?;
            }
            let id = program.attach_with_options(
                interface,
                TcAttachType::Ingress,
                TcAttachOptions::TcxOrder(LinkOrder::first()),
            )?;
            self.link = Some(program.take_link(id)?);
        }
        self.attached_interface = Some(interface.to_owned());
        let observed = self.host_metadata()?;
        ensure!(
            observed.classifier_attached && observed.protection_attached,
            "repaired TCX attachment could not be verified"
        );
        Ok(())
    }

    pub fn detach(&mut self) {
        self.link.take();
    }
}

fn program_test_run(fd: i32, packet: &[u8]) -> Result<u32> {
    #[repr(C)]
    #[derive(Default)]
    struct TestRun {
        prog_fd: u32,
        retval: u32,
        data_size_in: u32,
        data_size_out: u32,
        data_in: u64,
        data_out: u64,
        repeat: u32,
        duration: u32,
        ctx_size_in: u32,
        ctx_size_out: u32,
        ctx_in: u64,
        ctx_out: u64,
        flags: u32,
        cpu: u32,
        batch_size: u32,
        _pad: u32,
    }
    let mut attr = TestRun {
        prog_fd: fd as u32,
        data_size_in: packet.len() as u32,
        data_in: packet.as_ptr() as u64,
        repeat: 1,
        ..TestRun::default()
    };
    ensure!(
        unsafe {
            libc::syscall(
                libc::SYS_bpf,
                10u32,
                &mut attr as *mut TestRun,
                std::mem::size_of::<TestRun>(),
            )
        } == 0,
        "BPF_PROG_TEST_RUN: {}",
        std::io::Error::last_os_error()
    );
    Ok(attr.retval)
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

#[derive(Debug)]
pub struct BpfHostMetadata {
    pub classifier_attached: bool,
    pub protection_attached: bool,
    pub classifier_link_id: Option<u32>,
    pub protection_link_id: Option<u32>,
    pub protection_pin: Option<PathBuf>,
    pub programs: Vec<BpfProgramMetadata>,
    pub maps: Vec<BpfMapMetadata>,
}
#[derive(Debug)]
pub struct BpfProgramMetadata {
    pub name: String,
    pub id: u32,
    pub tag: String,
}
#[derive(Debug)]
pub struct BpfMapMetadata {
    pub name: String,
    pub id: u32,
    pub map_type: String,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub pinned: bool,
    pub logical_entries: Option<usize>,
}
#[repr(C)]
#[derive(Default)]
struct LinkMetadata {
    link_type: u32,
    id: u32,
    prog_id: u32,
    _pad: u32,
    ifindex: u32,
    attach_type: u32,
}
fn link_info(link: &SchedClassifierLink) -> Result<LinkMetadata> {
    #[repr(C)]
    struct InfoAttr {
        bpf_fd: u32,
        info_len: u32,
        info: u64,
    }
    let mut info = LinkMetadata::default();
    let mut attr = InfoAttr {
        bpf_fd: link.fd()?.as_raw_fd() as u32,
        info_len: std::mem::size_of::<LinkMetadata>() as u32,
        info: (&mut info as *mut LinkMetadata) as u64,
    };
    ensure!(
        unsafe {
            libc::syscall(
                libc::SYS_bpf,
                15u32,
                &mut attr as *mut InfoAttr,
                std::mem::size_of::<InfoAttr>(),
            )
        } == 0,
        "BPF link metadata: {}",
        std::io::Error::last_os_error()
    );
    Ok(info)
}
fn map_data(map: &aya::maps::Map) -> Result<&MapData> {
    match map {
        aya::maps::Map::HashMap(data)
        | aya::maps::Map::LruHashMap(data)
        | aya::maps::Map::Array(data)
        | aya::maps::Map::PerCpuArray(data)
        | aya::maps::Map::PerCpuHashMap(data)
        | aya::maps::Map::LpmTrie(data) => Ok(data),
        _ => Err(anyhow!("unsupported gateway map type")),
    }
}

#[derive(Debug)]
pub struct MapSample<T> {
    pub items: Vec<T>,
    pub complete: bool,
    pub scanned: usize,
}
fn bounded_sample<K: Eq + std::hash::Hash + Copy, V, E: Into<anyhow::Error>>(
    mut entries: impl Iterator<Item = std::result::Result<(K, V), E>>,
    limit: usize,
    retain: impl Fn(&(K, V)) -> bool,
) -> Result<MapSample<(K, V)>> {
    let limit = limit.min(10_000);
    let started = Instant::now();
    let mut items = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut scanned = 0;
    loop {
        if items.len() >= limit
            || scanned >= 50_000
            || started.elapsed() >= Duration::from_millis(100)
        {
            return Ok(MapSample {
                items,
                complete: false,
                scanned,
            });
        }
        match entries.next() {
            Some(Ok(item)) => {
                scanned += 1;
                if retain(&item) && seen.insert(item.0) {
                    items.push(item);
                }
            }
            Some(Err(error)) => {
                let error = error.into();
                if error
                    .downcast_ref::<aya::maps::MapError>()
                    .is_some_and(|error| matches!(error, aya::maps::MapError::KeyNotFound))
                {
                    scanned += 1;
                } else {
                    return Err(error);
                }
            }
            None => {
                return Ok(MapSample {
                    items,
                    complete: true,
                    scanned,
                });
            }
        }
    }
}

fn valid_target(target: u16) -> bool {
    target == DIRECT || target == REJECT || target_group(target).is_some()
}
pub fn validate_config(config: &Config) -> Result<()> {
    ensure!(config.dns_port != 0, "DNS listening port must not be zero");
    ensure!(config.fwmark != 0, "routing fwmark must not be zero");
    ensure!(
        valid_target(config.default_target),
        "invalid default target"
    );
    for group in 0..MAX_GROUPS {
        ensure!(
            config.fwmark != group_socket_mark(group_target(group)),
            "routing fwmark collides with a group socket marker"
        );
    }
    Ok(())
}

fn validate_cidrs(entries: &[(CidrPrefix, CidrEntry)]) -> Result<BTreeMap<CidrPrefix, CidrEntry>> {
    let mut next = BTreeMap::new();
    for &(prefix, entry) in entries {
        ensure!(prefix.prefix_len <= 32, "IPv4 prefix length exceeds 32");
        ensure!(
            entry.generation != 0,
            "CIDR attribution generation must be nonzero"
        );
        ensure!(
            valid_target(entry.target),
            "invalid CIDR target {}",
            entry.target
        );
        let address = u32::from_be_bytes(prefix.address.to_ne_bytes());
        let mask = if prefix.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix.prefix_len)
        };
        ensure!(address & !mask == 0, "CIDR address contains host bits");
        if next.insert(prefix, entry).is_some() {
            return Err(anyhow!("duplicate CIDR prefix"));
        }
    }
    Ok(next)
}

type CidrUpserts = Vec<(CidrPrefix, CidrEntry)>;
fn cidr_diff(
    old: &BTreeMap<CidrPrefix, CidrEntry>,
    next: &BTreeMap<CidrPrefix, CidrEntry>,
) -> (CidrUpserts, Vec<CidrPrefix>) {
    let upserts = next
        .iter()
        .filter(|(prefix, entry)| old.get(prefix) != Some(entry))
        .map(|(&prefix, &entry)| (prefix, entry))
        .collect();
    let removals = old
        .keys()
        .filter(|prefix| !next.contains_key(prefix))
        .copied()
        .collect();
    (upserts, removals)
}

trait CidrWriter {
    fn put(&mut self, prefix: CidrPrefix, entry: CidrEntry) -> Result<()>;
    /// Removing an already absent key is safe during rollback.
    fn delete(&mut self, prefix: CidrPrefix) -> Result<()>;
}
impl<T: BorrowMut<MapData>> CidrWriter for LpmTrie<T, u32, CidrEntry> {
    fn put(&mut self, prefix: CidrPrefix, entry: CidrEntry) -> Result<()> {
        self.insert(&Key::new(prefix.prefix_len, prefix.address), entry, 0)
            .context("insert CIDR")
    }
    fn delete(&mut self, prefix: CidrPrefix) -> Result<()> {
        match self.remove(&Key::new(prefix.prefix_len, prefix.address)) {
            Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}
fn apply_cidr_update(
    map: &mut impl CidrWriter,
    old: &BTreeMap<CidrPrefix, CidrEntry>,
    next: &BTreeMap<CidrPrefix, CidrEntry>,
) -> Result<()> {
    let (upserts, removals) = cidr_diff(old, next);
    let apply = (|| -> Result<()> {
        for (prefix, entry) in upserts {
            map.put(prefix, entry)?;
        }
        for prefix in removals {
            map.delete(prefix)?;
        }
        Ok(())
    })();
    if let Err(error) = apply {
        let mut rollback_error = None;
        for (&prefix, &entry) in old {
            if let Err(e) = map.put(prefix, entry) {
                rollback_error = Some(e);
            }
        }
        for &prefix in next.keys().filter(|prefix| !old.contains_key(prefix)) {
            if let Err(e) = map.delete(prefix) {
                rollback_error = Some(e);
            }
        }
        return Err(match rollback_error {
            Some(e) => error.context(format!("CIDR rollback also failed: {e}")),
            None => error,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xgateway_common::ipv4_key;
    #[test]
    fn cidr_diff_keeps_unchanged_prefixes_and_orders_upserts_before_removals() {
        let a = CidrPrefix {
            prefix_len: 8,
            address: ipv4_key([10, 0, 0, 0]),
        };
        let b = CidrPrefix {
            prefix_len: 24,
            address: ipv4_key([192, 0, 2, 0]),
        };
        let c = CidrPrefix {
            prefix_len: 16,
            address: ipv4_key([172, 16, 0, 0]),
        };
        let entry = CidrEntry {
            target: DIRECT,
            rule_id: 1,
            generation: 1,
        };
        let changed = CidrEntry {
            target: 2,
            rule_id: 2,
            generation: 2,
        };
        let old = BTreeMap::from([(a, entry), (b, entry)]);
        let next = BTreeMap::from([(a, changed), (c, entry)]);
        let (upserts, removals) = cidr_diff(&old, &next);
        assert_eq!(upserts.len(), 2);
        assert_eq!(removals, [b]);
        assert!(upserts.contains(&(a, changed)));
        assert!(upserts.contains(&(c, entry)));
    }
    #[test]
    fn validate_abi_keys_and_marks() {
        let config = Config {
            dns_port: 53,
            fwmark: 1,
            ..Config::default()
        };
        validate_config(&config).unwrap();
        assert!(
            validate_config(&Config {
                fwmark: group_socket_mark(2),
                ..config
            })
            .is_err()
        );
        let invalid = CidrPrefix {
            prefix_len: 8,
            address: ipv4_key([10, 1, 0, 0]),
        };
        assert!(validate_cidrs(&[(invalid, CidrEntry::default())]).is_err());
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Op {
        Put(CidrPrefix),
        Delete(CidrPrefix),
    }
    struct MockCidr {
        entries: BTreeMap<CidrPrefix, CidrEntry>,
        operations: Vec<Op>,
        fail_at: Option<usize>,
    }
    impl MockCidr {
        fn fail(&mut self, operation: Op) -> Result<()> {
            self.operations.push(operation);
            if self.fail_at == Some(self.operations.len()) {
                anyhow::bail!("injected syscall failure");
            }
            Ok(())
        }
    }
    impl CidrWriter for MockCidr {
        fn put(&mut self, prefix: CidrPrefix, entry: CidrEntry) -> Result<()> {
            self.fail(Op::Put(prefix))?;
            self.entries.insert(prefix, entry);
            Ok(())
        }
        fn delete(&mut self, prefix: CidrPrefix) -> Result<()> {
            self.fail(Op::Delete(prefix))?;
            self.entries.remove(&prefix);
            Ok(())
        }
    }
    #[test]
    fn map_delta_updates_are_ordered_and_failures_restore_previous_policy() {
        let broad = CidrPrefix {
            prefix_len: 8,
            address: ipv4_key([10, 0, 0, 0]),
        };
        let narrow = CidrPrefix {
            prefix_len: 16,
            address: ipv4_key([10, 20, 0, 0]),
        };
        let extra = CidrPrefix {
            prefix_len: 16,
            address: ipv4_key([172, 16, 0, 0]),
        };
        let entry = CidrEntry {
            target: DIRECT,
            rule_id: 1,
            generation: 1,
        };
        let old = BTreeMap::from([(narrow, entry)]);
        let next = BTreeMap::from([(broad, entry), (extra, entry)]);
        let mut successful = MockCidr {
            entries: old.clone(),
            operations: Vec::new(),
            fail_at: None,
        };
        apply_cidr_update(&mut successful, &old, &next).unwrap();
        assert_eq!(successful.entries, next);
        assert_eq!(
            successful.operations,
            [Op::Put(broad), Op::Put(extra), Op::Delete(narrow)]
        );
        for fail_at in 1..=3 {
            let mut failing = MockCidr {
                entries: old.clone(),
                operations: Vec::new(),
                fail_at: Some(fail_at),
            };
            assert!(apply_cidr_update(&mut failing, &old, &next).is_err());
            assert_eq!(failing.entries, old, "rollback after operation {fail_at}");
        }
    }

    #[test]
    fn dynamic_map_samples_are_deduplicated_and_bounded() {
        let sample = bounded_sample(
            [(1u32, 2u32), (1, 3), (2, 4)]
                .into_iter()
                .map(Ok::<_, aya::maps::MapError>),
            10,
            |_| true,
        )
        .unwrap();
        assert!(sample.complete);
        assert_eq!(sample.items, [(1, 2), (2, 4)]);
        let restarted = std::iter::repeat_with(|| Ok::<_, aya::maps::MapError>((1u32, 2u32)));
        let sample = bounded_sample(restarted, 10, |_| true).unwrap();
        assert!(!sample.complete);
        assert_eq!(sample.items, [(1, 2)]);
        assert!(sample.scanned <= 50_000);
        let sample = bounded_sample(
            [(1u32, 2u32)].into_iter().map(Ok::<_, aya::maps::MapError>),
            0,
            |_| true,
        )
        .unwrap();
        assert!(!sample.complete && sample.items.is_empty());
    }

    /// Run explicitly on the Debian gateway with CAP_BPF/CAP_NET_ADMIN:
    /// XGATEWAY_EBPF_OBJECT=target/bpfel-unknown-none/release/xgateway-ebpf \
    /// cargo test -p xgateway bpf_kernel_verifier -- --ignored
    #[test]
    #[ignore = "requires Linux >=6.6 and CAP_BPF/CAP_NET_ADMIN"]
    fn bpf_kernel_verifier() {
        let object = std::env::var("XGATEWAY_EBPF_OBJECT")
            .expect("set XGATEWAY_EBPF_OBJECT to the compiled object");
        let mut bpf = Bpf::load(object).expect("create real BPF maps");
        bpf.set_config(Config {
            dns_port: 53,
            fwmark: 1,
            generation: 1,
            ..Config::default()
        })
        .unwrap();
        bpf.set_group_port(0, 7890).unwrap();
        bpf.attach("lo")
            .expect("kernel verifier accepts classifier and pinned protection hook");
        use xgateway_common::{GUARD_CAPACITY, GUARD_CLOSED, ipv4_key};
        let target = FlowKey {
            saddr: ipv4_key([203, 0, 113, 9]),
            daddr: ipv4_key([203, 0, 113, 10]),
            sport: 49000,
            dport: 49000,
            proto: 6,
            _pad: [0; 3],
        };
        let mut flow = FlowEntry::new(2, 11, 3, 1);
        flow.cookie = 123;
        HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
            .unwrap()
            .insert(target, flow, 0)
            .unwrap();
        let bucket = xgateway_common::flow_lock_index(target);
        Array::<_, u64>::try_from(bpf.ebpf.map_mut("FLOW_LOCK").unwrap())
            .unwrap()
            .set(bucket, 1, 0)
            .unwrap();
        let busy = bpf.reserve_tcp_guard(target, 123).unwrap_err();
        assert!(busy.to_string().contains("control busy"));
        assert_eq!(bpf.flow_identity(target).unwrap().unwrap().cookie, 123);
        assert!(bpf.tcp_guards().unwrap().is_empty());
        let mut target_packet = [0u8; 54];
        target_packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        target_packet[14] = 0x45;
        target_packet[16..18].copy_from_slice(&40u16.to_be_bytes());
        target_packet[23] = 6;
        target_packet[26..30].copy_from_slice(&target.saddr.to_ne_bytes());
        target_packet[30..34].copy_from_slice(&target.daddr.to_ne_bytes());
        target_packet[34..36].copy_from_slice(&target.sport.to_be_bytes());
        target_packet[36..38].copy_from_slice(&target.dport.to_be_bytes());
        target_packet[46] = 0x50;
        target_packet[47] = 0x02;
        let classifier: &SchedClassifier = bpf
            .ebpf
            .program("xgateway_ingress")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            program_test_run(classifier.fd().unwrap().as_fd().as_raw_fd(), &target_packet).unwrap(),
            2,
            "packet contention drops without publishing a stale decision"
        );
        assert_eq!(bpf.flow_identity(target).unwrap().unwrap().cookie, 123);
        Array::<_, u64>::try_from(bpf.ebpf.map_mut("FLOW_LOCK").unwrap())
            .unwrap()
            .set(bucket, 0, 0)
            .unwrap();
        // Exhaust the rule/generation counter capacity, then execute one real
        // classifier packet. Global unassigned counters remain exact and L3.
        {
            let mut stats =
                PerCpuHashMap::<_, StatsKey, Stats>::try_from(bpf.ebpf.map_mut("STATS").unwrap())
                    .unwrap();
            let zero = aya::maps::PerCpuValues::try_from(vec![
                Stats::default();
                aya::util::nr_cpus().unwrap()
            ])
            .unwrap();
            for rule_id in 0..8192 {
                stats
                    .insert(
                        StatsKey {
                            generation: 999,
                            rule_id,
                            target: DIRECT,
                        },
                        aya::maps::PerCpuValues::try_from(zero.to_vec()).unwrap(),
                        0,
                    )
                    .unwrap();
            }
        }
        let mut packet = [0u8; 54];
        packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        packet[14] = 0x45;
        packet[16..18].copy_from_slice(&40u16.to_be_bytes());
        packet[22] = 64;
        packet[23] = 6;
        packet[26..30].copy_from_slice(&[203, 0, 113, 20]);
        packet[30..34].copy_from_slice(&[203, 0, 113, 21]);
        packet[34..36].copy_from_slice(&49999u16.to_be_bytes());
        packet[36..38].copy_from_slice(&4433u16.to_be_bytes());
        packet[46] = 0x50;
        packet[47] = 2;
        let fd = bpf
            .ebpf
            .program("xgateway_ingress")
            .unwrap()
            .fd()
            .unwrap()
            .as_fd()
            .as_raw_fd();
        program_test_run(fd, &packet).unwrap();
        let lost = bpf.stats_lost().unwrap();
        assert_eq!(
            (lost.packets, lost.bytes, lost.flows_created),
            (1, 40, 1),
            "counter overflow accounts 40 IPv4 bytes, not 54 Ethernet bytes"
        );
        // Ordinary and persistent protection can each be detached externally.
        // Repair must preserve decisions/maps and report actual capability.
        let map_ids: Vec<_> = bpf
            .host_metadata()
            .unwrap()
            .maps
            .into_iter()
            .map(|map| (map.name, map.id))
            .collect();
        bpf.detach();
        assert!(!bpf.tcp_termination_supported());
        bpf.reconcile_attachment("lo").unwrap();
        assert_eq!(bpf.flow_identity(target).unwrap().unwrap().cookie, 123);
        #[repr(C)]
        struct DetachAttr {
            link_fd: u32,
            _pad: u32,
        }
        let mut detached = DetachAttr {
            link_fd: bpf.guard_link.as_ref().unwrap().fd().unwrap().as_raw_fd() as u32,
            _pad: 0,
        };
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    34u32,
                    &mut detached as *mut DetachAttr,
                    std::mem::size_of::<DetachAttr>(),
                )
            },
            0,
            "detach real TCX guardian: {}",
            std::io::Error::last_os_error()
        );
        assert!(
            !bpf.tcp_termination_supported(),
            "detached pinned guardian disables capability"
        );
        assert!(
            !bpf.host_metadata().unwrap().protection_attached,
            "known detached guardian is observable, not unknown/error"
        );
        bpf.reconcile_attachment("lo").unwrap();
        assert!(bpf.tcp_termination_supported());
        assert_eq!(
            bpf.flow_identity(target).unwrap().unwrap().cookie,
            123,
            "reconcile never clears FLOW"
        );
        assert_eq!(
            bpf.host_metadata()
                .unwrap()
                .maps
                .into_iter()
                .map(|map| (map.name, map.id))
                .collect::<Vec<_>>(),
            map_ids,
            "repair never replaces maps"
        );
        // A FLOW-only orphan must roll back safely even without registry metadata
        // and even if its cache entry disappears while reservation is pending.
        assert!(bpf.reserve_tcp_guard_new(target, 123).unwrap());
        HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
            .unwrap()
            .remove(&target)
            .unwrap();
        assert!(bpf.cancel_tcp_guard(target, 123).unwrap());
        assert_eq!(bpf.flow_identity(target).unwrap().unwrap().cookie, 123);
        bpf.reclaim_guards().unwrap();
        bpf.reserve_tcp_guard(target, 123).unwrap();
        bpf.close_tcp_guard(target, 123).unwrap();
        let mut poison = FlowEntry::new(DIRECT, xgateway_common::RECOVERED_RULE, 0, 1);
        poison.cookie = 456;
        HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
            .unwrap()
            .insert(target, poison, 0)
            .unwrap();
        bpf.set_config(Config {
            default_target: REJECT,
            default_rule_id: 44,
            generation: 22,
            dns_port: 53,
            fwmark: 1,
            ..Config::default()
        })
        .unwrap();
        let classifier: &SchedClassifier = bpf
            .ebpf
            .program("xgateway_ingress")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            program_test_run(classifier.fd().unwrap().as_fd().as_raw_fd(), &target_packet).unwrap(),
            2,
            "CLOSED fresh SYN must classify current REJECT, ignoring a stale DIRECT cache"
        );
        let classified = bpf.flow_identity(target).unwrap().unwrap();
        assert_eq!(
            (classified.target, classified.rule_id, classified.generation),
            (REJECT, 44, 22)
        );
        assert_ne!(classified.cookie, poison.cookie);
        assert_eq!(
            bpf.tcp_guards().unwrap()[0].1.state(),
            GUARD_CLOSED,
            "a rejected new SYN cannot release protection"
        );
        assert_eq!(
            Array::<_, u64>::try_from(bpf.ebpf.map("FLOW_LOCK").unwrap())
                .unwrap()
                .get(&bucket, 0)
                .unwrap(),
            0,
            "all classifier return paths release the tuple bucket"
        );
        HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
            .unwrap()
            .remove(&target)
            .unwrap();
        HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
            .unwrap()
            .insert(target, flow, 0)
            .unwrap();
        bpf.set_config(Config {
            dns_port: 53,
            fwmark: 1,
            generation: 1,
            ..Config::default()
        })
        .unwrap();
        let old_owner = bpf.owner;
        {
            let mut map =
                HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
                    .unwrap();
            for index in 0..GUARD_CAPACITY {
                let key = FlowKey {
                    saddr: ipv4_key([198, 18, (index >> 8) as u8, index as u8]),
                    ..target
                };
                map.insert(key, TcpGuard::new(1, GUARD_CLOSED, old_owner), 0)
                    .unwrap();
            }
        }
        let error = bpf.reserve_tcp_guard(target, 123).unwrap_err();
        assert!(error.to_string().contains("capacity exhausted"));
        assert_eq!(
            bpf.flow_identity(target).unwrap().unwrap().cookie,
            123,
            "capacity rejection has no cancellation effects"
        );
        {
            let mut map =
                HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
                    .unwrap();
            map.remove(&FlowKey {
                saddr: ipv4_key([198, 18, 0, 0]),
                ..target
            })
            .unwrap();
        }
        bpf.reserve_tcp_guard(target, 123).unwrap();
        assert_eq!(
            bpf.tcp_guards()
                .unwrap()
                .into_iter()
                .find(|(key, _)| *key == target)
                .unwrap()
                .1
                .state(),
            GUARD_TERMINATING
        );
        drop(bpf); // process death removes classification, preserving protection.
        let mut recovered = Bpf::load(std::env::var("XGATEWAY_EBPF_OBJECT").unwrap()).unwrap();
        let guard = recovered
            .tcp_guards()
            .unwrap()
            .into_iter()
            .find(|(key, _)| *key == target)
            .unwrap()
            .1;
        assert_eq!(
            guard.state(),
            GUARD_CLOSED,
            "dead owner TERMINATING safely recovers as CLOSED: old owner={old_owner}, new owner={}, guard={guard:?}",
            recovered.owner
        );
        assert_eq!(guard.owner, old_owner);
        assert_ne!(recovered.owner, old_owner, "protection owner never reused");
        assert!(
            recovered.close_tcp_guard(target, 123).is_err(),
            "new owner cannot pretend to finish old owner's operation"
        );
        let keys: Vec<_> = recovered
            .tcp_guards()
            .unwrap()
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        let mut map =
            HashMap::<_, FlowKey, TcpGuard>::try_from(recovered.ebpf.map_mut("TCP_GUARD").unwrap())
                .unwrap();
        for key in keys {
            map.remove(&key).unwrap();
        }
        // Concurrent key deletion/recreation cannot send a hash batch cursor
        // back to its first key. Reading remains bounded while writers churn.
        let data = map_data(recovered.ebpf.map("FLOW").unwrap()).unwrap();
        let cloned = MapData::from_fd(data.fd().as_fd().try_clone_to_owned().unwrap()).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writing = stop.clone();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let ready = barrier.clone();
        let thread = std::thread::spawn(move || {
            let mut map =
                HashMap::<_, FlowKey, FlowEntry>::try_from(aya::maps::Map::LruHashMap(cloned))
                    .unwrap();
            for index in 0..16_384 {
                let key = FlowKey {
                    sport: index,
                    ..target
                };
                let mut flow = FlowEntry::new(DIRECT, 1, 1, 1);
                flow.cookie = u64::from(index) + 1;
                map.insert(key, flow, 0).unwrap();
            }
            ready.wait();
            let mut ordinal = 0u64;
            while !writing.load(std::sync::atomic::Ordering::Relaxed) {
                ordinal += 1;
                let key = FlowKey {
                    sport: (ordinal % 4096) as u16,
                    ..target
                };
                let mut flow = FlowEntry::new(DIRECT, 1, 1, 1);
                flow.cookie = ordinal;
                map.insert(key, flow, 0).unwrap();
                let _ = map.remove(&key);
            }
        });
        barrier.wait();
        let begin = Instant::now();
        let scan = recovered.bounded_flows(10_000).unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        thread.join().unwrap();
        assert!(begin.elapsed() < Duration::from_secs(2));
        assert!(scan.scanned <= 50_000 && scan.items.len() <= 10_000);
    }

    /// Run after the eBPF build, without root or any kernel BPF capabilities:
    /// XGATEWAY_EBPF_OBJECT=target/bpfel-unknown-none/release/xgateway-ebpf \
    /// cargo test -p xgateway bpf_object_schema -- --ignored
    #[test]
    #[ignore = "requires the separately built eBPF ELF object, no privileges"]
    fn bpf_object_schema() {
        use aya_obj::{Object, ProgramSection, maps::PinningType};
        let path = std::env::var("XGATEWAY_EBPF_OBJECT")
            .expect("set XGATEWAY_EBPF_OBJECT to the compiled object");
        let bytes = std::fs::read(path).expect("read compiled eBPF object");
        assert_eq!(&bytes[..4], b"\x7fELF");
        assert_eq!(
            u16::from_le_bytes([bytes[18], bytes[19]]),
            247,
            "ELF machine must be eBPF"
        );
        let object = Object::parse(&bytes).expect("Aya must parse actual BPF ELF");
        assert_eq!(object.license.to_bytes(), b"GPL");
        let schema = [
            ("FLOW", 9, 16, 24, 262_144, 0),
            ("DNS_IP", 9, 4, 16, 65_536, 0),
            ("CIDR", 11, 8, 8, 131_072, 1),
            ("GROUP_PORT", 2, 4, 2, 64, 0),
            ("LOCAL_TCP", 1, 8, 4, 4096, 1),
            ("CONFIG", 2, 4, 24, 1, 0),
            ("FLOW_LOCK", 2, 4, 8, xgateway_common::FLOW_LOCK_BUCKETS, 0),
            ("STATS", 5, 8, 24, 8_192, 0),
            ("STATS_LOST", 6, 4, 24, 1, 0),
            ("TCP_GUARD", 1, 16, 32, 65_536, 1),
            ("GUARD_META", 2, 4, 16, 1, 0),
            ("CONTROL", 2, 4, 48, 1, 0),
            ("OWNER", 2, 4, 8, 1, 0),
            ("SESSION_META", 1, 16, 24, 262_144, 1),
        ];
        assert_eq!(object.maps.len(), schema.len());
        for (name, kind, key, value, capacity, flags) in schema {
            let map = object
                .maps
                .get(name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(
                (
                    map.map_type(),
                    map.key_size(),
                    map.value_size(),
                    map.max_entries(),
                    map.map_flags()
                ),
                (kind, key, value, capacity, flags),
                "map schema {name}"
            );
            assert_eq!(
                map.pinning(),
                if name == "TCP_GUARD" || name == "GUARD_META" {
                    PinningType::ByName
                } else {
                    PinningType::None
                },
                "map pinning {name}"
            );
        }
        assert_eq!(object.programs.len(), 3);
        let program = object
            .programs
            .get("xgateway_ingress")
            .expect("tc ingress program symbol");
        assert!(matches!(program.section, ProgramSection::SchedClassifier));
        let instructions = &object
            .functions
            .get(&program.function_key())
            .unwrap()
            .instructions;
        assert!(!instructions.is_empty());
        let helpers: std::collections::BTreeSet<_> = object
            .functions
            .values()
            .flat_map(|function| &function.instructions)
            .filter(|insn| insn.code == 0x85 && insn.src_reg() == 0)
            .map(|insn| insn.imm)
            .collect();
        assert!(
            object
                .functions
                .values()
                .flat_map(|function| &function.instructions)
                .any(|insn| insn.code == 0xdb && insn.imm == 0xf1),
            "kernel conditional invalidation and allocation must contain atomic CMPXCHG"
        );
        for (helper, name) in [
            (1, "map_lookup"),
            (2, "map_update"),
            (3, "map_delete"),
            (5, "ktime_get_ns"),
            (26, "skb_load_bytes"),
            (69, "fib_lookup"),
            (84, "sk_lookup_tcp"),
            (85, "sk_lookup_udp"),
            (86, "sk_release"),
            (95, "sk_fullsock"),
            (99, "skc_lookup_tcp"),
            (124, "sk_assign"),
        ] {
            assert!(
                helpers.contains(&helper),
                "compiled program must call {name}"
            );
        }
    }
}
