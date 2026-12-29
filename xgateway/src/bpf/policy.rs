//! Validated classifier policy and transactional CIDR replacement.
use super::{
    Bpf,
    attachment::{interface_index, validate_interface_instance, validate_interfaces},
};
use anyhow::{Context, Result, anyhow, ensure};
use aya::maps::{
    Array, HashMap, MapData,
    lpm_trie::{Key, LpmTrie},
};
use std::{
    borrow::BorrowMut,
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};
use xgateway_common::{
    CidrEntry, CidrPrefix, Config, DIRECT, LocalTcpKey, MAX_GROUPS, MAX_LANS, REJECT,
    group_socket_mark, group_target, target_group,
};

impl Bpf {
    pub(crate) fn install_dhcp_egress(
        &mut self,
        interface: &str,
        source: Ipv4Addr,
        target: u16,
    ) -> Result<()> {
        ensure!(
            self.links.is_empty(),
            "DHCP egress is installed before attachment"
        );
        ensure!(
            target_group(target).is_some(),
            "invalid DHCP egress listener"
        );
        let ifindex = self
            .lan_interfaces
            .get(interface)
            .context("DHCP egress LAN is missing")?;
        let key =
            xgateway_common::dhcp_egress_key(*ifindex, xgateway_common::ipv4_key(source.octets()));
        let mut map = HashMap::<_, u64, u16>::try_from(
            self.ebpf
                .map_mut("DHCP_EGRESS")
                .context("DHCP_EGRESS map missing")?,
        )?;
        map.insert(key, target, 1)
            .context("install DHCP egress binding")?;
        Ok(())
    }

    pub(crate) fn install_internal_route(
        &mut self,
        interface: &str,
        destination: ipnet::Ipv4Net,
    ) -> Result<()> {
        ensure!(
            self.links.is_empty(),
            "internal routes are installed before attachment"
        );
        let ifindex = self
            .lan_interfaces
            .get(interface)
            .context("internal-route LAN is missing")?;
        let address = xgateway_common::ipv4_key(destination.network().octets());
        let key = Key::new(
            32 + u32::from(destination.prefix_len()),
            xgateway_common::internal_route_key(*ifindex, address),
        );
        let mut map = LpmTrie::<_, [u8; 8], u32>::try_from(
            self.ebpf
                .map_mut("INTERNAL_ROUTES")
                .context("INTERNAL_ROUTES map missing")?,
        )?;
        map.insert(&key, 1, 0).context("install internal route")?;
        Ok(())
    }

    pub(crate) fn install_return_network(
        &mut self,
        interface: &str,
        network: ipnet::Ipv4Net,
    ) -> Result<()> {
        ensure!(
            self.links.is_empty(),
            "return networks are installed before attachment"
        );
        let ifindex = *self
            .lan_interfaces
            .get(interface)
            .context("return-network LAN is missing")?;
        let key = Key::new(
            u32::from(network.prefix_len()),
            xgateway_common::ipv4_key(network.network().octets()),
        );
        let mut map = LpmTrie::<_, u32, u32>::try_from(
            self.ebpf
                .map_mut("RETURN_NETWORKS")
                .context("RETURN_NETWORKS map missing")?,
        )?;
        map.insert(&key, ifindex, 0)
            .context("install return network")?;
        Ok(())
    }

    pub fn set_config(&mut self, mut config: Config) -> Result<()> {
        ensure!(
            self.attached_interfaces.len() <= 1,
            "use per-interface configuration for multiple LANs"
        );
        validate_config(&config)?;
        config._pad = 0;
        let mut next = self.lan_configs.clone();
        for entry in next.values_mut() {
            *entry = config;
        }
        next.insert(0, config);
        self.write_lan_configs(next)
    }

    pub fn set_lan_configs(&mut self, configs: &[(String, Config)]) -> Result<()> {
        let interfaces: Vec<_> = configs
            .iter()
            .map(|(interface, _)| interface.clone())
            .collect();
        validate_interfaces(&interfaces)?;
        let targets: BTreeSet<_> = interfaces.into_iter().collect();
        ensure!(
            self.attached_interfaces.is_empty() || self.attached_interfaces == targets,
            "LAN configuration topology changes require a daemon restart"
        );
        let mut next = BTreeMap::new();
        let mut indices = BTreeMap::new();
        for (interface, config) in configs {
            validate_config(config)?;
            let ifindex = interface_index(interface)?;
            ensure!(ifindex != 0, "LAN interface {interface} is unavailable");
            validate_interface_instance(self.lan_interfaces.get(interface).copied(), ifindex)?;
            let mut config = *config;
            config._pad = 0;
            ensure!(
                next.insert(ifindex, config).is_none(),
                "duplicate LAN interface index"
            );
            indices.insert(interface.clone(), ifindex);
        }
        self.write_lan_configs(next)?;
        self.lan_interfaces = indices;
        self.attached_interfaces = targets;
        Ok(())
    }

    fn write_lan_configs(&mut self, next: BTreeMap<u32, Config>) -> Result<()> {
        let mut map = HashMap::<_, u32, Config>::try_from(
            self.ebpf.map_mut("CONFIG").context("CONFIG map missing")?,
        )?;
        let mut added = BTreeSet::new();
        let apply = (|| -> Result<()> {
            for (&ifindex, &config) in &next {
                map.insert(ifindex, config, 0)
                    .context("write interface CONFIG")?;
                if !self.lan_configs.contains_key(&ifindex) {
                    added.insert(ifindex);
                }
            }
            for ifindex in self
                .lan_configs
                .keys()
                .filter(|ifindex| !next.contains_key(ifindex))
            {
                map.remove(ifindex)
                    .context("remove stale interface CONFIG")?;
            }
            Ok(())
        })();
        if let Err(error) = apply {
            let mut rollback_error = None;
            for (&ifindex, &config) in &self.lan_configs {
                if let Err(error) = map.insert(ifindex, config, 0) {
                    rollback_error = Some(error);
                }
            }
            for ifindex in added {
                if let Err(error) = map.remove(&ifindex) {
                    rollback_error = Some(error);
                }
            }
            return Err(match rollback_error {
                Some(rollback) => {
                    error.context(format!("interface CONFIG rollback also failed: {rollback}"))
                }
                None => error,
            });
        }
        self.lan_configs = next;
        Ok(())
    }

    pub(super) fn publish_interface_config(&mut self, interface: &str, ifindex: u32) -> Result<()> {
        if self.lan_interfaces.get(interface).copied() == Some(ifindex) {
            return Ok(());
        }
        let previous = self.lan_interfaces.get(interface).copied();
        let config = previous
            .and_then(|index| self.lan_configs.get(&index))
            .or_else(|| self.lan_configs.get(&0))
            .copied()
            .context("LAN interface CONFIG is missing")?;
        let mut next = self.lan_configs.clone();
        if let Some(index) = previous {
            next.remove(&index);
        }
        next.insert(ifindex, config);
        self.write_lan_configs(next)?;
        self.lan_interfaces.insert(interface.to_owned(), ifindex);
        Ok(())
    }

    pub fn set_lan_prefixes(&mut self, prefixes: &[CidrPrefix]) -> Result<()> {
        ensure!(
            !prefixes.is_empty() && prefixes.len() <= MAX_LANS as usize,
            "configure between 1 and {MAX_LANS} LAN prefixes"
        );
        let mut next = BTreeSet::new();
        let mut networks = Vec::new();
        for &prefix in prefixes {
            ensure!(
                prefix.prefix_len > 0 && prefix.prefix_len <= 32,
                "invalid LAN prefix length"
            );
            let network = ipnet::Ipv4Net::new(
                Ipv4Addr::from(prefix.address.to_ne_bytes()),
                prefix.prefix_len as u8,
            )?;
            ensure!(
                network.addr() == network.network(),
                "LAN prefix contains host bits"
            );
            for prior in &networks {
                let prior: &ipnet::Ipv4Net = prior;
                ensure!(
                    !prior.contains(&network.network()) && !network.contains(&prior.network()),
                    "LAN prefixes must not overlap"
                );
            }
            ensure!(next.insert(prefix), "duplicate LAN prefix");
            networks.push(network);
        }
        let mut map = LpmTrie::<_, u32, u32>::try_from(
            self.ebpf
                .map_mut("LAN_PREFIXES")
                .context("LAN_PREFIXES map missing")?,
        )?;
        let mut added = BTreeSet::new();
        let apply = (|| -> Result<()> {
            for prefix in &next {
                map.insert(&Key::new(prefix.prefix_len, prefix.address), 1, 0)
                    .context("write LAN prefix")?;
                if !self.lan_prefixes.contains(prefix) {
                    added.insert(*prefix);
                }
            }
            for prefix in self
                .lan_prefixes
                .iter()
                .filter(|prefix| !next.contains(prefix))
            {
                map.remove(&Key::new(prefix.prefix_len, prefix.address))
                    .context("remove stale LAN prefix")?;
            }
            Ok(())
        })();
        if let Err(error) = apply {
            let mut rollback_error = None;
            for prefix in &self.lan_prefixes {
                if let Err(error) = map.insert(&Key::new(prefix.prefix_len, prefix.address), 1, 0) {
                    rollback_error = Some(error);
                }
            }
            for prefix in added {
                if let Err(error) = map.remove(&Key::new(prefix.prefix_len, prefix.address)) {
                    rollback_error = Some(error);
                }
            }
            return Err(match rollback_error {
                Some(rollback) => {
                    error.context(format!("LAN prefix rollback also failed: {rollback}"))
                }
                None => error,
            });
        }
        self.lan_prefixes = next;
        Ok(())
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
}

pub(super) fn valid_target(target: u16) -> bool {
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
mod tests;
