//! Validated classifier policy and transactional CIDR replacement.
use super::Bpf;
use anyhow::{Context, Result, anyhow, ensure};
use aya::maps::{
    Array, HashMap, MapData,
    lpm_trie::{Key, LpmTrie},
};
use std::{borrow::BorrowMut, collections::BTreeMap, net::Ipv4Addr};
use xgateway_common::{
    CidrEntry, CidrPrefix, Config, DIRECT, LocalTcpKey, MAX_GROUPS, REJECT, group_socket_mark,
    group_target, target_group,
};

impl Bpf {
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
