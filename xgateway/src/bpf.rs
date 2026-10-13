//! Aya map control and unpinned TCX link lifetime. `attach` is deliberately a
//! separate final startup step, after routes and transparent listeners exist.
use anyhow::{Context, Result, anyhow, ensure};
use aya::{
    Ebpf,
    maps::{
        Array, HashMap, MapData, PerCpuHashMap,
        lpm_trie::{Key, LpmTrie},
    },
    programs::{
        SchedClassifier, TcAttachType,
        links::LinkOrder,
        tc::{SchedClassifierLink, TcAttachOptions},
    },
};
use std::{borrow::BorrowMut, collections::BTreeMap, path::Path};
use xgateway_common::{
    CidrEntry, CidrPrefix, Config, DIRECT, DnsEntry, FlowEntry, FlowKey, MAX_GROUPS, REJECT, Stats,
    StatsKey, group_socket_mark, group_target, target_group,
};

pub struct Bpf {
    // Rust drops fields in declaration order; remove the link before map fds.
    link: Option<SchedClassifierLink>,
    ebpf: Ebpf,
    cidr: BTreeMap<CidrPrefix, CidrEntry>,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cleanup {
    pub dns: usize,
    pub flows: usize,
}

impl Bpf {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let ebpf = Ebpf::load_file(path.as_ref())
            .with_context(|| format!("load eBPF object {}", path.as_ref().display()))?;
        for name in ["CONFIG", "GROUP_PORT", "CIDR", "DNS_IP", "FLOW", "STATS"] {
            ensure!(ebpf.map(name).is_some(), "missing eBPF map {name}");
        }
        Ok(Self {
            link: None,
            ebpf,
            cidr: BTreeMap::new(),
        })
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
        .context("write GROUP_PORT")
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

    pub fn upsert_dns(&mut self, ip: u32, mut entry: DnsEntry) -> Result<()> {
        ensure!(
            valid_target(entry.target),
            "invalid DNS target {}",
            entry.target
        );
        entry._pad = 0;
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
        }
        let mut map = HashMap::<_, u32, DnsEntry>::try_from(
            self.ebpf.map_mut("DNS_IP").context("DNS_IP map missing")?,
        )?;
        for (ip, entry) in entries {
            let mut entry = *entry;
            entry._pad = 0;
            map.insert(*ip, entry, 0).context("reclassify DNS_IP")?;
        }
        Ok(())
    }

    pub fn flows(&self) -> Result<Vec<(FlowKey, FlowEntry)>> {
        let map = HashMap::<_, FlowKey, FlowEntry>::try_from(
            self.ebpf.map("FLOW").context("FLOW map missing")?,
        )?;
        map.iter().map(|entry| entry.map_err(Into::into)).collect()
    }

    pub fn group_has_flows(&self, target: u16) -> Result<bool> {
        let map = HashMap::<_, FlowKey, FlowEntry>::try_from(
            self.ebpf.map("FLOW").context("FLOW map missing")?,
        )?;
        for entry in map.iter() {
            if entry?.1.target == target {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Forced drain expiry invalidates old flow targets before a group ID can be
    /// reused. Call while the old group listeners and port are still present.
    pub fn remove_target_flows(&mut self, target: u16) -> Result<usize> {
        let mut map = HashMap::<_, FlowKey, FlowEntry>::try_from(
            self.ebpf.map_mut("FLOW").context("FLOW map missing")?,
        )?;
        let keys: Vec<_> = map
            .iter()
            .filter_map(|entry| match entry {
                Ok((key, value)) if value.target == target => Some(Ok(key)),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            })
            .collect::<Result<_, _>>()?;
        let mut removed = 0;
        for key in keys {
            if map.get(&key, 0).is_ok_and(|value| value.target == target) {
                match map.remove(&key) {
                    Ok(()) => removed += 1,
                    Err(aya::maps::MapError::KeyNotFound) => (),
                    Err(e) => return Err(e.into()),
                }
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
        {
            let mut map = HashMap::<_, FlowKey, FlowEntry>::try_from(
                self.ebpf.map_mut("FLOW").context("FLOW map missing")?,
            )?;
            let expired: Vec<_> = map
                .iter()
                .filter_map(|entry| match entry {
                    Ok((key, value))
                        if value.expired(key.proto, now_ns, tcp_idle_ns, udp_idle_ns) =>
                    {
                        Some(Ok((key, value)))
                    }
                    Ok(_) => None,
                    Err(e) => Some(Err(e)),
                })
                .collect::<Result<_, _>>()?;
            for (key, old) in expired {
                if map.get(&key, 0).is_ok_and(|current| current == old) {
                    match map.remove(&key) {
                        Ok(()) => result.flows += 1,
                        Err(aya::maps::MapError::KeyNotFound) => (),
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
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
                }
                Ok((key, total))
            })
            .collect()
    }

    pub fn attach(&mut self, interface: &str) -> Result<()> {
        ensure!(self.link.is_none(), "tcx already attached");
        let program: &mut SchedClassifier = self
            .ebpf
            .program_mut("xgateway_ingress")
            .context("missing xgateway_ingress program")?
            .try_into()?;
        program.load().context("load tc program into verifier")?;
        // Explicit TCX: never silently use a legacy clsact attachment whose
        // lifetime would outlive this process. TCX requires Linux >= 6.6.
        let id = program
            .attach_with_options(
                interface,
                TcAttachType::Ingress,
                TcAttachOptions::TcxOrder(LinkOrder::first()),
            )
            .with_context(|| format!("attach tcx to {interface}"))?;
        self.link = Some(program.take_link(id)?);
        Ok(())
    }

    pub fn detach(&mut self) {
        self.link.take();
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
        };
        let changed = CidrEntry {
            target: 2,
            rule_id: 2,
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
        let program: &mut SchedClassifier = bpf
            .ebpf
            .program_mut("xgateway_ingress")
            .unwrap()
            .try_into()
            .unwrap();
        program
            .load()
            .expect("kernel verifier must accept the actual tc program");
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
            ("FLOW", 9, 16, 16, 262_144, 0),
            ("DNS_IP", 9, 4, 16, 65_536, 0),
            ("CIDR", 11, 8, 4, 131_072, 1),
            ("GROUP_PORT", 2, 4, 2, 64, 0),
            ("CONFIG", 2, 4, 24, 1, 0),
            ("STATS", 5, 4, 16, 8_192, 0),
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
                PinningType::None,
                "map {name} must not be pinned"
            );
        }
        assert_eq!(object.programs.len(), 1);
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
        for (helper, name) in [
            (1, "map_lookup"),
            (2, "map_update"),
            (3, "map_delete"),
            (5, "ktime_get_ns"),
            (26, "skb_load_bytes"),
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
