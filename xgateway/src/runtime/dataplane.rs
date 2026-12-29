//! Kernel configuration translation and DNS map publication.

use super::*;

pub(super) struct MapSink {
    pub(super) bpf: Arc<Mutex<Bpf>>,
}
impl DnsMapSink for MapSink {
    fn upsert(&self, ip: Ipv4Addr, record: &DnsIpRecord) -> Result<()> {
        let remaining = record.expires_at.saturating_duration_since(Instant::now());
        let expiry = monotonic_ns()?.saturating_add(nanos(remaining));
        self.bpf
            .lock()
            .map_err(|_| anyhow!("BPF map lock poisoned"))?
            .upsert_dns(
                xgateway_common::ipv4_key(ip.octets()),
                xgateway_common::DnsEntry::new_at_generation(
                    record.target,
                    record.rule_id,
                    expiry,
                    record.generation,
                ),
            )
    }
}
pub fn monotonic_ns() -> Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // bpf_ktime_get_ns and CLOCK_MONOTONIC use the same boot-relative clock.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64))
}
pub(super) fn nanos(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}
pub(super) fn group_names(config: &Config) -> Vec<String> {
    let mut names: Vec<_> = config.groups.iter().map(|g| g.name.clone()).collect();
    if config.egress_bindings().next().is_some() {
        names.push(crate::config::DHCP_EGRESS_LISTENER.into());
    }
    names
}
pub(super) fn cidrs(
    rules: &Rules,
    generation: u32,
) -> Vec<(xgateway_common::CidrPrefix, xgateway_common::CidrEntry)> {
    rules
        .cidrs()
        .iter()
        .map(|(net, decision)| {
            (
                xgateway_common::CidrPrefix {
                    prefix_len: net.prefix_len() as u32,
                    address: xgateway_common::ipv4_key(net.network().octets()),
                },
                xgateway_common::CidrEntry {
                    target: decision.target,
                    rule_id: decision.rule_id,
                    generation,
                },
            )
        })
        .collect()
}
pub(super) fn bpf_configs(snapshot: &Snapshot) -> Vec<(String, xgateway_common::Config)> {
    let default = snapshot.rules.default_decision();
    snapshot
        .config
        .lans
        .iter()
        .map(|lan| {
            let mut flags = 0;
            if !lan.internal_routes.is_empty() {
                flags |= xgateway_common::INTERNAL_ROUTES_ENABLED;
            }
            if snapshot.config.return_scopes().next().is_some() {
                flags |= xgateway_common::RETURN_NETWORKS_ENABLED;
            }
            if snapshot.config.proxy.block_quic {
                flags |= xgateway_common::BLOCK_QUIC;
            }
            if lan
                .dhcp
                .iter()
                .flat_map(|config| &config.static_leases)
                .any(|lease| lease.egress.is_some())
            {
                flags |= xgateway_common::DHCP_EGRESS_ENABLED;
            }
            (
                lan.interface.clone(),
                xgateway_common::Config {
                    lan_addr: xgateway_common::ipv4_key(lan.address.addr().octets()),
                    dns_port: snapshot.config.dns.listen_port,
                    default_target: default.target,
                    flags,
                    generation: snapshot.generation,
                    fwmark: snapshot.config.routing.fwmark,
                    default_rule_id: default.rule_id,
                    _pad: 0,
                },
            )
        })
        .collect()
}
pub(super) fn lan_prefixes(config: &Config) -> Vec<xgateway_common::CidrPrefix> {
    config
        .lans
        .iter()
        .map(|lan| xgateway_common::CidrPrefix {
            prefix_len: u32::from(lan.address.prefix_len()),
            address: xgateway_common::ipv4_key(lan.address.network().octets()),
        })
        .collect()
}
pub(super) fn dns_snapshot(snapshot: &Snapshot) -> DnsSnapshot {
    DnsSnapshot {
        config: snapshot.config.dns.clone(),
        resolver: Arc::new(
            RulesResolver::new(snapshot.rules.clone(), snapshot.providers.clone())
                .with_proxy_routes(&snapshot.config),
        ),
    }
}
pub(super) fn state_dir(config: &Config) -> &Path {
    config.storage.path.parent().unwrap_or(Path::new("."))
}
