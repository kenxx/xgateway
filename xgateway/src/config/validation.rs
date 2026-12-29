//! Validation by responsibility; no host networking is changed here.
use super::types::*;
use crate::dns::{DnsEndpoint, DnsProtocol, normalize_dns_host};
use anyhow::{Context, Result, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

pub fn valid_interface(value: &str) -> bool {
    !value.is_empty()
        && value.len() < 16
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

/// User-defined proxy identities must survive rule parsing, URI paths and traffic storage.
pub(crate) fn valid_proxy_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.trim() == value
        && !matches!(value, "." | ".." | "DIRECT" | "REJECT")
        && !value.contains(['/', '\\', ','])
        && !value.chars().any(char::is_control)
}

impl DnsConfig {
    pub(crate) fn validate_capacity(&self) -> Result<()> {
        if self.upstreams.len() > 1024
            || self
                .upstreams
                .iter()
                .map(|upstream| upstream.servers.len())
                .sum::<usize>()
                > 4096
        {
            bail!("DNS upstream observation capacity exceeded");
        }
        Ok(())
    }
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        if !(16..=65536).contains(&self.runtime.config_memory_limit_mib)
            || !(1..=4).contains(&self.runtime.preparation_concurrency)
            || self.runtime.retired_grace < std::time::Duration::from_secs(1)
            || self.runtime.retired_grace > std::time::Duration::from_secs(86400)
            || self.runtime.provider_retry_max < std::time::Duration::from_secs(5)
            || self.runtime.provider_retry_max > std::time::Duration::from_secs(86400)
        {
            bail!("invalid runtime configuration memory, concurrency, grace or retry limit");
        }

        self.validate_network()?;
        self.validate_nodes_and_groups()?;
        self.validate_services()?;
        self.validate_api()?;
        Ok(())
    }

    fn validate_network(&self) -> Result<()> {
        if self.lans.is_empty() || self.lans.len() > xgateway_common::MAX_LANS as usize {
            bail!("lans must contain 1..=32 LAN networks");
        }
        if !valid_interface(&self.wan.interface) {
            bail!("WAN interface must be a valid interface name");
        }
        if self.routing.fwmark == 0
            || self.routing.table == 0
            || matches!(self.routing.table, 253..=255)
        {
            bail!("routing mark/table must be nonzero and table must be dedicated (not 253..255)");
        }
        let mut names = BTreeSet::new();
        let mut interfaces = BTreeSet::new();
        for lan in &self.lans {
            if lan.name.is_empty()
                || lan.name.len() > 64
                || !lan
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                || matches!(lan.name.as_str(), "." | "..")
                || !names.insert(&lan.name)
            {
                bail!("each LAN requires a unique safe name of 1..=64 characters");
            }
            if !valid_interface(&lan.interface)
                || lan.interface == self.wan.interface
                || !interfaces.insert(&lan.interface)
            {
                bail!("LAN/WAN interfaces must be valid distinct interface names");
            }
            let subnet = lan.address;
            let gateway = subnet.addr();
            if gateway == subnet.network()
                || gateway == subnet.broadcast()
                || gateway.is_unspecified()
                || gateway.is_multicast()
            {
                bail!("LAN {} address must be a usable IPv4 host", lan.name);
            }
            if lan.internal_routes.len() > xgateway_common::MAX_INTERNAL_ROUTES_PER_LAN as usize {
                bail!("LAN {} has too many internal routes", lan.name);
            }
            let mut destinations = BTreeSet::new();
            for route in &lan.internal_routes {
                let dst = route.destination;
                if dst.prefix_len() == 0
                    || dst.addr() != dst.network()
                    || dst.network().is_multicast()
                    || dst.network().is_loopback()
                    || !destinations.insert(dst)
                    || self.lans.iter().any(|direct| {
                        direct.address.contains(&dst.network())
                            && dst.prefix_len() >= direct.address.prefix_len()
                    })
                {
                    bail!(
                        "LAN {} internal-route destination must be a unique canonical non-default CIDR outside directly connected LANs (an aggregate may contain them)",
                        lan.name
                    );
                }
                if !subnet.contains(&route.via)
                    || route.via == gateway
                    || route.via == subnet.network()
                    || route.via == subnet.broadcast()
                    || route.via.is_unspecified()
                    || route.via.is_multicast()
                    || route.via.is_loopback()
                {
                    bail!(
                        "LAN {} internal-route via must be a different usable host on that LAN",
                        lan.name
                    );
                }
                if lan
                    .dhcp
                    .as_ref()
                    .is_some_and(|dhcp| dhcp.range[0] <= route.via && route.via <= dhcp.range[1])
                {
                    bail!(
                        "LAN {} internal-route via must be outside its DHCP pool",
                        lan.name
                    );
                }
            }
            if lan.return_gateway.is_none() && !lan.return_networks.is_empty() {
                bail!("LAN {} return-networks requires return-gateway", lan.name);
            }
            if let Some(via) = lan.return_gateway {
                if !subnet.contains(&via)
                    || via == gateway
                    || via == subnet.network()
                    || via == subnet.broadcast()
                    || via.is_unspecified()
                    || via.is_loopback()
                    || via.is_multicast()
                    || lan.dhcp.as_ref().is_some_and(|dhcp| {
                        (dhcp.range[0] <= via && via <= dhcp.range[1])
                            || dhcp.static_leases.iter().any(|lease| lease.ip == via)
                    })
                {
                    bail!(
                        "LAN {} return-gateway must be a different usable host outside its DHCP allocations",
                        lan.name
                    );
                }
                if lan.effective_return_networks().len()
                    > xgateway_common::MAX_INTERNAL_ROUTES_PER_LAN as usize
                {
                    bail!("LAN {} has too many return-networks", lan.name);
                }
                for net in lan.effective_return_networks() {
                    if net.addr() != net.network()
                        || !DEFAULT_RETURN_NETWORKS.iter().any(|private| {
                            private.prefix_len() <= net.prefix_len()
                                && private.contains(&net.network())
                        })
                    {
                        bail!(
                            "LAN {} return-networks must be canonical RFC1918 CIDRs",
                            lan.name
                        );
                    }
                }
            }
            let Some(dhcp) = &lan.dhcp else {
                continue;
            };
            let usable = |ip: Ipv4Addr| {
                subnet.contains(&ip)
                    && ip != subnet.network()
                    && ip != subnet.broadcast()
                    && ip != gateway
            };
            if dhcp.range[0] > dhcp.range[1]
                || !usable(dhcp.range[0])
                || !usable(dhcp.range[1])
                || (dhcp.range[0] <= gateway && gateway <= dhcp.range[1])
            {
                bail!(
                    "LAN {} DHCP range must be usable LAN addresses excluding the gateway",
                    lan.name
                );
            }
            if dhcp.lease.as_secs() == 0 || dhcp.lease.as_secs() > u32::MAX as u64 {
                bail!("LAN {} DHCP lease must be 1..u32::MAX seconds", lan.name);
            }
            let mut macs = BTreeSet::new();
            let mut ips = BTreeSet::new();
            for reservation in &dhcp.static_leases {
                let mac = reservation.mac.to_ascii_lowercase();
                if mac.split(':').count() != 6
                    || !mac
                        .split(':')
                        .all(|value| value.len() == 2 && u8::from_str_radix(value, 16).is_ok())
                    || !macs.insert(mac)
                    || !ips.insert(reservation.ip)
                    || !usable(reservation.ip)
                {
                    bail!(
                        "LAN {} has invalid or duplicate DHCP static reservations",
                        lan.name
                    );
                }
            }
        }
        for (index, lan) in self.lans.iter().enumerate() {
            for other in &self.lans[index + 1..] {
                if lan.address.contains(&other.address.network())
                    || other.address.contains(&lan.address.network())
                {
                    bail!("LAN networks {:?} and {:?} overlap", lan.name, other.name);
                }
                if lan.interface == format!("{}-pending", other.interface)
                    || other.interface == format!("{}-pending", lan.interface)
                {
                    bail!("LAN interfaces collide with TCP protection staging paths");
                }
            }
        }
        let scopes: Vec<_> = self.return_scopes().collect();
        for (index, (lan, net)) in scopes.iter().enumerate() {
            for (other, prefix) in &scopes[index + 1..] {
                if net.contains(&prefix.network()) || prefix.contains(&net.network()) {
                    bail!(
                        "LAN {} and {} have overlapping return-networks; assign disjoint scopes",
                        lan.name,
                        other.name
                    );
                }
            }
        }
        if self.return_route_tables().next().is_some()
            && (RETURN_ROUTE_TABLE_BASE..RETURN_ROUTE_TABLE_BASE + xgateway_common::MAX_LANS)
                .contains(&self.routing.table)
        {
            bail!("routing.table conflicts with a return-route table");
        }
        if self
            .internal_route_tables()
            .any(|(_, table)| table == self.routing.table)
        {
            bail!("routing.table conflicts with an internal-route table");
        }
        if self.dns.listen_port == 0 || self.dns.upstreams.is_empty() {
            bail!("DNS requires a nonzero listen port and upstreams")
        }
        Ok(())
    }

    fn validate_nodes_and_groups(&self) -> Result<()> {
        let mut names = BTreeSet::new();
        for node in &self.nodes {
            if !valid_proxy_name(&node.name) || !names.insert(node.name.clone()) {
                bail!(
                    "node name must be unique, URI-safe and 1..=256 bytes, excluding DIRECT/REJECT"
                )
            }
            if node.node_type != "ss2022"
                || !matches!(
                    node.method.as_str(),
                    "2022-blake3-aes-128-gcm"
                        | "2022-blake3-aes-256-gcm"
                        | "2022-blake3-chacha20-poly1305"
                )
            {
                bail!("only Shadowsocks 2022 nodes are supported")
            }
            // Validate and retain the immutable parsed address/cipher/base key.
            node.prepared_server().context("invalid Shadowsocks node")?;
        }
        let mut bindings = 0;
        for (lan, lease, egress) in self.egress_bindings() {
            bindings += 1;
            if !names.contains(&egress.node) {
                bail!(
                    "LAN {} DHCP binding for {} requires a configured proxy node",
                    lan.name,
                    lease.ip
                );
            }
            if egress.dns.is_unspecified()
                || egress.dns.is_multicast()
                || egress.dns.is_broadcast()
                || self
                    .lans
                    .iter()
                    .any(|lan| lan.address.contains(&egress.dns))
            {
                bail!(
                    "LAN {} DHCP binding for {} requires a unicast DNS server outside the local LANs",
                    lan.name,
                    lease.ip
                );
            }
        }
        if bindings > xgateway_common::MAX_DHCP_EGRESS as usize {
            bail!("DHCP egress binding capacity exceeded");
        }
        if self.groups.len() + usize::from(bindings != 0) > xgateway_common::MAX_GROUPS as usize
            || u32::from(self.proxy.port_base) + 63 > u32::from(u16::MAX)
            || self.proxy.port_base == 0
        {
            bail!(
                "at most 64 proxy listeners including DHCP egress and a valid port-base are required"
            )
        }
        for group in &self.groups {
            if !valid_proxy_name(&group.name) || !names.insert(group.name.clone()) {
                bail!(
                    "group name must be unique, URI-safe and 1..=256 bytes, excluding DIRECT/REJECT"
                )
            }
        }
        if xgateway_common::socket_mark_target(self.routing.fwmark).is_some() {
            bail!("routing fwmark conflicts with proxy socket group marks")
        }
        if self.dns.listen_port == 67
            || self.dns.listen_port >= self.proxy.port_base
                && u32::from(self.dns.listen_port) < u32::from(self.proxy.port_base) + 64
        {
            bail!("DNS listen port conflicts with DHCP or a proxy group port")
        }
        if self.proxy.port_base <= 67 && u32::from(self.proxy.port_base) + 63 >= 67 {
            bail!("proxy listener range conflicts with DHCP UDP port 67")
        }
        let by_name: BTreeMap<_, _> = self.groups.iter().map(|g| (g.name.as_str(), g)).collect();
        fn visit<'a>(
            name: &'a str,
            by_name: &BTreeMap<&'a str, &'a GroupConfig>,
            path: &mut BTreeSet<&'a str>,
            done: &mut BTreeSet<&'a str>,
        ) -> Result<()> {
            if done.contains(name) {
                return Ok(());
            }
            if !path.insert(name) {
                bail!("proxy group cycle at {name}")
            }
            if let Some(group) = by_name.get(name) {
                for member in group.kind.members() {
                    if by_name.contains_key(member.as_str()) {
                        visit(member, by_name, path, done)?
                    }
                }
            }
            path.remove(name);
            done.insert(name);
            Ok(())
        }
        for group in &self.groups {
            if group.kind.members().is_empty() {
                bail!("group {} has no members", group.name)
            }
            let mut members = BTreeSet::new();
            for m in group.kind.members() {
                if (!matches!(m.as_str(), "DIRECT" | "REJECT") && !names.contains(m))
                    || !members.insert(m)
                {
                    bail!("group {} has unknown or duplicate member {m}", group.name)
                }
            }
            match &group.kind {
                GroupKind::Select { default, members } => {
                    if !members.contains(default) {
                        bail!("select default is not a member")
                    }
                }
                GroupKind::Auto { url, interval, .. }
                | GroupKind::Fallback { url, interval, .. }
                | GroupKind::Lb { url, interval, .. } => {
                    let u = reqwest::Url::parse(url).context("invalid health check URL")?;
                    if !matches!(u.scheme(), "http" | "https") || interval.is_zero() {
                        bail!("health check needs an HTTP(S) URL and positive interval")
                    }
                }
            }
            visit(
                &group.name,
                &by_name,
                &mut BTreeSet::new(),
                &mut BTreeSet::new(),
            )?;
        }
        Ok(())
    }

    fn validate_services(&self) -> Result<()> {
        self.dns.validate_capacity()?;
        let targets: BTreeSet<_> = self.groups.iter().map(|g| g.name.as_str()).collect();
        let groups: BTreeMap<_, _> = self
            .groups
            .iter()
            .map(|group| (group.name.as_str(), group))
            .collect();
        let valid_via = |via: &str| via == "DIRECT" || targets.contains(via);
        let mut upstreams = BTreeSet::new();
        for upstream in &self.dns.upstreams {
            if !upstreams.insert(upstream.name.as_str())
                || upstream.servers.is_empty()
                || !valid_via(&upstream.via)
            {
                bail!("invalid DNS upstream")
            }
            // A selectable or nested group can switch to DIRECT at runtime.
            // Require numeric bootstrap destinations before accepting such a
            // configuration, rather than falling back to the host resolver.
            upstream.validate_servers_with_direct(can_resolve_direct(&upstream.via, &groups))?;
        }
        if !upstreams.contains(self.dns.default_upstream.as_str())
            || self
                .dns
                .policy
                .values()
                .any(|v| !upstreams.contains(v.as_str()))
        {
            bail!("unknown DNS upstream in policy/default")
        }
        for (name, provider) in &self.rule_providers {
            if name.is_empty()
                || name.contains('/')
                || name.contains('\\')
                || name == "."
                || name == ".."
            {
                bail!("invalid provider name")
            }
            if provider.path.is_some() == provider.url.is_some()
                || !valid_via(&provider.via)
                || provider.interval.is_zero()
            {
                bail!("provider needs exactly one source and a valid via/interval")
            }
            if !matches!(
                provider.provider_type.as_str(),
                "geoip-dat" | "geosite-dat" | "mmdb" | "clash"
            ) {
                bail!("unsupported provider type")
            }
            if provider.provider_type == "clash"
                && !matches!(
                    provider.behavior.as_deref(),
                    Some("domain" | "ipcidr" | "classical")
                )
            {
                bail!("Clash providers require domain/ipcidr/classical behavior")
            }
            if let Some(url) = &provider.url {
                let url = reqwest::Url::parse(url)?;
                if !matches!(url.scheme(), "http" | "https") {
                    bail!("provider URL must use HTTP(S)")
                }
            }
        }
        if self.rules.is_empty() || !self.rules.last().is_some_and(|r| r.starts_with("MATCH,")) {
            bail!("rules must end with MATCH")
        }
        if self.flow.tcp_idle.is_zero()
            || self.flow.udp_idle.is_zero()
            || self.flow.group_drain_max.is_zero()
        {
            bail!("flow timeouts must be positive")
        }
        Ok(())
    }

    fn validate_api(&self) -> Result<()> {
        if let Some(api) = &self.api {
            if !api.unix_socket.is_absolute() || api.unix_socket.as_os_str().is_empty() {
                bail!("API Unix socket path must be absolute")
            }
            if let Some(directory) = &api.ui_directory
                && (!directory.is_absolute()
                    || directory
                        .components()
                        .any(|component| matches!(component, std::path::Component::ParentDir)))
            {
                bail!("API UI directory must be absolute without parent traversal")
            }
            if let Some(listen) = api.listen {
                if listen.port() == 0 || listen.ip().is_multicast() || listen.ip().is_broadcast() {
                    bail!("API requires a unicast IPv4 address and a nonzero port")
                }
                if !api.allow_lan
                    && (listen.ip().is_unspecified()
                        || self
                            .lans
                            .iter()
                            .any(|lan| lan.address.contains(listen.ip())))
                {
                    bail!("API LAN or wildcard listen requires allow-lan=true")
                }
                if listen.port() == self.dns.listen_port
                    || (listen.port() >= self.proxy.port_base
                        && u32::from(listen.port()) < u32::from(self.proxy.port_base) + 64)
                {
                    bail!("API listen port conflicts with DNS/proxy listeners")
                }
                if api.tokens.is_empty() {
                    bail!("TCP API requires at least one token")
                }
            }
            let mut token_names = BTreeSet::new();
            for token in &api.tokens {
                if token.name.is_empty()
                    || token.name.len() > 128
                    || !token
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    || !token_names.insert(&token.name)
                    || !token.token_file.is_absolute()
                {
                    bail!("API token needs a unique safe name and absolute token-file path")
                }
            }
        }
        Ok(())
    }
}

impl DnsUpstream {
    /// Validate all configured endpoints before publishing a DNS snapshot.
    pub fn validate_servers(&self) -> Result<()> {
        self.validate_servers_with_direct(self.via == "DIRECT")
    }

    fn validate_servers_with_direct(&self, may_use_direct: bool) -> Result<()> {
        if self.servers.is_empty() {
            bail!("DNS upstream {} has no servers", self.name);
        }
        let mut bootstrap_names = BTreeSet::new();
        for (host, addresses) in &self.bootstrap {
            let normalized = normalize_dns_host(host)
                .with_context(|| format!("invalid DNS bootstrap hostname in {}", self.name))?;
            if addresses.is_empty() || !bootstrap_names.insert(normalized) {
                bail!("DNS bootstrap entries need distinct hostnames and nonempty IP lists");
            }
        }
        for server in &self.servers {
            let endpoint = DnsEndpoint::parse(server)
                .with_context(|| format!("invalid DNS upstream server in {}", self.name))?;
            if endpoint.protocol == DnsProtocol::Udp
                && endpoint.socket_addr().is_none()
                && self.bootstrap_ips(&endpoint.host).is_none()
            {
                bail!(
                    "UDP DNS upstream {} needs bootstrap addresses for {}; UDP reply matching requires a fixed numeric destination",
                    self.name,
                    endpoint.host
                );
            }
            if may_use_direct
                && endpoint.socket_addr().is_none()
                && self.bootstrap_ips(&endpoint.host).is_none()
            {
                bail!(
                    "DNS upstream {} can use DIRECT and needs bootstrap addresses for {}",
                    self.name,
                    endpoint.host
                );
            }
        }
        Ok(())
    }

    pub fn bootstrap_ips(&self, host: &str) -> Option<&[std::net::IpAddr]> {
        let normalized = normalize_dns_host(host).ok()?;
        self.bootstrap.iter().find_map(|(name, addresses)| {
            (normalize_dns_host(name).ok().as_deref() == Some(normalized.as_str()))
                .then_some(addresses.as_slice())
        })
    }
}

fn can_resolve_direct(name: &str, groups: &BTreeMap<&str, &GroupConfig>) -> bool {
    let mut pending = vec![name];
    let mut visited = BTreeSet::new();
    while let Some(member) = pending.pop() {
        if member == "DIRECT" {
            return true;
        }
        if visited.insert(member)
            && let Some(group) = groups.get(member)
        {
            pending.extend(group.kind.members().iter().map(String::as_str));
        }
    }
    false
}
