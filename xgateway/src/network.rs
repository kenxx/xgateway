use crate::{
    api::host::{HostOwnership, sysctl_expectations},
    config::{Config, valid_interface},
};
use anyhow::{Context, Result, bail};
use futures::TryStreamExt;
use rtnetlink::{
    Handle, IpVersion, RouteMessageBuilder,
    packet_route::{
        address::{AddressAttribute, AddressMessage},
        route::{RouteAttribute, RouteMessage, RouteScope, RouteType},
        rule::{RuleAction, RuleAttribute, RuleMessage},
    },
};
use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    process::Stdio,
};
use tokio::io::AsyncWriteExt;

mod internal_routes;
use internal_routes::InternalRouting;
mod return_routes;
use return_routes::ReturnRouting;

pub fn nft_rules(config: &Config, replace: bool) -> Result<String> {
    nft_rules_with_metrics(config, replace, None)
}
/// Independently enforce the same management boundary for an optional metrics socket.
pub fn validate_management_listener(config: &Config, listen: SocketAddrV4) -> Result<()> {
    let allow_lan = config.api.as_ref().is_some_and(|api| api.allow_lan);
    if listen.port() == 0 || listen.ip().is_multicast() || listen.ip().is_broadcast() {
        bail!("management listener requires a unicast IPv4 address and nonzero port")
    }
    if !allow_lan
        && (listen.ip().is_unspecified()
            || config
                .lans
                .iter()
                .any(|lan| lan.address.contains(listen.ip())))
    {
        bail!("management LAN or wildcard listen requires allow-lan=true")
    }
    Ok(())
}
/// Input protection is scoped to local destination TCP sockets, never forwarded traffic.
pub fn management_input_rules(
    config: &Config,
    metrics: Option<SocketAddrV4>,
) -> Result<Vec<String>> {
    validate_interfaces(config)?;
    let allow_lan = config.api.as_ref().is_some_and(|api| api.allow_lan);
    let mut endpoints = Vec::new();
    if let Some(listen) = config.api.as_ref().and_then(|api| api.listen) {
        endpoints.push(listen);
    }
    if let Some(listen) = metrics {
        endpoints.push(listen);
    }
    endpoints.sort();
    endpoints.dedup();
    for endpoint in &endpoints {
        validate_management_listener(config, *endpoint)?;
    }
    if allow_lan {
        return Ok(Vec::new());
    }
    Ok(config
        .lans
        .iter()
        .flat_map(|lan| {
            endpoints.iter().map(move |listen| {
                let destination = if listen.ip().is_unspecified() {
                    "meta nfproto ipv4 ".to_owned()
                } else {
                    format!("ip daddr {} ", listen.ip())
                };
                format!(
                    "iifname \"{}\" {destination}fib daddr type local tcp dport {} drop;",
                    lan.interface,
                    listen.port()
                )
            })
        })
        .collect())
}
fn validate_interfaces(config: &Config) -> Result<()> {
    if config.lans.is_empty() || !valid_interface(&config.wan.interface) {
        bail!("invalid gateway interfaces")
    }
    let mut seen = HashSet::from([config.wan.interface.as_str()]);
    for lan in &config.lans {
        if !valid_interface(&lan.interface) || !seen.insert(&lan.interface) {
            bail!("LAN interfaces must be valid, unique and different from WAN")
        }
    }
    Ok(())
}
pub(crate) fn lan_address_resource(interface: &str, address: ipnet::Ipv4Net) -> String {
    format!("lan-address:{interface}:{address}")
}
pub(crate) fn lan_link_resource(interface: &str) -> String {
    format!("lan-link:{interface}")
}
pub(crate) fn networks_overlap(left: ipnet::Ipv4Net, right: ipnet::Ipv4Net) -> bool {
    left.contains(&right.network()) || right.contains(&left.network())
}
pub fn nft_rules_with_metrics(
    config: &Config,
    replace: bool,
    metrics: Option<SocketAddrV4>,
) -> Result<String> {
    validate_interfaces(config)?;
    let protections = management_input_rules(config, metrics)?;
    let input = if protections.is_empty() {
        String::new()
    } else {
        format!(
            "    chain management_input {{\n        type filter hook input priority -10;\n        policy accept;\n        {}\n    }}\n",
            protections.join("\n        ")
        )
    };
    let mut forwarding_guard = String::new();
    let mut dns_guard = String::new();
    for (lan, lease, _) in config.egress_bindings() {
        use std::fmt::Write;
        writeln!(
            forwarding_guard,
            "        iifname \"{}\" ip saddr {} drop;",
            lan.interface, lease.ip
        )?;
        writeln!(
            forwarding_guard,
            "        iifname \"{}\" meta nfproto ipv6 ether saddr {} drop;",
            lan.interface,
            lease.mac.to_ascii_lowercase()
        )?;
        for port in config.dns.ingress_ports() {
            for protocol in ["tcp", "udp"] {
                writeln!(
                    dns_guard,
                    "        iifname \"{}\" ip saddr {} {protocol} dport {port} meta mark != {} drop;",
                    lan.interface, lease.ip, config.routing.fwmark
                )?;
            }
        }
    }
    // A configured internal destination must not silently fall back to WAN
    // NAT if its policy route is lost. Keep these asymmetric flows on the
    // normal kernel path, not the bidirectional flowtable.
    for lan in &config.lans {
        use std::fmt::Write;
        for route in &lan.internal_routes {
            writeln!(
                forwarding_guard,
                "        iifname \"{}\" ip daddr {} oifname \"{}\" drop;",
                lan.interface, route.destination, config.wan.interface
            )?;
            writeln!(
                forwarding_guard,
                "        iifname \"{}\" ip daddr {} accept;",
                lan.interface, route.destination
            )?;
        }
    }
    let mut return_nat = String::new();
    for (lan, net) in config.return_scopes() {
        use std::fmt::Write;
        // Routed clients can return through another ingress path. Prevent flow
        // offload of those asymmetric paths, without disabling ordinary direct LAN flows.
        writeln!(
            forwarding_guard,
            "        iifname \"{}\" ip saddr {net} ip saddr != {} accept;",
            lan.interface,
            lan.address.trunc()
        )?;
        writeln!(
            forwarding_guard,
            "        oifname \"{}\" ip daddr {net} ip daddr != {} accept;",
            lan.interface,
            lan.address.trunc()
        )?;
        // Internal networks retain their original source address even where a
        // more-specific connected main route points to WAN.
        writeln!(return_nat, "        ip daddr {net} return;")?;
    }
    let dns_guard = if dns_guard.is_empty() {
        dns_guard
    } else {
        format!(
            "    chain dhcp_egress_dns {{\n        type filter hook input priority -9;\n        policy accept;\n{dns_guard}    }}\n"
        )
    };
    let mut text = String::new();
    if replace {
        text.push_str("delete table inet xgateway\n")
    }
    let wan = &config.wan.interface;
    let devices = std::iter::once(config.wan.interface.as_str())
        .chain(config.lans.iter().map(|lan| lan.interface.as_str()))
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    text.push_str(&format!(
        r#"table inet xgateway {{
    flowtable ft {{
        hook ingress priority 0;
        devices = {{ {devices} }};
    }}
{input}{dns_guard}    chain forward {{
        type filter hook forward priority 0;
        policy accept;
{forwarding_guard}        ct state established,related flow add @ft;
    }}
    chain postrouting {{
        type nat hook postrouting priority 100;
{return_nat}        oifname "{wan}" masquerade;
    }}
}}
"#
    ));
    Ok(text)
}
pub fn local_route(table: u32, lo: u32) -> RouteMessage {
    RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .table_id(table)
        .output_interface(lo)
        .kind(RouteType::Local)
        .scope(RouteScope::Host)
        .build()
}
pub fn rule_matches(rule: &RuleMessage, config: &Config) -> bool {
    let table = rule
        .attributes
        .iter()
        .find_map(|a| {
            if let RuleAttribute::Table(v) = a {
                Some(*v)
            } else {
                None
            }
        })
        .unwrap_or(rule.header.table as u32);
    let mark = rule.attributes.iter().find_map(|a| {
        if let RuleAttribute::FwMark(v) = a {
            Some(*v)
        } else {
            None
        }
    });
    let mask = rule
        .attributes
        .iter()
        .find_map(|a| {
            if let RuleAttribute::FwMask(v) = a {
                Some(*v)
            } else {
                None
            }
        })
        .unwrap_or(u32::MAX);
    let priority = rule.attributes.iter().find_map(|a| {
        if let RuleAttribute::Priority(v) = a {
            Some(*v)
        } else {
            None
        }
    });
    table == config.routing.table
        && mark == Some(config.routing.fwmark)
        && mask == u32::MAX
        && priority == Some(100)
        && rule.header.action == RuleAction::ToTable
}
pub struct NetworkState {
    handle: Handle,
    connection: tokio::task::JoinHandle<()>,
    internal_routing: InternalRouting,
    return_routing: ReturnRouting,
    rule: Option<RuleMessage>,
    route: Option<RouteMessage>,
    addresses: Vec<(String, AddressMessage)>,
    lan_instances: BTreeMap<String, u32>,
    nft_owned: bool,
    ownership: HostOwnership,
    owned_resources: Vec<String>,
    sysctl: Vec<(String, String, String, String)>,
}
impl NetworkState {
    /// Must be called only after configuration, provider and socket preflight.
    pub async fn setup(config: &Config) -> Result<Self> {
        Self::setup_with_metrics(config, None).await
    }
    pub async fn setup_with_metrics(
        config: &Config,
        metrics: Option<SocketAddrV4>,
    ) -> Result<Self> {
        // Validate listener boundaries before any host mutation.
        management_input_rules(config, metrics)?;
        if unsafe { libc::geteuid() } != 0 {
            bail!(
                "gateway mode requires root and CAP_NET_ADMIN/CAP_BPF; use --check for unprivileged validation"
            )
        }
        let ownership = HostOwnership::open(&config.storage.path).await?;
        let (connection, handle, _) = rtnetlink::new_connection()?;
        let connection = tokio::spawn(async move {
            connection.await;
        });
        let mut state = Self {
            handle,
            connection,
            internal_routing: InternalRouting::default(),
            return_routing: ReturnRouting::default(),
            rule: None,
            route: None,
            addresses: Vec::new(),
            lan_instances: BTreeMap::new(),
            nft_owned: false,
            ownership,
            owned_resources: Vec::new(),
            sysctl: Vec::new(),
        };
        if let Err(error) = state.install(config, metrics).await {
            if let Err(cleanup) = state.cleanup().await {
                tracing::error!(%cleanup,"network rollback failed")
            }
            return Err(error);
        }
        Ok(state)
    }
    async fn link(&self, name: &str) -> Result<u32> {
        self.handle
            .link()
            .get()
            .match_name(name.to_owned())
            .execute()
            .try_next()
            .await?
            .map(|v| v.header.index)
            .with_context(|| format!("interface {name} does not exist"))
    }
    async fn install(&mut self, config: &Config, metrics: Option<SocketAddrV4>) -> Result<()> {
        let mut lans = Vec::with_capacity(config.lans.len());
        for lan in &config.lans {
            let index = self.link(&lan.interface).await?;
            self.lan_instances.insert(lan.interface.clone(), index);
            lans.push((lan, index));
        }
        let wan = self.link(&config.wan.interface).await?;
        let mut wan_addresses = self
            .handle
            .address()
            .get()
            .set_link_index_filter(wan)
            .execute();
        while let Some(address) = wan_addresses.try_next().await? {
            let ip = address
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    AddressAttribute::Local(IpAddr::V4(ip)) => Some(*ip),
                    _ => None,
                })
                .or_else(|| {
                    address
                        .attributes
                        .iter()
                        .find_map(|attribute| match attribute {
                            AddressAttribute::Address(IpAddr::V4(ip)) => Some(*ip),
                            _ => None,
                        })
                });
            if let Some(ip) = ip {
                let network = ipnet::Ipv4Net::new(ip, address.header.prefix_len)?;
                if let Some((lan, _)) = lans
                    .iter()
                    .find(|(lan, _)| networks_overlap(lan.address, network))
                {
                    bail!(
                        "LAN {} ({}) overlaps WAN address {}",
                        lan.name,
                        lan.address,
                        network
                    )
                }
            }
        }
        let lo = self.link("lo").await?;
        // Validate executable before making any changes.
        let output = tokio::process::Command::new("nft")
            .arg("list")
            .arg("tables")
            .output()
            .await
            .context("nft executable is required")?;
        if !output.status.success() {
            bail!(
                "cannot inspect nftables: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        }
        let replace = String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|v| v.trim() == "table inet xgateway");
        self.ownership.claim("inet xgateway", replace).await?;
        for (key, path, value) in sysctl_expectations(config) {
            let before = tokio::fs::read_to_string(&path)
                .await
                .with_context(|| format!("read {path}"))?;
            self.ownership
                .record_sysctl(&key, before.trim(), &value)
                .await?;
            let original = self
                .ownership
                .original(&key)
                .await?
                .context("persisted sysctl baseline is missing")?;
            // Register rollback before the write so failed verification also restores.
            self.sysctl
                .push((key, path.clone(), original, value.clone()));
            tokio::fs::write(&path, &value)
                .await
                .with_context(|| format!("write {path}"))?;
            if tokio::fs::read_to_string(&path).await?.trim() != value {
                bail!("sysctl verification failed: {path}")
            }
        }
        for (lan, index) in lans {
            let mut addresses = self
                .handle
                .address()
                .get()
                .set_link_index_filter(index)
                .execute();
            let mut existing = None;
            while let Some(address) = addresses.try_next().await? {
                if address.header.prefix_len == lan.address.prefix_len()
                    && address.attributes.iter().any(|a| matches!(a, AddressAttribute::Local(IpAddr::V4(ip)) if *ip == lan.address.addr()))
                {
                    existing = Some(address);
                    break;
                }
            }
            let resource = lan_address_resource(&lan.interface, lan.address);
            if let Some(address) = existing {
                if self.ownership.owns(&resource).await? {
                    self.addresses.push((lan.interface.clone(), address));
                    self.owned_resources.push(resource);
                }
            } else {
                self.ownership.claim(&resource, false).await?;
                self.owned_resources.push(resource);
                let mut add = self.handle.address().add(
                    index,
                    IpAddr::V4(lan.address.addr()),
                    lan.address.prefix_len(),
                );
                let message = add.message_mut().clone();
                add.execute().await?;
                self.addresses.push((lan.interface.clone(), message));
            }
            self.ownership
                .claim(&lan_link_resource(&lan.interface), false)
                .await?;
            self.owned_resources.push(lan_link_resource(&lan.interface));
            self.handle
                .link()
                .set(rtnetlink::LinkUnspec::new_with_index(index).up().build())
                .execute()
                .await?;
        }
        nft_apply(&nft_rules_with_metrics(config, replace, metrics)?).await?;
        self.nft_owned = true;
        self.owned_resources.push("inet xgateway".into());
        let mut rules = self.handle.rule().get(IpVersion::V4).execute();
        let mut found = None;
        while let Some(rule) = rules.try_next().await? {
            if rule_matches(&rule, config) {
                found = Some(rule);
                break;
            }
            if rule.attributes.contains(&RuleAttribute::Priority(100))
                && rule
                    .attributes
                    .contains(&RuleAttribute::FwMark(config.routing.fwmark))
            {
                bail!("conflicting fwmark rule at priority 100")
            }
        }
        self.ownership
            .claim(
                &format!(
                    "policy-rule:{}:{}:100",
                    config.routing.fwmark, config.routing.table
                ),
                found.is_some(),
            )
            .await?;
        self.owned_resources.push(format!(
            "policy-rule:{}:{}:100",
            config.routing.fwmark, config.routing.table
        ));
        if found.is_none() {
            let mut add = self
                .handle
                .rule()
                .add()
                .v4()
                .table_id(config.routing.table)
                .priority(100)
                .fw_mark(config.routing.fwmark)
                .action(RuleAction::ToTable);
            add.message_mut()
                .attributes
                .push(RuleAttribute::FwMask(u32::MAX));
            let rule = add.message_mut().clone();
            add.execute().await?;
            found = Some(rule);
        }
        self.rule = found;
        let requested = local_route(config.routing.table, lo);
        let mut routes = self
            .handle
            .route()
            .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
            .execute();
        let mut found = None;
        while let Some(route) = routes.try_next().await? {
            let table = route
                .attributes
                .iter()
                .find_map(|a| {
                    if let RouteAttribute::Table(v) = a {
                        Some(*v)
                    } else {
                        None
                    }
                })
                .unwrap_or(route.header.table as u32);
            if table == config.routing.table && route.header.destination_prefix_length == 0 {
                if route.header.kind != RouteType::Local
                    || !route.attributes.contains(&RouteAttribute::Oif(lo))
                {
                    bail!(
                        "routing table {} has conflicting default route",
                        config.routing.table
                    )
                }
                found = Some(route);
                break;
            }
        }
        self.ownership
            .claim(
                &format!("local-route:{}:0.0.0.0/0:lo", config.routing.table),
                found.is_some(),
            )
            .await?;
        self.owned_resources
            .push(format!("local-route:{}:0.0.0.0/0:lo", config.routing.table));
        if found.is_none() {
            self.handle.route().add(requested.clone()).execute().await?;
            found = Some(requested)
        }
        self.route = found;
        self.internal_routing
            .install(
                &self.handle,
                &self.ownership,
                &mut self.owned_resources,
                config,
                &self.lan_instances,
            )
            .await?;
        self.return_routing
            .install(
                &self.handle,
                &self.ownership,
                &mut self.owned_resources,
                config,
                &self.lan_instances,
            )
            .await?;
        Ok(())
    }
    pub async fn cleanup(&mut self) -> Result<()> {
        let mut failures = Vec::new();
        let mut changed_interfaces = HashSet::new();
        let mut unknown_interfaces = HashSet::new();
        for (interface, expected) in &self.lan_instances {
            match self
                .handle
                .link()
                .get()
                .match_name(interface.clone())
                .execute()
                .try_next()
                .await
            {
                Ok(actual)
                    if actual
                        .as_ref()
                        .is_some_and(|link| link.header.index == *expected) => {}
                Ok(_) => {
                    changed_interfaces.insert(interface.clone());
                }
                Err(error) => {
                    unknown_interfaces.insert(interface.clone());
                    failures.push(error.to_string());
                }
            }
        }
        self.return_routing
            .cleanup(&self.handle, &mut failures)
            .await;
        self.internal_routing
            .cleanup(&self.handle, &mut failures)
            .await;
        if let Some(rule) = self.rule.take()
            && let Err(e) = self.handle.rule().del(rule.clone()).execute().await
        {
            self.rule = Some(rule);
            failures.push(e.to_string());
        }
        if let Some(route) = self.route.take()
            && let Err(e) = self.handle.route().del(route.clone()).execute().await
        {
            self.route = Some(route);
            failures.push(e.to_string());
        }
        if self.nft_owned {
            if let Err(e) = nft_apply("delete table inet xgateway\n").await {
                failures.push(e.to_string())
            } else {
                self.nft_owned = false;
            }
        }
        for (interface, address) in std::mem::take(&mut self.addresses).into_iter().rev() {
            if changed_interfaces.contains(&interface) {
                continue;
            }
            if unknown_interfaces.contains(&interface) {
                self.addresses.push((interface, address));
                continue;
            }
            if let Err(e) = self.handle.address().del(address.clone()).execute().await {
                self.addresses.push((interface, address));
                failures.push(e.to_string())
            }
        }
        for (key, path, original, applied) in std::mem::take(&mut self.sysctl).into_iter().rev() {
            let interface = self.lan_instances.keys().find(|interface| {
                path == format!("/proc/sys/net/ipv4/conf/{interface}/rp_filter")
                    || path == format!("/proc/sys/net/ipv4/conf/{interface}/send_redirects")
            });
            if interface.is_some_and(|interface| unknown_interfaces.contains(interface)) {
                self.sysctl.push((key, path, original, applied));
                continue;
            }
            let released = if interface
                .is_some_and(|interface| changed_interfaces.contains(interface))
            {
                // The old interface no longer exists. Its baseline must not be
                // restored into the new device merely because its name matches.
                true
            } else {
                match tokio::fs::read_to_string(&path).await {
                    Ok(actual) if actual.trim() == applied => {
                        if let Err(error) = tokio::fs::write(&path, &original).await {
                            failures.push(error.to_string());
                            false
                        } else {
                            true
                        }
                    }
                    Ok(_) => {
                        tracing::warn!(%path, "sysctl changed by another owner; preserving its value");
                        true
                    }
                    Err(error) => {
                        failures.push(error.to_string());
                        false
                    }
                }
            };
            if released {
                if let Err(error) = self
                    .ownership
                    .release_sysctl(&key, &original, &applied)
                    .await
                {
                    failures.push(error.to_string());
                    self.sysctl.push((key, path, original, applied));
                }
            } else {
                self.sysctl.push((key, path, original, applied));
            }
        }
        if failures.is_empty() {
            for resource in std::mem::take(&mut self.owned_resources) {
                if let Err(error) = self.ownership.release(&resource).await {
                    failures.push(error.to_string());
                    self.owned_resources.push(resource);
                }
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            bail!("network cleanup: {}", failures.join("; "))
        }
    }
}
impl Drop for NetworkState {
    fn drop(&mut self) {
        self.connection.abort();
    }
}
pub(crate) async fn nft_apply(text: &str) -> Result<()> {
    let mut process = tokio::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("execute nft transaction")?;
    process
        .stdin
        .take()
        .context("nft stdin")?
        .write_all(text.as_bytes())
        .await?;
    let output = process.wait_with_output().await?;
    if !output.status.success() {
        bail!(
            "nft transaction failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Config {
        Config::parse(include_str!("../../config.example.yaml")).unwrap()
    }
    fn multi_lan_sample() -> Config {
        let mut config = sample();
        config.lans.push(crate::config::LanNetwork {
            name: "office".into(),
            interface: "ens20".into(),
            address: "10.89.0.1/24".parse().unwrap(),
            internal_routes: Vec::new(),
            return_gateway: None,
            return_networks: Vec::new(),
            dhcp: Some(crate::config::DhcpConfig {
                range: [
                    "10.89.0.100".parse().unwrap(),
                    "10.89.0.200".parse().unwrap(),
                ],
                lease: std::time::Duration::from_secs(3600),
                static_leases: vec![],
            }),
        });
        config.validate().unwrap();
        config
    }
    #[test]
    fn internal_routes_do_not_change_wan_nat_and_are_scoped_before_offload() {
        let mut config = multi_lan_sample();
        config.lans[1]
            .internal_routes
            .push(crate::config::InternalRoute {
                destination: "10.0.0.0/8".parse().unwrap(),
                via: "10.89.0.2".parse().unwrap(),
            });
        config.validate().unwrap();
        let rules = nft_rules(&config, false).unwrap();
        let drop = "iifname \"ens20\" ip daddr 10.0.0.0/8 oifname \"ens18\" drop;";
        let pass = "iifname \"ens20\" ip daddr 10.0.0.0/8 accept;";
        assert!(rules.find(drop).unwrap() < rules.find(pass).unwrap());
        assert!(rules.find(pass).unwrap() < rules.find("flow add @ft").unwrap());
        assert!(rules.contains("oifname \"ens18\" masquerade;"));
        assert!(!rules.contains("iifname \"ens19\" ip daddr 10.0.0.0/8"));
    }
    #[test]
    fn multi_lan_rules_share_wan_nat_and_allow_routing_between_lans() {
        let mut config = multi_lan_sample();
        config.api = Some(crate::config::ApiConfig {
            listen: Some("192.168.50.5:9090".parse().unwrap()),
            ..Default::default()
        });
        let metrics = Some("127.0.0.1:9091".parse().unwrap());
        let rules = nft_rules_with_metrics(&config, false, metrics).unwrap();
        assert_eq!(
            rules
                .lines()
                .find(|line| line.trim_start().starts_with("devices ="))
                .unwrap()
                .trim(),
            "devices = { \"ens18\", \"ens19\", \"ens20\" };"
        );
        assert_eq!(rules.matches("flowtable ft {").count(), 1);
        assert_eq!(rules.matches("masquerade;").count(), 1);
        let forward = rules
            .split("chain forward {\n")
            .nth(1)
            .unwrap()
            .split("    }\n")
            .next()
            .unwrap();
        assert_eq!(
            forward,
            "        type filter hook forward priority 0;\n        policy accept;\n        ct state established,related flow add @ft;\n"
        );
        assert_eq!(
            management_input_rules(&config, metrics).unwrap(),
            vec![
                "iifname \"ens19\" ip daddr 127.0.0.1 fib daddr type local tcp dport 9091 drop;",
                "iifname \"ens19\" ip daddr 192.168.50.5 fib daddr type local tcp dport 9090 drop;",
                "iifname \"ens20\" ip daddr 127.0.0.1 fib daddr type local tcp dport 9091 drop;",
                "iifname \"ens20\" ip daddr 192.168.50.5 fib daddr type local tcp dport 9090 drop;",
            ]
        );
    }
    #[test]
    fn management_listener_boundary_covers_every_lan_subnet() {
        let mut config = multi_lan_sample();
        config.api = Some(crate::config::ApiConfig::default());
        for listener in [
            "10.88.0.1:9090",
            "10.88.0.99:9090",
            "10.89.0.1:9090",
            "10.89.0.99:9090",
            "0.0.0.0:9090",
        ] {
            let listener = listener.parse().unwrap();
            assert!(
                validate_management_listener(&config, listener).is_err(),
                "accepted {listener}"
            );
            assert!(management_input_rules(&config, Some(listener)).is_err());
        }
        assert!(
            validate_management_listener(&config, "192.168.50.5:9090".parse().unwrap()).is_ok()
        );
        config.api.as_mut().unwrap().allow_lan = true;
        config.api.as_mut().unwrap().listen = Some("10.89.0.1:9090".parse().unwrap());
        for listener in ["10.88.0.99:9091", "10.89.0.99:9091", "0.0.0.0:9091"] {
            let listener = listener.parse().unwrap();
            assert!(validate_management_listener(&config, listener).is_ok());
            assert!(
                management_input_rules(&config, Some(listener))
                    .unwrap()
                    .is_empty()
            );
        }
    }
    #[test]
    fn every_lan_interface_is_validated_before_rendering_rules() {
        for invalid in ["bad\"; flush ruleset", "ens19", "ens18"] {
            let mut config = multi_lan_sample();
            config.lans[1].interface = invalid.into();
            assert!(nft_rules(&config, false).is_err(), "accepted {invalid}");
        }
    }
    #[test]
    fn network_overlap_detects_equal_and_nested_wan_prefixes() {
        let lan = "10.89.0.1/24".parse().unwrap();
        for wan in ["10.89.0.254/24", "10.89.0.254/32", "10.89.1.1/16"] {
            let wan = wan.parse().unwrap();
            assert!(networks_overlap(lan, wan));
            assert!(networks_overlap(wan, lan));
        }
        assert!(!networks_overlap(lan, "10.90.0.1/24".parse().unwrap()));
    }
    #[test]
    fn network_values_come_from_config() {
        let mut c = sample();
        c.routing.table = 300;
        let route = local_route(c.routing.table, 7);
        assert_eq!(route.header.kind, RouteType::Local);
        assert!(route.attributes.contains(&RouteAttribute::Table(300)));
        assert!(route.attributes.contains(&RouteAttribute::Oif(7)));
        assert!(
            nft_rules(&c, true)
                .unwrap()
                .starts_with("delete table inet xgateway\n")
        );
    }
    #[test]
    fn api_guards_only_local_input_and_metrics_share_boundary() {
        let mut c = sample();
        let api = crate::config::ApiConfig {
            listen: Some("192.168.50.5:9090".parse().unwrap()),
            ..Default::default()
        };
        c.api = Some(api);
        let rules = nft_rules(&c, false).unwrap();
        assert!(rules.contains("hook input priority -10"));
        assert!(rules.contains("ip daddr 192.168.50.5 fib daddr type local tcp dport 9090 drop"));
        let forward = rules
            .split("chain forward")
            .nth(1)
            .unwrap()
            .split("chain postrouting")
            .next()
            .unwrap();
        assert!(!forward.contains("9090"));
        assert!(management_input_rules(&c, Some("0.0.0.0:9091".parse().unwrap())).is_err());
        let rules =
            nft_rules_with_metrics(&c, false, Some("127.0.0.1:9091".parse().unwrap())).unwrap();
        assert!(rules.contains("tcp dport 9091 drop"));
        c.api.as_mut().unwrap().allow_lan = true;
        c.api.as_mut().unwrap().listen = Some("0.0.0.0:9090".parse().unwrap());
        assert!(
            management_input_rules(&c, Some("0.0.0.0:9091".parse().unwrap()))
                .unwrap()
                .is_empty()
        );
        assert!(!nft_rules(&c, false).unwrap().contains("management_input"));
    }
    #[test]
    fn nft_names_are_validated() {
        let mut c = sample();
        c.wan.interface = "x\"; flush ruleset".into();
        assert!(nft_rules(&c, false).is_err());
    }
    #[test]
    fn return_gateway_keeps_public_masquerade_and_skips_asymmetric_offload() {
        let mut config = multi_lan_sample();
        config.lans[1].return_gateway = Some("10.89.0.2".parse().unwrap());
        config.validate().unwrap();
        let rules = nft_rules(&config, false).unwrap();
        let src = "iifname \"ens20\" ip saddr 192.168.0.0/16 ip saddr != 10.89.0.0/24 accept;";
        let dst = "oifname \"ens20\" ip daddr 192.168.0.0/16 ip daddr != 10.89.0.0/24 accept;";
        assert!(rules.find(src).unwrap() < rules.find("flow add @ft").unwrap());
        assert!(rules.find(dst).unwrap() < rules.find("flow add @ft").unwrap());
        for network in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            assert!(
                rules.find(&format!("ip daddr {network} return;")).unwrap()
                    < rules.find("masquerade;").unwrap()
            );
        }
        let baseline = nft_rules(&multi_lan_sample(), false).unwrap();
        assert!(!baseline.contains("ip daddr 192.168.0.0/16 return;"));
    }
}
