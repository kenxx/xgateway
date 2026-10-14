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
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    process::Stdio,
};
use tokio::io::AsyncWriteExt;

pub fn nft_rules(config: &Config, replace: bool) -> Result<String> {
    nft_rules_with_metrics(config, replace, None)
}
/// Independently enforce the same management boundary for an optional metrics socket.
pub fn validate_management_listener(config: &Config, listen: SocketAddrV4) -> Result<()> {
    let allow_lan = config.api.as_ref().is_some_and(|api| api.allow_lan);
    if listen.port() == 0 || listen.ip().is_multicast() || listen.ip().is_broadcast() {
        bail!("management listener requires a unicast IPv4 address and nonzero port")
    }
    if !allow_lan && (listen.ip().is_unspecified() || config.lan.address.contains(listen.ip())) {
        bail!("management LAN or wildcard listen requires allow-lan=true")
    }
    Ok(())
}
/// Input protection is scoped to local destination TCP sockets, never forwarded traffic.
pub fn management_input_rules(
    config: &Config,
    metrics: Option<SocketAddrV4>,
) -> Result<Vec<String>> {
    if !valid_interface(&config.lan.interface) {
        bail!("invalid LAN interface")
    }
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
    Ok(endpoints
        .into_iter()
        .map(|listen| {
            let destination = if listen.ip().is_unspecified() {
                "meta nfproto ipv4 ".to_owned()
            } else {
                format!("ip daddr {} ", listen.ip())
            };
            format!(
                "iifname \"{}\" {destination}fib daddr type local tcp dport {} drop;",
                config.lan.interface,
                listen.port()
            )
        })
        .collect())
}
pub fn nft_rules_with_metrics(
    config: &Config,
    replace: bool,
    metrics: Option<SocketAddrV4>,
) -> Result<String> {
    if !valid_interface(&config.lan.interface) || !valid_interface(&config.wan.interface) {
        bail!("invalid interface name")
    }
    let protections = management_input_rules(config, metrics)?;
    let input = if protections.is_empty() {
        String::new()
    } else {
        format!(
            "    chain management_input {{\n        type filter hook input priority -10;\n        policy accept;\n        {}\n    }}\n",
            protections.join("\n        ")
        )
    };
    let mut text = String::new();
    if replace {
        text.push_str("delete table inet xgateway\n")
    }
    let wan = &config.wan.interface;
    let lan = &config.lan.interface;
    text.push_str(&format!(
        r#"table inet xgateway {{
    flowtable ft {{
        hook ingress priority 0;
        devices = {{ "{wan}", "{lan}" }};
    }}
{input}    chain forward {{
        type filter hook forward priority 0;
        policy accept;
        ct state established,related flow add @ft;
    }}
    chain postrouting {{
        type nat hook postrouting priority 100;
        oifname "{wan}" masquerade;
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
    rule: Option<RuleMessage>,
    route: Option<RouteMessage>,
    address: Option<AddressMessage>,
    nft_owned: bool,
    ownership: HostOwnership,
    sysctl: Vec<(String, String, String)>,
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
            rule: None,
            route: None,
            address: None,
            nft_owned: false,
            ownership,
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
        let lan = self.link(&config.lan.interface).await?;
        self.link(&config.wan.interface).await?;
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
            self.sysctl.push((path.clone(), original, value.clone()));
            tokio::fs::write(&path, &value)
                .await
                .with_context(|| format!("write {path}"))?;
            if tokio::fs::read_to_string(&path).await?.trim() != value {
                bail!("sysctl verification failed: {path}")
            }
        }
        let mut addresses = self
            .handle
            .address()
            .get()
            .set_link_index_filter(lan)
            .execute();
        let mut exists = false;
        while let Some(address) = addresses.try_next().await? {
            if address.header.prefix_len==config.lan.address.prefix_len()&&address.attributes.iter().any(|a|matches!(a,AddressAttribute::Local(IpAddr::V4(ip)) if *ip==config.lan.address.addr())){exists=true;break}
        }
        if !exists {
            let mut add = self.handle.address().add(
                lan,
                IpAddr::V4(config.lan.address.addr()),
                config.lan.address.prefix_len(),
            );
            let message = add.message_mut().clone();
            add.execute().await?;
            self.address = Some(message);
        }
        self.handle
            .link()
            .set(rtnetlink::LinkUnspec::new_with_index(lan).up().build())
            .execute()
            .await?;
        nft_apply(&nft_rules_with_metrics(config, replace, metrics)?).await?;
        self.nft_owned = true;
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
        if found.is_none() {
            self.handle.route().add(requested.clone()).execute().await?;
            found = Some(requested)
        }
        self.route = found;
        Ok(())
    }
    pub async fn cleanup(&mut self) -> Result<()> {
        let mut failures = Vec::new();
        if let Some(rule) = self.rule.take()
            && let Err(e) = self.handle.rule().del(rule).execute().await
        {
            failures.push(e.to_string())
        }
        if let Some(route) = self.route.take()
            && let Err(e) = self.handle.route().del(route).execute().await
        {
            failures.push(e.to_string())
        }
        if self.nft_owned {
            if let Err(e) = nft_apply("delete table inet xgateway\n").await {
                failures.push(e.to_string())
            }
            self.nft_owned = false;
        }
        if let Some(address) = self.address.take()
            && let Err(e) = self.handle.address().del(address).execute().await
        {
            failures.push(e.to_string())
        }
        for (path, original, applied) in self.sysctl.drain(..).rev() {
            match tokio::fs::read_to_string(&path).await {
                Ok(actual) if actual.trim() == applied => {
                    if let Err(error) = tokio::fs::write(&path, original).await {
                        failures.push(error.to_string());
                    }
                }
                Ok(_) => {
                    tracing::warn!(%path, "sysctl changed by another owner; preserving its value")
                }
                Err(error) => failures.push(error.to_string()),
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
}
