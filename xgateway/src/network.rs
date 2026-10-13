use crate::config::{Config, valid_interface};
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
    net::{IpAddr, Ipv4Addr},
    process::Stdio,
};
use tokio::io::AsyncWriteExt;

pub fn nft_rules(config: &Config, replace: bool) -> Result<String> {
    if !valid_interface(&config.lan.interface) || !valid_interface(&config.wan.interface) {
        bail!("invalid interface name")
    }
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
    chain forward {{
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
}
impl NetworkState {
    /// Must be called only after configuration, provider and socket preflight.
    pub async fn setup(config: &Config) -> Result<Self> {
        if unsafe { libc::geteuid() } != 0 {
            bail!(
                "gateway mode requires root and CAP_NET_ADMIN/CAP_BPF; use --check for unprivileged validation"
            )
        }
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
        };
        if let Err(error) = state.install(config).await {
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
    async fn install(&mut self, config: &Config) -> Result<()> {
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
        for (path, value) in [
            ("/proc/sys/net/ipv4/ip_forward".to_owned(), "1"),
            ("/proc/sys/net/ipv4/conf/all/rp_filter".to_owned(), "0"),
            (
                format!("/proc/sys/net/ipv4/conf/{}/rp_filter", config.lan.interface),
                "0",
            ),
        ] {
            tokio::fs::write(&path, value)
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
        nft_apply(&nft_rules(config, replace)?).await?;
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
async fn nft_apply(text: &str) -> Result<()> {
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
    fn nft_names_are_validated() {
        let mut c = sample();
        c.wan.interface = "x\"; flush ruleset".into();
        assert!(nft_rules(&c, false).is_err());
    }
}
