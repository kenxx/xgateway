//! Proxy node selection against live, staged, and historical snapshots.

use super::*;

pub(super) struct Selector {
    pub(super) snapshot: ArcSwap<Snapshot>,
    pub(super) staging: ArcSwapOption<Snapshot>,
    pub(super) dns: Mutex<Weak<DnsState>>,
    pub(super) sessions: Arc<crate::proxy::SessionRegistry>,
    pub(super) flow_control: Arc<KernelFlowControl>,
    pub(super) history: Mutex<BTreeMap<u32, Arc<HistoricalSnapshot>>>,
}
impl Selector {
    pub(super) fn select_dhcp_egress(
        &self,
        groups: Arc<GroupManager>,
        flow: xgateway_common::FlowEntry,
        client: std::net::SocketAddrV4,
        destination: std::net::SocketAddrV4,
    ) -> Result<SelectedNode> {
        let current = self.snapshot.load();
        anyhow::ensure!(
            current
                .registry
                .active_target(crate::config::DHCP_EGRESS_LISTENER)
                == Some(flow.target),
            "DHCP egress flow has a different listener"
        );
        let (lan, _, binding) = current
            .config
            .egress_bindings()
            .find(|(_, lease, _)| lease.ip == *client.ip())
            .context("client has no DHCP egress binding")?;
        let (node, _) = groups.node_for_probe(&binding.node)?;
        let node = crate::group::ResolvedTarget::Proxy(node);
        let upstream_destination = (*destination.ip() == lan.address.addr()
            && current
                .config
                .dns
                .ingress_ports()
                .any(|port| port == destination.port()))
        .then(|| SocketAddr::from((binding.dns, 53)));
        Ok(SelectedNode {
            upstream_destination,
            attribution: crate::proxy::SessionAttribution {
                expected_flow_cookie: Some(flow.cookie),
                config_generation: (flow.generation != 0).then_some(flow.generation),
                node_definition_id: crate::proxy::resolved_target_definition_id(&node),
                ..Default::default()
            },
            node,
            groups,
        })
    }

    /// Private decision state; callers explicitly choose whether DNS hints are shared.
    pub(super) fn isolated(
        snapshot: &Snapshot,
        config: &Config,
        dns: Weak<DnsState>,
    ) -> Result<Arc<Self>> {
        let groups = Arc::new(
            snapshot
                .groups
                .prepare_reload(&config.groups, &config.nodes)?,
        );
        let registry = snapshot
            .registry
            .prepare(&group_names(config), Instant::now())?;
        Ok(Arc::new(Self {
            snapshot: ArcSwap::from_pointee(Snapshot {
                config: config.clone(),
                rules: snapshot.rules.clone(),
                providers: snapshot.providers.clone(),
                groups,
                registry,
                retired: snapshot.retired.clone(),
                generation: snapshot.generation,
            }),
            staging: ArcSwapOption::empty(),
            dns: Mutex::new(dns),
            sessions: crate::proxy::SessionRegistry::new(candidates::opaque_id("diag")),
            flow_control: Arc::new(KernelFlowControl::default()),
            history: Mutex::new(BTreeMap::new()),
        }))
    }

    pub(super) fn groups_for(&self, group: &str) -> Result<Arc<GroupManager>> {
        // Prepared groups already have listeners before a map can reference
        // them. A query using next DNS upstream policy can select them as well.
        if let Some(staging) = self.staging.load_full()
            && staging.registry.active_target(group).is_some()
        {
            return Ok(staging.groups.clone());
        }
        let snapshot = self.snapshot.load_full();
        if snapshot.registry.active_target(group).is_some() {
            Ok(snapshot.groups.clone())
        } else {
            snapshot
                .retired
                .get(group)
                .cloned()
                .context("proxy group is unavailable")
        }
    }
}
impl NodeSelector for Selector {
    fn select(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SelectedNode> {
        let groups = self.groups_for(group)?;
        let (SocketAddr::V4(client), SocketAddr::V4(destination)) = (client, destination) else {
            bail!("only IPv4 proxy connections are supported")
        };
        let domain = if let Some(dns) = self
            .dns
            .lock()
            .map_err(|_| anyhow!("DNS selector lock poisoned"))?
            .upgrade()
        {
            dns.domain_for_ip(*destination.ip())?
        } else {
            None
        };
        let node =
            groups.select_target(group, *client.ip(), *destination.ip(), domain.as_deref())?;
        let attribution = crate::proxy::SessionAttribution {
            node_definition_id: crate::proxy::resolved_target_definition_id(&node),
            ..Default::default()
        };
        Ok(SelectedNode {
            upstream_destination: None,
            node,
            groups,
            attribution,
        })
    }
    fn select_flow(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
        protocol: crate::proxy::SessionProtocol,
    ) -> Result<SelectedNode> {
        let key = management::flow_key(protocol, client, destination)?;
        let evidence = self
            .flow_control
            .bpf
            .lock()
            .map_err(|_| anyhow!("BPF bridge poisoned"))?
            .upgrade()
            .map(|bpf| {
                bpf.lock()
                    .map_err(|_| anyhow!("BPF lock poisoned"))?
                    .flow_identity(key)
            })
            .transpose()?
            .flatten();
        let history = self
            .history
            .lock()
            .map_err(|_| anyhow!("history lock poisoned"))?;
        let historical = evidence.and_then(|flow| {
            history
                .get(&flow.generation)
                .filter(|snapshot| snapshot.generation == flow.generation)
                .cloned()
        });
        drop(history);
        let groups = historical
            .as_ref()
            .filter(|snapshot| {
                evidence
                    .is_some_and(|flow| snapshot.registry.active_target(group) == Some(flow.target))
            })
            .map_or_else(
                || self.groups_for(group),
                |snapshot| {
                    snapshot
                        .groups()
                        .context("historical proxy definition is no longer retained")
                },
            )?;
        let (SocketAddr::V4(client_v4), SocketAddr::V4(destination_v4)) = (client, destination)
        else {
            bail!("only IPv4 proxy connections are supported")
        };
        if group == crate::config::DHCP_EGRESS_LISTENER {
            return self.select_dhcp_egress(
                groups,
                evidence.context("DHCP egress flow is missing from the classifier")?,
                client_v4,
                destination_v4,
            );
        }
        let domain = self
            .dns
            .lock()
            .map_err(|_| anyhow!("DNS selector lock poisoned"))?
            .upgrade()
            .map(|dns| dns.domain_for_ip(*destination_v4.ip()))
            .transpose()?
            .flatten();
        let node = groups.select_target(
            group,
            *client_v4.ip(),
            *destination_v4.ip(),
            domain.as_deref(),
        )?;
        let attribution = crate::proxy::SessionAttribution {
            expected_flow_cookie: evidence.map(|flow| flow.cookie),
            config_generation: evidence
                .filter(|flow| flow.generation != 0)
                .map(|flow| flow.generation),
            rule_index: evidence
                .filter(|flow| flow.rule_id != u16::MAX)
                .map(|flow| u32::from(flow.rule_id)),
            rule_text: historical.as_ref().and_then(|snapshot| {
                evidence.and_then(|flow| {
                    snapshot
                        .rules
                        .rule_labels()
                        .get(flow.rule_id as usize)
                        .cloned()
                })
            }),
            domain_source: domain
                .as_ref()
                .map(|_| "dns_mapping_observed_at_accept".into()),
            domain,
            node_definition_id: crate::proxy::resolved_target_definition_id(&node),
        };
        Ok(SelectedNode {
            upstream_destination: None,
            node,
            groups,
            attribution,
        })
    }
    fn select_preview(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SelectedNode> {
        // Independent scheduler state prevents diagnostic DNS/provider requests
        // from advancing live round robin or reporting passive node failures.
        let groups = Arc::new(self.groups_for(group)?.diagnostic_clone());
        let (SocketAddr::V4(client), SocketAddr::V4(destination)) = (client, destination) else {
            bail!("only IPv4 proxy connections are supported")
        };
        let domain = self
            .dns
            .lock()
            .map_err(|_| anyhow!("DNS selector lock poisoned"))?
            .upgrade()
            .map(|dns| dns.domain_for_ip(*destination.ip()))
            .transpose()?
            .flatten();
        let node =
            groups.select_target(group, *client.ip(), *destination.ip(), domain.as_deref())?;
        Ok(SelectedNode {
            upstream_destination: None,
            attribution: crate::proxy::SessionAttribution {
                node_definition_id: crate::proxy::resolved_target_definition_id(&node),
                ..Default::default()
            },
            node,
            groups,
        })
    }
    fn select_hostname_preview(
        &self,
        group: &str,
        client: SocketAddr,
        hostname: &str,
        port: u16,
    ) -> Result<SelectedNode> {
        crate::proxy::StaticSelector(Arc::new(self.groups_for(group)?.diagnostic_clone()))
            .select_hostname(group, client, hostname, port)
    }
    fn select_hostname(
        &self,
        group: &str,
        client: SocketAddr,
        hostname: &str,
        _port: u16,
    ) -> Result<SelectedNode> {
        let SocketAddr::V4(client) = client else {
            bail!("only IPv4 proxy connections are supported")
        };
        let groups = self.groups_for(group)?;
        let node =
            groups.select_target(group, *client.ip(), Ipv4Addr::UNSPECIFIED, Some(hostname))?;
        let attribution = crate::proxy::SessionAttribution {
            node_definition_id: crate::proxy::resolved_target_definition_id(&node),
            ..Default::default()
        };
        Ok(SelectedNode {
            upstream_destination: None,
            node,
            groups,
            attribution,
        })
    }
    fn udp_idle(&self) -> Option<Duration> {
        Some(self.snapshot.load().config.flow.udp_idle)
    }
}
