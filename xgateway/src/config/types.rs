//! Typed configuration schema and defaults.
use super::codec::{
    direct, duration, health_interval, health_url, provider_interval, serialize_duration,
    serialize_redacted_optional_url, serialize_redacted_url, tolerance,
};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    time::Duration,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", try_from = "ConfigInput")]
pub struct Config {
    pub lans: Vec<LanNetwork>,
    pub wan: WanConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    pub dns: DnsConfig,
    #[serde(default)]
    pub nodes: Vec<NodeConfig>,
    #[serde(default)]
    pub groups: Vec<GroupConfig>,
    #[serde(default)]
    pub flow: FlowConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub rule_providers: BTreeMap<String, ProviderConfig>,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    pub rules: Vec<String>,
    #[serde(default)]
    pub api: Option<ApiConfig>,
}

/// Stable scope used when reading the original single-LAN configuration/database.
pub const DEFAULT_LAN_NAME: &str = "default";
pub(crate) const DHCP_EGRESS_LISTENER: &str = "@dhcp/egress";

/// Canonical configuration for one independently served LAN.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LanNetwork {
    pub name: String,
    pub interface: String,
    pub address: Ipv4Net,
    pub dhcp: Option<DhcpConfig>,
    #[serde(
        default,
        rename = "internal-routes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub internal_routes: Vec<InternalRoute>,
    #[serde(
        default,
        rename = "return-gateway",
        skip_serializing_if = "Option::is_none"
    )]
    pub return_gateway: Option<Ipv4Addr>,
    #[serde(
        default,
        rename = "return-networks",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub return_networks: Vec<Ipv4Net>,
}
pub const DEFAULT_RETURN_NETWORKS: [Ipv4Net; 3] = [
    Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
];
impl LanNetwork {
    /// Omitted or empty scope defaults to RFC1918 only when a gateway is configured.
    pub fn effective_return_networks(&self) -> &[Ipv4Net] {
        if self.return_gateway.is_none() {
            &[]
        } else if self.return_networks.is_empty() {
            &DEFAULT_RETURN_NETWORKS
        } else {
            &self.return_networks
        }
    }

    pub fn lan_config(&self) -> LanConfig {
        LanConfig {
            interface: self.interface.clone(),
            address: self.address,
            internal_routes: self.internal_routes.clone(),
            return_gateway: self.return_gateway,
            return_networks: self.return_networks.clone(),
        }
    }
}
impl Config {
    pub fn lan(&self, name: &str) -> Option<&LanNetwork> {
        self.lans.iter().find(|lan| lan.name == name)
    }

    pub fn lan_interfaces(&self) -> Vec<String> {
        self.lans.iter().map(|lan| lan.interface.clone()).collect()
    }

    pub(crate) fn egress_bindings(
        &self,
    ) -> impl Iterator<Item = (&LanNetwork, &StaticLease, &DhcpEgress)> {
        self.lans.iter().flat_map(|lan| {
            lan.dhcp
                .iter()
                .flat_map(|config| &config.static_leases)
                .filter_map(move |lease| lease.egress.as_ref().map(|egress| (lan, lease, egress)))
        })
    }
}

/// Legacy LAN/DHCP inputs are normalized once, before validation or publication.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct ConfigInput {
    lan: Option<LanConfig>,
    dhcp: Option<DhcpConfig>,
    lans: Option<Vec<LanNetwork>>,
    wan: WanConfig,
    storage: StorageConfig,
    #[serde(default)]
    routing: RoutingConfig,
    dns: DnsConfig,
    #[serde(default)]
    nodes: Vec<NodeConfig>,
    #[serde(default)]
    groups: Vec<GroupConfig>,
    #[serde(default)]
    flow: FlowConfig,
    #[serde(default)]
    proxy: ProxyConfig,
    #[serde(default)]
    rule_providers: BTreeMap<String, ProviderConfig>,
    #[serde(default)]
    runtime: RuntimeConfig,
    rules: Vec<String>,
    #[serde(default)]
    api: Option<ApiConfig>,
}
impl TryFrom<ConfigInput> for Config {
    type Error = String;

    fn try_from(input: ConfigInput) -> Result<Self, Self::Error> {
        let lans = match (input.lans, input.lan, input.dhcp) {
            (Some(lans), None, None) => lans,
            (None, Some(lan), dhcp) => vec![LanNetwork {
                name: DEFAULT_LAN_NAME.into(),
                interface: lan.interface,
                address: lan.address,
                dhcp,
                internal_routes: lan.internal_routes,
                return_gateway: lan.return_gateway,
                return_networks: lan.return_networks,
            }],
            (Some(_), _, _) => {
                return Err("lans cannot be combined with legacy lan or top-level dhcp".into());
            }
            _ => return Err("provide lans or legacy lan".into()),
        };
        Ok(Self {
            lans,
            wan: input.wan,
            storage: input.storage,
            routing: input.routing,
            dns: input.dns,
            nodes: input.nodes,
            groups: input.groups,
            flow: input.flow,
            proxy: input.proxy,
            rule_providers: input.rule_providers,
            runtime: input.runtime,
            rules: input.rules,
            api: input.api,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LanConfig {
    pub interface: String,
    pub address: Ipv4Net,
    #[serde(
        default,
        rename = "internal-routes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub internal_routes: Vec<InternalRoute>,
    #[serde(
        default,
        rename = "return-gateway",
        skip_serializing_if = "Option::is_none"
    )]
    pub return_gateway: Option<Ipv4Addr>,
    #[serde(
        default,
        rename = "return-networks",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub return_networks: Vec<Ipv4Net>,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InternalRoute {
    pub destination: Ipv4Net,
    pub via: Ipv4Addr,
}
pub const INTERNAL_ROUTE_TABLE_BASE: u32 = 20000;
pub const INTERNAL_ROUTE_RULE_PRIORITY: u32 = 101;
pub const RETURN_ROUTE_TABLE_BASE: u32 = 20100;
pub const RETURN_MAIN_PRIORITY: u32 = 102;
pub const RETURN_ROUTE_PRIORITY: u32 = 103;
pub const RETURN_UNREACHABLE_PRIORITY: u32 = 104;
impl Config {
    pub fn return_route_tables(&self) -> impl Iterator<Item = (&LanNetwork, u32)> {
        let mut lans: Vec<_> = self.lans.iter().collect();
        lans.sort_by(|a, b| a.name.cmp(&b.name));
        lans.into_iter()
            .enumerate()
            .filter(|(_, lan)| lan.return_gateway.is_some())
            .map(|(index, lan)| (lan, RETURN_ROUTE_TABLE_BASE + index as u32))
    }
    pub fn return_scopes(&self) -> impl Iterator<Item = (&LanNetwork, Ipv4Net)> {
        self.return_route_tables().flat_map(|(lan, _)| {
            lan.effective_return_networks()
                .iter()
                .copied()
                .map(move |net| (lan, net))
        })
    }
    pub fn client_lan(&self, ip: Ipv4Addr) -> Option<&LanNetwork> {
        self.lans
            .iter()
            .find(|lan| lan.address.contains(&ip))
            .or_else(|| {
                self.return_scopes()
                    .find(|(_, net)| net.contains(&ip))
                    .map(|(lan, _)| lan)
            })
    }
    /// Stable ordering under YAML reordering; only nonempty LANs receive rules.
    pub fn internal_route_tables(&self) -> impl Iterator<Item = (&LanNetwork, u32)> {
        let mut lans: Vec<_> = self.lans.iter().collect();
        lans.sort_by(|a, b| a.name.cmp(&b.name));
        lans.into_iter()
            .enumerate()
            .filter(|(_, lan)| !lan.internal_routes.is_empty())
            .map(|(index, lan)| (lan, INTERNAL_ROUTE_TABLE_BASE + index as u32))
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WanConfig {
    pub interface: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub path: PathBuf,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingConfig {
    pub fwmark: u32,
    pub table: u32,
}
impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            fwmark: 1,
            table: 100,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpConfig {
    pub range: [Ipv4Addr; 2],
    #[serde(deserialize_with = "duration", serialize_with = "serialize_duration")]
    pub lease: Duration,
    #[serde(rename = "static", default)]
    pub static_leases: Vec<StaticLease>,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaticLease {
    pub mac: String,
    pub ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<DhcpEgress>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpEgress {
    pub node: String,
    pub dns: Ipv4Addr,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsConfig {
    pub listen_port: u16,
    #[serde(deserialize_with = "duration", serialize_with = "serialize_duration")]
    pub grace: Duration,
    pub upstreams: Vec<DnsUpstream>,
    #[serde(default)]
    pub policy: BTreeMap<String, String>,
    pub default_upstream: String,
}
impl DnsConfig {
    pub(crate) fn ingress_ports(&self) -> impl Iterator<Item = u16> {
        std::iter::once(53).chain((self.listen_port != 53).then_some(self.listen_port))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsUpstream {
    pub name: String,
    pub servers: Vec<String>,
    pub via: String,
    /// Explicit addresses avoid recursive resolution of upstream hostnames.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bootstrap: BTreeMap<String, Vec<IpAddr>>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub address: String,
    pub method: String,
    #[serde(skip_serializing)]
    pub password: String,
    #[serde(skip)]
    pub(crate) prepared: arc_swap::ArcSwapOption<super::node::PreparedServer>,
}
impl std::fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfig")
            .field("name", &self.name)
            .field("type", &self.node_type)
            .field("address", &self.address)
            .field("method", &self.method)
            .field("password", &"<redacted>")
            .finish()
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GroupConfig {
    pub name: String,
    #[serde(flatten)]
    pub kind: GroupKind,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum GroupKind {
    Select {
        members: Vec<String>,
        default: String,
    },
    Auto {
        members: Vec<String>,
        #[serde(default = "health_url")]
        #[serde(serialize_with = "serialize_redacted_url")]
        url: String,
        #[serde(
            default = "health_interval",
            deserialize_with = "duration",
            serialize_with = "serialize_duration"
        )]
        interval: Duration,
        #[serde(
            default = "tolerance",
            deserialize_with = "duration",
            serialize_with = "serialize_duration"
        )]
        tolerance: Duration,
    },
    Fallback {
        members: Vec<String>,
        #[serde(default = "health_url")]
        #[serde(serialize_with = "serialize_redacted_url")]
        url: String,
        #[serde(
            default = "health_interval",
            deserialize_with = "duration",
            serialize_with = "serialize_duration"
        )]
        interval: Duration,
    },
    Lb {
        members: Vec<String>,
        strategy: LbStrategy,
        #[serde(default = "health_url")]
        #[serde(serialize_with = "serialize_redacted_url")]
        url: String,
        #[serde(
            default = "health_interval",
            deserialize_with = "duration",
            serialize_with = "serialize_duration"
        )]
        interval: Duration,
    },
}
impl GroupKind {
    pub fn members(&self) -> &[String] {
        match self {
            Self::Select { members, .. }
            | Self::Auto { members, .. }
            | Self::Fallback { members, .. }
            | Self::Lb { members, .. } => members,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LbStrategy {
    ConsistentHashing,
    RoundRobin,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct FlowConfig {
    #[serde(deserialize_with = "duration", serialize_with = "serialize_duration")]
    pub tcp_idle: Duration,
    #[serde(deserialize_with = "duration", serialize_with = "serialize_duration")]
    pub udp_idle: Duration,
    #[serde(deserialize_with = "duration", serialize_with = "serialize_duration")]
    pub group_drain_max: Duration,
}
impl Default for FlowConfig {
    fn default() -> Self {
        Self {
            tcp_idle: Duration::from_secs(7200),
            udp_idle: Duration::from_secs(180),
            group_drain_max: Duration::from_secs(86400),
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct ProxyConfig {
    pub port_base: u16,
    pub block_quic: bool,
}
impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            port_base: 7890,
            block_quic: true,
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: String,
    pub behavior: Option<String>,
    pub path: Option<PathBuf>,
    #[serde(serialize_with = "serialize_redacted_optional_url")]
    pub url: Option<String>,
    #[serde(
        default = "provider_interval",
        deserialize_with = "duration",
        serialize_with = "serialize_duration"
    )]
    pub interval: Duration,
    #[serde(default = "direct")]
    pub via: String,
}
/// Management API is disabled unless this optional section is present.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct ApiConfig {
    pub listen: Option<SocketAddrV4>,
    pub unix_socket: PathBuf,
    /// TCP-only public UI shell. `null` disables static hosting.
    pub ui_directory: Option<PathBuf>,
    pub allow_lan: bool,
    pub metrics_auth: bool,
    pub tokens: Vec<ApiTokenConfig>,
}
impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: None,
            unix_socket: PathBuf::from("/run/xgateway/api.sock"),
            ui_directory: Some(PathBuf::from("/usr/share/xgateway/ui")),
            allow_lan: false,
            metrics_auth: true,
            tokens: Vec::new(),
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ApiTokenConfig {
    pub name: String,
    pub role: ApiRole,
    #[serde(skip_serializing)]
    pub token_file: PathBuf,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiRole {
    Read,
    Admin,
}
impl ApiRole {
    pub fn permits(self, required: Self) -> bool {
        self == Self::Admin || required == Self::Read
    }
}

/// Configuration-owned memory, separate from proxy buffers and process RSS.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct RuntimeConfig {
    pub config_memory_limit_mib: usize,
    pub preparation_concurrency: usize,
    #[serde(deserialize_with = "duration", serialize_with = "serialize_duration")]
    pub retired_grace: Duration,
    #[serde(deserialize_with = "duration", serialize_with = "serialize_duration")]
    pub provider_retry_max: Duration,
}
impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            config_memory_limit_mib: 512,
            preparation_concurrency: 1,
            retired_grace: Duration::from_secs(30),
            provider_retry_max: Duration::from_secs(1800),
        }
    }
}
