use anyhow::{Context, Result, bail};
use ipnet::Ipv4Net;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Config {
    pub lan: LanConfig,
    pub wan: WanConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    pub dhcp: DhcpConfig,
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
    pub rules: Vec<String>,
    #[serde(default)]
    pub api: Option<ApiConfig>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LanConfig {
    pub interface: String,
    pub address: Ipv4Net,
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
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpConfig {
    pub range: [Ipv4Addr; 2],
    #[serde(deserialize_with = "duration", serialize_with = "serialize_duration")]
    pub lease: Duration,
    #[serde(rename = "static", default)]
    pub static_leases: Vec<StaticLease>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaticLease {
    pub mac: String,
    pub ip: Ipv4Addr,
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
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsUpstream {
    pub name: String,
    pub servers: Vec<String>,
    pub via: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub address: String,
    pub method: String,
    #[serde(skip_serializing)]
    pub password: String,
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
    pub allow_lan: bool,
    pub metrics_auth: bool,
    pub tokens: Vec<ApiTokenConfig>,
}
impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: None,
            unix_socket: PathBuf::from("/run/xgateway/api.sock"),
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
fn serialize_duration<S: Serializer>(
    value: &Duration,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&humantime::format_duration(*value).to_string())
}
/// Drop all userinfo, query and fragments: a provider query can carry credentials.
pub fn redact_url(value: &str) -> String {
    match reqwest::Url::parse(value) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => "<invalid-url>".to_owned(),
    }
}
fn serialize_redacted_url<S: Serializer>(
    value: &str,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&redact_url(value))
}
fn serialize_redacted_optional_url<S: Serializer>(
    value: &Option<String>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_some(&redact_url(value)),
        None => serializer.serialize_none(),
    }
}

fn direct() -> String {
    "DIRECT".into()
}
fn health_url() -> String {
    "http://www.gstatic.com/generate_204".into()
}
fn health_interval() -> Duration {
    Duration::from_secs(300)
}
fn tolerance() -> Duration {
    Duration::from_millis(50)
}
fn provider_interval() -> Duration {
    Duration::from_secs(86400)
}
fn duration<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Duration, D::Error> {
    let value = String::deserialize(d)?;
    humantime::parse_duration(&value).map_err(serde::de::Error::custom)
}
pub fn valid_interface(value: &str) -> bool {
    !value.is_empty()
        && value.len() < 16
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}
impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let mut options = serde_saphyr::Options::default();
        options.strict_booleans = true;
        let config: Self = serde_saphyr::from_str_with_options(text, options)
            .context("invalid YAML configuration")?;
        config.validate()?;
        Ok(config)
    }
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&std::fs::read_to_string(path).context("read config")?)
    }
    /// Schema based management view. Never serialize or return the source YAML.
    pub fn redacted_json(&self) -> serde_json::Value {
        let mut value = serde_json::to_value(self).expect("configuration serializer is infallible");
        if let Some(nodes) = value
            .get_mut("nodes")
            .and_then(serde_json::Value::as_array_mut)
        {
            for (node, config) in nodes.iter_mut().zip(&self.nodes) {
                node["has_secret"] = serde_json::Value::Bool(!config.password.is_empty());
            }
        }
        if let Some(tokens) = value
            .get_mut("api")
            .and_then(|api| api.get_mut("tokens"))
            .and_then(serde_json::Value::as_array_mut)
        {
            for token in tokens {
                token["has_secret"] = serde_json::Value::Bool(true);
            }
        }
        value
    }
    pub fn validate(&self) -> Result<()> {
        if !valid_interface(&self.lan.interface)
            || !valid_interface(&self.wan.interface)
            || self.lan.interface == self.wan.interface
        {
            bail!("LAN/WAN interfaces must be valid distinct interface names")
        }
        let subnet = self.lan.address;
        let gateway = subnet.addr();
        if gateway == subnet.network()
            || gateway == subnet.broadcast()
            || gateway.is_unspecified()
            || gateway.is_multicast()
        {
            bail!("LAN address must be a usable IPv4 host")
        }
        if self.routing.fwmark == 0
            || self.routing.table == 0
            || matches!(self.routing.table, 253..=255)
        {
            bail!("routing mark/table must be nonzero and table must be dedicated (not 253..255)")
        }
        let usable = |ip: Ipv4Addr| {
            subnet.contains(&ip)
                && ip != subnet.network()
                && ip != subnet.broadcast()
                && ip != gateway
        };
        if self.dhcp.range[0] > self.dhcp.range[1]
            || !usable(self.dhcp.range[0])
            || !usable(self.dhcp.range[1])
            || (self.dhcp.range[0] <= gateway && gateway <= self.dhcp.range[1])
        {
            bail!("DHCP range must be usable LAN addresses excluding the gateway")
        }
        if self.dhcp.lease.as_secs() == 0 || self.dhcp.lease.as_secs() > u32::MAX as u64 {
            bail!("DHCP lease must be 1..u32::MAX seconds")
        }
        let mut macs = BTreeSet::new();
        let mut ips = BTreeSet::new();
        for r in &self.dhcp.static_leases {
            let mac = r.mac.to_ascii_lowercase();
            if mac.split(':').count() != 6
                || !mac
                    .split(':')
                    .all(|v| v.len() == 2 && u8::from_str_radix(v, 16).is_ok())
                || !macs.insert(mac)
                || !ips.insert(r.ip)
                || !usable(r.ip)
            {
                bail!("invalid or duplicate DHCP static reservation")
            }
        }
        if self.dns.listen_port == 0 || self.dns.upstreams.is_empty() {
            bail!("DNS requires a nonzero listen port and upstreams")
        }
        let mut names = BTreeSet::new();
        for node in &self.nodes {
            if node.name.is_empty()
                || matches!(node.name.as_str(), "DIRECT" | "REJECT")
                || !names.insert(node.name.clone())
            {
                bail!("duplicate or reserved node name")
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
            // Let shadowsocks validate key length and supported identity-key chains.
            let method = node
                .method
                .parse()
                .map_err(|error| anyhow::anyhow!("invalid Shadowsocks method: {error}"))?;
            let server: shadowsocks::config::ServerAddr = node
                .address
                .parse()
                .map_err(|error| anyhow::anyhow!("invalid Shadowsocks server address: {error}"))?;
            shadowsocks::config::ServerConfig::new(server, node.password.clone(), method)
                .context("invalid Shadowsocks key")?;
        }
        if self.groups.len() > 64
            || u32::from(self.proxy.port_base) + 63 > u32::from(u16::MAX)
            || self.proxy.port_base == 0
        {
            bail!("at most 64 groups and a valid port-base are required")
        }
        for group in &self.groups {
            if group.name.is_empty()
                || matches!(group.name.as_str(), "DIRECT" | "REJECT")
                || !names.insert(group.name.clone())
            {
                bail!("duplicate or reserved group name")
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
                if !names.contains(m) || !members.insert(m) {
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
        let targets: BTreeSet<_> = self.groups.iter().map(|g| g.name.as_str()).collect();
        let valid_via = |via: &str| via == "DIRECT" || targets.contains(via);
        let mut upstreams = BTreeSet::new();
        for upstream in &self.dns.upstreams {
            if !upstreams.insert(upstream.name.as_str())
                || upstream.servers.is_empty()
                || !valid_via(&upstream.via)
            {
                bail!("invalid DNS upstream")
            }
            for server in &upstream.servers {
                if server.parse::<Ipv4Addr>().is_err()
                    && server.parse::<std::net::SocketAddrV4>().is_err()
                {
                    bail!("DNS upstream server must be an IPv4 address (optionally :port)")
                }
                if server
                    .parse::<std::net::SocketAddrV4>()
                    .is_ok_and(|a| a.port() == 0)
                {
                    bail!("DNS upstream port must be nonzero")
                }
            }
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
        if let Some(api) = &self.api {
            if !api.unix_socket.is_absolute() || api.unix_socket.as_os_str().is_empty() {
                bail!("API Unix socket path must be absolute")
            }
            if let Some(listen) = api.listen {
                if listen.port() == 0 || listen.ip().is_multicast() || listen.ip().is_broadcast() {
                    bail!("API requires a unicast IPv4 address and a nonzero port")
                }
                if !api.allow_lan && (listen.ip().is_unspecified() || subnet.contains(listen.ip()))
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

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> String {
        std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../config.example.yaml"
        ))
        .unwrap()
    }
    #[test]
    fn example_and_kebab_case() {
        let c = Config::parse(&sample()).unwrap();
        assert_eq!(c.dns.listen_port, 53);
        assert_eq!(c.flow.tcp_idle, Duration::from_secs(7200));
        assert_eq!(c.routing.fwmark, 1);
    }
    #[test]
    fn management_api_defaults_ipv4_lan_boundary_and_token_schema() {
        assert!(Config::parse(&sample()).unwrap().api.is_none());
        let c = Config::parse(&format!("{}\napi: {{}}\n", sample())).unwrap();
        let api = c.api.unwrap();
        assert!(api.listen.is_none());
        assert_eq!(api.unix_socket, PathBuf::from("/run/xgateway/api.sock"));
        assert!(!api.allow_lan);
        assert!(api.metrics_auth);
        let token = "tokens: [{name: reader, role: read, token-file: /etc/xgateway/token}]";
        for listen in ["10.88.0.1:9090", "0.0.0.0:9090", "[::]:9090"] {
            assert!(
                Config::parse(&format!(
                    "{}\napi: {{listen: '{listen}', {token}}}\n",
                    sample()
                ))
                .is_err()
            );
        }
        assert!(
            Config::parse(&format!(
                "{}\napi: {{listen: '127.0.0.1:9090'}}\n",
                sample()
            ))
            .is_err()
        );
        assert!(
            Config::parse(&format!(
                "{}\napi: {{listen: '192.168.50.5:9090', {token}}}\n",
                sample()
            ))
            .is_ok()
        );
        assert!(
            Config::parse(&format!(
                "{}\napi: {{listen: '0.0.0.0:9090', allow-lan: true, {token}}}\n",
                sample()
            ))
            .is_ok()
        );
    }
    #[test]
    fn redacted_schema_never_returns_secrets_or_url_credentials() {
        let mut c = Config::parse(&sample()).unwrap();
        if let Some(provider) = c.rule_providers.values_mut().next() {
            provider.url = Some("https://user:secret@example.com/data?token=secret#secret".into());
        }
        let value = c.redacted_json();
        let text = value.to_string();
        assert!(!text.contains(&c.nodes[0].password));
        assert!(!text.contains("user:secret"));
        assert!(!text.contains("token=secret"));
        assert_eq!(value["nodes"][0]["has_secret"], true);
        assert_eq!(
            redact_url("https://user:pass@example.com/data?q=secret#frag"),
            "https://example.com/data"
        );
    }
    #[test]
    fn hex_mark() {
        assert_eq!(
            Config::parse(&sample().replace("fwmark: 1", "fwmark: 0x1"))
                .unwrap()
                .routing
                .fwmark,
            1
        );
    }
    #[test]
    fn lb_requires_strategy() {
        assert!(Config::parse(&sample().replace("    strategy: consistent-hashing\n", "")).is_err())
    }
    #[test]
    fn reject_unknown_and_bad_ranges() {
        assert!(Config::parse(&sample().replace("block-quic:", "typo:")).is_err());
        assert!(Config::parse(&sample().replace("10.88.0.100", "10.99.0.100")).is_err());
    }
    #[test]
    fn strict_boolean_and_string_names() {
        let c = Config::parse(
            &sample()
                .replace("name: proxy", "name: on")
                .replace("via: proxy", "via: on")
                .replace("MATCH,proxy", "MATCH,on"),
        )
        .unwrap();
        assert!(c.groups.iter().any(|g| g.name == "on"));
        assert!(Config::parse(&sample().replace("block-quic: true", "block-quic: on")).is_err())
    }
    #[test]
    fn cycle_and_no_password_logging() {
        assert!(
            Config::parse(&sample().replace("members: [hk1, jp1]", "members: [proxy]")).is_err()
        );
        let c = Config::parse(&sample()).unwrap();
        assert!(!format!("{c:?}").contains(&c.nodes[0].password));
    }
}
