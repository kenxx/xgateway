//! Time-budgeted sysctl, policy-route and nftables observations.
use super::{
    HostManager, HostSnapshot, SysctlObservation,
    commands::MissingTable,
    nftables::{expected_nft_json, nft_digest},
};
use crate::config::Config;
use serde_json::{Value, json};
use std::time::Duration;
pub fn sysctl_expectations(config: &Config) -> Vec<(String, String, String)> {
    let mut expected = vec![
        (
            "net.ipv4.ip_forward".into(),
            "/proc/sys/net/ipv4/ip_forward".into(),
            "1".into(),
        ),
        (
            "net.ipv4.conf.all.rp_filter".into(),
            "/proc/sys/net/ipv4/conf/all/rp_filter".into(),
            "0".into(),
        ),
    ];
    expected.extend(config.lans.iter().map(|lan| {
        (
            format!("net.ipv4.conf.{}.rp_filter", lan.interface),
            format!("/proc/sys/net/ipv4/conf/{}/rp_filter", lan.interface),
            "0".into(),
        )
    }));
    expected
}

/// JSON canonicalization retains rule order and semantics, excluding kernel observations.
impl HostManager {
    pub async fn snapshot(&self, generation: u32) -> HostSnapshot {
        self.snapshot_with_budget(generation, Duration::from_secs(5))
            .await
    }
    pub async fn snapshot_with_budget(&self, generation: u32, budget: Duration) -> HostSnapshot {
        let budget = budget.min(Duration::from_secs(5));
        let checked_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let inspect = async {
            let mut sysctl = Vec::new();
            for (key, path, expected) in sysctl_expectations(&self.config) {
                let original = self.ownership.original(&key).await.ok().flatten();
                let (actual, error) = match self.executor.read(&path).await {
                    Ok(value) => (Some(value), None),
                    Err(error) => (None, Some(error.to_string())),
                };
                let in_sync = actual.as_ref().map(|value| value == &expected);
                sysctl.push(SysctlObservation {
                    key,
                    expected,
                    actual,
                    original,
                    in_sync,
                    error,
                });
            }
            let table = self.config.routing.table.to_string();
            let rule_args = ["-4", "-N", "-j", "rule", "list"];
            let route_args = ["-4", "-N", "-j", "route", "list", "table", &table];
            let nft_args = ["-j", "list", "table", "inet", "xgateway"];
            let (rules, routes, nft, lan_interfaces) = tokio::join!(
                self.command_json("ip", &rule_args),
                self.command_json("ip", &route_args),
                self.command_json("nft", &nft_args),
                self.inspect_lan_interfaces()
            );
            let expected_rule = json!({"priority":100,"fwmark":self.config.routing.fwmark,"table":self.config.routing.table});
            let rule_present = rules.as_ref().ok().and_then(Value::as_array).map(|rules| {
                rules
                    .iter()
                    .any(|rule| policy_rule_matches(rule, &self.config))
            });
            let route_present = routes
                .as_ref()
                .ok()
                .and_then(Value::as_array)
                .map(|routes| routes.iter().any(local_route_matches));
            let routing_sync = combine([rule_present, route_present]);
            let policy_routing = json!({"expected":{"rule":expected_rule,"route":{"type":"local","dst":"default","dev":"lo","table":self.config.routing.table}},"actual":{"rules":rules.as_ref().ok(),"routes":routes.as_ref().ok()},"rule_present":rule_present,"route_present":route_present,"in_sync":routing_sync,"error":rules.as_ref().err().map(ToString::to_string).or_else(||routes.as_ref().err().map(ToString::to_string))});
            let expected = expected_nft_json(&self.config, self.metrics)
                .expect("validated host configuration");
            let expected_digest = nft_digest(&expected);
            let actual_digest = nft.as_ref().ok().map(nft_digest);
            let nft_present = if nft.is_ok() {
                Some(true)
            } else if nft
                .as_ref()
                .err()
                .is_some_and(|e| e.downcast_ref::<MissingTable>().is_some())
            {
                Some(false)
            } else {
                None
            };
            let nft_sync = actual_digest
                .as_ref()
                .map(|digest| digest == &expected_digest)
                .or_else(|| (nft_present == Some(false)).then_some(false));
            let nftables = json!({"table":"inet xgateway","expected_digest":expected_digest,"actual_digest":actual_digest,"present":nft_present,"in_sync":nft_sync,"error":nft.as_ref().err().map(ToString::to_string)});
            let in_sync = combine(
                sysctl
                    .iter()
                    .map(|s| s.in_sync)
                    .chain(lan_interfaces.iter().map(|lan| lan["in_sync"].as_bool()))
                    .chain([routing_sync, nft_sync]),
            );
            HostSnapshot {
                checked_at: checked_at.clone(),
                config_generation: generation,
                in_sync,
                sysctl,
                lan_interfaces,
                policy_routing,
                nftables,
                tc: vec![],
                termination_enforcement: json!({"attached":null,"map_pinned":null,"error":"dataplane attachment inspection must be supplied by runtime"}),
                bpf_maps: vec![],
            }
        };
        match tokio::time::timeout(budget, inspect).await {
            Ok(snapshot) => snapshot,
            Err(_) => HostSnapshot {
                checked_at,
                config_generation: generation,
                in_sync: None,
                sysctl: sysctl_expectations(&self.config)
                    .into_iter()
                    .map(|(key, _, expected)| SysctlObservation {
                        key,
                        expected,
                        actual: None,
                        original: None,
                        in_sync: None,
                        error: Some("host inspection exceeded 5 second budget".into()),
                    })
                    .collect(),
                lan_interfaces: self.config.lans.iter().map(|lan| json!({
                    "name":lan.name,"interface":lan.interface,"expected_address":lan.address.to_string(),
                    "address_present":null,"link_up":null,"address_owned":null,"link_owned":null,
                    "wan_overlap":null,"in_sync":null,"error":"inspection timeout"
                })).collect(),
                policy_routing: json!({"actual":null,"in_sync":null,"error":"inspection timeout"}),
                nftables: json!({"actual_digest":null,"in_sync":null,"error":"inspection timeout"}),
                tc: vec![],
                termination_enforcement: json!({"attached":null,"error":"inspection timeout"}),
                bpf_maps: vec![],
            },
        }
    }
}
pub(super) fn numeric_u32(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .or_else(|| {
            value.as_str().and_then(|s| {
                s.strip_prefix("0x")
                    .map_or_else(|| s.parse().ok(), |s| u32::from_str_radix(s, 16).ok())
            })
        })
}
pub(super) fn policy_rule_matches(rule: &Value, config: &Config) -> bool {
    numeric_u32(&rule["priority"]) == Some(100)
        && numeric_u32(&rule["fwmark"]) == Some(config.routing.fwmark)
        && numeric_u32(&rule["table"]) == Some(config.routing.table)
        && rule
            .get("fwmask")
            .is_none_or(|mask| numeric_u32(mask) == Some(u32::MAX))
}
pub(super) fn local_route_matches(route: &Value) -> bool {
    // `ip -N -j` can emit RTN_LOCAL as a numeric string instead of "local".
    let local =
        route["type"] == "local" || numeric_u32(&route["type"]) == Some(u32::from(libc::RTN_LOCAL));
    local && route["dst"] == "default" && route["dev"] == "lo"
}
pub(super) fn combine(values: impl IntoIterator<Item = Option<bool>>) -> Option<bool> {
    let mut unknown = false;
    for value in values {
        match value {
            Some(false) => return Some(false),
            None => unknown = true,
            Some(true) => {}
        }
    }
    if unknown { None } else { Some(true) }
}
