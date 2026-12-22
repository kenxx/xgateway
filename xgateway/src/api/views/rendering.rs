//! Public JSON forms and schema-directed secret redaction.
use super::ReadMeta;
use crate::config::{Config, GroupKind, LbStrategy};
use serde_json::{Value, json};
use std::collections::BTreeMap;
pub fn with_meta(mut value: Value, meta: &ReadMeta) -> Value {
    if !value.is_object() {
        value = json!({"data":value});
    }
    value["meta"] = json!(meta);
    value
}
pub fn sanitize_url(value: &str) -> String {
    if let Ok(mut url) = reqwest::Url::parse(value) {
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.set_query(None);
        url.set_fragment(None);
        url.to_string()
    } else {
        value
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_owned()
    }
}
pub(super) fn duration_ms(value: std::time::Duration) -> u64 {
    value.as_millis().min(u128::from(u64::MAX)) as u64
}
pub(super) fn group_type(kind: &GroupKind) -> &'static str {
    match kind {
        GroupKind::Select { .. } => "select",
        GroupKind::Auto { .. } => "auto",
        GroupKind::Fallback { .. } => "fallback",
        GroupKind::Lb { .. } => "lb",
    }
}
pub(super) fn strategy_name(strategy: LbStrategy) -> &'static str {
    match strategy {
        LbStrategy::ConsistentHashing => "consistent-hashing",
        LbStrategy::RoundRobin => "round-robin",
    }
}
fn rule_kind(kind: &str) -> &str {
    match kind {
        "MATCH" => "final",
        "DOMAIN" => "domain",
        "DOMAIN-SUFFIX" => "domain_suffix",
        "DOMAIN-KEYWORD" => "domain_keyword",
        "DOMAIN-REGEX" => "domain_regex",
        "IP-CIDR" => "ip_cidr",
        "GEOIP" => "geoip",
        "GEOSITE" => "geosite",
        "RULE-SET" => "rule_set",
        _ => "unknown",
    }
}
fn named_target(name: &str) -> Value {
    match name {
        "DIRECT" => json!({"type":"direct"}),
        "REJECT" => json!({"type":"reject"}),
        _ => json!({"type":"group","name":name}),
    }
}
pub fn rule_row(generation: u32, index: u16, text: &str, counters: Value) -> Value {
    let kind = text.split(',').next().unwrap_or_default().trim();
    let target = text.rsplit(',').next().unwrap_or_default().trim();
    json!({"index":index,"text":text,"kind":rule_kind(kind),"config_generation":generation,"target":named_target(target),"counters":counters})
}
pub(super) fn empty_rule_counters() -> Value {
    // Missing attribution/sampler evidence is unknown, not a measured zero.
    json!({"dataplane_packets_total":null,"dataplane_l3_bytes_total":null,"flow_observations_created_total":null,
        "proxy_sessions_created_total":null,"proxy_sessions_closed_total":null,"proxy_sessions_open":null,
        "dns_decisions_total":null,"proxy_payload_from_client_total":null,"proxy_payload_to_client_total":null})
}

/// Schema-directed redaction: secret-bearing values are never serialized.
pub fn redacted_config(config: &Config) -> Value {
    let groups=config.groups.iter().map(|group|{
        let mut value=json!({"name":group.name,"type":group_type(&group.kind),"members":group.kind.members()});
        match &group.kind{
            GroupKind::Select{default,..}=>value["default"]=json!(default),
            GroupKind::Auto{url,interval,tolerance,..}=>{value["url"]=json!(sanitize_url(url));value["interval_ms"]=json!(duration_ms(*interval));value["tolerance_ms"]=json!(duration_ms(*tolerance));},
            GroupKind::Fallback{url,interval,..}=>{value["url"]=json!(sanitize_url(url));value["interval_ms"]=json!(duration_ms(*interval));},
            GroupKind::Lb{url,interval,strategy,..}=>{value["url"]=json!(sanitize_url(url));value["interval_ms"]=json!(duration_ms(*interval));value["strategy"]=json!(strategy_name(*strategy));},
        };value
    }).collect::<Vec<_>>();
    let lans = config
        .lans
        .iter()
        .map(|lan| {
            json!({
                "name":lan.name,"interface":lan.interface,"address":lan.address.to_string(),
                "dhcp":lan.dhcp.as_ref().map(|dhcp| json!({
                    "range":dhcp.range,"lease_ms":duration_ms(dhcp.lease),"static":dhcp.static_leases
                }))
            })
        })
        .collect::<Vec<_>>();
    let legacy_lan = (lans.len() == 1).then(|| json!({"interface":config.lans[0].interface,"address":config.lans[0].address.to_string()}));
    let legacy_dhcp = (lans.len() == 1).then(|| lans[0]["dhcp"].clone());
    json!({"api":config.api.as_ref().map(|api|json!({"listen":api.listen,"unix-socket":api.unix_socket,"ui-directory":api.ui_directory,"allow-lan":api.allow_lan,"metrics-auth":api.metrics_auth,"tokens":api.tokens.iter().map(|token|json!({"name":token.name,"role":token.role,"has_secret":true})).collect::<Vec<_>>()})),"lans":lans,"lan":legacy_lan,
        "wan":{"interface":config.wan.interface},"storage":{"path":config.storage.path},
        "routing":{"fwmark":config.routing.fwmark,"table":config.routing.table},
        "dhcp":legacy_dhcp,
        "dns":{"listen-port":config.dns.listen_port,"grace_ms":duration_ms(config.dns.grace),"default-upstream":config.dns.default_upstream,"policy":config.dns.policy,
            "upstreams":config.dns.upstreams.iter().map(|upstream|json!({"name":upstream.name,"servers":upstream.servers.iter().map(|server|sanitize_url(server)).collect::<Vec<_>>(),"via":upstream.via})).collect::<Vec<_>>()},
        "nodes":config.nodes.iter().map(|node|json!({"name":node.name,"type":node.node_type,"address":node.address,"method":node.method,"has_secret":!node.password.is_empty()})).collect::<Vec<_>>(),
        "groups":groups,"flow":{"tcp_idle_ms":duration_ms(config.flow.tcp_idle),"udp_idle_ms":duration_ms(config.flow.udp_idle),"group_drain_max_ms":duration_ms(config.flow.group_drain_max)},
        "proxy":{"port-base":config.proxy.port_base,"block-quic":config.proxy.block_quic},
        "rule-providers":config.rule_providers.iter().map(|(name,provider)|(name.clone(),json!({"type":provider.provider_type,"behavior":provider.behavior,"path":provider.path,"url":provider.url.as_deref().map(sanitize_url),"interval_ms":duration_ms(provider.interval),"via":provider.via}))).collect::<BTreeMap<_,_>>(),"rules":config.rules})
}
