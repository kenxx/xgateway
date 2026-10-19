//! Ordered rule and packet previews, including explicit DNS diagnostic answers.
use super::{
    Query, ReadView, ViewError,
    query::{bool_query, domain_query, enum_query, ipv4_query, validate_query},
    rendering::with_meta,
};
use crate::rules::Decision;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

impl ReadView {
    pub fn match_preview(&self, query: &MatchQuery) -> Result<Value, ViewError> {
        if query.resolve {
            return Err(ViewError::new(
                503,
                "dependency_unavailable",
                "independent DNS diagnostic resolution was not supplied",
            ));
        }
        let domain = query.domain.as_deref();
        let mut effective_source = "ordered_rules";
        let mut post_action = "normal";
        let mut mapping = Value::Null;
        let scope;
        let mut decision;
        let mut blocking_rules = vec![];
        let mut missing_inputs = vec![];
        let mut matched_known = true;
        if let Some(ip) = query.ip {
            if domain.is_some() {
                scope = "ordered_rule_decision";
                decision = self.rules.decide(domain, ip);
            } else {
                scope = if query.protocol.is_some() && query.dst_port.is_some() {
                    "packet_preview"
                } else {
                    "rule_lookup"
                };
                decision = self.rules.ip_decision(ip);
                effective_source = if self
                    .rules
                    .cidrs()
                    .iter()
                    .any(|(network, _)| network.contains(&ip))
                {
                    "cidr"
                } else {
                    "default"
                };
                if let Some(row) = self.dns_mappings.iter().find(|row| {
                    row["ip"] == ip.to_string()
                        && row["ttl_remaining_ms"].as_u64().is_some_and(|ttl| ttl > 0)
                }) && let Some(target) = target_code(&row["target"], &self.targets)
                {
                    let rule_id = row["rule"]["index"]
                        .as_u64()
                        .and_then(|value| u16::try_from(value).ok());
                    matched_known = rule_id.is_some();
                    decision = Decision {
                        target,
                        rule_id: rule_id.unwrap_or(u16::MAX),
                    };
                    effective_source = "dns_ip";
                    mapping = row.clone();
                }
                if scope == "packet_preview" {
                    let destination_lan = self
                        .config
                        .lans
                        .iter()
                        .find(|lan| lan.address.contains(&ip));
                    let gateway_lan = self.config.lans.iter().find(|lan| ip == lan.address.addr());
                    let ingress_lan = if self.config.lans.len() == 1 {
                        self.config.lans.first()
                    } else {
                        query.client_ip.and_then(|client| {
                            self.config
                                .lans
                                .iter()
                                .find(|lan| lan.address.contains(&client))
                        })
                    };
                    let gateway_dns = query.dst_port == Some(53) && gateway_lan.is_some();
                    if gateway_dns && ingress_lan.is_none() {
                        effective_source = "packet_exception";
                        post_action = "undetermined";
                        missing_inputs.push("client_ip");
                        matched_known = false;
                    } else if gateway_dns && ingress_lan.map(|lan| lan.address.addr()) == Some(ip) {
                        effective_source = "packet_exception";
                        post_action = "assign_dns_listener";
                        matched_known = false;
                    } else if destination_lan.is_some() {
                        effective_source = "packet_exception";
                        post_action = if gateway_lan.is_some() {
                            "pass_gateway_lan"
                        } else {
                            "pass_lan_route"
                        };
                        decision.target = 0;
                        matched_known = false;
                    } else if query.dst_port == Some(53) {
                        effective_source = "packet_exception";
                        post_action = "assign_dns_listener";
                        matched_known = false;
                    } else if query.protocol.as_deref() == Some("udp")
                        && query.dst_port == Some(443)
                        && decision.target >= 2
                        && self.config.proxy.block_quic
                    {
                        post_action = "drop_quic";
                    }
                }
            }
        } else {
            scope = "domain_only";
            decision = self
                .rules
                .domain_decision(domain.expect("validated domain"))
                .unwrap_or_else(|| self.rules.default_decision());
            blocking_rules = self
                .rules
                .cidrs()
                .iter()
                .filter(|(_, ip_decision)| ip_decision.rule_id < decision.rule_id)
                .map(|(_, decision)| decision.rule_id)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
        }
        if !blocking_rules.is_empty() {
            missing_inputs.push("ip");
        }
        let incomplete = !missing_inputs.is_empty();
        let target = if incomplete {
            Value::Null
        } else if post_action == "assign_dns_listener" {
            json!({"type":"dns"})
        } else {
            self.target(decision.target)
        };
        let matched = if !incomplete && matched_known && effective_source == "dns_ip" {
            mapping["rule"].clone()
        } else if incomplete || !matched_known {
            Value::Null
        } else {
            self.rules
                .rule_labels()
                .get(usize::from(decision.rule_id))
                .map_or(
                    Value::Null,
                    |text| json!({"index":decision.rule_id,"text":text}),
                )
        };
        let node_preview = if incomplete || post_action == "assign_dns_listener" {
            json!({"status":"not_applicable","node":null,"target":null,"candidates":[],"missing_inputs":[],"reason":null,"trace":[]})
        } else if let Some(name) = self.targets.get(&decision.target) {
            let effective_domain = domain.or_else(|| mapping["domain"].as_str());
            self.preview_node(name, query.client_ip, query.ip, effective_domain)
        } else if decision.target <= 1 {
            let name = if decision.target == 0 {
                "DIRECT"
            } else {
                "REJECT"
            };
            json!({"status":"not_applicable","node":null,"target":{"type":if decision.target == 0 {"direct"}else{"reject"},"name":name},"candidates":[name],"missing_inputs":[],"reason":null,"trace":[]})
        } else {
            json!({"status":"not_applicable","node":null,"target":null,"candidates":[],"missing_inputs":[],"reason":null,"trace":[]})
        };
        Ok(with_meta(
            json!({"config_generation":self.meta.config_generation,"control_revision":self.meta.control_revision.to_string(),
            "input":{"domain":query.domain,"ip":query.ip,"client_ip":query.client_ip,"protocol":query.protocol,"dst_port":query.dst_port},
            "scope":scope,"match_status":if incomplete {"incomplete"} else {"determined"},"matched":matched,
            "missing_inputs":missing_inputs,"blocking_rules":blocking_rules,
            "target":target,"decision_generation":if effective_source=="dns_ip" {mapping["config_generation"].clone()}else{json!(self.meta.config_generation)},"effective_source":effective_source,"post_decision_action":post_action,"dns_mapping":mapping,
            "trace":node_preview["trace"],"node_preview":node_preview}),
            &self.meta,
        ))
    }

    pub fn match_resolved(
        &self,
        query: &MatchQuery,
        addresses: &[Ipv4Addr],
        truncated: bool,
        diagnostic: Value,
    ) -> Result<Value, ViewError> {
        let mut branch = query.clone();
        branch.resolve = false;
        let results = addresses
            .iter()
            .take(32)
            .map(|ip| {
                branch.ip = Some(*ip);
                self.match_preview(&branch)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(with_meta(
            json!({"input":{"domain":query.domain,"resolve":true},"config_generation":self.meta.config_generation,
            "control_revision":self.meta.control_revision.to_string(),"scope":"diagnostic_dns_resolution","answers":results,
            "truncated":truncated||addresses.len()>32,"diagnostic":diagnostic}),
            &self.meta,
        ))
    }

    fn target(&self, target: u16) -> Value {
        match target {
            0 => json!({"type":"direct"}),
            1 => json!({"type":"reject"}),
            _ => self.targets.get(&target).map_or(
                json!({"type":"unknown"}),
                |name| json!({"type":"group","name":name}),
            ),
        }
    }
}
#[derive(Clone, Debug, Default)]
pub struct MatchQuery {
    pub domain: Option<String>,
    pub ip: Option<Ipv4Addr>,
    pub client_ip: Option<Ipv4Addr>,
    pub protocol: Option<String>,
    pub dst_port: Option<u16>,
    pub resolve: bool,
}
impl MatchQuery {
    pub fn parse(query: &Query) -> Result<Self, ViewError> {
        validate_query(
            query,
            &[
                "domain",
                "ip",
                "client_ip",
                "protocol",
                "dst_port",
                "resolve",
            ],
        )?;
        // match is a single resource: list controls are not valid here.
        if query.contains_key("limit") || query.contains_key("cursor") {
            return Err(ViewError::invalid(
                "pagination is not supported for rule preview",
            ));
        }
        enum_query(query, "protocol", &["tcp", "udp"])?;
        let domain = domain_query(query, "domain")?;
        let ip = ipv4_query(query, "ip")?;
        let client_ip = ipv4_query(query, "client_ip")?;
        let resolve = bool_query(query, "resolve")?.unwrap_or(false);
        if domain.is_none() && ip.is_none() {
            return Err(ViewError::invalid("domain or ip is required"));
        }
        if resolve && (domain.is_none() || ip.is_some()) {
            return Err(ViewError::invalid(
                "resolve requires domain and does not accept ip",
            ));
        }
        let dst_port = query
            .get("dst_port")
            .map(|port| {
                port.parse::<u16>()
                    .map_err(|_| ViewError::invalid("invalid destination port"))
            })
            .transpose()?;
        if dst_port == Some(0) {
            return Err(ViewError::invalid("destination port must be 1..65535"));
        }
        Ok(Self {
            domain,
            ip,
            client_ip,
            protocol: query.get("protocol").cloned(),
            dst_port,
            resolve,
        })
    }
}

fn target_code(value: &Value, targets: &BTreeMap<u16, String>) -> Option<u16> {
    match value["type"].as_str()? {
        "direct" => Some(0),
        "reject" => Some(1),
        "group" => targets
            .iter()
            .find(|(_, name)| value["name"] == **name)
            .map(|(code, _)| *code),
        _ => None,
    }
}
