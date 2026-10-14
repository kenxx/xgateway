//! Captured read models. Rendering and preview never select a live node or write
//! a dataplane, resolver, health, selection, or statistics object.
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    config::{Config, GroupKind, LbStrategy},
    rules::{Decision, Rules},
};

pub type Query = BTreeMap<String, String>;

#[derive(Clone, Debug, Serialize)]
pub struct ReadMeta {
    pub instance_id: String,
    pub config_generation: u32,
    #[serde(serialize_with = "decimal")]
    pub control_revision: u64,
    pub observed_at: String,
    pub updating: bool,
}
fn decimal<S: serde::Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&value.to_string())
}

#[derive(Clone, Debug)]
pub struct ViewError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Value,
}
impl ViewError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: Value::Null,
        }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_argument", message)
    }
}
impl std::fmt::Display for ViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ViewError {}

#[derive(Clone, Debug)]
pub struct GroupSnapshot {
    pub selected: Option<String>,
    pub selected_source: String,
    pub selection_revision: u64,
    pub listen_port: Option<u16>,
    pub proxy_sessions_open: u64,
    pub flow_observations: Option<usize>,
}
impl Default for GroupSnapshot {
    fn default() -> Self {
        Self {
            selected: None,
            selected_source: "default".into(),
            selection_revision: 0,
            listen_port: None,
            proxy_sessions_open: 0,
            flow_observations: None,
        }
    }
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct NodeHealthSnapshot {
    pub up: Option<bool>,
    pub latency_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub last_checked_at: Option<String>,
    pub next_check_at: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CapturedList {
    pub items: Vec<Value>,
    pub consistency: &'static str,
    pub complete: bool,
    pub truncation_reason: Option<String>,
    pub extra: Value,
}
impl CapturedList {
    pub fn new(items: Vec<Value>, consistency: &'static str) -> Self {
        Self {
            items,
            consistency,
            complete: true,
            truncation_reason: None,
            extra: json!({}),
        }
    }
}

pub struct ReadView {
    pub meta: ReadMeta,
    pub config: Arc<Config>,
    pub rules: Arc<Rules>,
    pub historical_rules: BTreeMap<u32, Arc<Rules>>,
    pub historical_rule_rows: BTreeMap<u32, Vec<Value>>,
    pub targets: BTreeMap<u16, String>,
    pub groups: BTreeMap<String, GroupSnapshot>,
    pub node_health: BTreeMap<String, NodeHealthSnapshot>,
    pub node_definition_ids: BTreeMap<String, String>,
    /// Payload totals keyed by immutable node definition identity.
    pub node_counters: BTreeMap<String, (u64, u64)>,
    pub node_sessions_open: BTreeMap<String, u64>,
    pub system: Value,
    pub health: Value,
    pub host: Value,
    pub config_summary: Value,
    pub persistent_overrides: Value,
    pub stats: Value,
    pub providers: Vec<Value>,
    pub flows: Vec<Value>,
    pub dns_mappings: Vec<Value>,
    pub dns_cache: Vec<Value>,
    pub dns_upstreams: Vec<Value>,
    pub dhcp_leases: Vec<Value>,
    pub dhcp_pool: Value,
    pub draining_groups: Vec<Value>,
    pub draining_nodes: Vec<Value>,
    pub rule_counters: BTreeMap<(u32, u16), Value>,
    /// Collection limitations reported by the bridge, keyed by endpoint.
    pub scan_limits: BTreeMap<String, String>,
}
impl ReadView {
    pub fn new(
        meta: ReadMeta,
        config: Arc<Config>,
        rules: Arc<Rules>,
        targets: BTreeMap<u16, String>,
    ) -> Self {
        Self {
            meta,
            config,
            rules,
            targets,
            historical_rules: BTreeMap::new(),
            historical_rule_rows: BTreeMap::new(),
            groups: BTreeMap::new(),
            node_health: BTreeMap::new(),
            node_definition_ids: BTreeMap::new(),
            node_counters: BTreeMap::new(),
            node_sessions_open: BTreeMap::new(),
            system: json!({}),
            health: json!({}),
            host: json!({}),
            config_summary: json!({}),
            persistent_overrides: json!({}),
            stats: json!({}),
            providers: vec![],
            flows: vec![],
            dns_mappings: vec![],
            dns_cache: vec![],
            dns_upstreams: vec![],
            dhcp_leases: vec![],
            dhcp_pool: json!({}),
            draining_groups: vec![],
            draining_nodes: vec![],
            rule_counters: BTreeMap::new(),
            scan_limits: BTreeMap::new(),
        }
    }

    pub fn object(&self, endpoint: &str, query: &Query) -> Result<Value, ViewError> {
        if query.contains_key("limit") || query.contains_key("cursor") {
            return Err(ViewError::invalid(
                "pagination is not supported for a single resource",
            ));
        }
        let result = match endpoint {
            "/system" => {
                validate_query(query, &[])?;
                self.system.clone()
            }
            "/system/health" => {
                validate_query(query, &[])?;
                self.health.clone()
            }
            "/system/host" => {
                validate_query(query, &[])?;
                self.host.clone()
            }
            "/stats" => {
                validate_query(query, &[])?;
                self.stats.clone()
            }
            "/config" => {
                validate_query(query, &[])?;
                let mut result = self.config_summary.clone();
                if !result.is_object() {
                    result = json!({});
                }
                result["config"] = redacted_config(&self.config);
                result["persistent_overrides"] = self.persistent_overrides.clone();
                result["config_generation"] = json!(self.meta.config_generation);
                result
            }
            "/rules/match" => return self.match_preview(&MatchQuery::parse(query)?),
            _ if endpoint.starts_with("/groups/") => {
                validate_query(query, &["generation"])?;
                let name = &endpoint[8..];
                let generation = parse_generation(query)?.unwrap_or(self.meta.config_generation);
                self.group_rows()
                    .into_iter()
                    .chain(self.draining_groups.clone())
                    .find(|row| row["name"] == name && row["config_generation"] == generation)
                    .ok_or_else(|| {
                        ViewError::new(404, "group_not_found", "proxy group not found")
                    })?
            }
            _ if endpoint.starts_with("/nodes/") => {
                validate_query(query, &["generation"])?;
                let name = &endpoint[7..];
                let generation = parse_generation(query)?.unwrap_or(self.meta.config_generation);
                self.node_rows()
                    .into_iter()
                    .chain(self.draining_nodes.clone())
                    .find(|row| row["name"] == name && row["config_generation"] == generation)
                    .ok_or_else(|| ViewError::new(404, "node_not_found", "node not found"))?
            }
            _ => return Err(ViewError::new(404, "not_found", "read resource not found")),
        };
        Ok(with_meta(result, &self.meta))
    }

    pub fn list(&self, endpoint: &str, query: &Query) -> Result<CapturedList, ViewError> {
        let (mut items, consistency) = match endpoint {
            "/groups" => {
                validate_query(query, &["status", "type", "name"])?;
                enum_query(query, "status", &["active", "draining"])?;
                enum_query(query, "type", &["select", "auto", "fallback", "lb"])?;
                (
                    if query.get("status").is_some_and(|value| value == "draining") {
                        self.draining_groups.clone()
                    } else {
                        self.group_rows()
                    },
                    "config_snapshot",
                )
            }
            "/nodes" => {
                validate_query(query, &["status", "up", "health"])?;
                enum_query(query, "status", &["active", "draining"])?;
                bool_query(query, "up")?;
                enum_query(query, "health", &["unknown"])?;
                if query.contains_key("up") && query.contains_key("health") {
                    return Err(ViewError::invalid(
                        "up and health filters are mutually exclusive",
                    ));
                }
                (
                    if query.get("status").is_some_and(|value| value == "draining") {
                        self.draining_nodes.clone()
                    } else {
                        self.node_rows()
                    },
                    "config_snapshot",
                )
            }
            "/rules" => {
                validate_query(query, &["generation", "target"])?;
                let generation = parse_generation(query)?.unwrap_or(self.meta.config_generation);
                let rules = if generation == self.meta.config_generation {
                    Some(&self.rules)
                } else {
                    self.historical_rules.get(&generation)
                };
                let items = if let Some(rules) = rules {
                    rules
                        .rule_labels()
                        .iter()
                        .enumerate()
                        .map(|(index, text)| {
                            rule_row(
                                generation,
                                index as u16,
                                text,
                                self.rule_counters
                                    .get(&(generation, index as u16))
                                    .cloned()
                                    .unwrap_or_else(empty_rule_counters),
                            )
                        })
                        .collect()
                } else if let Some(rows) = self.historical_rule_rows.get(&generation) {
                    rows.iter()
                        .map(|row| {
                            let mut row = row.clone();
                            if let Some(index) = row["index"]
                                .as_u64()
                                .and_then(|index| u16::try_from(index).ok())
                            {
                                row["counters"] = self
                                    .rule_counters
                                    .get(&(generation, index))
                                    .cloned()
                                    .unwrap_or_else(empty_rule_counters);
                            }
                            row
                        })
                        .collect()
                } else {
                    return Err(ViewError::new(
                        404,
                        "not_found",
                        "rule generation is not retained",
                    ));
                };
                (items, "config_snapshot")
            }
            "/rule-providers" => {
                validate_query(query, &[])?;
                (self.providers.clone(), "config_snapshot")
            }
            "/flows" => {
                validate_query(
                    query,
                    &[
                        "kind",
                        "protocol",
                        "client_ip",
                        "destination_ip",
                        "target",
                        "node",
                        "config_generation",
                        "stale",
                        "state",
                    ],
                )?;
                enum_query(query, "kind", &["proxy_session", "flow_observation"])?;
                enum_query(query, "protocol", &["tcp", "udp"])?;
                enum_query(
                    query,
                    "state",
                    &["connecting", "active", "terminating", "closed", "observed"],
                )?;
                ipv4_query(query, "client_ip")?;
                ipv4_query(query, "destination_ip")?;
                bool_query(query, "stale")?;
                integer_query(query, "config_generation")?;
                (self.flows.clone(), "bounded_scan")
            }
            "/dns/mappings" => {
                validate_query(query, &["ip", "domain", "target", "conflict"])?;
                ipv4_query(query, "ip")?;
                domain_query(query, "domain")?;
                bool_query(query, "conflict")?;
                (self.dns_mappings.clone(), "bounded_scan")
            }
            "/dns/cache" => {
                validate_query(query, &["domain", "type", "upstream"])?;
                domain_query(query, "domain")?;
                if let Some(kind) = query.get("type") {
                    kind.parse::<hickory_proto::rr::RecordType>()
                        .map_err(|_| ViewError::invalid("invalid DNS record type"))?;
                }
                (self.dns_cache.clone(), "bounded_scan")
            }
            "/dns/upstreams" => {
                validate_query(query, &[])?;
                (self.dns_upstreams.clone(), "config_snapshot")
            }
            "/dhcp/leases" => {
                validate_query(query, &["mac", "ip", "kind"])?;
                ipv4_query(query, "ip")?;
                if let Some(mac) = query.get("mac") {
                    crate::store::normalize_mac(mac)
                        .map_err(|_| ViewError::invalid("invalid MAC address"))?;
                }
                enum_query(query, "kind", &["lease", "reservation", "guard"])?;
                (self.dhcp_leases.clone(), "database_snapshot")
            }
            _ => return Err(ViewError::new(404, "not_found", "list resource not found")),
        };
        items.retain(|item| matches_filters(endpoint, item, query, self.meta.config_generation));
        sort_rows(endpoint, &mut items);
        let mut result = CapturedList::new(items, consistency);
        if let Some(reason) = self.scan_limits.get(endpoint) {
            result.complete = false;
            result.truncation_reason = Some(reason.clone());
        }
        if endpoint == "/dhcp/leases" {
            result.extra["pool"] = self.dhcp_pool.clone();
        }
        if endpoint == "/rules" {
            result.extra["config_generation"] =
                json!(parse_generation(query)?.unwrap_or(self.meta.config_generation));
            result.extra["counter_epoch"] = json!(format!("ctr_{}", self.meta.instance_id));
            result.extra["dataplane_scope"] = json!("lan_ingress");
        }
        Ok(result)
    }

    fn group_rows(&self) -> Vec<Value> {
        self.config.groups.iter().map(|group| {
            let state = self.groups.get(&group.name).cloned().unwrap_or_default();
            let mut row = json!({"name":group.name,"config_generation":self.meta.config_generation,
                "type":group_type(&group.kind),"members":group.kind.members(),"status":"active",
                "selected":if matches!(group.kind,GroupKind::Lb{..}){None}else{state.selected.clone()},"selected_source":state.selected_source,
                "selection_revision":if self.meta.updating{None}else{Some(state.selection_revision.to_string())},"drain_deadline":null,
                "listen_port":state.listen_port,"proxy_sessions_open":state.proxy_sessions_open,
                "flow_observations":{"count":state.flow_observations,"approximate":true},
                "resolution":self.preview_node(&group.name,None,None,None)});
            match &group.kind {
                GroupKind::Select { default, .. } => row["default"] = json!(default),
                GroupKind::Auto { url, interval, tolerance, .. } => {
                    row["probe_url"] = json!(sanitize_url(url)); row["interval_ms"] = json!(duration_ms(*interval));
                    row["tolerance_ms"] = json!(duration_ms(*tolerance));
                },
                GroupKind::Fallback { url, interval, .. } => {
                    row["probe_url"] = json!(sanitize_url(url)); row["interval_ms"] = json!(duration_ms(*interval));
                },
                GroupKind::Lb { url, interval, strategy, .. } => {
                    row["strategy"] = json!(strategy_name(*strategy)); row["probe_url"] = json!(sanitize_url(url));
                    row["interval_ms"] = json!(duration_ms(*interval));
                },
            }
            if !matches!(group.kind, GroupKind::Select { .. }) {
                row["available_members"] = json!(group.kind.members().iter().filter(|member| self.usable(member, &mut BTreeSet::new())).collect::<Vec<_>>());
            }
            row
        }).collect()
    }

    fn node_rows(&self) -> Vec<Value> {
        self.config.nodes.iter().map(|node| {
            let address = node.address.rsplit_once(':');
            let health = self.node_health.get(&node.name).cloned().unwrap_or_default();
            json!({"name":node.name,"config_generation":self.meta.config_generation,"status":"active",
                "definition_id":self.node_definition_ids.get(&node.name),"type":node.node_type,
                "server":address.map(|(host,_)|host).unwrap_or(&node.address),
                "port":address.and_then(|(_,port)|port.parse::<u16>().ok()),"cipher":node.method,"health":health,
                "used_by":self.config.groups.iter().filter(|group|self.references_node(&group.name,&node.name,&mut BTreeSet::new())).map(|group|&group.name).collect::<Vec<_>>(),
                "proxy_sessions_open":self.node_definition_ids.get(&node.name).and_then(|id|self.node_sessions_open.get(id)),
                "payload_from_client_total":self.node_definition_ids.get(&node.name).and_then(|id|self.node_counters.get(id)).map(|counts|counts.0.to_string()),"payload_to_client_total":self.node_definition_ids.get(&node.name).and_then(|id|self.node_counters.get(id)).map(|counts|counts.1.to_string())})
        }).collect()
    }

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
                    if ip == self.config.lan.address.addr() {
                        effective_source = "packet_exception";
                        post_action = "pass_gateway_lan";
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
        let incomplete = !blocking_rules.is_empty();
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
            json!({"status":"not_applicable","node":null,"candidates":[],"missing_inputs":[],"reason":null,"trace":[]})
        } else if let Some(name) = self.targets.get(&decision.target) {
            let effective_domain = domain.or_else(|| mapping["domain"].as_str());
            self.preview_node(name, query.client_ip, query.ip, effective_domain)
        } else {
            json!({"status":"not_applicable","node":null,"candidates":[],"missing_inputs":[],"reason":null,"trace":[]})
        };
        Ok(with_meta(
            json!({"config_generation":self.meta.config_generation,"control_revision":self.meta.control_revision.to_string(),
            "input":{"domain":query.domain,"ip":query.ip,"client_ip":query.client_ip,"protocol":query.protocol,"dst_port":query.dst_port},
            "scope":scope,"match_status":if incomplete {"incomplete"} else {"determined"},"matched":matched,
            "missing_inputs":if incomplete {vec!["ip"]}else{vec![]},"blocking_rules":blocking_rules,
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

    pub fn preview_node(
        &self,
        name: &str,
        client: Option<Ipv4Addr>,
        destination: Option<Ipv4Addr>,
        domain: Option<&str>,
    ) -> Value {
        let mut trace = vec![];
        let result = self.resolve_preview(
            name,
            client,
            destination,
            domain,
            &mut trace,
            &mut BTreeSet::new(),
        );
        json!({"status":result.status,"node":result.node,"candidates":result.candidates,
            "missing_inputs":result.missing,"reason":result.reason,"trace":trace})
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
    fn references_node(&self, name: &str, node: &str, seen: &mut BTreeSet<String>) -> bool {
        if name == node {
            return true;
        }
        if !seen.insert(name.to_owned()) {
            return false;
        }
        let found = self
            .config
            .groups
            .iter()
            .find(|group| group.name == name)
            .is_some_and(|group| {
                group
                    .kind
                    .members()
                    .iter()
                    .any(|member| self.references_node(member, node, seen))
            });
        seen.remove(name);
        found
    }
    fn usable(&self, name: &str, seen: &mut BTreeSet<String>) -> bool {
        if !seen.insert(name.to_owned()) {
            return false;
        }
        let result = if self.config.nodes.iter().any(|node| node.name == name) {
            self.node_health.get(name).and_then(|health| health.up) != Some(false)
        } else if let Some(group) = self.config.groups.iter().find(|group| group.name == name) {
            match &group.kind {
                GroupKind::Select { default, .. } => self.usable(
                    self.groups
                        .get(name)
                        .and_then(|state| state.selected.as_deref())
                        .unwrap_or(default),
                    seen,
                ),
                _ => group
                    .kind
                    .members()
                    .iter()
                    .any(|member| self.usable(member, seen)),
            }
        } else {
            false
        };
        seen.remove(name);
        result
    }
    fn leaves(&self, name: &str, result: &mut BTreeSet<String>, seen: &mut BTreeSet<String>) {
        if !seen.insert(name.to_owned()) {
            return;
        }
        if self.config.nodes.iter().any(|node| node.name == name)
            && self.usable(name, &mut BTreeSet::new())
        {
            result.insert(name.to_owned());
        } else if let Some(group) = self.config.groups.iter().find(|group| group.name == name) {
            match &group.kind {
                GroupKind::Select { default, .. } => self.leaves(
                    self.groups
                        .get(name)
                        .and_then(|state| state.selected.as_deref())
                        .unwrap_or(default),
                    result,
                    seen,
                ),
                _ => {
                    for member in group.kind.members() {
                        self.leaves(member, result, seen);
                    }
                }
            }
        }
        seen.remove(name);
    }
    fn resolve_preview(
        &self,
        name: &str,
        client: Option<Ipv4Addr>,
        destination: Option<Ipv4Addr>,
        domain: Option<&str>,
        trace: &mut Vec<Value>,
        seen: &mut BTreeSet<String>,
    ) -> Preview {
        if !seen.insert(name.to_owned()) {
            return Preview::unavailable("group_cycle");
        }
        let result = if self.config.nodes.iter().any(|node| node.name == name) {
            if self.usable(name, &mut BTreeSet::new()) {
                Preview::determined(name)
            } else {
                Preview::unavailable("node_unavailable")
            }
        } else if let Some(group) = self.config.groups.iter().find(|group| group.name == name) {
            let available = group
                .kind
                .members()
                .iter()
                .filter(|member| self.usable(member, &mut BTreeSet::new()))
                .collect::<Vec<_>>();
            match &group.kind {
                GroupKind::Select { default, .. } => {
                    let member = self
                        .groups
                        .get(name)
                        .and_then(|state| state.selected.as_deref())
                        .unwrap_or(default);
                    trace.push(json!({"group":name,"type":"select","member":member}));
                    self.resolve_preview(member, client, destination, domain, trace, seen)
                }
                GroupKind::Fallback { .. } => {
                    if let Some(member) = available.first() {
                        trace.push(json!({"group":name,"type":"fallback","member":member}));
                        self.resolve_preview(member, client, destination, domain, trace, seen)
                    } else {
                        Preview::unavailable("no_available_members")
                    }
                }
                GroupKind::Auto { .. } => {
                    let selected = self
                        .groups
                        .get(name)
                        .and_then(|state| state.selected.as_ref())
                        .filter(|selected| available.contains(selected));
                    let member = selected.or_else(|| {
                        available
                            .iter()
                            .min_by_key(|member| self.member_latency(member))
                            .copied()
                    });
                    if let Some(member) = member {
                        trace.push(json!({"group":name,"type":"auto","member":member}));
                        self.resolve_preview(member, client, destination, domain, trace, seen)
                    } else {
                        Preview::unavailable("no_available_members")
                    }
                }
                GroupKind::Lb { strategy, .. } => {
                    trace.push(
                        json!({"group":name,"type":"lb","strategy":strategy_name(*strategy)}),
                    );
                    if available.is_empty() {
                        Preview::unavailable("no_available_members")
                    } else if *strategy == LbStrategy::RoundRobin
                        || client.is_none()
                        || (domain.is_none() && destination.is_none())
                    {
                        let mut candidates = BTreeSet::new();
                        self.leaves(name, &mut candidates, &mut BTreeSet::new());
                        Preview {
                            status: "indeterminate",
                            node: None,
                            candidates: candidates.into_iter().collect(),
                            missing: if *strategy == LbStrategy::ConsistentHashing {
                                let mut fields = vec![];
                                if client.is_none() {
                                    fields.push("client_ip");
                                }
                                if domain.is_none() && destination.is_none() {
                                    fields.push("ip");
                                }
                                fields
                            } else {
                                vec![]
                            },
                            reason: Some(if *strategy == LbStrategy::RoundRobin {
                                "round_robin_depends_on_future_sessions"
                            } else {
                                "missing_hash_inputs"
                            }),
                        }
                    } else {
                        let hash = crate::group::connection_hash(
                            client.expect("validated client"),
                            destination.unwrap_or(Ipv4Addr::UNSPECIFIED),
                            domain,
                        );
                        let ring = crate::group::make_ring(group.kind.members());
                        let start = ring.partition_point(|(token, _)| *token < hash) % ring.len();
                        let member = (0..ring.len())
                            .map(|offset| &ring[(start + offset) % ring.len()].1)
                            .find(|member| available.contains(member))
                            .expect("nonempty available ring");
                        self.resolve_preview(member, client, destination, domain, trace, seen)
                    }
                }
            }
        } else {
            Preview::unavailable("unknown_member")
        };
        seen.remove(name);
        result
    }
    fn member_latency(&self, member: &str) -> u64 {
        let mut leaves = BTreeSet::new();
        self.leaves(member, &mut leaves, &mut BTreeSet::new());
        leaves
            .iter()
            .filter_map(|node| {
                self.node_health
                    .get(node)
                    .and_then(|health| health.latency_ms)
            })
            .min()
            .unwrap_or(u64::MAX)
    }
}

struct Preview {
    status: &'static str,
    node: Option<String>,
    candidates: Vec<String>,
    missing: Vec<&'static str>,
    reason: Option<&'static str>,
}
impl Preview {
    fn determined(node: &str) -> Self {
        Self {
            status: "determined",
            node: Some(node.to_owned()),
            candidates: vec![node.to_owned()],
            missing: vec![],
            reason: None,
        }
    }
    fn unavailable(reason: &'static str) -> Self {
        Self {
            status: "unavailable",
            node: None,
            candidates: vec![],
            missing: vec![],
            reason: Some(reason),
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

pub fn with_meta(mut value: Value, meta: &ReadMeta) -> Value {
    if !value.is_object() {
        value = json!({"data":value});
    }
    value["meta"] = json!(meta);
    value
}
pub fn normalize_domain(value: &str) -> Result<String, ViewError> {
    let value = value.trim_end_matches('.');
    let normalized = idna::domain_to_ascii(value)
        .map_err(|_| ViewError::invalid("invalid domain name"))?
        .to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label
                    .bytes()
                    .any(|byte| !(byte.is_ascii_alphanumeric() || b"-_".contains(&byte)))
        })
    {
        return Err(ViewError::invalid("invalid domain name"));
    }
    Ok(normalized)
}
pub fn domain_suffix(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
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
fn duration_ms(value: std::time::Duration) -> u64 {
    value.as_millis().min(u128::from(u64::MAX)) as u64
}
fn group_type(kind: &GroupKind) -> &'static str {
    match kind {
        GroupKind::Select { .. } => "select",
        GroupKind::Auto { .. } => "auto",
        GroupKind::Fallback { .. } => "fallback",
        GroupKind::Lb { .. } => "lb",
    }
}
fn strategy_name(strategy: LbStrategy) -> &'static str {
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
pub fn rule_row(generation: u32, index: u16, text: &str, counters: Value) -> Value {
    let kind = text.split(',').next().unwrap_or_default().trim();
    let target = text.rsplit(',').next().unwrap_or_default().trim();
    json!({"index":index,"text":text,"kind":rule_kind(kind),"config_generation":generation,"target":named_target(target),"counters":counters})
}
fn empty_rule_counters() -> Value {
    // Missing attribution/sampler evidence is unknown, not a measured zero.
    json!({"dataplane_packets_total":null,"dataplane_l3_bytes_total":null,"flow_observations_created_total":null,
        "proxy_sessions_created_total":null,"proxy_sessions_closed_total":null,"proxy_sessions_open":null,
        "dns_decisions_total":null,"proxy_payload_from_client_total":null,"proxy_payload_to_client_total":null})
}

fn validate_query(query: &Query, allowed: &[&str]) -> Result<(), ViewError> {
    if let Some(key) = query
        .keys()
        .find(|key| !allowed.contains(&key.as_str()) && !matches!(key.as_str(), "limit" | "cursor"))
    {
        return Err(ViewError::invalid(format!("unknown query parameter {key}")));
    }
    Ok(())
}
fn enum_query(query: &Query, key: &str, allowed: &[&str]) -> Result<(), ViewError> {
    if query
        .get(key)
        .is_some_and(|value| !allowed.contains(&value.as_str()))
    {
        return Err(ViewError::invalid(format!("invalid {key}")));
    }
    Ok(())
}
fn bool_query(query: &Query, key: &str) -> Result<Option<bool>, ViewError> {
    query
        .get(key)
        .map(|value| match value.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(ViewError::invalid(format!("{key} must be true or false"))),
        })
        .transpose()
}
fn integer_query(query: &Query, key: &str) -> Result<Option<u32>, ViewError> {
    query
        .get(key)
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|_| ViewError::invalid(format!("invalid {key}")))
        })
        .transpose()
}
fn parse_generation(query: &Query) -> Result<Option<u32>, ViewError> {
    integer_query(query, "generation")
}
fn ipv4_query(query: &Query, key: &str) -> Result<Option<Ipv4Addr>, ViewError> {
    query
        .get(key)
        .map(|value| {
            value
                .parse()
                .map_err(|_| ViewError::invalid(format!("invalid {key}")))
        })
        .transpose()
}
fn domain_query(query: &Query, key: &str) -> Result<Option<String>, ViewError> {
    query
        .get(key)
        .map(|value| normalize_domain(value))
        .transpose()
}

pub fn flow_matches(row: &Value, query: &Query, generation: u32) -> bool {
    matches_filters("/flows", row, query, generation)
}
fn matches_filters(endpoint: &str, row: &Value, query: &Query, generation: u32) -> bool {
    query.iter().all(|(key, value)| {
        let field = match (endpoint, key.as_str()) {
            (_, "limit" | "cursor" | "generation" | "status") => return true,
            ("/flows", "client_ip") => &row["client"]["ip"],
            ("/flows", "destination_ip") => &row["destination"]["ip"],
            ("/flows", "stale") => {
                return row["config_generation"]
                    .as_u64()
                    .map(|number| number != u64::from(generation))
                    == Some(value == "true");
            }
            ("/flows", "state") => &row["state"],
            ("/nodes", "up") => &row["health"]["up"],
            ("/nodes", "health") => return row["health"]["up"].is_null(),
            (_, "target") => {
                return row["target"]["name"] == *value
                    || row["target"]["type"]
                        .as_str()
                        .is_some_and(|kind| kind.eq_ignore_ascii_case(value));
            }
            (_, "domain") => {
                return normalize_domain(value).ok().is_some_and(|suffix| {
                    row["domain"]
                        .as_str()
                        .is_some_and(|domain| domain_suffix(domain, &suffix))
                });
            }
            (_, "mac") => {
                return crate::store::normalize_mac(value)
                    .ok()
                    .is_some_and(|mac| row["mac"] == mac);
            }
            _ => &row[key],
        };
        if let Some(text) = field.as_str() {
            text == value
        } else if let Some(flag) = field.as_bool() {
            flag == (value == "true")
        } else if let Some(number) = field.as_u64() {
            value.parse::<u64>() == Ok(number)
        } else {
            false
        }
    }) && (endpoint != "/flows" || query.contains_key("state") || row["state"] != "closed")
}
fn sort_rows(endpoint: &str, rows: &mut [Value]) {
    match endpoint {
        "/flows" => rows.sort_by(|left, right| {
            left["created_at"]
                .as_str()
                .unwrap_or("\u{10ffff}")
                .cmp(right["created_at"].as_str().unwrap_or("\u{10ffff}"))
                .then_with(|| left["id"].as_str().cmp(&right["id"].as_str()))
        }),
        "/dns/mappings" => rows.sort_by_key(|row| {
            row["ip"]
                .as_str()
                .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
        }),
        "/dns/cache" => rows.sort_by_key(|row| {
            (
                row["domain"].as_str().unwrap_or_default().to_owned(),
                row["type"].to_string(),
                row["class"].to_string(),
                row["upstream"].to_string(),
                format!(
                    "{}:{}:{}:{}",
                    row["recursion_desired"],
                    row["checking_disabled"],
                    row["dnssec_ok"],
                    row["edns_present"]
                ),
            )
        }),
        "/dhcp/leases" => rows.sort_by_key(|row| {
            (
                row["ip"]
                    .as_str()
                    .and_then(|ip| ip.parse::<Ipv4Addr>().ok()),
                row["kind"].as_str().unwrap_or_default().to_owned(),
                row["lease_id"].to_string(),
            )
        }),
        _ => {}
    }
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
    json!({"api":config.api.as_ref().map(|api|json!({"listen":api.listen,"unix-socket":api.unix_socket,"allow-lan":api.allow_lan,"metrics-auth":api.metrics_auth,"tokens":api.tokens.iter().map(|token|json!({"name":token.name,"role":token.role,"has_secret":true})).collect::<Vec<_>>()})),"lan":{"interface":config.lan.interface,"address":config.lan.address.to_string()},
        "wan":{"interface":config.wan.interface},"storage":{"path":config.storage.path},
        "routing":{"fwmark":config.routing.fwmark,"table":config.routing.table},
        "dhcp":{"range":config.dhcp.range,"lease_ms":duration_ms(config.dhcp.lease),"static":config.dhcp.static_leases.iter().map(|lease|json!({"mac":lease.mac,"ip":lease.ip})).collect::<Vec<_>>()},
        "dns":{"listen-port":config.dns.listen_port,"grace_ms":duration_ms(config.dns.grace),"default-upstream":config.dns.default_upstream,"policy":config.dns.policy,
            "upstreams":config.dns.upstreams.iter().map(|upstream|json!({"name":upstream.name,"servers":upstream.servers.iter().map(|server|sanitize_url(server)).collect::<Vec<_>>(),"via":upstream.via})).collect::<Vec<_>>()},
        "nodes":config.nodes.iter().map(|node|json!({"name":node.name,"type":node.node_type,"address":node.address,"method":node.method,"has_secret":!node.password.is_empty()})).collect::<Vec<_>>(),
        "groups":groups,"flow":{"tcp_idle_ms":duration_ms(config.flow.tcp_idle),"udp_idle_ms":duration_ms(config.flow.udp_idle),"group_drain_max_ms":duration_ms(config.flow.group_drain_max)},
        "proxy":{"port-base":config.proxy.port_base,"block-quic":config.proxy.block_quic},
        "rule-providers":config.rule_providers.iter().map(|(name,provider)|(name.clone(),json!({"type":provider.provider_type,"behavior":provider.behavior,"path":provider.path,"url":provider.url.as_deref().map(sanitize_url),"interval_ms":duration_ms(provider.interval),"via":provider.via}))).collect::<BTreeMap<_,_>>(),"rules":config.rules})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::GroupConfig, group::GroupManager};
    fn test_view(lines: &[&str], strategy: LbStrategy) -> ReadView {
        let mut config = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
        let mut node = config.nodes[0].clone();
        node.name = "a".into();
        let mut second = node.clone();
        second.name = "b".into();
        config.nodes = vec![node, second];
        config.groups = vec![
            GroupConfig {
                name: "proxy".into(),
                kind: GroupKind::Select {
                    members: vec!["balanced".into(), "a".into()],
                    default: "balanced".into(),
                },
            },
            GroupConfig {
                name: "balanced".into(),
                kind: GroupKind::Lb {
                    members: vec!["a".into(), "b".into()],
                    strategy,
                    url: "http://example.test/check".into(),
                    interval: std::time::Duration::from_secs(300),
                },
            },
        ];
        config.rules = lines.iter().map(|line| (*line).to_owned()).collect();
        let targets: BTreeMap<u16, String> =
            BTreeMap::from([(2, "proxy".into()), (3, "balanced".into())]);
        let rules = Rules::compile(
            &config.rules,
            &targets
                .iter()
                .map(|(code, name)| (name.clone(), *code))
                .collect(),
            &BTreeMap::new(),
        )
        .unwrap();
        ReadView::new(
            ReadMeta {
                instance_id: "inst_test".into(),
                config_generation: 2,
                control_revision: 9,
                observed_at: "2026-10-13T00:00:00Z".into(),
                updating: false,
            },
            Arc::new(config),
            Arc::new(rules),
            targets,
        )
    }
    fn query(items: &[(&str, &str)]) -> Query {
        items
            .iter()
            .map(|(key, value)| ((*key).into(), (*value).into()))
            .collect()
    }
    #[test]
    fn missing_ip_never_reports_a_later_domain_or_match_as_final() {
        let view = test_view(
            &[
                "IP-CIDR,10.0.0.0/8,DIRECT",
                "DOMAIN-SUFFIX,example.com,proxy",
                "MATCH,REJECT",
            ],
            LbStrategy::RoundRobin,
        );
        let result = view
            .object("/rules/match", &query(&[("domain", "example.com")]))
            .unwrap();
        assert_eq!(result["match_status"], "incomplete");
        assert_eq!(result["blocking_rules"], json!([0]));
        assert!(result["matched"].is_null());
        let complete = view
            .object(
                "/rules/match",
                &query(&[("domain", "example.com"), ("ip", "10.1.1.1")]),
            )
            .unwrap();
        assert_eq!(complete["matched"]["index"], 0);
        assert_eq!(complete["target"]["type"], "direct");
        let view = test_view(
            &[
                "DOMAIN-SUFFIX,example.com,proxy",
                "IP-CIDR,10.0.0.0/8,DIRECT",
                "MATCH,REJECT",
            ],
            LbStrategy::RoundRobin,
        );
        let result = view
            .object("/rules/match", &query(&[("domain", "example.com")]))
            .unwrap();
        assert_eq!(result["match_status"], "determined");
        assert_eq!(result["matched"]["index"], 0);
    }
    #[test]
    fn nested_round_robin_preview_is_indeterminate_and_never_advances_live_selector() {
        let view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
        let manager = GroupManager::new(&view.config.groups, &view.config.nodes).unwrap();
        for _ in 0..5 {
            let result = view
                .object("/rules/match", &query(&[("ip", "203.0.113.5")]))
                .unwrap();
            assert_eq!(result["node_preview"]["status"], "indeterminate");
            assert_eq!(result["node_preview"]["candidates"], json!(["a", "b"]));
            assert_eq!(result["trace"].as_array().unwrap().len(), 2);
        }
        assert_eq!(
            manager
                .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
                .unwrap()
                .name,
            "a"
        );
        assert_eq!(
            manager
                .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
                .unwrap()
                .name,
            "b"
        );
    }
    #[test]
    fn hash_preview_requires_client_and_matches_core_ring_for_domain_and_ip() {
        let view = test_view(&["MATCH,proxy"], LbStrategy::ConsistentHashing);
        let manager = GroupManager::new(&view.config.groups, &view.config.nodes).unwrap();
        let result = view
            .object("/rules/match", &query(&[("ip", "203.0.113.5")]))
            .unwrap();
        assert_eq!(
            result["node_preview"]["missing_inputs"],
            json!(["client_ip"])
        );
        for index in 1..25 {
            let client = Ipv4Addr::new(10, 0, 0, index);
            let destination = Ipv4Addr::new(203, 0, 113, index);
            for domain in [None, Some("example.org")] {
                let mut input = MatchQuery {
                    client_ip: Some(client),
                    ip: Some(destination),
                    domain: domain.map(str::to_owned),
                    ..Default::default()
                };
                let expected = manager
                    .select_node("proxy", client, destination, domain)
                    .unwrap();
                let actual = view.match_preview(&input).unwrap();
                assert_eq!(actual["node_preview"]["node"], expected.name);
                if domain.is_some() {
                    input.ip = None;
                    assert_eq!(
                        view.match_preview(&input).unwrap()["node_preview"]["node"],
                        expected.name
                    );
                }
            }
        }
    }
    #[test]
    fn ip_only_dns_mapping_hashes_its_captured_domain() {
        let mut view = test_view(&["MATCH,proxy"], LbStrategy::ConsistentHashing);
        view.dns_mappings = vec![
            json!({"ip":"203.0.113.5","domain":"captured.example","target":{"type":"group","name":"proxy"},"rule":{"index":0,"text":"MATCH,proxy"},"config_generation":2,"ttl_remaining_ms":1000}),
        ];
        let manager = GroupManager::new(&view.config.groups, &view.config.nodes).unwrap();
        for index in 1..25 {
            let client = Ipv4Addr::new(10, 0, 0, index);
            let expected = manager
                .select_node(
                    "proxy",
                    client,
                    "203.0.113.5".parse().unwrap(),
                    Some("captured.example"),
                )
                .unwrap();
            let input = MatchQuery {
                client_ip: Some(client),
                ip: Some("203.0.113.5".parse().unwrap()),
                ..Default::default()
            };
            let response = view.match_preview(&input).unwrap();
            assert_eq!(response["node_preview"]["node"], expected.name);
        }
    }
    #[test]
    fn packet_preview_preserves_gateway_dns_and_direct_quic_exceptions() {
        let view = test_view(
            &["IP-CIDR,198.51.100.0/24,DIRECT", "MATCH,proxy"],
            LbStrategy::RoundRobin,
        );
        for protocol in ["tcp", "udp"] {
            let response = view
                .object(
                    "/rules/match",
                    &query(&[
                        ("ip", "203.0.113.5"),
                        ("protocol", protocol),
                        ("dst_port", "53"),
                    ]),
                )
                .unwrap();
            assert_eq!(response["post_decision_action"], "assign_dns_listener");
            assert_eq!(response["target"]["type"], "dns");
        }
        let proxy = view
            .object(
                "/rules/match",
                &query(&[
                    ("ip", "203.0.113.5"),
                    ("protocol", "udp"),
                    ("dst_port", "443"),
                ]),
            )
            .unwrap();
        assert_eq!(proxy["post_decision_action"], "drop_quic");
        let direct = view
            .object(
                "/rules/match",
                &query(&[
                    ("ip", "198.51.100.5"),
                    ("protocol", "udp"),
                    ("dst_port", "443"),
                ]),
            )
            .unwrap();
        assert_eq!(direct["post_decision_action"], "normal");
        assert_eq!(direct["target"]["type"], "direct");
        let gateway = view.config.lan.address.addr().to_string();
        let response = view
            .object(
                "/rules/match",
                &query(&[("ip", &gateway), ("protocol", "tcp"), ("dst_port", "53")]),
            )
            .unwrap();
        assert_eq!(response["post_decision_action"], "pass_gateway_lan");
    }
    #[test]
    fn captured_dns_mapping_precedes_cidr_and_expired_mapping_is_ignored() {
        let mut view = test_view(
            &["IP-CIDR,203.0.113.0/24,DIRECT", "MATCH,proxy"],
            LbStrategy::RoundRobin,
        );
        view.dns_mappings = vec![
            json!({"ip":"203.0.113.5","domain":"example.org","target":{"type":"group","name":"proxy"},"rule":{"index":1,"text":"MATCH,proxy"},"config_generation":2,"ttl_remaining_ms":1000}),
        ];
        let response = view
            .object("/rules/match", &query(&[("ip", "203.0.113.5")]))
            .unwrap();
        assert_eq!(response["effective_source"], "dns_ip");
        assert_eq!(response["target"]["name"], "proxy");
        view.dns_mappings[0]["ttl_remaining_ms"] = json!(0);
        let response = view
            .object("/rules/match", &query(&[("ip", "203.0.113.5")]))
            .unwrap();
        assert_eq!(response["effective_source"], "cidr");
    }
    #[test]
    fn filter_boundaries_normalization_validation_and_default_closed_exclusion() {
        let mut view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
        view.dns_cache = vec![
            json!({"domain":"example.com","type":"A"}),
            json!({"domain":"a.example.com","type":"A"}),
            json!({"domain":"badexample.com","type":"A"}),
        ];
        assert_eq!(
            view.list("/dns/cache", &query(&[("domain", "EXAMPLE.COM.")]))
                .unwrap()
                .items
                .len(),
            2
        );
        view.flows = vec![
            json!({"id":"s1","kind":"proxy_session","state":"active","config_generation":1,"client":{"ip":"10.0.0.1"}}),
            json!({"id":"s2","kind":"proxy_session","state":"closed","config_generation":2,"client":{"ip":"10.0.0.2"}}),
        ];
        assert_eq!(view.list("/flows", &Query::new()).unwrap().items.len(), 1);
        assert_eq!(
            view.list("/flows", &query(&[("state", "closed")]))
                .unwrap()
                .items
                .len(),
            1
        );
        assert_eq!(
            view.list("/flows", &query(&[("stale", "true")]))
                .unwrap()
                .items[0]["id"],
            "s1"
        );
        for bad in [
            query(&[("unknown", "x")]),
            query(&[("stale", "yes")]),
            query(&[("client_ip", "::1")]),
            query(&[("protocol", "quic")]),
        ] {
            assert_eq!(view.list("/flows", &bad).unwrap_err().status, 400);
        }
        assert_eq!(
            normalize_domain("BÜCHER.example.").unwrap(),
            "xn--bcher-kva.example"
        );
        for bad in ["a..b", "https://secret@example.com", "*.example.com"] {
            assert!(normalize_domain(bad).is_err());
        }
    }
    #[test]
    fn retained_rules_keep_generation_text_and_decimal_counters() {
        let mut view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
        view.historical_rules.insert(
            1,
            Arc::new(
                Rules::compile(&["MATCH,DIRECT".into()], &BTreeMap::new(), &BTreeMap::new())
                    .unwrap(),
            ),
        );
        view.rule_counters.insert(
            (1, 0),
            json!({"dataplane_packets_total":u64::MAX.to_string()}),
        );
        let old = view.list("/rules", &query(&[("generation", "1")])).unwrap();
        assert_eq!(old.items[0]["text"], "MATCH,DIRECT");
        assert_eq!(
            old.items[0]["counters"]["dataplane_packets_total"],
            u64::MAX.to_string()
        );
        assert_eq!(old.items[0]["config_generation"], 1);
        assert_eq!(
            view.list("/rules", &query(&[("generation", "99")]))
                .unwrap_err()
                .status,
            404
        );
    }
    #[test]
    fn secret_redaction_omits_keys_and_url_credentials() {
        let mut view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
        let config = Arc::make_mut(&mut view.config);
        config.nodes[0].password = "secret-never-return".into();
        if let GroupKind::Lb { url, .. } = &mut config.groups[1].kind {
            *url="https://alice:secret-never-return@example.org/check?token=secret-never-return#secret-never-return".into();
        }
        let output = view.object("/config", &Query::new()).unwrap().to_string();
        assert!(!output.contains("secret-never-return"));
        assert!(!output.contains("alice"));
        assert!(!output.contains("password"));
        assert!(output.contains("has_secret"));
    }
    #[test]
    fn resolve_query_is_validated_and_resolved_answers_are_bounded_without_mutation() {
        let view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
        for bad in [
            query(&[("resolve", "true")]),
            query(&[
                ("domain", "example.com"),
                ("ip", "203.0.113.5"),
                ("resolve", "true"),
            ]),
            query(&[("domain", "example.com"), ("dst_port", "0")]),
        ] {
            assert!(MatchQuery::parse(&bad).is_err());
        }
        let request =
            MatchQuery::parse(&query(&[("domain", "example.com"), ("resolve", "true")])).unwrap();
        let answers = vec![Ipv4Addr::LOCALHOST; 40];
        let result = view
            .match_resolved(&request, &answers, false, json!({"via":"DIRECT"}))
            .unwrap();
        assert_eq!(result["answers"].as_array().unwrap().len(), 32);
        assert_eq!(result["truncated"], true);
        assert!(view.dns_cache.is_empty());
        assert!(view.dns_mappings.is_empty());
    }
}
