//! Single-resource and collection envelopes from one captured read view.
use super::{
    CapturedList, MatchQuery, Query, ReadView, ViewError,
    filters::{matches_filters, sort_rows},
    query::{
        bool_query, domain_query, enum_query, integer_query, ipv4_query, parse_generation,
        validate_query,
    },
    rendering::{empty_rule_counters, redacted_config, rule_row, with_meta},
};
use serde_json::{Value, json};

impl ReadView {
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
            "/traffic" => {
                crate::traffic::TrafficQuery::parse(query, chrono::Utc::now().timestamp())?;
                self.traffic.clone()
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

    /// Validate collection parameters without capturing or rendering rows.
    pub fn validate_list_query(&self, endpoint: &str, query: &Query) -> Result<(), ViewError> {
        match endpoint {
            "/groups" => {
                validate_query(query, &["status", "type", "name"])?;
                enum_query(query, "status", &["active", "draining"])?;
                enum_query(query, "type", &["select", "auto", "fallback", "lb"])?;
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
            }
            "/rules" => {
                validate_query(query, &["generation", "target"])?;
                parse_generation(query)?;
            }
            "/rule-providers" => {
                validate_query(query, &[])?;
            }
            "/dns/mappings" => {
                validate_query(query, &["ip", "domain", "target", "conflict"])?;
                ipv4_query(query, "ip")?;
                domain_query(query, "domain")?;
                bool_query(query, "conflict")?;
            }
            "/dns/cache" => {
                validate_query(query, &["domain", "type", "upstream"])?;
                domain_query(query, "domain")?;
                if let Some(kind) = query.get("type") {
                    kind.parse::<hickory_proto::rr::RecordType>()
                        .map_err(|_| ViewError::invalid("invalid DNS record type"))?;
                }
            }
            "/dns/upstreams" => {
                validate_query(query, &[])?;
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
            }
            "/dhcp/leases" => {
                validate_query(query, &["lan", "mac", "ip", "kind"])?;
                if let Some(lan) = query.get("lan")
                    && !self.config.lans.iter().any(|network| network.name == *lan)
                {
                    return Err(ViewError::invalid("unknown LAN name"));
                }
                ipv4_query(query, "ip")?;
                if let Some(mac) = query.get("mac") {
                    crate::store::normalize_mac(mac)
                        .map_err(|_| ViewError::invalid("invalid MAC address"))?;
                }
                enum_query(query, "kind", &["lease", "reservation", "guard"])?;
            }
            _ => return Err(ViewError::new(404, "not_found", "list resource not found")),
        }
        Ok(())
    }

    pub fn list(&self, endpoint: &str, query: &Query) -> Result<CapturedList, ViewError> {
        self.validate_list_query(endpoint, query)?;
        let (mut items, consistency) = match endpoint {
            "/groups" => (
                if query.get("status").is_some_and(|value| value == "draining") {
                    self.draining_groups.clone()
                } else {
                    self.group_rows()
                },
                "config_snapshot",
            ),
            "/nodes" => (
                if query.get("status").is_some_and(|value| value == "draining") {
                    self.draining_nodes.clone()
                } else {
                    self.node_rows()
                },
                "config_snapshot",
            ),
            "/rules" => {
                let generation = parse_generation(query)?.unwrap_or(self.meta.config_generation);
                let rules = if generation == self.meta.config_generation {
                    Some(self.rules.rule_labels())
                } else {
                    self.historical_rules
                        .get(&generation)
                        .map(|rules| rules.rule_labels())
                };
                let items = if let Some(rules) = rules {
                    rules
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
            "/rule-providers" => (self.providers.clone(), "config_snapshot"),
            "/flows" => (self.flows.clone(), "bounded_scan"),
            "/dns/mappings" => (self.dns_mappings.clone(), "bounded_scan"),
            "/dns/cache" => (self.dns_cache.clone(), "bounded_scan"),
            "/dns/upstreams" => (self.dns_upstreams.clone(), "config_snapshot"),
            "/dhcp/leases" => (self.dhcp_leases.clone(), "database_snapshot"),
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
            let pools = self
                .dhcp_pools
                .iter()
                .filter(|pool| query.get("lan").is_none_or(|lan| pool["lan_id"] == *lan))
                .cloned()
                .collect::<Vec<_>>();
            result.extra["pool"] = if pools.len() == 1 {
                pools[0].clone()
            } else if self.config.lans.len() == 1 {
                self.dhcp_pool.clone()
            } else {
                Value::Null
            };
            result.extra["pools"] = json!(pools);
        }
        if endpoint == "/rules" {
            result.extra["config_generation"] =
                json!(parse_generation(query)?.unwrap_or(self.meta.config_generation));
            result.extra["counter_epoch"] = json!(format!("ctr_{}", self.meta.instance_id));
            result.extra["dataplane_scope"] = json!("lan_ingress");
        }
        Ok(result)
    }
}
