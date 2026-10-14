//! DNS mapping attribution, cache entries, and upstream counters.

use super::*;

impl GatewayApi {
    pub(super) fn populate_dns(
        &self,
        endpoint: &str,
        query: &BTreeMap<String, String>,
        view: &mut ReadView,
        observations: &Observations,
    ) -> Result<()> {
        let history = &observations.history;
        if matches!(endpoint, "/dns/mappings" | "/rules/match") {
            let records = if endpoint == "/rules/match" && query.contains_key("ip") {
                self.dns
                    .mapping_view(query["ip"].parse()?)?
                    .into_iter()
                    .collect()
            } else {
                self.dns.mappings_view(10_000)?
            };
            if records.len() >= 10_000 {
                view.scan_limits.insert(endpoint.into(), "row_limit".into());
            }
            for record in records {
                let mut value = serde_json::to_value(&record)?;
                value["target"] = target_at(record.target, record.config_generation, history);
                value["rule"] = rule_json(record.config_generation, record.rule_index, history);
                value["attribution"] = json!(if value["rule"].is_null() {
                    "unattributed"
                } else {
                    "known"
                });
                for field in ["published_at", "expires_at"] {
                    seconds_field(&mut value, field);
                }
                if let Some(previous) = value["previous"].as_object_mut() {
                    let target = previous
                        .get("target")
                        .and_then(Value::as_u64)
                        .and_then(|value| u16::try_from(value).ok());
                    previous.insert("target".into(), target.map_or(Value::Null, unknown_target));
                }
                if value["previous"].is_object() {
                    seconds_field(&mut value["previous"], "observed_at");
                }
                view.dns_mappings.push(value);
            }
        }
        if endpoint == "/dns/cache" {
            let records = self.dns.cache_view(10_000)?;
            if records.len() >= 10_000 {
                view.scan_limits.insert(endpoint.into(), "row_limit".into());
            }
            for record in records {
                let mut value = serde_json::to_value(record)?;
                value["type"] = value["record_type"].clone();
                value
                    .as_object_mut()
                    .expect("DNS DTO")
                    .remove("record_type");
                for field in ["cached_at", "expires_at"] {
                    seconds_field(&mut value, field);
                }
                view.dns_cache.push(value);
            }
        }
        if endpoint == "/dns/upstreams" {
            for upstream in self.dns.upstream_views()? {
                let mut value = serde_json::to_value(upstream)?;
                for server in value["servers"].as_array_mut().expect("DNS upstream DTO") {
                    seconds_field(server, "last_response_at");
                    server["counter_epoch"] = json!(format!("ctr_{}", view.meta.instance_id));
                }
                view.dns_upstreams.push(value);
            }
        }
        Ok(())
    }
}
