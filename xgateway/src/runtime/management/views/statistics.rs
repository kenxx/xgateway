//! Generation-scoped rule counters and runtime statistics.

use super::*;

pub(super) fn populate_rules(view: &mut ReadView, observations: &Observations) {
    let need_stats = observations.need_stats;
    let stats_sample = &observations.stats_sample;
    let stats_lost = &observations.stats_lost;
    let history = &observations.history;
    let attributed = &observations.attributed;
    let dns_business = &observations.dns_business;
    if need_stats {
        let sample = stats_sample.as_ref().expect("requested statistics");
        view.rule_counters = collect_rule_counters(
            history,
            &sample.items,
            sample.complete && stats_lost.packets == 0,
            attributed,
        );
        for (generation, rows) in &view.historical_rule_rows {
            for row in rows {
                if let Some(index) = row["index"]
                    .as_u64()
                    .and_then(|index| u16::try_from(index).ok())
                {
                    let mut counters =
                        measured_rule_counters(sample.complete && stats_lost.packets == 0);
                    let (mut packets, mut bytes, mut created) = (0u64, 0u64, 0u64);
                    for (key, value) in &sample.items {
                        if key.generation == *generation && key.rule_id == index {
                            packets = packets.saturating_add(value.packets);
                            bytes = bytes.saturating_add(value.bytes);
                            created = created.saturating_add(value.flows_created);
                        }
                    }
                    if sample.complete && stats_lost.packets == 0 {
                        counters["dataplane_packets_total"] = json!(packets.to_string());
                        counters["dataplane_l3_bytes_total"] = json!(bytes.to_string());
                        counters["flow_observations_created_total"] = json!(created.to_string());
                    }
                    view.rule_counters.insert((*generation, index), counters);
                }
            }
        }
        if stats_lost.packets > 0 {
            for counters in view.rule_counters.values_mut() {
                counters["unavailable_reason"] = json!("stats_capacity_exhausted");
            }
        }
        let dns = dns_business
            .as_ref()
            .expect("business DNS counters requested");
        attach_dns_rule_counters(
            &mut view.rule_counters,
            &history.keys().copied().collect(),
            &dns.decisions,
            dns.decision_counts_complete,
        );
        for counters in view.rule_counters.values_mut() {
            mark_proxy_completeness(counters, view.proxy_counters_complete);
        }
    }
}

impl GatewayApi {
    pub(super) fn populate_statistics(
        &self,
        endpoint: &str,
        view: &mut ReadView,
        observations: &Observations,
    ) -> Result<()> {
        let flow_sample = &observations.flow_sample;
        let stats_sample = &observations.stats_sample;
        let history = &observations.history;
        let stats_lost = &observations.stats_lost;
        let attributed = &observations.attributed;
        let snapshot = &observations.snapshot;
        let dns_business = &observations.dns_business;
        if endpoint == "/stats" {
            let flows = flow_sample.as_ref().expect("FLOW counters requested");
            let stats = stats_sample.as_ref().expect("dataplane counters requested");
            let dataplane = dataplane_totals(&stats.items, history, stats.complete, stats_lost);
            let mut by_target = BTreeMap::<String, usize>::new();
            for (_, flow) in &flows.items {
                let target = target_at(flow.target, flow.generation, history);
                let name = target["name"]
                    .as_str()
                    .or_else(|| target["type"].as_str())
                    .unwrap_or("unknown")
                    .to_owned();
                *by_target.entry(name).or_default() += 1;
            }
            let counters = self.selector.sessions.counters();
            let (tcp, udp) = self.selector.sessions.protocol_open();
            let stale = attributed
                .iter()
                .filter(|entry| {
                    entry
                        .config_generation
                        .is_some_and(|generation| generation != snapshot.generation)
                })
                .fold(0u64, |count, entry| {
                    count.saturating_add(entry.counters.open)
                });
            let (_, _, guards) = self.guard_summary()?;
            let dns = dns_business
                .as_ref()
                .expect("business DNS counters requested");
            view.stats = json!({"counter_epoch":format!("ctr_{}",view.meta.instance_id),"counter_since":self.started_at,
            "sample_started_at":observations.flows_counted_at.clone().min(observations.stats_counted_at.clone()),"sample_completed_at":chrono::Utc::now().to_rfc3339(),
            "proxy":{"sessions_open":{"tcp":tcp,"udp":udp},"sessions_created_total":counters.created_total.to_string(),
                "attribution_complete":view.proxy_counters_complete,
                "retired_detail_evictions_total":self.selector.sessions.attributed_counter_evictions().to_string(),
                "sessions_closed_total":counters.closed_total.to_string(),"stale_generation_sessions_open":stale,
                "payload_from_client_total":counters.payload_from_client_total.to_string(),"payload_to_client_total":counters.payload_to_client_total.to_string()},
            "flow_observations":{"cached_entries":if flows.complete{Some(flows.items.len())}else{None},"captured_entries":flows.items.len(),
                "by_target":by_target,"approximate":true,"complete":flows.complete,"counted_at":observations.flows_counted_at},
            "dataplane":dataplane,
            "fd_resources":crate::resources::global().snapshot(),
            "dns":{"queries_total":dns.queries_total.to_string(),"cache_hits_total":dns.cache_hits_total.to_string(),"aaaa_suppressed_total":dns.aaaa_suppressed_total.to_string(),"decisions_total":dns.decisions_total.to_string(),"decision_overflow_total":dns.decision_overflow_total.to_string(),"decision_counts_complete":dns.decision_counts_complete,"mapping_conflicts_total":self.dns.conflict_count().to_string()},
            "dhcp":{"leases_active":view.dhcp_leases.iter().filter(|item|item["kind"]=="lease").count(),
                "revocation_guards":view.dhcp_leases.iter().filter(|item|item["kind"]=="guard").count(),"complete":!view.scan_limits.contains_key("/dhcp/leases")},
            "termination_guards":guards});
        }
        Ok(())
    }
}

pub(super) fn measured_rule_counters(dataplane_complete: bool) -> Value {
    json!({"dataplane_packets_total":if dataplane_complete{json!("0")}else{Value::Null},
    "dataplane_l3_bytes_total":if dataplane_complete{json!("0")}else{Value::Null},"flow_observations_created_total":if dataplane_complete{json!("0")}else{Value::Null},
    "proxy_sessions_created_total":"0","proxy_sessions_closed_total":"0","proxy_sessions_open":0,"dns_decisions_total":Value::Null,
    "proxy_payload_from_client_total":"0","proxy_payload_to_client_total":"0"})
}
pub(super) fn collect_rule_counters(
    history: &BTreeMap<u32, Arc<HistoricalSnapshot>>,
    samples: &[(StatsKey, Stats)],
    complete: bool,
    attributed: &[AttributedSessionCountersSnapshot],
) -> BTreeMap<(u32, u16), Value> {
    let mut result = BTreeMap::new();
    for (generation, snapshot) in history {
        for index in 0..snapshot.rules.rule_labels().len() {
            result.insert(
                (*generation, index as u16),
                measured_rule_counters(complete),
            );
        }
    }
    let mut measured = BTreeMap::<(u32, u16), (u64, u64, u64)>::new();
    for (key, value) in samples {
        if !rule_json(key.generation, key.rule_id, history).is_null() {
            let counter = measured.entry((key.generation, key.rule_id)).or_default();
            counter.0 = counter.0.saturating_add(value.packets);
            counter.1 = counter.1.saturating_add(value.bytes);
            counter.2 = counter.2.saturating_add(value.flows_created);
        }
    }
    for (identity, (packets, bytes, created)) in measured {
        let counter = result
            .entry(identity)
            .or_insert_with(|| measured_rule_counters(complete));
        if complete {
            counter["dataplane_packets_total"] = json!(packets.to_string());
            counter["dataplane_l3_bytes_total"] = json!(bytes.to_string());
            counter["flow_observations_created_total"] = json!(created.to_string());
        } else {
            counter["dataplane_sample_packets"] = json!(packets.to_string());
            counter["dataplane_sample_l3_bytes"] = json!(bytes.to_string());
            counter["flow_observations_sample_created"] = json!(created.to_string());
        }
    }
    for entry in attributed {
        if let (Some(generation), Some(index)) = (entry.config_generation, entry.rule_index) {
            let Ok(index) = u16::try_from(index) else {
                continue;
            };
            if rule_json(generation, index, history).is_null() {
                continue;
            }
            let counters = result
                .entry((generation, index))
                .or_insert_with(|| measured_rule_counters(complete));
            add_decimal(
                counters,
                "proxy_sessions_created_total",
                entry.counters.created_total,
            );
            add_decimal(
                counters,
                "proxy_sessions_closed_total",
                entry.counters.closed_total,
            );
            counters["proxy_sessions_open"] = json!(
                counters["proxy_sessions_open"]
                    .as_u64()
                    .unwrap_or(0)
                    .saturating_add(entry.counters.open)
            );
            add_decimal(
                counters,
                "proxy_payload_from_client_total",
                entry.counters.payload_from_client_total,
            );
            add_decimal(
                counters,
                "proxy_payload_to_client_total",
                entry.counters.payload_to_client_total,
            );
        }
    }
    result
}
pub(super) fn attach_dns_rule_counters(
    counters: &mut BTreeMap<(u32, u16), Value>,
    observed_generations: &BTreeSet<u32>,
    decisions: &BTreeMap<(u32, u16, u16), u64>,
    complete: bool,
) {
    let mut measured = BTreeMap::<(u32, u16), u64>::new();
    for ((generation, index, _target), count) in decisions {
        let value = measured.entry((*generation, *index)).or_default();
        *value = value.saturating_add(*count);
    }
    for (identity, counter) in counters {
        let count = measured.get(identity).copied();
        let known_epoch = observed_generations.contains(&identity.0) || count.is_some();
        // Rules keep a single target per immutable generation/index. The map
        // never evicts a retained key, so its count stays exact after unrelated
        // rules overflow the capacity; a missing key then cannot prove zero.
        let pair_complete = complete || count.is_some();
        counter["dns_decisions_total"] = if pair_complete && known_epoch {
            json!(count.unwrap_or(0).to_string())
        } else {
            Value::Null
        };
        counter["dns_decisions_complete"] = if known_epoch {
            json!(pair_complete)
        } else {
            Value::Null
        };
        counter["dns_decisions_sample"] = if known_epoch {
            json!(count.unwrap_or(0).to_string())
        } else {
            Value::Null
        };
        counter["dns_decisions_unavailable_reason"] = if !known_epoch {
            json!("generation_not_observed_in_counter_epoch")
        } else if !pair_complete {
            json!("decision_counter_capacity_exhausted")
        } else {
            Value::Null
        };
    }
}
pub(super) fn dataplane_totals(
    samples: &[(StatsKey, Stats)],
    _history: &BTreeMap<u32, Arc<HistoricalSnapshot>>,
    complete: bool,
    lost: &Stats,
) -> Value {
    let (mut packets, mut bytes, mut unattributed) = (lost.packets, lost.bytes, lost.packets);
    for (key, value) in samples {
        packets = packets.saturating_add(value.packets);
        bytes = bytes.saturating_add(value.bytes);
        if key.generation == 0 {
            unattributed = unattributed.saturating_add(value.packets);
        }
    }
    json!({"scope":"lan_ingress","packets_total":if complete{json!(packets.to_string())}else{Value::Null},
        "l3_bytes_total":if complete{json!(bytes.to_string())}else{Value::Null},"unattributed_packets_total":if complete{json!(unattributed.to_string())}else{Value::Null},
        "sample_packets":packets.to_string(),"sample_l3_bytes":bytes.to_string(),"complete":complete,
        "lost_packets_total":lost.packets.to_string(),"lost_l3_bytes_total":lost.bytes.to_string(),"lost_flow_observations_created_total":lost.flows_created.to_string(),
        "rule_counters_complete":complete&&lost.packets==0})
}

pub(super) fn add_decimal(value: &mut Value, key: &str, amount: u64) {
    let old = value[key]
        .as_str()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    value[key] = json!(old.saturating_add(amount).to_string());
}

fn mark_proxy_completeness(counters: &mut Value, complete: bool) {
    counters["proxy_counters_complete"] = json!(complete);
    if !complete {
        for field in [
            "proxy_sessions_created_total",
            "proxy_sessions_closed_total",
            "proxy_payload_from_client_total",
            "proxy_payload_to_client_total",
        ] {
            let sample = format!("{}_sample", field.strip_suffix("_total").unwrap());
            counters[&sample] = counters[field].take();
        }
        counters["proxy_counters_unavailable_reason"] = json!("retired_detail_compacted");
    }
}

#[cfg(test)]
mod completeness_tests {
    use super::*;
    #[test]
    fn retained_rule_samples_follow_the_shared_wire_contract() {
        let mut counters = measured_rule_counters(true);
        counters["proxy_sessions_created_total"] = json!("100");
        counters["proxy_sessions_open"] = json!(7);
        mark_proxy_completeness(&mut counters, true);
        assert!(crate::api::openapi::validate_fixture(
            &counters,
            "RuleCounters"
        ));
        mark_proxy_completeness(&mut counters, false);
        assert_eq!(counters["proxy_sessions_created_total"], Value::Null);
        assert_eq!(counters["proxy_sessions_created_sample"], "100");
        assert_eq!(counters["proxy_sessions_open"], 7);
        assert_eq!(counters["proxy_counters_complete"], false);
        assert!(crate::api::openapi::validate_fixture(
            &counters,
            "RuleCounters"
        ));
    }
}
