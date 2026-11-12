//! Prometheus observations of the captured runtime state.

use super::*;
use crate::dhcp::DhcpClock;

pub(super) struct GatewayMetrics {
    pub(super) resources: resources::ResourceLimits,
    pub(super) selector: Arc<Selector>,
    pub(super) bpf: Arc<Mutex<Bpf>>,
    pub(super) telemetry: Arc<super::telemetry::Telemetry>,
    pub(super) dns: Arc<DnsState>,
    pub(super) store: Store,
}
impl MetricsSource for GatewayMetrics {
    fn render(&self) -> MetricsFuture<'_> {
        Box::pin(async move {
            let snapshot = self.selector.snapshot.load_full();
            self.resources.track_initial(&snapshot, Instant::now());
            let mut text = String::new();
            let memory = self.resources.summary();
            for (field, metric) in [
                (
                    "used_estimated_bytes",
                    "xgateway_configuration_estimated_bytes",
                ),
                ("reserved_bytes", "xgateway_configuration_reserved_bytes"),
                ("budget_bytes", "xgateway_configuration_budget_bytes"),
            ] {
                if let Some(value) = memory[field].as_str().and_then(|v| v.parse::<u64>().ok()) {
                    sample(&mut text, metric, &[], value);
                }
            }
            sample(
                &mut text,
                "xgateway_configuration_reference_scan_pending",
                &[],
                u64::from(memory["reference_scan_pending"] == true),
            );
            render_fd_resources(&mut text);
            text.push_str(
                &self
                    .store
                    .traffic_metrics(chrono::Utc::now().timestamp())
                    .await?,
            );
            let stats = self.telemetry.stats(&self.bpf, snapshot.generation)?;
            let flows = self.telemetry.flows(&self.bpf, snapshot.generation)?;
            let (stats, lost) = &stats.value;
            let flows = &flows.value;
            let names: BTreeMap<_, _> = snapshot
                .registry
                .all_entries()
                .into_iter()
                .map(|e| (e.target, e.name))
                .collect();
            let target = |id: u16| match id {
                0 => "DIRECT".into(),
                1 => "REJECT".into(),
                _ => names
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| format!("group-{id}")),
            };
            let history = self
                .selector
                .history
                .lock()
                .map_err(|_| anyhow!("history lock poisoned"))?
                .clone();
            sample_observation(
                &mut text,
                "stats",
                stats.complete,
                stats.scanned,
                stats.items.len(),
            );
            sample_observation(
                &mut text,
                "flows",
                flows.complete,
                flows.scanned,
                flows.items.len(),
            );
            for (key, stats) in &stats.items {
                let attributed = history.get(&key.generation);
                let rule = attributed
                    .and_then(|version| {
                        version
                            .rules
                            .rule_labels()
                            .get(key.rule_id as usize)
                            .cloned()
                    })
                    .unwrap_or_else(|| "unattributed".into());
                let historical_target = if key.target < 2 {
                    target(key.target)
                } else {
                    attributed
                        .and_then(|version| {
                            version
                                .registry
                                .all_entries()
                                .into_iter()
                                .find(|entry| entry.target == key.target)
                                .map(|entry| entry.name)
                        })
                        .unwrap_or_else(|| "unknown".into())
                };
                let labels = [
                    ("generation", key.generation.to_string()),
                    ("rule_index", key.rule_id.to_string()),
                    ("rule", rule),
                    ("target", historical_target),
                ];
                sample(
                    &mut text,
                    "xgateway_rule_packets_total",
                    &labels,
                    stats.packets,
                );
                sample(
                    &mut text,
                    "xgateway_rule_hits_total",
                    &labels,
                    stats.packets,
                );
                sample(&mut text, "xgateway_rule_bytes_total", &labels, stats.bytes);
                sample(
                    &mut text,
                    "xgateway_flow_observations_created_total",
                    &labels,
                    stats.flows_created,
                );
            }
            sample(
                &mut text,
                "xgateway_dataplane_stats_overflow_packets_total",
                &[],
                lost.packets,
            );
            sample(
                &mut text,
                "xgateway_dataplane_stats_overflow_bytes_total",
                &[],
                lost.bytes,
            );
            sample(
                &mut text,
                "xgateway_dataplane_stats_overflow_flows_created_total",
                &[],
                lost.flows_created,
            );
            let attributed = self.selector.sessions.attributed_counters();
            let attribution_complete = self.selector.sessions.attributed_counters_complete();
            // Compact definition detail on observation, but keep compatibility
            // name counters independent of that retention policy.
            let _ = attributed;
            sample(
                &mut text,
                "xgateway_proxy_attribution_complete",
                &[],
                u8::from(attribution_complete),
            );
            let name_overflow = self.selector.sessions.name_overflow();
            render_proxy_counters(
                &mut text,
                &self.selector.sessions.named_counters(),
                name_overflow.created_total == 0,
            );
            sample(
                &mut text,
                "xgateway_proxy_name_overflow_attributions_total",
                &[],
                name_overflow.created_total,
            );
            sample(
                &mut text,
                "xgateway_proxy_name_overflow_payload_total",
                &[],
                name_overflow
                    .payload_from_client_total
                    .saturating_add(name_overflow.payload_to_client_total),
            );
            sample(
                &mut text,
                "xgateway_proxy_detail_evictions_total",
                &[],
                self.selector.sessions.attributed_counter_evictions(),
            );
            for (reason, dropped) in crate::proxy::udp_diagnostics::snapshot() {
                sample(
                    &mut text,
                    "xgateway_proxy_udp_dropped_total",
                    &[("reason", reason.into())],
                    dropped,
                );
            }
            let totals = self.selector.sessions.counters();
            sample(
                &mut text,
                "xgateway_proxy_sessions_created_total",
                &[],
                totals.created_total,
            );
            sample(
                &mut text,
                "xgateway_proxy_sessions_closed_total",
                &[],
                totals.closed_total,
            );
            sample(
                &mut text,
                "xgateway_proxy_payload_from_client_total",
                &[],
                totals.payload_from_client_total,
            );
            sample(
                &mut text,
                "xgateway_proxy_payload_to_client_total",
                &[],
                totals.payload_to_client_total,
            );
            for group in &snapshot.config.groups {
                if let Some(member) = snapshot.groups.selected_member(&group.name) {
                    sample(
                        &mut text,
                        "xgateway_group_selected",
                        &[("group", group.name.clone()), ("member", member)],
                        1,
                    )
                }
            }
            for (node, health) in snapshot.groups.node_health() {
                let labels = [("node", node)];
                sample(
                    &mut text,
                    "xgateway_node_up",
                    &labels,
                    u8::from(health.available),
                );
                if let Some(latency) = health.latency {
                    sample(
                        &mut text,
                        "xgateway_node_latency_ms",
                        &labels,
                        latency.as_secs_f64() * 1000.0,
                    )
                }
            }
            for ((upstream, rcode), total) in self.dns.query_totals()? {
                sample(
                    &mut text,
                    "xgateway_dns_queries_total",
                    &[("upstream", upstream), ("rcode", rcode.to_string())],
                    total,
                )
            }
            let clock = crate::dhcp::SystemDhcpClock.sample()?;
            sample(
                &mut text,
                "xgateway_dhcp_leases_active",
                &[],
                self.store
                    .load_dhcp_leases(&clock)
                    .await?
                    .iter()
                    .filter(|lease| {
                        snapshot
                            .config
                            .lans
                            .iter()
                            .any(|lan| lan.name == lease.lan_id)
                    })
                    .count(),
            );
            render_flow_counts(&mut text, flows, snapshot.generation, |generation, id| {
                if id < 2 {
                    return target(id);
                }
                history
                    .get(&generation)
                    .and_then(|version| {
                        version
                            .registry
                            .all_entries()
                            .into_iter()
                            .find(|entry| entry.target == id)
                            .map(|entry| entry.name)
                    })
                    .unwrap_or_else(|| "unknown".into())
            });
            Ok(text)
        })
    }
}

fn render_fd_resources(text: &mut String) {
    let fd = crate::resources::global().snapshot();
    if let Some(open_fds) = fd.open_fds {
        sample(text, "xgateway_process_open_fds", &[], open_fds);
    }
    sample(text, "xgateway_process_fd_soft_limit", &[], fd.soft_limit);
    sample(text, "xgateway_process_fd_hard_limit", &[], fd.hard_limit);
    sample(text, "xgateway_fd_budget_capacity", &[], fd.capacity);
    sample(text, "xgateway_fd_budget_headroom", &[], fd.headroom);
    sample(text, "xgateway_fd_budget_in_use", &[], fd.used_total);
    sample(text, "xgateway_fd_budget_peak_used", &[], fd.peak_used);
    for (class, used) in [
        ("proxy", fd.used_proxy),
        ("dns", fd.used_dns),
        ("control", fd.used_control),
    ] {
        sample(
            text,
            "xgateway_fd_budget_in_use_by_class",
            &[("class", class.to_owned())],
            used,
        );
    }
    for (class, reserved) in [("dns", fd.dns_reserved), ("control", fd.control_reserved)] {
        sample(
            text,
            "xgateway_fd_budget_reserved",
            &[("class", class.to_owned())],
            reserved,
        );
    }
    sample(
        text,
        "xgateway_fd_budget_denials_total",
        &[],
        fd.denied_total,
    );
    sample(text, "xgateway_fd_budget_waits_total", &[], fd.waits_total);
    sample(
        text,
        "xgateway_fd_accept_emfile_total",
        &[],
        fd.emfile_total,
    );
    sample(
        text,
        "xgateway_fd_accept_enfile_total",
        &[],
        fd.enfile_total,
    );
    sample(
        text,
        "xgateway_fd_accept_retries_total",
        &[],
        fd.accept_retries_total,
    );
}

fn sample_observation(
    text: &mut String,
    map: &str,
    complete: bool,
    scanned: usize,
    captured: usize,
) {
    let labels = [("map", map.to_owned())];
    sample(
        text,
        "xgateway_map_sample_complete",
        &labels,
        u8::from(complete),
    );
    sample(text, "xgateway_map_sample_scanned", &labels, scanned);
    sample(text, "xgateway_map_sample_captured", &labels, captured);
}

fn render_flow_counts(
    text: &mut String,
    flows: &crate::bpf::MapSample<(xgateway_common::FlowKey, xgateway_common::FlowEntry)>,
    generation: u32,
    target: impl Fn(u32, u16) -> String,
) {
    let mut counts = BTreeMap::<(u8, String), usize>::new();
    let mut stale = 0;
    for (key, flow) in &flows.items {
        *counts
            .entry((key.proto, target(flow.generation, flow.target)))
            .or_default() += 1;
        stale += usize::from(flow.generation != generation);
    }
    for ((proto, id), count) in counts {
        sample(
            text,
            if flows.complete {
                "xgateway_flows"
            } else {
                "xgateway_flow_sample_entries"
            },
            &[
                ("proto", if proto == 6 { "tcp" } else { "udp" }.into()),
                ("target", id),
            ],
            count,
        );
    }
    sample(
        text,
        if flows.complete {
            "xgateway_flows_stale_generation"
        } else {
            "xgateway_flow_sample_stale_generation"
        },
        &[],
        stale,
    );
}

fn render_proxy_counters(
    text: &mut String,
    named: &[crate::proxy::NamedSessionCountersSnapshot],
    complete: bool,
) {
    sample(
        text,
        "xgateway_proxy_name_attribution_complete",
        &[],
        u8::from(complete),
    );
    // Names already admitted keep exact cumulative counts even when subsequent
    // new names overflow. Never relabel a partial sum as a lifetime total.
    for row in named {
        let labels = [(row.kind, row.name.clone())];
        sample(
            text,
            &format!("xgateway_{}_hits_total", row.kind),
            &labels,
            row.counters.created_total,
        );
        sample(
            text,
            &format!("xgateway_{}_bytes_total", row.kind),
            &labels,
            row.counters
                .payload_from_client_total
                .saturating_add(row.counters.payload_to_client_total),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::MapSample;
    use crate::proxy::{NamedSessionCountersSnapshot, SessionCountersSnapshot};
    use xgateway_common::{FlowEntry, FlowKey};

    #[test]
    fn fd_observations_separate_process_fds_from_reserved_capacity() {
        let mut text = String::new();
        render_fd_resources(&mut text);
        for name in [
            "xgateway_process_fd_soft_limit",
            "xgateway_process_fd_hard_limit",
            "xgateway_fd_budget_capacity",
            "xgateway_fd_budget_headroom",
            "xgateway_fd_budget_in_use",
            "xgateway_fd_budget_denials_total",
            "xgateway_fd_accept_emfile_total",
            "xgateway_fd_accept_enfile_total",
            "xgateway_fd_accept_retries_total",
        ] {
            assert!(
                text.lines()
                    .any(|line| line.starts_with(&format!("{name} ")))
            );
        }
        for class in ["proxy", "dns", "control"] {
            assert!(text.contains(&format!(
                "xgateway_fd_budget_in_use_by_class{{class=\"{class}\"}} "
            )));
        }
        // Actual descriptor observation is optional when /proc is unavailable;
        // it must never be substituted by the reservation counter.
        if crate::resources::global().snapshot().open_fds.is_some() {
            assert!(text.contains("xgateway_process_open_fds "));
        }
    }

    #[test]
    fn partial_flow_scan_is_never_exposed_as_total() {
        let mut text = String::new();
        let mut flows = MapSample {
            items: vec![(
                FlowKey {
                    proto: 6,
                    ..Default::default()
                },
                FlowEntry {
                    generation: 4,
                    ..Default::default()
                },
            )],
            complete: false,
            scanned: 50_000,
        };
        sample_observation(
            &mut text,
            "flows",
            flows.complete,
            flows.scanned,
            flows.items.len(),
        );
        render_flow_counts(&mut text, &flows, 5, |_, _| "DIRECT".into());
        assert!(text.contains("xgateway_map_sample_complete{map=\"flows\"} 0"));
        assert!(text.contains("xgateway_map_sample_scanned{map=\"flows\"} 50000"));
        assert!(text.contains("xgateway_flow_sample_entries"));
        assert!(!text.contains("xgateway_flows"));
        flows.complete = true;
        text.clear();
        render_flow_counts(&mut text, &flows, 5, |_, _| "DIRECT".into());
        assert!(text.contains("xgateway_flows{proto=\"tcp\",target=\"DIRECT\"} 1"));
        assert!(text.contains("xgateway_flows_stale_generation 1"));
    }

    #[test]
    fn name_metrics_keep_exact_series_when_unseen_names_overflow() {
        let rows = vec![NamedSessionCountersSnapshot {
            kind: "node",
            name: "hk".into(),
            counters: SessionCountersSnapshot {
                created_total: 4,
                payload_from_client_total: 10,
                payload_to_client_total: 14,
                ..Default::default()
            },
        }];
        for complete in [true, false] {
            let mut text = String::new();
            render_proxy_counters(&mut text, &rows, complete);
            assert!(text.contains("xgateway_node_hits_total{node=\"hk\"} 4"));
            assert!(text.contains("xgateway_node_bytes_total{node=\"hk\"} 24"));
            assert!(text.contains(&format!(
                "xgateway_proxy_name_attribution_complete {}",
                u8::from(complete)
            )));
            assert!(!text.contains("definition"));
        }
    }
}
