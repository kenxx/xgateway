//! Prometheus observations of the captured runtime state.

use super::*;

pub(super) struct GatewayMetrics {
    pub(super) selector: Arc<Selector>,
    pub(super) bpf: Arc<Mutex<Bpf>>,
    pub(super) dns: Arc<DnsState>,
    pub(super) store: Store,
}
impl MetricsSource for GatewayMetrics {
    fn render(&self) -> MetricsFuture<'_> {
        Box::pin(async move {
            let snapshot = self.selector.snapshot.load_full();
            let mut text = String::new();
            let (stats, flows, lost) = {
                let maps = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
                (
                    maps.bounded_stats(10_000)?.items,
                    maps.bounded_flows(10_000)?.items,
                    maps.stats_lost()?,
                )
            };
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
            for (key, stats) in stats {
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
            let mut group_traffic = BTreeMap::<String, (u64, u64)>::new();
            let mut node_traffic = BTreeMap::<String, (u64, u64)>::new();
            for traffic in crate::proxy::traffic_snapshot() {
                let bytes = traffic
                    .bytes_from_client
                    .saturating_add(traffic.bytes_to_client);
                for (table, name) in [
                    (&mut group_traffic, traffic.group),
                    (&mut node_traffic, traffic.node),
                ] {
                    let counters = table.entry(name).or_default();
                    counters.0 = counters.0.saturating_add(traffic.hits);
                    counters.1 = counters.1.saturating_add(bytes);
                }
            }
            for (group, (hits, bytes)) in group_traffic {
                let labels = [("group", group)];
                sample(&mut text, "xgateway_group_hits_total", &labels, hits);
                sample(&mut text, "xgateway_group_bytes_total", &labels, bytes);
            }
            for (node, (hits, bytes)) in node_traffic {
                let labels = [("node", node)];
                sample(&mut text, "xgateway_node_hits_total", &labels, hits);
                sample(&mut text, "xgateway_node_bytes_total", &labels, bytes);
            }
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
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
            sample(
                &mut text,
                "xgateway_dhcp_leases_active",
                &[],
                self.store
                    .load_leases(now)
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
            let mut counts: BTreeMap<(u8, u16), usize> = BTreeMap::new();
            let mut stale = 0;
            for (key, flow) in flows {
                *counts.entry((key.proto, flow.target)).or_default() += 1;
                if flow.generation != snapshot.generation {
                    stale += 1
                }
            }
            for ((proto, id), count) in counts {
                sample(
                    &mut text,
                    "xgateway_flows",
                    &[
                        (
                            "proto",
                            if proto == 6 {
                                "tcp".into()
                            } else {
                                "udp".into()
                            },
                        ),
                        ("target", target(id)),
                    ],
                    count,
                )
            }
            sample(&mut text, "xgateway_flows_stale_generation", &[], stale);
            Ok(text)
        })
    }
}
