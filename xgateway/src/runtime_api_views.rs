//! Captured management observations. No sampler publishes business state.
use super::*;
use crate::proxy::AttributedSessionCountersSnapshot;
use xgateway_common::{FlowEntry, FlowKey, Stats, StatsKey};

impl GatewayApi {
    pub(super) async fn view(
        &self,
        endpoint: &str,
        query: &BTreeMap<String, String>,
    ) -> Result<ReadView> {
        let (snapshot, metadata, selections, choices, health, pending) = {
            let _capture = self.commit_gate.lock().await;
            let snapshot = self.current();
            let metadata = self.control.metadata().await?;
            let names = snapshot
                .config
                .groups
                .iter()
                .map(|group| group.name.clone())
                .collect::<Vec<_>>();
            let selections = self.control.selections_for(&names).await?;
            let choices = snapshot.groups.selection_snapshot();
            let health = snapshot.groups.health_snapshot();
            let pending = self.control.pending_intents().await?;
            (snapshot, metadata, selections, choices, health, pending)
        };
        let targets = target_names(&snapshot);
        let meta = ReadMeta {
            instance_id: self.selector.sessions.instance_id().into(),
            config_generation: snapshot.generation,
            control_revision: metadata.control_revision,
            observed_at: chrono::Utc::now().to_rfc3339(),
            updating: self.updating.load(Ordering::Acquire)
                || metadata.config_generation != snapshot.generation
                || !pending.is_empty(),
        };
        let mut view = ReadView::new(
            meta,
            Arc::new(snapshot.config.clone()),
            snapshot.rules.clone(),
            targets.clone(),
        );
        // Continuation pages already contain their captured metadata. Do not
        // reread maps, session rows, files, or host commands for a signed cursor.
        if query.contains_key("cursor") {
            return Ok(view);
        }
        let mut history = self
            .selector
            .history
            .lock()
            .map_err(|_| anyhow!("history lock poisoned"))?
            .clone();
        history.insert(snapshot.generation, snapshot.clone());
        if let Some(staging) = self.selector.staging.load_full() {
            history.entry(staging.generation).or_insert(staging);
        }
        view.historical_rules = history
            .iter()
            .map(|(generation, version)| (*generation, version.rules.clone()))
            .collect();
        if endpoint == "/rules"
            && let Some(requested) = query.get("generation")
        {
            let generation = requested
                .parse::<u32>()
                .map_err(|_| ApiError::new("invalid_argument", "invalid generation", 400))?;
            if generation != snapshot.generation
                && !history.contains_key(&generation)
                && let Some(rows) = self.control.load_archived_rules(generation).await?
            {
                view.historical_rule_rows.insert(generation, rows);
            }
        }
        if endpoint == "/rules/match" {
            crate::api::views::MatchQuery::parse(query).map_err(|error| {
                ApiError::new(error.code, error.message, error.status).with_details(error.details)
            })?;
        }
        if matches!(
            endpoint,
            "/flows"
                | "/rules"
                | "/nodes"
                | "/groups"
                | "/dns/mappings"
                | "/dns/cache"
                | "/dns/upstreams"
                | "/dhcp/leases"
                | "/rule-providers"
        ) {
            view.list(endpoint, query).map_err(|error| {
                ApiError::new(error.code, error.message, error.status).with_details(error.details)
            })?;
        }

        let needs_proxy = matches!(
            endpoint,
            "/flows" | "/stats" | "/groups" | "/nodes" | "/rules"
        ) || endpoint.starts_with("/groups/")
            || endpoint.starts_with("/nodes/");
        let attributed = if needs_proxy {
            self.selector.sessions.attributed_counters()
        } else {
            vec![]
        };
        let need_flow_map =
            matches!(endpoint, "/flows" | "/stats" | "/groups") || endpoint.starts_with("/groups/");
        let need_stats = matches!(endpoint, "/stats" | "/rules");
        let dns_business = if need_stats || endpoint == "/system/health" {
            Some(self.dns.business_counts()?)
        } else {
            None
        };
        let (flow_sample, stats_sample, stats_lost) = if need_flow_map || need_stats {
            let bpf = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
            (
                if need_flow_map {
                    Some(bpf.bounded_flows(10_000)?)
                } else {
                    None
                },
                if need_stats {
                    Some(bpf.bounded_stats(10_000)?)
                } else {
                    None
                },
                if need_stats {
                    bpf.stats_lost()?
                } else {
                    Stats::default()
                },
            )
        } else {
            (None, None, Stats::default())
        };
        for group in &snapshot.config.groups {
            let choice = choices.get(&group.name);
            let target = snapshot.registry.target_map().get(&group.name).copied();
            let selection = selections.get(&group.name);
            view.groups.insert(
                group.name.clone(),
                GroupSnapshot {
                    selected: choice.and_then(|choice| choice.0.clone()),
                    selected_source: choice.map_or("default", |choice| choice.1).into(),
                    selection_revision: selection.map_or(0, |selection| selection.revision),
                    listen_port: target
                        .and_then(xgateway_common::target_group)
                        .and_then(|id| snapshot.config.proxy.port_base.checked_add(id as u16)),
                    proxy_sessions_open: attributed
                        .iter()
                        .filter(|entry| {
                            entry.group == group.name
                                && entry.config_generation == Some(snapshot.generation)
                        })
                        .fold(0u64, |count, entry| {
                            count.saturating_add(entry.counters.open)
                        }),
                    flow_observations: flow_sample.as_ref().filter(|sample| sample.complete).map(
                        |sample| {
                            sample
                                .items
                                .iter()
                                .filter(|(_, flow)| {
                                    flow.generation == snapshot.generation
                                        && Some(flow.target) == target
                                })
                                .count()
                        },
                    ),
                },
            );
        }
        for node in &snapshot.config.nodes {
            view.node_definition_ids
                .insert(node.name.clone(), node_definition_id(node));
            if let Some((state, next_probe)) = health.get(&node.name) {
                view.node_health.insert(
                    node.name.clone(),
                    NodeHealthSnapshot {
                        up: state.last_checked_at.map(|_| state.available),
                        latency_ms: state
                            .latency
                            .map(|value| value.as_millis().min(u128::from(u64::MAX)) as u64),
                        consecutive_failures: state.consecutive_failures,
                        last_checked_at: state.last_checked_at.map(system_time),
                        next_check_at: Some(system_time(*next_probe)),
                        error: state.last_error.clone(),
                    },
                );
            }
        }
        for entry in &attributed {
            let node = view
                .node_counters
                .entry(entry.node_definition_id.clone())
                .or_default();
            node.0 = node
                .0
                .saturating_add(entry.counters.payload_from_client_total);
            node.1 = node
                .1
                .saturating_add(entry.counters.payload_to_client_total);
            let open = view
                .node_sessions_open
                .entry(entry.node_definition_id.clone())
                .or_default();
            *open = open.saturating_add(entry.counters.open);
        }
        // A measured node with no sessions has measured zero payload.
        for definition in view.node_definition_ids.values() {
            view.node_counters.entry(definition.clone()).or_default();
            view.node_sessions_open
                .entry(definition.clone())
                .or_default();
        }
        if needs_proxy {
            add_draining(
                &mut view,
                &snapshot,
                &history,
                &attributed,
                flow_sample.as_ref(),
            );
        }
        if matches!(endpoint, "/system" | "/config") {
            let effective = self
                .effective
                .lock()
                .map_err(|_| anyhow!("input lock poisoned"))?
                .clone();
            let inspection = effective.clone();
            let (source_changed, dependency_changed, source_error) =
                tokio::task::spawn_blocking(move || inspect_inputs(&inspection)).await?;
            let loaded = self
                .loaded_at
                .lock()
                .map_err(|_| anyhow!("loaded timestamp lock poisoned"))?
                .clone();
            view.config_summary = json!({"path":self.config_path,"source_sha256":effective.root.sha256,"candidate_digest":effective.digest,
                "source_changed":source_changed,"dependency_changed":dependency_changed,"source_error":source_error,"loaded_at":loaded});
            view.persistent_overrides = json!(
                selections
                    .iter()
                    .filter_map(
                        |(group, selection)| selection.member.as_ref().map(|member| (
                            group.clone(),
                            json!({"member":member,"revision":selection.revision.to_string()})
                        ))
                    )
                    .collect::<BTreeMap<_, _>>()
            );
            if endpoint == "/system" {
                let (tcp, udp, guards) = self.guard_summary()?;
                view.system = json!({"version":env!("CARGO_PKG_VERSION"),"git_commit":option_env!("XGATEWAY_GIT_COMMIT").unwrap_or("unknown"),
                    "api_version":"v1","started_at":self.started_at,"uptime_ms":self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                    "kernel":std::fs::read_to_string("/proc/sys/kernel/osrelease").ok().map(|value|value.trim().to_owned()),
                    "config":view.config_summary,"interfaces":{"lan":{"name":snapshot.config.lan.interface,"address":snapshot.config.lan.address.to_string()},"wan":{"name":snapshot.config.wan.interface}},
                    "capabilities":{"terminate_tcp":tcp,"terminate_udp":udp,"generation_scoped_stats":true,"candidate_commit":true,"sse_replay":true},
                    "termination_guards":guards,"events":{"epoch":metadata.event_epoch,"published_frontier":metadata.published_frontier.to_string(),"pruned_through":metadata.pruned_through.to_string()}});
                view.system["config"]["generation"] = json!(snapshot.generation);
            }
        }
        if endpoint == "/system/health" {
            let actual = self
                .bpf
                .lock()
                .map_err(|_| anyhow!("BPF lock poisoned"))?
                .host_metadata();
            let attached = actual
                .as_ref()
                .ok()
                .map(|metadata| metadata.classifier_attached);
            let ebpf_status = attachment_health_status(attached);
            let protection_attached = actual
                .as_ref()
                .ok()
                .map(|metadata| metadata.protection_attached);
            let nodes_down = health
                .values()
                .filter(|(state, _)| !state.available)
                .count();
            let pending = self.control.pending_intents().await?;
            // A live host observation is bounded; failed commands remain unknown.
            let host = self
                .host
                .lock()
                .map_err(|_| anyhow!("host lock poisoned"))?
                .clone();
            let host_state = host
                .snapshot_with_budget(snapshot.generation, Duration::from_secs(2))
                .await;
            let host_bad = host_state.in_sync != Some(true);
            let overdue=snapshot.registry.all_entries().iter().any(|entry|matches!(entry.status,crate::lifecycle::GroupStatus::Draining{since} if since.elapsed()>=snapshot.config.flow.group_drain_max));
            let orphaned = self.selector.sessions.orphaned_reservations();
            let stats_loss = self
                .bpf
                .lock()
                .map_err(|_| anyhow!("BPF lock poisoned"))?
                .stats_lost();
            let lost_packets = stats_loss
                .as_ref()
                .ok()
                .map(|stats| stats.packets.to_string());
            let dns_overflow = dns_business
                .as_ref()
                .map_or(0, |counts| counts.decision_overflow_total);
            let statistics_degraded =
                !stats_loss.as_ref().is_ok_and(|stats| stats.packets == 0) || dns_overflow > 0;

            view.health = json!({"status":if attached==Some(false) {"failed"}else if attached.is_none()||protection_attached!=Some(true)||nodes_down>0||host_bad||!pending.is_empty()||overdue||orphaned>0||statistics_degraded{"degraded"}else{"ok"},
                "components":{"ebpf":{"status":ebpf_status,"attached":attached,"checked_at":view.meta.observed_at,
                    "message":if actual.is_err(){json!("kernel attachment inspection failed")}else{Value::Null}},
                    "termination_enforcement":{"status":if protection_attached==Some(true){"ok"}else{"degraded"},"attached":protection_attached},"dns":{"status":"ok"},"dhcp":{"status":"ok"},"proxy":{"status":"ok"},"storage":{"status":"ok"},
                    "host_state":{"status":if host_bad{"degraded"}else{"ok"},"checked_at":host_state.checked_at},
                    "control":{"status":if pending.is_empty()&&!overdue&&orphaned==0{"ok"}else{"degraded"},"orphaned_reservations":orphaned,"safe_close_delayed":overdue},"statistics":{"status":if statistics_degraded{"degraded"}else{"ok"},"lost_packets_total":lost_packets,"dns_decision_overflow_total":dns_overflow.to_string()},"nodes":{"status":if nodes_down==0{"ok"}else{"degraded"}}}});
        }
        if endpoint == "/system/host" {
            view.host = self.host_view(&snapshot).await?;
        }
        if endpoint == "/rule-providers" {
            let effective = self
                .effective
                .lock()
                .map_err(|_| anyhow!("input lock poisoned"))?;
            let observations = self
                .provider_observations
                .lock()
                .map_err(|_| anyhow!("provider status lock poisoned"))?;
            let loaded = self
                .loaded_at
                .lock()
                .map_err(|_| anyhow!("loaded timestamp lock poisoned"))?
                .clone();
            for (name, spec) in &snapshot.config.rule_providers {
                let bytes = effective.provider_bytes.get(name);
                let observation = observations.get(name);
                let has_loaded = effective.providers.contains_key(name);
                let default_status = if effective.provider_errors.contains_key(name) {
                    if has_loaded { "stale" } else { "failed" }
                } else {
                    "ok"
                };
                view.providers.push(json!({"name":name,"type":spec.provider_type,"behavior":spec.behavior,
                    "source":if let Some(path)=&spec.path{json!({"kind":"file","path":path})}else{json!({"kind":"url","url":spec.url.as_deref().map(crate::config::redact_url)})},
                    "via":spec.via,"loaded_sha256":bytes.map(|bytes|candidates::sha256(bytes)),
                    "loaded_at":observation.and_then(|value|value.get("loaded_at")).cloned().unwrap_or_else(||json!(loaded)),
                    "last_attempt_at":observation.and_then(|value|value.get("last_attempt_at")),"next_update_at":observation.and_then(|value|value.get("next_update_at")),
                    "interval_ms":spec.interval.as_millis().min(u128::from(u64::MAX)) as u64,
                    "entries":effective.providers.get(name).map(provider_entries),"size_bytes":bytes.map(|bytes|bytes.len().to_string()),
                    "status":observation.and_then(|value|value["status"].as_str()).unwrap_or(default_status),
                    "last_error":observation.and_then(|value|value.get("last_error")).cloned().unwrap_or_else(||
                        if effective.provider_errors.contains_key(name){json!("provider download failed; validated previous content retained")}else{Value::Null})}));
            }
        }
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
                value["target"] = target_at(record.target, record.config_generation, &history);
                value["rule"] = rule_json(record.config_generation, record.rule_index, &history);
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
        if matches!(endpoint, "/dhcp/leases" | "/stats" | "/system/health") {
            let leases = self.dhcp.snapshot(10_000).await?;
            if leases.truncated {
                view.scan_limits
                    .insert("/dhcp/leases".into(), "row_limit".into());
            }
            if leases.degraded && endpoint == "/system/health" {
                if view.health["status"] != "failed" {
                    view.health["status"] = json!("degraded");
                }
                view.health["components"]["dhcp"]["status"] = json!("degraded");
            }
            view.dhcp_pool = serde_json::to_value(leases.pool)?;
            for item in leases.items {
                let mut item = serde_json::to_value(item)?;
                for field in ["granted_at", "expires_at", "hold_until"] {
                    seconds_field(&mut item, field);
                }
                view.dhcp_leases.push(item);
            }
        }
        if need_stats {
            let sample = stats_sample.as_ref().expect("requested statistics");
            view.rule_counters = collect_rule_counters(
                &history,
                &sample.items,
                sample.complete && stats_lost.packets == 0,
                &attributed,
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
                            counters["flow_observations_created_total"] =
                                json!(created.to_string());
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
        }
        if endpoint == "/flows" {
            let sample = flow_sample.as_ref().expect("requested FLOW sampling");
            let scan = self.selector.sessions.bounded_snapshot_filter(
                query.get("state").is_some_and(|state|state=="closed"),10_000,
                |session|crate::api::views::flow_matches(&json!({"kind":"proxy_session","protocol":session.protocol,
                    "state":session.state,"client":{"ip":session.client.ip()},"destination":{"ip":session.destination.ip()},
                    "node":session.node,"target":{"type":"group","name":session.group},"config_generation":session.attribution.config_generation}),query,snapshot.generation));
            if !scan.complete
                && query
                    .get("kind")
                    .is_none_or(|kind| kind != "flow_observation")
                && query.get("state").is_none_or(|state| state != "observed")
            {
                view.scan_limits.insert(
                    "/flows".into(),
                    scan.truncated_reason.unwrap_or("source_incomplete").into(),
                );
            }
            let registered = self.selector.sessions.registered_cookies();
            let cache_cookies = sample
                .items
                .iter()
                .map(|(_, flow)| flow.cookie)
                .collect::<BTreeSet<_>>();
            for session in scan.items.into_iter().filter(|_| {
                query
                    .get("kind")
                    .is_none_or(|kind| kind != "flow_observation")
                    && query.get("state").is_none_or(|state| state != "observed")
            }) {
                let generation = session.attribution.config_generation;
                let index = session.attribution.rule_index;
                let cache_present = session
                    .flow_cookie
                    .map(|cookie| cache_cookies.contains(&cookie));
                let cache_present = if cache_present == Some(false) && !sample.complete {
                    None
                } else {
                    cache_present
                };
                view.flows.push(json!({"id":session.id,"kind":"proxy_session","protocol":session.protocol,
                    "client":endpoint_json(session.client),"destination":endpoint_json(session.destination),"state":session.state,
                    "created_at":millis_time(session.created_at_ms),"last_activity_at":millis_time(session.last_activity_at_ms),
                    "config_generation":generation,"rule":index.map(|index|json!({"index":index,"text":session.attribution.rule_text})),
                    "target":{"type":"group","name":session.group},"node":session.node,"node_definition_id":session.attribution.node_definition_id,
                    "domain":session.attribution.domain,"domain_source":session.attribution.domain_source,
                    "attribution":if generation.is_some()&&index.is_some(){"known"}else{"unattributed"},
                    "payload_from_client_total":session.payload_from_client_total.to_string(),"payload_to_client_total":session.payload_to_client_total.to_string(),
                    "stale_generation":generation.map(|generation|generation!=snapshot.generation),"flow_cache_present":cache_present,
                    "can_terminate":session.can_terminate,"termination_unavailable_reason":session.termination_unavailable_reason}));
            }
            if query.get("kind").is_none_or(|kind| kind != "proxy_session")
                && query.get("state").is_none_or(|state| state == "observed")
            {
                let mono = monotonic_ns()?;
                let wall = chrono::Utc::now().timestamp_millis();
                for (key, flow) in &sample.items {
                    if registered.contains(&flow.cookie) {
                        continue;
                    }
                    if view.flows.len() >= 10_000 {
                        view.scan_limits.insert("/flows".into(), "row_limit".into());
                        break;
                    }
                    if !crate::api::views::flow_matches(
                        &json!({"kind":"flow_observation","protocol":if key.proto==6{"tcp"}else{"udp"},"state":"observed",
                        "client":{"ip":Ipv4Addr::from(key.saddr.to_ne_bytes())},"destination":{"ip":Ipv4Addr::from(key.daddr.to_ne_bytes())},
                        "node":Value::Null,"target":target_at(flow.target,flow.generation,&history),"config_generation":if flow.generation==0{None}else{Some(flow.generation)}}),
                        query,
                        snapshot.generation,
                    ) {
                        continue;
                    }
                    let rule = rule_json(flow.generation, flow.rule_id, &history);
                    let timeout = if flow.closing() {
                        xgateway_common::FIN_TIMEOUT_NS
                    } else if key.proto == 6 {
                        nanos(snapshot.config.flow.tcp_idle)
                    } else {
                        nanos(snapshot.config.flow.udp_idle)
                    };
                    let expiry = flow.timestamp().saturating_add(timeout);
                    view.flows.push(json!({"id":format!("obs_{}_{}",view.meta.instance_id,flow.cookie),"kind":"flow_observation",
                        "protocol":if key.proto==6{"tcp"}else{"udp"},"client":{"ip":Ipv4Addr::from(key.saddr.to_ne_bytes()),"port":key.sport},
                        "destination":{"ip":Ipv4Addr::from(key.daddr.to_ne_bytes()),"port":key.dport},"state":"observed",
                        "config_generation":if flow.generation==0{None}else{Some(flow.generation)},"rule":rule,
                        "target":target_at(flow.target,flow.generation,&history),"node":Value::Null,"domain":Value::Null,
                        "attribution":if flow.generation==0||rule.is_null(){"unattributed"}else{"known"},"can_terminate":false,
                        "stale_generation":if flow.generation==0{None}else{Some(flow.generation!=snapshot.generation)},"flow_cache_present":true,
                        "first_observed_at":Value::Null,"last_observed_at":view.meta.observed_at,"cache_expires_at":boot_time_to_utc(expiry,mono,wall),
                        "last_activity_at":boot_time_to_utc(flow.timestamp(),mono,wall),"unknown_fields":{"first_observed_at":"FLOW stores last activity only"}}));
                }
            }
            if !sample.complete && query.get("kind").is_none_or(|kind| kind != "proxy_session") {
                view.scan_limits
                    .entry("/flows".into())
                    .or_insert_with(|| "scan_limit".into());
            }
        }
        if endpoint == "/stats" {
            let flows = flow_sample.as_ref().expect("FLOW counters requested");
            let stats = stats_sample.as_ref().expect("dataplane counters requested");
            let dataplane = dataplane_totals(&stats.items, &history, stats.complete, &stats_lost);
            let mut by_target = BTreeMap::<String, usize>::new();
            for (_, flow) in &flows.items {
                let target = target_at(flow.target, flow.generation, &history);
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
                "sample_started_at":view.meta.observed_at,"sample_completed_at":chrono::Utc::now().to_rfc3339(),
                "proxy":{"sessions_open":{"tcp":tcp,"udp":udp},"sessions_created_total":counters.created_total.to_string(),
                    "sessions_closed_total":counters.closed_total.to_string(),"stale_generation_sessions_open":stale,
                    "payload_from_client_total":counters.payload_from_client_total.to_string(),"payload_to_client_total":counters.payload_to_client_total.to_string()},
                "flow_observations":{"cached_entries":if flows.complete{Some(flows.items.len())}else{None},"captured_entries":flows.items.len(),
                    "by_target":by_target,"approximate":true,"complete":flows.complete,"counted_at":view.meta.observed_at},
                "dataplane":dataplane,
                "dns":{"queries_total":dns.queries_total.to_string(),"cache_hits_total":dns.cache_hits_total.to_string(),"aaaa_suppressed_total":dns.aaaa_suppressed_total.to_string(),"decisions_total":dns.decisions_total.to_string(),"decision_overflow_total":dns.decision_overflow_total.to_string(),"decision_counts_complete":dns.decision_counts_complete,"mapping_conflicts_total":self.dns.conflict_count().to_string()},
                "dhcp":{"leases_active":view.dhcp_leases.iter().filter(|item|item["kind"]=="lease").count(),
                    "revocation_guards":view.dhcp_leases.iter().filter(|item|item["kind"]=="guard").count(),"complete":!view.scan_limits.contains_key("/dhcp/leases")},
                "termination_guards":guards});
        }
        let after = self.control.metadata().await?;
        if after.control_revision != metadata.control_revision
            || after.config_generation != snapshot.generation
            || self.updating.load(Ordering::Acquire)
        {
            view.meta.updating = true;
        }
        if !self.control.pending_intents().await?.is_empty() {
            view.meta.updating = true;
        }
        if view.meta.updating && matches!(endpoint, "/system" | "/config") {
            for field in [
                "source_sha256",
                "candidate_digest",
                "source_changed",
                "dependency_changed",
                "loaded_at",
            ] {
                view.config_summary[field] = Value::Null;
                if endpoint == "/system" {
                    view.system["config"][field] = Value::Null;
                }
            }
            view.config_summary["source_error"] =
                json!("control publication changed during observation");
            if endpoint == "/system" {
                view.system["config"]["source_error"] =
                    json!("control publication changed during observation");
            }
        }
        Ok(view)
    }

    fn guard_summary(&self) -> Result<(bool, bool, Value)> {
        let bpf = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        let sample = bpf.bounded_tcp_guards(10_000)?;
        Ok((
            bpf.tcp_termination_supported(),
            bpf.udp_termination_supported(),
            json!({"used":if sample.complete{Some(sample.items.len())}else{None},
            "captured":sample.items.len(),"count_complete":sample.complete,"capacity":xgateway_common::GUARD_CAPACITY}),
        ))
    }
    async fn host_view(&self, snapshot: &Snapshot) -> Result<Value> {
        let started = Instant::now();
        let (metadata, flows, dns, stats, guards) = {
            let bpf = self.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
            (
                bpf.host_metadata(),
                bpf.bounded_flows(10_000).ok(),
                bpf.bounded_dns(10_000).ok(),
                bpf.bounded_stats(10_000).ok(),
                bpf.bounded_tcp_guards(10_000).ok(),
            )
        };
        let host = self
            .host
            .lock()
            .map_err(|_| anyhow!("host lock poisoned"))?
            .clone();
        let mut observation = host
            .snapshot_with_budget(
                snapshot.generation,
                Duration::from_secs(5).saturating_sub(started.elapsed()),
            )
            .await;
        let observed = chrono::Utc::now().to_rfc3339();
        let metadata = match metadata {
            Ok(metadata) => metadata,
            Err(_) => {
                observation.tc = vec![
                    json!({"interface":snapshot.config.lan.interface,"direction":"ingress","attach_type":"tcx","program":"xgateway_ingress","prog_id":null,"link_id":null,"attached":null,"error":"kernel attachment inspection failed"}),
                ];
                observation.termination_enforcement = json!({"attached":null,"link_id":null,"pin":null,"guards":null,"guard_count_complete":false,"persistent":null,"error":"kernel attachment inspection failed"});
                if observation.in_sync != Some(false) {
                    observation.in_sync = None;
                }
                let mut result = serde_json::to_value(observation)?;
                result["bpf_observation_error"] = json!("kernel attachment inspection failed");
                return Ok(result);
            }
        };
        observation.tc = vec![
            json!({"interface":snapshot.config.lan.interface,"direction":"ingress","attach_type":"tcx",
            "program":"xgateway_ingress","prog_id":metadata.programs.iter().find(|program|program.name=="xgateway_ingress").map(|program|program.id),
            "link_id":metadata.classifier_link_id,"attached":metadata.classifier_attached}),
        ];
        observation.termination_enforcement = json!({"attached":metadata.protection_attached,"link_id":metadata.protection_link_id,"pin":metadata.protection_pin,
            "guards":guards.as_ref().filter(|sample|sample.complete).map(|sample|sample.items.len()),"guard_count_complete":guards.as_ref().is_some_and(|sample|sample.complete),"persistent":metadata.protection_pin.is_some()});
        observation.bpf_maps=metadata.maps.iter().map(|map|{
            let sampled = match map.name.as_str(){"FLOW"=>flows.as_ref().map(|sample|(sample.items.len(),sample.complete)),"DNS_IP"=>dns.as_ref().map(|sample|(sample.items.len(),sample.complete)),
                "STATS"=>stats.as_ref().map(|sample|(sample.items.len(),sample.complete)),"TCP_GUARD"=>guards.as_ref().map(|sample|(sample.items.len(),sample.complete)),_=>map.logical_entries.map(|entries|(entries,true))};
            let (entries,complete)=sampled.map_or((None,false),|(entries,complete)|(Some(entries),complete));
            json!({"name":map.name,"id":map.id,"type":map.map_type,"key_size":map.key_size,"value_size":map.value_size,"max_entries":map.max_entries,
                "pinned":map.pinned,"entries":if complete{entries}else{None},"captured_entries":entries,"counted_at":observed,"count_complete":complete,"count_source":if map.logical_entries.is_some(){"write_manifest"}else{"bounded_scan"}})
        }).collect();
        if !metadata.classifier_attached || !metadata.protection_attached {
            observation.in_sync = Some(false);
        }
        Ok(serde_json::to_value(observation)?)
    }
}

fn attachment_health_status(attached: Option<bool>) -> &'static str {
    match attached {
        Some(true) => "ok",
        Some(false) => "failed",
        None => "degraded",
    }
}

fn target_names(snapshot: &Snapshot) -> BTreeMap<u16, String> {
    snapshot
        .registry
        .all_entries()
        .into_iter()
        .map(|entry| (entry.target, entry.name))
        .collect()
}
fn unknown_target(target: u16) -> Value {
    match target {
        0 => json!({"type":"direct"}),
        1 => json!({"type":"reject"}),
        _ => json!({"type":"unknown","encoded_target":target}),
    }
}
fn target_at(target: u16, generation: u32, history: &BTreeMap<u32, Arc<Snapshot>>) -> Value {
    if target < 2 {
        return unknown_target(target);
    }
    history
        .get(&generation)
        .and_then(|snapshot| {
            snapshot
                .registry
                .all_entries()
                .into_iter()
                .find(|entry| entry.target == target)
        })
        .map_or_else(
            || unknown_target(target),
            |entry| json!({"type":"group","name":entry.name}),
        )
}
fn rule_json(generation: u32, index: u16, history: &BTreeMap<u32, Arc<Snapshot>>) -> Value {
    if generation == 0 {
        return Value::Null;
    }
    history
        .get(&generation)
        .and_then(|snapshot| snapshot.rules.rule_labels().get(usize::from(index)))
        .map(|text| json!({"index":index,"text":text}))
        .unwrap_or(Value::Null)
}
fn measured_rule_counters(dataplane_complete: bool) -> Value {
    json!({"dataplane_packets_total":if dataplane_complete{json!("0")}else{Value::Null},
    "dataplane_l3_bytes_total":if dataplane_complete{json!("0")}else{Value::Null},"flow_observations_created_total":if dataplane_complete{json!("0")}else{Value::Null},
    "proxy_sessions_created_total":"0","proxy_sessions_closed_total":"0","proxy_sessions_open":0,"dns_decisions_total":Value::Null,
    "proxy_payload_from_client_total":"0","proxy_payload_to_client_total":"0"})
}
fn collect_rule_counters(
    history: &BTreeMap<u32, Arc<Snapshot>>,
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
fn attach_dns_rule_counters(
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
fn dataplane_totals(
    samples: &[(StatsKey, Stats)],
    _history: &BTreeMap<u32, Arc<Snapshot>>,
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
fn add_draining(
    view: &mut ReadView,
    current: &Snapshot,
    history: &BTreeMap<u32, Arc<Snapshot>>,
    attributed: &[AttributedSessionCountersSnapshot],
    flows: Option<&crate::bpf::MapSample<(FlowKey, FlowEntry)>>,
) {
    let mut referenced = BTreeSet::new();
    for entry in attributed {
        if entry.counters.open > 0
            && let Some(generation) = entry.config_generation
            && generation != current.generation
        {
            referenced.insert((generation, entry.group.clone()));
        }
    }
    if let Some(flows) = flows {
        for (_, flow) in &flows.items {
            if flow.generation != current.generation
                && let Some(name) =
                    target_at(flow.target, flow.generation, history)["name"].as_str()
            {
                referenced.insert((flow.generation, name.to_owned()));
            }
        }
    }
    for (generation, name) in referenced {
        let Some(old) = history.get(&generation) else {
            continue;
        };
        let Some(group) = old.config.groups.iter().find(|group| group.name == name) else {
            continue;
        };
        let mut captured = ReadView::new(
            ReadMeta {
                instance_id: view.meta.instance_id.clone(),
                config_generation: generation,
                control_revision: view.meta.control_revision,
                observed_at: view.meta.observed_at.clone(),
                updating: view.meta.updating,
            },
            Arc::new(old.config.clone()),
            old.rules.clone(),
            target_names(old),
        );
        let choices = old.groups.selection_snapshot();
        for definition in &old.config.groups {
            let choice = choices.get(&definition.name);
            captured.groups.insert(
                definition.name.clone(),
                GroupSnapshot {
                    selected: choice.and_then(|choice| choice.0.clone()),
                    selected_source: choice.map_or("default", |choice| choice.1).into(),
                    proxy_sessions_open: attributed
                        .iter()
                        .filter(|entry| {
                            entry.group == definition.name
                                && entry.config_generation == Some(generation)
                        })
                        .fold(0u64, |count, entry| {
                            count.saturating_add(entry.counters.open)
                        }),
                    ..Default::default()
                },
            );
        }
        for (node, (health, next)) in old.groups.health_snapshot() {
            captured.node_health.insert(
                node,
                NodeHealthSnapshot {
                    up: health.last_checked_at.map(|_| health.available),
                    latency_ms: health
                        .latency
                        .map(|value| value.as_millis().min(u128::from(u64::MAX)) as u64),
                    consecutive_failures: health.consecutive_failures,
                    last_checked_at: health.last_checked_at.map(system_time),
                    next_check_at: Some(system_time(next)),
                    error: health.last_error,
                },
            );
        }
        if let Ok(mut row) = captured.object(&format!("/groups/{name}"), &BTreeMap::new()) {
            row.as_object_mut().expect("group DTO").remove("meta");
            row["status"] = json!("draining");
            row["selection_revision"] = Value::Null;
            row["listen_port"] = json!(
                old.registry.entry(&name).and_then(|entry| old
                    .config
                    .proxy
                    .port_base
                    .checked_add(entry.id))
            );
            row["flow_observations"] = json!({"count":flows.filter(|sample|sample.complete).map(|sample|sample.items.iter().filter(|(_,flow)|flow.generation==generation&&target_at(flow.target,generation,history)["name"]==name).count()),"approximate":true});
            let drain = current
                .registry
                .entry(&name)
                .and_then(|entry| match entry.status {
                    crate::lifecycle::GroupStatus::Draining { since } => Some(since),
                    _ => None,
                });
            row["drain_deadline"] = drain
                .and_then(|since| SystemTime::now().checked_sub(since.elapsed()))
                .and_then(|start| start.checked_add(current.config.flow.group_drain_max))
                .map_or(Value::Null, |time| json!(system_time(time)));
            let overdue =
                drain.is_some_and(|since| since.elapsed() >= current.config.flow.group_drain_max);
            row["overdue"] = json!(overdue);
            row["safe_close_delayed"] = json!(overdue);
            let _ = group;
            view.draining_groups.push(row);
        }
    }
    let mut seen = BTreeSet::new();
    for entry in attributed {
        if entry.counters.open == 0
            || view.node_definition_ids.get(&entry.node) == Some(&entry.node_definition_id)
            || !seen.insert(entry.node_definition_id.clone())
        {
            continue;
        }
        let Some(generation) = entry.config_generation else {
            continue;
        };
        let Some(old) = history.get(&generation) else {
            continue;
        };
        let Some(node) = old.config.nodes.iter().find(|node| {
            node.name == entry.node && node_definition_id(node) == entry.node_definition_id
        }) else {
            continue;
        };
        let (server, port) = node
            .address
            .rsplit_once(':')
            .map_or((node.address.as_str(), None), |(host, port)| {
                (host, port.parse::<u16>().ok())
            });
        let counts = attributed
            .iter()
            .filter(|counter| counter.node_definition_id == entry.node_definition_id);
        let (mut open, mut from, mut to) = (0u64, 0u64, 0u64);
        for counter in counts {
            open = open.saturating_add(counter.counters.open);
            from = from.saturating_add(counter.counters.payload_from_client_total);
            to = to.saturating_add(counter.counters.payload_to_client_total);
        }
        view.draining_nodes.push(json!({"name":node.name,"config_generation":generation,"status":"draining","definition_id":entry.node_definition_id,
            "type":node.node_type,"server":server,"port":port,"cipher":node.method,"health":old.groups.health(&node.name).map(|health|json!({"up":health.last_checked_at.map(|_|health.available),"latency_ms":health.latency.map(|value|value.as_millis().min(u128::from(u64::MAX)) as u64),"consecutive_failures":health.consecutive_failures,"last_checked_at":health.last_checked_at.map(system_time),"error":health.last_error,"next_check_at":Value::Null})),
            "used_by":attributed.iter().filter(|counter|counter.node_definition_id==entry.node_definition_id&&counter.counters.open>0).map(|counter|counter.group.clone()).collect::<BTreeSet<_>>(),
            "proxy_sessions_open":open,"payload_from_client_total":from.to_string(),"payload_to_client_total":to.to_string()}));
    }
}
fn inspect_inputs(inputs: &Inputs) -> (Option<bool>, Option<bool>, Option<String>) {
    let classify = |input: &candidates::FileInput| match candidates::FileInput::read(&input.path) {
        Ok(current) => (Some(current.sha256 != input.sha256), None),
        Err(error) if error.to_string() == "source_changed" => (Some(true), None),
        Err(_) => (
            None,
            Some("configured local input could not be inspected".to_owned()),
        ),
    };
    let (source, error) = classify(&inputs.root);
    let mut dependency = Some(false);
    let mut errors = error;
    for input in &inputs.local {
        let (changed, error) = classify(input);
        if changed == Some(true) {
            dependency = Some(true);
        } else if changed.is_none() && dependency != Some(true) {
            dependency = None;
        }
        if error.is_some() {
            errors = error;
        }
    }
    (source, dependency, errors)
}
fn provider_entries(provider: &RuleSet) -> usize {
    if !provider.geosite_entries.is_empty() {
        provider.geosite_entries.values().map(Vec::len).sum()
    } else if !provider.categories.is_empty() {
        provider.categories.values().map(Vec::len).sum()
    } else {
        provider.rules.len()
    }
}
fn add_decimal(value: &mut Value, key: &str, amount: u64) {
    let old = value[key]
        .as_str()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    value[key] = json!(old.saturating_add(amount).to_string());
}
fn endpoint_json(address: SocketAddr) -> Value {
    json!({"ip":address.ip(),"port":address.port()})
}
fn seconds_field(value: &mut Value, field: &str) {
    if let Some(seconds) = value[field].as_i64() {
        value[field] =
            json!(chrono::DateTime::from_timestamp(seconds, 0).map(|time| time.to_rfc3339()));
    }
}
fn millis_time(value: u64) -> Option<String> {
    i64::try_from(value)
        .ok()
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map(|time| time.to_rfc3339())
}
fn boot_time_to_utc(value: u64, now: u64, wall: i64) -> Option<String> {
    let delta = i128::from(value) - i128::from(now);
    let millis = i128::from(wall) + delta / 1_000_000;
    i64::try_from(millis)
        .ok()
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map(|time| time.to_rfc3339())
}
fn system_time(value: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(value).to_rfc3339()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_attachment_is_degraded_and_confirmed_detach_is_failed() {
        assert_eq!(attachment_health_status(None), "degraded");
        assert_eq!(attachment_health_status(Some(false)), "failed");
        assert_eq!(attachment_health_status(Some(true)), "ok");
    }
    fn snapshot(generation: u32, name: &str, password: &str) -> Arc<Snapshot> {
        let mut config = Config::parse(include_str!("../../config.example.yaml")).unwrap();
        config.nodes.truncate(1);
        config.nodes[0].name = "same-node".into();
        config.nodes[0].password = password.into();
        config.groups = vec![crate::config::GroupConfig {
            name: name.into(),
            kind: crate::config::GroupKind::Select {
                members: vec!["same-node".into()],
                default: "same-node".into(),
            },
        }];
        config.rules = vec![format!("MATCH,{name}")];
        let registry = GroupRegistry::from_names(&group_names(&config), Instant::now()).unwrap();
        let rules = Arc::new(
            Rules::compile(&config.rules, &registry.target_map(), &BTreeMap::new()).unwrap(),
        );
        let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes).unwrap());
        Arc::new(Snapshot {
            config,
            rules,
            groups,
            registry,
            generation,
            providers: Arc::new(BTreeMap::new()),
            retired: BTreeMap::new(),
        })
    }
    fn history() -> BTreeMap<u32, Arc<Snapshot>> {
        BTreeMap::from([
            (1, snapshot(1, "old-group", "old-secret")),
            (2, snapshot(2, "new-group", "new-secret")),
        ])
    }
    fn stats() -> Vec<(StatsKey, Stats)> {
        vec![
            (
                StatsKey {
                    generation: 1,
                    rule_id: 0,
                    target: 2,
                },
                Stats {
                    packets: 3,
                    bytes: 120,
                    flows_created: 2,
                },
            ),
            (
                StatsKey {
                    generation: 1,
                    rule_id: 0,
                    target: 3,
                },
                Stats {
                    packets: 2,
                    bytes: 80,
                    flows_created: 1,
                },
            ),
            (
                StatsKey {
                    generation: 2,
                    rule_id: 0,
                    target: 2,
                },
                Stats {
                    packets: 7,
                    bytes: 280,
                    flows_created: 5,
                },
            ),
            (
                StatsKey {
                    generation: 0,
                    rule_id: u16::MAX,
                    target: 0,
                },
                Stats {
                    packets: 11,
                    bytes: 440,
                    flows_created: 3,
                },
            ),
        ]
    }
    fn proxy(generation: u32, group: &str, node: &str) -> AttributedSessionCountersSnapshot {
        AttributedSessionCountersSnapshot {
            config_generation: Some(generation),
            rule_index: Some(0),
            group: group.into(),
            node: "same-node".into(),
            node_definition_id: node.into(),
            counters: crate::proxy::SessionCountersSnapshot {
                created_total: 4,
                closed_total: 3,
                open: 1,
                payload_from_client_total: 100,
                payload_to_client_total: 200,
            },
        }
    }
    #[test]
    fn dns_rule_counters_scope_generations_sum_targets_and_mark_loss() {
        let generations = BTreeSet::from([1, 2]);
        let decisions = BTreeMap::from([
            ((1, 0, 2), 3),
            ((1, 0, 3), 2),
            ((2, 0, 2), 7),
            ((0, u16::MAX, 0), 9),
            ((5, 0, 2), 11),
        ]);
        let baseline = BTreeMap::from([
            ((1, 0), measured_rule_counters(true)),
            ((2, 0), measured_rule_counters(true)),
            ((2, 1), measured_rule_counters(true)),
            ((3, 0), measured_rule_counters(true)),
            ((5, 0), measured_rule_counters(true)),
        ]);
        let mut counters = baseline.clone();
        attach_dns_rule_counters(&mut counters, &generations, &decisions, true);
        assert_eq!(counters[&(1, 0)]["dns_decisions_total"], "5");
        assert_eq!(counters[&(2, 0)]["dns_decisions_total"], "7");
        assert_eq!(counters[&(2, 1)]["dns_decisions_total"], "0");
        assert!(counters[&(3, 0)]["dns_decisions_total"].is_null());
        assert!(counters[&(3, 0)]["dns_decisions_complete"].is_null());
        assert_eq!(counters[&(5, 0)]["dns_decisions_total"], "11");
        assert!(!counters.contains_key(&(0, u16::MAX)));
        let mut incomplete = baseline;
        attach_dns_rule_counters(&mut incomplete, &generations, &decisions, false);
        assert_eq!(incomplete[&(1, 0)]["dns_decisions_total"], "5");
        assert_eq!(incomplete[&(1, 0)]["dns_decisions_sample"], "5");
        assert_eq!(incomplete[&(1, 0)]["dns_decisions_complete"], true);
        assert!(incomplete[&(2, 1)]["dns_decisions_total"].is_null());
        assert_eq!(incomplete[&(2, 1)]["dns_decisions_complete"], false);
        assert_eq!(incomplete[&(2, 1)]["dns_decisions_sample"], "0");
        assert!(incomplete[&(3, 0)]["dns_decisions_sample"].is_null());
    }
    #[test]
    fn counters_aggregate_all_targets_and_preserve_generation_payload_identity() {
        let history = history();
        let old_id = node_definition_id(&history[&1].config.nodes[0]);
        let values =
            collect_rule_counters(&history, &stats(), true, &[proxy(1, "old-group", &old_id)]);
        assert_eq!(values[&(1, 0)]["dataplane_packets_total"], "5");
        assert_eq!(values[&(1, 0)]["dataplane_l3_bytes_total"], "200");
        assert_eq!(values[&(1, 0)]["flow_observations_created_total"], "3");
        assert_eq!(values[&(2, 0)]["dataplane_packets_total"], "7");
        assert_eq!(values[&(1, 0)]["proxy_sessions_open"], 1);
        assert_eq!(values[&(1, 0)]["proxy_sessions_created_total"], "4");
        assert_eq!(values[&(1, 0)]["proxy_payload_from_client_total"], "100");
        assert_eq!(values[&(2, 0)]["proxy_payload_from_client_total"], "0");
        assert!(!values.contains_key(&(0, u16::MAX)));
        let empty = collect_rule_counters(&history, &[], true, &[]);
        assert_eq!(empty[&(2, 0)]["dataplane_packets_total"], "0");
        let partial = collect_rule_counters(&history, &stats(), false, &[]);
        assert!(partial[&(1, 0)]["dataplane_packets_total"].is_null());
        assert_eq!(partial[&(1, 0)]["dataplane_sample_packets"], "5");
        assert!(partial[&(2, 0)]["flow_observations_created_total"].is_null());
    }
    #[test]
    fn dataplane_lost_and_recovered_attribution_are_reported_without_fake_precision() {
        let history = history();
        let lost = Stats {
            packets: 9,
            bytes: 360,
            flows_created: 2,
        };
        let full = dataplane_totals(&stats(), &history, true, &lost);
        assert_eq!(full["packets_total"], "32");
        assert_eq!(full["l3_bytes_total"], "1280");
        assert_eq!(full["unattributed_packets_total"], "20");
        assert_eq!(full["lost_packets_total"], "9");
        assert_eq!(full["rule_counters_complete"], false);
        let partial = dataplane_totals(&stats(), &history, false, &lost);
        assert!(partial["packets_total"].is_null());
        assert!(partial["unattributed_packets_total"].is_null());
        assert_eq!(partial["sample_packets"], "32");
        // Pruning historical display metadata does not reclassify an originally
        // known generation as a newly recovered, unknown packet.
        let without_old = BTreeMap::from([(2, history[&2].clone())]);
        assert_eq!(
            dataplane_totals(&stats(), &without_old, true, &Stats::default())["unattributed_packets_total"],
            "11"
        );
    }
    #[test]
    fn reused_target_and_node_names_keep_immutable_old_definitions() {
        let history = history();
        assert_eq!(target_at(2, 1, &history)["name"], "old-group");
        assert_eq!(target_at(2, 2, &history)["name"], "new-group");
        assert_eq!(target_at(2, 99, &history)["type"], "unknown");
        assert_eq!(rule_json(1, 0, &history)["text"], "MATCH,old-group");
        assert!(rule_json(0, u16::MAX, &history).is_null());
        let current = &history[&2];
        let old_id = node_definition_id(&history[&1].config.nodes[0]);
        let new_id = node_definition_id(&current.config.nodes[0]);
        assert_ne!(old_id, new_id);
        let mut view = ReadView::new(
            ReadMeta {
                instance_id: "test".into(),
                config_generation: 2,
                control_revision: 3,
                observed_at: "2026-10-13T00:00:00Z".into(),
                updating: false,
            },
            Arc::new(current.config.clone()),
            current.rules.clone(),
            target_names(current),
        );
        view.node_definition_ids.insert("same-node".into(), new_id);
        add_draining(
            &mut view,
            current,
            &history,
            &[proxy(1, "old-group", &old_id)],
            None,
        );
        assert_eq!(view.draining_groups.len(), 1);
        assert_eq!(view.draining_groups[0]["config_generation"], 1);
        assert_eq!(view.draining_groups[0]["proxy_sessions_open"], 1);
        assert_eq!(view.draining_nodes[0]["definition_id"], old_id);
        assert_eq!(view.draining_nodes[0]["payload_to_client_total"], "200");
        assert!(!view.draining_nodes[0].to_string().contains("old-secret"));
    }
    #[test]
    fn source_observation_distinguishes_changed_bytes_and_unreadable_dependencies() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config");
        std::fs::write(&path, b"first").unwrap();
        let root = candidates::FileInput::read(&path).unwrap();
        let config = Config::parse(include_str!("../../config.example.yaml")).unwrap();
        let inputs = Inputs {
            config,
            root,
            local: vec![],
            providers: Arc::new(BTreeMap::new()),
            provider_bytes: BTreeMap::new(),
            provider_errors: BTreeMap::new(),
            verify_root: true,
            digest: "opaque".into(),
            bytes: 5,
        };
        assert_eq!(inspect_inputs(&inputs), (Some(false), Some(false), None));
        std::fs::write(&path, b"other").unwrap();
        assert_eq!(inspect_inputs(&inputs).0, Some(true));
        std::fs::remove_file(path).unwrap();
        let (changed, _, error) = inspect_inputs(&inputs);
        assert_eq!(changed, None);
        assert!(error.unwrap().contains("could not be inspected"));
    }
    #[test]
    fn boot_times_and_observation_timestamps_preserve_unknowns_without_wrapping() {
        assert_eq!(
            boot_time_to_utc(2_000_000_000, 1_000_000_000, 0).as_deref(),
            Some("1970-01-01T00:00:01+00:00")
        );
        assert_eq!(
            boot_time_to_utc(0, 1_000_000_000, 0).as_deref(),
            Some("1969-12-31T23:59:59+00:00")
        );
        assert!(millis_time(u64::MAX).is_none());
        let mut value = json!({"expires_at":null});
        seconds_field(&mut value, "expires_at");
        assert!(value["expires_at"].is_null());
    }
}
