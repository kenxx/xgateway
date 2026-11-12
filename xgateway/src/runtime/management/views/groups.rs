//! Group/node observations and historical draining definitions.

use super::*;

pub(super) fn populate(view: &mut ReadView, observations: &Observations) {
    let snapshot = &observations.snapshot;
    let choices = &observations.choices;
    let selections = &observations.selections;
    let attributed = &observations.attributed;
    let flow_sample = &observations.flow_sample;
    let health = &observations.health;
    let needs_proxy = observations.needs_proxy;
    let history = &observations.history;
    for group in &snapshot.config.groups {
        let choice = choices.get(&group.name);
        let target = snapshot.registry.target_map().get(&group.name).copied();
        let selection = selections.get(&group.name);
        view.groups.insert(
            group.name.clone(),
            GroupSnapshot {
                selected: choice.and_then(|choice| choice.selected.clone()),
                auto_timing: choice.map(|choice| choice.timing),
                selected_source: choice.map_or("default", |choice| choice.source).into(),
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
                    latency: state.latency,
                    consecutive_failures: state.consecutive_failures,
                    last_checked_at: state.last_checked_at.map(system_time),
                    next_check_at: Some(system_time(*next_probe)),
                    error: state.last_error.clone(),
                },
            );
        }
    }
    // DIRECT has transport health, but is not a configured SS node and must
    // never appear in /nodes or receive a synthetic node definition.
    if let Some((state, next_probe)) = health.get("DIRECT") {
        view.node_health.insert(
            "DIRECT".into(),
            NodeHealthSnapshot {
                up: state.last_checked_at.map(|_| state.available),
                latency_ms: state
                    .latency
                    .map(|value| value.as_millis().min(u128::from(u64::MAX)) as u64),
                latency: state.latency,
                consecutive_failures: state.consecutive_failures,
                last_checked_at: state.last_checked_at.map(system_time),
                next_check_at: Some(system_time(*next_probe)),
                error: state.last_error.clone(),
            },
        );
    }
    for entry in attributed {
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
        add_draining(view, snapshot, history, attributed, flow_sample.as_ref());
        for row in &mut view.draining_nodes {
            row["proxy_counters_complete"] = json!(view.proxy_counters_complete);
            if !view.proxy_counters_complete {
                row["payload_from_client_sample"] = row["payload_from_client_total"].take();
                row["payload_to_client_sample"] = row["payload_to_client_total"].take();
            }
        }
    }
}

pub(super) fn add_draining(
    view: &mut ReadView,
    current: &Snapshot,
    history: &BTreeMap<u32, Arc<HistoricalSnapshot>>,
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
        let mut historical_config = view.config.as_ref().clone();
        historical_config.nodes = old.config.nodes.clone();
        historical_config.groups = old.config.groups.clone();
        historical_config.proxy = old.config.proxy.clone();
        let mut captured = ReadView::new(
            ReadMeta {
                instance_id: view.meta.instance_id.clone(),
                config_generation: generation,
                control_revision: view.meta.control_revision,
                observed_at: view.meta.observed_at.clone(),
                updating: view.meta.updating,
            },
            Arc::new(historical_config),
            view.rules.clone(),
            old.registry
                .all_entries()
                .into_iter()
                .map(|entry| (entry.target, entry.name))
                .collect(),
        );
        let Some(runtime) = old.groups() else {
            continue;
        };
        let observations = runtime.observation_snapshot();
        let choices = observations.selections;
        for definition in &old.config.groups {
            let choice = choices.get(&definition.name);
            captured.groups.insert(
                definition.name.clone(),
                GroupSnapshot {
                    selected: choice.and_then(|choice| choice.selected.clone()),
                    auto_timing: choice.map(|choice| choice.timing),
                    selected_source: choice.map_or("default", |choice| choice.source).into(),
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
        for (node, (health, next)) in observations.health {
            captured.node_health.insert(
                node,
                NodeHealthSnapshot {
                    up: health.last_checked_at.map(|_| health.available),
                    latency_ms: health
                        .latency
                        .map(|value| value.as_millis().min(u128::from(u64::MAX)) as u64),
                    latency: health.latency,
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
            node.name == entry.node
                && old.node_definition_ids.get(&node.name) == Some(&entry.node_definition_id)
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
            "type":node.node_type,"server":server,"port":port,"cipher":node.method,"health":old.groups().and_then(|groups| groups.health(&node.name)).map(|health|json!({"up":health.last_checked_at.map(|_|health.available),"latency_ms":health.latency.map(|value|value.as_millis().min(u128::from(u64::MAX)) as u64),"consecutive_failures":health.consecutive_failures,"last_checked_at":health.last_checked_at.map(system_time),"error":health.last_error,"next_check_at":Value::Null})),
            "used_by":attributed.iter().filter(|counter|counter.node_definition_id==entry.node_definition_id&&counter.counters.open>0).map(|counter|counter.group.clone()).collect::<BTreeSet<_>>(),
            "proxy_sessions_open":open,"payload_from_client_total":from.to_string(),"payload_to_client_total":to.to_string()}));
    }
}
