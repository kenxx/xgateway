use super::*;
#[test]
fn unknown_attachment_is_degraded_and_confirmed_detach_is_failed() {
    assert_eq!(attachment_health_status(None), "degraded");
    assert_eq!(attachment_health_status(Some(false)), "failed");
    assert_eq!(attachment_health_status(Some(true)), "ok");
}
fn snapshot(generation: u32, name: &str, password: &str) -> Arc<Snapshot> {
    let mut config = Config::parse(include_str!("../../../../../config.example.yaml")).unwrap();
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
    let rules =
        Arc::new(Rules::compile(&config.rules, &registry.target_map(), &BTreeMap::new()).unwrap());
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
fn history() -> BTreeMap<u32, Arc<HistoricalSnapshot>> {
    BTreeMap::from([
        (1, snapshot(1, "old-group", "old-secret").historical()),
        (2, snapshot(2, "new-group", "new-secret").historical()),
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
    let old_id = history[&1].node_definition_ids["same-node"].clone();
    let values = collect_rule_counters(&history, &stats(), true, &[proxy(1, "old-group", &old_id)]);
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
    let current = &snapshot(2, "new-group", "new-secret");
    let old_id = history[&1].node_definition_ids["same-node"].clone();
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
    let config = Config::parse(include_str!("../../../../../config.example.yaml")).unwrap();
    let inputs = Inputs {
        config,
        root,
        local: vec![],
        providers: Arc::new(BTreeMap::new()),
        provider_bytes: BTreeMap::new(),
        provider_errors: BTreeMap::new(),
        refreshed_providers: BTreeMap::new(),
        checked_providers: Default::default(),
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
