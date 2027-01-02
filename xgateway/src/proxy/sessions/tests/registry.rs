use super::*;

#[test]
fn lifecycle_references_cover_large_live_sets_without_display_limits() {
    let registry = SessionRegistry::with_limits("lifecycle", 12_000, Duration::ZERO);
    let control = TestFlows::new();
    let mut owners = Vec::new();
    for port in 1..=10_001 {
        owners.push(register(
            &registry,
            SessionProtocol::Tcp,
            control.clone(),
            port,
        ));
    }
    let unknown = registry
        .register(
            SessionProtocol::Tcp,
            "10.0.0.2:12000".parse().unwrap(),
            "203.0.113.2:443".parse().unwrap(),
            4,
            "other",
            &node(),
            SessionAttribution::default(),
            control,
        )
        .unwrap();
    let references = registry.lifecycle_references();
    assert!(references.unknown_generation);
    assert!(references.targets.contains(&4));
    assert!(references.generations.contains(&7));
    drop(unknown);
    let references = registry.lifecycle_references();
    assert!(!references.unknown_generation);
    assert!(!references.targets.contains(&4));
    assert!(references.generations.contains(&7));
    drop(owners);
    let references = registry.lifecycle_references();
    assert!(references.targets.is_empty());
    assert!(references.generations.is_empty());
}

#[test]
fn retired_attribution_is_bounded_and_global_totals_and_live_identities_survive() {
    let registry = SessionRegistry::with_limits("compaction", 8, Duration::ZERO);
    let control = TestFlows::new();
    let live = register(&registry, SessionProtocol::Tcp, control.clone(), 1);
    let live_definition = live.entry.attribution.node_definition_id.clone();
    live.handle().upload(7);
    for generation in 8..6008 {
        let owner = registry
            .register(
                SessionProtocol::Udp,
                "10.0.0.2:2".parse().unwrap(),
                "203.0.113.2:443".parse().unwrap(),
                3,
                "proxy",
                &node(),
                SessionAttribution {
                    config_generation: Some(generation),
                    ..Default::default()
                },
                control.clone(),
            )
            .unwrap();
        owner.handle().upload(2);
        owner.handle().download(3);
        drop(owner);
    }
    registry.prune();
    let details = registry.attributed_counters();
    assert_eq!(
        details.len(),
        crate::proxy::counter_history::IDLE_COUNTER_LIMIT + 1
    );
    assert!(!registry.attributed_counters_complete());
    assert!(registry.attributed_counter_evictions() > 0);
    assert!(details.iter().any(|row| row.config_generation == Some(7)
        && row.node_definition_id == live_definition
        && row.counters.open == 1));
    let totals = registry.counters();
    assert_eq!(
        (totals.created_total, totals.closed_total, totals.open),
        (6001, 6000, 1)
    );
    assert_eq!(totals.payload_from_client_total, 12007);
    assert_eq!(totals.payload_to_client_total, 18000);
    assert_eq!(registry.protocol_open(), (1, 0));
    for row in registry.named_counters() {
        assert_eq!(row.counters.created_total, 6001);
        assert_eq!(row.counters.payload_from_client_total, 12007);
        assert_eq!(row.counters.payload_to_client_total, 18000);
    }
    assert_eq!(registry.name_overflow().created_total, 0);
}

#[test]
fn new_name_cardinality_is_bounded_without_losing_existing_lifetime_totals() {
    let registry = SessionRegistry::new("names");
    let original = registry.named_counter("node", "original");
    let overflow = 8;
    for n in 0..8191 + overflow {
        registry
            .named_counter("node", &format!("node-{n}"))
            .created
            .fetch_add(1, Ordering::Relaxed);
    }
    assert_eq!(registry.named_counters().len(), 8192);
    assert_eq!(registry.name_overflow().created_total, overflow);
    let retained = registry.named_counter("node", "original");
    assert!(Arc::ptr_eq(&original, &retained));
    retained.created.fetch_add(5, Ordering::Relaxed);
    assert_eq!(original.snapshot().created_total, 5);
}

#[tokio::test]
async fn flow_lru_loss_does_not_erase_registry_or_historical_attribution() {
    let registry = SessionRegistry::new("lru");
    let control = TestFlows::new();
    let owner = register(&registry, SessionProtocol::Udp, control.clone(), 3);
    let id = owner.entry.id.clone();
    owner.handle().active();
    owner.handle().upload(12);
    owner.handle().download(33);
    control.cookie.store(0, Ordering::Release); // LRU entry unavailable.
    let row = registry.get(&id).unwrap();
    assert_eq!(row.flow_cookie, Some(11));
    assert_eq!(row.attribution.config_generation, Some(7));
    assert_eq!(row.attribution.rule_text.as_deref(), Some("MATCH,proxy"));
    assert_eq!(
        (row.payload_from_client_total, row.payload_to_client_total),
        (12, 33)
    );
    assert_eq!(registry.snapshot(false).len(), 1);
    drop(owner);
    assert_eq!(control.deleted.load(Ordering::Acquire), 0);
}
#[tokio::test]
async fn old_incarnation_drop_and_delete_cannot_remove_new_tuple_owner() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("aba");
    let old = register(&registry, SessionProtocol::Udp, control.clone(), 4);
    let old_id = old.entry.id.clone();
    let old_handle = old.handle();
    control.cookie.store(12, Ordering::Release);
    let new = register(&registry, SessionProtocol::Udp, control.clone(), 4);
    let new_id = new.entry.id.clone();
    let new_handle = new.handle();
    assert_ne!(old_id, new_id);
    assert!(!old_handle.accepting());
    assert!(new_handle.accepting());
    drop(old);
    assert!(new_handle.accepting());
    assert_eq!(control.deleted.load(Ordering::Acquire), 0);
    assert!(registry.terminate(&old_id).await.unwrap().already_closed);
    assert!(new_handle.accepting());
    drop(new);
    assert_eq!(control.deleted.load(Ordering::Acquire), 12);
}
#[test]
fn session_ids_are_instance_scoped_retained_briefly_and_never_reused() {
    let control = TestFlows::new();
    let retention = Duration::from_secs(30);
    let registry = SessionRegistry::with_limits("inst_with_separator", 1, retention);
    let owner = register(&registry, SessionProtocol::Udp, control.clone(), 6);
    let old_id = owner.entry.id.clone();
    assert!(
        registry
            .register(
                SessionProtocol::Udp,
                SocketAddr::from(([10, 0, 0, 2], 7)),
                "203.0.113.2:443".parse().unwrap(),
                3,
                "proxy",
                &node(),
                Default::default(),
                control.clone()
            )
            .is_err()
    );
    drop(owner);
    assert_eq!(registry.snapshot(true).len(), 1);
    {
        let mut rows = registry.rows.lock().unwrap();
        let closed = rows.closed_order.first().unwrap().0;
        registry.prune_rows(&mut rows, closed + retention - Duration::from_millis(1));
        assert!(
            rows.entries.contains_key(&old_id),
            "retained up to the expiry boundary"
        );
        registry.prune_rows(&mut rows, closed + retention);
    }
    assert_eq!(
        registry.get(&old_id).unwrap_err(),
        SessionLookupError::NotFound
    );
    let owner = register(&registry, SessionProtocol::Udp, control, 6);
    assert_ne!(owner.entry.id, old_id);
    assert_eq!(
        SessionRegistry::new("inst")
            .get(&owner.entry.id)
            .unwrap_err(),
        SessionLookupError::InstanceExpired
    );
    let counters = registry.counters();
    assert_eq!(
        (counters.created_total, counters.closed_total, counters.open),
        (2, 1, 1)
    );
}
#[test]
fn definition_ids_hide_plain_secret_digest_and_change_with_definition() {
    let first = node();
    let mut changed = node();
    changed.password.push('2');
    assert_eq!(node_definition_id(&first), node_definition_id(&first));
    assert_ne!(node_definition_id(&first), node_definition_id(&changed));
    assert!(node_definition_id(&first).starts_with("ndef_"));
    assert!(!node_definition_id(&first).contains("secret"));
}
#[tokio::test]
async fn joinset_abort_acknowledges_only_after_owned_io_is_destroyed() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("abort");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 8);
    let id = owner.entry.id.clone();
    let task = actor(owner, control.events.clone()).await;
    task.abort();
    let _ = task.await;
    assert_eq!(registry.get(&id).unwrap().state, SessionState::Closed);
    assert_eq!(*control.events.lock().unwrap(), ["socket_drop"]);
    assert_eq!(registry.counters().closed_total, 1);
}
#[test]
fn cumulative_session_stats_keep_old_generation_and_secret_definition_after_rows_expire() {
    let registry = SessionRegistry::with_limits("counterversions", 8, Duration::ZERO);
    let control = TestFlows::new();
    let first = register(&registry, SessionProtocol::Udp, control.clone(), 10);
    let first_def = first.entry.attribution.node_definition_id.clone();
    first.handle().upload(10);
    first.handle().download(5);
    let mut changed = node();
    changed.password.push('x');
    let second = registry
        .register(
            SessionProtocol::Udp,
            SocketAddr::from(([10, 0, 0, 2], 11)),
            "203.0.113.2:443".parse().unwrap(),
            3,
            "proxy",
            &changed,
            SessionAttribution {
                config_generation: Some(8),
                rule_index: Some(3),
                ..Default::default()
            },
            control,
        )
        .unwrap();
    second.handle().upload(20);
    second.handle().download(25);
    drop(first);
    registry.prune();
    assert_eq!(registry.snapshot(true).len(), 1);
    let counters = registry.attributed_counters();
    assert_eq!(counters.len(), 2);
    let old = counters
        .iter()
        .find(|row| row.config_generation == Some(7))
        .unwrap();
    let new = counters
        .iter()
        .find(|row| row.config_generation == Some(8))
        .unwrap();
    assert_eq!(old.node_definition_id, first_def);
    assert_ne!(old.node_definition_id, new.node_definition_id);
    assert_eq!(
        (
            old.counters.created_total,
            old.counters.closed_total,
            old.counters.open
        ),
        (1, 1, 0)
    );
    assert_eq!(
        (
            old.counters.payload_from_client_total,
            old.counters.payload_to_client_total
        ),
        (10, 5)
    );
    assert_eq!(
        (
            new.counters.payload_from_client_total,
            new.counters.payload_to_client_total
        ),
        (20, 25)
    );
}
#[test]
fn bounded_snapshots_filter_state_and_report_row_limit_without_losing_open_gauges() {
    let registry = SessionRegistry::new("bounded");
    let control = TestFlows::new();
    let tcp = register(&registry, SessionProtocol::Tcp, control.clone(), 20);
    let udp1 = register(&registry, SessionProtocol::Udp, control.clone(), 21);
    let udp2 = register(&registry, SessionProtocol::Udp, control, 22);
    assert_eq!(registry.protocol_open(), (1, 2));
    let limited = registry.bounded_snapshot(false, 2);
    assert_eq!(limited.items.len(), 2);
    assert!(!limited.complete);
    assert_eq!(limited.truncated_reason, Some("row_limit"));
    drop(tcp);
    assert_eq!(registry.protocol_open(), (0, 2));
    let closed = registry.bounded_snapshot_state(Some(SessionState::Closed), true, 1);
    assert!(closed.complete);
    assert_eq!(closed.items.len(), 1);
    assert_eq!(closed.items[0].protocol, SessionProtocol::Tcp);
    let live = registry.bounded_snapshot(false, 10);
    assert!(live.complete);
    assert_eq!(live.items.len(), 2);
    assert!(registry.registered_cookies().contains(&11));
    drop(udp1);
    drop(udp2);
    assert_eq!(registry.protocol_open(), (0, 0));
    assert!(registry.registered_cookies().is_empty());
}
#[test]
fn recent_closed_capacity_is_bounded_and_exposes_incomplete_history() {
    let mut registry = SessionRegistry::new("closedcapacity");
    Arc::get_mut(&mut registry).unwrap().max_closed = 2;
    let control = TestFlows::new();
    let first = register(&registry, SessionProtocol::Tcp, control.clone(), 23);
    let old_id = first.entry.id.clone();
    drop(first);
    drop(register(
        &registry,
        SessionProtocol::Tcp,
        control.clone(),
        24,
    ));
    drop(register(&registry, SessionProtocol::Tcp, control, 25));
    assert_eq!(
        registry.get(&old_id).unwrap_err(),
        SessionLookupError::NotFound
    );
    let scan = registry.bounded_snapshot(true, 10);
    assert_eq!(scan.items.len(), 2);
    assert!(!scan.complete);
    assert_eq!(scan.truncated_reason, Some("closed_retention_capacity"));
    assert!(registry.bounded_snapshot(false, 10).complete);
    assert_eq!(registry.counters().created_total, 3);
    assert_eq!(registry.counters().closed_total, 3);
    assert!(registry.registered_cookies().is_empty());
}
#[test]
fn registration_rejects_changed_incarnation_before_assigning_old_rule_to_new_cookie() {
    let registry = SessionRegistry::new("selectionrace");
    let control = TestFlows::new();
    let result = registry.register(
        SessionProtocol::Udp,
        "10.0.0.2:26".parse().unwrap(),
        "203.0.113.2:443".parse().unwrap(),
        3,
        "proxy",
        &node(),
        SessionAttribution {
            config_generation: Some(7),
            rule_index: Some(3),
            expected_flow_cookie: Some(10),
            ..Default::default()
        },
        control.clone(),
    );
    assert!(
        result
            .err()
            .unwrap()
            .to_string()
            .contains("flow_incarnation_changed")
    );
    assert!(registry.snapshot(true).is_empty());
    assert_eq!(registry.counters().created_total, 0);
    assert_eq!(registry.protocol_open(), (0, 0));
    assert_eq!(control.cookie.load(Ordering::Acquire), 11);
}
#[test]
fn bounded_filter_applies_predicate_before_row_limit() {
    let registry = SessionRegistry::new("filterbeforelimit");
    let control = TestFlows::new();
    let first = register(&registry, SessionProtocol::Tcp, control.clone(), 34);
    let second = register(&registry, SessionProtocol::Udp, control, 35);
    let scan =
        registry.bounded_snapshot_filter(false, 1, |row| row.protocol == SessionProtocol::Udp);
    assert!(scan.complete);
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].protocol, SessionProtocol::Udp);
    drop(first);
    drop(second);
}
#[test]
fn blocked_target_rejects_tcp_udp_and_supersession_without_cancelling_old_owner() {
    for protocol in [SessionProtocol::Tcp, SessionProtocol::Udp] {
        let registry = SessionRegistry::new(format!("drain{protocol:?}"));
        let control = TestFlows::new();
        let old = register(&registry, protocol, control.clone(), 50);
        let id = old.entry.id.clone();
        registry.block_target(3);
        control.cookie.store(12, Ordering::Release);
        assert!(
            registry
                .register(
                    protocol,
                    "10.0.0.2:50".parse().unwrap(),
                    "203.0.113.2:443".parse().unwrap(),
                    3,
                    "proxy",
                    &node(),
                    Default::default(),
                    control.clone()
                )
                .is_err()
        );
        assert!(
            registry
                .register(
                    protocol,
                    "10.0.0.2:51".parse().unwrap(),
                    "203.0.113.2:443".parse().unwrap(),
                    3,
                    "proxy",
                    &node(),
                    Default::default(),
                    control.clone()
                )
                .is_err()
        );
        assert!(!*old.cancelled().borrow());
        assert!(old.handle().accepting());
        assert_eq!(registry.target_session_ids(3), [id]);
        registry.unblock_target(3);
        let new = register(&registry, protocol, control, 50);
        assert!(*old.cancelled().borrow());
        assert!(new.handle().accepting());
        drop(old);
        drop(new);
    }
}

#[test]
fn io_counters_remain_exact_and_do_not_keep_registry_alive() {
    let registry = SessionRegistry::new("io-counters");
    let weak = Arc::downgrade(&registry);
    let owner = register(&registry, SessionProtocol::Tcp, TestFlows::new(), 54321);
    let handle = owner.handle();
    for length in [1, 3, 8192, 0, 17] {
        handle.upload(length);
        handle.download(length * 2);
    }
    assert_eq!(registry.counters.snapshot().payload_from_client_total, 8213);
    assert_eq!(registry.counters.snapshot().payload_to_client_total, 16426);
    assert_eq!(handle.entry.upload.load(Ordering::Relaxed), 8213);
    assert_eq!(
        handle
            .entry
            .attributed_counters
            .upload
            .load(Ordering::Relaxed),
        8213
    );
    for counter in &handle.entry.named_counters {
        assert_eq!(counter.upload.load(Ordering::Relaxed), 8213);
    }
    let global = handle.entry.global_counters.clone();
    drop(registry);
    assert!(weak.upgrade().is_none());
    handle.upload(9);
    assert_eq!(global.upload.load(Ordering::Relaxed), 8222);
    drop(owner);
}
