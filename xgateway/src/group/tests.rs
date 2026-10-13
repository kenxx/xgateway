use super::*;

fn nodes() -> Vec<NodeConfig> {
    ["a", "b", "c"]
        .into_iter()
        .map(|name| NodeConfig {
            name: name.into(),
            node_type: "ss2022".into(),
            address: format!("{name}.example:8388"),
            method: "2022-blake3-aes-256-gcm".into(),
            password: "key".into(),
        })
        .collect()
}

fn member_list(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

fn select(name: &str, members: &[&str], default: &str) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        kind: GroupKind::Select {
            members: member_list(members),
            default: default.into(),
        },
    }
}

fn automatic(name: &str, members: &[&str]) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        kind: GroupKind::Auto {
            members: member_list(members),
            url: "http://example.com/generate_204".into(),
            interval: Duration::from_secs(300),
            tolerance: Duration::from_millis(50),
        },
    }
}

fn fallback(name: &str, members: &[&str]) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        kind: GroupKind::Fallback {
            members: member_list(members),
            url: "http://example.com/generate_204".into(),
            interval: Duration::from_secs(300),
        },
    }
}

fn lb(name: &str, members: &[&str], strategy: LbStrategy) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        kind: GroupKind::Lb {
            members: member_list(members),
            strategy,
            url: "http://example.com/generate_204".into(),
            interval: Duration::from_secs(300),
        },
    }
}

fn choose(manager: &GroupManager, group: &str) -> Arc<NodeConfig> {
    manager
        .select_node(
            group,
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            None,
        )
        .unwrap()
}

fn choose_at(manager: &GroupManager, group: &str, now: Instant) -> Arc<NodeConfig> {
    manager
        .select_node_at(
            group,
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            None,
            now,
        )
        .unwrap()
}

fn probe_at(manager: &GroupManager, node: &str, millis: u64, now: Instant) {
    let mut inner = manager.inner.lock().unwrap();
    manager.probe_result_at(&mut inner, node, Ok(Duration::from_millis(millis)), now);
}

fn fail(manager: &GroupManager, node: &str) {
    for _ in 0..manager.options.failure_threshold {
        manager.passive_failure(node);
    }
}

#[test]
fn reject_cycles_self_cycles_unknown_members_and_name_collisions() {
    for groups in [
        vec![
            select("first", &["second"], "second"),
            select("second", &["first"], "first"),
        ],
        vec![select("first", &["first"], "first")],
        vec![select("first", &["missing"], "missing")],
        vec![select("a", &["b"], "b")],
        vec![select("first", &[], "a")],
        vec![select("first", &["a", "a"], "a")],
        vec![select("first", &["a"], "b")],
    ] {
        assert!(GroupManager::new(&groups, &nodes()).is_err());
    }
    let cycle = GroupManager::new(
        &[
            select("first", &["second"], "second"),
            select("second", &["first"], "first"),
        ],
        &nodes(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(cycle.contains("first -> second -> first"));
}

#[test]
fn nested_selection_and_unavailable_select_never_silently_switches() {
    let manager = GroupManager::new(
        &[
            select("proxy", &["nested", "b"], "nested"),
            select("nested", &["a", "c"], "a"),
        ],
        &nodes(),
    )
    .unwrap();
    assert_eq!(choose(&manager, "proxy").name, "a");
    fail(&manager, "a");
    assert!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .is_err()
    );
    assert_eq!(manager.selected_member("nested").as_deref(), Some("a"));
    manager.passive_success("a");
    assert_eq!(choose(&manager, "proxy").name, "a");
}

#[test]
fn auto_tolerance_minimum_dwell_and_unavailable_current() {
    let manager = GroupManager::new(&[automatic("auto", &["a", "b", "c"])], &nodes()).unwrap();
    let now = Instant::now();
    probe_at(&manager, "a", 150, now);
    probe_at(&manager, "b", 200, now);
    probe_at(&manager, "c", 250, now);
    assert_eq!(choose_at(&manager, "auto", now).name, "a");
    probe_at(&manager, "b", 100, now);
    // Improvement exactly equal to tolerance does not switch.
    assert_eq!(
        choose_at(&manager, "auto", now + Duration::from_secs(60)).name,
        "a"
    );
    probe_at(&manager, "b", 90, now);
    assert_eq!(
        choose_at(&manager, "auto", now + Duration::from_secs(29)).name,
        "a"
    );
    assert_eq!(
        choose_at(&manager, "auto", now + Duration::from_secs(30)).name,
        "b"
    );
    probe_at(&manager, "a", 20, now);
    assert_eq!(
        choose_at(&manager, "auto", now + Duration::from_secs(59)).name,
        "b"
    );
    assert_eq!(
        choose_at(&manager, "auto", now + Duration::from_secs(60)).name,
        "a"
    );
    // Failure bypasses dwell to avoid being stuck on a dead node.
    fail(&manager, "a");
    assert_eq!(
        choose_at(&manager, "auto", now + Duration::from_secs(61)).name,
        "b"
    );
}

#[test]
fn fallback_order_shared_health_threshold_and_recovery() {
    let manager = GroupManager::new(
        &[
            fallback("fallback", &["a", "b", "c"]),
            fallback("other", &["a", "c"]),
        ],
        &nodes(),
    )
    .unwrap();
    manager.passive_failure("a");
    manager.passive_failure("a");
    assert_eq!(choose(&manager, "fallback").name, "a");
    manager.passive_failure("a");
    assert_eq!(choose(&manager, "fallback").name, "b");
    assert_eq!(choose(&manager, "other").name, "c");
    assert!(!manager.health("a").unwrap().available);
    manager.report_probe("a", Ok(Duration::from_millis(12)));
    assert_eq!(choose(&manager, "fallback").name, "a");
    assert_eq!(manager.health("a").unwrap().consecutive_failures, 0);
    fail(&manager, "a");
    fail(&manager, "b");
    fail(&manager, "c");
    assert!(
        manager
            .select_node("fallback", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .is_err()
    );
}

#[test]
fn round_robin_advances_only_when_selected_and_session_arc_remains_sticky() {
    let manager = GroupManager::new(
        &[
            lb("round", &["a", "b", "c"], LbStrategy::RoundRobin),
            fallback("outer", &["round", "a"]),
        ],
        &nodes(),
    )
    .unwrap();
    let session = choose(&manager, "outer");
    assert_eq!(session.name, "a");
    assert_eq!(choose(&manager, "outer").name, "b");
    fail(&manager, "c");
    assert_eq!(choose(&manager, "outer").name, "a");
    assert_eq!(choose(&manager, "outer").name, "b");
    assert_eq!(session.name, "a");
    fail(&manager, "a");
    assert_eq!(session.name, "a");
    assert_eq!(choose(&manager, "outer").name, "b");
}

#[test]
fn consistent_hash_uses_client_and_canonical_domain_otherwise_destination() {
    let client = Ipv4Addr::new(10, 0, 0, 2);
    let one = Ipv4Addr::new(1, 1, 1, 1);
    let two = Ipv4Addr::new(8, 8, 8, 8);
    assert_eq!(
        connection_hash(client, one, Some("Example.COM.")),
        connection_hash(client, two, Some("example.com"))
    );
    assert_ne!(
        connection_hash(client, one, None),
        connection_hash(client, two, None)
    );
    assert_ne!(
        connection_hash(client, one, Some("example.com")),
        connection_hash(Ipv4Addr::new(10, 0, 0, 3), one, Some("example.com"))
    );
    let manager = GroupManager::new(
        &[lb("hash", &["a", "b", "c"], LbStrategy::ConsistentHashing)],
        &nodes(),
    )
    .unwrap();
    let first = manager
        .select_node("hash", client, one, Some("Example.COM."))
        .unwrap();
    for _ in 0..20 {
        assert_eq!(
            first.name,
            manager
                .select_node("hash", client, two, Some("example.com"))
                .unwrap()
                .name
        );
    }
}

#[test]
fn consistent_ring_preserves_every_mapping_not_owned_by_failed_node() {
    let manager = GroupManager::new(
        &[lb("hash", &["a", "b", "c"], LbStrategy::ConsistentHashing)],
        &nodes(),
    )
    .unwrap();
    let mut prior = HashMap::new();
    let destination = Ipv4Addr::new(1, 1, 1, 1);
    for client in 0..2048_u32 {
        let address = Ipv4Addr::from(0x0a000000 + client);
        prior.insert(
            address,
            manager
                .select_node("hash", address, destination, Some("site.example"))
                .unwrap()
                .name
                .clone(),
        );
    }
    assert_eq!(prior.values().collect::<HashSet<_>>().len(), 3);
    fail(&manager, "b");
    for (client, old) in &prior {
        let new = manager
            .select_node("hash", *client, destination, Some("site.example"))
            .unwrap();
        assert_ne!(new.name, "b");
        if old != "b" {
            assert_eq!(&new.name, old);
        }
    }
    manager.passive_success("b");
    for (client, old) in &prior {
        assert_eq!(
            &manager
                .select_node("hash", *client, destination, Some("site.example"))
                .unwrap()
                .name,
            old
        );
    }
}

#[tokio::test]
async fn consistent_ring_is_independent_of_member_order_and_only_new_member_remaps() {
    let manager = GroupManager::new(
        &[lb("hash", &["a", "b"], LbStrategy::ConsistentHashing)],
        &nodes(),
    )
    .unwrap();
    let destination = Ipv4Addr::new(1, 1, 1, 1);
    let mut old = HashMap::new();
    for i in 0..1024_u32 {
        let client = Ipv4Addr::from(0x0a000000 + i);
        old.insert(
            client,
            manager
                .select_node("hash", client, destination, None)
                .unwrap()
                .name
                .clone(),
        );
    }
    manager
        .reload(
            &[lb("hash", &["b", "a"], LbStrategy::ConsistentHashing)],
            &nodes(),
        )
        .await
        .unwrap();
    for (client, name) in &old {
        assert_eq!(
            &manager
                .select_node("hash", *client, destination, None)
                .unwrap()
                .name,
            name
        );
    }
    manager
        .reload(
            &[lb("hash", &["b", "c", "a"], LbStrategy::ConsistentHashing)],
            &nodes(),
        )
        .await
        .unwrap();
    let mut moved = 0;
    for (client, name) in &old {
        let new = manager
            .select_node("hash", *client, destination, None)
            .unwrap();
        if &new.name != name {
            assert_eq!(new.name, "c");
            moved += 1;
        }
    }
    assert!(
        moved > 100 && moved < 600,
        "unreasonable ring distribution: {moved}"
    );
}

#[tokio::test]
async fn explicit_override_survives_default_reload_and_invalid_member_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("groups.db");
    let store = Store::open(&path).await.unwrap();
    store.set_selection("proxy", "b", 1).await.unwrap();
    let manager = GroupManager::with_store(
        &[select("proxy", &["a", "b", "c"], "a")],
        &nodes(),
        store.clone(),
    )
    .await
    .unwrap();
    assert_eq!(choose(&manager, "proxy").name, "b");
    manager
        .reload(&[select("proxy", &["a", "b", "c"], "a")], &nodes())
        .await
        .unwrap();
    assert_eq!(choose(&manager, "proxy").name, "b");
    let held_connection = choose(&manager, "proxy");
    manager
        .reload(&[select("proxy", &["a", "b", "c"], "c")], &nodes())
        .await
        .unwrap();
    assert_eq!(choose(&manager, "proxy").name, "b");
    assert_eq!(manager.selected_source("proxy"), "api");
    assert_eq!(held_connection.name, "b");
    assert_eq!(
        store.get_selection("proxy").await.unwrap().as_deref(),
        Some("b")
    );
    drop(manager);
    drop(store);
    let store = Store::open(&path).await.unwrap();
    let manager = GroupManager::with_store(
        &[select("proxy", &["a", "c"], "a")],
        &nodes(),
        store.clone(),
    )
    .await
    .unwrap();
    assert_eq!(choose(&manager, "proxy").name, "a");
    manager
        .reload(&[select("proxy", &["a"], "a")], &nodes())
        .await
        .unwrap();
    assert_eq!(choose(&manager, "proxy").name, "a");
    assert_eq!(store.get_selection("proxy").await.unwrap().as_deref(), None);
}

#[tokio::test]
async fn stale_persisted_choice_replaced_and_invalid_reload_preserves_live_state() {
    let store = Store::open(":memory:").await.unwrap();
    store.set_selection("proxy", "removed", 1).await.unwrap();
    let manager = GroupManager::with_store(
        &[select("proxy", &["a", "b"], "a")],
        &nodes(),
        store.clone(),
    )
    .await
    .unwrap();
    assert_eq!(choose(&manager, "proxy").name, "a");
    assert_eq!(store.get_selection("proxy").await.unwrap().as_deref(), None);
    assert!(
        manager
            .reload(&[select("proxy", &["missing"], "missing")], &nodes())
            .await
            .is_err()
    );
    assert_eq!(choose(&manager, "proxy").name, "a");
    assert_eq!(store.get_selection("proxy").await.unwrap().as_deref(), None);
}

#[tokio::test]
async fn reload_retains_unchanged_node_arc_health_and_replaced_node_sessions() {
    let group = select("proxy", &["a"], "a");
    let manager = GroupManager::new(std::slice::from_ref(&group), &nodes()).unwrap();
    let connection = choose(&manager, "proxy");
    manager.passive_failure("a");
    manager
        .reload(std::slice::from_ref(&group), &nodes())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&connection, &choose(&manager, "proxy")));
    assert_eq!(manager.health("a").unwrap().consecutive_failures, 1);
    let mut changed = nodes();
    changed[0].password = "new-key".into();
    manager.reload(&[group], &changed).await.unwrap();
    let next = choose(&manager, "proxy");
    assert!(!Arc::ptr_eq(&connection, &next));
    assert_eq!(connection.password, "key");
    assert_eq!(next.password, "new-key");
    assert_eq!(manager.health("a").unwrap().consecutive_failures, 0);
}

#[test]
fn active_probes_are_shared_nested_use_shortest_interval_and_back_off() {
    let mut fast = automatic("fast", &["a"]);
    if let GroupKind::Auto { interval, url, .. } = &mut fast.kind {
        *interval = Duration::from_secs(10);
        *url = "http://fast.example/".into();
    }
    let manager = GroupManager::new(
        &[
            fallback("slow", &["a", "b"]),
            select("nested", &["fast", "a"], "fast"),
            fast,
            fallback("outer", &["nested", "b"]),
        ],
        &nodes(),
    )
    .unwrap();
    let now = Instant::now();
    let mut due = manager.due_probes(now);
    due.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    assert_eq!(due.len(), 2); // a, b: unused node c is not probed.
    assert_eq!(due[0].0.name, "a");
    assert_eq!(due[0].1, "http://fast.example/");
    assert!(
        manager
            .due_probes(now + Duration::from_secs(1000))
            .is_empty()
    ); // in flight
    {
        let mut inner = manager.inner.lock().unwrap();
        for _ in 0..3 {
            manager.probe_result_at(&mut inner, "a", Err(anyhow::anyhow!("failure")), now);
        }
        assert!(!inner.health["a"].value.available);
        assert_eq!(inner.health["a"].next_probe, now + Duration::from_secs(10));
        manager.probe_result_at(&mut inner, "a", Err(anyhow::anyhow!("failure")), now);
        assert_eq!(inner.health["a"].next_probe, now + Duration::from_secs(20));
        manager.probe_result_at(&mut inner, "a", Err(anyhow::anyhow!("failure")), now);
        assert_eq!(inner.health["a"].next_probe, now + Duration::from_secs(40));
        manager.probe_result_at(&mut inner, "a", Ok(Duration::from_millis(1)), now);
        assert!(inner.health["a"].value.available);
        assert_eq!(inner.health["a"].next_probe, now + Duration::from_secs(10));
    }
    assert!(manager.due_probes(now + Duration::from_secs(9)).is_empty());
    assert_eq!(manager.due_probes(now + Duration::from_secs(10)).len(), 1);
}

struct BlockingProbe {
    started: tokio::sync::Notify,
}
impl HealthProbe for BlockingProbe {
    fn probe<'a>(
        &'a self,
        _node: Arc<NodeConfig>,
        _url: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Duration>> + Send + 'a>> {
        Box::pin(async move {
            self.started.notify_one();
            futures::future::pending().await
        })
    }
}

#[tokio::test]
async fn health_worker_shutdown_cancels_inflight_and_allows_restart() {
    let manager = Arc::new(GroupManager::new(&[automatic("auto", &["a"])], &nodes()).unwrap());
    let probe = Arc::new(BlockingProbe {
        started: tokio::sync::Notify::new(),
    });
    let (stop, receiver) = watch::channel(false);
    let worker = tokio::spawn(manager.clone().run_health_checks(probe.clone(), receiver));
    tokio::time::timeout(Duration::from_secs(2), probe.started.notified())
        .await
        .unwrap();
    assert!(manager.inner.lock().unwrap().health["a"].in_flight);
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .unwrap()
        .unwrap();
    assert!(!manager.inner.lock().unwrap().health["a"].in_flight);
    assert_eq!(manager.due_probes(Instant::now()).len(), 1);
}

#[test]
fn reports_unknown_nodes_are_ignored_and_options_validated() {
    let manager = GroupManager::new(&[fallback("fallback", &["a"])], &nodes()).unwrap();
    manager.passive_failure("unknown");
    manager.passive_success("unknown");
    manager.report_probe("unknown", Ok(Duration::ZERO));
    assert!(manager.health("unknown").is_none());
    assert!(
        manager
            .select_node("missing", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .is_err()
    );
    assert!(
        GroupManager::new_with_options(
            &[],
            &nodes(),
            HealthOptions {
                failure_threshold: 0,
                ..Default::default()
            }
        )
        .is_err()
    );
}

#[tokio::test]
async fn prepared_snapshot_is_independent_preserves_health_and_defers_persistence() {
    let store = Store::open(":memory:").await.unwrap();
    let original_groups = [
        select("proxy", &["a", "b"], "a"),
        lb("round", &["a", "b"], LbStrategy::RoundRobin),
    ];
    let manager = GroupManager::with_store(&original_groups, &nodes(), store.clone())
        .await
        .unwrap();
    let held = choose(&manager, "proxy");
    assert_eq!(choose(&manager, "round").name, "a");
    manager.passive_failure("a");
    let candidate = manager
        .prepare_reload(
            &[
                select("proxy", &["a", "b"], "b"),
                lb("round", &["a", "b"], LbStrategy::RoundRobin),
            ],
            &nodes(),
        )
        .unwrap();
    assert_eq!(choose(&manager, "proxy").name, "a");
    assert_eq!(choose(&candidate, "proxy").name, "b");
    assert_eq!(store.get_selection("proxy").await.unwrap().as_deref(), None);
    assert_eq!(candidate.health("a").unwrap().consecutive_failures, 1);
    assert_eq!(choose(&candidate, "round").name, "b");
    assert_eq!(choose(&manager, "round").name, "b");
    candidate.persist_choices().await.unwrap();
    assert_eq!(store.get_selection("proxy").await.unwrap().as_deref(), None);
    assert_eq!(held.name, "a");
    assert!(Arc::ptr_eq(&held, &choose(&manager, "proxy")));
    // The candidate keeps the same immutable node while owning independent
    // health/selection state.
    let prepared_a = candidate.inner.lock().unwrap().nodes["a"].clone();
    assert!(Arc::ptr_eq(&held, &prepared_a));
    fail(&candidate, "a");
    assert!(!candidate.health("a").unwrap().available);
    assert!(manager.health("a").unwrap().available);
    assert!(
        manager
            .prepare_reload(&[select("bad", &["missing"], "missing")], &nodes())
            .is_err()
    );
    assert_eq!(choose(&manager, "proxy").name, "a");
}

#[test]
fn prepared_snapshot_preserves_auto_dwell_and_does_not_inherit_probe_inflight() {
    let group = automatic("auto", &["a", "b"]);
    let manager = GroupManager::new(std::slice::from_ref(&group), &nodes()).unwrap();
    let now = Instant::now();
    probe_at(&manager, "a", 200, now);
    probe_at(&manager, "b", 300, now);
    assert_eq!(choose_at(&manager, "auto", now).name, "a");
    probe_at(&manager, "b", 100, now);
    {
        let mut inner = manager.inner.lock().unwrap();
        inner.health.get_mut("a").unwrap().in_flight = true;
    }
    let candidate = manager.prepare_reload(&[group], &nodes()).unwrap();
    assert!(!candidate.inner.lock().unwrap().health["a"].in_flight);
    assert_eq!(
        choose_at(&candidate, "auto", now + Duration::from_secs(29)).name,
        "a"
    );
    assert_eq!(
        choose_at(&candidate, "auto", now + Duration::from_secs(30)).name,
        "b"
    );
    assert_eq!(manager.selected_member("auto").as_deref(), Some("a"));
}

#[test]
fn explicit_override_equal_to_default_and_reset_have_distinct_sources() {
    let manager = GroupManager::new(&[select("proxy", &["a", "b"], "a")], &nodes()).unwrap();
    assert_eq!(manager.selected_source("proxy"), "default");
    assert!(manager.explicit_choices().is_empty());
    manager.set_selection_in_memory("proxy", Some("a")).unwrap();
    assert_eq!(manager.selected_source("proxy"), "api");
    let changed = manager
        .prepare_reload(&[select("proxy", &["a", "b"], "b")], &nodes())
        .unwrap();
    assert_eq!(changed.selected_member("proxy").as_deref(), Some("a"));
    changed.set_selection_in_memory("proxy", None).unwrap();
    assert_eq!(changed.selected_member("proxy").as_deref(), Some("b"));
    assert_eq!(changed.selected_source("proxy"), "default");
    assert!(changed.explicit_choices().is_empty());
    assert!(
        changed
            .set_selection_in_memory("proxy", Some("missing"))
            .is_err()
    );
}

#[test]
fn capturing_probe_nodes_does_not_consume_round_robin() {
    let manager = GroupManager::new(
        &[lb("round", &["a", "b"], LbStrategy::RoundRobin)],
        &nodes(),
    )
    .unwrap();
    assert_eq!(manager.probe_nodes("round").unwrap().len(), 2);
    assert_eq!(manager.node_for_probe("a").unwrap().0.name, "a");
    assert_eq!(choose(&manager, "round").name, "a");
    assert!(manager.probe_nodes("missing").is_err());
}

#[test]
fn diagnostic_clone_mutates_only_its_private_rr_health_and_override_state() {
    let manager = GroupManager::new(
        &[
            select("proxy", &["a", "b"], "a"),
            lb("round", &["a", "b"], LbStrategy::RoundRobin),
        ],
        &nodes(),
    )
    .unwrap();
    let diagnostic = manager.diagnostic_clone();
    assert_eq!(choose(&diagnostic, "round").name, "a");
    assert_eq!(choose(&diagnostic, "round").name, "b");
    assert_eq!(choose(&manager, "round").name, "a");
    diagnostic
        .set_selection_in_memory("proxy", Some("b"))
        .unwrap();
    assert_eq!(manager.selected_member("proxy").as_deref(), Some("a"));
    assert_eq!(manager.selected_source("proxy"), "default");
    fail(&diagnostic, "a");
    assert!(!diagnostic.health("a").unwrap().available);
    assert!(manager.health("a").unwrap().available);
    assert!(diagnostic.store.is_none());
}
