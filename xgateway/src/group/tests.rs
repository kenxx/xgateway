use super::*;

fn nodes() -> Vec<NodeConfig> {
    ["a", "b", "c"]
        .into_iter()
        .map(|name| NodeConfig {
            prepared: Default::default(),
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

fn captured_preview(manager: &GroupManager, now: Instant) -> crate::api::views::ReadView {
    use crate::api::views::{GroupSnapshot, NodeHealthSnapshot, ReadMeta, ReadView};
    use std::collections::BTreeMap;

    let mut config =
        crate::config::Config::parse(include_str!("../../../config.example.yaml")).unwrap();
    {
        let inner = manager.inner.lock().unwrap();
        config.groups = inner
            .groups
            .values()
            .map(|group| group.as_ref().clone())
            .collect();
        config.nodes = inner
            .nodes
            .values()
            .map(|node| node.as_ref().clone())
            .collect();
    }
    let rules =
        crate::rules::Rules::compile(&["MATCH,DIRECT".into()], &BTreeMap::new(), &BTreeMap::new())
            .unwrap();
    let mut view = ReadView::new(
        ReadMeta {
            instance_id: "group-preview".into(),
            config_generation: 1,
            control_revision: 0,
            observed_at: "2026-10-20T00:00:00Z".into(),
            updating: false,
        },
        Arc::new(config),
        Arc::new(rules),
        BTreeMap::new(),
    );
    let observations = manager.observation_snapshot_at(Some(now));
    for (name, state) in observations.selections {
        view.groups.insert(
            name,
            GroupSnapshot {
                selected: state.selected,
                selected_source: state.source.into(),
                auto_timing: Some(state.timing),
                ..Default::default()
            },
        );
    }
    for (name, (health, _)) in observations.health {
        view.node_health.insert(
            name,
            NodeHealthSnapshot {
                up: health.last_checked_at.map(|_| health.available),
                latency: health.latency,
                latency_ms: health.latency.map(|duration| duration.as_millis() as u64),
                ..Default::default()
            },
        );
    }
    view
}

fn assert_preview_choice(manager: &GroupManager, group: &str, now: Instant, expected: &str) {
    let before = manager.selection_snapshot();
    let view = captured_preview(manager, now);
    for _ in 0..3 {
        let preview = view.preview_node(
            group,
            Some(Ipv4Addr::LOCALHOST),
            Some(Ipv4Addr::LOCALHOST),
            None,
        );
        assert_eq!(preview["target"]["name"], expected);
    }
    assert_eq!(manager.selection_snapshot(), before);
    assert_eq!(
        manager
            .select_target_at(group, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None, now)
            .unwrap()
            .name(),
        expected,
    );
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
fn auto_preview_matches_live_dwell_tolerance_and_submillisecond_boundaries() {
    for (elapsed, improvement, expected) in [
        (Duration::from_secs(29), Duration::from_millis(60), "a"),
        (Duration::from_secs(30), Duration::from_millis(50), "a"),
        (
            Duration::from_secs(30),
            Duration::from_millis(50) + Duration::from_nanos(1),
            "b",
        ),
        (Duration::from_secs(30), Duration::from_millis(60), "b"),
    ] {
        let manager = GroupManager::new(&[automatic("auto", &["a", "b"])], &nodes()).unwrap();
        let now = Instant::now();
        probe_at(&manager, "a", 150, now);
        probe_at(&manager, "b", 200, now);
        assert_eq!(choose_at(&manager, "auto", now).name, "a");
        {
            let mut inner = manager.inner.lock().unwrap();
            manager.probe_result_at(
                &mut inner,
                "b",
                Ok(Duration::from_millis(150) - improvement),
                now,
            );
        }
        assert_preview_choice(&manager, "auto", now + elapsed, expected);
    }
}

#[test]
fn auto_preview_matches_nested_switch_failure_and_reject_recovery() {
    let manager = GroupManager::new(
        &[
            automatic("outer", &["inner", "c", "REJECT"]),
            automatic("inner", &["selected", "b"]),
            select("selected", &["a"], "a"),
        ],
        &nodes(),
    )
    .unwrap();
    let now = Instant::now();
    probe_at(&manager, "a", 150, now);
    probe_at(&manager, "b", 200, now);
    probe_at(&manager, "c", 250, now);
    assert_preview_choice(&manager, "outer", now, "a");
    probe_at(&manager, "b", 50, now);
    assert_preview_choice(&manager, "outer", now + Duration::from_secs(30), "b");
    fail(&manager, "b");
    assert_preview_choice(&manager, "outer", now + Duration::from_secs(31), "a");
    fail(&manager, "a");
    fail(&manager, "c");
    assert_preview_choice(&manager, "outer", now + Duration::from_secs(32), "REJECT");
    probe_at(&manager, "b", 50, now);
    assert_preview_choice(&manager, "outer", now + Duration::from_secs(33), "b");
}

#[test]
fn auto_preview_requires_missing_dwell_evidence_only_when_it_can_change_the_choice() {
    let manager = GroupManager::new(&[automatic("auto", &["a", "b"])], &nodes()).unwrap();
    let now = Instant::now();
    probe_at(&manager, "a", 150, now);
    probe_at(&manager, "b", 200, now);
    assert_eq!(choose_at(&manager, "auto", now).name, "a");
    probe_at(&manager, "b", 50, now);
    let mut view = captured_preview(&manager, now + Duration::from_secs(30));
    view.groups.get_mut("auto").unwrap().auto_timing = None;
    let preview = view.preview_node("auto", None, None, None);
    assert_eq!(preview["status"], "indeterminate");
    assert_eq!(preview["reason"], "missing_auto_timing");
    assert_eq!(manager.selected_member("auto").as_deref(), Some("a"));
}

#[test]
fn auto_preview_nested_round_robin_keeps_live_cursor_and_selection() {
    let manager = GroupManager::new(
        &[
            automatic("auto", &["round", "c"]),
            lb("round", &["a", "b"], LbStrategy::RoundRobin),
        ],
        &nodes(),
    )
    .unwrap();
    let now = Instant::now();
    let view = captured_preview(&manager, now);
    for _ in 0..3 {
        assert_eq!(
            view.preview_node("auto", None, None, None)["status"],
            "indeterminate"
        );
    }
    assert_eq!(manager.selected_member("auto"), None);
    assert_eq!(choose_at(&manager, "auto", now).name, "a");
    assert_eq!(choose_at(&manager, "auto", now).name, "b");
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
async fn constructing_or_preparing_groups_preserves_unpublished_persisted_choices() {
    let store = Store::open(":memory:").await.unwrap();
    let control = crate::api::persistence::ControlStore::open(store.clone())
        .await
        .unwrap();
    store.set_selection("proxy", "c", 1).await.unwrap();
    store.set_selection("removed_group", "b", 1).await.unwrap();
    let persisted = store.load_selections().await.unwrap();
    let revision = control.metadata().await.unwrap().control_revision;
    let selection = control.selection("proxy").await.unwrap();
    let manager = GroupManager::with_store(
        &[select("proxy", &["a", "b"], "a")],
        &nodes(),
        store.clone(),
    )
    .await
    .unwrap();
    assert_eq!(choose(&manager, "proxy").name, "a");
    let prepared = manager
        .prepare_reload(&[select("proxy", &["b"], "b")], &nodes())
        .unwrap();
    assert_eq!(choose(&prepared, "proxy").name, "b");
    assert_eq!(store.load_selections().await.unwrap(), persisted);
    assert!(
        manager
            .reload(&[select("proxy", &["missing"], "missing")], &nodes())
            .await
            .is_err()
    );
    assert_eq!(choose(&manager, "proxy").name, "a");
    assert_eq!(store.load_selections().await.unwrap(), persisted);
    assert_eq!(control.metadata().await.unwrap().control_revision, revision);
    assert_eq!(control.selection("proxy").await.unwrap(), selection);

    // Recovery chooses a frozen configuration after the disk configuration was
    // constructed. Its valid override must still be available to the next load.
    let restored = GroupManager::with_store(
        &[select("proxy", &["a", "b", "c"], "a")],
        &nodes(),
        store.clone(),
    )
    .await
    .unwrap();
    assert_eq!(choose(&restored, "proxy").name, "c");
    assert_eq!(restored.selected_source("proxy"), "api");
    assert_eq!(store.load_selections().await.unwrap(), persisted);
}

#[tokio::test]
async fn pure_nested_select_recovers_with_bounded_probes_and_preserves_backoff_on_reload() {
    let groups = [
        select("proxy", &["nested", "b"], "nested"),
        select("nested", &["a", "c"], "a"),
    ];
    let manager = GroupManager::new(&groups, &nodes()).unwrap();
    let now = Instant::now();
    assert!(manager.due_targets(now).is_empty());
    {
        let mut inner = manager.inner.lock().unwrap();
        for _ in 0..manager.options.failure_threshold {
            manager.failure_at(&mut inner, "a", now);
        }
    }
    assert!(
        manager
            .select_node_at("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None, now)
            .is_err()
    );
    assert_eq!(manager.selected_member("nested").as_deref(), Some("a"));
    let due_at = now + RECOVERY_PROBE_INTERVAL;
    assert!(
        manager
            .due_targets(due_at - Duration::from_nanos(1))
            .is_empty()
    );
    let due = manager.due_targets(due_at);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0.name(), "a");
    assert_eq!(due[0].1, RECOVERY_PROBE_URL);
    assert!(manager.due_targets(due_at).is_empty());

    // A replacement worker takes ownership of the old pending recovery; an
    // unchanged in-place reload retains the current worker's in-flight claim.
    manager.reload(&groups, &nodes()).await.unwrap();
    assert!(manager.due_targets(due_at).is_empty());
    let candidate = manager.prepare_reload(&groups, &nodes()).unwrap();
    let claimed = std::thread::scope(|scope| {
        let attempts = (0..8)
            .map(|_| scope.spawn(|| candidate.due_targets(due_at).len()))
            .collect::<Vec<_>>();
        attempts
            .into_iter()
            .map(|attempt| attempt.join().unwrap())
            .sum::<usize>()
    });
    assert_eq!(claimed, 1);
    assert!(candidate.due_targets(due_at).is_empty());
    {
        let mut inner = candidate.inner.lock().unwrap();
        candidate.probe_result_at(&mut inner, "a", Err(anyhow::anyhow!("still down")), due_at);
    }
    let retry_at = due_at + RECOVERY_PROBE_INTERVAL * 2;
    assert!(
        candidate
            .due_targets(retry_at - Duration::from_nanos(1))
            .is_empty()
    );
    assert_eq!(candidate.due_targets(retry_at).len(), 1);
    probe_at(&candidate, "a", 12, retry_at);
    assert_eq!(choose_at(&candidate, "proxy", retry_at).name, "a");
    assert_eq!(candidate.selected_member("nested").as_deref(), Some("a"));
    // A select member's successful recovery does not enable periodic probes.
    assert!(
        candidate
            .due_targets(retry_at + Duration::from_secs(7200))
            .is_empty()
    );
    assert!(!manager.health("a").unwrap().available);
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

fn builtin_choice(manager: &GroupManager, group: &str) -> String {
    manager
        .select_target(
            group,
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            None,
        )
        .unwrap()
        .name()
        .to_owned()
}

fn builtin_choice_at(manager: &GroupManager, group: &str, now: Instant) -> String {
    manager
        .select_target_at(
            group,
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            None,
            now,
        )
        .unwrap()
        .name()
        .to_owned()
}

#[test]
fn builtin_select_defaults_nested_overrides_and_unavailability_are_explicit() {
    let manager = GroupManager::new(
        &[
            select("outer", &["inner", "a"], "inner"),
            select("inner", &["DIRECT", "REJECT", "a"], "DIRECT"),
        ],
        &nodes(),
    )
    .unwrap();
    assert_eq!(builtin_choice(&manager, "outer"), "DIRECT");
    assert_eq!(manager.selected_source("inner"), "default");
    manager
        .set_selection_in_memory("inner", Some("REJECT"))
        .unwrap();
    assert_eq!(builtin_choice(&manager, "outer"), "REJECT");
    assert_eq!(manager.selected_source("inner"), "api");
    // A policy rejection does not create a failed node or fall through to a.
    for _ in 0..10 {
        manager.passive_failure("REJECT");
        manager.report_probe("REJECT", Err(anyhow::anyhow!("not a transport")));
    }
    assert!(manager.health("REJECT").is_none());
    assert_eq!(builtin_choice(&manager, "outer"), "REJECT");
    manager.set_selection_in_memory("inner", None).unwrap();
    fail(&manager, "DIRECT");
    assert!(
        manager
            .select_target("outer", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .is_err()
    );
    assert_eq!(manager.selected_member("inner").as_deref(), Some("DIRECT"));
    assert_eq!(manager.selected_source("inner"), "default");
    manager.passive_success("DIRECT");
    assert_eq!(builtin_choice(&manager, "outer"), "DIRECT");
    assert!(
        manager
            .set_selection_in_memory("inner", Some("missing"))
            .is_err()
    );
    assert_eq!(builtin_choice(&manager, "outer"), "DIRECT");
    assert!(
        manager
            .select_node("inner", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .is_err()
    );
}

#[tokio::test]
async fn builtin_select_persists_both_choices_reopens_reloads_and_resets() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("builtin-selections.db");
    let groups = [select("proxy", &["a", "DIRECT", "REJECT"], "a")];
    for member in ["DIRECT", "REJECT"] {
        let store = Store::open(&path).await.unwrap();
        let manager = GroupManager::with_store(&groups, &nodes(), store.clone())
            .await
            .unwrap();
        manager
            .set_selection_in_memory("proxy", Some(member))
            .unwrap();
        manager.persist_choices().await.unwrap();
        assert_eq!(
            store.get_selection("proxy").await.unwrap().as_deref(),
            Some(member)
        );
        drop(manager);
        drop(store);
        let store = Store::open(&path).await.unwrap();
        let manager = GroupManager::with_store(&groups, &nodes(), store.clone())
            .await
            .unwrap();
        assert_eq!(builtin_choice(&manager, "proxy"), member);
        assert_eq!(manager.selected_source("proxy"), "api");
        manager
            .reload(
                &[select("proxy", &["a", "DIRECT", "REJECT"], "REJECT")],
                &nodes(),
            )
            .await
            .unwrap();
        assert_eq!(builtin_choice(&manager, "proxy"), member);
        assert_eq!(
            store.get_selection("proxy").await.unwrap().as_deref(),
            Some(member)
        );
        assert!(
            manager
                .reload(
                    &[select("proxy", &["DIRECT", "missing"], "DIRECT")],
                    &nodes()
                )
                .await
                .is_err()
        );
        assert_eq!(builtin_choice(&manager, "proxy"), member);
        assert_eq!(
            store.get_selection("proxy").await.unwrap().as_deref(),
            Some(member)
        );
        manager.set_selection_in_memory("proxy", None).unwrap();
        manager.persist_choices().await.unwrap();
        assert_eq!(builtin_choice(&manager, "proxy"), "REJECT");
        assert_eq!(manager.selected_source("proxy"), "default");
        assert!(store.get_selection("proxy").await.unwrap().is_none());
        drop(manager);
        drop(store);
        let store = Store::open(&path).await.unwrap();
        let manager = GroupManager::with_store(&groups, &nodes(), store)
            .await
            .unwrap();
        assert_eq!(builtin_choice(&manager, "proxy"), "a");
        assert_eq!(manager.selected_source("proxy"), "default");
    }
}

#[tokio::test]
async fn builtin_removed_override_is_dropped_and_prepared_reload_defers_database_write() {
    let store = Store::open(":memory:").await.unwrap();
    let manager = GroupManager::with_store(
        &[select("proxy", &["a", "DIRECT", "REJECT"], "a")],
        &nodes(),
        store.clone(),
    )
    .await
    .unwrap();
    manager
        .set_selection_in_memory("proxy", Some("DIRECT"))
        .unwrap();
    manager.persist_choices().await.unwrap();
    let prepared = manager
        .prepare_reload(&[select("proxy", &["a", "REJECT"], "REJECT")], &nodes())
        .unwrap();
    assert_eq!(builtin_choice(&manager, "proxy"), "DIRECT");
    assert_eq!(builtin_choice(&prepared, "proxy"), "REJECT");
    assert_eq!(prepared.selected_source("proxy"), "default");
    assert_eq!(
        store.get_selection("proxy").await.unwrap().as_deref(),
        Some("DIRECT")
    );
    prepared.persist_choices().await.unwrap();
    assert!(store.get_selection("proxy").await.unwrap().is_none());
    manager
        .reload(&[select("proxy", &["a", "REJECT"], "a")], &nodes())
        .await
        .unwrap();
    assert_eq!(builtin_choice(&manager, "proxy"), "a");
    assert_eq!(manager.selected_source("proxy"), "default");
}

#[test]
fn builtin_names_remain_reserved_and_member_validation_stays_strict() {
    for name in ["DIRECT", "REJECT"] {
        let mut definitions = nodes();
        definitions[0].name = name.to_owned();
        assert!(GroupManager::new(&[], &definitions).is_err());
        assert!(GroupManager::new(&[select(name, &["a"], "a")], &nodes()).is_err());
        assert!(GroupManager::new(&[select("proxy", &[name, name], name)], &nodes()).is_err());
    }
    assert!(
        GroupManager::new(
            &[select("proxy", &["DIRECT", "unknown"], "DIRECT")],
            &nodes()
        )
        .is_err()
    );
    assert!(GroupManager::new(&[select("proxy", &["DIRECT", "REJECT"], "a")], &nodes()).is_err());
    assert!(
        GroupManager::new(
            &[
                select("one", &["DIRECT", "two"], "DIRECT"),
                select("two", &["REJECT", "one"], "REJECT"),
            ],
            &nodes()
        )
        .is_err()
    );
}

#[test]
fn builtin_auto_prefers_unmeasured_transport_over_reject_and_recovers_immediately() {
    let manager =
        GroupManager::new(&[automatic("auto", &["REJECT", "DIRECT", "a"])], &nodes()).unwrap();
    let now = Instant::now();
    assert_eq!(builtin_choice_at(&manager, "auto", now), "DIRECT");
    probe_at(&manager, "DIRECT", 200, now);
    probe_at(&manager, "a", 10, now);
    assert_eq!(
        builtin_choice_at(&manager, "auto", now + Duration::from_secs(29)),
        "DIRECT"
    );
    assert_eq!(
        builtin_choice_at(&manager, "auto", now + Duration::from_secs(30)),
        "a"
    );
    fail(&manager, "a");
    assert_eq!(
        builtin_choice_at(&manager, "auto", now + Duration::from_secs(31)),
        "DIRECT"
    );
    fail(&manager, "DIRECT");
    assert_eq!(
        builtin_choice_at(&manager, "auto", now + Duration::from_secs(32)),
        "REJECT"
    );
    manager.passive_success("a");
    // Recovery does not wait for minimum dwell, even from nested rejection.
    assert_eq!(
        builtin_choice_at(&manager, "auto", now + Duration::from_secs(33)),
        "a"
    );
    assert!(manager.health("REJECT").is_none());

    let nested = GroupManager::new(
        &[
            select("blocked", &["REJECT"], "REJECT"),
            automatic("auto", &["blocked", "DIRECT"]),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(builtin_choice(&nested, "auto"), "DIRECT");
    fail(&nested, "DIRECT");
    assert_eq!(builtin_choice(&nested, "auto"), "REJECT");
    nested.passive_success("DIRECT");
    assert_eq!(builtin_choice(&nested, "auto"), "DIRECT");
}

#[test]
fn builtin_fallback_preserves_order_and_reject_is_a_terminal_decision() {
    let manager = GroupManager::new(
        &[
            select("blocked", &["REJECT"], "REJECT"),
            fallback("ordered", &["a", "DIRECT", "REJECT"]),
            fallback("reject_first", &["blocked", "DIRECT", "a"]),
        ],
        &nodes(),
    )
    .unwrap();
    assert_eq!(builtin_choice(&manager, "ordered"), "a");
    assert_eq!(builtin_choice(&manager, "reject_first"), "REJECT");
    fail(&manager, "a");
    assert_eq!(builtin_choice(&manager, "ordered"), "DIRECT");
    fail(&manager, "DIRECT");
    assert_eq!(builtin_choice(&manager, "ordered"), "REJECT");
    manager.passive_success("DIRECT");
    assert_eq!(builtin_choice(&manager, "ordered"), "DIRECT");
    manager.passive_success("a");
    assert_eq!(builtin_choice(&manager, "ordered"), "a");
    assert_eq!(builtin_choice(&manager, "reject_first"), "REJECT");
}

#[test]
fn builtin_round_robin_allocates_reject_and_skips_only_unavailable_transports() {
    let manager = GroupManager::new(
        &[
            lb("round", &["DIRECT", "REJECT", "a"], LbStrategy::RoundRobin),
            select("outer", &["round", "REJECT"], "round"),
        ],
        &nodes(),
    )
    .unwrap();
    let selected: Vec<_> = (0..6).map(|_| builtin_choice(&manager, "outer")).collect();
    assert_eq!(selected, ["DIRECT", "REJECT", "a", "DIRECT", "REJECT", "a"]);
    fail(&manager, "DIRECT");
    assert_eq!(builtin_choice(&manager, "outer"), "REJECT");
    assert_eq!(builtin_choice(&manager, "outer"), "a");
    fail(&manager, "a");
    assert_eq!(builtin_choice(&manager, "outer"), "REJECT");
    assert_eq!(builtin_choice(&manager, "outer"), "REJECT");
    manager.passive_success("DIRECT");
    assert_eq!(builtin_choice(&manager, "outer"), "DIRECT");
}

#[tokio::test]
async fn builtin_consistent_hash_is_stable_includes_reject_and_minimally_remaps() {
    let manager = GroupManager::new(
        &[lb(
            "hash",
            &["DIRECT", "REJECT", "a"],
            LbStrategy::ConsistentHashing,
        )],
        &nodes(),
    )
    .unwrap();
    let destination = Ipv4Addr::new(1, 1, 1, 1);
    let mut prior = HashMap::new();
    for value in 0..1024_u32 {
        let client = Ipv4Addr::from(0x0a000000 + value);
        let choice = manager
            .select_target("hash", client, destination, Some("Example.COM."))
            .unwrap();
        assert_eq!(
            choice.name(),
            manager
                .select_target(
                    "hash",
                    client,
                    Ipv4Addr::new(8, 8, 8, 8),
                    Some("example.com")
                )
                .unwrap()
                .name()
        );
        prior.insert(client, choice.name().to_owned());
    }
    assert_eq!(
        prior.values().cloned().collect::<HashSet<_>>(),
        HashSet::from(["DIRECT".to_owned(), "REJECT".to_owned(), "a".to_owned()])
    );
    manager
        .reload(
            &[lb(
                "hash",
                &["a", "REJECT", "DIRECT"],
                LbStrategy::ConsistentHashing,
            )],
            &nodes(),
        )
        .await
        .unwrap();
    fail(&manager, "DIRECT");
    for (client, old) in &prior {
        let current = manager
            .select_target("hash", *client, destination, Some("example.com"))
            .unwrap();
        assert_ne!(current.name(), "DIRECT");
        if old != "DIRECT" {
            assert_eq!(current.name(), old);
        }
    }
    manager.passive_success("DIRECT");
    for (client, old) in &prior {
        assert_eq!(
            manager
                .select_target("hash", *client, destination, Some("example.com"))
                .unwrap()
                .name(),
            old
        );
    }
}

#[test]
fn builtin_probes_share_direct_shortest_schedule_exclude_reject_and_preserve_rr() {
    let mut fast = automatic("fast", &["DIRECT", "REJECT"]);
    if let GroupKind::Auto { url, interval, .. } = &mut fast.kind {
        *url = "http://fast.example/".into();
        *interval = Duration::from_secs(5);
    }
    let manager = GroupManager::new(
        &[
            fast,
            select("nested", &["fast", "REJECT"], "fast"),
            fallback("slow", &["nested", "DIRECT", "a"]),
            lb("round", &["DIRECT", "REJECT", "a"], LbStrategy::RoundRobin),
        ],
        &nodes(),
    )
    .unwrap();
    let targets = manager.probe_targets("slow").unwrap();
    assert_eq!(
        targets
            .iter()
            .map(|(target, _)| target.name())
            .collect::<Vec<_>>(),
        ["DIRECT", "a"]
    );
    assert_eq!(manager.probe_nodes("slow").unwrap().len(), 1);
    assert_eq!(
        manager.target_for_probe("DIRECT").unwrap().1,
        "http://fast.example/"
    );
    assert!(manager.target_for_probe("REJECT").is_err());
    assert!(manager.node_for_probe("DIRECT").is_err());
    let now = Instant::now();
    let due = manager.due_targets(now);
    assert_eq!(due.len(), 2);
    assert_eq!(
        due.iter()
            .filter(|(target, _)| target.name() == "DIRECT")
            .count(),
        1
    );
    assert!(due.iter().all(|(target, _)| target.name() != "REJECT"));
    assert!(
        manager
            .due_targets(now + Duration::from_secs(1000))
            .is_empty()
    );
    probe_at(&manager, "DIRECT", 1, now);
    assert!(manager.due_targets(now + Duration::from_secs(4)).is_empty());
    let due = manager.due_targets(now + Duration::from_secs(5));
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0.name(), "DIRECT");
    assert_eq!(builtin_choice(&manager, "round"), "DIRECT");
    assert_eq!(builtin_choice(&manager, "round"), "REJECT");
}

struct BuiltinProbe {
    direct: std::sync::atomic::AtomicUsize,
    nodes: std::sync::atomic::AtomicUsize,
    started: tokio::sync::Notify,
}
impl HealthProbe for BuiltinProbe {
    fn probe<'a>(
        &'a self,
        _node: Arc<NodeConfig>,
        _url: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Duration>> + Send + 'a>> {
        self.nodes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(Duration::from_millis(5)) })
    }
    fn probe_direct<'a>(
        &'a self,
        _url: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Duration>> + Send + 'a>> {
        self.direct
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.started.notify_one();
        Box::pin(futures::future::pending())
    }
}

#[tokio::test]
async fn builtin_health_worker_calls_direct_transport_and_cancels_on_shutdown() {
    let manager =
        Arc::new(GroupManager::new(&[automatic("auto", &["DIRECT", "REJECT"])], &[]).unwrap());
    let probe = Arc::new(BuiltinProbe {
        direct: Default::default(),
        nodes: Default::default(),
        started: Default::default(),
    });
    let (stop, receiver) = watch::channel(false);
    let worker = tokio::spawn(manager.clone().run_health_checks(probe.clone(), receiver));
    tokio::time::timeout(Duration::from_secs(2), probe.started.notified())
        .await
        .unwrap();
    assert!(manager.inner.lock().unwrap().health["DIRECT"].in_flight);
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(probe.direct.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(probe.nodes.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!manager.inner.lock().unwrap().health["DIRECT"].in_flight);
    assert!(manager.health("REJECT").is_none());
    assert_eq!(manager.due_targets(Instant::now()).len(), 1);
}

#[tokio::test]
async fn builtin_reload_preserves_direct_health_and_prepared_snapshot_owns_its_probe_state() {
    let groups = [automatic("auto", &["DIRECT", "REJECT"])];
    let manager = GroupManager::new(&groups, &[]).unwrap();
    fail(&manager, "DIRECT");
    assert_eq!(builtin_choice(&manager, "auto"), "REJECT");
    manager.reload(&groups, &[]).await.unwrap();
    assert!(!manager.health("DIRECT").unwrap().available);
    assert_eq!(builtin_choice(&manager, "auto"), "REJECT");
    manager
        .inner
        .lock()
        .unwrap()
        .health
        .get_mut("DIRECT")
        .unwrap()
        .in_flight = true;
    let candidate = manager.prepare_reload(&groups, &[]).unwrap();
    assert!(!candidate.inner.lock().unwrap().health["DIRECT"].in_flight);
    assert!(manager.inner.lock().unwrap().health["DIRECT"].in_flight);
    candidate.passive_success("DIRECT");
    assert_eq!(builtin_choice(&candidate, "auto"), "DIRECT");
    assert_eq!(builtin_choice(&manager, "auto"), "REJECT");
    assert!(ResolvedTarget::Direct.same_definition(&ResolvedTarget::Direct));
    assert!(!ResolvedTarget::Direct.same_definition(&ResolvedTarget::Reject));
}

#[test]
fn builtin_shared_deep_dag_peeks_are_cached_and_only_one_round_robin_is_consumed() {
    let mut groups = vec![lb(
        "leaf",
        &["DIRECT", "REJECT", "a"],
        LbStrategy::RoundRobin,
    )];
    let mut previous = vec!["leaf".to_owned(), "REJECT".to_owned()];
    // Two shared children per level would expand to billions of recursive
    // resolutions without the per-selection peek cache.
    for level in 0..28 {
        let mut next = Vec::new();
        for branch in ["left", "right"] {
            let name = format!("{branch}-{level}");
            groups.push(automatic(&name, &[&previous[0], &previous[1]]));
            next.push(name);
        }
        previous = next;
    }
    groups.push(automatic("root", &[&previous[0], &previous[1]]));
    let manager = GroupManager::new(&groups, &nodes()).unwrap();
    let now = Instant::now();
    {
        let mut inner = manager.inner.lock().unwrap();
        let mut peeks = HashMap::new();
        let target = resolve_with_peeks(
            &mut inner,
            "root",
            0,
            now,
            false,
            &manager.options,
            &mut peeks,
        )
        .unwrap();
        assert_eq!(target.name(), "DIRECT");
        assert!(peeks.len() <= groups.len() + 2);
        assert_eq!(inner.group_states["leaf"].round_robin, 0);
        assert!(
            inner
                .group_states
                .values()
                .all(|state| state.selected.is_none())
        );
    }
    assert_eq!(builtin_choice_at(&manager, "root", now), "DIRECT");
    assert_eq!(
        manager.inner.lock().unwrap().group_states["leaf"].round_robin,
        1
    );
    assert_eq!(builtin_choice_at(&manager, "root", now), "REJECT");
    assert_eq!(
        manager.inner.lock().unwrap().group_states["leaf"].round_robin,
        2
    );
    assert_eq!(builtin_choice_at(&manager, "root", now), "a");
    assert_eq!(
        manager.inner.lock().unwrap().group_states["leaf"].round_robin,
        3
    );
}

#[test]
fn builtin_direct_probe_failure_threshold_backoff_and_recovery_share_one_state() {
    let mut group = automatic("auto", &["DIRECT", "REJECT"]);
    if let GroupKind::Auto { interval, .. } = &mut group.kind {
        *interval = Duration::from_secs(5);
    }
    let manager = GroupManager::new(&[group], &[]).unwrap();
    let now = Instant::now();
    let failure = || Err(anyhow::anyhow!("direct probe failed"));
    {
        let mut inner = manager.inner.lock().unwrap();
        manager.probe_result_at(&mut inner, "DIRECT", failure(), now);
        manager.probe_result_at(&mut inner, "DIRECT", failure(), now);
        assert!(inner.health["DIRECT"].value.available);
        manager.probe_result_at(&mut inner, "DIRECT", failure(), now);
        assert!(!inner.health["DIRECT"].value.available);
        assert_eq!(
            inner.health["DIRECT"].next_probe,
            now + Duration::from_secs(5)
        );
        manager.probe_result_at(&mut inner, "DIRECT", failure(), now);
        assert_eq!(
            inner.health["DIRECT"].next_probe,
            now + Duration::from_secs(10)
        );
        manager.probe_result_at(&mut inner, "DIRECT", failure(), now);
        assert_eq!(
            inner.health["DIRECT"].next_probe,
            now + Duration::from_secs(20)
        );
    }
    assert_eq!(builtin_choice(&manager, "auto"), "REJECT");
    probe_at(&manager, "DIRECT", 4, now);
    assert_eq!(builtin_choice(&manager, "auto"), "DIRECT");
    let health = manager.health("DIRECT").unwrap();
    assert_eq!(health.latency, Some(Duration::from_millis(4)));
    assert_eq!(health.consecutive_failures, 0);
    assert!(health.last_error.is_none());
}

#[test]
fn builtin_deep_dag_caches_unavailable_branches_and_commits_only_selected_path() {
    let mut groups = vec![lb("dead", &["DIRECT", "a"], LbStrategy::RoundRobin)];
    let mut previous = vec!["dead".to_owned(), "a".to_owned()];
    for level in 0..24 {
        let mut next = Vec::new();
        for branch in ["left", "right"] {
            let name = format!("{branch}-{level}");
            groups.push(automatic(&name, &[&previous[0], &previous[1]]));
            next.push(name);
        }
        previous = next;
    }
    groups.push(fallback("root", &[&previous[0], &previous[1], "REJECT"]));
    let manager = GroupManager::new(&groups, &nodes()).unwrap();
    fail(&manager, "DIRECT");
    fail(&manager, "a");
    {
        let mut inner = manager.inner.lock().unwrap();
        let mut peeks = HashMap::new();
        let target = resolve_with_peeks(
            &mut inner,
            "root",
            0,
            Instant::now(),
            false,
            &manager.options,
            &mut peeks,
        )
        .unwrap();
        assert_eq!(target.name(), "REJECT");
        assert!(peeks["dead"].is_err());
        assert!(peeks[&previous[0]].is_err());
        assert!(peeks.len() <= groups.len() + 3);
        assert_eq!(inner.group_states["dead"].round_robin, 0);
    }
    assert_eq!(builtin_choice(&manager, "root"), "REJECT");
    assert_eq!(
        manager.inner.lock().unwrap().group_states["dead"].round_robin,
        0
    );
    manager.passive_success("DIRECT");
    assert_eq!(builtin_choice(&manager, "root"), "DIRECT");
    assert_eq!(
        manager.inner.lock().unwrap().group_states["dead"].round_robin,
        1
    );
}

#[test]
fn local_resource_probe_failures_preserve_health_and_release_scheduling() {
    let manager = GroupManager::new(&[fallback("fallback", &["a", "b"])], &nodes()).unwrap();
    manager.report_probe("a", Ok(Duration::from_millis(12)));
    for _ in 0..10 {
        manager.report_probe(
            "a",
            Err(std::io::Error::from_raw_os_error(libc::EMFILE).into()),
        );
    }
    let healthy = manager.health("a").unwrap();
    assert!(healthy.available);
    assert_eq!(healthy.consecutive_failures, 0);
    assert_eq!(healthy.latency, Some(Duration::from_millis(12)));
    assert!(healthy.last_error.is_none());

    for _ in 0..10 {
        manager.passive_failure("b");
    }
    let before = manager.health("b").unwrap();
    assert!(!before.available);
    let now = Instant::now();
    {
        let mut inner = manager.inner.lock().unwrap();
        inner.health.get_mut("b").unwrap().in_flight = true;
        manager.probe_result_at(
            &mut inner,
            "b",
            Err(std::io::Error::from_raw_os_error(libc::ENFILE).into()),
            now,
        );
        let state = inner.health.get("b").unwrap();
        assert!(!state.in_flight);
        assert!(state.next_probe > now);
    }
    let after = manager.health("b").unwrap();
    assert!(!after.available);
    assert_eq!(after.consecutive_failures, before.consecutive_failures);
    assert_eq!(after.last_checked_at, before.last_checked_at);
    assert_eq!(after.last_error, before.last_error);
}

#[test]
fn active_and_passive_failures_keep_safe_causes_and_existing_threshold() {
    let manager = GroupManager::new(&[fallback("fallback", &["a", "b"])], &nodes()).unwrap();
    let refused = || {
        anyhow::Error::new(std::io::Error::from_raw_os_error(libc::ECONNREFUSED))
            .context("secret node key or URL")
    };
    manager.report_probe("a", Err(refused()));
    let first = manager.health("a").unwrap();
    assert!(first.available);
    assert_eq!(first.consecutive_failures, 1);
    assert_eq!(
        first.last_error.as_deref(),
        Some("node transport: connection refused")
    );
    manager.passive_failure_with_error("a", &refused());
    manager.passive_failure_with_error("a", &refused());
    let down = manager.health("a").unwrap();
    assert!(!down.available);
    assert_eq!(down.consecutive_failures, 3);
    assert_eq!(down.last_error, first.last_error);
    manager.passive_success("a");
    assert!(manager.health("a").unwrap().last_error.is_none());
}

#[test]
fn compiled_groups_share_definitions_and_allocate_rings_only_for_hashing() {
    let members = ["a", "b", "c"];
    let manager = GroupManager::new(
        &[
            select("select", &members, "a"),
            automatic("auto", &members),
            fallback("fallback", &members),
            lb("rr", &members, LbStrategy::RoundRobin),
            lb("hash", &members, LbStrategy::ConsistentHashing),
        ],
        &nodes(),
    )
    .unwrap();
    let diagnostic = manager.diagnostic_clone();
    {
        let live = manager.inner.lock().unwrap();
        let preview = diagnostic.inner.lock().unwrap();
        for name in ["select", "auto", "fallback", "rr", "hash"] {
            assert!(Arc::ptr_eq(&live.groups[name], &preview.groups[name]));
            assert_eq!(
                live.group_states[name].ring.len(),
                if name == "hash" { 3 * RING_REPLICAS } else { 0 }
            );
        }
    }
    // Shared immutable definitions must not accidentally share scheduler state.
    assert_eq!(choose(&diagnostic, "rr").name, "a");
    assert_eq!(choose(&diagnostic, "rr").name, "b");
    assert_eq!(choose(&manager, "rr").name, "a");
}
