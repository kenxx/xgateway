//! Builtin targets remain terminal decisions throughout captured API previews.
use super::*;
use crate::api::views::{GroupSnapshot, NodeHealthSnapshot};
use std::time::{Duration, Instant};

fn select(name: &str, members: &[&str], default: &str) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        kind: GroupKind::Select {
            members: members.iter().map(|name| (*name).into()).collect(),
            default: default.into(),
        },
    }
}

fn fallback(name: &str, members: &[&str]) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        kind: GroupKind::Fallback {
            members: members.iter().map(|name| (*name).into()).collect(),
            url: "http://example.test/check".into(),
            interval: Duration::from_secs(300),
        },
    }
}

fn automatic(name: &str, members: &[&str]) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        kind: GroupKind::Auto {
            members: members.iter().map(|name| (*name).into()).collect(),
            url: "http://example.test/check".into(),
            interval: Duration::from_secs(300),
            tolerance: Duration::ZERO,
        },
    }
}

fn balanced(name: &str, members: &[&str], strategy: LbStrategy) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        kind: GroupKind::Lb {
            members: members.iter().map(|name| (*name).into()).collect(),
            strategy,
            url: "http://example.test/check".into(),
            interval: Duration::from_secs(300),
        },
    }
}

fn view(groups: Vec<GroupConfig>) -> ReadView {
    let mut view = test_view(&["MATCH,proxy"], LbStrategy::ConsistentHashing);
    Arc::make_mut(&mut view.config).groups = groups;
    for group in &view.config.groups {
        if let GroupKind::Select { default, .. } = &group.kind {
            view.groups.insert(
                group.name.clone(),
                GroupSnapshot {
                    selected: Some(default.clone()),
                    ..Default::default()
                },
            );
        }
    }
    view
}

fn checked_health(up: bool, latency_ms: u64) -> NodeHealthSnapshot {
    NodeHealthSnapshot {
        up: Some(up),
        latency_ms: up.then_some(latency_ms),
        consecutive_failures: if up { 0 } else { 3 },
        last_checked_at: Some("2026-10-20T00:00:00Z".into()),
        ..Default::default()
    }
}

#[test]
fn builtin_select_group_dto_preserves_default_override_and_terminal_target() {
    for (builtin, target_type) in [("DIRECT", "direct"), ("REJECT", "reject")] {
        let mut view = view(vec![select("proxy", &["a", "DIRECT", "REJECT"], builtin)]);
        let default = view.object("/groups/proxy", &Query::new()).unwrap();
        assert_eq!(default["members"], json!(["a", "DIRECT", "REJECT"]));
        assert_eq!(default["default"], builtin);
        assert_eq!(default["selected"], builtin);
        assert_eq!(default["selected_source"], "default");
        assert_eq!(default["selection_revision"], "0");
        assert_eq!(default["resolution"]["status"], "not_applicable");
        assert!(default["resolution"]["node"].is_null());
        assert_eq!(
            default["resolution"]["target"],
            json!({"type":target_type,"name":builtin})
        );
        assert_eq!(default["resolution"]["candidates"], json!([builtin]));

        view.groups.insert(
            "proxy".into(),
            GroupSnapshot {
                selected: Some(builtin.into()),
                selected_source: "api".into(),
                selection_revision: u64::MAX,
                ..Default::default()
            },
        );
        let selected = view.object("/groups/proxy", &Query::new()).unwrap();
        assert_eq!(selected["selected_source"], "api");
        assert_eq!(selected["selection_revision"], u64::MAX.to_string());
        assert_eq!(selected["resolution"]["target"]["type"], target_type);

        let matched = view
            .object("/rules/match", &query(&[("ip", "203.0.113.8")]))
            .unwrap();
        assert_eq!(matched["target"]["type"], "group");
        assert_eq!(matched["node_preview"]["target"]["type"], target_type);
        assert!(matched["node_preview"]["node"].is_null());
        assert_eq!(view.list("/nodes", &Query::new()).unwrap().items.len(), 2);
        for builtin in ["DIRECT", "REJECT"] {
            assert_eq!(
                view.object(&format!("/nodes/{builtin}"), &Query::new())
                    .unwrap_err()
                    .code,
                "node_not_found"
            );
        }
    }
}

#[test]
fn builtin_fallback_preview_stops_at_nested_reject_without_fictitious_leaves() {
    let mut view = view(vec![
        fallback("proxy", &["inner", "b"]),
        fallback("inner", &["DIRECT", "REJECT", "a"]),
    ]);
    view.node_health
        .insert("DIRECT".into(), checked_health(false, 0));
    // Even a stale health row must never make REJECT an unhealthy transport.
    view.node_health
        .insert("REJECT".into(), checked_health(false, 0));
    let result = view.preview_node("proxy", None, None, None);
    assert_eq!(result["status"], "not_applicable");
    assert_eq!(result["target"], json!({"type":"reject","name":"REJECT"}));
    assert_eq!(result["candidates"], json!(["REJECT"]));
    assert!(result["node"].is_null());
    assert_eq!(
        result["trace"],
        json!([
            {"group":"proxy","type":"fallback","member":"inner"},
            {"group":"inner","type":"fallback","member":"REJECT"},
        ])
    );
    let inner = view.object("/groups/inner", &Query::new()).unwrap();
    assert_eq!(inner["available_members"], json!(["REJECT", "a"]));
}

#[test]
fn builtin_auto_preview_uses_actual_nested_hash_result_before_rejection_ranking() {
    let groups = vec![
        automatic("proxy", &["balanced", "a"]),
        balanced(
            "balanced",
            &["REJECT", "DIRECT"],
            LbStrategy::ConsistentHashing,
        ),
    ];
    let mut view = view(groups);
    let manager = GroupManager::new(&view.config.groups, &view.config.nodes).unwrap();
    view.node_health
        .insert("a".into(), checked_health(true, 20));
    view.node_health
        .insert("DIRECT".into(), checked_health(true, 1));
    view.groups.insert(
        "proxy".into(),
        GroupSnapshot {
            selected: Some("balanced".into()),
            ..Default::default()
        },
    );
    let destination = "203.0.113.8".parse().unwrap();
    let mut rejected_hashes = 0;
    let mut direct_hashes = 0;
    for last in 1..=64 {
        let client = Ipv4Addr::new(10, 7, 0, last);
        let nested = manager
            .select_target("balanced", client, destination, None)
            .unwrap();
        let result = view.preview_node("proxy", Some(client), Some(destination), None);
        assert_ne!(result["status"], "indeterminate");
        if nested.name() == "REJECT" {
            rejected_hashes += 1;
            assert_eq!(result["target"], json!({"type":"node","name":"a"}));
            assert_eq!(result["trace"][0]["member"], "a");
        } else {
            direct_hashes += 1;
            assert_eq!(result["target"], json!({"type":"direct","name":"DIRECT"}));
            assert_eq!(result["trace"][0]["member"], "balanced");
        }
    }
    assert!(rejected_hashes > 0 && direct_hashes > 0);
}

#[test]
fn builtin_nested_round_robin_preview_is_indeterminate_and_keeps_terminal_candidates() {
    let view = view(vec![
        automatic("proxy", &["balanced", "a"]),
        balanced("balanced", &["REJECT", "DIRECT"], LbStrategy::RoundRobin),
    ]);
    let manager = GroupManager::new(&view.config.groups, &view.config.nodes).unwrap();
    let before = manager.selection_snapshot();
    for _ in 0..20 {
        let result = view.preview_node(
            "proxy",
            Some(Ipv4Addr::LOCALHOST),
            Some(Ipv4Addr::LOCALHOST),
            None,
        );
        assert_eq!(result["status"], "indeterminate");
        assert!(result["target"].is_null());
        assert!(result["node"].is_null());
        assert_eq!(result["candidates"], json!(["DIRECT", "REJECT", "a"]));
        assert_eq!(result["reason"], "nested_group_depends_on_future_sessions");
    }
    assert_eq!(manager.selection_snapshot(), before);
    assert_eq!(
        manager
            .select_target("balanced", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name(),
        "REJECT"
    );
    assert_eq!(
        manager
            .select_target("balanced", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name(),
        "DIRECT"
    );
}

#[test]
fn builtin_shared_nested_group_dag_preview_remains_bounded_and_terminal() {
    // Every layer shares two references to the preceding pair. A traversal
    // without per-preview memoization expands exponentially despite no cycle.
    let mut groups = vec![
        fallback("left0", &["REJECT", "a"]),
        fallback("right0", &["REJECT", "b"]),
    ];
    for depth in 1..=24 {
        let left = format!("left{}", depth - 1);
        let right = format!("right{}", depth - 1);
        groups.push(automatic(&format!("left{depth}"), &[&left, &right]));
        groups.push(automatic(&format!("right{depth}"), &[&left, &right]));
    }
    groups.push(select("proxy", &["left24"], "left24"));
    let view = view(groups);
    let started = Instant::now();
    let result = view.preview_node("proxy", None, None, None);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "shared DAG preview expanded unexpectedly"
    );
    assert_eq!(result["target"], json!({"type":"reject","name":"REJECT"}));
    assert_eq!(result["candidates"], json!(["REJECT"]));
    assert_eq!(result["trace"].as_array().unwrap().len(), 26);
}

#[test]
fn builtin_openapi_documents_nullable_node_and_typed_resolved_decision() {
    let generated = crate::api::openapi::document();
    let documented: serde_json::Value =
        serde_json::from_str(include_str!("../../../../docs/openapi.json")).unwrap();
    assert_eq!(generated, documented);
    let schemas = &generated["components"]["schemas"];
    assert_eq!(
        schemas["ResolvedTarget"]["properties"]["type"]["enum"],
        json!(["node", "direct", "reject"])
    );
    assert!(
        schemas["NodePreview"]["required"]
            .as_array()
            .unwrap()
            .contains(&json!("target"))
    );
    let node = &schemas["NodePreview"]["properties"]["node"];
    assert!(
        node["anyOf"]
            .as_array()
            .unwrap()
            .iter()
            .any(|variant| variant["type"] == "null")
    );
    let selected = view(vec![select("proxy", &["DIRECT", "REJECT"], "DIRECT")]);
    let row = selected.object("/groups/proxy", &Query::new()).unwrap();
    for required in schemas["Group"]["required"].as_array().unwrap() {
        assert!(row.get(required.as_str().unwrap()).is_some());
    }
    for required in schemas["NodePreview"]["required"].as_array().unwrap() {
        assert!(row["resolution"].get(required.as_str().unwrap()).is_some());
    }
}
