//! Existing captured read/preview contract tests.
use super::*;
use crate::{config::GroupConfig, group::GroupManager};
use crate::{
    config::{Config, GroupKind, LbStrategy},
    rules::Rules,
};
use serde_json::json;
use std::{collections::BTreeMap, net::Ipv4Addr, sync::Arc};
#[path = "builtin_tests.rs"]
mod builtin_tests;
fn test_view(lines: &[&str], strategy: LbStrategy) -> ReadView {
    let mut config = Config::parse(include_str!("../../../../config.example.yaml")).unwrap();
    let mut node = config.nodes[0].clone();
    node.name = "a".into();
    let mut second = node.clone();
    second.name = "b".into();
    config.nodes = vec![node, second];
    config.groups = vec![
        GroupConfig {
            name: "proxy".into(),
            kind: GroupKind::Select {
                members: vec!["balanced".into(), "a".into()],
                default: "balanced".into(),
            },
        },
        GroupConfig {
            name: "balanced".into(),
            kind: GroupKind::Lb {
                members: vec!["a".into(), "b".into()],
                strategy,
                url: "http://example.test/check".into(),
                interval: std::time::Duration::from_secs(300),
            },
        },
    ];
    config.rules = lines.iter().map(|line| (*line).to_owned()).collect();
    let targets: BTreeMap<u16, String> =
        BTreeMap::from([(2, "proxy".into()), (3, "balanced".into())]);
    let rules = Rules::compile(
        &config.rules,
        &targets
            .iter()
            .map(|(code, name)| (name.clone(), *code))
            .collect(),
        &BTreeMap::new(),
    )
    .unwrap();
    ReadView::new(
        ReadMeta {
            instance_id: "inst_test".into(),
            config_generation: 2,
            control_revision: 9,
            observed_at: "2026-10-13T00:00:00Z".into(),
            updating: false,
        },
        Arc::new(config),
        Arc::new(rules),
        targets,
    )
}
fn query(items: &[(&str, &str)]) -> Query {
    items
        .iter()
        .map(|(key, value)| ((*key).into(), (*value).into()))
        .collect()
}
#[test]
fn missing_ip_never_reports_a_later_domain_or_match_as_final() {
    let view = test_view(
        &[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "DOMAIN-SUFFIX,example.com,proxy",
            "MATCH,REJECT",
        ],
        LbStrategy::RoundRobin,
    );
    let result = view
        .object("/rules/match", &query(&[("domain", "example.com")]))
        .unwrap();
    assert_eq!(result["match_status"], "incomplete");
    assert_eq!(result["blocking_rules"], json!([0]));
    assert!(result["matched"].is_null());
    let complete = view
        .object(
            "/rules/match",
            &query(&[("domain", "example.com"), ("ip", "10.1.1.1")]),
        )
        .unwrap();
    assert_eq!(complete["matched"]["index"], 0);
    assert_eq!(complete["target"]["type"], "direct");
    let view = test_view(
        &[
            "DOMAIN-SUFFIX,example.com,proxy",
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "MATCH,REJECT",
        ],
        LbStrategy::RoundRobin,
    );
    let result = view
        .object("/rules/match", &query(&[("domain", "example.com")]))
        .unwrap();
    assert_eq!(result["match_status"], "determined");
    assert_eq!(result["matched"]["index"], 0);
}
#[test]
fn nested_round_robin_preview_is_indeterminate_and_never_advances_live_selector() {
    let view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
    let manager = GroupManager::new(&view.config.groups, &view.config.nodes).unwrap();
    for _ in 0..5 {
        let result = view
            .object("/rules/match", &query(&[("ip", "203.0.113.5")]))
            .unwrap();
        assert_eq!(result["node_preview"]["status"], "indeterminate");
        assert_eq!(result["node_preview"]["candidates"], json!(["a", "b"]));
        assert_eq!(result["trace"].as_array().unwrap().len(), 2);
    }
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        "a"
    );
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        "b"
    );
}
#[test]
fn hash_preview_requires_client_and_matches_core_ring_for_domain_and_ip() {
    let view = test_view(&["MATCH,proxy"], LbStrategy::ConsistentHashing);
    let manager = GroupManager::new(&view.config.groups, &view.config.nodes).unwrap();
    let result = view
        .object("/rules/match", &query(&[("ip", "203.0.113.5")]))
        .unwrap();
    assert_eq!(
        result["node_preview"]["missing_inputs"],
        json!(["client_ip"])
    );
    for index in 1..25 {
        let client = Ipv4Addr::new(10, 0, 0, index);
        let destination = Ipv4Addr::new(203, 0, 113, index);
        for domain in [None, Some("example.org")] {
            let mut input = MatchQuery {
                client_ip: Some(client),
                ip: Some(destination),
                domain: domain.map(str::to_owned),
                ..Default::default()
            };
            let expected = manager
                .select_node("proxy", client, destination, domain)
                .unwrap();
            let actual = view.match_preview(&input).unwrap();
            assert_eq!(actual["node_preview"]["node"], expected.name);
            if domain.is_some() {
                input.ip = None;
                assert_eq!(
                    view.match_preview(&input).unwrap()["node_preview"]["node"],
                    expected.name
                );
            }
        }
    }
}
#[test]
fn ip_only_dns_mapping_hashes_its_captured_domain() {
    let mut view = test_view(&["MATCH,proxy"], LbStrategy::ConsistentHashing);
    view.dns_mappings = vec![
        json!({"ip":"203.0.113.5","domain":"captured.example","target":{"type":"group","name":"proxy"},"rule":{"index":0,"text":"MATCH,proxy"},"config_generation":2,"ttl_remaining_ms":1000}),
    ];
    let manager = GroupManager::new(&view.config.groups, &view.config.nodes).unwrap();
    for index in 1..25 {
        let client = Ipv4Addr::new(10, 0, 0, index);
        let expected = manager
            .select_node(
                "proxy",
                client,
                "203.0.113.5".parse().unwrap(),
                Some("captured.example"),
            )
            .unwrap();
        let input = MatchQuery {
            client_ip: Some(client),
            ip: Some("203.0.113.5".parse().unwrap()),
            ..Default::default()
        };
        let response = view.match_preview(&input).unwrap();
        assert_eq!(response["node_preview"]["node"], expected.name);
    }
}
#[test]
fn packet_preview_preserves_gateway_dns_and_direct_quic_exceptions() {
    let view = test_view(
        &["IP-CIDR,198.51.100.0/24,DIRECT", "MATCH,proxy"],
        LbStrategy::RoundRobin,
    );
    for protocol in ["tcp", "udp"] {
        let response = view
            .object(
                "/rules/match",
                &query(&[
                    ("ip", "203.0.113.5"),
                    ("protocol", protocol),
                    ("dst_port", "53"),
                ]),
            )
            .unwrap();
        assert_eq!(response["post_decision_action"], "assign_dns_listener");
        assert_eq!(response["target"]["type"], "dns");
    }
    let proxy = view
        .object(
            "/rules/match",
            &query(&[
                ("ip", "203.0.113.5"),
                ("protocol", "udp"),
                ("dst_port", "443"),
            ]),
        )
        .unwrap();
    assert_eq!(proxy["post_decision_action"], "drop_quic");
    let direct = view
        .object(
            "/rules/match",
            &query(&[
                ("ip", "198.51.100.5"),
                ("protocol", "udp"),
                ("dst_port", "443"),
            ]),
        )
        .unwrap();
    assert_eq!(direct["post_decision_action"], "normal");
    assert_eq!(direct["target"]["type"], "direct");
    let gateway = view.config.lans[0].address.addr().to_string();
    let response = view
        .object(
            "/rules/match",
            &query(&[("ip", &gateway), ("protocol", "tcp"), ("dst_port", "53")]),
        )
        .unwrap();
    assert_eq!(response["post_decision_action"], "assign_dns_listener");
    assert_eq!(response["target"]["type"], "dns");
}
#[test]
fn captured_dns_mapping_precedes_cidr_and_expired_mapping_is_ignored() {
    let mut view = test_view(
        &["IP-CIDR,203.0.113.0/24,DIRECT", "MATCH,proxy"],
        LbStrategy::RoundRobin,
    );
    view.dns_mappings = vec![
        json!({"ip":"203.0.113.5","domain":"example.org","target":{"type":"group","name":"proxy"},"rule":{"index":1,"text":"MATCH,proxy"},"config_generation":2,"ttl_remaining_ms":1000}),
    ];
    let response = view
        .object("/rules/match", &query(&[("ip", "203.0.113.5")]))
        .unwrap();
    assert_eq!(response["effective_source"], "dns_ip");
    assert_eq!(response["target"]["name"], "proxy");
    view.dns_mappings[0]["ttl_remaining_ms"] = json!(0);
    let response = view
        .object("/rules/match", &query(&[("ip", "203.0.113.5")]))
        .unwrap();
    assert_eq!(response["effective_source"], "cidr");
}
#[test]
fn filter_boundaries_normalization_validation_and_default_closed_exclusion() {
    let mut view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
    view.dns_cache = vec![
        json!({"domain":"example.com","type":"A"}),
        json!({"domain":"a.example.com","type":"A"}),
        json!({"domain":"badexample.com","type":"A"}),
    ];
    assert_eq!(
        view.list("/dns/cache", &query(&[("domain", "EXAMPLE.COM.")]))
            .unwrap()
            .items
            .len(),
        2
    );
    view.flows = vec![
        json!({"id":"s1","kind":"proxy_session","state":"active","config_generation":1,"client":{"ip":"10.0.0.1"}}),
        json!({"id":"s2","kind":"proxy_session","state":"closed","config_generation":2,"client":{"ip":"10.0.0.2"}}),
    ];
    assert_eq!(view.list("/flows", &Query::new()).unwrap().items.len(), 1);
    assert_eq!(
        view.list("/flows", &query(&[("state", "closed")]))
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        view.list("/flows", &query(&[("stale", "true")]))
            .unwrap()
            .items[0]["id"],
        "s1"
    );
    for bad in [
        query(&[("unknown", "x")]),
        query(&[("stale", "yes")]),
        query(&[("client_ip", "::1")]),
        query(&[("protocol", "quic")]),
    ] {
        assert_eq!(view.list("/flows", &bad).unwrap_err().status, 400);
    }
    assert_eq!(
        normalize_domain("BÜCHER.example.").unwrap(),
        "xn--bcher-kva.example"
    );
    for bad in ["a..b", "https://secret@example.com", "*.example.com"] {
        assert!(normalize_domain(bad).is_err());
    }
}
#[test]
fn retained_rules_keep_generation_text_and_decimal_counters() {
    let mut view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
    view.historical_rules.insert(
        1,
        Rules::compile(&["MATCH,DIRECT".into()], &BTreeMap::new(), &BTreeMap::new())
            .unwrap()
            .metadata(),
    );
    view.rule_counters.insert(
        (1, 0),
        json!({"dataplane_packets_total":u64::MAX.to_string()}),
    );
    let old = view.list("/rules", &query(&[("generation", "1")])).unwrap();
    assert_eq!(old.items[0]["text"], "MATCH,DIRECT");
    assert_eq!(
        old.items[0]["counters"]["dataplane_packets_total"],
        u64::MAX.to_string()
    );
    assert_eq!(old.items[0]["config_generation"], 1);
    assert_eq!(
        view.list("/rules", &query(&[("generation", "99")]))
            .unwrap_err()
            .status,
        404
    );
}
#[test]
fn secret_redaction_omits_keys_and_url_credentials() {
    let mut view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
    let config = Arc::make_mut(&mut view.config);
    config.nodes[0].password = "secret-never-return".into();
    if let GroupKind::Lb { url, .. } = &mut config.groups[1].kind {
        *url="https://alice:secret-never-return@example.org/check?token=secret-never-return#secret-never-return".into();
    }
    let output = view.object("/config", &Query::new()).unwrap().to_string();
    assert!(!output.contains("secret-never-return"));
    assert!(!output.contains("alice"));
    assert!(!output.contains("password"));
    assert!(output.contains("has_secret"));
}
#[test]
fn resolve_query_is_validated_and_resolved_answers_are_bounded_without_mutation() {
    let view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
    for bad in [
        query(&[("resolve", "true")]),
        query(&[
            ("domain", "example.com"),
            ("ip", "203.0.113.5"),
            ("resolve", "true"),
        ]),
        query(&[("domain", "example.com"), ("dst_port", "0")]),
    ] {
        assert!(MatchQuery::parse(&bad).is_err());
    }
    let request =
        MatchQuery::parse(&query(&[("domain", "example.com"), ("resolve", "true")])).unwrap();
    let answers = vec![Ipv4Addr::LOCALHOST; 40];
    let result = view
        .match_resolved(&request, &answers, false, json!({"via":"DIRECT"}))
        .unwrap();
    assert_eq!(result["answers"].as_array().unwrap().len(), 32);
    assert_eq!(result["truncated"], true);
    assert!(view.dns_cache.is_empty());
    assert!(view.dns_mappings.is_empty());
}

fn multi_lan_view() -> ReadView {
    let mut view = test_view(&["MATCH,proxy"], LbStrategy::RoundRobin);
    let config = Arc::make_mut(&mut view.config);
    config.lans[0].name = "primary".into();
    config.lans[0].interface = "lan-main".into();
    config.lans[0].address = "10.88.0.1/24".parse().unwrap();
    config.lans[0].dhcp.as_mut().unwrap().range = [
        "10.88.0.100".parse().unwrap(),
        "10.88.0.200".parse().unwrap(),
    ];
    config.lans[0].dhcp.as_mut().unwrap().static_leases = vec![crate::config::StaticLease {
        egress: None,
        mac: "02:00:00:00:00:01".into(),
        ip: "10.88.0.50".parse().unwrap(),
    }];
    let mut guest = config.lans[0].clone();
    guest.name = "guest".into();
    guest.interface = "lan-guest".into();
    guest.address = "10.89.0.1/24".parse().unwrap();
    guest.dhcp.as_mut().unwrap().range = [
        "10.89.0.100".parse().unwrap(),
        "10.89.0.200".parse().unwrap(),
    ];
    guest.dhcp.as_mut().unwrap().static_leases[0].ip = "10.89.0.50".parse().unwrap();
    config.lans.push(guest);
    config.validate().unwrap();
    view
}

#[test]
fn multi_lan_redacted_config_scopes_bindings_and_keeps_legacy_fields_nullable() {
    let mut view = multi_lan_view();
    let config = view.object("/config", &Query::new()).unwrap();
    let config = &config["config"];
    assert!(config["lan"].is_null());
    assert!(config["dhcp"].is_null());
    assert_eq!(config["lans"].as_array().unwrap().len(), 2);
    assert_eq!(config["lans"][0]["name"], "primary");
    assert_eq!(config["lans"][1]["name"], "guest");
    assert_eq!(
        config["lans"][0]["dhcp"]["static"][0]["mac"],
        config["lans"][1]["dhcp"]["static"][0]["mac"]
    );
    assert_eq!(config["lans"][0]["dhcp"]["static"][0]["ip"], "10.88.0.50");
    assert_eq!(config["lans"][1]["dhcp"]["static"][0]["ip"], "10.89.0.50");
    assert!(config["lans"][0]["dhcp"]["lease_ms"].is_u64());

    Arc::make_mut(&mut view.config).lans.remove(0);
    let single = view.object("/config", &Query::new()).unwrap();
    assert_eq!(
        single["config"]["lan"],
        json!({"interface":"lan-guest","address":"10.89.0.1/24"})
    );
    assert_eq!(
        single["config"]["dhcp"],
        single["config"]["lans"][0]["dhcp"]
    );
}

#[test]
fn multi_lan_packet_preview_routes_lan_prefixes_and_preserves_gateway_dns_scope() {
    let mut view = multi_lan_view();
    view.dns_mappings.push(json!({"ip":"10.89.0.23","domain":"captured.example","target":{"type":"group","name":"proxy"},"rule":{"index":0,"text":"MATCH,proxy"},"config_generation":2,"ttl_remaining_ms":1000}));
    for protocol in ["tcp", "udp"] {
        for destination in ["10.88.0.23", "10.89.0.23"] {
            for port in ["53", "443"] {
                let result = view
                    .object(
                        "/rules/match",
                        &query(&[
                            ("ip", destination),
                            ("protocol", protocol),
                            ("dst_port", port),
                        ]),
                    )
                    .unwrap();
                assert_eq!(result["match_status"], "determined");
                assert_eq!(result["post_decision_action"], "pass_lan_route");
                assert_eq!(result["target"]["type"], "direct");
                assert!(result["matched"].is_null());
                assert_eq!(result["node_preview"]["status"], "not_applicable");
            }
        }
        for (gateway, local_client, remote_client) in [
            ("10.88.0.1", "10.88.0.2", "10.89.0.2"),
            ("10.89.0.1", "10.89.0.2", "10.88.0.2"),
        ] {
            let local = view
                .object(
                    "/rules/match",
                    &query(&[
                        ("ip", gateway),
                        ("client_ip", local_client),
                        ("protocol", protocol),
                        ("dst_port", "53"),
                    ]),
                )
                .unwrap();
            assert_eq!(local["post_decision_action"], "assign_dns_listener");
            assert_eq!(local["target"]["type"], "dns");
            let remote = view
                .object(
                    "/rules/match",
                    &query(&[
                        ("ip", gateway),
                        ("client_ip", remote_client),
                        ("protocol", protocol),
                        ("dst_port", "53"),
                    ]),
                )
                .unwrap();
            assert_eq!(remote["post_decision_action"], "pass_gateway_lan");
            assert_eq!(remote["target"]["type"], "direct");
            let ordinary = view
                .object(
                    "/rules/match",
                    &query(&[("ip", gateway), ("protocol", protocol), ("dst_port", "443")]),
                )
                .unwrap();
            assert_eq!(ordinary["post_decision_action"], "pass_gateway_lan");
            assert_eq!(ordinary["target"]["type"], "direct");
        }
    }
}

#[test]
fn multi_lan_packet_preview_requires_client_context_for_ambiguous_gateway_dns() {
    let view = multi_lan_view();
    for gateway in ["10.88.0.1", "10.89.0.1"] {
        for client in [None, Some("203.0.113.8")] {
            let mut params = query(&[("ip", gateway), ("protocol", "udp"), ("dst_port", "53")]);
            if let Some(client) = client {
                params.insert("client_ip".into(), client.into());
            }
            let response = view.object("/rules/match", &params).unwrap();
            assert_eq!(response["scope"], "packet_preview");
            assert_eq!(response["match_status"], "incomplete");
            assert_eq!(response["missing_inputs"], json!(["client_ip"]));
            assert!(response["target"].is_null());
            assert!(response["matched"].is_null());
            assert_eq!(response["post_decision_action"], "undetermined");
            assert_eq!(response["blocking_rules"], json!([]));
        }
    }
    let external_dns = view
        .object(
            "/rules/match",
            &query(&[
                ("ip", "203.0.113.53"),
                ("protocol", "udp"),
                ("dst_port", "53"),
            ]),
        )
        .unwrap();
    assert_eq!(external_dns["match_status"], "determined");
    assert_eq!(external_dns["target"]["type"], "dns");
}

#[test]
fn multi_lan_openapi_contract_matches_checked_in_document() {
    let checked_in: serde_json::Value =
        serde_json::from_str(include_str!("../../../../docs/openapi.json")).unwrap();
    let document = crate::api::openapi::document();
    assert_eq!(document, checked_in);
    assert_eq!(
        document["components"]["schemas"]["System"]["properties"]["interfaces"]["required"],
        json!(["lans", "lan", "wan"])
    );
    assert_eq!(
        document["components"]["schemas"]["DhcpLease"]["required"],
        json!(["lan_id"])
    );
    for path in ["/dhcp/leases", "/dhcp/leases/{mac}"] {
        let method = if path.ends_with("{mac}") {
            "delete"
        } else {
            "get"
        };
        assert!(
            document["paths"][path][method]["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|parameter| parameter["name"] == "lan")
        );
    }
}
