use super::*;
use std::{path::PathBuf, time::Duration};
#[test]
fn python_and_rust_share_strict_yaml_contract_fixtures() {
    let cases: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../deploy/tests/fixtures/yaml_contract.json"
    ))
    .unwrap();
    for case in cases {
        let options = serde_saphyr::options! {
            strict_booleans: true,
            duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        };
        let result = serde_saphyr::from_str_with_options::<serde_json::Value>(
            case["yaml"].as_str().unwrap(),
            options,
        );
        if case["error"] == true {
            assert!(result.is_err(), "fixture {}", case["name"]);
        } else {
            assert_eq!(
                result.unwrap(),
                case["expected"],
                "fixture {}",
                case["name"]
            );
        }
    }
}
fn sample() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../config.example.yaml"
    ))
    .unwrap()
}

#[test]
fn proxy_names_are_addressable_and_fit_traffic_identities() {
    let original = Config::parse(&sample()).unwrap();
    for name in [
        "a/b",
        "a\\b",
        ".",
        "..",
        " leading",
        "trailing ",
        "a,b",
        "a\n",
        "DIRECT",
        "REJECT",
    ] {
        let mut config = original.clone();
        config.nodes[0].name = name.into();
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.starts_with("node name must"),
            "node {name:?}: {error}"
        );
        let mut config = original.clone();
        config.groups[0].name = name.into();
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.starts_with("group name must"),
            "group {name:?}: {error}"
        );
    }
    let mut config = original.clone();
    config.nodes[0].name = "n".repeat(257);
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .starts_with("node name must")
    );
    config.nodes[0].name = "港".repeat(86);
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .starts_with("node name must"),
        "name limit is bytes, not Unicode characters"
    );
    // Display names may contain Unicode and internal spaces; only URI/rule hazards are excluded.
    let mut config = original;
    let old = config.nodes[0].name.clone();
    config.nodes[0].name = "香港 节点".into();
    for group in &mut config.groups {
        match &mut group.kind {
            GroupKind::Select { members, default } => {
                for member in members {
                    if *member == old {
                        *member = "香港 节点".into();
                    }
                }
                if *default == old {
                    *default = "香港 节点".into();
                }
            }
            GroupKind::Auto { members, .. }
            | GroupKind::Fallback { members, .. }
            | GroupKind::Lb { members, .. } => {
                for member in members {
                    if *member == old {
                        *member = "香港 节点".into();
                    }
                }
            }
        }
    }
    config.validate().unwrap();
}

#[test]
fn dns_capacity_is_checked_before_runtime_initialization() {
    let mut config = Config::parse(&sample()).unwrap();
    config.dns.policy.clear();
    let upstream = config.dns.upstreams[0].clone();
    config.dns.upstreams = (0..1024)
        .map(|index| DnsUpstream {
            name: format!("up{index}"),
            servers: vec!["1.1.1.1".into()],
            via: "DIRECT".into(),
            ..upstream.clone()
        })
        .collect();
    config.dns.default_upstream = "up0".into();
    config.validate().unwrap();
    let mut extra = upstream;
    extra.name = "overflow".into();
    config.dns.upstreams.push(extra);
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("capacity")
    );
    config.dns.upstreams.truncate(1);
    config.dns.upstreams[0].servers = vec!["1.1.1.1".into(); 4096];
    config.validate().unwrap();
    config.dns.upstreams[0].servers.push("1.1.1.1".into());
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("capacity")
    );
}
const MULTI_LAN_NETWORKS: &str = r#"lans:
  - name: default
    interface: lan0
    address: 10.88.0.1/24
    dhcp:
      range: [10.88.0.100, 10.88.0.200]
      lease: 12h
      static: [{mac: 'aa:bb:cc:dd:ee:ff', ip: 10.88.0.10}]
  - name: office
    interface: lan1
    address: 10.89.0.1/24
    dhcp:
      range: [10.89.0.100, 10.89.0.200]
      lease: 1h
      static: [{mac: 'aa:bb:cc:dd:ee:ff', ip: 10.89.0.10}]
"#;
fn network_source(networks: &str) -> String {
    format!(
        r#"{networks}
wan: {{interface: wan0}}
storage: {{path: /tmp/xgateway-config-test.db}}
dns:
  listen-port: 53
  grace: 1m
  upstreams: [{{name: public, servers: [1.1.1.1], via: DIRECT}}]
  default-upstream: public
rules: ['MATCH,DIRECT']
"#
    )
}
fn multi_lan_source() -> String {
    network_source(MULTI_LAN_NETWORKS)
}
#[test]
fn legacy_lan_and_dhcp_normalize_to_default_without_losing_settings() {
    let config = Config::parse(&sample()).unwrap();
    assert_eq!(config.lans.len(), 1);
    let lan = config.lan(DEFAULT_LAN_NAME).unwrap();
    assert_eq!(lan.name, "default");
    assert_eq!(lan.interface, "ens19");
    assert_eq!(lan.address.to_string(), "10.88.0.1/24");
    assert_eq!(
        lan.dhcp.as_ref().unwrap().range,
        [
            "10.88.0.100".parse::<std::net::Ipv4Addr>().unwrap(),
            "10.88.0.250".parse().unwrap()
        ]
    );
    assert_eq!(
        lan.lan_config(),
        LanConfig {
            interface: "ens19".into(),
            address: "10.88.0.1/24".parse().unwrap(),
            internal_routes: Vec::new(),
            return_gateway: None,
            return_networks: Vec::new(),
        }
    );
    let view = config.redacted_json();
    assert_eq!(view["lan"]["interface"], "ens19");
    assert_eq!(
        view["dhcp"]["range"],
        serde_json::json!(["10.88.0.100", "10.88.0.250"])
    );
}
#[test]
fn multi_lan_yaml_preserves_independent_services_and_stable_named_topology() {
    let config = Config::parse(&multi_lan_source()).unwrap();
    assert_eq!(config.lans.len(), 2);
    assert_eq!(config.lan_interfaces(), ["lan0", "lan1"]);
    assert_eq!(
        config.lan("default").unwrap().dhcp.as_ref().unwrap().lease,
        Duration::from_secs(12 * 3600)
    );
    assert_eq!(
        config.lan("office").unwrap().dhcp.as_ref().unwrap().lease,
        Duration::from_secs(3600)
    );
    assert_eq!(
        config.lan("office").unwrap().address.to_string(),
        "10.89.0.1/24"
    );
    assert_eq!(
        config.lans[0].dhcp.as_ref().unwrap().static_leases[0].mac,
        config.lans[1].dhcp.as_ref().unwrap().static_leases[0].mac
    );
    assert_ne!(
        config.lans[0].dhcp.as_ref().unwrap().static_leases[0].ip,
        config.lans[1].dhcp.as_ref().unwrap().static_leases[0].ip
    );
    assert!(config.lan("missing").is_none());
    let view = config.redacted_json();
    assert!(view["lan"].is_null());
    assert!(view["dhcp"].is_null());
    assert_eq!(view["lans"][1]["name"], "office");
    assert_eq!(
        view["lans"][1]["dhcp"]["range"],
        serde_json::json!(["10.89.0.100", "10.89.0.200"])
    );
    let mut reordered = config.clone();
    reordered.lans.reverse();
    reordered.validate().unwrap();
    assert_eq!(reordered.lan("office"), config.lan("office"));
}
#[test]
fn lan_schema_rejects_mixed_missing_empty_and_unknown_inputs() {
    for networks in [
        "lans: []".to_owned(),
        "dhcp: {range: [10.88.0.100, 10.88.0.200], lease: 1h}".to_owned(),
        format!("{MULTI_LAN_NETWORKS}\nlan: {{interface: lan2, address: 10.90.0.1/24}}"),
        format!("{MULTI_LAN_NETWORKS}\ndhcp: {{range: [10.90.0.100, 10.90.0.200], lease: 1h}}"),
        MULTI_LAN_NETWORKS.replace("  - name: office\n", "  - \n"),
        MULTI_LAN_NETWORKS.replace("name: office", "name: office\n    vlan-id: 42"),
        MULTI_LAN_NETWORKS.replace("name: office", "name: office\n    name: second"),
    ] {
        assert!(
            Config::parse(&network_source(&networks)).is_err(),
            "accepted network schema: {networks}"
        );
    }
}
#[test]
fn multi_lan_rejects_unsafe_or_duplicate_names_and_interface_collisions() {
    for name in [
        "default",
        "",
        ".",
        "..",
        "../office",
        "office network",
        "办公室",
    ] {
        let source = multi_lan_source().replace("name: office", &format!("name: '{name}'"));
        assert!(
            Config::parse(&source).is_err(),
            "accepted LAN name {name:?}"
        );
    }
    assert!(
        Config::parse(
            &multi_lan_source().replace("name: office", &format!("name: {}", "a".repeat(65)))
        )
        .is_err()
    );
    for interface in ["lan0", "wan0", "", "bad iface", "a/b", "1234567890123456"] {
        let source =
            multi_lan_source().replace("interface: lan1", &format!("interface: '{interface}'"));
        assert!(
            Config::parse(&source).is_err(),
            "accepted LAN interface {interface:?}"
        );
    }
    assert!(
        Config::parse(&multi_lan_source().replace("interface: lan1", "interface: lan0-pending"))
            .is_err()
    );
    let nested = multi_lan_source().replace("10.89.0.", "10.88.0.");
    assert!(Config::parse(&nested).is_err());
    let wider = multi_lan_source()
        .replace("10.89.0.", "10.88.1.")
        .replace("10.88.0.1/24", "10.88.0.1/16");
    assert!(Config::parse(&wider).is_err());
}
#[test]
fn every_lan_dhcp_pool_reservation_and_gateway_are_validated() {
    for source in [
        multi_lan_source().replace("[10.89.0.100, 10.89.0.200]", "[10.89.0.200, 10.89.0.100]"),
        multi_lan_source().replace("10.89.0.200", "10.90.0.200"),
        multi_lan_source().replace("10.89.0.100", "10.89.0.1"),
        multi_lan_source().replace("10.89.0.100", "10.89.0.0"),
        multi_lan_source().replace("10.89.0.200", "10.89.0.255"),
        multi_lan_source().replace("lease: 1h", "lease: 0s"),
        multi_lan_source().replace("10.89.0.10}", "10.90.0.10}"),
        multi_lan_source().replace("10.89.0.10}", "10.89.0.1}"),
        multi_lan_source().replace("address: 10.89.0.1/24", "address: 10.89.0.0/24"),
        multi_lan_source().replace("address: 10.89.0.1/24", "address: 10.89.0.255/24"),
    ] {
        assert!(
            Config::parse(&source).is_err(),
            "accepted second LAN configuration: {source}"
        );
    }
    let repeated_reservation = multi_lan_source().replace(
        "ip: 10.89.0.10}]",
        "ip: 10.89.0.10}, {mac: 'AA:BB:CC:DD:EE:FF', ip: 10.89.0.11}]",
    );
    assert!(Config::parse(&repeated_reservation).is_err());
}
#[test]
fn lan_count_limit_and_management_listener_cover_the_complete_topology() {
    let mut config = Config::parse(&multi_lan_source()).unwrap();
    let template = config.lans[0].clone();
    config.lans = (0..=xgateway_common::MAX_LANS)
        .map(|index| {
            let mut lan = template.clone();
            lan.name = format!("lan-{index}");
            lan.interface = format!("lan{index}");
            lan.address = format!("10.{index}.0.1/24").parse().unwrap();
            lan.dhcp.as_mut().unwrap().range = [
                format!("10.{index}.0.100").parse().unwrap(),
                format!("10.{index}.0.200").parse().unwrap(),
            ];
            lan.dhcp.as_mut().unwrap().static_leases.clear();
            lan
        })
        .collect();
    assert!(config.validate().is_err());
    config.lans.pop();
    config.validate().unwrap();
    let token = "tokens: [{name: reader, role: read, token-file: /tmp/xgateway-token}]";
    for listener in [
        "10.88.0.1:9090",
        "10.89.0.1:9090",
        "10.89.0.99:9090",
        "0.0.0.0:9090",
    ] {
        let denied = format!(
            "{}\napi: {{listen: '{listener}', {token}}}\n",
            multi_lan_source()
        );
        assert!(
            Config::parse(&denied).is_err(),
            "accepted management listener {listener}"
        );
        let allowed = format!(
            "{}\napi: {{listen: '{listener}', allow-lan: true, {token}}}\n",
            multi_lan_source()
        );
        assert!(Config::parse(&allowed).is_ok());
    }
}
#[test]
fn example_and_kebab_case_accept_decimal_and_hex_marks() {
    let source = sample();
    let c = Config::parse(&source).unwrap();
    assert_eq!(c.dns.listen_port, 53);
    assert_eq!(c.flow.tcp_idle, Duration::from_secs(7200));
    assert_eq!(c.routing.fwmark, 1);

    let hex = source.replace("fwmark: 1", "fwmark: 0x1");
    assert_ne!(hex, source, "example no longer contains the decimal mark");
    assert_eq!(Config::parse(&hex).unwrap().routing.fwmark, 1);
}
#[test]
fn management_api_defaults_ipv4_lan_boundary_and_token_schema() {
    assert!(Config::parse(&sample()).unwrap().api.is_none());
    let c = Config::parse(&format!("{}\napi: {{}}\n", sample())).unwrap();
    let api = c.api.unwrap();
    assert!(api.listen.is_none());
    assert_eq!(api.unix_socket, PathBuf::from("/run/xgateway/api.sock"));
    assert!(!api.allow_lan);
    assert!(api.metrics_auth);
    let token = "tokens: [{name: reader, role: read, token-file: /etc/xgateway/token}]";
    for listen in ["10.88.0.1:9090", "0.0.0.0:9090", "[::]:9090"] {
        assert!(
            Config::parse(&format!(
                "{}\napi: {{listen: '{listen}', {token}}}\n",
                sample()
            ))
            .is_err()
        );
    }
    assert!(
        Config::parse(&format!(
            "{}\napi: {{listen: '127.0.0.1:9090'}}\n",
            sample()
        ))
        .is_err()
    );
    assert!(
        Config::parse(&format!(
            "{}\napi: {{listen: '192.168.50.5:9090', {token}}}\n",
            sample()
        ))
        .is_ok()
    );
    assert!(
        Config::parse(&format!(
            "{}\napi: {{listen: '0.0.0.0:9090', allow-lan: true, {token}}}\n",
            sample()
        ))
        .is_ok()
    );
}
#[test]
fn redacted_schema_never_returns_secrets_or_url_credentials() {
    let mut c = Config::parse(&sample()).unwrap();
    if let Some(provider) = c.rule_providers.values_mut().next() {
        provider.url = Some("https://user:secret@example.com/data?token=secret#secret".into());
    }
    let value = c.redacted_json();
    let text = value.to_string();
    assert!(!text.contains(&c.nodes[0].password));
    assert!(!text.contains("user:secret"));
    assert!(!text.contains("token=secret"));
    assert_eq!(value["nodes"][0]["has_secret"], true);
    assert_eq!(
        redact_url("https://user:pass@example.com/data?q=secret#frag"),
        "https://example.com/data"
    );
}
#[test]
fn example_rejects_missing_strategy_unknown_fields_and_bad_ranges() {
    let source = sample();
    for (from, to) in [
        ("    strategy: consistent-hashing\n", ""),
        ("block-quic:", "typo:"),
        ("10.88.0.100", "10.99.0.100"),
    ] {
        let invalid = source.replace(from, to);
        assert_ne!(invalid, source, "fixture no longer contains {from:?}");
        assert!(
            Config::parse(&invalid).is_err(),
            "accepted invalid configuration after replacing {from:?}"
        );
    }
}
#[test]
fn strict_boolean_and_string_names() {
    let c = Config::parse(
        &sample()
            .replace("name: proxy", "name: on")
            .replace("via: proxy", "via: on")
            .replace("MATCH,proxy", "MATCH,on"),
    )
    .unwrap();
    assert!(c.groups.iter().any(|g| g.name == "on"));
    assert!(Config::parse(&sample().replace("block-quic: true", "block-quic: on")).is_err())
}
#[test]
fn cycle_and_no_password_logging() {
    assert!(Config::parse(&sample().replace("members: [hk1, jp1]", "members: [proxy]")).is_err());
    let c = Config::parse(&sample()).unwrap();
    assert!(!format!("{c:?}").contains(&c.nodes[0].password));
}

#[test]
fn dns_upstream_protocols_and_bootstrap_are_validated_before_use() {
    let mut config = Config::parse(&sample()).unwrap();
    let upstream = &mut config.dns.upstreams[0];
    upstream.via = "DIRECT".into();
    upstream.servers = vec![
        "udp://223.5.5.5".into(),
        "tcp://[::1]:5353".into(),
        "tls://dns.google".into(),
        "https://dns.google/dns-query".into(),
    ];
    assert!(
        config.validate().is_err(),
        "DIRECT hostname needs bootstrap"
    );
    config.dns.upstreams[0].bootstrap.insert(
        "DNS.Google.".into(),
        vec![
            "8.8.8.8".parse().unwrap(),
            "2001:4860:4860::8888".parse().unwrap(),
        ],
    );
    config.validate().unwrap();
    assert_eq!(
        config.dns.upstreams[0]
            .bootstrap_ips("dns.google")
            .unwrap()
            .len(),
        2
    );
    let serialized = serde_saphyr::to_string(&config.dns.upstreams[0]).unwrap();
    let decoded: DnsUpstream = serde_saphyr::from_str(&serialized).unwrap();
    decoded.validate_servers().unwrap();

    config.dns.upstreams[0].bootstrap.clear();
    config.dns.upstreams[0].via = config.groups[0].name.clone();
    config.validate().unwrap();
    config.dns.upstreams[0]
        .bootstrap
        .insert("dns.google".into(), vec![]);
    assert!(
        config.validate().is_err(),
        "unused bootstrap entries must still be valid"
    );
    config.dns.upstreams[0].bootstrap.clear();
    config.dns.upstreams[0]
        .bootstrap
        .insert("bad_host".into(), vec!["8.8.8.8".parse().unwrap()]);
    assert!(config.validate().is_err());
    config.dns.upstreams[0].bootstrap.clear();
    config.dns.upstreams[0]
        .bootstrap
        .insert("dns.google".into(), vec!["8.8.8.8".parse().unwrap()]);
    config.dns.upstreams[0]
        .bootstrap
        .insert("DNS.GOOGLE.".into(), vec!["8.8.4.4".parse().unwrap()]);
    assert!(
        config.validate().is_err(),
        "normalized bootstrap names must be unique"
    );
}

#[test]
fn dns_upstream_invalid_urls_and_bootstrap_ips_are_rejected() {
    let original = Config::parse(&sample()).unwrap();
    for server in [
        "http://dns.google/dns-query",
        "https://user:pass@dns.google/dns-query",
        "tls://dns.google/path",
        "udp://1.1.1.1:0",
        "tcp://dns.google:65536",
    ] {
        let mut config = original.clone();
        config.dns.upstreams[0].servers = vec![server.into()];
        assert!(config.validate().is_err(), "accepted {server}");
    }
    assert!(
        serde_saphyr::from_str::<DnsUpstream>(
            "name: invalid\nservers: [tls://dns.google]\nvia: DIRECT\nbootstrap:\n  dns.google: [not-an-ip]\n"
        )
        .is_err()
    );
    let upstream: DnsUpstream =
        serde_saphyr::from_str("name: legacy\nservers: [1.1.1.1]\nvia: DIRECT\n").unwrap();
    assert!(upstream.bootstrap.is_empty());
    assert!(
        !serde_json::to_value(upstream)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("bootstrap")
    );
}

#[test]
fn udp_hostname_requires_bootstrap_even_when_using_a_proxy() {
    let mut upstream = DnsUpstream {
        name: "proxy-dns".into(),
        servers: vec!["udp://resolver.test".into()],
        via: "proxy".into(),
        bootstrap: Default::default(),
    };
    let error = upstream.validate_servers().unwrap_err().to_string();
    assert!(error.contains("UDP DNS upstream"));
    assert!(error.contains("bootstrap"));
    upstream
        .bootstrap
        .insert("resolver.test".into(), vec!["127.0.0.1".parse().unwrap()]);
    upstream.validate_servers().unwrap();
    upstream.bootstrap.clear();
    for server in [
        "tcp://resolver.test",
        "tls://resolver.test",
        "https://resolver.test/dns-query",
    ] {
        upstream.servers = vec![server.into()];
        upstream.validate_servers().unwrap();
    }
}

fn builtin_group(name: &str, kind: &str, member_names: &[&str]) -> GroupConfig {
    let members: Vec<_> = member_names.iter().map(|name| (*name).to_owned()).collect();
    let kind = match kind {
        "select" => GroupKind::Select {
            default: members[0].clone(),
            members,
        },
        "auto" => GroupKind::Auto {
            members,
            url: "http://probe.example/".into(),
            interval: Duration::from_secs(30),
            tolerance: Duration::from_millis(10),
        },
        "fallback" => GroupKind::Fallback {
            members,
            url: "http://probe.example/".into(),
            interval: Duration::from_secs(30),
        },
        "round-robin" | "consistent-hashing" => GroupKind::Lb {
            members,
            url: "http://probe.example/".into(),
            interval: Duration::from_secs(30),
            strategy: if kind == "round-robin" {
                LbStrategy::RoundRobin
            } else {
                LbStrategy::ConsistentHashing
            },
        },
        _ => panic!("unknown test group type"),
    };
    GroupConfig {
        name: name.to_owned(),
        kind,
    }
}

#[test]
fn builtin_group_members_validate_in_every_kind_and_yaml_round_trip() {
    for kind in [
        "select",
        "auto",
        "fallback",
        "round-robin",
        "consistent-hashing",
    ] {
        let mut config = Config::parse(&multi_lan_source()).unwrap();
        config.groups = vec![
            builtin_group("leaf", kind, &["DIRECT", "REJECT"]),
            builtin_group("outer", "select", &["leaf", "DIRECT", "REJECT"]),
        ];
        config.validate().unwrap();
        let encoded = serde_saphyr::to_string(&config.groups).unwrap();
        let decoded: Vec<GroupConfig> = serde_saphyr::from_str(&encoded).unwrap();
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            serde_json::to_value(&config.groups).unwrap(),
            "group type {kind}"
        );
        assert_eq!(config.groups[0].kind.members(), ["DIRECT", "REJECT"]);
        let json = config.redacted_json();
        assert_eq!(
            json["groups"][0]["members"],
            serde_json::json!(["DIRECT", "REJECT"])
        );
    }
}

#[test]
fn builtin_group_names_are_reserved_without_relaxing_duplicate_unknown_or_cycle_checks() {
    let original = Config::parse(&multi_lan_source()).unwrap();
    for name in ["DIRECT", "REJECT"] {
        let mut config = original.clone();
        config.groups = vec![builtin_group(name, "select", &["DIRECT", "REJECT"])];
        assert!(
            config.validate().is_err(),
            "accepted reserved group name {name}"
        );
        let mut config = original.clone();
        config.groups = vec![builtin_group("proxy", "select", &[name, name])];
        assert!(
            config.validate().is_err(),
            "accepted duplicate builtin {name}"
        );
    }
    for groups in [
        vec![builtin_group("proxy", "select", &["DIRECT", "missing"])],
        vec![builtin_group("proxy", "select", &["DIRECT", "direct"])],
        vec![builtin_group("proxy", "select", &["REJECT", "reject"])],
        vec![builtin_group("proxy", "select", &["DIRECT", "proxy"])],
        vec![
            builtin_group("one", "select", &["DIRECT", "two"]),
            builtin_group("two", "select", &["REJECT", "one"]),
        ],
        vec![
            builtin_group("proxy", "select", &["DIRECT"]),
            builtin_group("proxy", "select", &["REJECT"]),
        ],
    ] {
        let mut config = original.clone();
        config.groups = groups;
        assert!(
            config.validate().is_err(),
            "accepted invalid groups {:?}",
            config.groups
        );
    }
    let mut config = original;
    config.groups = vec![builtin_group("proxy", "select", &["DIRECT", "REJECT"])];
    if let GroupKind::Select { default, .. } = &mut config.groups[0].kind {
        *default = "unknown".to_owned();
    }
    assert!(
        config.validate().is_err(),
        "accepted default outside members"
    );
}

#[test]
fn builtin_nested_direct_requires_dns_bootstrap_even_when_not_the_default() {
    let original = Config::parse(&multi_lan_source()).unwrap();
    for kind in [
        "select",
        "auto",
        "fallback",
        "round-robin",
        "consistent-hashing",
    ] {
        for server in [
            "tcp://resolver.example",
            "tls://resolver.example",
            "https://resolver.example/dns-query",
        ] {
            let mut config = original.clone();
            config.groups = vec![
                builtin_group("leaf", kind, &["REJECT", "DIRECT"]),
                builtin_group("middle", "select", &["REJECT", "leaf"]),
                builtin_group("outer", "select", &["REJECT", "middle"]),
            ];
            config.dns.upstreams[0].via = "outer".to_owned();
            config.dns.upstreams[0].servers = vec![server.to_owned()];
            let error = format!("{:#}", config.validate().unwrap_err());
            assert!(error.contains("bootstrap"), "{kind}: {server}: {error}");
            assert!(error.contains("DIRECT"), "{kind}: {server}: {error}");
            config.dns.upstreams[0].bootstrap.insert(
                "Resolver.Example.".to_owned(),
                vec!["1.1.1.1".parse().unwrap()],
            );
            config.validate().unwrap();
            // Removing every reachable DIRECT permits remote hostname
            // resolution for stream DNS, even if REJECT is the only leaf.
            config.dns.upstreams[0].bootstrap.clear();
            config.groups[0] = builtin_group("leaf", kind, &["REJECT"]);
            config.validate().unwrap();
        }
    }
}

#[test]
fn builtin_dns_udp_still_requires_numeric_bootstrap_and_via_reject_remains_invalid() {
    let mut config = Config::parse(&multi_lan_source()).unwrap();
    config.groups = vec![builtin_group("blocked", "select", &["REJECT"])];
    config.dns.upstreams[0].via = "blocked".to_owned();
    config.dns.upstreams[0].servers = vec!["udp://resolver.example".to_owned()];
    let error = format!("{:#}", config.validate().unwrap_err());
    assert!(error.contains("UDP DNS upstream"));
    assert!(error.contains("bootstrap"));
    config.dns.upstreams[0].bootstrap.insert(
        "resolver.example".to_owned(),
        vec!["1.1.1.1".parse().unwrap()],
    );
    config.validate().unwrap();
    config.dns.upstreams[0].via = "REJECT".to_owned();
    assert!(
        config.validate().is_err(),
        "bare REJECT is not a DNS via group"
    );
}

#[test]
fn configuration_memory_settings_default_and_validate() {
    let config = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
    assert_eq!(config.runtime.config_memory_limit_mib, 512);
    assert_eq!(
        config.runtime.retired_grace,
        std::time::Duration::from_secs(30)
    );
    for limit in [0, 15, 65537] {
        let mut invalid = config.clone();
        invalid.runtime.config_memory_limit_mib = limit;
        assert!(invalid.validate().is_err());
    }
    let parsed: RuntimeConfig =
        serde_json::from_value(serde_json::json!({"config-memory-limit-mib":256})).unwrap();
    assert_eq!(parsed.preparation_concurrency, 1);
    assert_eq!(parsed.config_memory_limit_mib, 256);
}

#[test]
fn dhcp_can_be_disabled_independently_without_removing_a_lan() {
    let config = Config::parse(&multi_lan_source()).unwrap();
    let source = multi_lan_source().replace(
        "    dhcp:\n      range: [10.88.0.100, 10.88.0.200]\n      lease: 12h\n      static: [{mac: 'aa:bb:cc:dd:ee:ff', ip: 10.88.0.10}]",
        "    dhcp: null",
    );
    let mixed = Config::parse(&source).unwrap();
    assert_eq!(mixed.lan_interfaces(), config.lan_interfaces());
    assert!(mixed.lan("default").unwrap().dhcp.is_none());
    assert_eq!(mixed.lan("office"), config.lan("office"));
    assert!(mixed.redacted_json()["lans"][0]["dhcp"].is_null());

    let legacy = network_source("lan: {interface: lan0, address: 10.88.0.1/24}");
    let gateway = Config::parse(&legacy).unwrap();
    assert!(gateway.lan(DEFAULT_LAN_NAME).unwrap().dhcp.is_none());
}

#[test]
fn internal_routes_validate_without_dhcp_and_normalize_legacy_lan() {
    let mut config = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
    let route = crate::config::InternalRoute {
        destination: "10.0.0.0/8".parse().unwrap(),
        via: "10.88.0.2".parse().unwrap(),
    };
    config.lans[0].dhcp = None;
    config.lans[0].internal_routes.push(route.clone());
    config.validate().unwrap();
    let legacy = include_str!("../../../config.example.yaml").replace(
        "\n  address: 10.88.0.1/24",
        "\n  address: 10.88.0.1/24\n  internal-routes:\n    - destination: 10.0.0.0/8\n      via: 10.88.0.2",
    );
    let parsed = Config::parse(&legacy).unwrap();
    assert_eq!(parsed.lans[0].internal_routes, vec![route.clone()]);
    assert_eq!(
        parsed.redacted_json()["lan"]["internal-routes"][0]["via"],
        "10.88.0.2"
    );
    for (dst, via) in [
        ("0.0.0.0/0", "10.88.0.2"),
        ("10.88.0.0/24", "10.88.0.2"),
        ("10.99.0.1/24", "10.88.0.2"),
        ("10.0.0.0/8", "10.88.0.1"),
        ("10.0.0.0/8", "10.99.0.2"),
    ] {
        config.lans[0].internal_routes = vec![crate::config::InternalRoute {
            destination: dst.parse().unwrap(),
            via: via.parse().unwrap(),
        }];
        assert!(config.validate().is_err(), "must reject {dst} via {via}");
    }
    config.lans[0].internal_routes = vec![route.clone(), route];
    assert!(config.validate().is_err());
}

#[test]
fn return_gateway_defaults_to_rfc1918_and_normalizes_legacy_lan() {
    let text = include_str!("../../../config.example.yaml").replace(
        "\n  address: 10.88.0.1/24",
        "\n  address: 10.88.0.1/24\n  return-gateway: 10.88.0.2\n  internal-routes:\n    - destination: 198.51.100.0/24\n      via: 10.88.0.3",
    );
    let mut config = Config::parse(&text).unwrap();
    let lan = &config.lans[0];
    assert_eq!(lan.return_gateway, Some("10.88.0.2".parse().unwrap()));
    assert_eq!(
        lan.effective_return_networks()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    );
    assert_eq!(
        lan.internal_routes[0].destination.to_string(),
        "198.51.100.0/24"
    );
    assert_eq!(config.redacted_json()["lan"]["return-gateway"], "10.88.0.2");
    assert_eq!(config.return_route_tables().next().unwrap().1, 20100);
    config.lans[0].dhcp = None;
    config.validate().unwrap();
    for client in ["192.168.150.100", "172.16.1.2", "10.88.0.100"] {
        assert_eq!(
            config.client_lan(client.parse().unwrap()).unwrap().name,
            config.lans[0].name
        );
    }
    assert!(config.client_lan("8.8.8.8".parse().unwrap()).is_none());
}

#[test]
fn return_gateway_rejects_ambiguous_or_invalid_configuration() {
    let baseline = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
    for via in [
        "10.88.0.1",
        "10.88.0.0",
        "10.88.0.255",
        "192.168.11.1",
        "10.88.0.100",
    ] {
        let mut config = baseline.clone();
        config.lans[0].return_gateway = Some(via.parse().unwrap());
        assert!(config.validate().is_err(), "rejected {via}");
    }
    let mut config = baseline.clone();
    config.lans[0].return_networks = vec!["192.168.0.0/16".parse().unwrap()];
    assert!(config.validate().is_err());
    config.lans[0].return_gateway = Some("10.88.0.2".parse().unwrap());
    for invalid in ["0.0.0.0/0", "172.0.0.0/8", "192.168.1.1/24"] {
        config.lans[0].return_networks = vec![invalid.parse().unwrap()];
        assert!(config.validate().is_err(), "rejected {invalid}");
    }
    let mut other = config.lans[0].clone();
    other.name = "other".into();
    other.interface = "eth2".into();
    other.address = "10.89.0.1/24".parse().unwrap();
    other.dhcp = None;
    other.return_gateway = Some("10.89.0.2".parse().unwrap());
    other.return_networks.clear();
    config.lans[0].return_networks.clear();
    config.lans.push(other);
    assert!(
        config.validate().is_err(),
        "two implicit default scopes overlap"
    );
    config.lans[0].return_networks = vec!["192.168.0.0/16".parse().unwrap()];
    config.lans[1].return_networks = vec!["192.168.100.0/24".parse().unwrap()];
    assert!(config.validate().is_err(), "nested scope overlaps");
    config.lans[1].return_networks = vec!["10.0.0.0/8".parse().unwrap()];
    config.validate().unwrap();
    assert_eq!(
        config
            .client_lan("192.168.150.100".parse().unwrap())
            .unwrap()
            .name,
        config.lans[0].name
    );
    assert_eq!(
        config
            .client_lan("10.99.0.2".parse().unwrap())
            .unwrap()
            .name,
        "other"
    );
    assert_eq!(
        config
            .client_lan("10.88.0.5".parse().unwrap())
            .unwrap()
            .name,
        config.lans[0].name,
        "direct LAN wins over other return scope"
    );
    let tables = config
        .return_route_tables()
        .map(|(lan, id)| (lan.name.clone(), id))
        .collect::<Vec<_>>();
    config.lans.reverse();
    assert_eq!(
        config
            .return_route_tables()
            .map(|(lan, id)| (lan.name.clone(), id))
            .collect::<Vec<_>>(),
        tables
    );
    config.routing.table = 20100;
    assert!(config.validate().is_err());
}
