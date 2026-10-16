use super::*;
use std::{path::PathBuf, time::Duration};
fn sample() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../config.example.yaml"
    ))
    .unwrap()
}
#[test]
fn example_and_kebab_case() {
    let c = Config::parse(&sample()).unwrap();
    assert_eq!(c.dns.listen_port, 53);
    assert_eq!(c.flow.tcp_idle, Duration::from_secs(7200));
    assert_eq!(c.routing.fwmark, 1);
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
fn hex_mark() {
    assert_eq!(
        Config::parse(&sample().replace("fwmark: 1", "fwmark: 0x1"))
            .unwrap()
            .routing
            .fwmark,
        1
    );
}
#[test]
fn lb_requires_strategy() {
    assert!(Config::parse(&sample().replace("    strategy: consistent-hashing\n", "")).is_err())
}
#[test]
fn reject_unknown_and_bad_ranges() {
    assert!(Config::parse(&sample().replace("block-quic:", "typo:")).is_err());
    assert!(Config::parse(&sample().replace("10.88.0.100", "10.99.0.100")).is_err());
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
