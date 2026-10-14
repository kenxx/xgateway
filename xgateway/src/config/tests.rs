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
