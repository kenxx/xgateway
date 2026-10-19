//! Existing host ownership, inspection and repair contract tests.
use super::*;
use crate::config::Config;
use anyhow::{Context, Result, bail};
use futures::{FutureExt, future::BoxFuture};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
#[test]
fn expected_nft_digest_matches_real_linux_6_12_observation() {
    let actual: Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/nft-xgateway.json")).unwrap();
    let mut config = Config::parse(include_str!("../../../../config.example.yaml")).unwrap();
    config.lans[0].interface = "xg-lan".into();
    config.wan.interface = "xg-wan".into();
    config.api = Some(crate::config::ApiConfig {
        listen: Some("192.168.50.5:9090".parse().unwrap()),
        ..Default::default()
    });
    let expected = expected_nft_json(&config, None).unwrap();
    assert_eq!(canonical_nft_json(&expected), canonical_nft_json(&actual));
    assert_eq!(nft_digest(&expected), nft_digest(&actual));
}
#[test]
fn nft_hash_ignores_observations_but_retains_rule_order_and_priority() {
    let mut first = json!({"nftables":[{"metainfo":{"json_schema_version":1}},{"table":{"family":"inet","name":"xgateway","handle":1}},{"chain":{"name":"input","hook":"input","prio":-10}},{"rule":{"chain":"input","handle":2,"expr":[{"counter":{"packets":1,"bytes":42}},{"accept":null}]}},{"rule":{"chain":"input","handle":3,"expr":[{"drop":null}]}}]});
    let hash = nft_digest(&first);
    first["nftables"][0]["metainfo"]["json_schema_version"] = json!(2);
    first["nftables"][1]["table"]["handle"] = json!(999);
    first["nftables"][3]["rule"]["expr"][0]["counter"]["bytes"] = json!(99999);
    assert_eq!(hash, nft_digest(&first));
    first["nftables"].as_array_mut().unwrap().swap(3, 4);
    assert_ne!(hash, nft_digest(&first));
    first["nftables"].as_array_mut().unwrap().swap(3, 4);
    first["nftables"][2]["chain"]["prio"] = json!(0);
    assert_ne!(hash, nft_digest(&first));
}
#[tokio::test]
async fn host_baselines_survive_reopen_and_never_cross_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let owner = HostOwnership::open_with_id(&path, "host-a".into())
        .await
        .unwrap();
    owner
        .record_sysctl("net.ipv4.ip_forward", "0", "1")
        .await
        .unwrap();
    owner
        .record_sysctl("net.ipv4.ip_forward", "1", "1")
        .await
        .unwrap();
    owner.claim("inet xgateway", false).await.unwrap();
    drop(owner);
    let owner = HostOwnership::open_with_id(&path, "host-a".into())
        .await
        .unwrap();
    assert_eq!(
        owner
            .original("net.ipv4.ip_forward")
            .await
            .unwrap()
            .as_deref(),
        Some("0")
    );
    assert!(owner.owns("inet xgateway").await.unwrap());
    let other = HostOwnership::open_with_id(&path, "host-b".into())
        .await
        .unwrap();
    assert!(
        other
            .original("net.ipv4.ip_forward")
            .await
            .unwrap()
            .is_none()
    );
    assert!(!other.owns("inet xgateway").await.unwrap());
    assert!(other.claim("inet xgateway", true).await.is_err());
    assert!(other.claim("preexisting", true).await.is_err());
    other.claim("inet xgateway", false).await.unwrap();
    assert!(other.owns("inet xgateway").await.unwrap());
    assert!(
        other
            .original("net.ipv4.ip_forward")
            .await
            .unwrap()
            .is_none()
    );
}
struct MockExecutor {
    files: Mutex<std::collections::HashMap<String, String>>,
    nft: Value,
    rules: Value,
    routes: Value,
    interfaces: Value,
    writes: Mutex<usize>,
}
impl HostExecutor for MockExecutor {
    fn execute<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
        _: Option<String>,
    ) -> BoxFuture<'a, Result<CommandOutput>> {
        async move {
            let value = if program == "nft" {
                &self.nft
            } else if args.iter().any(|s| s == "address") {
                if args
                    .last()
                    .is_some_and(|interface| self.interfaces[0]["ifname"] == interface.as_str())
                {
                    &self.interfaces
                } else {
                    return Ok(CommandOutput {
                        stdout: b"[]".to_vec(),
                        stderr: vec![],
                        success: true,
                    });
                }
            } else if args.iter().any(|s| s == "rule") {
                &self.rules
            } else {
                &self.routes
            };
            Ok(CommandOutput {
                stdout: serde_json::to_vec(value)?,
                stderr: vec![],
                success: true,
            })
        }
        .boxed()
    }
    fn read<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String>> {
        async move {
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .context("missing mock sysctl")
        }
        .boxed()
    }
    fn write<'a>(&'a self, path: &'a str, value: &'a str) -> BoxFuture<'a, Result<()>> {
        async move {
            *self.writes.lock().unwrap() += 1;
            self.files.lock().unwrap().insert(path.into(), value.into());
            Ok(())
        }
        .boxed()
    }
}
#[tokio::test]
async fn host_plan_is_read_only_and_repairs_verify() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::parse(include_str!("../../../../config.example.yaml")).unwrap();
    config.storage.path = dir.path().join("store.db");
    let files = sysctl_expectations(&config)
        .into_iter()
        .map(|(_, path, _)| (path, "1".to_owned()))
        .collect();
    let executor = Arc::new(MockExecutor {
        files: Mutex::new(files),
        nft: expected_nft_json(&config, None).unwrap(),
        rules: json!([{"priority":100,"fwmark":"0x1","table":100}]),
        routes: json!([{"type":"local","dst":"default","dev":"lo"}]),
        interfaces: json!([{"ifname":config.lans[0].interface,"flags":["UP"],"addr_info":[{"family":"inet","local":config.lans[0].address.addr().to_string(),"prefixlen":config.lans[0].address.prefix_len()}]}]),
        writes: Mutex::new(0),
    });
    let host = HostManager::with_executor(&config, None, executor.clone())
        .await
        .unwrap();
    let plan = host.plan(42, true).await;
    assert_eq!(plan.config_generation, 42);
    assert!(plan.dry_run);
    assert_eq!(plan.planned.len(), 2);
    assert_eq!(*executor.writes.lock().unwrap(), 0);
    for action in &plan.planned {
        assert_eq!(host.apply_action(action).await.unwrap()["verified"], true)
    }
    assert_eq!(*executor.writes.lock().unwrap(), 2);
    assert_eq!(host.snapshot(42).await.in_sync, Some(true));
}
#[tokio::test]
async fn unknown_commands_do_not_report_synchronized() {
    struct Broken;
    impl HostExecutor for Broken {
        fn execute<'a>(
            &'a self,
            _: &'a str,
            _: &'a [String],
            _: Option<String>,
        ) -> BoxFuture<'a, Result<CommandOutput>> {
            async { bail!("unavailable") }.boxed()
        }
        fn read<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<String>> {
            async { bail!("unavailable") }.boxed()
        }
        fn write<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, Result<()>> {
            async { bail!("unavailable") }.boxed()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::parse(include_str!("../../../../config.example.yaml")).unwrap();
    config.storage.path = dir.path().join("store.db");
    let host = HostManager::with_executor(&config, None, Arc::new(Broken))
        .await
        .unwrap();
    let snapshot = host.snapshot(1).await;
    let timed = host.snapshot_with_budget(1, Duration::ZERO).await;
    assert_eq!(timed.in_sync, None);
    assert_eq!(snapshot.in_sync, None);
    assert!(snapshot.sysctl.iter().all(|s| s.actual.is_none()));
    assert_eq!(snapshot.nftables["in_sync"], Value::Null);
}
