//! Existing host ownership, inspection and repair contract tests.
use super::*;
use crate::{
    config::{Config, DhcpConfig, LanNetwork},
    network::{lan_address_resource, lan_link_resource},
};
use anyhow::{Context, Result, bail};
use futures::{FutureExt, future::BoxFuture};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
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

#[tokio::test]
async fn clean_release_starts_a_new_baseline_but_crash_reopen_keeps_the_old_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let key = "net.ipv4.conf.lan.rp_filter";
    let owner = HostOwnership::open_with_id(&path, "host-a".into())
        .await
        .unwrap();
    owner.record_sysctl(key, "2", "0").await.unwrap();
    owner.claim("lan-link:lan", false).await.unwrap();
    // Failed/stale cleanup cannot release another applied value.
    owner.release_sysctl(key, "2", "1").await.unwrap();
    assert_eq!(owner.original(key).await.unwrap().as_deref(), Some("2"));
    drop(owner);
    let owner = HostOwnership::open_with_id(&path, "host-a".into())
        .await
        .unwrap();
    owner.record_sysctl(key, "0", "0").await.unwrap();
    assert_eq!(owner.original(key).await.unwrap().as_deref(), Some("2"));
    owner.release_sysctl(key, "2", "0").await.unwrap();
    owner.release("lan-link:lan").await.unwrap();
    assert!(owner.original(key).await.unwrap().is_none());
    assert!(!owner.owns("lan-link:lan").await.unwrap());
    drop(owner);
    // An administrator changes the value while the daemon is stopped.
    let owner = HostOwnership::open_with_id(&path, "host-a".into())
        .await
        .unwrap();
    owner.record_sysctl(key, "1", "0").await.unwrap();
    assert_eq!(owner.original(key).await.unwrap().as_deref(), Some("1"));
    assert!(owner.claim("lan-link:lan", true).await.is_err());
    owner.claim("lan-link:lan", false).await.unwrap();
    assert!(owner.owns("lan-link:lan").await.unwrap());
}
struct MockExecutor {
    files: Mutex<HashMap<String, String>>,
    nft: Value,
    rules: Value,
    routes: Value,
    interfaces: Mutex<BTreeMap<String, Value>>,
    mutations: Mutex<Vec<Vec<String>>>,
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
            let argv = args.iter().map(String::as_str).collect::<Vec<_>>();
            let value = match (program, argv.as_slice()) {
                ("nft", ["-j", "list", "table", "inet", "xgateway"]) => self.nft.clone(),
                ("ip", ["-4", "-N", "-j", "rule", "list"]) => self.rules.clone(),
                ("ip", ["-4", "-N", "-j", "route", "list", "table", table]) => self.routes.get(*table).cloned().unwrap_or_else(|| self.routes.clone()),
                ("ip", ["-4", "-j", "address", "show", "dev", interface]) => {
                    self.interfaces.lock().unwrap().get(*interface).cloned().context("unknown mock interface")?
                }
                ("ip", ["-4", "address", "add", address, "dev", interface]) => {
                    let address: ipnet::Ipv4Net = address.parse()?;
                    let mut interfaces = self.interfaces.lock().unwrap();
                    let interface = interfaces.get_mut(*interface).context("unknown mock interface")?;
                    interface[0]["addr_info"].as_array_mut().context("mock addr_info missing")?.push(json!({
                        "family":"inet","local":address.addr().to_string(),"prefixlen":address.prefix_len()
                    }));
                    self.mutations.lock().unwrap().push(args.to_vec());
                    Value::Null
                }
                ("ip", ["link", "set", "dev", interface, "up"]) => {
                    let mut interfaces = self.interfaces.lock().unwrap();
                    let interface = interfaces.get_mut(*interface).context("unknown mock interface")?;
                    let flags = interface[0]["flags"].as_array_mut().context("mock flags missing")?;
                    if !flags.iter().any(|flag| flag == "UP") {
                        flags.push(json!("UP"));
                    }
                    self.mutations.lock().unwrap().push(args.to_vec());
                    Value::Null
                }
                _ => bail!("unexpected mock command {program} {args:?}"),
            };
            Ok(CommandOutput {
                stdout: serde_json::to_vec(&value)?,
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
fn interface_observation(interface: &str, addresses: &[&str], up: bool) -> Value {
    let addresses = addresses.iter().map(|address| {
        let address: ipnet::Ipv4Net = address.parse().unwrap();
        json!({"family":"inet","local":address.addr().to_string(),"prefixlen":address.prefix_len()})
    }).collect::<Vec<_>>();
    json!([{"ifname":interface,"flags":if up {vec!["UP"]} else {vec![]},"addr_info":addresses}])
}
fn mock_interfaces(config: &Config) -> BTreeMap<String, Value> {
    std::iter::once((
        config.wan.interface.clone(),
        interface_observation(&config.wan.interface, &["192.0.2.2/24"], true),
    ))
    .chain(config.lans.iter().map(|lan| {
        (
            lan.interface.clone(),
            interface_observation(&lan.interface, &[&lan.address.to_string()], true),
        )
    }))
    .collect()
}
fn synchronized_executor(config: &Config) -> Arc<MockExecutor> {
    Arc::new(MockExecutor {
        files: Mutex::new(
            sysctl_expectations(config)
                .into_iter()
                .map(|(_, path, expected)| (path, expected))
                .collect(),
        ),
        nft: expected_nft_json(config, None).unwrap(),
        rules: json!([{"priority":100,"fwmark":config.routing.fwmark,"table":config.routing.table}]),
        routes: json!([{"type":"local","dst":"default","dev":"lo"}]),
        interfaces: Mutex::new(mock_interfaces(config)),
        mutations: Mutex::new(vec![]),
        writes: Mutex::new(0),
    })
}
fn multi_lan_config(path: std::path::PathBuf) -> Config {
    let mut config = Config::parse(include_str!("../../../../config.example.yaml")).unwrap();
    config.storage.path = path;
    config.lans.push(LanNetwork {
        name: "office".into(),
        interface: "ens20".into(),
        address: "10.89.0.1/24".parse().unwrap(),
        internal_routes: Vec::new(),
        return_gateway: None,
        return_networks: Vec::new(),
        dhcp: Some(DhcpConfig {
            range: [
                "10.89.0.100".parse().unwrap(),
                "10.89.0.200".parse().unwrap(),
            ],
            lease: Duration::from_secs(3600),
            static_leases: vec![],
        }),
    });
    config.validate().unwrap();
    config
}
async fn own_lan_resources(host: &HostManager, lan: &LanNetwork) {
    host.ownership()
        .claim(&lan_address_resource(&lan.interface, lan.address), false)
        .await
        .unwrap();
    host.ownership()
        .claim(&lan_link_resource(&lan.interface), false)
        .await
        .unwrap();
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
        interfaces: Mutex::new(mock_interfaces(&config)),
        mutations: Mutex::new(vec![]),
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
#[test]
fn multi_lan_nft_observation_includes_all_devices_and_input_protections() {
    let mut config = multi_lan_config("unused.db".into());
    config.api = Some(crate::config::ApiConfig {
        listen: Some("192.168.50.5:9090".parse().unwrap()),
        ..Default::default()
    });
    let expected = expected_nft_json(&config, Some("127.0.0.1:9091".parse().unwrap())).unwrap();
    let items = expected["nftables"].as_array().unwrap();
    let flowtable = &items
        .iter()
        .find(|item| item.get("flowtable").is_some())
        .unwrap()["flowtable"];
    assert_eq!(flowtable["dev"], json!(["ens18", "ens19", "ens20"]));
    let forward = items
        .iter()
        .find(|item| item["chain"]["name"] == "forward")
        .unwrap();
    assert_eq!(forward["chain"]["policy"], "accept");
    let protections = items.iter().filter(|item| item["rule"]["chain"] == "management_input")
        .map(|item| {
            let expr = item["rule"]["expr"].as_array().unwrap();
            assert_eq!(expr[0]["match"]["left"], json!({"meta":{"key":"iifname"}}));
            assert_eq!(expr[2]["match"], json!({"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}));
            assert_eq!(expr.last().unwrap(), &json!({"drop":null}));
            (expr[0]["match"]["right"].as_str().unwrap().to_owned(), expr[3]["match"]["right"].as_u64().unwrap())
        }).collect::<Vec<_>>();
    assert_eq!(
        protections,
        vec![
            ("ens19".into(), 9091),
            ("ens19".into(), 9090),
            ("ens20".into(), 9091),
            ("ens20".into(), 9090)
        ]
    );
    assert_eq!(
        items
            .iter()
            .filter(|item| item["rule"]["chain"] == "postrouting")
            .count(),
        1
    );
    config.api.as_mut().unwrap().allow_lan = true;
    config.api.as_mut().unwrap().listen = Some("10.89.0.1:9090".parse().unwrap());
    let allowed = expected_nft_json(&config, None).unwrap();
    assert!(
        allowed["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["chain"]["name"] != "management_input"
                && item["rule"]["chain"] != "management_input")
    );
}
#[tokio::test]
async fn second_lan_address_and_link_drift_are_observed_and_owned_repairs_verify() {
    let dir = tempfile::tempdir().unwrap();
    let config = multi_lan_config(dir.path().join("store.db"));
    let executor = synchronized_executor(&config);
    let host = HostManager::with_executor(&config, None, executor.clone())
        .await
        .unwrap();
    let second = &config.lans[1];
    own_lan_resources(&host, second).await;
    let initial = host.snapshot(7).await;
    assert_eq!(initial.in_sync, Some(true));
    assert_eq!(initial.sysctl.len(), 4);
    assert!(
        initial
            .sysctl
            .iter()
            .any(|item| item.key == "net.ipv4.conf.ens20.rp_filter")
    );
    let first_before = executor.interfaces.lock().unwrap()[&config.lans[0].interface].clone();
    executor.interfaces.lock().unwrap().insert(
        second.interface.clone(),
        interface_observation(&second.interface, &[], false),
    );
    let drift = host.snapshot(7).await;
    assert_eq!(drift.in_sync, Some(false));
    assert_eq!(drift.lan_interfaces[0]["in_sync"], true);
    assert_eq!(drift.lan_interfaces[1]["address_present"], false);
    assert_eq!(drift.lan_interfaces[1]["link_up"], false);
    assert_eq!(drift.lan_interfaces[1]["address_owned"], true);
    assert_eq!(drift.lan_interfaces[1]["link_owned"], true);
    let plan = host.plan(7, true).await;
    assert_eq!(plan.planned.len(), 2);
    assert_eq!(
        serde_json::to_value(&plan.planned).unwrap(),
        json!([
            {"kind":"lan_address","interface":"ens20","address":"10.89.0.1/24"},
            {"kind":"lan_link_up","interface":"ens20"}
        ])
    );
    assert!(executor.mutations.lock().unwrap().is_empty());
    assert_eq!(*executor.writes.lock().unwrap(), 0);
    for action in &plan.planned {
        assert_eq!(host.apply_action(action).await.unwrap()["verified"], true);
    }
    assert_eq!(
        *executor.mutations.lock().unwrap(),
        vec![
            ["-4", "address", "add", "10.89.0.1/24", "dev", "ens20"]
                .map(str::to_owned)
                .to_vec(),
            ["link", "set", "dev", "ens20", "up"]
                .map(str::to_owned)
                .to_vec()
        ]
    );
    assert_eq!(
        executor.interfaces.lock().unwrap()[&config.lans[0].interface],
        first_before
    );
    assert_eq!(host.snapshot(7).await.in_sync, Some(true));
    assert!(host.plan(7, true).await.planned.is_empty());
    // A stale duplicate address action verifies the current address without adding it twice.
    host.apply_action(&plan.planned[0]).await.unwrap();
    assert_eq!(executor.mutations.lock().unwrap().len(), 2);
}
#[tokio::test]
async fn second_lan_repairs_require_host_ownership_and_current_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let config = multi_lan_config(dir.path().join("store.db"));
    let executor = synchronized_executor(&config);
    let second = &config.lans[1];
    executor.interfaces.lock().unwrap().insert(
        second.interface.clone(),
        interface_observation(&second.interface, &[], false),
    );
    let host = HostManager::with_executor(&config, None, executor.clone())
        .await
        .unwrap();
    let address = HostAction::LanAddress {
        interface: second.interface.clone(),
        address: second.address.to_string(),
    };
    let link = HostAction::LanLinkUp {
        interface: second.interface.clone(),
    };
    let snapshot = host.snapshot(1).await;
    assert_eq!(snapshot.lan_interfaces[1]["address_owned"], false);
    assert_eq!(snapshot.lan_interfaces[1]["link_owned"], false);
    assert!(host.plan(1, true).await.planned.is_empty());
    assert!(
        host.apply_action(&address)
            .await
            .unwrap_err()
            .to_string()
            .contains("not owned")
    );
    assert!(
        host.apply_action(&link)
            .await
            .unwrap_err()
            .to_string()
            .contains("not owned")
    );
    let foreign = HostOwnership::open_with_id(&config.storage.path, "another-host".into())
        .await
        .unwrap();
    foreign
        .claim(
            &lan_address_resource(&second.interface, second.address),
            false,
        )
        .await
        .unwrap();
    foreign
        .claim(&lan_link_resource(&second.interface), false)
        .await
        .unwrap();
    assert!(host.apply_action(&address).await.is_err());
    assert!(host.apply_action(&link).await.is_err());
    assert!(
        host.apply_action(&HostAction::LanAddress {
            interface: second.interface.clone(),
            address: "10.89.0.99/24".into()
        })
        .await
        .unwrap_err()
        .to_string()
        .contains("current expected state")
    );
    assert!(
        host.apply_action(&HostAction::LanLinkUp {
            interface: config.wan.interface.clone()
        })
        .await
        .unwrap_err()
        .to_string()
        .contains("current expected state")
    );
    assert!(executor.mutations.lock().unwrap().is_empty());
}
#[tokio::test]
async fn wan_overlap_blocks_second_lan_planning_and_stale_repair_actions() {
    let dir = tempfile::tempdir().unwrap();
    let config = multi_lan_config(dir.path().join("store.db"));
    let executor = synchronized_executor(&config);
    let second = &config.lans[1];
    let host = HostManager::with_executor(&config, None, executor.clone())
        .await
        .unwrap();
    own_lan_resources(&host, second).await;
    executor.interfaces.lock().unwrap().insert(
        second.interface.clone(),
        interface_observation(&second.interface, &[], false),
    );
    let plan = host.plan(9, true).await;
    assert_eq!(plan.planned.len(), 2);
    executor.interfaces.lock().unwrap().insert(
        config.wan.interface.clone(),
        interface_observation(&config.wan.interface, &["10.89.0.254/24"], true),
    );
    let snapshot = host.snapshot(9).await;
    assert_eq!(snapshot.lan_interfaces[0]["wan_overlap"], false);
    assert_eq!(snapshot.lan_interfaces[1]["wan_overlap"], true);
    assert_eq!(snapshot.in_sync, Some(false));
    assert!(host.plan(9, true).await.planned.is_empty());
    for action in &plan.planned {
        assert!(
            host.apply_action(action)
                .await
                .unwrap_err()
                .to_string()
                .contains("overlaps")
        );
    }
    assert!(executor.mutations.lock().unwrap().is_empty());
    assert_eq!(*executor.writes.lock().unwrap(), 0);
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

#[tokio::test]
async fn return_routes_report_drift_using_iproute_json() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = multi_lan_config(dir.path().join("store.db"));
    config.lans[0].return_gateway = Some("10.88.0.2".parse().unwrap());
    config.lans[0].return_networks = vec!["192.168.0.0/16".parse().unwrap()];
    config.validate().unwrap();
    let mut executor = synchronized_executor(&config);
    let fixture = Arc::get_mut(&mut executor).unwrap();
    fixture.rules = json!([
        {"priority":100,"fwmark":config.routing.fwmark,"table":config.routing.table},
        {"priority":102,"dst":"192.168.0.0","dstlen":16,"table":254,"suppress_prefixlen":15},
        {"priority":103,"dst":"192.168.0.0","dstlen":16,"table":20100},
        {"priority":104,"dst":"192.168.0.0","dstlen":16,"action":"7"}
    ]);
    fixture.routes = json!({"100":[{"type":"local","dst":"default","dev":"lo"}],
        "20100":[{"dst":"192.168.0.0/16","gateway":"10.88.0.2","dev":config.lans[0].interface}]
    });
    let host = HostManager::with_executor(&config, None, executor.clone())
        .await
        .unwrap();
    let snapshot = host.snapshot(42).await;
    assert_eq!(snapshot.policy_routing["return_routes"][0]["in_sync"], true);
    assert_eq!(snapshot.policy_routing["in_sync"], true);
    drop(host);
    let fixture = Arc::get_mut(&mut executor).unwrap();
    fixture.routes["20100"] = json!([]);
    let host = HostManager::with_executor(&config, None, executor)
        .await
        .unwrap();
    let snapshot = host.snapshot(42).await;
    assert_eq!(
        snapshot.policy_routing["return_routes"][0]["routes_present"],
        false
    );
    assert_eq!(snapshot.policy_routing["in_sync"], false);
}
