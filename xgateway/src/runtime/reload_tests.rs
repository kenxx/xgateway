use super::*;
use crate::config::{GroupConfig, GroupKind};
use tokio::sync::oneshot;

fn snapshot(config: Config) -> Arc<Snapshot> {
    let registry = GroupRegistry::from_names(&group_names(&config), Instant::now()).unwrap();
    let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes).unwrap());
    let rules =
        Arc::new(Rules::compile(&config.rules, &registry.target_map(), &BTreeMap::new()).unwrap());
    Arc::new(Snapshot {
        config,
        rules,
        providers: Arc::new(BTreeMap::new()),
        groups,
        registry,
        retired: BTreeMap::new(),
        generation: 1,
    })
}
fn config() -> Config {
    Config::parse(include_str!("../../../config.example.yaml")).unwrap()
}

#[test]
fn dhcp_egress_pins_a_node_and_redirects_only_gateway_dns() {
    let previous = config();
    let mut bound = previous.clone();
    let dhcp = bound.lans[0].dhcp.as_mut().unwrap();
    dhcp.static_leases[0].egress = Some(crate::config::DhcpEgress {
        node: "hk1".into(),
        dns: "1.1.1.1".parse().unwrap(),
    });
    bound.validate().unwrap();
    assert!(reload_compatible(&previous, &bound).is_err());
    bound.dns.listen_port = 1053;
    let current = snapshot(bound.clone());
    let target = current
        .registry
        .active_target(crate::config::DHCP_EGRESS_LISTENER)
        .unwrap();
    assert!(
        Rules::compile(
            &[format!("MATCH,{}", crate::config::DHCP_EGRESS_LISTENER)],
            &current.registry.target_map(),
            &BTreeMap::new()
        )
        .is_err()
    );
    let live = selector(current.clone());
    let groups = current.groups.clone();
    let mut flow = xgateway_common::FlowEntry::new(target, u16::MAX, 1, 10);
    flow.cookie = 8;
    for (destination, expected) in [
        ("10.88.0.1:53", Some("1.1.1.1:53".parse().unwrap())),
        ("10.88.0.1:1053", Some("1.1.1.1:53".parse().unwrap())),
        ("9.9.9.9:53", None),
        ("9.9.9.9:443", None),
    ] {
        let selected = live
            .select_dhcp_egress(
                groups.clone(),
                flow,
                "10.88.0.10:49152".parse().unwrap(),
                destination.parse().unwrap(),
            )
            .unwrap();
        assert_eq!(selected.node.name(), "hk1");
        assert_eq!(selected.upstream_destination, expected);
        assert_eq!(selected.attribution.expected_flow_cookie, Some(8));
        assert_eq!(selected.attribution.rule_index, None);
    }
    assert!(
        live.select_dhcp_egress(
            groups,
            flow,
            "10.88.0.11:49152".parse().unwrap(),
            "9.9.9.9:443".parse().unwrap()
        )
        .is_err()
    );

    let dhcp = bound.lans[0].dhcp.as_mut().unwrap();
    dhcp.static_leases[0].egress.as_mut().unwrap().node = "DIRECT".into();
    assert!(bound.validate().is_err());
}
fn multi_lan_config() -> Config {
    let mut config = config();
    let mut office = config.lans[0].clone();
    office.name = "office".into();
    office.interface = "ens20".into();
    office.address = "10.89.0.1/24".parse().unwrap();
    office.dhcp.as_mut().unwrap().range = [
        "10.89.0.100".parse().unwrap(),
        "10.89.0.250".parse().unwrap(),
    ];
    office.dhcp.as_mut().unwrap().static_leases.clear();
    config.lans.push(office);
    config.validate().unwrap();
    config
}

#[test]
fn multi_lan_bpf_configuration_and_topology_are_scoped_by_name() {
    let config = multi_lan_config();
    let current = snapshot(config.clone());
    let configs = bpf_configs(&current);
    assert_eq!(configs.len(), 2);
    for (interface, wire) in &configs {
        let lan = config
            .lans
            .iter()
            .find(|lan| lan.interface == *interface)
            .unwrap();
        assert_eq!(wire.lan_addr.to_ne_bytes(), lan.address.addr().octets());
        assert_eq!(wire.dns_port, config.dns.listen_port);
        assert_eq!(wire.fwmark, config.routing.fwmark);
        assert_eq!(wire.generation, current.generation);
    }
    let prefixes = lan_prefixes(&config);
    assert_eq!(prefixes.len(), 2);
    assert_eq!(prefixes[0].address.to_ne_bytes(), [10, 88, 0, 0]);
    assert_eq!(prefixes[1].address.to_ne_bytes(), [10, 89, 0, 0]);
    assert!(prefixes.iter().all(|prefix| prefix.prefix_len == 24));
    let mut reordered = config.clone();
    reordered.lans.reverse();
    assert!(reload_compatible(&config, &reordered).is_ok());
    reordered.lans[0].dhcp.as_mut().unwrap().lease = Duration::from_secs(3600);
    assert!(reload_compatible(&config, &reordered).is_ok());
    reordered.lans[0].name = "renamed".into();
    assert!(reload_compatible(&config, &reordered).is_err());
}

#[tokio::test]
async fn multi_lan_dhcp_rejection_abandons_a_prepared_peer() {
    let desired = multi_lan_config();
    let (default_tx, mut default_rx) = tokio::sync::mpsc::channel(1);
    let (office_tx, mut office_rx) = tokio::sync::mpsc::channel(1);
    let senders = BTreeMap::from([("default".into(), default_tx), ("office".into(), office_tx)]);
    let task = tokio::spawn(async move { prepare_dhcp(&senders, &desired).await });
    let prepared = default_rx.recv().await.unwrap();
    let rejected = office_rx.recv().await.unwrap();
    let mut activation = prepared.activation;
    prepared.result.send(Ok(())).unwrap();
    assert!(!*activation.borrow());
    rejected
        .result
        .send(Err(anyhow!("injected rejection on office LAN")))
        .unwrap();
    let error = task.await.unwrap().unwrap_err();
    assert!(format!("{error:#}").contains("injected rejection on office LAN"));
    assert!(activation.wait_for(|activate| *activate).await.is_err());
}

#[tokio::test]
async fn multi_lan_dhcp_activation_reaches_all_prepared_actors() {
    let desired = multi_lan_config();
    let (default_tx, mut default_rx) = tokio::sync::mpsc::channel(1);
    let (office_tx, mut office_rx) = tokio::sync::mpsc::channel(1);
    let senders = BTreeMap::from([("default".into(), default_tx), ("office".into(), office_tx)]);
    let task = tokio::spawn(async move { prepare_dhcp(&senders, &desired).await });
    let first = default_rx.recv().await.unwrap();
    let second = office_rx.recv().await.unwrap();
    let mut first_activation = first.activation;
    let mut second_activation = second.activation;
    first.result.send(Ok(())).unwrap();
    assert!(!task.is_finished());
    second.result.send(Ok(())).unwrap();
    let activation = task.await.unwrap().unwrap();
    assert!(!*first_activation.borrow());
    assert!(!*second_activation.borrow());
    activation.send_replace(true);
    drop(activation);
    assert!(
        first_activation
            .wait_for(|activate| *activate)
            .await
            .is_ok()
    );
    assert!(
        second_activation
            .wait_for(|activate| *activate)
            .await
            .is_ok()
    );
}
fn selector(snapshot: Arc<Snapshot>) -> Arc<Selector> {
    Arc::new(Selector {
        snapshot: ArcSwap::from(snapshot),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(Weak::new()),
        sessions: crate::proxy::SessionRegistry::new(crate::api::candidates::opaque_id("inst")),
        flow_control: Arc::new(KernelFlowControl::default()),
        history: Mutex::new(BTreeMap::new()),
    })
}

#[test]
fn staging_serves_new_groups_before_publication_and_clears_on_rollback() {
    let live = snapshot(config());
    let selector = selector(live.clone());
    let mut next_config = live.config.clone();
    next_config.groups.push(GroupConfig {
        name: "added".into(),
        kind: GroupKind::Select {
            members: vec!["jp1".into()],
            default: "jp1".into(),
        },
    });
    let next = snapshot(next_config);
    let client = "10.88.0.100:5555".parse().unwrap();
    let destination = "1.1.1.1:53".parse().unwrap();
    assert!(selector.select("added", client, destination).is_err());
    selector.staging.store(Some(next.clone()));
    let guard = StagingGuard(selector.clone());
    assert_eq!(
        selector
            .select("added", client, destination)
            .unwrap()
            .node
            .name(),
        "jp1"
    );
    assert!(Arc::ptr_eq(&selector.snapshot.load_full(), &live));
    drop(guard);
    assert!(selector.select("added", client, destination).is_err());
    selector.staging.store(Some(next.clone()));
    let guard = StagingGuard(selector.clone());
    selector.snapshot.store(next);
    drop(guard);
    assert_eq!(
        selector
            .select("added", client, destination)
            .unwrap()
            .node
            .name(),
        "jp1"
    );
    assert!(selector.staging.load_full().is_none());
}

#[test]
fn hostname_selector_uses_domain_hash_and_preserves_ipv4_scope() {
    let live = snapshot(config());
    let selector = selector(live.clone());
    let client = "10.88.0.101:1000".parse::<SocketAddr>().unwrap();
    let mut chosen = BTreeSet::new();
    for number in 0..64 {
        let domain = format!("site-{number}.example");
        let expected = live
            .groups
            .select_node(
                "lb",
                Ipv4Addr::new(10, 88, 0, 101),
                Ipv4Addr::UNSPECIFIED,
                Some(&domain),
            )
            .unwrap();
        let actual = selector
            .select_hostname("lb", client, &domain, 443)
            .unwrap();
        assert_eq!(actual.node.name(), expected.name);
        chosen.insert(actual.node.name().to_owned());
    }
    assert_eq!(chosen.len(), 2);
    assert!(
        selector
            .select_hostname("lb", "[::1]:1000".parse().unwrap(), "site.example", 443)
            .is_err()
    );
}

#[test]
fn partial_map_transaction_restores_old_data_and_failed_restore_is_fatal() {
    let maps = std::cell::RefCell::new(BTreeMap::from([("CIDR", 0), ("DNS_IP", 0), ("CONFIG", 1)]));
    let failed = transactional_write(
        || {
            maps.borrow_mut().insert("CIDR", 2);
            maps.borrow_mut().insert("DNS_IP", 2);
            bail!("injected CONFIG failure")
        },
        || {
            *maps.borrow_mut() = BTreeMap::from([("CIDR", 0), ("DNS_IP", 0), ("CONFIG", 1)]);
            Ok(())
        },
    )
    .unwrap_err();
    assert!(!failed.is::<FatalReloadError>());
    assert_eq!(
        *maps.borrow(),
        BTreeMap::from([("CIDR", 0), ("DNS_IP", 0), ("CONFIG", 1)])
    );
    let failed = transactional_write(
        || bail!("injected DNS failure"),
        || bail!("injected restoration failure"),
    )
    .unwrap_err();
    assert!(failed.is::<FatalReloadError>());
}

#[tokio::test]
async fn prepared_rules_do_not_publish_until_commit_and_invalid_rules_preserve_live() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("config.yaml");
    let original = include_str!("../../../config.example.yaml");
    let live = snapshot(config());
    let selector = selector(live.clone());
    tokio::fs::write(&path, original.replace("MATCH,proxy", "MATCH,DIRECT"))
        .await
        .unwrap();
    let prepared = prepare_reload(&path, selector.clone()).await.unwrap();
    assert_eq!(prepared.next.generation, 2);
    assert_eq!(prepared.next.rules.default_decision().target, 0);
    assert!(prepared.servers.is_empty());
    assert!(Arc::ptr_eq(&live, &selector.snapshot.load_full()));
    assert!(selector.staging.load_full().is_none());
    tokio::fs::write(
        &path,
        original.replace("MATCH,proxy", "MATCH,unknown-group"),
    )
    .await
    .unwrap();
    assert!(prepare_reload(&path, selector.clone()).await.is_err());
    assert!(Arc::ptr_eq(&live, &selector.snapshot.load_full()));
}

#[test]
fn maintenance_registry_release_invalidates_preparation_without_generation_change() {
    let initial = snapshot(config());
    let mut draining = initial
        .registry
        .prepare(&["auto".into(), "lb".into()], Instant::now())
        .unwrap();
    let captured = Arc::new(Snapshot {
        config: initial.config.clone(),
        rules: initial.rules.clone(),
        providers: initial.providers.clone(),
        groups: initial.groups.clone(),
        registry: draining.clone(),
        retired: BTreeMap::from([("proxy".into(), initial.groups.clone())]),
        generation: 1,
    });
    let selector = selector(captured.clone());
    assert!(candidate_is_current(&captured, &selector));
    let released =
        draining.release_drained(&BTreeSet::new(), Instant::now(), Duration::from_secs(86400));
    assert_eq!(released.len(), 1);
    selector.snapshot.store(Arc::new(Snapshot {
        config: captured.config.clone(),
        rules: captured.rules.clone(),
        providers: captured.providers.clone(),
        groups: captured.groups.clone(),
        registry: draining,
        retired: BTreeMap::new(),
        generation: 1,
    }));
    assert_eq!(
        selector.snapshot.load_full().generation,
        captured.generation
    );
    assert!(!candidate_is_current(&captured, &selector));
}

#[tokio::test]
async fn dhcp_update_waits_for_acknowledgment_and_propagates_rejection() {
    let (tx, mut commands) = tokio::sync::mpsc::channel(4);
    let mut desired = config();
    desired.lans[0].dhcp.as_mut().unwrap().lease = Duration::from_secs(3600);
    let actor = tokio::spawn(async move {
        let command: DhcpUpdate = commands.recv().await.unwrap();
        assert_eq!(command.config.lease, Duration::from_secs(3600));
        command
            .result
            .send(Err(anyhow!("injected lease ownership rejection")))
            .unwrap();
    });
    let senders = BTreeMap::from([(desired.lans[0].name.clone(), tx)]);
    let error = prepare_dhcp(&senders, &desired).await.unwrap_err();
    assert!(format!("{error:#}").contains("ownership rejection"));
    actor.await.unwrap();
    let (tx, mut commands) = tokio::sync::mpsc::channel(4);
    let desired = config();
    let senders = BTreeMap::from([(desired.lans[0].name.clone(), tx)]);
    let task = tokio::spawn(async move { prepare_dhcp(&senders, &desired).await });
    let command: DhcpUpdate = commands.recv().await.unwrap();
    assert!(!task.is_finished());
    command.result.send(Ok(())).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn dhcp_actor_disappearance_rejects_reload_instead_of_publishing() {
    let (tx, receiver) = tokio::sync::mpsc::channel::<DhcpUpdate>(4);
    drop(receiver);
    let desired = config();
    let senders = BTreeMap::from([(desired.lans[0].name.clone(), tx)]);
    assert!(prepare_dhcp(&senders, &desired).await.is_err());
    let (tx, mut receiver) = tokio::sync::mpsc::channel::<DhcpUpdate>(4);
    let task = tokio::spawn(async move {
        let command = receiver.recv().await.unwrap();
        drop(command.result);
    });
    let desired = config();
    let senders = BTreeMap::from([(desired.lans[0].name.clone(), tx)]);
    let error = prepare_dhcp(&senders, &desired).await.unwrap_err();
    assert!(format!("{error:#}").contains("acknowledging"));
    task.await.unwrap();
}
struct Dropped(Option<oneshot::Sender<()>>);
impl Drop for Dropped {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

#[tokio::test]
async fn listener_drop_aborts_tasks_instead_of_detaching_them() {
    let (started_tx, started_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let (shutdown, _) = watch::channel(false);
    let task = tokio::spawn(async move {
        let _dropped = Dropped(Some(dropped_tx));
        let _ = started_tx.send(());
        std::future::pending::<Result<()>>().await
    });
    let listener = Listener { shutdown, task };
    started_rx.await.unwrap();
    drop(listener);
    tokio::time::timeout(Duration::from_secs(1), dropped_rx)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn shutdown_remains_responsive_during_pending_preparation() {
    let (started_tx, started_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _dropped = Dropped(Some(dropped_tx));
        let _ = started_tx.send(());
        std::future::pending::<Result<PreparedReload>>().await
    });
    let mut preparation = Some(AbortTask::new(task));
    started_rx.await.unwrap();
    stop_tx.send(()).unwrap();
    tokio::select! {
        _=&mut stop_rx=>{drop(preparation.take());},
        _=next_preparation(&mut preparation)=>panic!("preparation unexpectedly completed"),
    }
    tokio::time::timeout(Duration::from_secs(1), dropped_rx)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn configuration_memory_policy_changes_require_restart() {
    let before = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
    let mut after = before.clone();
    after.runtime.config_memory_limit_mib *= 2;
    assert!(management::restart_fields(&before, &after).contains(&"runtime".into()));
}

#[test]
fn return_gateway_policy_changes_require_restart() {
    let before = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
    let mut after = before.clone();
    after.lans[0].return_gateway = Some("10.88.0.2".parse().unwrap());
    assert!(management::restart_fields(&before, &after).contains(&"lans.return-gateway".into()));
    let before = after.clone();
    after.lans[0].return_networks = vec!["192.168.0.0/16".parse().unwrap()];
    assert!(management::restart_fields(&before, &after).contains(&"lans.return-gateway".into()));
}
