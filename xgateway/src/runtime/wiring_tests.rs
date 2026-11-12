use super::*;
use crate::api::candidates::FileInput;
use crate::config::{GroupKind, LbStrategy};

fn fixture(directory: &Path, extra: &str) -> (PathBuf, Config) {
    let path = directory.join("config.yaml");
    let mut base = include_str!("../../../config.example.yaml").to_owned();
    let target = directory.join("state.db").to_string_lossy().into_owned();
    if base.contains("storage:\n") {
        base = base.replace("/var/lib/xgateway/xgateway.db", &target);
    } else {
        base.push_str(&format!("\nstorage:\n  path: {target}\n"));
    }
    let extra = extra.replace(
        "token-file: token",
        &format!("token-file: {}", directory.join("token").display()),
    );
    let yaml = format!("{base}\n{extra}");
    std::fs::write(&path, &yaml).unwrap();
    (path, Config::parse(&yaml).unwrap())
}
fn selector_for(config: Config, generation: u32) -> Arc<Selector> {
    let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes).unwrap());
    selector_with_groups(config, generation, groups)
}
fn selector_with_groups(
    config: Config,
    generation: u32,
    groups: Arc<GroupManager>,
) -> Arc<Selector> {
    let registry = GroupRegistry::from_names(&group_names(&config), Instant::now()).unwrap();
    let rules =
        Arc::new(Rules::compile(&config.rules, &registry.target_map(), &BTreeMap::new()).unwrap());
    let snapshot = Arc::new(Snapshot {
        config,
        rules,
        groups,
        registry,
        providers: Arc::new(BTreeMap::new()),
        retired: BTreeMap::new(),
        generation,
    });
    Arc::new(Selector {
        snapshot: ArcSwap::from(snapshot.clone()),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(Weak::new()),
        sessions: crate::proxy::SessionRegistry::new("inst_wiring"),
        flow_control: Arc::new(KernelFlowControl::default()),
        history: Mutex::new(BTreeMap::from([(generation, snapshot.historical())])),
    })
}
async fn freeze(path: &Path) -> Inputs {
    let root = FileInput::read(path).unwrap();
    let config = Config::parse(std::str::from_utf8(&root.bytes).unwrap()).unwrap();
    candidates::prepare(
        Source::Frozen {
            config: Box::new(config),
            root,
            verify_root: true,
        },
        path,
        &path.parent().unwrap().join("providers"),
        Arc::new(crate::providers::DirectDownloader::default()),
        Fetch::Validate,
        &[7; 32],
    )
    .await
    .unwrap()
}
async fn config_intent(control: &ControlStore, inputs: &Inputs) -> CommitIntent {
    let current = control.metadata().await.unwrap().config_generation;
    let generation = control.reserve_generation(current).await.unwrap();
    let path = inputs
        .stage(
            &state_dir(&inputs.config).join("control-staging"),
            "op_recover",
        )
        .unwrap();
    let record = staged_record(
        inputs,
        path.clone(),
        generation,
        GroupRegistry::from_names(&group_names(&inputs.config), Instant::now())
            .unwrap()
            .target_map(),
    )
    .unwrap();
    control.prepare_intent(NewIntent {domain:"config".into(),kind:"config".into(),action:"reloaded".into(),operation_id:None,
        expected_generation:current,target_generation:Some(generation),advance_revision:true,actor:"test".into(),credential_revision:None,request_id:None,
        target:Value::Null,before:Value::Null,after:json!({"staging_path":path,"manifest_sha256":record.manifest_sha256,"candidate_digest":inputs.digest}),event_type:Some("config.reloaded".into()),now:api::now()}).await.unwrap()
}

#[tokio::test]
async fn frozen_recovery_restores_config_provider_and_token_bytes_without_reading_sources() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("local.rules"),
        "payload: [example.org]\n",
    )
    .unwrap();
    std::fs::write(
        directory.path().join("token"),
        "old-secret-with-at-least-sixteen-bytes\n",
    )
    .unwrap();
    std::fs::set_permissions(
        directory.path().join("token"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let (path, config) = fixture(
        directory.path(),
        "rule-providers:\n  local:\n    type: clash\n    behavior: domain\n    path: local.rules\napi:\n  tokens:\n    - name: admin\n      role: admin\n      token-file: token\n",
    );
    let inputs = freeze(&path).await;
    let control = ControlStore::open(Store::open(&config.storage.path).await.unwrap())
        .await
        .unwrap();
    let intent = config_intent(&control, &inputs).await;
    std::fs::write(&path, "now invalid YAML: [\n").unwrap();
    std::fs::remove_file(directory.path().join("local.rules")).unwrap();
    std::fs::write(
        directory.path().join("token"),
        "completely-different-new-secret\n",
    )
    .unwrap();
    let restored = restore_staged(&intent, &path, directory.path()).unwrap();
    assert_eq!(restored.root.bytes, inputs.root.bytes);
    assert_eq!(
        restored.provider_bytes["local"],
        inputs.provider_bytes["local"]
    );
    assert_eq!(
        input_fingerprint(&restored).unwrap(),
        input_fingerprint(&inputs).unwrap()
    );
    assert!(
        candidates::token_set(&restored)
            .unwrap()
            .authenticate_header("Bearer old-secret-with-at-least-sixteen-bytes")
            .is_some()
    );
    assert!(
        candidates::token_set(&restored)
            .unwrap()
            .authenticate_header("Bearer completely-different-new-secret")
            .is_none()
    );
    assert!(!restored.verify_root);
}

#[tokio::test]
async fn recovery_detects_corruption_and_directory_escape_before_publication() {
    let directory = tempfile::tempdir().unwrap();
    let (path, config) = fixture(directory.path(), "");
    let inputs = freeze(&path).await;
    let control = ControlStore::open(Store::open(&config.storage.path).await.unwrap())
        .await
        .unwrap();
    let mut intent = config_intent(&control, &inputs).await;
    let staging = PathBuf::from(intent.after["staging_path"].as_str().unwrap());
    assert!(restore_staged(&intent, &path, directory.path()).is_ok());
    std::fs::write(staging.join("input-0"), "tampered").unwrap();
    assert!(restore_staged(&intent, &path, directory.path()).is_err());
    intent.after["staging_path"] = json!(directory.path());
    assert!(restore_staged(&intent, &path, directory.path()).is_err());
}

#[tokio::test]
async fn startup_selects_pending_frozen_candidate_and_preserves_target_generation() {
    let directory = tempfile::tempdir().unwrap();
    let (path, config) = fixture(directory.path(), "");
    let inputs = freeze(&path).await;
    let store = Store::open(&config.storage.path).await.unwrap();
    let control = ControlStore::open(store.clone()).await.unwrap();
    store
        .set_selection("proxy", "hk1", api::now())
        .await
        .unwrap();
    let intent = config_intent(&control, &inputs).await;
    let before = control.selection("proxy").await.unwrap();
    let revision = control.metadata().await.unwrap().control_revision;
    let mut changed = std::fs::read_to_string(&path).unwrap();
    changed = changed
        .replace("MATCH,proxy", "MATCH,DIRECT")
        .replace("hk1", "hk2");
    std::fs::write(&path, &changed).unwrap();
    let disk = Config::parse(&changed).unwrap();
    let groups = Arc::new(
        GroupManager::with_store(&disk.groups, &disk.nodes, store.clone())
            .await
            .unwrap(),
    );
    assert_eq!(groups.selected_source("proxy"), "default");
    let selector = selector_with_groups(disk, 1, groups);
    let recovered = bootstrap_inputs(&path, &selector, &control, &[8; 32])
        .await
        .unwrap();
    assert!(recovered.recovered);
    assert_eq!(recovered.generation, intent.target_generation.unwrap());
    assert_eq!(recovered.inputs.root.bytes, inputs.root.bytes);
    assert!(recovered.recovering.is_some());
    let config = &recovered.inputs.config;
    let restored = GroupManager::with_store(&config.groups, &config.nodes, store.clone())
        .await
        .unwrap();
    assert_eq!(restored.selected_member("proxy").as_deref(), Some("hk1"));
    assert_eq!(restored.selected_source("proxy"), "api");
    assert_eq!(control.selection("proxy").await.unwrap(), before);
    assert_eq!(control.metadata().await.unwrap().control_revision, revision);
}

#[tokio::test]
async fn startup_provider_preparation_failure_preserves_stale_override_and_revision() {
    let directory = tempfile::tempdir().unwrap();
    let (path, config) = fixture(
        directory.path(),
        "rule-providers:\n  missing:\n    type: clash\n    behavior: domain\n    path: missing.rules\n",
    );
    let store = Store::open(&config.storage.path).await.unwrap();
    let control = ControlStore::open(store.clone()).await.unwrap();
    store
        .set_selection("proxy", "hk1", api::now())
        .await
        .unwrap();
    let before = control.selection("proxy").await.unwrap();
    let revision = control.metadata().await.unwrap().control_revision;
    let changed = std::fs::read_to_string(&path)
        .unwrap()
        .replace("hk1", "hk2");
    std::fs::write(&path, &changed).unwrap();
    let config = Config::parse(&changed).unwrap();
    let groups = Arc::new(
        GroupManager::with_store(&config.groups, &config.nodes, store.clone())
            .await
            .unwrap(),
    );
    let selector = selector_with_groups(config, 1, groups);
    assert!(
        bootstrap_inputs(&path, &selector, &control, &[8; 32])
            .await
            .is_err()
    );
    assert_eq!(control.selection("proxy").await.unwrap(), before);
    assert_eq!(control.metadata().await.unwrap().control_revision, revision);
}

#[tokio::test]
async fn startup_locator_recovers_invalid_yaml_only_when_a_verified_intent_exists() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let (path, config) = fixture(directory.path(), "");
    let inputs = freeze(&path).await;
    let control = ControlStore::open(Store::open(&config.storage.path).await.unwrap())
        .await
        .unwrap();
    let intent = config_intent(&control, &inputs).await;
    write_state_locator(&path, &config.storage.path).unwrap();
    std::fs::write(&path, "invalid yaml: [\n").unwrap();
    assert_eq!(
        load_startup_config(&path).await.unwrap().rules,
        config.rules
    );
    control
        .fail_intent(
            &intent.id,
            ApiError::new("interrupted", "test", 503),
            api::now(),
        )
        .await
        .unwrap();
    assert!(load_startup_config(&path).await.is_err());
}

#[tokio::test]
async fn corrupted_recovery_fails_intent_then_reserves_a_fresh_generation() {
    let directory = tempfile::tempdir().unwrap();
    let (path, config) = fixture(directory.path(), "");
    let inputs = freeze(&path).await;
    let control = ControlStore::open(Store::open(&config.storage.path).await.unwrap())
        .await
        .unwrap();
    let intent = config_intent(&control, &inputs).await;
    let staging = PathBuf::from(intent.after["staging_path"].as_str().unwrap());
    std::fs::write(staging.join("input-0"), "corrupt").unwrap();
    let bootstrap = bootstrap_inputs(&path, &selector_for(config, 1), &control, &[8; 32])
        .await
        .unwrap();
    assert!(!bootstrap.recovered);
    assert!(bootstrap.generation > intent.target_generation.unwrap());
    assert!(control.pending_intents().await.unwrap().is_empty());
}

#[tokio::test]
async fn same_effective_inputs_reuse_generation_across_restart() {
    let directory = tempfile::tempdir().unwrap();
    let (path, config) = fixture(directory.path(), "");
    let inputs = freeze(&path).await;
    let store = Store::open(&config.storage.path).await.unwrap();
    let control = ControlStore::open(store.clone()).await.unwrap();
    effective_record(&store).await.unwrap();
    let intent = config_intent(&control, &inputs).await;
    let generation = intent.target_generation.unwrap();
    let record = staged_record(
        &inputs,
        PathBuf::from(intent.after["staging_path"].as_str().unwrap()),
        generation,
        GroupRegistry::from_names(&group_names(&inputs.config), Instant::now())
            .unwrap()
            .target_map(),
    )
    .unwrap();
    control
        .publish_intent_with(&intent.id, json!({}), api::now(), move |tx| {
            write_effective_record(tx, &record)
        })
        .await
        .unwrap();
    let boot = bootstrap_inputs(
        &path,
        &selector_for(config.clone(), generation),
        &control,
        &[99; 32],
    )
    .await
    .unwrap();
    assert_eq!(boot.generation, generation);
    std::fs::write(
        &path,
        std::fs::read_to_string(&path)
            .unwrap()
            .replace("MATCH,proxy", "MATCH,DIRECT"),
    )
    .unwrap();
    let changed = bootstrap_inputs(
        &path,
        &selector_for(config, generation),
        &control,
        &[99; 32],
    )
    .await
    .unwrap();
    assert!(changed.generation > generation);
}

#[test]
fn preview_does_not_advance_live_round_robin_or_node_health() {
    let directory = tempfile::tempdir().unwrap();
    let (_, mut config) = fixture(directory.path(), "");
    for group in &mut config.groups {
        if let GroupKind::Lb { strategy, .. } = &mut group.kind {
            *strategy = LbStrategy::RoundRobin;
        }
    }
    let selector = selector_for(config, 1);
    let before = selector.snapshot.load_full().groups.node_health();
    let client = "10.88.0.100:4000".parse().unwrap();
    let destination = "1.1.1.1:443".parse().unwrap();
    let first = selector
        .select_preview("lb", client, destination)
        .unwrap()
        .node
        .name()
        .to_owned();
    for _ in 0..20 {
        assert_eq!(
            selector
                .select_preview("lb", client, destination)
                .unwrap()
                .node
                .name(),
            first
        );
    }
    assert_eq!(
        selector
            .select("lb", client, destination)
            .unwrap()
            .node
            .name(),
        first
    );
    assert_ne!(
        selector
            .select("lb", client, destination)
            .unwrap()
            .node
            .name(),
        first
    );
    let after = selector.snapshot.load_full().groups.node_health();
    for (name, value) in before {
        assert_eq!(after[&name].available, value.available);
        assert_eq!(
            after[&name].consecutive_failures,
            value.consecutive_failures
        );
    }
}

#[test]
fn missing_flow_evidence_remains_unattributed_and_cidr_values_have_explicit_generation() {
    let directory = tempfile::tempdir().unwrap();
    let (_, config) = fixture(directory.path(), "");
    let selector = selector_for(config, 13);
    let selected = selector
        .select_flow(
            "lb",
            "10.88.0.100:5000".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            crate::proxy::SessionProtocol::Tcp,
        )
        .unwrap();
    assert_eq!(selected.attribution.config_generation, None);
    assert_eq!(selected.attribution.rule_index, None);
    assert_eq!(selected.attribution.expected_flow_cookie, None);
    assert!(!selected.attribution.node_definition_id.is_empty());
    for (_, entry) in cidrs(&selector.snapshot.load_full().rules, 13) {
        assert_eq!(entry.generation, 13);
    }
}

#[test]
fn management_transport_changes_require_restart_and_concrete_endpoints_are_exact() {
    let directory = tempfile::tempdir().unwrap();
    let (_, mut config) = fixture(directory.path(), "");
    config.api = Some(crate::config::ApiConfig::default());
    let mut next = config.clone();
    next.api.as_mut().unwrap().metrics_auth = false;
    assert!(reload_compatible(&config, &next).is_err());
    next = config.clone();
    next.api
        .as_mut()
        .unwrap()
        .tokens
        .push(crate::config::ApiTokenConfig {
            name: "new".into(),
            role: crate::config::ApiRole::Read,
            token_file: "/tmp/new-token".into(),
        });
    assert!(reload_compatible(&config, &next).is_ok());
    config.api.as_mut().unwrap().listen = Some("127.0.0.1:9090".parse().unwrap());
    assert_eq!(
        local_management_endpoints(&config, Some("127.0.0.2:9091".parse().unwrap())).unwrap(),
        vec![
            (Ipv4Addr::new(127, 0, 0, 1), 9090),
            (Ipv4Addr::new(127, 0, 0, 2), 9091)
        ]
    );
}

#[tokio::test]
async fn config_check_does_not_publish_provider_cache() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("rules"), "payload: [example.net]\n").unwrap();
    let (path, _) = fixture(
        directory.path(),
        "rule-providers:\n  local:\n    type: clash\n    behavior: domain\n    path: rules\n",
    );
    check(&path).await.unwrap();
    assert!(!directory.path().join("providers").exists());
    assert!(!directory.path().join("state.db").exists());
}

#[tokio::test]
async fn unchanged_restart_preserves_sparse_group_target_identities() {
    let directory = tempfile::tempdir().unwrap();
    let (path, config) = fixture(directory.path(), "");
    let inputs = freeze(&path).await;
    let store = Store::open(&config.storage.path).await.unwrap();
    let control = ControlStore::open(store.clone()).await.unwrap();
    effective_record(&store).await.unwrap();
    let intent = config_intent(&control, &inputs).await;
    let generation = intent.target_generation.unwrap();
    let targets = BTreeMap::from([("auto".into(), 2), ("proxy".into(), 8), ("lb".into(), 14)]);
    let registry = GroupRegistry::from_targets(&targets).unwrap();
    assert_eq!(registry.target_map(), targets);
    let record = staged_record(
        &inputs,
        PathBuf::from(intent.after["staging_path"].as_str().unwrap()),
        generation,
        targets.clone(),
    )
    .unwrap();
    control
        .publish_intent_with(&intent.id, json!({}), api::now(), move |tx| {
            write_effective_record(tx, &record)
        })
        .await
        .unwrap();
    let boot = bootstrap_inputs(
        &path,
        &selector_for(config, generation),
        &control,
        &[42; 32],
    )
    .await
    .unwrap();
    assert_eq!(boot.generation, generation);
    assert_eq!(boot.group_targets, targets);
    assert_eq!(
        GroupRegistry::from_targets(&boot.group_targets)
            .unwrap()
            .target_map(),
        targets
    );
}

#[tokio::test]
async fn invalid_override_cleanup_and_revision_publish_in_one_transaction() {
    let directory = tempfile::tempdir().unwrap();
    let (_, config) = fixture(directory.path(), "");
    let store = Store::open(&config.storage.path).await.unwrap();
    let control = ControlStore::open(store.clone()).await.unwrap();
    store
        .replace_selections(
            HashMap::from([
                ("proxy".into(), "hk1".into()),
                ("removed".into(), "jp1".into()),
            ]),
            api::now(),
        )
        .await
        .unwrap();
    let invalid = invalid_overrides(&config, store.load_selections().await.unwrap());
    assert_eq!(invalid, vec!["removed"]);
    let intent = control
        .prepare_intent(NewIntent {
            domain: "config".into(),
            kind: "config".into(),
            action: "test".into(),
            operation_id: None,
            expected_generation: 1,
            target_generation: None,
            advance_revision: true,
            actor: "test".into(),
            credential_revision: None,
            request_id: None,
            target: Value::Null,
            before: Value::Null,
            after: json!({"invalidated_overrides":invalid}),
            event_type: None,
            now: api::now(),
        })
        .await
        .unwrap();
    assert!(
        store
            .load_selections()
            .await
            .unwrap()
            .contains_key("removed")
    );
    control
        .publish_intent_with(&intent.id, json!({}), api::now(), move |tx| {
            remove_invalid_overrides(tx, &invalid)
        })
        .await
        .unwrap();
    assert_eq!(
        store.load_selections().await.unwrap(),
        HashMap::from([("proxy".into(), "hk1".into())])
    );
    assert_eq!(
        control.selection("removed").await.unwrap().revision,
        intent.control_revision
    );
    assert_eq!(
        control.metadata().await.unwrap().control_revision,
        intent.control_revision
    );
}
