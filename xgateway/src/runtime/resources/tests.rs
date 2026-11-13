use super::*;
use crate::{
    config::Config, group::GroupManager, lifecycle::GroupRegistry, rules::Rules, store::Store,
};
use std::os::unix::fs::PermissionsExt;

fn snapshot(generation: u32) -> Arc<Snapshot> {
    let config = Config::parse(include_str!("../../../../config.example.yaml")).unwrap();
    let registry = GroupRegistry::from_names(
        &config
            .groups
            .iter()
            .map(|group| group.name.clone())
            .collect::<Vec<_>>(),
        Instant::now(),
    )
    .unwrap();
    let providers = Arc::new(BTreeMap::new());
    let rules =
        Arc::new(Rules::compile(&config.rules, &registry.target_map(), &providers).unwrap());
    let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes).unwrap());
    Arc::new(Snapshot {
        config,
        rules,
        providers,
        groups,
        registry,
        retired: BTreeMap::new(),
        generation,
    })
}
fn error_code(error: anyhow::Error) -> String {
    error.downcast_ref::<ApiError>().unwrap().code.clone()
}

#[test]
fn successful_commits_use_sliding_window_and_pending_reservations_share_it() {
    let resources = ResourceLimits::default();
    let now = Instant::now();
    for offset in 0..6 {
        resources
            .reserve_estimate(1, now + Duration::from_secs(offset))
            .unwrap()
            .committed(now + Duration::from_secs(offset));
    }
    assert_eq!(
        error_code(
            resources
                .reserve_estimate(1, now + Duration::from_secs(59))
                .err()
                .unwrap()
        ),
        "resource_limit"
    );
    let admission = resources
        .reserve_estimate(1, now + Duration::from_secs(60))
        .unwrap();
    assert!(
        resources
            .clone()
            .reserve_estimate(1, now + Duration::from_secs(60))
            .is_err()
    );
    drop(admission);
    assert!(
        resources
            .reserve_estimate(1, now + Duration::from_secs(60))
            .is_ok()
    );
}

#[test]
fn failed_attempt_releases_admission_but_observed_generation_keeps_its_budget() {
    let resources = ResourceLimits {
        shared: Arc::new(Mutex::new(State::default())),
        budget: 100,
    };
    let now = Instant::now();
    let reservation = resources.reserve_estimate(80, now).unwrap();
    assert!(resources.reserve_estimate(21, now).is_err());
    drop(reservation);
    let mut reservation = resources.reserve_estimate(80, now).unwrap();
    reservation.retain_generation(2, now);
    drop(reservation);
    assert!(resources.reserve_estimate(21, now).is_err());
    assert!(resources.reserve_estimate(20, now).is_ok());
    assert_eq!(resources.shared.lock().unwrap().pending_commits, 0);
}

#[test]
fn collector_does_not_unaccount_a_generation_waiting_for_history_insertion() {
    let resources = ResourceLimits {
        shared: Arc::new(Mutex::new(State::default())),
        budget: 100,
    };
    let now = Instant::now();
    let mut reservation = resources.reserve_estimate(80, now).unwrap();
    reservation.retain_generation(2, now);
    let mut history = BTreeMap::new();
    resources.gc_history(&mut history, 1, &BTreeSet::new(), true, now);
    assert!(resources.reserve_estimate(21, now).is_err());
    assert!(resources.shared.lock().unwrap().history.contains_key(&2));
}

#[test]
fn history_retention_begins_only_after_complete_absence_and_never_collects_live_generation() {
    let resources = ResourceLimits::default();
    let now = Instant::now();
    let mut history = BTreeMap::from([(1, snapshot(1)), (2, snapshot(2))]);
    resources.track_initial(&history[&1], now);
    resources.track_initial(&history[&2], now);
    assert_eq!(
        resources.gc_history(&mut history, 2, &BTreeSet::from([1]), true, now),
        0
    );
    assert_eq!(
        resources.gc_history(
            &mut history,
            2,
            &BTreeSet::new(),
            true,
            now + HISTORY_RETENTION
        ),
        0
    );
    assert_eq!(
        resources.gc_history(
            &mut history,
            2,
            &BTreeSet::new(),
            false,
            now + HISTORY_RETENTION * 2
        ),
        0
    );
    assert_eq!(
        resources.gc_history(
            &mut history,
            2,
            &BTreeSet::new(),
            true,
            now + HISTORY_RETENTION * 3
        ),
        0
    );
    assert_eq!(
        resources.gc_history(
            &mut history,
            2,
            &BTreeSet::new(),
            true,
            now + HISTORY_RETENTION * 4
        ),
        1
    );
    assert_eq!(history.keys().copied().collect::<Vec<_>>(), vec![2]);
    assert!(!resources.shared.lock().unwrap().history.contains_key(&1));
}

#[test]
fn current_generation_and_quoted_provider_content_are_charged() {
    let resources = ResourceLimits::default();
    let initial = snapshot(1);
    resources.track_initial(&initial, Instant::now());
    assert_eq!(
        resources.shared.lock().unwrap().history[&1].estimated_bytes,
        estimate_snapshot(&initial)
    );
    assert!(estimate_snapshot(&initial) > 64 * 1024);
    let mut provider = RuleSet::default();
    provider
        .rules
        .push(Matcher::DomainSuffix("example.org".into()));
    provider.categories.insert("cn".into(), vec![0]);
    assert!(estimate_provider(&provider) > 256);
}

#[test]
fn stage_guard_cleans_preintent_failure_and_retains_ambiguous_intent() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("preintent");
    std::fs::create_dir(&first).unwrap();
    std::fs::write(first.join("secret"), "secret bytes").unwrap();
    let guard = StagedInputsGuard::new(first.clone());
    assert_eq!(guard.path(), first);
    drop(guard);
    assert!(!first.exists());
    let second = temp.path().join("ambiguous");
    std::fs::create_dir(&second).unwrap();
    let mut guard = StagedInputsGuard::new(second.clone());
    guard.preserve();
    drop(guard);
    assert!(second.exists());
}

fn private_directory(path: &Path) {
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}
#[test]
fn disk_collection_keeps_protected_young_insecure_and_symlink_resources() {
    let temp = tempfile::tempdir().unwrap();
    let parent = temp.path().join("staging");
    private_directory(&parent);
    for name in ["old", "protected", "insecure", "young"] {
        private_directory(&parent.join(name));
    }
    std::fs::set_permissions(
        parent.join("insecure"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let future = SystemTime::now() + STAGING_GRACE + Duration::from_secs(5);
    // Create the young entry after the fake collection deadline.
    let file = std::fs::File::open(parent.join("young")).unwrap();
    file.set_times(std::fs::FileTimes::new().set_modified(future))
        .unwrap();
    let external = temp.path().join("external");
    private_directory(&external);
    std::os::unix::fs::symlink(&external, parent.join("link")).unwrap();
    assert_eq!(
        gc_staging_directory(&parent, &BTreeSet::from([parent.join("protected")]), future).unwrap(),
        1
    );
    assert!(!parent.join("old").exists());
    for name in ["protected", "insecure", "young", "link"] {
        assert!(parent.join(name).exists());
    }
    assert!(external.exists());
}

#[tokio::test]
async fn database_stage_snapshot_keeps_effective_pending_and_running_operation_paths() {
    use crate::api::persistence::{NewIntent, NewOperation};
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(temp.path().join("db")).await.unwrap();
    let control = ControlStore::open(store.clone()).await.unwrap();
    let parent = temp.path().join("staging");
    private_directory(&parent);
    let operation = control
        .accept_operation(NewOperation {
            request_id: "review".into(),
            actor: "unix:0".into(),
            credential_revision: None,
            operation_type: "config.reload".into(),
            signature: "test".into(),
            idempotency_key: None,
            base_generation: 1,
            now: 100,
        })
        .await
        .unwrap()
        .operation;
    let current = parent.join("effective");
    let pending = parent.join("pending");
    let live = parent.join(&operation.id);
    for path in [&current, &pending, &live, &parent.join("orphan")] {
        private_directory(path);
    }
    let record = serde_json::json!({"staging_path":current});
    store.with_connection(move|connection| {connection.execute_batch("CREATE TABLE runtime_effective (singleton INTEGER PRIMARY KEY,document TEXT NOT NULL)")?;
        connection.execute("INSERT INTO runtime_effective VALUES(1,?1)",[record.to_string()])?;Ok(())}).await.unwrap();
    let generation = control.metadata().await.unwrap().config_generation;
    control
        .prepare_intent(NewIntent {
            domain: "config".into(),
            kind: "config".into(),
            action: "reloaded".into(),
            operation_id: None,
            expected_generation: generation,
            target_generation: None,
            advance_revision: false,
            actor: "system".into(),
            credential_revision: None,
            request_id: None,
            target: serde_json::Value::Null,
            before: serde_json::Value::Null,
            after: serde_json::json!({"staging_path":pending}),
            event_type: None,
            now: 100,
        })
        .await
        .unwrap();
    assert_eq!(
        gc_staging(
            &control,
            &parent,
            SystemTime::now() + STAGING_GRACE + Duration::from_secs(5)
        )
        .await
        .unwrap(),
        1
    );
    for path in [current, pending, live] {
        assert!(path.exists());
    }
}

#[test]
fn reload_error_adapter_preserves_real_rate_and_history_budget_details() {
    let resources = ResourceLimits::default();
    let now = Instant::now();
    for _ in 0..6 {
        resources.reserve_estimate(1, now).unwrap().committed(now);
    }
    let rate = resources
        .reserve_estimate(1, now)
        .err()
        .unwrap()
        .context("reload admission");
    let response = crate::runtime::reload::reload_api_error(&rate);
    assert_eq!(response.code, "resource_limit");
    assert_eq!(response.http_status, 429);
    assert_eq!(response.details["resource"], "configuration_commit_rate");
    assert_eq!(response.details["retry_after_seconds"], 60);
    let resources = ResourceLimits {
        shared: Arc::new(Mutex::new(State::default())),
        budget: 100,
    };
    let budget = resources
        .reserve_estimate(101, now)
        .err()
        .unwrap()
        .context("reload admission");
    let response = crate::runtime::reload::reload_api_error(&budget);
    assert_eq!(response.http_status, 429);
    assert_eq!(response.details["resource"], "configuration_history");
    assert_eq!(response.details["budget_bytes"], "100");
    assert_eq!(response.details["requested_estimated_bytes"], "101");
}
