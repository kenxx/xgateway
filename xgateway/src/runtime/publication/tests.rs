use super::*;
use crate::api::persistence::OperationStatus;
use std::sync::atomic::{AtomicBool, Ordering};

async fn fixture() -> (ControlStore, CommitIntent, String) {
    let control = ControlStore::open(Store::open(":memory:").await.unwrap())
        .await
        .unwrap();
    let operation = control
        .accept_operation(NewOperation {
            operation_type: "config.reload".into(),
            actor: "test".into(),
            credential_revision: None,
            request_id: "request".into(),
            base_generation: 1,
            idempotency_key: Some("key".into()),
            signature: "signature".into(),
            now: api::now(),
        })
        .await
        .unwrap()
        .operation;
    control
        .start_operation(&operation.id, "preparing", api::now())
        .await
        .unwrap();
    let generation = control.reserve_generation(1).await.unwrap();
    let intent = control
        .prepare_intent(NewIntent {
            domain: "config".into(),
            kind: "config".into(),
            action: "reloaded".into(),
            operation_id: Some(operation.id.clone()),
            expected_generation: 1,
            target_generation: Some(generation),
            advance_revision: true,
            actor: "test".into(),
            credential_revision: None,
            request_id: None,
            target: Value::Null,
            before: Value::Null,
            after: json!({}),
            event_type: Some("config.reloaded".into()),
            now: api::now(),
        })
        .await
        .unwrap();
    (control, intent, operation.id)
}
async fn inject(control: &ControlStore, sql: &'static str) {
    control
        .store()
        .with_connection(move |connection| {
            connection.execute_batch(sql)?;
            Ok(())
        })
        .await
        .unwrap();
}
#[tokio::test]
async fn applying_phase_write_failure_closes_prepared_intent_before_returning() {
    let (control, intent, operation) = fixture().await;
    inject(&control, "CREATE TRIGGER fail_phase BEFORE UPDATE ON control_operation WHEN json_extract(NEW.document,'$.phase')='applying' BEGIN SELECT RAISE(ABORT,'phase write failed'); END;").await;
    let updating = AtomicBool::new(false);
    let error = begin_publication(&control, &updating, &intent.id, &operation, || Ok(()))
        .await
        .unwrap_err();
    assert!(!error.is::<FatalReloadError>());
    assert!(!updating.load(Ordering::Acquire));
    assert!(control.pending_intents().await.unwrap().is_empty());
    assert_eq!(control.metadata().await.unwrap().config_generation, 1);
    assert_eq!(
        control.operation(&operation).await.unwrap().unwrap().status,
        OperationStatus::Failed
    );
    control.ensure_domain_ready("config").await.unwrap();
    let pending: i64 = control
        .store()
        .with_connection(|connection| {
            Ok(connection.query_row(
                "SELECT COUNT(*) FROM control_outbox WHERE state='pending'",
                [],
                |row| row.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(pending, 0);
}
#[tokio::test]
async fn failed_rejection_confirmation_is_fatal_and_keeps_recovery_fence() {
    let (control, intent, operation) = fixture().await;
    inject(&control, "CREATE TRIGGER fail_close BEFORE UPDATE ON control_intent WHEN NEW.state='failed' BEGIN SELECT RAISE(ABORT,'close failed'); END;").await;
    let updating = AtomicBool::new(true);
    let error =
        close_rejected_publication(&control, &updating, &intent.id, anyhow!("apply failure")).await;
    assert!(error.is::<FatalReloadError>());
    assert!(updating.load(Ordering::Acquire));
    assert_eq!(control.pending_intents().await.unwrap().len(), 1);
    assert_eq!(
        control.operation(&operation).await.unwrap().unwrap().status,
        OperationStatus::Running
    );
    assert!(control.ensure_domain_ready("config").await.is_err());
    inject(&control, "DROP TRIGGER fail_close;").await;
    control
        .fail_intent(
            &intent.id,
            ApiError::new("interrupted", "restart confirmed old runtime", 503),
            api::now(),
        )
        .await
        .unwrap();
    assert!(control.pending_intents().await.unwrap().is_empty());
}
#[tokio::test]
async fn final_publication_write_failure_is_fatal_and_recoverable_with_same_intent() {
    let (control, intent, operation) = fixture().await;
    inject(&control, "CREATE TRIGGER fail_publish BEFORE UPDATE ON control_intent WHEN NEW.state='published' BEGIN SELECT RAISE(ABORT,'publish failed'); END;").await;
    let result = json!({"changed":true});
    let published = control
        .publish_intent(&intent.id, result.clone(), api::now())
        .await
        .map(|_| result.clone());
    let error = confirm_publication(published, intent.target_generation.unwrap()).unwrap_err();
    assert!(error.is::<FatalReloadError>());
    assert_eq!(control.metadata().await.unwrap().config_generation, 1);
    assert_eq!(
        control.operation(&operation).await.unwrap().unwrap().status,
        OperationStatus::Running
    );
    assert_eq!(control.pending_intents().await.unwrap().len(), 1);
    inject(&control, "DROP TRIGGER fail_publish;").await;
    control
        .publish_intent(&intent.id, result, api::now())
        .await
        .unwrap();
    assert_eq!(
        control.metadata().await.unwrap().config_generation,
        intent.target_generation.unwrap()
    );
    assert_eq!(
        control.operation(&operation).await.unwrap().unwrap().status,
        OperationStatus::Succeeded
    );
    assert!(control.pending_intents().await.unwrap().is_empty());
}
#[tokio::test]
async fn typed_rollback_error_preserves_status_details_and_context() {
    let (control, intent, _) = fixture().await;
    let error = ApiError::new("resource_limit", "budget exhausted", 429)
        .with_details(json!({"retry_after_ms":1000,"budget_bytes":10}));
    let result = close_rejected_publication(
        &control,
        &AtomicBool::new(true),
        &intent.id,
        anyhow::Error::new(error.clone()).context("publish candidate"),
    )
    .await;
    let mapped = reload_api_error(&result);
    assert_eq!(mapped.http_status, error.http_status);
    assert_eq!(mapped.code, error.code);
    assert_eq!(mapped.details, error.details);
}

#[test]
fn byte_identical_publication_clears_stale_provider_status_without_replacing_payloads() {
    let source = include_bytes!("../../../../config.example.yaml");
    let mut config = Config::parse(std::str::from_utf8(source).unwrap()).unwrap();
    let spec = crate::config::ProviderConfig {
        provider_type: "clash".into(),
        behavior: Some("domain".into()),
        path: None,
        url: Some("https://example.invalid/provider".into()),
        interval: Duration::from_secs(3600),
        via: "DIRECT".into(),
    };
    config.rule_providers.insert("remote".into(), spec.clone());
    let mut effective = Inputs {
        config,
        root: FileInput {
            path: PathBuf::from("config.yaml"),
            bytes: Arc::new(source.to_vec()),
            sha256: candidates::sha256(source),
        },
        local: vec![],
        providers: Arc::new(BTreeMap::from([(
            "remote".into(),
            crate::providers::parse_provider(&spec, b"example.org\n").unwrap(),
        )])),
        provider_bytes: BTreeMap::from([("remote".into(), Arc::new(b"example.org\n".to_vec()))]),
        provider_errors: BTreeMap::from([("remote".into(), "offline".into())]),
        checked_providers: BTreeSet::new(),
        refreshed_providers: BTreeMap::new(),
        verify_root: false,
        digest: "same".into(),
        bytes: source.len(),
    };
    let payloads = effective.providers.clone();
    let mut published = effective.clone();
    published.provider_errors.clear();
    published
        .refreshed_providers
        .insert("remote".into(), Instant::now());
    assert!(!published.changed_from(&effective));
    let mut observations = BTreeMap::from([(
        "remote".into(),
        json!({"status":"stale", "last_error":"offline"}),
    )]);
    reconcile_provider_status(&mut effective, &mut observations, &published);
    assert!(effective.provider_errors.is_empty());
    assert_eq!(observations["remote"]["status"], "ok");
    assert_eq!(observations["remote"]["last_error"], Value::Null);
    assert!(Arc::ptr_eq(&payloads, &effective.providers));
}
