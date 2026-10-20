use super::*;
use crate::api::{auth::Identity, commands::ControlCommand, persistence::NewOperation};
use futures::future::BoxFuture;
use std::sync::atomic::{AtomicUsize, Ordering};

struct BackendFixture {
    calls: AtomicUsize,
    panic: bool,
    block: bool,
    finish_fault: bool,
    pending_intent: bool,
    control: ControlStore,
    entered: tokio::sync::Notify,
}
impl Backend for BackendFixture {
    fn execute(&self, command: Command) -> BoxFuture<'_, ApiResult<Value>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            if self.pending_intent {
                self.control
                    .prepare_intent(crate::api::persistence::NewIntent {
                        domain: "dns:cache".into(),
                        kind: "dns".into(),
                        action: "dns.cache_cleared".into(),
                        operation_id: Some(command.operation.id),
                        expected_generation: 1,
                        target_generation: None,
                        advance_revision: false,
                        actor: "test".into(),
                        credential_revision: None,
                        request_id: None,
                        target: Value::Null,
                        before: Value::Null,
                        after: Value::Null,
                        event_type: Some("dns.cache_cleared".into()),
                        now: now(),
                    })
                    .await
                    .unwrap();
            }
            assert!(!self.panic, "injected execution panic");
            if self.block {
                std::future::pending::<()>().await;
            }
            if self.finish_fault {
                inject(&self.control, "NEW.status IN ('succeeded','failed')").await;
                let control = self.control.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    clear_fault(&control).await;
                });
            }
            Ok(json!({"applied":true}))
        })
    }
    fn read_view(
        &self,
        _: String,
        _: BTreeMap<String, String>,
    ) -> BoxFuture<'_, ApiResult<crate::api::views::ReadView>> {
        Box::pin(async { unreachable!() })
    }
    fn metrics(&self) -> BoxFuture<'_, ApiResult<String>> {
        Box::pin(async { unreachable!() })
    }
    fn resolve_preview(
        &self,
        _: String,
        _: u32,
        _: u64,
    ) -> BoxFuture<'_, ApiResult<crate::dns::DnsPreviewAnswer>> {
        Box::pin(async { unreachable!() })
    }
}
async fn fixture() -> (Arc<OperationRunner>, Arc<BackendFixture>, Command) {
    let control = ControlStore::open(crate::store::Store::open(":memory:").await.unwrap())
        .await
        .unwrap();
    let accepted = control
        .accept_operation(NewOperation {
            operation_type: "config.validate".into(),
            actor: "test".into(),
            credential_revision: None,
            request_id: "request".into(),
            base_generation: 1,
            idempotency_key: Some("key".into()),
            signature: "signature".into(),
            now: now(),
        })
        .await
        .unwrap();
    let backend = Arc::new(BackendFixture {
        calls: AtomicUsize::new(0),
        panic: false,
        block: false,
        finish_fault: false,
        pending_intent: false,
        control,
        entered: tokio::sync::Notify::new(),
    });
    let command = Command {
        control: ControlCommand::ValidateConfig,
        method: "POST".into(),
        path: "/config/validate".into(),
        query: BTreeMap::new(),
        body: json!({}),
        identity: Identity {
            actor: "test".into(),
            role: crate::config::ApiRole::Admin,
            credential_revision: "test".into(),
        },
        operation: accepted.operation,
    };
    (Arc::new(OperationRunner::default()), backend, command)
}
async fn inject(control: &ControlStore, when: &str) {
    let sql = format!(
        "CREATE TRIGGER fail_operation BEFORE UPDATE ON control_operation WHEN {when} BEGIN SELECT RAISE(ABORT,'injected write failure'); END;"
    );
    control
        .store()
        .with_connection(move |connection| {
            connection.execute_batch(&sql)?;
            Ok(())
        })
        .await
        .unwrap();
}
async fn clear_fault(control: &ControlStore) {
    control
        .store()
        .with_connection(|connection| {
            connection.execute_batch("DROP TRIGGER fail_operation")?;
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn transient_start_write_failure_retries_without_reaccepting_or_reexecuting() {
    let (runner, backend, command) = fixture().await;
    let id = command.operation.id.clone();
    inject(&backend.control, "NEW.status = 'running'").await;
    assert!(
        backend
            .control
            .start_operation(&id, "preparing", now())
            .await
            .is_err()
    );
    let control = backend.control.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        clear_fault(&control).await;
    });
    let result = runner
        .submit(backend.clone(), backend.control.clone(), command, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, json!({"applied":true}));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    let replay = backend
        .control
        .replay_operation("test", "key", "signature")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay.operation.id, id);
    assert_eq!(replay.operation.status, OperationStatus::Succeeded);
    runner.check().unwrap();
}
#[tokio::test]
async fn failed_start_is_finalized_without_business_effects() {
    let (runner, backend, command) = fixture().await;
    let id = command.operation.id.clone();
    inject(&backend.control, "NEW.status = 'running'").await;
    let error = runner
        .submit(backend.clone(), backend.control.clone(), command, None)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code, "dependency_unavailable");
    assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        backend
            .control
            .operation(&id)
            .await
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Failed
    );
    runner.check().unwrap();
}
#[tokio::test]
async fn transient_finish_write_failure_retains_success_result() {
    let (runner, mut backend, command) = fixture().await;
    Arc::get_mut(&mut backend).unwrap().finish_fault = true;
    let result = runner
        .submit(backend.clone(), backend.control.clone(), command, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, json!({"applied":true}));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    runner.check().unwrap();
}
#[tokio::test]
async fn panic_and_cancel_are_finalized_online_without_reexecution() {
    for panic in [true, false] {
        let (runner, mut backend, command) = fixture().await;
        let id = command.operation.id.clone();
        Arc::get_mut(&mut backend).unwrap().panic = panic;
        Arc::get_mut(&mut backend).unwrap().block = !panic;
        let result = runner.submit(backend.clone(), backend.control.clone(), command, None);
        backend.entered.notified().await;
        if !panic {
            assert_eq!(runner.cancel_executions(), 1);
        }
        assert_eq!(result.await.unwrap().unwrap_err().code, "interrupted");
        let operation = backend.control.operation(&id).await.unwrap().unwrap();
        assert_eq!(operation.status, OperationStatus::Failed);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
        runner.check().unwrap();
    }
}
#[tokio::test]
async fn persistent_finalization_failure_is_reported_to_supervisor_and_queries() {
    let (runner, backend, command) = fixture().await;
    let id = command.operation.id.clone();
    inject(&backend.control, "NEW.status IN ('succeeded','failed')").await;
    let error = runner
        .submit(backend.clone(), backend.control.clone(), command, None)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.details["recovery_required"], true);
    assert!(runner.check().is_err());
    assert_eq!(
        backend.control.operation(&id).await.unwrap().unwrap().phase,
        "recovery_required"
    );
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    clear_fault(&backend.control).await;
    backend.control.recover_interrupted(now()).await.unwrap();
    let replay = backend
        .control
        .replay_operation("test", "key", "signature")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay.operation.id, id);
    assert_eq!(replay.operation.status, OperationStatus::Failed);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn interrupted_execution_with_pending_intent_remains_fenced_for_supervisor_recovery() {
    let (runner, mut backend, command) = fixture().await;
    let id = command.operation.id.clone();
    Arc::get_mut(&mut backend).unwrap().panic = true;
    Arc::get_mut(&mut backend).unwrap().pending_intent = true;
    let error = runner
        .submit(backend.clone(), backend.control.clone(), command, None)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.details["recovery_required"], true);
    assert!(runner.check().is_err());
    assert_eq!(backend.control.pending_intents().await.unwrap().len(), 1);
    assert_eq!(
        backend
            .control
            .operation(&id)
            .await
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Running
    );
    assert!(
        backend
            .control
            .ensure_domain_ready("dns:cache")
            .await
            .is_err()
    );
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dropped_acceptance_response_still_assigns_an_owner_and_finishes() {
    let (runner, backend, template) = fixture().await;
    let response = runner.accept_and_submit(
        backend.clone(),
        backend.control.clone(),
        NewOperation {
            operation_type: "config.validate".into(),
            actor: "test".into(),
            credential_revision: None,
            request_id: "disconnected-request".into(),
            base_generation: 1,
            idempotency_key: Some("disconnected".into()),
            signature: "signature".into(),
            now: now(),
        },
        move |operation| Command {
            operation,
            ..template
        },
        None,
    );
    // This is the same receiver loss as a disconnected/cancelled HTTP request,
    // before the acceptance transaction has even had an opportunity to run.
    drop(response);
    runner.drain().await.unwrap();
    let replay = backend
        .control
        .replay_operation("test", "disconnected", "signature")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay.operation.status, OperationStatus::Succeeded);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn duplicate_submission_cannot_execute_an_owned_operation_twice() {
    let (runner, mut backend, command) = fixture().await;
    Arc::get_mut(&mut backend).unwrap().block = true;
    let first = runner.submit(
        backend.clone(),
        backend.control.clone(),
        command.clone(),
        None,
    );
    backend.entered.notified().await;
    let error = runner
        .submit(backend.clone(), backend.control.clone(), command, None)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code, "operation_in_progress");
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    assert_eq!(runner.cancel_executions(), 1);
    assert_eq!(first.await.unwrap().unwrap_err().code, "interrupted");
    runner.drain().await.unwrap();
}
