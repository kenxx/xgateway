use super::*;

#[tokio::test]
async fn transaction_effect_failure_leaves_no_intent_revision_or_audit() {
    let store = memory().await;
    assert!(
        store
            .prepare_intent_with(intent("dhcp:client", 100), |tx| -> Result<()> {
                tx.execute_batch("CREATE TABLE doomed(value TEXT)")?;
                bail!("effect failed");
            })
            .await
            .is_err()
    );
    assert!(store.pending_intents().await.unwrap().is_empty());
    assert_eq!(store.metadata().await.unwrap().published_frontier, 0);
    let next = store
        .prepare_intent(intent("dhcp:client", 101))
        .await
        .unwrap();
    assert_eq!(next.control_revision, 1);
    assert_eq!(next.change_id, 1);
}

#[tokio::test]
async fn publication_cleanup_is_atomic_with_metadata_and_ready_confirmation() {
    let store = memory().await;
    store
        .store()
        .set_selection("removed", "old", 100)
        .await
        .unwrap();
    let mut request = intent("config", 101);
    request.target_generation = Some(store.reserve_generation(1).await.unwrap());
    let pending = store.prepare_intent(request).await.unwrap();
    assert!(
        store
            .publish_intent_with(&pending.id, Value::Null, 102, |tx| {
                tx.execute("DELETE FROM group_selection WHERE group_name='removed'", [])?;
                bail!("cleanup could not complete")
            })
            .await
            .is_err()
    );
    assert_eq!(store.metadata().await.unwrap().config_generation, 1);
    assert_eq!(store.metadata().await.unwrap().published_frontier, 0);
    assert_eq!(
        store
            .store()
            .get_selection("removed")
            .await
            .unwrap()
            .as_deref(),
        Some("old")
    );
    assert_eq!(store.pending_intents().await.unwrap().len(), 1);
    store
        .publish_intent_with(&pending.id, Value::Null, 103, |tx| {
            tx.execute("DELETE FROM group_selection WHERE group_name='removed'", [])?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(store.metadata().await.unwrap().config_generation, 2);
    assert_eq!(store.metadata().await.unwrap().published_frontier, 1);
    assert!(
        store
            .store()
            .get_selection("removed")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn config_intent_excludes_all_control_publications_and_uses_generation_cas() {
    let store = memory().await;
    let selection = store
        .prepare_intent(intent("selection:a", 100))
        .await
        .unwrap();
    let mut config = intent("config", 101);
    config.kind = "config".into();
    config.target_generation = Some(store.reserve_generation(1).await.unwrap());
    assert_eq!(
        code(store.prepare_intent(config.clone()).await.unwrap_err()),
        "not_ready"
    );
    store
        .publish_intent(&selection.id, Value::Null, 102)
        .await
        .unwrap();
    let config_intent = store.prepare_intent(config).await.unwrap();
    assert_eq!(
        code(
            store
                .prepare_intent(intent("selection:b", 103))
                .await
                .unwrap_err()
        ),
        "not_ready"
    );
    store
        .publish_intent(&config_intent.id, Value::Null, 104)
        .await
        .unwrap();
    assert_eq!(store.metadata().await.unwrap().config_generation, 2);
    assert_eq!(
        code(
            store
                .prepare_intent(intent("host:nft", 105))
                .await
                .unwrap_err()
        ),
        "generation_conflict"
    );
}

#[tokio::test]
async fn persisted_epoch_operations_and_pending_intents_survive_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.db");
    let store = ControlStore::open(Store::open(&path).await.unwrap())
        .await
        .unwrap();
    let epoch = store.metadata().await.unwrap().event_epoch;
    let recoverable = pending(&store, Some("recoverable"), 100).await;
    let mut request = intent("selection:a", 101);
    request.operation_id = Some(recoverable.id.clone());
    let saved = store.prepare_intent(request).await.unwrap();
    let interrupted = pending(&store, Some("interrupted"), 100).await;
    drop(store);
    let store = ControlStore::open(Store::open(&path).await.unwrap())
        .await
        .unwrap();
    assert_eq!(store.metadata().await.unwrap().event_epoch, epoch);
    let mut retry = operation(Some("recoverable"), 200);
    retry.credential_revision = Some("cred_after_restart".into());
    let replay = store.accept_operation(retry).await.unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation.id, recoverable.id);
    let recovered = store.recover_interrupted(200).await.unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].id, interrupted.id);
    assert_eq!(recovered[0].error.as_ref().unwrap().code, "interrupted");
    assert_eq!(
        store
            .operation(&recoverable.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        OperationStatus::Running
    );
    assert_eq!(store.pending_intents().await.unwrap()[0].id, saved.id);
    store
        .publish_intent(&saved.id, json!({"recovered":true}), 201)
        .await
        .unwrap();
    assert!(store.pending_intents().await.unwrap().is_empty());
}

#[tokio::test]
async fn unresolved_intent_forbids_finish_operation() {
    let store = memory().await;
    let op = pending(&store, None, 100).await;
    let mut request = intent("host:nft", 101);
    request.operation_id = Some(op.id.clone());
    store.prepare_intent(request).await.unwrap();
    assert_eq!(
        code(
            store
                .finish_operation(&op.id, Ok(Value::Null), 102)
                .await
                .unwrap_err()
        ),
        "not_ready"
    );
}

#[tokio::test]
async fn control_revision_exhaustion_never_wraps_or_changes_state() {
    let store = memory().await;
    store
        .store
        .with_connection(|connection| {
            connection.execute(
                "UPDATE control_metadata SET allocated_revision=?1 WHERE singleton=1",
                [u64::MAX.to_string()],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(store.prepare_intent(intent("host:nft", 100)).await.is_err());
    assert!(store.pending_intents().await.unwrap().is_empty());
    assert_eq!(store.metadata().await.unwrap().control_revision, 0);
}
