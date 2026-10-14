use super::*;
async fn memory() -> ControlStore {
    ControlStore::open(Store::open(":memory:").await.unwrap())
        .await
        .unwrap()
}
fn config(target: u32) -> NewIntent {
    NewIntent {
        domain: "config".into(),
        kind: "config".into(),
        action: "config.reloaded".into(),
        operation_id: None,
        expected_generation: 1,
        target_generation: Some(target),
        advance_revision: true,
        actor: "system:test".into(),
        credential_revision: None,
        request_id: None,
        target: Value::Null,
        before: Value::Null,
        after: Value::Null,
        event_type: Some("config.reloaded".into()),
        now: 100,
    }
}
#[tokio::test]
async fn failed_configuration_generation_is_spent_and_never_reused() {
    let store = memory().await;
    let target = store.reserve_generation(1).await.unwrap();
    assert_eq!(target, 2);
    let failed = store.prepare_intent(config(target)).await.unwrap();
    store
        .fail_intent(
            &failed.id,
            ApiError::new("internal", "rolled back kernel update", 500),
            101,
        )
        .await
        .unwrap();
    assert_eq!(store.metadata().await.unwrap().config_generation, 1);
    assert!(store.prepare_intent(config(target)).await.is_err());
    let next = store.reserve_generation(1).await.unwrap();
    assert_eq!(next, 3);
    let applied = store.prepare_intent(config(next)).await.unwrap();
    store
        .publish_intent(&applied.id, Value::Null, 102)
        .await
        .unwrap();
    assert_eq!(store.metadata().await.unwrap().config_generation, 3);
    assert!(store.reserve_generation(1).await.is_err());
    assert_eq!(store.reserve_generation(3).await.unwrap(), 4);
    store.discard_generation_reservation(4).await.unwrap();
    assert_eq!(store.reserve_generation(3).await.unwrap(), 5);
}
#[tokio::test]
async fn schema_v1_migration_preserves_failed_generation_high_watermark() {
    let store = memory().await;
    let target = store.reserve_generation(1).await.unwrap();
    let pending = store.prepare_intent(config(target)).await.unwrap();
    store
        .fail_intent(&pending.id, ApiError::new("internal", "failed", 500), 101)
        .await
        .unwrap();
    let raw = store.store().clone();
    raw.with_connection(|connection|{connection.execute_batch("DROP TABLE control_generation_counter; DROP TABLE control_generation_reservation; UPDATE control_schema_version SET version=1")?;Ok(())}).await.unwrap();
    let migrated = ControlStore::open(raw).await.unwrap();
    assert_eq!(migrated.reserve_generation(1).await.unwrap(), 3);
}
#[tokio::test]
async fn generation_reservation_is_atomic_under_concurrency_and_exhaustion() {
    let store = memory().await;
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store.reserve_generation(1).await.unwrap()
        }));
    }
    let mut generations = std::collections::BTreeSet::new();
    for task in tasks {
        generations.insert(task.await.unwrap());
    }
    assert_eq!(generations.len(), 16);
    assert_eq!(generations.first(), Some(&2));
    assert_eq!(generations.last(), Some(&17));
    store
        .store()
        .with_connection(|connection| {
            connection.execute(
                "UPDATE control_generation_counter SET allocated_generation=?1",
                [u32::MAX],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(store.reserve_generation(1).await.is_err());
    assert_eq!(store.metadata().await.unwrap().config_generation, 1);
}
#[tokio::test]
async fn bounded_selection_snapshot_contains_defaults_and_retained_deleted_revision() {
    let store = memory().await;
    store
        .store()
        .set_selection("present", "node", 100)
        .await
        .unwrap();
    store
        .store()
        .with_connection(|connection| {
            connection.execute(
                "INSERT INTO control_selection_revision VALUES('deleted','71')",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let rows = store
        .selections_for(&["present".into(), "deleted".into(), "default".into()])
        .await
        .unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows["present"].member.as_deref(), Some("node"));
    assert_eq!(rows["deleted"].revision, 71);
    assert_eq!(
        rows["default"],
        SelectionState {
            member: None,
            revision: 0
        }
    );
    assert_eq!(store.selections().await.unwrap().len(), 2);
    assert!(
        store
            .selections_for(&vec!["group".into(); 1025])
            .await
            .is_err()
    );
}
