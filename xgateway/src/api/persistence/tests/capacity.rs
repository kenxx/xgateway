use super::super::retention::{AuditLimits, prune_with_limits};
use super::*;

const SMALL: AuditLimits = AuditLimits {
    high_bytes: 64 * 1024,
    low_bytes: 32 * 1024,
    high_rows: 100,
    low_rows: 50,
};
const EMPTY: AuditLimits = AuditLimits {
    high_bytes: 0,
    low_bytes: 0,
    high_rows: 0,
    low_rows: 0,
};

async fn prune(store: &ControlStore, now: i64, limits: AuditLimits) {
    store
        .store()
        .with_connection(move |connection| prune_with_limits(connection, now, false, limits))
        .await
        .unwrap();
}

#[tokio::test]
async fn recent_operation_growth_is_bounded_without_waiting_ninety_days() {
    let store = memory().await;
    let running = pending(&store, Some("running"), 100).await;
    for index in 0..120 {
        let op = pending(&store, Some(&format!("finished-{index}")), 100).await;
        store
            .finish_operation(&op.id, Ok(json!({"large_result":"x".repeat(4096)})), 101)
            .await
            .unwrap();
        prune(&store, 102, SMALL).await;
    }
    assert_eq!(
        store.operation(&running.id).await.unwrap().unwrap().status,
        OperationStatus::Running
    );
    store.store().with_connection(|connection| {
        let (rows, bytes): (i64, i64) = connection.query_row(
            "SELECT SUM(rows),SUM(bytes) FROM control_history_usage", [], |row| Ok((row.get(0)?,row.get(1)?)))?;
        assert!(rows <= SMALL.high_rows);
        assert!(bytes <= SMALL.high_bytes);
        let idempotency: i64 = connection.query_row("SELECT COUNT(*) FROM control_idempotency", [], |row| row.get(0))?;
        assert!(idempotency < 120);
        let dangling: i64 = connection.query_row(
            "SELECT COUNT(*) FROM control_idempotency i LEFT JOIN control_operation o ON o.id=i.operation_id WHERE o.id IS NULL", [], |row| row.get(0))?;
        assert_eq!(dangling, 0);
        Ok(())
    }).await.unwrap();
}

#[tokio::test]
async fn pressure_respects_pins_and_pending_publication_and_keeps_monotonic_events() {
    let store = memory().await;
    for index in 0..6 {
        store
            .append_change(intent(&format!("host:{index}"), 100), "observed", None)
            .await
            .unwrap();
    }
    let original = store.metadata().await.unwrap();
    let replay = store
        .open_replay(Some(&original.event_epoch), Some(2), vec![], 101)
        .await
        .unwrap();
    let pending = store
        .prepare_intent(intent("host:pending", 102))
        .await
        .unwrap();
    prune(&store, 103, EMPTY).await;
    let metadata = store.metadata().await.unwrap();
    assert_eq!(metadata.pruned_through, 2);
    assert_eq!(metadata.published_frontier, 6);
    assert_eq!(metadata.event_epoch, original.event_epoch);
    assert_eq!(store.pending_intents().await.unwrap()[0].id, pending.id);
    assert_eq!(
        code(store.events_after(1, vec![]).await.unwrap_err()),
        "event_history_expired"
    );
    let page = store
        .replay_page(&replay.pin_id, 2, vec![], 100, 104)
        .await
        .unwrap();
    assert_eq!(page.events.len(), 4);
    assert!(page.complete);
    store.release_pin(&replay.pin_id).await.unwrap();
    prune(&store, 105, EMPTY).await;
    assert_eq!(store.metadata().await.unwrap().pruned_through, 6);
    assert_eq!(store.pending_intents().await.unwrap().len(), 1);
    store
        .publish_intent(&pending.id, json!({}), 106)
        .await
        .unwrap();
    let events = store.events_after(6, vec![]).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].id.to_string(),
        format!("{}:7", original.event_epoch)
    );
    let change = store
        .append_change(intent("host:new", 107), "observed", None)
        .await
        .unwrap();
    assert_eq!(change.id, "8");
}

#[tokio::test]
async fn usage_tracks_document_updates_and_pruning_without_touching_durable_state() {
    let store = memory().await;
    store.store().with_connection(|connection| {
        connection.execute("INSERT INTO group_selection VALUES('proxy','node',100)", [])?;
        connection.execute_batch("CREATE TABLE runtime_effective(singleton INTEGER PRIMARY KEY,document TEXT NOT NULL);
            INSERT INTO runtime_effective VALUES(1,'recovery snapshot');")?;
        Ok(())
    }).await.unwrap();
    let op = pending(&store, Some("protected"), 100).await;
    let mut request = intent("host:pending", 101);
    request.operation_id = Some(op.id.clone());
    let protected_intent = store.prepare_intent(request).await.unwrap();
    store.set_phase(&op.id, &"phase".repeat(500)).await.unwrap();
    let completed = pending(&store, Some("completed"), 100).await;
    store
        .finish_operation(&completed.id, Ok(json!({"result":"done"})), 102)
        .await
        .unwrap();
    prune(&store, 103, EMPTY).await;
    assert!(store.operation(&completed.id).await.unwrap().is_none());
    assert!(store.operation(&op.id).await.unwrap().is_some());
    assert_eq!(
        store.pending_intents().await.unwrap()[0].id,
        protected_intent.id
    );
    store.store().with_connection(|connection| {
        for (table, column) in [("control_operation","document"),("control_change","document"),("control_outbox","data"),("control_intent","document")] {
            let actual: (i64,i64) = connection.query_row(&format!("SELECT COUNT(*),COALESCE(SUM(length(CAST({column} AS BLOB))+128),0) FROM {table}"), [], |row| Ok((row.get(0)?,row.get(1)?)))?;
            let tracked: (i64,i64) = connection.query_row("SELECT rows,bytes FROM control_history_usage WHERE table_name=?1", [table], |row| Ok((row.get(0)?,row.get(1)?)))?;
            assert_eq!(actual, tracked, "{table}");
        }
        assert_eq!(connection.query_row("SELECT member FROM group_selection WHERE group_name='proxy'", [], |row| row.get::<_,String>(0))?, "node");
        assert_eq!(connection.query_row("SELECT document FROM runtime_effective", [], |row| row.get::<_,String>(0))?, "recovery snapshot");
        Ok(())
    }).await.unwrap();
}

#[tokio::test]
async fn exact_quota_boundary_trims_instead_of_permanently_blocking_admission() {
    let store = memory().await;
    for index in 0..4 {
        store
            .append_change(intent(&format!("host:{index}"), 100), "observed", None)
            .await
            .unwrap();
    }
    let limits = AuditLimits {
        high_rows: 8,
        low_rows: 4,
        high_bytes: i64::MAX,
        low_bytes: i64::MAX,
    };
    prune(&store, 101, limits).await;
    assert_eq!(store.metadata().await.unwrap().pruned_through, 2);
    store
        .append_change(intent("host:next", 102), "observed", None)
        .await
        .unwrap();
}

#[tokio::test]
async fn pinned_wal_pauses_new_history_but_allows_replays_completion_and_gateway_state() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("gateway.sqlite");
    let store = ControlStore::open(Store::open(&path).await.unwrap())
        .await
        .unwrap();
    let replayed = pending(&store, Some("replay"), 100).await;
    store
        .finish_operation(&replayed.id, Ok(json!({"done":true})), 101)
        .await
        .unwrap();
    let running = pending(&store, Some("in-flight"), 100).await;
    store.store().with_connection(|connection| {
        connection.execute_batch("CREATE TABLE fixture_payload(data BLOB); PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint=0;")?;
        Ok(())
    }).await.unwrap();
    let reader = rusqlite::Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM control_operation;")
        .unwrap();
    store
        .store()
        .with_connection(|connection| {
            for _ in 0..5 {
                connection.execute("INSERT INTO fixture_payload VALUES(zeroblob(2097152))", [])?;
            }
            Ok(())
        })
        .await
        .unwrap();
    assert!(store.store().storage_usage().await.unwrap().wal_bytes > 8 * 1024 * 1024);
    let error = store
        .accept_operation(operation(None, 102))
        .await
        .unwrap_err();
    assert_eq!(code(error), "resource_limit");
    let replay = store
        .accept_operation(operation(Some("replay"), 102))
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation.id, replayed.id);
    assert_eq!(
        code(
            store
                .append_change(intent("host:optional", 102), "observed", None)
                .await
                .unwrap_err()
        ),
        "resource_limit"
    );
    store
        .finish_operation(&running.id, Ok(json!({"done":true})), 103)
        .await
        .unwrap();
    store
        .store()
        .set_selection("proxy", "node", 103)
        .await
        .unwrap();
    assert_eq!(
        store
            .store()
            .load_selections()
            .await
            .unwrap()
            .get("proxy")
            .map(String::as_str),
        Some("node")
    );
    reader.execute_batch("ROLLBACK").unwrap();
    drop(reader);
    store.store().maintain_capacity(104).await.unwrap();
    assert!(store.store().storage_usage().await.unwrap().wal_bytes <= 8 * 1024 * 1024);
    assert!(
        !store
            .accept_operation(operation(None, 105))
            .await
            .unwrap()
            .replayed
    );
}
