use super::*;
#[tokio::test]
async fn independently_opened_connections_share_atomic_idempotency() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.db");
    let mut stores = Vec::new();
    for _ in 0..8 {
        stores.push(
            ControlStore::open(Store::open(&path).await.unwrap())
                .await
                .unwrap(),
        );
    }
    let mut tasks = Vec::new();
    for store in stores {
        tasks.push(tokio::spawn(async move {
            store
                .accept_operation(NewOperation {
                    operation_type: "host.reconcile".into(),
                    actor: "api:admin".into(),
                    credential_revision: None,
                    request_id: "request".into(),
                    base_generation: 1,
                    idempotency_key: Some("shared".into()),
                    signature: "shared signature".into(),
                    now: 100,
                })
                .await
                .unwrap()
        }));
    }
    let mut ids = std::collections::HashSet::new();
    let mut newly_accepted = 0;
    for task in tasks {
        let accepted = task.await.unwrap();
        ids.insert(accepted.operation.id);
        newly_accepted += usize::from(!accepted.replayed);
    }
    assert_eq!(ids.len(), 1);
    assert_eq!(newly_accepted, 1);
}
