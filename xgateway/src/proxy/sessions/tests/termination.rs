use super::*;

#[tokio::test]
async fn tcp_guard_precedes_cancellation_and_closed_guard_follows_socket_drop() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("instance");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 1);
    let id = owner.entry.id.clone();
    let task = actor(owner, control.events.clone()).await;
    let result = timeout(Duration::from_secs(1), registry.terminate(&id))
        .await
        .unwrap()
        .unwrap();
    task.await.unwrap().unwrap();
    assert!(!result.already_closed && result.guard_installed);
    assert_eq!(
        *control.events.lock().unwrap(),
        ["guard", "socket_drop", "invalidate", "guard_closed"]
    );
    assert_eq!(registry.counters().open, 0);
    assert!(registry.terminate(&id).await.unwrap().already_closed);
}
#[tokio::test]
async fn guard_capacity_failure_keeps_task_and_counters_live() {
    let control = TestFlows::new();
    control.capacity.store(0, Ordering::Release);
    let registry = SessionRegistry::new("capacity");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 2);
    let id = owner.entry.id.clone();
    let task = actor(owner, control.events.clone()).await;
    assert!(
        registry
            .terminate(&id)
            .await
            .unwrap_err()
            .to_string()
            .contains("guard_capacity")
    );
    assert!(!task.is_finished());
    assert!(control.events.lock().unwrap().is_empty());
    assert_eq!(registry.get(&id).unwrap().state, SessionState::Active);
    assert_eq!(registry.counters().open, 1);
    task.abort();
    let _ = task.await;
}
#[tokio::test]
async fn interrupted_cleanup_blocks_new_owner_until_retry_finishes_protection() {
    let control = TestFlows::new();
    control.finish_failures.store(1, Ordering::Release);
    let registry = SessionRegistry::new("retry");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 5);
    let id = owner.entry.id.clone();
    let task = actor(owner, control.events.clone()).await;
    assert!(registry.terminate(&id).await.is_err());
    task.await.unwrap().unwrap();
    control.cookie.store(12, Ordering::Release);
    assert!(
        registry
            .register(
                SessionProtocol::Tcp,
                SocketAddr::from(([10, 0, 0, 2], 5)),
                "203.0.113.2:443".parse().unwrap(),
                3,
                "proxy",
                &node(),
                Default::default(),
                control.clone()
            )
            .is_err()
    );
    assert!(!registry.terminate(&id).await.unwrap().already_closed);
    let new = register(&registry, SessionProtocol::Tcp, control.clone(), 5);
    assert!(new.handle().accepting());
}
#[tokio::test]
async fn batch_handle_drop_rolls_back_without_cancelling_actor_or_another_batch() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("batchownership");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 30);
    let id = owner.entry.id.clone();
    let task = actor(owner, control.events.clone()).await;
    let reservation = registry
        .prepare_termination_batch(std::slice::from_ref(&id))
        .await
        .unwrap();
    assert_eq!(*control.events.lock().unwrap(), ["guard"]);
    assert!(
        registry
            .prepare_termination_batch(std::slice::from_ref(&id))
            .await
            .is_err()
    );
    assert_eq!(*control.events.lock().unwrap(), ["guard"]);
    assert!(!task.is_finished());
    drop(reservation);
    assert_eq!(*control.events.lock().unwrap(), ["guard", "rollback"]);
    assert!(!task.is_finished());
    registry.terminate(&id).await.unwrap();
    task.await.unwrap().unwrap();
    assert!(control.guard_closed.lock().unwrap().contains(&11));
}
#[tokio::test]
async fn successful_batch_termination_transfers_ownership_and_drop_keeps_closed_guard() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("batchpermanent");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 31);
    let id = owner.entry.id.clone();
    let task = actor(owner, control.events.clone()).await;
    let reservation = registry
        .prepare_termination_batch(std::slice::from_ref(&id))
        .await
        .unwrap();
    registry.terminate(&id).await.unwrap();
    drop(reservation);
    task.await.unwrap().unwrap();
    assert_eq!(
        *control.events.lock().unwrap(),
        ["guard", "socket_drop", "invalidate", "guard_closed"]
    );
    assert!(control.guard_closed.lock().unwrap().contains(&11));
}
#[tokio::test]
async fn batch_drop_does_not_release_preexisting_kernel_reservation() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("batchpreexisting");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 32);
    let id = owner.entry.id.clone();
    control.reserved.lock().unwrap().insert(11);
    let reservation = registry
        .prepare_termination_batch(std::slice::from_ref(&id))
        .await
        .unwrap();
    drop(reservation);
    assert!(control.events.lock().unwrap().is_empty());
    assert!(control.reserved.lock().unwrap().contains(&11));
    drop(owner);
}
#[tokio::test]
async fn natural_close_during_reservation_retains_metadata_until_rollback() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("batchnaturalclose");
    let owner = register(&registry, SessionProtocol::Udp, control.clone(), 33);
    let id = owner.entry.id.clone();
    let reservation = registry
        .prepare_termination_batch(std::slice::from_ref(&id))
        .await
        .unwrap();
    drop(owner);
    assert_eq!(registry.get(&id).unwrap().state, SessionState::Closed);
    assert_eq!(control.deleted.load(Ordering::Acquire), 0);
    assert!(
        registry
            .rows
            .lock()
            .unwrap()
            .owners
            .values()
            .any(|owner| owner == &id)
    );
    drop(reservation);
    assert_eq!(control.deleted.load(Ordering::Acquire), 11);
    assert!(registry.rows.lock().unwrap().owners.is_empty());
}
#[tokio::test]
async fn tcp_natural_close_while_reserved_keeps_closed_guard_instead_of_releasing_to_direct() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("batchtcpclosed");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 40);
    let id = owner.entry.id.clone();
    let reservation = registry
        .prepare_termination_batch(std::slice::from_ref(&id))
        .await
        .unwrap();
    drop(owner);
    assert_eq!(*control.events.lock().unwrap(), ["guard"]);
    drop(reservation);
    assert_eq!(
        *control.events.lock().unwrap(),
        ["guard", "invalidate", "guard_closed"]
    );
    assert!(control.guard_closed.lock().unwrap().contains(&11));
    assert!(registry.terminate(&id).await.unwrap().guard_installed);
}
#[tokio::test]
async fn rollback_during_closing_waits_for_io_ack_before_closed_guard_publication() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("batchtcpclosing");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 41);
    let id = owner.entry.id.clone();
    let reservation = registry
        .prepare_termination_batch(std::slice::from_ref(&id))
        .await
        .unwrap();
    owner.begin_closing();
    drop(reservation);
    assert_eq!(*control.events.lock().unwrap(), ["guard"]);
    assert!(!control.guard_closed.lock().unwrap().contains(&11));
    drop(owner);
    assert_eq!(
        *control.events.lock().unwrap(),
        ["guard", "invalidate", "guard_closed"]
    );
    assert!(registry.terminate(&id).await.unwrap().guard_installed);
}
#[tokio::test]
async fn failed_raii_rollback_keeps_protection_and_next_batch_can_adopt_it() {
    let control = TestFlows::new();
    let registry = SessionRegistry::new("batchorphan");
    let owner = register(&registry, SessionProtocol::Tcp, control.clone(), 42);
    let id = owner.entry.id.clone();
    let reservation = registry
        .prepare_termination_batch(std::slice::from_ref(&id))
        .await
        .unwrap();
    control.cancel_failures.store(1, Ordering::Release);
    drop(reservation);
    assert!(control.reserved.lock().unwrap().contains(&11));
    assert_eq!(registry.orphaned_reservations(), 1);
    assert!(!*owner.cancelled().borrow());
    let mut recovered = registry
        .prepare_termination_batch(std::slice::from_ref(&id))
        .await
        .unwrap();
    recovered.cancel_unstarted().unwrap();
    drop(recovered);
    assert_eq!(registry.orphaned_reservations(), 0);
    assert!(!control.reserved.lock().unwrap().contains(&11));
    assert!(!*owner.cancelled().borrow());
    drop(owner);
}
#[test]
fn batch_preparation_future_and_reservation_are_send_for_operation_workers() {
    fn assert_send<T: Send>(_: T) {}
    fn assert_type_send<T: Send>() {}
    let registry = SessionRegistry::new("batchsend");
    let ids = Vec::new();
    assert_send(registry.prepare_termination_batch(&ids));
    assert_type_send::<BatchReservation>();
}
