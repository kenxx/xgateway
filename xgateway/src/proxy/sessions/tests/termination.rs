use super::*;

#[derive(Default)]
struct BatchFlows {
    tcp_checks: AtomicUsize,
    udp_checks: AtomicUsize,
    batch_calls: AtomicUsize,
    prepared: AtomicUsize,
    fail_port: AtomicUsize,
    rollback_failures: AtomicUsize,
    guards: Mutex<BTreeSet<u64>>,
    rollback_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl FlowControl for BatchFlows {
    fn flow_cookie(
        &self,
        _: SessionProtocol,
        client: SocketAddr,
        _: SocketAddr,
        _: u16,
    ) -> Result<Option<u64>> {
        Ok(Some(u64::from(client.port())))
    }

    fn tcp_termination_supported(&self) -> bool {
        self.tcp_checks.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn udp_termination_supported(&self) -> bool {
        self.udp_checks.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn prepare_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
        self.prepare_tcp_termination_owned(identity).map(|_| ())
    }

    fn prepare_tcp_termination_owned(&self, identity: &FlowIdentity) -> Result<bool> {
        self.prepared.fetch_add(1, Ordering::Relaxed);
        if usize::from(identity.client.port()) == self.fail_port.load(Ordering::Relaxed) {
            bail!("injected_guard_capacity")
        }
        Ok(self.guards.lock().unwrap().insert(identity.cookie))
    }

    fn prepare_tcp_termination_batch_owned(
        &self,
        identities: &[FlowIdentity],
    ) -> Result<Vec<Result<bool>>> {
        self.batch_calls.fetch_add(1, Ordering::Relaxed);
        // A batch adapter may report all outcomes, including success after an
        // earlier item failed. Each success still belongs to the reservation.
        Ok(identities
            .iter()
            .map(|identity| self.prepare_tcp_termination_owned(identity))
            .collect())
    }

    fn cancel_tcp_reservation(&self, identity: &FlowIdentity) -> Result<bool> {
        if let Some(hook) = self.rollback_hook.lock().unwrap().as_ref() {
            hook();
        }
        if self
            .rollback_failures
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_sub(1)
            })
            .is_ok()
        {
            bail!("injected_rollback_failure")
        }
        Ok(self.guards.lock().unwrap().remove(&identity.cookie))
    }
}

#[tokio::test]
async fn batch_preflights_each_adapter_and_protocol_once_for_many_owners() {
    let registry = SessionRegistry::new("batchcounts");
    let controls = [
        Arc::new(BatchFlows::default()),
        Arc::new(BatchFlows::default()),
    ];
    let mut owners = Vec::new();
    for (adapter, control) in controls.iter().enumerate() {
        for offset in 0..6 {
            owners.push(register(
                &registry,
                if offset < 4 {
                    SessionProtocol::Tcp
                } else {
                    SessionProtocol::Udp
                },
                control.clone(),
                100 + (adapter * 10 + offset) as u16,
            ));
        }
    }
    let ids = owners
        .iter()
        .map(|owner| owner.entry.id.clone())
        .collect::<Vec<_>>();
    let reservation = registry.prepare_termination_batch(&ids).await.unwrap();
    for control in &controls {
        assert_eq!(control.tcp_checks.load(Ordering::Relaxed), 1);
        assert_eq!(control.udp_checks.load(Ordering::Relaxed), 1);
        assert_eq!(control.batch_calls.load(Ordering::Relaxed), 1);
        assert_eq!(control.prepared.load(Ordering::Relaxed), 4);
        assert_eq!(control.guards.lock().unwrap().len(), 4);
    }
    drop(reservation);
    assert!(owners.iter().all(|owner| !*owner.cancelled().borrow()));
    assert!(
        controls
            .iter()
            .all(|control| control.guards.lock().unwrap().is_empty())
    );
}

#[tokio::test]
async fn partial_batch_failure_tracks_every_success_and_retains_failed_rollback() {
    for rollback_fails in [false, true] {
        let registry = SessionRegistry::new("batchpartial");
        let control = Arc::new(BatchFlows::default());
        control.fail_port.store(61, Ordering::Relaxed);
        control
            .rollback_failures
            .store(usize::from(rollback_fails), Ordering::Relaxed);
        let owners = (60..=62)
            .map(|port| register(&registry, SessionProtocol::Tcp, control.clone(), port))
            .collect::<Vec<_>>();
        control.guards.lock().unwrap().insert(60);
        let ids = owners
            .iter()
            .map(|owner| owner.entry.id.clone())
            .collect::<Vec<_>>();
        assert!(registry.prepare_termination_batch(&ids).await.is_err());
        assert_eq!(control.prepared.load(Ordering::Relaxed), 3);
        assert!(owners.iter().all(|owner| !*owner.cancelled().borrow()));
        assert!(control.guards.lock().unwrap().contains(&60));
        assert_eq!(control.guards.lock().unwrap().contains(&62), rollback_fails);
        assert_eq!(
            registry.orphaned_reservations(),
            usize::from(rollback_fails)
        );
        if rollback_fails {
            let mut retry = registry
                .prepare_termination_batch(&[ids[2].clone()])
                .await
                .unwrap();
            retry.cancel_unstarted().unwrap();
            assert!(!control.guards.lock().unwrap().contains(&62));
            assert_eq!(registry.orphaned_reservations(), 0);
        }
    }
}

#[tokio::test]
async fn failed_batch_keeps_termination_locks_until_rollback_finishes() {
    use std::{future::Future, task::Context};

    let registry = SessionRegistry::new("batchrollbackserial");
    let control = Arc::new(BatchFlows::default());
    control.fail_port.store(61, Ordering::Relaxed);
    let failed = register(&registry, SessionProtocol::Tcp, control.clone(), 61);
    let installed = register(&registry, SessionProtocol::Tcp, control.clone(), 62);
    let failed_entry = Arc::downgrade(&failed.entry);
    let weak_registry = Arc::downgrade(&registry);
    *control.rollback_hook.lock().unwrap() = Some(Box::new(move || {
        let entry = failed_entry.upgrade().unwrap();
        let registry = weak_registry.upgrade().unwrap();
        // Poll a competing request at the exact rollback boundary. It must
        // wait for serialization, before it can see an uninstalled preparation.
        assert!(entry.termination_lock.try_lock().is_err());
        let mut competing = std::pin::pin!(registry.terminate(&entry.id));
        let waker = futures::task::noop_waker();
        assert!(
            competing
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(!*entry.cancel.borrow());
        assert!(!entry.termination_started.load(Ordering::Acquire));
    }));
    let ids = [failed.entry.id.clone(), installed.entry.id.clone()];
    assert!(registry.prepare_termination_batch(&ids).await.is_err());
    assert!(control.guards.lock().unwrap().is_empty());
    assert!(failed.entry.preparation.lock().unwrap().is_none());
    assert!(installed.entry.preparation.lock().unwrap().is_none());
    assert!(!*failed.cancelled().borrow());
    assert!(!*installed.cancelled().borrow());
}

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
