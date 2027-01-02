use super::*;

#[tokio::test]
async fn managed_tcp_termination_resets_only_selected_socket_and_keeps_other_relay() {
    let node = ss_server("managed-tcp", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = tcp_echo().await;
    let registry = SessionRegistry::new("managedtcp");
    let control = FixtureFlowControl::new();
    let (mut first, first_id, first_task) =
        managed_tcp_fixture(&registry, control.clone(), &node.config, destination).await;
    let (mut second, second_id, second_task) =
        managed_tcp_fixture(&registry, control.clone(), &node.config, destination).await;
    echo_tcp(&mut first, b"first").await;
    echo_tcp(&mut second, b"second").await;
    assert_eq!(
        registry.get(&first_id).unwrap().payload_from_client_total,
        5
    );
    assert_eq!(registry.get(&first_id).unwrap().payload_to_client_total, 5);
    let result = timeout(Duration::from_secs(3), registry.terminate(&first_id))
        .await
        .unwrap()
        .unwrap();
    assert!(result.guard_installed);
    let mut byte = [0; 1];
    let read = timeout(Duration::from_secs(3), first.read(&mut byte))
        .await
        .unwrap();
    assert!(
        matches!(read, Ok(0))
            || matches!(read, Err(ref error) if error.kind() == std::io::ErrorKind::ConnectionReset)
    );
    first_task.await.unwrap().unwrap();
    echo_tcp(&mut second, b"still-live").await;
    assert_eq!(
        registry.get(&second_id).unwrap().state,
        SessionState::Active
    );
    assert_eq!(registry.counters().open, 1);
    registry.terminate(&second_id).await.unwrap();
    second_task.await.unwrap().unwrap();
    assert!(
        control
            .guards
            .lock()
            .unwrap()
            .values()
            .all(|closed| *closed)
    );
}

#[tokio::test]
async fn managed_tcp_guard_overflow_leaves_encrypted_relay_functional() {
    let node = ss_server("managed-overflow", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = tcp_echo().await;
    let registry = SessionRegistry::new("managedoverflow");
    let control = FixtureFlowControl::new();
    control.guard_capacity.store(0, Ordering::SeqCst);
    let (mut client, id, task) =
        managed_tcp_fixture(&registry, control.clone(), &node.config, destination).await;
    echo_tcp(&mut client, b"before").await;
    assert!(
        registry
            .terminate(&id)
            .await
            .unwrap_err()
            .to_string()
            .contains("guard_capacity")
    );
    echo_tcp(&mut client, b"after-overflow").await;
    assert_eq!(registry.get(&id).unwrap().state, SessionState::Active);
    control.guard_capacity.store(1, Ordering::SeqCst);
    registry.terminate(&id).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn tcp_batch_guard_overflow_rolls_back_first_reservation_and_both_relays_continue() {
    assert_tcp_batch_failure("batch-overflow", "batchoverflow", "guard_capacity", true).await;
}

#[tokio::test]
async fn tcp_batch_later_stale_cookie_preserves_first_connection_and_releases_its_guard() {
    assert_tcp_batch_failure(
        "batch-stale",
        "batchstale",
        "flow_incarnation_changed",
        false,
    )
    .await;
}

async fn assert_tcp_batch_failure(
    node_name: &str,
    registry_name: &str,
    expected: &str,
    overflow: bool,
) {
    let node = ss_server(node_name, "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = tcp_echo().await;
    let registry = SessionRegistry::new(registry_name);
    let control = FixtureFlowControl::new();
    if overflow {
        control.guard_capacity.store(1, Ordering::SeqCst);
    }
    let (mut first, first_id, first_task) =
        managed_tcp_fixture(&registry, control.clone(), &node.config, destination).await;
    let (mut second, second_id, second_task) =
        managed_tcp_fixture(&registry, control.clone(), &node.config, destination).await;
    echo_tcp(&mut first, b"first-before").await;
    echo_tcp(&mut second, b"second-before").await;
    let stale = if overflow {
        None
    } else {
        let row = registry.get(&second_id).unwrap();
        let key = (row.protocol, row.client, row.destination);
        let old = control.cookies.lock().unwrap().insert(key, 900).unwrap();
        Some((key, old))
    };
    let error = registry
        .prepare_termination_batch(&[first_id.clone(), second_id.clone()])
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains(expected), "{error}");
    assert!(control.guards.lock().unwrap().is_empty());
    assert_eq!(registry.protocol_open(), (2, 0));
    echo_tcp(&mut first, b"first-after").await;
    if let Some((key, old)) = stale {
        // Recover the kernel identity before demonstrating that the later
        // relay too was never cancelled during failed preparation.
        control.cookies.lock().unwrap().insert(key, old);
    }
    echo_tcp(&mut second, b"second-after").await;
    let reservation = if overflow {
        control.guard_capacity.store(2, Ordering::SeqCst);
        let reservation = registry
            .prepare_termination_batch(&[first_id.clone(), second_id.clone()])
            .await
            .unwrap();
        assert_eq!(control.guards.lock().unwrap().len(), 2);
        Some(reservation)
    } else {
        None
    };
    registry.terminate(&first_id).await.unwrap();
    registry.terminate(&second_id).await.unwrap();
    drop(reservation);
    if overflow {
        assert!(
            control
                .guards
                .lock()
                .unwrap()
                .values()
                .all(|closed| *closed)
        );
    }
    first_task.await.unwrap().unwrap();
    second_task.await.unwrap().unwrap();
}
