use super::*;

#[tokio::test]
async fn managed_udp_termination_preserves_shared_replies_and_reused_tuple_gets_new_id() {
    let node = ss_server("managed-udp", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = udp_echo().await;
    let selector: Arc<dyn NodeSelector> = Arc::new(StaticSelector(Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&node.config),
        )
        .unwrap(),
    )));
    let registry = SessionRegistry::new("managedudp");
    let control = FixtureFlowControl::new();
    let (send, mut receive) = mpsc::unbounded_channel();
    let replies: Arc<dyn UdpReplies> = Arc::new(CapturedReplies(send));
    let mut associations = HashMap::new();
    let mut tasks = JoinSet::new();
    let ss = SsClient::default();
    let first: SocketAddr = "10.88.0.12:4001".parse().unwrap();
    let second: SocketAddr = "10.88.0.12:4002".parse().unwrap();
    for client in [first, second] {
        dispatch_udp_managed(
            OriginalDatagram {
                client,
                destination,
                packet: b"start".to_vec().into(),
            },
            "proxy",
            xgateway_common::group_target(0),
            selector.clone(),
            &ss,
            Duration::from_secs(30),
            replies.clone(),
            &mut associations,
            &mut tasks,
            Some(registry.clone()),
            control.clone(),
        );
        assert_eq!(
            timeout(Duration::from_secs(3), receive.recv())
                .await
                .unwrap()
                .unwrap()
                .1,
            client
        );
    }
    let first_row = registry
        .snapshot(false)
        .into_iter()
        .find(|row| row.client == first)
        .unwrap();
    let second_id = registry
        .snapshot(false)
        .into_iter()
        .find(|row| row.client == second)
        .unwrap()
        .id;
    registry.terminate(&first_row.id).await.unwrap();
    assert_eq!(
        registry.get(&first_row.id).unwrap().state,
        SessionState::Closed
    );
    assert_eq!(
        registry.get(&second_id).unwrap().state,
        SessionState::Active
    );
    for client in [second, first] {
        dispatch_udp_managed(
            OriginalDatagram {
                client,
                destination,
                packet: b"after".to_vec().into(),
            },
            "proxy",
            xgateway_common::group_target(0),
            selector.clone(),
            &ss,
            Duration::from_secs(30),
            replies.clone(),
            &mut associations,
            &mut tasks,
            Some(registry.clone()),
            control.clone(),
        );
        let reply = timeout(Duration::from_secs(3), receive.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, (destination, client, b"after".to_vec()));
    }
    let renewed = registry
        .snapshot(false)
        .into_iter()
        .find(|row| row.client == first)
        .unwrap();
    assert_ne!(renewed.id, first_row.id);
    assert_ne!(renewed.flow_cookie, first_row.flow_cookie);
    assert!(
        registry
            .terminate(&first_row.id)
            .await
            .unwrap()
            .already_closed
    );
    assert_eq!(
        registry.get(&renewed.id).unwrap().state,
        SessionState::Active
    );
    assert_eq!(registry.counters().open, 2);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    assert_eq!(registry.counters().open, 0);
}

#[tokio::test]
async fn managed_udp_cancel_discards_callback_already_waiting_on_shared_reply_socket() {
    let node = ss_server("managed-late-udp", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = udp_echo().await;
    let selector: Arc<dyn NodeSelector> = Arc::new(StaticSelector(Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&node.config),
        )
        .unwrap(),
    )));
    let registry = SessionRegistry::new("managedlate");
    let control = FixtureFlowControl::new();
    let (entered, mut entering) = mpsc::unbounded_channel();
    let (sent, mut delivered) = mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let replies: Arc<dyn UdpReplies> = Arc::new(BlockedReplies {
        entered,
        release: release.clone(),
        sent,
    });
    let mut associations = HashMap::new();
    let mut tasks = JoinSet::new();
    let ss = SsClient::default();
    let client = "10.88.0.12:4003".parse().unwrap();
    let packet = |data: &[u8]| OriginalDatagram {
        client,
        destination,
        packet: data.to_vec().into(),
    };
    dispatch_udp_managed(
        packet(b"old"),
        "proxy",
        xgateway_common::group_target(0),
        selector.clone(),
        &ss,
        Duration::from_secs(30),
        replies.clone(),
        &mut associations,
        &mut tasks,
        Some(registry.clone()),
        control.clone(),
    );
    timeout(Duration::from_secs(3), entering.recv())
        .await
        .unwrap()
        .unwrap();
    let old_id = registry.snapshot(false)[0].id.clone();
    registry.terminate(&old_id).await.unwrap();
    release.add_permits(1);
    assert!(delivered.try_recv().is_err());
    dispatch_udp_managed(
        packet(b"new"),
        "proxy",
        xgateway_common::group_target(0),
        selector,
        &ss,
        Duration::from_secs(30),
        replies,
        &mut associations,
        &mut tasks,
        Some(registry.clone()),
        control,
    );
    assert_eq!(
        timeout(Duration::from_secs(3), delivered.recv())
            .await
            .unwrap()
            .unwrap(),
        b"new"
    );
    assert_ne!(registry.snapshot(false)[0].id, old_id);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[tokio::test]
async fn managed_udp_kernel_incarnation_change_replaces_actor_before_idle_timeout() {
    let node = ss_server("managed-cookie-change", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = udp_echo().await;
    let selector: Arc<dyn NodeSelector> = Arc::new(StaticSelector(Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&node.config),
        )
        .unwrap(),
    )));
    let registry = SessionRegistry::new("managedcookie");
    let control = FixtureFlowControl::new();
    let (send, mut receive) = mpsc::unbounded_channel();
    let replies: Arc<dyn UdpReplies> = Arc::new(CapturedReplies(send));
    let mut associations = HashMap::new();
    let mut tasks = JoinSet::new();
    let ss = SsClient::default();
    let client: SocketAddr = "10.88.0.12:4004".parse().unwrap();
    let packet = |data: &[u8]| OriginalDatagram {
        client,
        destination,
        packet: data.to_vec().into(),
    };
    dispatch_udp_managed(
        packet(b"old"),
        "proxy",
        xgateway_common::group_target(0),
        selector.clone(),
        &ss,
        Duration::from_secs(30),
        replies.clone(),
        &mut associations,
        &mut tasks,
        Some(registry.clone()),
        control.clone(),
    );
    timeout(Duration::from_secs(3), receive.recv())
        .await
        .unwrap()
        .unwrap();
    let old = registry.snapshot(false)[0].clone();
    control
        .cookies
        .lock()
        .unwrap()
        .insert((SessionProtocol::Udp, client, destination), 900);
    dispatch_udp_managed(
        packet(b"new"),
        "proxy",
        xgateway_common::group_target(0),
        selector,
        &ss,
        Duration::from_secs(30),
        replies,
        &mut associations,
        &mut tasks,
        Some(registry.clone()),
        control.clone(),
    );
    assert_eq!(
        timeout(Duration::from_secs(3), receive.recv())
            .await
            .unwrap()
            .unwrap()
            .2,
        b"new"
    );
    let current = registry
        .snapshot(false)
        .into_iter()
        .find(|row| row.flow_cookie == Some(900))
        .unwrap();
    assert_ne!(old.id, current.id);
    assert_eq!(
        control
            .cookies
            .lock()
            .unwrap()
            .get(&(SessionProtocol::Udp, client, destination)),
        Some(&900)
    );
    assert!(
        associations[&(client, destination)]
            .handle
            .as_ref()
            .unwrap()
            .accepting()
    );
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}
