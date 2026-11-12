use super::*;
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context,
    relay::udprelay::ProxySocket,
};

#[tokio::test]
async fn shortened_udp_timeout_expires_existing_actor_and_new_session_selects_new_node() {
    let first = ss_server("dynamic-first", "2022-blake3-aes-128-gcm").await;
    let second = ss_server("dynamic-second", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = udp_echo().await;
    let selector = dynamic_udp_selector(&first.config, Duration::from_secs(30));
    let (send, mut receive) = mpsc::unbounded_channel();
    let replies: Arc<dyn UdpReplies> = Arc::new(CapturedReplies(send));
    let mut sessions = HashMap::new();
    let mut tasks = JoinSet::new();
    let ss = SsClient::default();
    let packet = || OriginalDatagram {
        client: "10.88.0.12:2311".parse().unwrap(),
        destination,
        packet: b"dynamic".to_vec().into(),
    };
    dispatch_udp(
        packet(),
        "proxy",
        selector.clone(),
        &ss,
        Duration::from_secs(30),
        replies.clone(),
        &mut sessions,
        &mut tasks,
    );
    timeout(Duration::from_secs(3), receive.recv())
        .await
        .unwrap()
        .unwrap();
    *selector.idle.lock().unwrap() = Duration::from_millis(10);
    let (_, completed) = timeout(Duration::from_millis(1600), tasks.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(completed.is_closed());
    selector.table.0.store(Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&second.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&second.config),
        )
        .unwrap(),
    ));
    *selector.idle.lock().unwrap() = Duration::from_secs(30);
    dispatch_udp(
        packet(),
        "proxy",
        selector.clone(),
        &ss,
        Duration::from_secs(30),
        replies,
        &mut sessions,
        &mut tasks,
    );
    timeout(Duration::from_secs(3), receive.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.udp_count.load(Ordering::SeqCst), 1);
    assert_eq!(second.udp_count.load(Ordering::SeqCst), 1);
    assert_eq!(selector.table.1.load(Ordering::SeqCst), 2);
    tasks.abort_all();
}

#[tokio::test]
async fn expired_udp_tuple_cannot_reuse_node_while_actor_waits_for_reload_tick() {
    let first = ss_server("expiry-first", "2022-blake3-aes-128-gcm").await;
    let second = ss_server("expiry-second", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = udp_echo().await;
    let selector = dynamic_udp_selector(&first.config, Duration::from_secs(30));
    let (send, mut receive) = mpsc::unbounded_channel();
    let replies: Arc<dyn UdpReplies> = Arc::new(CapturedReplies(send));
    let mut sessions = HashMap::new();
    let mut tasks = JoinSet::new();
    let ss = SsClient::default();
    let client = "10.88.0.12:2312".parse().unwrap();
    let packet = || OriginalDatagram {
        client,
        destination,
        packet: b"expiry".to_vec().into(),
    };
    dispatch_udp(
        packet(),
        "proxy",
        selector.clone(),
        &ss,
        Duration::from_secs(30),
        replies.clone(),
        &mut sessions,
        &mut tasks,
    );
    timeout(Duration::from_secs(3), receive.recv())
        .await
        .unwrap()
        .unwrap();
    let association = &sessions[&(client, destination)];
    assert!(!association.sender.is_closed());
    *association.last_client.lock().unwrap() = Instant::now() - Duration::from_secs(1);
    *selector.idle.lock().unwrap() = Duration::from_millis(100);
    selector.table.0.store(Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&second.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&second.config),
        )
        .unwrap(),
    ));
    dispatch_udp(
        packet(),
        "proxy",
        selector.clone(),
        &ss,
        Duration::from_secs(30),
        replies,
        &mut sessions,
        &mut tasks,
    );
    timeout(Duration::from_secs(3), receive.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.udp_count.load(Ordering::SeqCst), 1);
    assert_eq!(second.udp_count.load(Ordering::SeqCst), 1);
    assert_eq!(selector.table.1.load(Ordering::SeqCst), 2);
    tasks.abort_all();
}

#[tokio::test]
async fn downstream_udp_pushes_do_not_extend_client_inactivity_timeout() {
    use base64::Engine;
    use shadowsocks::relay::udprelay::options::UdpSocketControlData;
    let password = base64::engine::general_purpose::STANDARD.encode([0x29; 16]);
    let server_config = ServerConfig::new(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        password.clone(),
        "2022-blake3-aes-128-gcm".parse().unwrap(),
    )
    .unwrap();
    let socket = ProxySocket::bind(Context::new_shared(ServerType::Server), &server_config)
        .await
        .unwrap();
    let address = socket.local_addr().unwrap();
    let _server = Tasks(vec![tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        let (_, client, destination, _, control) =
            socket.recv_from_with_ctrl(&mut buffer).await.unwrap();
        let mut response: UdpSocketControlData = control.unwrap();
        response.server_session_id = rand::random();
        for packet in 1..=25 {
            response.packet_id = packet;
            let _ = socket
                .send_to_with_ctrl(client, &destination, &response, b"push")
                .await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })]);
    let node = NodeConfig {
        prepared: Default::default(),
        name: "udp-push".into(),
        node_type: "ss2022".into(),
        address: address.to_string(),
        method: "2022-blake3-aes-128-gcm".into(),
        password,
    };
    let selector = dynamic_udp_selector(&node, Duration::from_millis(120));
    let (send, mut receive) = mpsc::unbounded_channel();
    let replies: Arc<dyn UdpReplies> = Arc::new(CapturedReplies(send));
    let mut sessions = HashMap::new();
    let mut tasks = JoinSet::new();
    let ss = SsClient::default();
    let packet = OriginalDatagram {
        client: "10.88.0.12:2313".parse().unwrap(),
        destination: "8.8.8.8:123".parse().unwrap(),
        packet: b"request".to_vec().into(),
    };
    dispatch_udp(
        packet,
        "proxy",
        selector,
        &ss,
        Duration::from_secs(30),
        replies,
        &mut sessions,
        &mut tasks,
    );
    assert_eq!(
        timeout(Duration::from_secs(3), receive.recv())
            .await
            .unwrap()
            .unwrap()
            .2,
        b"push"
    );
    let (_, sender) = timeout(Duration::from_millis(300), tasks.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(sender.is_closed());
    let mut replies = 1;
    while receive.try_recv().is_ok() {
        replies += 1
    }
    assert!(
        replies >= 3,
        "fixture must deliver continuing downstream traffic"
    );
}

#[tokio::test]
async fn udp_sticky_through_group_reload_both_lb_strategies_and_cancellation() {
    let first = ss_server("first", "2022-blake3-aes-128-gcm").await;
    let second = ss_server("second", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = udp_echo().await;
    for strategy in [LbStrategy::RoundRobin, LbStrategy::ConsistentHashing] {
        let first_table = Arc::new(
            GroupManager::new(
                &groups(std::slice::from_ref(&first.config), strategy),
                std::slice::from_ref(&first.config),
            )
            .unwrap(),
        );
        let selector = Arc::new(ReloadableSelector(
            arc_swap::ArcSwap::from(first_table),
            AtomicUsize::new(0),
        ));
        let ss = SsClient::default();
        let (send, mut receive) = mpsc::unbounded_channel();
        let replies: Arc<dyn UdpReplies> = Arc::new(CapturedReplies(send));
        let mut sessions = HashMap::new();
        let mut tasks = JoinSet::new();
        let client: SocketAddr = "10.88.0.12:45678".parse().unwrap();
        let packet = |bytes: &[u8]| OriginalDatagram {
            client,
            destination,
            packet: bytes.to_vec().into(),
        };
        let before = first.udp_count.load(Ordering::SeqCst);
        dispatch_udp(
            packet(b"before"),
            "proxy",
            selector.clone(),
            &ss,
            Duration::from_secs(60),
            replies.clone(),
            &mut sessions,
            &mut tasks,
        );
        let received = timeout(Duration::from_secs(3), receive.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, (destination, client, b"before".to_vec()));
        selector.0.store(Arc::new(
            GroupManager::new(
                &groups(std::slice::from_ref(&second.config), strategy),
                std::slice::from_ref(&second.config),
            )
            .unwrap(),
        ));
        dispatch_udp(
            packet(b"after"),
            "proxy",
            selector.clone(),
            &ss,
            Duration::from_secs(60),
            replies.clone(),
            &mut sessions,
            &mut tasks,
        );
        assert_eq!(
            timeout(Duration::from_secs(3), receive.recv())
                .await
                .unwrap()
                .unwrap()
                .2,
            b"after"
        );
        assert_eq!(selector.1.load(Ordering::SeqCst), 1);
        assert_eq!(first.udp_count.load(Ordering::SeqCst), before + 2);
        let other = OriginalDatagram {
            client: "10.88.0.12:45679".parse().unwrap(),
            destination,
            packet: b"new".to_vec().into(),
        };
        let before = second.udp_count.load(Ordering::SeqCst);
        dispatch_udp(
            other,
            "proxy",
            selector.clone(),
            &ss,
            Duration::from_secs(60),
            replies.clone(),
            &mut sessions,
            &mut tasks,
        );
        assert_eq!(
            timeout(Duration::from_secs(3), receive.recv())
                .await
                .unwrap()
                .unwrap()
                .2,
            b"new"
        );
        assert_eq!(selector.1.load(Ordering::SeqCst), 2);
        assert_eq!(second.udp_count.load(Ordering::SeqCst), before + 1);
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        assert!(
            sessions
                .values()
                .all(|association| association.sender.is_closed())
        );
    }
}

#[tokio::test]
async fn udp_idle_expiry_allows_new_node_and_old_completion_cannot_remove_replacement() {
    let first = ss_server("first", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = udp_echo().await;
    let table = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&first.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&first.config),
        )
        .unwrap(),
    );
    let selector = Arc::new(ReloadableSelector(
        arc_swap::ArcSwap::from(table),
        AtomicUsize::new(0),
    ));
    let (send, mut receive) = mpsc::unbounded_channel();
    let replies: Arc<dyn UdpReplies> = Arc::new(CapturedReplies(send));
    let mut sessions = HashMap::new();
    let mut tasks = JoinSet::new();
    let packet = || OriginalDatagram {
        client: "10.88.0.12:3456".parse().unwrap(),
        destination,
        packet: b"idle".to_vec().into(),
    };
    let ss = SsClient::default();
    dispatch_udp(
        packet(),
        "proxy",
        selector.clone(),
        &ss,
        Duration::from_millis(30),
        replies.clone(),
        &mut sessions,
        &mut tasks,
    );
    timeout(Duration::from_secs(3), receive.recv())
        .await
        .unwrap()
        .unwrap();
    let (old_key, old_sender) = timeout(Duration::from_secs(3), tasks.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(old_sender.is_closed());
    dispatch_udp(
        packet(),
        "proxy",
        selector.clone(),
        &ss,
        Duration::from_secs(60),
        replies,
        &mut sessions,
        &mut tasks,
    );
    assert!(!sessions[&old_key].sender.same_channel(&old_sender));
    assert_eq!(
        timeout(Duration::from_secs(3), receive.recv())
            .await
            .unwrap()
            .unwrap()
            .2,
        b"idle"
    );
    assert_eq!(selector.1.load(Ordering::SeqCst), 2);
    tasks.abort_all();
}
