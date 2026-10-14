use super::*;
use crate::{
    config::{GroupConfig, GroupKind, LbStrategy},
    dns::DnsTransport,
    group::HealthProbe,
    providers::ProviderDownloader,
};
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context,
    relay::{socks5::Address, tcprelay::ProxyListener, udprelay::ProxySocket},
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};

struct Tasks(Vec<JoinHandle<()>>);
impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort()
        }
    }
}

struct TestNode {
    config: NodeConfig,
    tcp_count: Arc<AtomicUsize>,
    udp_count: Arc<AtomicUsize>,
    _tasks: Tasks,
}
async fn resolve(address: Address) -> SocketAddr {
    match address {
        Address::SocketAddress(address) => address,
        Address::DomainNameAddress(host, port) => tokio::net::lookup_host((host.as_str(), port))
            .await
            .unwrap()
            .find(|a| a.is_ipv4())
            .unwrap(),
    }
}

/// An actual library SS2022 server forwards decrypted traffic to local echo/
/// DNS/HTTP fixtures. No fake encryption, mocked dialer, or internet is used.
async fn ss_server(name: &str, method: &str) -> TestNode {
    use base64::Engine;
    use shadowsocks::relay::udprelay::proxy_socket::ProxySocketError;
    let key_length = if method.contains("aes-128") { 16 } else { 32 };
    let password = base64::engine::general_purpose::STANDARD.encode(vec![0x37; key_length]);
    let mut server = ServerConfig::new(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        password.clone(),
        method.parse().unwrap(),
    )
    .unwrap();
    let context = Context::new_shared(ServerType::Server);
    let mut attempts = 0;
    let (listener, address, udp) = loop {
        attempts += 1;
        server.set_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap());
        let listener = ProxyListener::bind(context.clone(), &server).await.unwrap();
        let address = listener.local_addr().unwrap();
        server.set_addr(address);
        // A TCP ephemeral port may already belong to another UDP fixture.
        // Keep both sockets on the same port and select a new pair on collision.
        match ProxySocket::bind(context.clone(), &server).await {
            Ok(udp) => break (listener, address, udp),
            Err(ProxySocketError::IoError(error))
                if error.kind() == std::io::ErrorKind::AddrInUse && attempts < 64 => {}
            Err(error) => panic!("SS2022 UDP fixture bind failed: {error:?}"),
        }
    };
    let tcp_count = Arc::new(AtomicUsize::new(0));
    let udp_count = Arc::new(AtomicUsize::new(0));
    let count = tcp_count.clone();
    let tcp_task = tokio::spawn(async move {
        let mut children = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap(); count.fetch_add(1, Ordering::SeqCst);
                    children.spawn(async move {
                        let address = stream.handshake().await.unwrap();
                        let mut destination = TcpStream::connect(resolve(address).await).await.unwrap();
                        let _ = copy_bidirectional(&mut stream, &mut destination).await;
                    });
                },
                Some(_) = children.join_next(), if !children.is_empty() => {}
            }
        }
    });
    let count = udp_count.clone();
    let udp_task = tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        let server_id: u64 = rand::random();
        let mut packet_id = 0;
        loop {
            let (length, client, destination, _, control) =
                udp.recv_from_with_ctrl(&mut buffer).await.unwrap();
            let mut control = control.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket
                .connect(resolve(destination.clone()).await)
                .await
                .unwrap();
            socket.send(&buffer[..length]).await.unwrap();
            let length = timeout(Duration::from_secs(2), socket.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            packet_id += 1;
            control.server_session_id = server_id;
            control.packet_id = packet_id;
            udp.send_to_with_ctrl(client, &destination, &control, &buffer[..length])
                .await
                .unwrap();
        }
    });
    TestNode {
        config: NodeConfig {
            name: name.into(),
            node_type: "ss2022".into(),
            address: address.to_string(),
            method: method.into(),
            password,
        },
        tcp_count,
        udp_count,
        _tasks: Tasks(vec![tcp_task, udp_task]),
    }
}

async fn tcp_echo() -> (SocketAddr, Tasks) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut children = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    children.spawn(async move {let (mut read, mut write) = stream.split(); let _ = tokio::io::copy(&mut read, &mut write).await;});
                },
                Some(_) = children.join_next(), if !children.is_empty() => {}
            }
        }
    });
    (address, Tasks(vec![task]))
}
async fn udp_echo() -> (SocketAddr, Tasks) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        loop {
            let (length, client) = socket.recv_from(&mut buffer).await.unwrap();
            socket.send_to(&buffer[..length], client).await.unwrap();
        }
    });
    (address, Tasks(vec![task]))
}
fn groups(nodes: &[NodeConfig], strategy: LbStrategy) -> Vec<GroupConfig> {
    vec![GroupConfig {
        name: "proxy".into(),
        kind: GroupKind::Lb {
            members: nodes.iter().map(|n| n.name.clone()).collect(),
            strategy,
            url: "http://example.com/".into(),
            interval: Duration::from_secs(300),
        },
    }]
}

#[tokio::test]
async fn all_ss2022_methods_real_tcp_udp_and_tcp_half_close() {
    let (tcp_target, _tcp) = tcp_echo().await;
    let (udp_target, _udp) = udp_echo().await;
    for method in [
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    ] {
        let node = ss_server("test", method).await;
        let ss = SsClient::default();
        let mut stream = ss.connect(&node.config, tcp_target.into()).await.unwrap();
        let payload = vec![0x7c; 48_000];
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut answer = Vec::new();
        timeout(Duration::from_secs(3), stream.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer, payload, "{method}");
        let mut session = ss.udp(&node.config, udp_target.into()).await.unwrap();
        let receiver = session.receiver();
        let mut buffer = vec![0; 65_536];
        for payload in [b"first".as_slice(), b"second".as_slice(), &[0u8; 1200]] {
            session.send(payload).await.unwrap();
            let (length, control) = timeout(Duration::from_secs(3), receiver.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buffer[..length], payload);
            assert!(session.accept_response(&control));
            assert!(!session.accept_response(&control));
        }
        assert_eq!(node.tcp_count.load(Ordering::SeqCst), 1);
        assert_eq!(node.udp_count.load(Ordering::SeqCst), 3);
    }
}

#[tokio::test]
async fn ss_tcp_sends_destination_header_for_server_first_protocol() {
    let node = ss_server("node", "2022-blake3-aes-128-gcm").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let _server = Tasks(vec![tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"SSH-2.0-test\r\n").await.unwrap();
    })]);
    let mut stream = SsClient::default()
        .connect(&node.config, address.into())
        .await
        .unwrap();
    let mut banner = [0; 14];
    timeout(Duration::from_secs(3), stream.read_exact(&mut banner))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&banner, b"SSH-2.0-test\r\n");
}

#[tokio::test]
async fn plaintext_node_group_counters_include_live_tcp_and_udp() {
    let node = ss_server("metrics-node", "2022-blake3-aes-128-gcm").await;
    let group = "metrics-plaintext-fixture";
    let (destination, _tcp) = tcp_echo().await;
    let ss = SsClient::default();
    let traffic = Traffic::selected(group, &node.config.name);
    let stream = ss.connect(&node.config, destination.into()).await.unwrap();
    let mut stream = CountingStream::new(stream, traffic);
    let payload = vec![0x41; 48_000];
    stream.write_all(&payload).await.unwrap();
    let mut response = vec![0; payload.len()];
    timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, payload);
    let counters = traffic_snapshot()
        .into_iter()
        .find(|row| row.group == group)
        .unwrap();
    assert_eq!(
        (
            counters.hits,
            counters.bytes_from_client,
            counters.bytes_to_client
        ),
        (1, 48_000, 48_000)
    );
    let (destination, _udp) = udp_echo().await;
    let mut config = groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin);
    config[0].name = group.into();
    let selector: Arc<dyn NodeSelector> = Arc::new(StaticSelector(Arc::new(
        GroupManager::new(&config, std::slice::from_ref(&node.config)).unwrap(),
    )));
    let (send, mut receive) = mpsc::unbounded_channel();
    let replies: Arc<dyn UdpReplies> = Arc::new(CapturedReplies(send));
    let mut sessions = HashMap::new();
    let mut tasks = JoinSet::new();
    let packet = OriginalDatagram {
        client: "10.88.0.12:1234".parse().unwrap(),
        destination,
        packet: b"metric-udp".to_vec(),
    };
    dispatch_udp(
        packet,
        group,
        selector.clone(),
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
        b"metric-udp"
    );
    let counters = traffic_snapshot()
        .into_iter()
        .find(|row| row.group == group)
        .unwrap();
    assert_eq!(
        (
            counters.hits,
            counters.bytes_from_client,
            counters.bytes_to_client
        ),
        (2, 48_010, 48_010)
    );
    tasks.abort_all();
}

struct CapturedReplies(mpsc::UnboundedSender<(SocketAddr, SocketAddr, Vec<u8>)>);
impl UdpReplies for CapturedReplies {
    fn send<'a>(
        &'a self,
        source: SocketAddr,
        client: SocketAddr,
        packet: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.0.send((source, client, packet.to_vec())).unwrap();
            Ok(())
        })
    }
}
struct ReloadableSelector(arc_swap::ArcSwap<GroupManager>, AtomicUsize);
impl NodeSelector for ReloadableSelector {
    fn select(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SelectedNode> {
        self.1.fetch_add(1, Ordering::SeqCst);
        StaticSelector(self.0.load_full()).select(group, client, destination)
    }
}

struct DynamicUdpSelector {
    table: ReloadableSelector,
    idle: Mutex<Duration>,
}
impl NodeSelector for DynamicUdpSelector {
    fn select(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SelectedNode> {
        self.table.select(group, client, destination)
    }
    fn udp_idle(&self) -> Option<Duration> {
        Some(*self.idle.lock().unwrap())
    }
}
fn dynamic_udp_selector(node: &NodeConfig, idle: Duration) -> Arc<DynamicUdpSelector> {
    let table = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(node), LbStrategy::RoundRobin),
            std::slice::from_ref(node),
        )
        .unwrap(),
    );
    Arc::new(DynamicUdpSelector {
        table: ReloadableSelector(arc_swap::ArcSwap::from(table), AtomicUsize::new(0)),
        idle: Mutex::new(idle),
    })
}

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
        packet: b"dynamic".to_vec(),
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
        packet: b"expiry".to_vec(),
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
        packet: b"request".to_vec(),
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
            packet: bytes.to_vec(),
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
            packet: b"new".to_vec(),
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
        packet: b"idle".to_vec(),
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

#[tokio::test]
async fn existing_tcp_retains_node_after_atomic_group_replacement() {
    let first = ss_server("first", "2022-blake3-aes-128-gcm").await;
    let second = ss_server("second", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = tcp_echo().await;
    let table = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&first.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&first.config),
        )
        .unwrap(),
    );
    let selector = ReloadableSelector(arc_swap::ArcSwap::from(table), AtomicUsize::new(0));
    let selected = selector
        .select("proxy", transport_client(), destination)
        .unwrap();
    let ss = SsClient::default();
    let mut connection = ss
        .connect(&selected.node, destination.into())
        .await
        .unwrap();
    connection.write_all(b"before").await.unwrap();
    let mut buffer = [0; 6];
    connection.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"before");
    selector.0.store(Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&second.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&second.config),
        )
        .unwrap(),
    ));
    connection.write_all(b"after!").await.unwrap();
    connection.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"after!");
    let selected = selector
        .select("proxy", transport_client(), destination)
        .unwrap();
    let mut connection2 = ss
        .connect(&selected.node, destination.into())
        .await
        .unwrap();
    connection2.write_all(b"new!!!").await.unwrap();
    connection2.read_exact(&mut buffer).await.unwrap();
    assert_eq!(first.tcp_count.load(Ordering::SeqCst), 1);
    assert_eq!(second.tcp_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn proxied_dns_udp_tcp_and_provider_chunked_redirect_and_first_byte_health() {
    let node = ss_server("node", "2022-blake3-aes-256-gcm").await;
    let manager = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&node.config),
        )
        .unwrap(),
    );
    let selector: Arc<dyn NodeSelector> = Arc::new(StaticSelector(manager));
    let (tcp_destination, _tcp) = tcp_echo().await;
    let (udp_destination, _udp) = udp_echo().await;
    let dns = ProxyDnsTransport::new(selector.clone());
    let query = vec![1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        dns.exchange(tcp_destination, "proxy", query.clone(), true)
            .await
            .unwrap(),
        query
    );
    assert_eq!(
        dns.exchange(udp_destination, "proxy", query.clone(), false)
            .await
            .unwrap(),
        query
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let http = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            if request.starts_with(b"GET /redirect ") {
                stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /chunked?q=1\r\nContent-Length: 0\r\n\r\n").await.unwrap();
            } else if request.starts_with(b"GET /chunked?q=1 ") {
                stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n3\r\ning\r\n0\r\n\r\n").await.unwrap();
            } else {
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        }
    });
    let _http = Tasks(vec![http]);
    let downloader = ProxyDownloader::new(selector);
    assert_eq!(
        downloader
            .download(&format!("http://{address}/redirect"), "proxy")
            .await
            .unwrap(),
        b"testing"
    );
    let delay = SsHealthProbe::default()
        .probe(
            Arc::new(node.config.clone()),
            &format!("http://{address}/health"),
        )
        .await
        .unwrap();
    assert!(delay < Duration::from_secs(3));
    assert_eq!(node.tcp_count.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn health_measures_first_byte_before_delayed_status_headers() {
    let node = ss_server("node", "2022-blake3-aes-128-gcm").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let _server = Tasks(vec![tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        stream.write_all(b"H").await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(180)).await;
        stream
            .write_all(b"TTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    })]);
    let start = std::time::Instant::now();
    let latency = SsHealthProbe::default()
        .probe(Arc::new(node.config.clone()), &format!("http://{address}/"))
        .await
        .unwrap();
    assert!(start.elapsed() >= Duration::from_millis(180));
    assert!(
        latency < Duration::from_millis(150),
        "first-byte latency {latency:?} included delayed headers"
    );
}

#[tokio::test]
async fn provider_rejects_bad_status_oversized_and_non_http_redirects() {
    let node = ss_server("node", "2022-blake3-aes-128-gcm").await;
    let manager = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&node.config),
        )
        .unwrap(),
    );
    let downloader = ProxyDownloader::new(Arc::new(StaticSelector(manager)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let _server = Tasks(vec![tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            let response: &[u8] = if request.starts_with(b"GET /large ") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n"
            } else if request.starts_with(b"GET /redirect ") {
                b"HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\n\r\n"
            } else {
                b"HTTP/1.1 500 Failed\r\nContent-Length: 0\r\n\r\n"
            };
            stream.write_all(response).await.unwrap();
        }
    })]);
    for path in ["large", "redirect", "failed"] {
        assert!(
            downloader
                .download(&format!("http://{address}/{path}"), "proxy")
                .await
                .is_err(),
            "{path}"
        );
    }
}

#[tokio::test]
async fn https_over_real_ss_verifies_tls_certificates() {
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            RootCertStore, ServerConfig as TlsServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        },
    };
    // Public fixture key/certificate, for localhost tests only. Normal HTTP(S)
    // transport always builds the public web PKI trust store.
    let certificate = CertificateDer::from(include_bytes!("testdata/localhost-cert.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("testdata/localhost-key.der").to_vec(),
    ));
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let server_config = TlsServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let _server = Tasks(vec![tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let Ok(mut stream) = acceptor.accept(socket).await else {
                continue;
            };
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecure",
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        }
    })]);
    let node = ss_server("tls-node", "2022-blake3-aes-128-gcm").await;
    let url = reqwest::Url::parse(&format!("https://{address}/")).unwrap();
    let ss = SsClient::default();
    assert!(
        transport::http_stream_with_roots(&ss, &node.config, &url, None)
            .await
            .is_err(),
        "untrusted fixture certificate accepted by public web PKI"
    );
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut stream = transport::http_stream_with_roots(&ss, &node.config, &url, Some(roots))
        .await
        .unwrap();
    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.ends_with(b"\r\n\r\nsecure"));
    assert_eq!(node.tcp_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unreachable_node_fails_instead_of_leaking_direct_dns() {
    let mut node = ss_server("node", "2022-blake3-aes-128-gcm")
        .await
        .config
        .clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    node.address = listener.local_addr().unwrap().to_string();
    drop(listener);
    let (destination, _echo) = tcp_echo().await;
    let manager = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node), LbStrategy::RoundRobin),
            &[node],
        )
        .unwrap(),
    );
    let transport = ProxyDnsTransport::new(Arc::new(StaticSelector(manager.clone())));
    assert!(
        transport
            .exchange(destination, "proxy", vec![0; 12], true)
            .await
            .is_err()
    );
    assert_eq!(manager.health("node").unwrap().consecutive_failures, 1);
}

#[tokio::test]
#[ignore = "requires CAP_NET_ADMIN; enable with cargo test --ignored privileged_transparent_listener"]
async fn privileged_transparent_listener_marks_and_cancellation() {
    let node = ss_server("node", "2022-blake3-aes-128-gcm").await;
    let manager = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&node.config),
        )
        .unwrap(),
    );
    let proxy = ProxyServer::bind(
        "proxy".into(),
        2,
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(StaticSelector(manager)),
        Duration::from_secs(180),
    )
    .await
    .unwrap();
    let address = proxy.local_addr().unwrap();
    let client = TcpStream::connect(address).await.unwrap();
    let (accepted, _) = proxy.tcp.accept().await.unwrap();
    assert_eq!(
        transparent::original_tcp_destination(&accepted, 2).unwrap(),
        address
    );
    drop(accepted);
    drop(client);
    let (sender, receiver) = watch::channel(false);
    let running = tokio::spawn(proxy.run(receiver));
    sender.send(true).unwrap();
    timeout(Duration::from_secs(3), running)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[derive(Default)]
struct FixtureFlowControl {
    cookies: Mutex<HashMap<(SessionProtocol, SocketAddr, SocketAddr), u64>>,
    next_cookie: std::sync::atomic::AtomicU64,
    guard_capacity: AtomicUsize,
    guards: Mutex<HashMap<u64, bool>>,
}
impl FixtureFlowControl {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_cookie: std::sync::atomic::AtomicU64::new(1),
            guard_capacity: AtomicUsize::new(32),
            ..Default::default()
        })
    }
}
impl FlowControl for FixtureFlowControl {
    fn flow_cookie(
        &self,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        _: u16,
    ) -> Result<Option<u64>> {
        let mut cookies = self.cookies.lock().unwrap();
        Ok(Some(
            *cookies
                .entry((protocol, client, destination))
                .or_insert_with(|| self.next_cookie.fetch_add(1, Ordering::SeqCst)),
        ))
    }
    fn tcp_termination_supported(&self) -> bool {
        true
    }
    fn udp_termination_supported(&self) -> bool {
        true
    }
    fn prepare_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
        let mut guards = self.guards.lock().unwrap();
        if guards.len() >= self.guard_capacity.load(Ordering::SeqCst) {
            bail!("guard_capacity_exhausted")
        }
        let cookies = self.cookies.lock().unwrap();
        if cookies.get(&(identity.protocol, identity.client, identity.destination))
            != Some(&identity.cookie)
        {
            bail!("stale_flow_cookie")
        }
        guards.insert(identity.cookie, false);
        Ok(())
    }
    fn prepare_tcp_termination_owned(&self, identity: &FlowIdentity) -> Result<bool> {
        if self.guards.lock().unwrap().contains_key(&identity.cookie) {
            return Ok(false);
        }
        self.prepare_tcp_termination(identity)?;
        Ok(true)
    }
    fn cancel_tcp_reservation(&self, identity: &FlowIdentity) -> Result<bool> {
        let mut guards = self.guards.lock().unwrap();
        if guards.get(&identity.cookie) == Some(&false) {
            guards.remove(&identity.cookie);
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn invalidate_flow(&self, identity: &FlowIdentity) -> Result<bool> {
        let mut cookies = self.cookies.lock().unwrap();
        let key = (identity.protocol, identity.client, identity.destination);
        if cookies.get(&key) != Some(&identity.cookie) {
            return Ok(false);
        }
        cookies.remove(&key);
        Ok(true)
    }
    fn finish_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
        *self
            .guards
            .lock()
            .unwrap()
            .get_mut(&identity.cookie)
            .unwrap() = true;
        Ok(())
    }
}

async fn managed_tcp_fixture(
    registry: &Arc<SessionRegistry>,
    control: Arc<dyn FlowControl>,
    node: &NodeConfig,
    destination: SocketAddr,
) -> (TcpStream, String, JoinHandle<Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let downstream = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, client) = listener.accept().await.unwrap();
    let selected = StaticSelector(Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(node), LbStrategy::RoundRobin),
            std::slice::from_ref(node),
        )
        .unwrap(),
    ))
    .select("proxy", client, destination)
    .unwrap();
    let owner = registry
        .register(
            SessionProtocol::Tcp,
            client,
            destination,
            xgateway_common::group_target(0),
            "proxy",
            node,
            SessionAttribution {
                config_generation: Some(17),
                ..Default::default()
            },
            control,
        )
        .unwrap();
    let id = registry
        .snapshot(false)
        .into_iter()
        .find(|row| row.client == client)
        .unwrap()
        .id;
    let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    let traffic = Traffic::selected("managed-tcp-fixture", &node.name);
    let handle = owner.handle();
    let task = tokio::spawn(
        SessionTask::new(
            owner,
            tcp_session(
                stream,
                destination,
                selected,
                SsClient::default(),
                traffic,
                handle,
            ),
        )
        .run(),
    );
    (downstream, id, task)
}
async fn echo_tcp(stream: &mut TcpStream, data: &[u8]) {
    stream.write_all(data).await.unwrap();
    let mut response = vec![0; data.len()];
    timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, data);
}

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
                packet: b"start".to_vec(),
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
                packet: b"after".to_vec(),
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

struct BlockedReplies {
    entered: mpsc::UnboundedSender<()>,
    release: Arc<tokio::sync::Semaphore>,
    sent: mpsc::UnboundedSender<Vec<u8>>,
}
impl UdpReplies for BlockedReplies {
    fn send<'a>(
        &'a self,
        _: SocketAddr,
        _: SocketAddr,
        packet: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let _ = self.entered.send(());
            let _permit = self.release.acquire().await.unwrap();
            let _ = self.sent.send(packet.to_vec());
            Ok(())
        })
    }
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
        packet: data.to_vec(),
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
        packet: data.to_vec(),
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

#[tokio::test]
async fn group_dns_preview_uses_real_ss_without_advancing_live_round_robin_or_health() {
    let first = ss_server("preview-first", "2022-blake3-aes-128-gcm").await;
    let second = ss_server("preview-second", "2022-blake3-aes-128-gcm").await;
    let nodes = [first.config.clone(), second.config.clone()];
    let manager =
        Arc::new(GroupManager::new(&groups(&nodes, LbStrategy::RoundRobin), &nodes).unwrap());
    let (tcp_destination, _tcp) = tcp_echo().await;
    let (udp_destination, _udp) = udp_echo().await;
    // Advance the live scheduler once. A diagnostic copy should start at the
    // captured second candidate and leave this next live choice untouched.
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        "preview-first"
    );
    manager.passive_failure("preview-second");
    manager.passive_failure("preview-second");
    let before = manager.health("preview-second").unwrap();
    let dns = ProxyDnsTransport::new_recording(Arc::new(StaticSelector(manager.clone())));
    let query = vec![1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for (server, tcp) in [(tcp_destination, true), (udp_destination, false)] {
        assert_eq!(
            dns.exchange_preview(server, "proxy", query.clone(), tcp)
                .await
                .unwrap(),
            query
        );
    }
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 2);
    for attempt in &attempts {
        assert_eq!(attempt.node.as_deref(), Some("preview-second"));
        assert_eq!(attempt.via, "proxy");
        assert_eq!(attempt.status, "succeeded");
        assert_eq!(attempt.error_code, None);
        assert_eq!(
            attempt.node_definition_id.as_deref(),
            Some(node_definition_id(&second.config).as_str())
        );
    }
    assert_eq!(
        (attempts[0].server, attempts[0].protocol),
        (tcp_destination, "tcp")
    );
    assert_eq!(
        (attempts[1].server, attempts[1].protocol),
        (udp_destination, "udp")
    );
    let serialized = serde_json::to_string(&attempts).unwrap();
    assert!(!serialized.contains(&second.config.password));
    let after = manager.health("preview-second").unwrap();
    assert_eq!(
        (after.available, after.consecutive_failures, after.latency),
        (
            before.available,
            before.consecutive_failures,
            before.latency
        )
    );
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        "preview-second"
    );
    assert_eq!(first.tcp_count.load(Ordering::SeqCst), 0);
    assert_eq!(first.udp_count.load(Ordering::SeqCst), 0);
    assert_eq!(second.tcp_count.load(Ordering::SeqCst), 1);
    assert_eq!(second.udp_count.load(Ordering::SeqCst), 1);
    assert!(
        !traffic_snapshot()
            .iter()
            .any(|row| row.node == "preview-first" || row.node == "preview-second")
    );
}

#[tokio::test]
async fn group_dns_preview_connection_failure_does_not_publish_passive_health() {
    let node = ss_server("preview-failed", "2022-blake3-aes-128-gcm").await;
    let mut config = node.config.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.address = listener.local_addr().unwrap().to_string();
    drop(listener);
    let manager = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&config), LbStrategy::RoundRobin),
            std::slice::from_ref(&config),
        )
        .unwrap(),
    );
    let dns = ProxyDnsTransport::new_recording(Arc::new(StaticSelector(manager.clone())));
    assert!(
        dns.exchange_preview("127.0.0.1:53".parse().unwrap(), "proxy", vec![0; 12], true)
            .await
            .is_err()
    );
    let health = manager.health("preview-failed").unwrap();
    assert!(health.available);
    assert_eq!(health.consecutive_failures, 0);
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].node.as_deref(), Some("preview-failed"));
    assert_eq!(attempts[0].status, "failed");
    assert_eq!(attempts[0].error_code, Some("transport_failed"));
}

#[tokio::test]
async fn recording_dns_transport_records_direct_diagnostics_and_excludes_business_exchanges() {
    let nodes = [
        crate::config::Config::parse(include_str!("../../../config.example.yaml"))
            .unwrap()
            .nodes
            .remove(0),
    ];
    let manager =
        Arc::new(GroupManager::new(&groups(&nodes, LbStrategy::RoundRobin), &nodes).unwrap());
    let dns = ProxyDnsTransport::new_recording(Arc::new(StaticSelector(manager)));
    let (server, _echo) = tcp_echo().await;
    let query = vec![1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        dns.exchange(server, "DIRECT", query.clone(), true)
            .await
            .unwrap(),
        query
    );
    assert!(dns.preview_trace().0.is_empty());
    assert_eq!(
        dns.exchange_preview(server, "DIRECT", query.clone(), true)
            .await
            .unwrap(),
        query
    );
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].via, "DIRECT");
    assert_eq!(attempts[0].protocol, "tcp");
    assert_eq!(attempts[0].status, "succeeded");
    assert!(attempts[0].node.is_none());
    assert!(attempts[0].node_definition_id.is_none());
}

#[tokio::test]
async fn cancelled_dns_preview_keeps_actual_node_without_changing_live_health_or_rr() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut nodes = crate::config::Config::parse(include_str!("../../../config.example.yaml"))
        .unwrap()
        .nodes;
    nodes[0].address = listener.local_addr().unwrap().to_string();
    let manager =
        Arc::new(GroupManager::new(&groups(&nodes, LbStrategy::RoundRobin), &nodes).unwrap());
    let dns = Arc::new(ProxyDnsTransport::new_recording(Arc::new(StaticSelector(
        manager.clone(),
    ))));
    let (ready, accepted) = tokio::sync::oneshot::channel();
    let upstream = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = ready.send(());
        let mut buffer = [0u8; 4096];
        while socket.read(&mut buffer).await.unwrap_or(0) > 0 {}
    });
    let diagnostic = dns.clone();
    let task = tokio::spawn(async move {
        diagnostic
            .exchange_preview("1.1.1.1:53".parse().unwrap(), "proxy", vec![0; 12], true)
            .await
    });
    timeout(Duration::from_secs(3), accepted)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].node.as_deref(), Some(nodes[0].name.as_str()));
    assert_eq!(attempts[0].status, "failed");
    assert_eq!(attempts[0].error_code, Some("diagnostic_cancelled"));
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        nodes[0].name
    );
    assert_eq!(
        manager.health(&nodes[0].name).unwrap().consecutive_failures,
        0
    );
    upstream.abort();
    let _ = upstream.await;
}

#[tokio::test]
async fn diagnostic_requires_explicit_selector_and_never_uses_mutating_select_as_fallback() {
    let node = ss_server("preview-selector", "2022-blake3-aes-128-gcm").await;
    let manager = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&node.config),
        )
        .unwrap(),
    );
    let selector = Arc::new(ReloadableSelector(
        arc_swap::ArcSwap::from(manager),
        AtomicUsize::new(0),
    ));
    let dns = ProxyDnsTransport::new_recording(selector.clone());
    let error = dns
        .exchange_preview("127.0.0.1:53".parse().unwrap(), "proxy", vec![0; 12], false)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("diagnostic_transport_unavailable")
    );
    assert_eq!(selector.1.load(Ordering::SeqCst), 0);
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].node, None);
    assert_eq!(attempts[0].error_code, Some("node_selection_failed"));
}

#[tokio::test]
async fn tcp_batch_guard_overflow_rolls_back_first_reservation_and_both_relays_continue() {
    let node = ss_server("batch-overflow", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = tcp_echo().await;
    let registry = SessionRegistry::new("batchoverflow");
    let control = FixtureFlowControl::new();
    control.guard_capacity.store(1, Ordering::SeqCst);
    let (mut first, first_id, first_task) =
        managed_tcp_fixture(&registry, control.clone(), &node.config, destination).await;
    let (mut second, second_id, second_task) =
        managed_tcp_fixture(&registry, control.clone(), &node.config, destination).await;
    echo_tcp(&mut first, b"first-before").await;
    echo_tcp(&mut second, b"second-before").await;
    let error = registry
        .prepare_termination_batch(&[first_id.clone(), second_id.clone()])
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("guard_capacity"));
    assert!(control.guards.lock().unwrap().is_empty());
    assert_eq!(registry.protocol_open(), (2, 0));
    echo_tcp(&mut first, b"first-after").await;
    echo_tcp(&mut second, b"second-after").await;
    control.guard_capacity.store(2, Ordering::SeqCst);
    let reservation = registry
        .prepare_termination_batch(&[first_id.clone(), second_id.clone()])
        .await
        .unwrap();
    assert_eq!(control.guards.lock().unwrap().len(), 2);
    registry.terminate(&first_id).await.unwrap();
    registry.terminate(&second_id).await.unwrap();
    drop(reservation);
    assert!(
        control
            .guards
            .lock()
            .unwrap()
            .values()
            .all(|closed| *closed)
    );
    first_task.await.unwrap().unwrap();
    second_task.await.unwrap().unwrap();
}
#[tokio::test]
async fn tcp_batch_later_stale_cookie_preserves_first_connection_and_releases_its_guard() {
    let node = ss_server("batch-stale", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = tcp_echo().await;
    let registry = SessionRegistry::new("batchstale");
    let control = FixtureFlowControl::new();
    let (mut first, first_id, first_task) =
        managed_tcp_fixture(&registry, control.clone(), &node.config, destination).await;
    let (mut second, second_id, second_task) =
        managed_tcp_fixture(&registry, control.clone(), &node.config, destination).await;
    echo_tcp(&mut first, b"first-before").await;
    echo_tcp(&mut second, b"second-before").await;
    let second_row = registry.get(&second_id).unwrap();
    let key = (
        second_row.protocol,
        second_row.client,
        second_row.destination,
    );
    let old = control.cookies.lock().unwrap().insert(key, 900).unwrap();
    let error = registry
        .prepare_termination_batch(&[first_id.clone(), second_id.clone()])
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("flow_incarnation_changed"));
    assert!(control.guards.lock().unwrap().is_empty());
    assert_eq!(registry.protocol_open(), (2, 0));
    echo_tcp(&mut first, b"not-cancelled").await;
    control.cookies.lock().unwrap().insert(key, old);
    // Recover the fixture's original kernel identity, then demonstrate that
    // the later TCP task too was never cancelled during preparation failure.
    echo_tcp(&mut second, b"also-not-cancelled").await;
    registry.terminate(&first_id).await.unwrap();
    registry.terminate(&second_id).await.unwrap();
    first_task.await.unwrap().unwrap();
    second_task.await.unwrap().unwrap();
}
