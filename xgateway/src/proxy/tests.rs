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
    let key_length = if method.contains("aes-128") { 16 } else { 32 };
    let password = base64::engine::general_purpose::STANDARD.encode(vec![0x37; key_length]);
    let mut server = ServerConfig::new(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        password.clone(),
        method.parse().unwrap(),
    )
    .unwrap();
    let context = Context::new_shared(ServerType::Server);
    let listener = ProxyListener::bind(context.clone(), &server).await.unwrap();
    let address = listener.local_addr().unwrap();
    server.set_addr(address);
    let udp = ProxySocket::bind(context, &server).await.unwrap();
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
