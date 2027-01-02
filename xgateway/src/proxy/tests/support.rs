//! Shared local SS2022, echo, selector, and kernel-control fixtures.
use super::*;
use shadowsocks::{
    config::{ServerConfig, ServerType},
    context::Context,
    relay::{socks5::Address, tcprelay::ProxyListener, udprelay::ProxySocket},
};

pub(super) struct Tasks(pub(super) Vec<JoinHandle<()>>);
impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort()
        }
    }
}

pub(super) struct TestNode {
    pub(super) config: NodeConfig,
    pub(super) tcp_count: Arc<AtomicUsize>,
    pub(super) udp_count: Arc<AtomicUsize>,
    pub(super) _tasks: Tasks,
}
pub(super) async fn resolve(address: Address) -> SocketAddr {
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
pub(super) async fn ss_server(name: &str, method: &str) -> TestNode {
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
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut destination).await;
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
            prepared: Default::default(),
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

pub(super) async fn tcp_echo() -> (SocketAddr, Tasks) {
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
pub(super) async fn udp_echo() -> (SocketAddr, Tasks) {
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
pub(super) fn groups(nodes: &[NodeConfig], strategy: LbStrategy) -> Vec<GroupConfig> {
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

pub(super) struct CapturedReplies(
    pub(super) mpsc::UnboundedSender<(SocketAddr, SocketAddr, Vec<u8>)>,
);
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
pub(super) struct ReloadableSelector(
    pub(super) arc_swap::ArcSwap<GroupManager>,
    pub(super) AtomicUsize,
);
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

pub(super) struct DynamicUdpSelector {
    pub(super) table: ReloadableSelector,
    pub(super) idle: Mutex<Duration>,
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
pub(super) fn dynamic_udp_selector(node: &NodeConfig, idle: Duration) -> Arc<DynamicUdpSelector> {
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

#[derive(Default)]
pub(super) struct FixtureFlowControl {
    pub(super) cookies: Mutex<HashMap<(SessionProtocol, SocketAddr, SocketAddr), u64>>,
    pub(super) next_cookie: std::sync::atomic::AtomicU64,
    pub(super) guard_capacity: AtomicUsize,
    pub(super) guards: Mutex<HashMap<u64, bool>>,
}
impl FixtureFlowControl {
    pub(super) fn new() -> Arc<Self> {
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

pub(super) async fn managed_tcp_fixture(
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
                None,
            ),
        )
        .run(),
    );
    (downstream, id, task)
}
pub(super) async fn echo_tcp(stream: &mut TcpStream, data: &[u8]) {
    stream.write_all(data).await.unwrap();
    let mut response = vec![0; data.len()];
    timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, data);
}

pub(super) struct BlockedReplies {
    pub(super) entered: mpsc::UnboundedSender<()>,
    pub(super) release: Arc<tokio::sync::Semaphore>,
    pub(super) sent: mpsc::UnboundedSender<Vec<u8>>,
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

pub(super) fn dns_response(request: &[u8]) -> Vec<u8> {
    let mut response = hickory_proto::op::Message::from_vec(request).unwrap();
    response.metadata.message_type = hickory_proto::op::MessageType::Response;
    response.to_vec().unwrap()
}

pub(super) async fn dns_tcp_echo() -> (SocketAddr, Tasks) {
    let (address, _, _, tasks) = counted_dns_tcp().await;
    (address, tasks)
}

pub(super) async fn dns_udp_echo() -> (SocketAddr, Tasks) {
    let (address, _, tasks) = counted_dns_udp().await;
    (address, tasks)
}

pub(super) async fn counted_dns_tcp() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>, Tasks) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let accepts = count.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let received = requests.clone();
    let task = tokio::spawn(async move {
        let mut children = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut socket, _) = accepted.unwrap();
                    accepts.fetch_add(1, Ordering::SeqCst);
                    let received = received.clone();
                    children.spawn(async move {
                        while let Ok(length) = socket.read_u16().await {
                            let mut query = vec![0; usize::from(length)];
                            if socket.read_exact(&mut query).await.is_err() { break }
                            received.fetch_add(1, Ordering::SeqCst);
                            let response = dns_response(&query);
                            if socket.write_u16(response.len() as u16).await.is_err() { break }
                            if socket.write_all(&response).await.is_err() { break }
                        }
                    });
                }
                Some(result) = children.join_next(), if !children.is_empty() => { result.unwrap(); }
            }
        }
    });
    (address, count, requests, Tasks(vec![task]))
}

pub(super) async fn counted_dns_udp() -> (SocketAddr, Arc<AtomicUsize>, Tasks) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let received = requests.clone();
    let task = tokio::spawn(async move {
        let mut bytes = [0; 65_535];
        loop {
            let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
            received.fetch_add(1, Ordering::SeqCst);
            socket
                .send_to(&dns_response(&bytes[..length]), peer)
                .await
                .unwrap();
        }
    });
    (address, requests, Tasks(vec![task]))
}
