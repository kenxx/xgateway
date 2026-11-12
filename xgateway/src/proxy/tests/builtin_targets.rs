//! Built-in group members exercise actual loopback TCP, UDP, TLS and HTTP I/O.
use super::*;
use crate::{
    config::DnsUpstream,
    dns::{DnsEndpoint, stream::DnsStreamPool},
};
use std::collections::BTreeMap;

const WAIT: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(80);

fn selectable(nodes: &[NodeConfig], initial: &str) -> Arc<GroupManager> {
    let mut members = vec!["DIRECT".into(), "REJECT".into()];
    members.extend(nodes.iter().map(|node| node.name.clone()));
    Arc::new(
        GroupManager::new(
            &[GroupConfig {
                name: "proxy".into(),
                kind: GroupKind::Select {
                    members,
                    default: initial.into(),
                },
            }],
            nodes,
        )
        .unwrap(),
    )
}

async fn managed_builtin_tcp(
    manager: Arc<GroupManager>,
    registry: &Arc<SessionRegistry>,
    control: Arc<dyn FlowControl>,
    destination: SocketAddr,
) -> (TcpStream, String, JoinHandle<Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let downstream = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, client) = listener.accept().await.unwrap();
    let selected = StaticSelector(manager)
        .select("proxy", client, destination)
        .unwrap();
    let owner = registry
        .register_target(
            SessionProtocol::Tcp,
            client,
            destination,
            xgateway_common::group_target(0),
            "proxy",
            &selected.node,
            SessionAttribution::default(),
            control,
        )
        .unwrap();
    let id = registry.snapshot(false)[0].id.clone();
    let traffic = Traffic::selected("builtin-managed-tcp", selected.node.name());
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

#[tokio::test]
async fn tcp_accept_and_unauthenticated_response_do_not_clear_node_failure() {
    let mut node = ss_server("unverified-tcp", "2022-blake3-aes-128-gcm")
        .await
        .config
        .clone();
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    node.address = peer.local_addr().unwrap().to_string();
    let (header_sent, header_received) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let _peer = Tasks(vec![tokio::spawn(async move {
        let (mut stream, _) = peer.accept().await.unwrap();
        let mut header = [0; 1024];
        assert!(stream.read(&mut header).await.unwrap() > 0);
        header_sent.send(()).unwrap();
        released.await.unwrap();
        stream.write_all(&[0; 128]).await.unwrap();
    })]);
    let manager = selectable(std::slice::from_ref(&node), &node.name);
    manager.passive_failure(&node.name);
    let previous = manager.health(&node.name).unwrap();
    let registry = SessionRegistry::new("unverifiedhealth");
    let (client, id, task) = managed_builtin_tcp(
        manager.clone(),
        &registry,
        FixtureFlowControl::new(),
        "127.0.0.1:80".parse().unwrap(),
    )
    .await;
    timeout(WAIT, header_received).await.unwrap().unwrap();
    timeout(WAIT, async {
        while registry.get(&id).unwrap().state != SessionState::Active {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        manager.health(&node.name).unwrap().consecutive_failures,
        previous.consecutive_failures
    );
    assert_eq!(
        manager.health(&node.name).unwrap().last_error,
        previous.last_error
    );
    release.send(()).unwrap();
    assert!(timeout(WAIT, task).await.unwrap().unwrap().is_err());
    assert_eq!(
        manager.health(&node.name).unwrap().consecutive_failures,
        previous.consecutive_failures
    );
    drop(client);
}

#[tokio::test]
async fn tcp_authenticated_reply_clears_health_but_local_close_does_not() {
    let node = ss_server("verified-tcp", "2022-blake3-aes-128-gcm").await;
    let (destination, _echo) = tcp_echo().await;
    let manager = selectable(std::slice::from_ref(&node.config), &node.config.name);
    manager.passive_failure(&node.config.name);
    let registry = SessionRegistry::new("verifiedhealth");
    let (mut client, id, task) = managed_builtin_tcp(
        manager.clone(),
        &registry,
        FixtureFlowControl::new(),
        destination,
    )
    .await;
    timeout(WAIT, async {
        while registry.get(&id).unwrap().state != SessionState::Active {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        manager
            .health(&node.config.name)
            .unwrap()
            .consecutive_failures,
        1
    );
    echo_tcp(&mut client, b"authenticated plaintext").await;
    assert_eq!(
        manager
            .health(&node.config.name)
            .unwrap()
            .consecutive_failures,
        0
    );
    assert!(
        manager
            .health(&node.config.name)
            .unwrap()
            .last_error
            .is_none()
    );
    manager.passive_failure(&node.config.name);
    socket2::SockRef::from(&client)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(client);
    let _ = timeout(WAIT, task).await.unwrap().unwrap();
    assert_eq!(
        manager
            .health(&node.config.name)
            .unwrap()
            .consecutive_failures,
        1
    );
}

#[tokio::test]
async fn group_direct_tcp_transfers_bytes_keeps_existing_choice_and_terminates() {
    let (destination, _echo) = tcp_echo().await;
    let manager = selectable(&[], "DIRECT");
    let registry = SessionRegistry::new("builtintcpdirect");
    let control = FixtureFlowControl::new();
    let (mut stream, id, task) =
        managed_builtin_tcp(manager.clone(), &registry, control.clone(), destination).await;
    echo_tcp(&mut stream, b"direct-before").await;
    manager
        .set_selection_in_memory("proxy", Some("REJECT"))
        .unwrap();
    echo_tcp(&mut stream, b"direct-after").await;
    let row = registry.get(&id).unwrap();
    assert_eq!(row.node, "DIRECT");
    assert_eq!(row.attribution.node_definition_id, "builtin:DIRECT");
    assert_eq!(row.payload_from_client_total, 25);
    assert_eq!(row.payload_to_client_total, 25);
    assert_eq!(row.state, SessionState::Active);
    assert!(row.can_terminate);
    let ended = timeout(WAIT, registry.terminate(&id))
        .await
        .unwrap()
        .unwrap();
    assert!(ended.guard_installed);
    timeout(WAIT, task).await.unwrap().unwrap().unwrap();
    assert_eq!(registry.get(&id).unwrap().state, SessionState::Closed);
    assert_eq!(registry.counters().open, 0);
    let read = timeout(WAIT, stream.read(&mut [0])).await.unwrap();
    assert!(matches!(read, Ok(0)) || read.is_err());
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
async fn group_reject_tcp_opens_no_destination_and_does_not_change_node_health() {
    let unused = ss_server("builtin-reject-unused", "2022-blake3-aes-128-gcm").await;
    let manager = selectable(std::slice::from_ref(&unused.config), "REJECT");
    manager.passive_failure(&unused.config.name);
    let before = manager.health(&unused.config.name).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let registry = SessionRegistry::new("builtintcpreject");
    let (mut downstream, id, task) = managed_builtin_tcp(
        manager.clone(),
        &registry,
        FixtureFlowControl::new(),
        listener.local_addr().unwrap(),
    )
    .await;
    let error = timeout(WAIT, task).await.unwrap().unwrap().unwrap_err();
    assert!(is_rejected_target(&error));
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    let read = timeout(WAIT, downstream.read(&mut [0])).await.unwrap();
    assert!(matches!(read, Ok(0)) || read.is_err());
    let row = registry.get(&id).unwrap();
    assert_eq!(row.node, "REJECT");
    assert_eq!(row.state, SessionState::Closed);
    assert_eq!(row.payload_from_client_total, 0);
    assert_eq!(row.payload_to_client_total, 0);
    assert_eq!(registry.counters().open, 0);
    let after = manager.health(&unused.config.name).unwrap();
    assert_eq!(before.consecutive_failures, after.consecutive_failures);
    assert_eq!(before.available, after.available);
    assert_eq!(unused.tcp_count.load(Ordering::SeqCst), 0);
}

struct ManagedUdp {
    selector: Arc<ReloadableSelector>,
    registry: Arc<SessionRegistry>,
    control: Arc<FixtureFlowControl>,
    replies: Arc<dyn UdpReplies>,
    received: mpsc::UnboundedReceiver<(SocketAddr, SocketAddr, Vec<u8>)>,
    associations: HashMap<UdpKey, UdpAssociation>,
    tasks: JoinSet<(UdpKey, mpsc::Sender<PacketBuffer>)>,
}
impl ManagedUdp {
    fn new(manager: Arc<GroupManager>) -> Self {
        let (sent, received) = mpsc::unbounded_channel();
        Self {
            selector: Arc::new(ReloadableSelector(
                arc_swap::ArcSwap::from(manager),
                AtomicUsize::new(0),
            )),
            registry: SessionRegistry::new("builtinudp"),
            control: FixtureFlowControl::new(),
            replies: Arc::new(CapturedReplies(sent)),
            received,
            associations: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }
    fn send(&mut self, client: SocketAddr, destination: SocketAddr, bytes: &[u8]) {
        dispatch_udp_managed(
            OriginalDatagram {
                client,
                destination,
                packet: bytes.to_vec().into(),
            },
            "proxy",
            xgateway_common::group_target(0),
            self.selector.clone(),
            &SsClient::default(),
            Duration::from_secs(30),
            self.replies.clone(),
            &mut self.associations,
            &mut self.tasks,
            Some(self.registry.clone()),
            self.control.clone(),
        );
    }
    async fn receive(&mut self, client: SocketAddr, destination: SocketAddr, bytes: &[u8]) {
        assert_eq!(
            timeout(WAIT, self.received.recv()).await.unwrap().unwrap(),
            (destination, client, bytes.to_vec())
        );
    }
}

#[tokio::test]
async fn group_direct_udp_tracks_bytes_source_and_choice_until_explicit_termination() {
    let (destination, _echo) = udp_echo().await;
    let manager = selectable(&[], "DIRECT");
    let mut fixture = ManagedUdp::new(manager.clone());
    let client = "10.88.0.12:4701".parse().unwrap();
    fixture.send(client, destination, b"direct-one");
    fixture.receive(client, destination, b"direct-one").await;
    let old = fixture.registry.snapshot(false)[0].clone();
    manager
        .set_selection_in_memory("proxy", Some("REJECT"))
        .unwrap();
    fixture.send(client, destination, b"direct-two");
    fixture.receive(client, destination, b"direct-two").await;
    let row = fixture.registry.get(&old.id).unwrap();
    assert_eq!(row.node, "DIRECT");
    assert_eq!(row.payload_from_client_total, 20);
    assert_eq!(row.payload_to_client_total, 20);
    assert_eq!(fixture.selector.1.load(Ordering::SeqCst), 1);
    fixture.registry.terminate(&old.id).await.unwrap();
    fixture.send(client, destination, b"must-reject");
    assert!(timeout(QUIET, fixture.received.recv()).await.is_err());
    let new = fixture.registry.snapshot(false)[0].clone();
    assert_ne!(new.id, old.id);
    assert_eq!(new.node, "REJECT");
    assert_eq!(new.payload_from_client_total, 0);
    assert_eq!(new.payload_to_client_total, 0);
    fixture.registry.terminate(&new.id).await.unwrap();
    assert_eq!(fixture.registry.counters().open, 0);
}

#[tokio::test]
async fn group_reject_udp_is_pinned_until_new_tuple_expiry_or_termination() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = socket.local_addr().unwrap();
    let manager = selectable(&[], "REJECT");
    let mut fixture = ManagedUdp::new(manager.clone());
    let first = "10.88.0.12:4702".parse().unwrap();
    let second = "10.88.0.12:4703".parse().unwrap();
    fixture.send(first, destination, b"rejected-first");
    manager
        .set_selection_in_memory("proxy", Some("DIRECT"))
        .unwrap();
    fixture.send(first, destination, b"still-rejected");
    assert!(
        timeout(QUIET, socket.recv_from(&mut [0; 128]))
            .await
            .is_err()
    );
    assert!(timeout(QUIET, fixture.received.recv()).await.is_err());
    assert_eq!(fixture.selector.1.load(Ordering::SeqCst), 1);
    let rejected = fixture.registry.snapshot(false)[0].clone();
    assert_eq!(rejected.node, "REJECT");
    assert_eq!(rejected.payload_from_client_total, 0);

    fixture.send(second, destination, b"new-tuple-direct");
    let mut bytes = [0; 128];
    let (length, peer) = timeout(WAIT, socket.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..length], b"new-tuple-direct");
    socket.send_to(&bytes[..length], peer).await.unwrap();
    fixture
        .receive(second, destination, b"new-tuple-direct")
        .await;

    *fixture.associations[&(first, destination)]
        .last_client
        .lock()
        .unwrap() = Instant::now() - Duration::from_secs(31);
    // The kernel gives a post-idle flow a fresh incarnation before dispatch.
    fixture
        .control
        .cookies
        .lock()
        .unwrap()
        .insert((SessionProtocol::Udp, first, destination), 900);
    fixture.send(first, destination, b"expired-direct");
    let (length, peer) = timeout(WAIT, socket.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..length], b"expired-direct");
    socket.send_to(&bytes[..length], peer).await.unwrap();
    fixture.receive(first, destination, b"expired-direct").await;
    let renewed = fixture
        .registry
        .snapshot(false)
        .into_iter()
        .find(|r| r.client == first)
        .unwrap();
    assert_eq!(renewed.node, "DIRECT");
    assert_ne!(renewed.id, rejected.id);
    fixture.registry.terminate(&renewed.id).await.unwrap();
    manager
        .set_selection_in_memory("proxy", Some("REJECT"))
        .unwrap();
    fixture.send(first, destination, b"rejected-after-termination");
    assert!(timeout(QUIET, socket.recv_from(&mut bytes)).await.is_err());
    assert_eq!(fixture.selector.1.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn group_direct_udp_connected_socket_filters_foreign_source_packets() {
    let expected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let manager = selectable(&[], "DIRECT");
    let selected = StaticSelector(manager)
        .select("proxy", transport_client(), expected.local_addr().unwrap())
        .unwrap();
    let mut outbound = SsClient::default()
        .udp_target(&selected.node, expected.local_addr().unwrap().into())
        .await
        .unwrap();
    outbound.send(b"request").await.unwrap();
    let mut bytes = [0; 128];
    let (length, peer) = timeout(WAIT, expected.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..length], b"request");
    foreign.send_to(b"forged", peer).await.unwrap();
    let receiver = outbound.receiver();
    assert!(timeout(QUIET, receiver.recv(&mut bytes)).await.is_err());
    expected.send_to(b"authentic", peer).await.unwrap();
    let (length, control) = timeout(WAIT, receiver.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..length], b"authentic");
    assert!(outbound.accept_response(&control));
}

fn dns_query(id: u16) -> Vec<u8> {
    vec![(id >> 8) as u8, id as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}
fn dns_config(endpoint: &str) -> DnsUpstream {
    DnsUpstream {
        name: "builtin-fixture".into(),
        servers: vec![endpoint.into()],
        via: "proxy".into(),
        bootstrap: BTreeMap::new(),
    }
}
fn trusted_dns_pool() -> DnsStreamPool {
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots
        .add(tokio_rustls::rustls::pki_types::CertificateDer::from(
            include_bytes!("../testdata/localhost-cert.der").to_vec(),
        ))
        .unwrap();
    DnsStreamPool::with_roots(roots)
}

/// A counted local DNS endpoint with actual TLS and HTTP/2 where requested.
async fn encrypted_dns(
    protocol: &'static str,
) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>, Tasks) {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::convert::Infallible;
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            ServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        },
    };
    let certificate =
        CertificateDer::from(include_bytes!("../testdata/localhost-cert.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("../testdata/localhost-key.der").to_vec(),
    ));
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate], key)
    .unwrap();
    if protocol != "dot" {
        config.alpn_protocols = vec![b"h2".to_vec()];
    }
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let received = requests.clone();
    let task = tokio::spawn(async move {
        let mut children = JoinSet::new();
        loop {
            tokio::select! {
                incoming = listener.accept() => {
                    let (socket, _) = incoming.unwrap();
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    let received = received.clone();
                    children.spawn(async move {
                        let mut stream = acceptor.accept(socket).await.unwrap();
                        if protocol == "dot" {
                            while let Ok(length) = stream.read_u16().await {
                                let mut request = vec![0; usize::from(length)];
                                if stream.read_exact(&mut request).await.is_err() {break}
                                received.fetch_add(1, Ordering::SeqCst);
                                let answer = dns_response(&request);
                                if stream.write_u16(answer.len() as u16).await.is_err() {break}
                                if stream.write_all(&answer).await.is_err() {break}
                            }
                        } else {
                            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                                let received = received.clone();
                                async move {
                                    assert_eq!(request.method(), hyper::Method::POST);
                                    assert_eq!(request.uri().path(), "/dns-query");
                                    let packet = request.into_body().collect().await.unwrap().to_bytes();
                                    received.fetch_add(1, Ordering::SeqCst);
                                    Ok::<_, Infallible>(Response::builder()
                                        .header("Content-Type", "application/dns-message")
                                        .body(Full::new(Bytes::from(dns_response(&packet)))).unwrap())
                                }
                            });
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(stream), service).await;
                        }
                    });
                }
                Some(result) = children.join_next(), if !children.is_empty() => { result.unwrap(); }
            }
        }
    });
    (address, count, requests, Tasks(vec![task]))
}

#[tokio::test]
async fn group_direct_dns_udp_tcp_dot_doh_and_reject_switch_use_real_endpoints() {
    let (udp, udp_requests, _udp) = counted_dns_udp().await;
    let (tcp, tcp_count, tcp_requests, _tcp) = counted_dns_tcp().await;
    let (dot, dot_count, dot_requests, _dot) = encrypted_dns("dot").await;
    let (doh, doh_count, doh_requests, _doh) = encrypted_dns("doh").await;
    let request_counts = [udp_requests, tcp_requests, dot_requests, doh_requests];
    let manager = selectable(&[], "DIRECT");
    let mut dns = ProxyDnsTransport::new_recording(Arc::new(StaticSelector(manager.clone())));
    dns.streams = trusted_dns_pool();
    for (index, url) in [
        format!("udp://{udp}"),
        format!("tcp://{tcp}"),
        format!("tls://localhost:{}", dot.port()),
        format!("https://localhost:{}/dns-query", doh.port()),
    ]
    .into_iter()
    .enumerate()
    {
        manager
            .set_selection_in_memory("proxy", Some("DIRECT"))
            .unwrap();
        let endpoint = DnsEndpoint::parse(&url).unwrap();
        let mut config = dns_config(&url);
        config.bootstrap.insert(
            "localhost".into(),
            vec![std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let query = dns_query(100 + index as u16);
        assert_eq!(
            timeout(
                WAIT,
                dns.exchange_server(&endpoint, &config, query.clone(), false)
            )
            .await
            .unwrap()
            .unwrap(),
            dns_response(&query)
        );
        assert_eq!(
            timeout(
                WAIT,
                dns.exchange_server_preview(&endpoint, &config, query.clone(), false)
            )
            .await
            .unwrap()
            .unwrap(),
            dns_response(&query)
        );
        manager
            .set_selection_in_memory("proxy", Some("REJECT"))
            .unwrap();
        let error = timeout(
            WAIT,
            dns.exchange_server(&endpoint, &config, query.clone(), false),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(is_rejected_target(&error));
        let error = timeout(
            WAIT,
            dns.exchange_server_preview(&endpoint, &config, query, false),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(is_rejected_target(&error));
        // Count requests, rather than only accepts: a leak on a warm pooled
        // TCP/TLS/HTTP2 connection must fail this assertion as well.
        tokio::time::sleep(QUIET).await;
        assert_eq!(
            request_counts[index].load(Ordering::SeqCst),
            2,
            "REJECT must not send a query/datagram to {url}"
        );
    }
    assert_eq!(tcp_count.load(Ordering::SeqCst), 1);
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 8);
    for pair in attempts.as_chunks::<2>().0 {
        assert!(
            pair.iter()
                .all(|attempt| attempt.node.is_none() && attempt.node_definition_id.is_none())
        );
        assert_eq!(pair[0].status, "succeeded");
        assert_eq!(pair[0].error_code, None);
        assert_eq!(pair[1].status, "failed");
        assert_eq!(pair[1].error_code, Some("target_rejected"));
    }
    assert_eq!(dot_count.load(Ordering::SeqCst), 1);
    assert_eq!(doh_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn builtin_dns_previews_do_not_advance_live_round_robin_or_health() {
    let manager = Arc::new(
        GroupManager::new(
            &[GroupConfig {
                name: "proxy".into(),
                kind: GroupKind::Lb {
                    members: vec!["DIRECT".into(), "REJECT".into()],
                    strategy: LbStrategy::RoundRobin,
                    url: "http://example.com/".into(),
                    interval: Duration::from_secs(300),
                },
            }],
            &[],
        )
        .unwrap(),
    );
    let (destination, _echo) = dns_udp_echo().await;
    let dns = ProxyDnsTransport::new_recording(Arc::new(StaticSelector(manager.clone())));
    let query = dns_query(170);
    let before = manager.health("DIRECT");
    for _ in 0..2 {
        assert_eq!(
            timeout(
                WAIT,
                dns.exchange_preview(destination, "proxy", query.clone(), false)
            )
            .await
            .unwrap()
            .unwrap(),
            dns_response(&query)
        );
    }
    assert!(matches!(
        manager
            .select_target("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap(),
        ResolvedTarget::Direct
    ));
    let error = timeout(
        WAIT,
        dns.exchange_preview(destination, "proxy", query, false),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(is_rejected_target(&error));
    assert!(matches!(
        manager
            .select_target("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap(),
        ResolvedTarget::Reject
    ));
    let after = manager.health("DIRECT");
    assert_eq!(
        before.as_ref().map(|health| health.consecutive_failures),
        after.as_ref().map(|health| health.consecutive_failures)
    );
    assert_eq!(
        before.as_ref().and_then(|health| health.last_checked_at),
        after.as_ref().and_then(|health| health.last_checked_at)
    );
    let (attempts, _) = dns.preview_trace();
    assert_eq!(attempts.len(), 3);
    assert!(
        attempts
            .iter()
            .all(|attempt| attempt.node.is_none() && attempt.node_definition_id.is_none())
    );
}

#[tokio::test]
async fn dns_stream_pool_separates_ss_direct_and_reject_after_group_switches() {
    let node = ss_server("builtin-dns-pool", "2022-blake3-aes-128-gcm").await;
    let manager = selectable(std::slice::from_ref(&node.config), &node.config.name);
    let dns = ProxyDnsTransport::new(Arc::new(StaticSelector(manager.clone())));
    let (destination, accepts, requests, _echo) = counted_dns_tcp().await;
    let endpoint = DnsEndpoint::parse(&format!("tcp://{destination}")).unwrap();
    let config = dns_config(&format!("tcp://{destination}"));
    for (id, choice) in [
        (200, node.config.name.as_str()),
        (201, "DIRECT"),
        (202, "DIRECT"),
        (203, "REJECT"),
        (204, node.config.name.as_str()),
    ] {
        manager
            .set_selection_in_memory("proxy", Some(choice))
            .unwrap();
        let query = dns_query(id);
        let result = timeout(
            WAIT,
            dns.exchange_server(&endpoint, &config, query.clone(), false),
        )
        .await
        .unwrap();
        if choice == "REJECT" {
            assert!(is_rejected_target(&result.unwrap_err()));
            tokio::time::sleep(QUIET).await;
        } else {
            assert_eq!(result.unwrap(), dns_response(&query));
        }
        assert_eq!(
            node.tcp_count.load(Ordering::SeqCst),
            1,
            "choice {choice} reused another route's stream"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            if id == 200 { 1 } else { 2 },
            "SS and DIRECT must own separate pooled TCP connections"
        );
        assert_eq!(
            requests.load(Ordering::SeqCst),
            match id {
                200 => 1,
                201 => 2,
                202 | 203 => 3,
                _ => 4,
            },
            "REJECT must not send a query on a warm SS or DIRECT stream"
        );
    }
}

async fn counted_dns_tcp() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>, Tasks) {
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

async fn counted_dns_udp() -> (SocketAddr, Arc<AtomicUsize>, Tasks) {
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

#[tokio::test]
async fn direct_dns_hostname_without_bootstrap_fails_before_outbound_connection() {
    let (address, count, requests, _server) = encrypted_dns("dot").await;
    let manager = selectable(&[], "DIRECT");
    let dns = ProxyDnsTransport::new(Arc::new(StaticSelector(manager)));
    let url = format!("tls://localhost:{}", address.port());
    let error = timeout(
        WAIT,
        dns.exchange_server(
            &DnsEndpoint::parse(&url).unwrap(),
            &dns_config(&url),
            dns_query(300),
            false,
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(error.to_string().contains("requires bootstrap"));
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert_eq!(requests.load(Ordering::SeqCst), 0);
}

async fn provider_http() -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>, Tasks) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (sent, received) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut children = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut socket, _) = accepted.unwrap();
                    let sent = sent.clone();
                    children.spawn(async move {
                        let mut request = Vec::new();
                        while !request.ends_with(b"\r\n\r\n") {
                            request.push(socket.read_u8().await.unwrap());
                            assert!(request.len() < 8192);
                        }
                        sent.send(request).unwrap();
                        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nprovider-direct").await.unwrap();
                    });
                }
                Some(result) = children.join_next(), if !children.is_empty() => { result.unwrap(); }
            }
        }
    });
    (address, received, Tasks(vec![task]))
}

#[tokio::test]
async fn provider_group_direct_and_reject_and_direct_health_probe_send_expected_http() {
    let unused = ss_server("builtin-provider-unused", "2022-blake3-aes-128-gcm").await;
    let manager = selectable(std::slice::from_ref(&unused.config), "DIRECT");
    let downloader = ProxyDownloader::new(Arc::new(StaticSelector(manager.clone())));
    let (address, mut requests, _server) = provider_http().await;
    let url = format!("http://{address}/rules.yaml?fixture=1");
    assert_eq!(
        timeout(WAIT, downloader.download(&url, "proxy"))
            .await
            .unwrap()
            .unwrap(),
        b"provider-direct"
    );
    let request = timeout(WAIT, requests.recv()).await.unwrap().unwrap();
    assert!(request.starts_with(b"GET /rules.yaml?fixture=1 HTTP/1.1\r\n"));
    assert_eq!(
        timeout(WAIT, downloader.download(&url, "DIRECT"))
            .await
            .unwrap()
            .unwrap(),
        b"provider-direct"
    );
    let request = timeout(WAIT, requests.recv()).await.unwrap().unwrap();
    assert!(request.starts_with(b"GET /rules.yaml?fixture=1 HTTP/1.1\r\n"));
    manager
        .set_selection_in_memory("proxy", Some("REJECT"))
        .unwrap();
    let error = timeout(WAIT, downloader.download(&url, "proxy"))
        .await
        .unwrap()
        .unwrap_err();
    assert!(is_rejected_target(&error));
    assert!(timeout(QUIET, requests.recv()).await.is_err());
    timeout(WAIT, SsHealthProbe::default().probe_direct(&url))
        .await
        .unwrap()
        .unwrap();
    let request = timeout(WAIT, requests.recv()).await.unwrap().unwrap();
    assert!(request.starts_with(b"GET /rules.yaml?fixture=1 HTTP/1.1\r\n"));
    assert_eq!(unused.tcp_count.load(Ordering::SeqCst), 0);
    assert_eq!(unused.udp_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        manager
            .health(&unused.config.name)
            .unwrap()
            .consecutive_failures,
        0
    );
}
