use super::*;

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
        assert!(
            stream.get_ref().get_ref().nodelay().unwrap(),
            "SS upstream must not delay small records"
        );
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
        .items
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
        packet: b"metric-udp".to_vec().into(),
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
        .items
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
        .connect(selected.node.node().unwrap(), destination.into())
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
        .connect(selected.node.node().unwrap(), destination.into())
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
    let (tcp_destination, _tcp) = dns_tcp_echo().await;
    let (udp_destination, _udp) = dns_udp_echo().await;
    let dns = ProxyDnsTransport::new(selector.clone());
    let query = vec![1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        dns.exchange(tcp_destination, "proxy", query.clone(), true)
            .await
            .unwrap(),
        dns_response(&query)
    );
    assert_eq!(
        dns.exchange(udp_destination, "proxy", query.clone(), false)
            .await
            .unwrap(),
        dns_response(&query)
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
async fn health_reports_connection_http_and_timeout_stages_without_remote_payloads() {
    let node = ss_server("node", "2022-blake3-aes-128-gcm").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let _server = Tasks(vec![tokio::spawn(async move {
        let mut children = JoinSet::new();
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            children.spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                if request.starts_with(b"GET /timeout ") {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else if request.starts_with(b"GET /bad ") {
                    stream
                        .write_all(b"arbitrary secret server response\r\n")
                        .await
                        .unwrap();
                } else {
                    stream
                        .write_all(b"HTTP/1.1 503 secret server response\r\n\r\n")
                        .await
                        .unwrap();
                }
            });
        }
    })]);
    let probe = SsHealthProbe::default();
    for (path, expected) in [
        ("/failed", "health URL returned HTTP 503; expected 200-399"),
        ("/bad", "health URL returned an invalid HTTP status line"),
    ] {
        let error = probe
            .probe(
                Arc::new(node.config.clone()),
                &format!("http://{address}{path}"),
            )
            .await
            .unwrap_err();
        assert_eq!(health_error_message(&error), expected);
    }
    let error = probe
        .probe_target_with_timeout(
            ResolvedTarget::Proxy(Arc::new(node.config.clone())),
            &format!("http://{address}/timeout"),
            Duration::from_millis(200),
        )
        .await
        .unwrap_err();
    assert_eq!(
        health_error_message(&error),
        "health HTTP response through selected route: timed out"
    );

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut refused = node.config.clone();
    refused.address = closed.local_addr().unwrap().to_string();
    drop(closed);
    let error = probe
        .probe(Arc::new(refused), &format!("http://{address}/"))
        .await
        .unwrap_err();
    assert_eq!(
        health_error_message(&error),
        "Shadowsocks node DNS/TCP connection: connection refused"
    );
}

#[tokio::test]
async fn health_reports_unauthenticated_ss_response() {
    let mut node = ss_server("node", "2022-blake3-aes-128-gcm")
        .await
        .config
        .clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    node.address = listener.local_addr().unwrap().to_string();
    let _server = Tasks(vec![tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        stream.write_all(&[0; 128]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    })]);
    let error = SsHealthProbe::default()
        .probe(Arc::new(node), "http://127.0.0.1:80/")
        .await
        .unwrap_err();
    assert_eq!(
        health_error_message(&error),
        "health HTTP response through selected route: Shadowsocks response authentication failed; check cipher/key and server"
    );
}

#[tokio::test]
async fn provider_connection_does_not_clear_health_before_authenticated_response() {
    let node = ss_server("provider-health", "2022-blake3-aes-128-gcm").await;
    let manager = Arc::new(
        GroupManager::new(
            &groups(std::slice::from_ref(&node.config), LbStrategy::RoundRobin),
            std::slice::from_ref(&node.config),
        )
        .unwrap(),
    );
    manager.passive_failure(&node.config.name);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (request_sent, request_received) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let _server = Tasks(vec![tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        request_sent.send(()).unwrap();
        released.await.unwrap();
        stream
            .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    })]);
    let downloader = ProxyDownloader::new(Arc::new(StaticSelector(manager.clone())));
    let task = tokio::spawn(async move {
        downloader
            .download(&format!("http://{address}/"), "proxy")
            .await
    });
    timeout(Duration::from_secs(3), request_received)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        manager
            .health(&node.config.name)
            .unwrap()
            .consecutive_failures,
        1
    );
    release.send(()).unwrap();
    assert!(
        timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    // An origin HTTP error still proves that SS authenticated and relayed data.
    assert_eq!(
        manager
            .health(&node.config.name)
            .unwrap()
            .consecutive_failures,
        0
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
    for via in ["proxy", "DIRECT"] {
        for path in ["large", "redirect", "failed"] {
            assert!(
                downloader
                    .download(&format!("http://{address}/{path}"), via)
                    .await
                    .is_err(),
                "{via}/{path}"
            );
        }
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
    let certificate =
        CertificateDer::from(include_bytes!("../testdata/localhost-cert.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("../testdata/localhost-key.der").to_vec(),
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
        crate::proxy::transport::http_stream_with_roots(&ss, &node.config, &url, None)
            .await
            .is_err(),
        "untrusted fixture certificate accepted by public web PKI"
    );
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut stream =
        crate::proxy::transport::http_stream_with_roots(&ss, &node.config, &url, Some(roots))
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
