//! Upstream protocols use real encrypted SS relays independently of client DNS.
use super::*;
use crate::{
    config::DnsUpstream,
    dns::{DirectDnsTransport, DnsEndpoint, stream::DnsStreamPool},
};
use bytes::Bytes;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, RecordType},
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{collections::BTreeMap, convert::Infallible};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    },
};

fn query(id: u16) -> Vec<u8> {
    let mut request = Message::new(id, MessageType::Query, OpCode::Query);
    request.add_query(Query::query(
        Name::from_ascii("fixture.test").unwrap(),
        RecordType::A,
    ));
    request.to_vec().unwrap()
}

fn response(request: &[u8]) -> Vec<u8> {
    let mut answer = Message::from_vec(request).unwrap();
    answer.metadata.message_type = MessageType::Response;
    answer.to_vec().unwrap()
}

fn upstream(endpoint: &str, via: &str) -> DnsUpstream {
    DnsUpstream {
        name: "fixture".into(),
        servers: vec![endpoint.into()],
        via: via.into(),
        bootstrap: BTreeMap::new(),
    }
}

fn manager(nodes: &[NodeConfig]) -> Arc<GroupManager> {
    Arc::new(GroupManager::new(&groups(nodes, LbStrategy::RoundRobin), nodes).unwrap())
}

fn trusted_pool() -> DnsStreamPool {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            include_bytes!("../testdata/localhost-cert.der").to_vec(),
        ))
        .unwrap();
    DnsStreamPool::with_roots(roots)
}

/// Accept TLS on loopback and echo framed DNS or a DoH POST. The certificate
/// names localhost, so dialing a bootstrap IP must preserve the TLS hostname.
async fn tls_dns(protocol: &'static str) -> (SocketAddr, Tasks) {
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
    config.alpn_protocols = match protocol {
        "h2" => vec![b"h2".to_vec()],
        "http1" => vec![b"http/1.1".to_vec()],
        _ => Vec::new(),
    };
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut children = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (socket, _) = accepted.unwrap();
                    let acceptor = acceptor.clone();
                    children.spawn(async move {
                        let mut stream = acceptor.accept(socket).await.unwrap();
                        if protocol == "dot" {
                            while let Ok(length) = stream.read_u16().await {
                                let mut message = vec![0; usize::from(length)];
                                stream.read_exact(&mut message).await.unwrap();
                                let answer = response(&message);
                                stream.write_all(&(answer.len() as u16).to_be_bytes()).await.unwrap();
                                stream.write_all(&answer).await.unwrap();
                            }
                        } else {
                            let service = hyper::service::service_fn(|request: Request<Incoming>| async move {
                                assert_eq!(request.method(), hyper::Method::POST);
                                assert_eq!(request.uri().path(), "/dns-query");
                                assert_eq!(request.headers()[header::CONTENT_TYPE], "application/dns-message");
                                let message = request.into_body().collect().await.unwrap().to_bytes();
                                Ok::<_, Infallible>(Response::builder()
                                    .header(header::CONTENT_TYPE, "application/dns-message")
                                    .body(Full::new(Bytes::from(response(&message)))).unwrap())
                            });
                            if protocol == "h2" {
                                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                    .serve_connection(TokioIo::new(stream), service).await;
                            } else {
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .serve_connection(TokioIo::new(stream), service).await;
                            }
                        }
                    });
                }
                Some(result) = children.join_next(), if !children.is_empty() => { result.unwrap(); }
            }
        }
    });
    (address, Tasks(vec![task]))
}

#[tokio::test]
async fn explicit_protocol_overrides_downstream_and_tcp_pool_reuses_real_ss_connection() {
    let node = ss_server("dns-protocol-selection", "2022-blake3-aes-128-gcm").await;
    let dns = ProxyDnsTransport::new(Arc::new(StaticSelector(manager(std::slice::from_ref(
        &node.config,
    )))));
    let (tcp, _tcp_echo) = dns_tcp_echo().await;
    let (udp, _udp_echo) = dns_udp_echo().await;
    let tcp = format!("tcp://{tcp}");
    let endpoint = DnsEndpoint::parse(&tcp).unwrap();
    let config = upstream(&tcp, "proxy");
    for id in [11, 12] {
        assert_eq!(
            dns.exchange_server(&endpoint, &config, query(id), false)
                .await
                .unwrap(),
            response(&query(id))
        );
    }
    assert_eq!(node.tcp_count.load(Ordering::SeqCst), 1);
    assert_eq!(node.udp_count.load(Ordering::SeqCst), 0);

    let udp = format!("udp://{udp}");
    let endpoint = DnsEndpoint::parse(&udp).unwrap();
    let config = upstream(&udp, "proxy");
    for id in [21, 22] {
        assert_eq!(
            dns.exchange_server(&endpoint, &config, query(id), true)
                .await
                .unwrap(),
            response(&query(id))
        );
    }
    assert_eq!(node.tcp_count.load(Ordering::SeqCst), 1);
    assert_eq!(node.udp_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn encrypted_upstreams_use_ss_tcp_with_bootstrap_and_remote_hostname_resolution() {
    for (protocol, scheme) in [("dot", "tls"), ("http1", "https"), ("h2", "https")] {
        let node = ss_server(
            &format!("dns-encrypted-{protocol}"),
            "2022-blake3-aes-128-gcm",
        )
        .await;
        let mut dns = ProxyDnsTransport::new(Arc::new(StaticSelector(manager(
            std::slice::from_ref(&node.config),
        ))));
        dns.streams = trusted_pool();
        let (address, _server) = tls_dns(protocol).await;
        let url = format!("{scheme}://localhost:{}/dns-query", address.port());
        let url = if protocol == "dot" {
            format!("{scheme}://localhost:{}", address.port())
        } else {
            url
        };
        let endpoint = DnsEndpoint::parse(&url).unwrap();
        let mut config = upstream(&url, "proxy");
        config
            .bootstrap
            .insert("localhost".into(), vec![address.ip()]);
        for id in [31, 32] {
            assert_eq!(
                dns.exchange_server(&endpoint, &config, query(id), false)
                    .await
                    .unwrap(),
                response(&query(id)),
                "{protocol} with bootstrap"
            );
        }
        assert_eq!(node.tcp_count.load(Ordering::SeqCst), 1);
        assert_eq!(node.udp_count.load(Ordering::SeqCst), 0);

        // The SS fixture resolves localhost after decrypting the destination.
        // Clearing bootstrap must still follow the proxy route and open a new
        // stream rather than accidentally reuse the numeric-target connection.
        config.bootstrap.clear();
        assert_eq!(
            dns.exchange_server(&endpoint, &config, query(33), false)
                .await
                .unwrap(),
            response(&query(33)),
            "{protocol} without bootstrap"
        );
        assert_eq!(node.tcp_count.load(Ordering::SeqCst), 2);
        assert_eq!(node.udp_count.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn encrypted_preview_records_protocol_without_mutating_live_selection_or_health() {
    let first = ss_server("dns-encrypted-preview-first", "2022-blake3-aes-128-gcm").await;
    let second = ss_server("dns-encrypted-preview-second", "2022-blake3-aes-128-gcm").await;
    let nodes = [first.config.clone(), second.config.clone()];
    let manager = manager(&nodes);
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        first.config.name
    );
    manager.passive_failure(&second.config.name);
    let before = manager.health(&second.config.name).unwrap();
    let mut dns = ProxyDnsTransport::new_recording(Arc::new(StaticSelector(manager.clone())));
    dns.streams = trusted_pool();
    let (address, _server) = tls_dns("h2").await;
    let url = format!("https://localhost:{}/dns-query", address.port());
    let endpoint = DnsEndpoint::parse(&url).unwrap();
    let config = upstream(&url, "proxy");
    for id in [41, 42] {
        assert_eq!(
            dns.exchange_server_preview(&endpoint, &config, query(id), false)
                .await
                .unwrap(),
            response(&query(id))
        );
    }
    let (attempts, truncated) = dns.preview_trace();
    assert!(!truncated);
    assert_eq!(attempts.len(), 2);
    assert!(attempts.iter().all(|attempt| {
        attempt.protocol == "doh"
            && attempt.node.as_deref() == Some(second.config.name.as_str())
            && attempt.status == "succeeded"
    }));
    let after = manager.health(&second.config.name).unwrap();
    assert_eq!(
        (
            before.available,
            before.consecutive_failures,
            before.latency
        ),
        (after.available, after.consecutive_failures, after.latency)
    );
    assert_eq!(
        manager
            .select_node("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
            .unwrap()
            .name,
        second.config.name
    );
    assert_eq!(first.tcp_count.load(Ordering::SeqCst), 0);
    assert_eq!(second.tcp_count.load(Ordering::SeqCst), 1);
    assert_eq!(second.udp_count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn missing_proxy_group_never_falls_back_to_reachable_direct_upstream() {
    let node = ss_server("dns-no-direct-fallback", "2022-blake3-aes-128-gcm").await;
    let dns = ProxyDnsTransport::new(Arc::new(StaticSelector(manager(std::slice::from_ref(
        &node.config,
    )))));
    let (address, _server) = dns_tcp_echo().await;
    let url = format!("tcp://{address}");
    let endpoint = DnsEndpoint::parse(&url).unwrap();
    let mut config = upstream(&url, "DIRECT");
    assert_eq!(
        DirectDnsTransport::default()
            .exchange_server(&endpoint, &config, query(51), false)
            .await
            .unwrap(),
        response(&query(51))
    );
    config.via = "missing-group".into();
    assert!(
        dns.exchange_server(&endpoint, &config, query(52), false)
            .await
            .is_err()
    );
    assert_eq!(node.tcp_count.load(Ordering::SeqCst), 0);
    assert_eq!(node.udp_count.load(Ordering::SeqCst), 0);
}
