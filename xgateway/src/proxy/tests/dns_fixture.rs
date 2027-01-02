//! Shared counted TLS DNS fixture for direct and proxied protocol tests.
use super::*;
use crate::dns::stream::DnsStreamPool;
use bytes::Bytes;
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RecordType},
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    },
};

pub(super) fn trusted_dns_pool() -> DnsStreamPool {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            include_bytes!("../testdata/localhost-cert.der").to_vec(),
        ))
        .unwrap();
    DnsStreamPool::with_roots(roots)
}

#[derive(Clone, Copy)]
pub(super) enum DnsFixture {
    Echo,
    WrongQuestion,
    Unavailable,
}

pub(super) fn fixture_response(request: &[u8], fixture: DnsFixture) -> Vec<u8> {
    let response = dns_response(request);
    if !matches!(fixture, DnsFixture::WrongQuestion) {
        return response;
    }
    let mut answer = Message::from_vec(&response).unwrap();
    answer.queries.clear();
    answer.add_query(Query::query(
        Name::from_ascii("wrong.fixture.test").unwrap(),
        RecordType::A,
    ));
    answer.to_vec().unwrap()
}

/// Count accepted connections and requests on the same local TLS endpoint
/// for both proxied and direct DNS. The self-signed certificate and HTTP
/// contract are identical regardless of how the client reaches the endpoint.
pub(super) async fn tls_dns_fixture(
    protocol: &'static str,
    fixture: DnsFixture,
) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>, Tasks) {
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
        "dot" => Vec::new(),
        _ => panic!("unknown fixture protocol {protocol}"),
    };
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepted_count = accepts.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let request_count = requests.clone();
    let task = tokio::spawn(async move {
        let mut children = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (socket, _) = accepted.unwrap();
                    accepted_count.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    let request_count = request_count.clone();
                    children.spawn(async move {
                        let Ok(mut stream) = acceptor.accept(socket).await else { return };
                        if protocol == "dot" {
                            while let Ok(length) = stream.read_u16().await {
                                let mut message = vec![0; usize::from(length)];
                                if stream.read_exact(&mut message).await.is_err() { break }
                                request_count.fetch_add(1, Ordering::SeqCst);
                                let answer = fixture_response(&message, fixture);
                                if stream.write_u16(answer.len() as u16).await.is_err() { break }
                                if stream.write_all(&answer).await.is_err() { break }
                            }
                        } else {
                            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                                let request_count = request_count.clone();
                                async move {
                                    assert_eq!(request.method(), hyper::Method::POST);
                                    assert_eq!(request.uri().path(), "/dns-query");
                                    assert_eq!(request.headers()[header::CONTENT_TYPE], "application/dns-message");
                                    let message = request.into_body().collect().await.unwrap().to_bytes();
                                    request_count.fetch_add(1, Ordering::SeqCst);
                                    Ok::<_, Infallible>(Response::builder()
                                        .status(if matches!(fixture, DnsFixture::Unavailable) { 503 } else { 200 })
                                        .header(header::CONTENT_TYPE, "application/dns-message")
                                        .body(Full::new(Bytes::from(fixture_response(&message, fixture)))).unwrap())
                                }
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
    (address, accepts, requests, Tasks(vec![task]))
}
