//! Reusable stream transports. A connection is checked out for the whole query:
//! cancellation or an invalid response drops it instead of recycling wire state.
use super::{
    failure::{DnsFailure, category, classify},
    upstream::{DnsEndpoint, DnsProtocol},
};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, body::Incoming, client::conn, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::JoinHandle,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

const MAX_DNS_BYTES: usize = 65_535;
const MAX_IDLE_CONNECTIONS: usize = 128;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) trait DnsIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DnsIo for T {}
pub(crate) type BoxDnsIo = Box<dyn DnsIo>;

struct AbortOnDrop(JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum Connection {
    Framed(BoxDnsIo),
    Http1(conn::http1::SendRequest<Full<Bytes>>, AbortOnDrop),
    Http2(conn::http2::SendRequest<Full<Bytes>>, AbortOnDrop),
}
struct IdleConnection {
    connection: Connection,
    idle_at: Instant,
    _expiry: AbortOnDrop,
}
type IdleConnections = Arc<Mutex<HashMap<String, IdleConnection>>>;

pub(crate) struct DnsStreamPool {
    idle: IdleConnections,
    dot_tls: Arc<ClientConfig>,
    doh_tls: Arc<ClientConfig>,
}
impl Default for DnsStreamPool {
    fn default() -> Self {
        Self::new(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    }
}
impl DnsStreamPool {
    fn new(roots: RootCertStore) -> Self {
        let provider = tokio_rustls::rustls::crypto::ring::default_provider();
        let dot = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("ring supports TLS 1.2 and 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut doh = dot.clone();
        doh.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Self {
            idle: Arc::default(),
            dot_tls: Arc::new(dot),
            doh_tls: Arc::new(doh),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_roots(roots: RootCertStore) -> Self {
        Self::new(roots)
    }

    /// `key` must include the endpoint and the selected route/node identity, so
    /// a new proxy selection or configuration cannot reuse another route's TCP.
    pub(crate) async fn exchange<F>(
        &self,
        key: String,
        endpoint: &DnsEndpoint,
        request: Vec<u8>,
        connect: F,
    ) -> Result<Vec<u8>>
    where
        F: Future<Output = Result<BoxDnsIo>> + Send,
    {
        if !(12..=MAX_DNS_BYTES).contains(&request.len()) {
            bail!("invalid DNS query length");
        }
        let pooled = self
            .idle
            .lock()
            .map_err(|_| anyhow::anyhow!("DNS connection pool lock poisoned"))?
            .remove(&key);
        let mut pooled = pooled
            .filter(|entry| entry.idle_at.elapsed() < IDLE_TIMEOUT)
            .map(|entry| entry.connection);
        let reused = pooled.is_some();
        let mut connect = Some(connect);
        // DNS queries are idempotent. A peer may close an idle connection at
        // any time; retry that stale connection once using a fresh dial.
        for attempt in 0..=usize::from(reused) {
            let mut connection = match pooled.take() {
                Some(connection) => connection,
                None => {
                    self.prepare(
                        endpoint,
                        connect
                            .take()
                            .context("DNS connection already attempted")?
                            .await?,
                    )
                    .await?
                }
            };
            match exchange_on(&mut connection, endpoint, &request).await {
                Ok(answer) => {
                    self.recycle(key, connection)?;
                    return Ok(answer);
                }
                Err(error)
                    if attempt == usize::from(reused)
                        || crate::resources::is_local_resource_error(&error)
                        || category(&error) != Some(DnsFailure::UpstreamIo) =>
                {
                    return Err(error);
                }
                Err(_) => {} // Drop invalid/stale wire state before redial.
            }
        }
        unreachable!()
    }

    async fn prepare(&self, endpoint: &DnsEndpoint, io: BoxDnsIo) -> Result<Connection> {
        match endpoint.protocol {
            DnsProtocol::Tcp => Ok(Connection::Framed(io)),
            DnsProtocol::Dot | DnsProtocol::Doh => {
                let config = if endpoint.protocol == DnsProtocol::Dot {
                    self.dot_tls.clone()
                } else {
                    self.doh_tls.clone()
                };
                let name = ServerName::try_from(endpoint.host.clone())
                    .context("invalid DNS TLS server name")
                    .context(DnsFailure::Tls)?;
                let stream = TlsConnector::from(config)
                    .connect(name, io)
                    .await
                    .context("verify DNS upstream TLS connection")
                    .context(DnsFailure::Tls)?;
                if endpoint.protocol == DnsProtocol::Dot {
                    return Ok(Connection::Framed(Box::new(stream)));
                }
                let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                if http2 {
                    let (send, connection) =
                        conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                            .await
                            .context("establish DoH HTTP/2 connection")
                            .context(DnsFailure::Http)?;
                    let driver = AbortOnDrop(tokio::spawn(async move {
                        let _ = connection.await;
                    }));
                    Ok(Connection::Http2(send, driver))
                } else {
                    let (send, connection) = conn::http1::handshake(TokioIo::new(stream))
                        .await
                        .context("establish DoH HTTP/1.1 connection")
                        .context(DnsFailure::Http)?;
                    let driver = AbortOnDrop(tokio::spawn(async move {
                        let _ = connection.await;
                    }));
                    Ok(Connection::Http1(send, driver))
                }
            }
            DnsProtocol::Udp => bail!("UDP DNS cannot use a stream transport"),
        }
    }

    fn recycle(&self, key: String, connection: Connection) -> Result<()> {
        let idle_at = Instant::now();
        let weak = Arc::downgrade(&self.idle);
        let expiry_key = key.clone();
        let expiry = AbortOnDrop(tokio::spawn(async move {
            tokio::time::sleep(IDLE_TIMEOUT).await;
            if let Some(idle) = weak.upgrade()
                && let Ok(mut idle) = idle.lock()
                && idle
                    .get(&expiry_key)
                    .is_some_and(|entry| entry.idle_at == idle_at)
            {
                idle.remove(&expiry_key);
            }
        }));
        let mut idle = self
            .idle
            .lock()
            .map_err(|_| anyhow::anyhow!("DNS connection pool lock poisoned"))?;
        if idle.len() >= MAX_IDLE_CONNECTIONS
            && let Some(oldest) = idle
                .iter()
                .min_by_key(|(_, entry)| entry.idle_at)
                .map(|(key, _)| key.clone())
        {
            idle.remove(&oldest);
        }
        idle.insert(
            key,
            IdleConnection {
                connection,
                idle_at,
                _expiry: expiry,
            },
        );
        Ok(())
    }
}

async fn exchange_on(
    connection: &mut Connection,
    endpoint: &DnsEndpoint,
    request: &[u8],
) -> Result<Vec<u8>> {
    let answer = match connection {
        Connection::Framed(stream) => {
            stream
                .write_all(&(request.len() as u16).to_be_bytes())
                .await
                .context(DnsFailure::UpstreamIo)?;
            stream
                .write_all(request)
                .await
                .context(DnsFailure::UpstreamIo)?;
            stream.flush().await.context(DnsFailure::UpstreamIo)?;
            let length = usize::from(stream.read_u16().await.context(DnsFailure::UpstreamIo)?);
            if length < 12 {
                return Err(
                    anyhow::anyhow!("upstream DNS frame too short").context(DnsFailure::Dns)
                );
            }
            let mut answer = vec![0; length];
            stream
                .read_exact(&mut answer)
                .await
                .context(DnsFailure::UpstreamIo)?;
            answer
        }
        Connection::Http1(sender, _driver) => {
            sender
                .ready()
                .await
                .context("DoH HTTP/1.1 connection closed")
                .context(DnsFailure::UpstreamIo)?;
            let response = sender
                .send_request(doh_request(endpoint, request, false)?)
                .await
                .context("send DoH HTTP/1.1 query")
                .context(DnsFailure::UpstreamIo)?;
            doh_answer(response)
                .await
                .map_err(|error| classify(error, DnsFailure::Http))?
        }
        Connection::Http2(sender, _driver) => {
            sender
                .ready()
                .await
                .context("DoH HTTP/2 connection closed")
                .context(DnsFailure::UpstreamIo)?;
            let response = sender
                .send_request(doh_request(endpoint, request, true)?)
                .await
                .context("send DoH HTTP/2 query")
                .context(DnsFailure::UpstreamIo)?;
            doh_answer(response)
                .await
                .map_err(|error| classify(error, DnsFailure::Http))?
        }
    };
    let request =
        hickory_proto::op::Message::from_vec(request).context("decode stream DNS query")?;
    super::decode_upstream(&answer, &request)?;
    Ok(answer)
}

fn doh_request(
    endpoint: &DnsEndpoint,
    request: &[u8],
    http2: bool,
) -> Result<Request<Full<Bytes>>> {
    let url = endpoint.url.as_ref().context("DoH URL missing")?;
    let uri = if http2 {
        url.as_str().to_owned()
    } else {
        let mut path = url.path().to_owned();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        path
    };
    let mut authority = if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    if endpoint.port != 443 {
        authority.push_str(&format!(":{}", endpoint.port));
    }
    Ok(Request::post(uri)
        .header(header::HOST, authority)
        .header(header::CONTENT_TYPE, "application/dns-message")
        .header(header::ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(request)))?)
}

async fn doh_answer(response: Response<Incoming>) -> Result<Vec<u8>> {
    if response.status() != hyper::StatusCode::OK {
        bail!("DoH upstream returned HTTP {}", response.status());
    }
    let valid_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/dns-message")
        });
    if !valid_type {
        bail!("DoH upstream response is not application/dns-message");
    }
    if response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|length| length > MAX_DNS_BYTES as u64)
    {
        bail!("DoH response exceeds DNS message size");
    }
    let age = doh_age(response.headers())?;
    let body = Limited::new(response.into_body(), MAX_DNS_BYTES)
        .collect()
        .await
        .map_err(anyhow::Error::from_boxed)
        .context("read bounded DoH response")?;
    let bytes = body.to_bytes();
    if age == 0 {
        return Ok(bytes.to_vec());
    }
    // RFC 8484: HTTP caches can return an older DNS message whose wire TTLs
    // still describe its original lifetime. Account for Age before the DNS
    // cache or data-plane routing consumes these records. OPT flags remain
    // untouched because hickory stores EDNS outside the record sections.
    let mut message = hickory_proto::op::Message::from_vec(&bytes)
        .context("decode aged DoH response")
        .context(DnsFailure::Dns)?;
    super::age_ttls(&mut message, age);
    let answer = message.to_vec().context("encode aged DoH response")?;
    if answer.len() > MAX_DNS_BYTES {
        bail!("aged DoH response exceeds DNS message size");
    }
    Ok(answer)
}

fn doh_age(headers: &hyper::HeaderMap) -> Result<u64> {
    let mut values = headers.get_all(header::AGE).iter();
    let Some(value) = values.next() else {
        return Ok(0);
    };
    if values.next().is_some() {
        bail!("DoH response has multiple Age header values");
    }
    let age = value.to_str().context("invalid DoH Age header")?.trim();
    if age.is_empty() || !age.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("DoH Age must be a nonnegative integer");
    }
    // Treat overflowing ages as expired, never as a fresh DNS message.
    Ok(age.parse::<u64>().unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        convert::Infallible,
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::{
        net::{TcpListener, TcpStream},
        task::JoinSet,
        time::timeout,
    };
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            ServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        },
    };

    fn query(id: u16) -> Vec<u8> {
        let mut request = vec![0; 12];
        request[..2].copy_from_slice(&id.to_be_bytes());
        request
    }

    fn response(id: u16) -> Vec<u8> {
        let mut response = query(id);
        response[2] |= 0x80;
        response
    }

    fn echo_pair() -> (BoxDnsIo, AbortOnDrop) {
        let (client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            while let Ok(length) = server.read_u16().await {
                let mut message = vec![0; usize::from(length)];
                server.read_exact(&mut message).await.unwrap();
                message[2] |= 0x80;
                server.write_all(&length.to_be_bytes()).await.unwrap();
                server.write_all(&message).await.unwrap();
            }
        });
        (Box::new(client), AbortOnDrop(task))
    }

    #[tokio::test]
    async fn pooled_stream_keeps_fd_permit_until_socket_is_dropped() {
        use crate::resources::{Budgeted, FdBudget, FdClass};

        let budget = FdBudget::with_capacity(2, 0, 0);
        let permit = budget.try_acquire(FdClass::Dns, 1).unwrap();
        let pool = DnsStreamPool::default();
        let endpoint = DnsEndpoint::parse("tcp://127.0.0.1").unwrap();
        let (io, _server) = echo_pair();
        let io = Box::new(Budgeted::new(io, permit)) as BoxDnsIo;
        pool.exchange("budget".into(), &endpoint, query(321), async { Ok(io) })
            .await
            .unwrap();

        // Finishing a query leaves its connection in the idle pool.
        assert!(budget.try_acquire(FdClass::Dns, 2).is_err());
        drop(pool);
        assert!(budget.try_acquire(FdClass::Dns, 2).is_ok());
    }

    struct ResourceFailIo;
    impl AsyncRead for ResourceFailIo {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::from_raw_os_error(libc::EMFILE)))
        }
    }
    impl AsyncWrite for ResourceFailIo {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn local_resource_failure_on_reused_stream_does_not_redial() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let pool = DnsStreamPool::default();
        let endpoint = DnsEndpoint::parse("tcp://127.0.0.1").unwrap();
        pool.recycle(
            "resource".into(),
            Connection::Framed(Box::new(ResourceFailIo)),
        )
        .unwrap();
        let dialed = AtomicUsize::new(0);
        let error = pool
            .exchange("resource".into(), &endpoint, query(12), async {
                dialed.fetch_add(1, Ordering::Relaxed);
                bail!("unexpected redial");
            })
            .await
            .unwrap_err();
        assert!(crate::resources::is_local_resource_error(&error));
        assert_eq!(dialed.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn framed_dns_reuses_only_complete_matching_exchanges() {
        let pool = DnsStreamPool::default();
        let endpoint = DnsEndpoint::parse("tcp://127.0.0.1").unwrap();
        let (io, _server) = echo_pair();
        let first = pool
            .exchange("tcp".into(), &endpoint, query(123), async { Ok(io) })
            .await
            .unwrap();
        assert_eq!(first, response(123));
        let second = pool
            .exchange("tcp".into(), &endpoint, query(456), async {
                bail!("pooled connection was not reused")
            })
            .await
            .unwrap();
        assert_eq!(second, response(456));
        assert_eq!(pool.idle.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn cancellation_discards_partial_frame_and_next_query_redials() {
        let pool = DnsStreamPool::default();
        let endpoint = DnsEndpoint::parse("tcp://127.0.0.1").unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let length = server.read_u16().await.unwrap();
            let mut message = vec![0; usize::from(length)];
            server.read_exact(&mut message).await.unwrap();
            server.write_all(&[0]).await.unwrap();
            let mut end = [0];
            assert_eq!(server.read(&mut end).await.unwrap(), 0);
        });
        assert!(
            timeout(
                Duration::from_millis(50),
                pool.exchange("cancel".into(), &endpoint, query(1), async {
                    Ok(Box::new(client) as BoxDnsIo)
                })
            )
            .await
            .is_err()
        );
        server.await.unwrap();
        assert!(pool.idle.lock().unwrap().is_empty());
        let (io, _server) = echo_pair();
        assert_eq!(
            pool.exchange("cancel".into(), &endpoint, query(2), async { Ok(io) })
                .await
                .unwrap(),
            response(2)
        );
    }

    #[tokio::test]
    async fn bad_transaction_id_is_rejected_and_not_recycled() {
        let pool = DnsStreamPool::default();
        let endpoint = DnsEndpoint::parse("tcp://127.0.0.1").unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            let length = server.read_u16().await.unwrap();
            let mut message = vec![0; usize::from(length)];
            server.read_exact(&mut message).await.unwrap();
            message[0] ^= 1;
            message[2] |= 0x80;
            server.write_all(&length.to_be_bytes()).await.unwrap();
            server.write_all(&message).await.unwrap();
        });
        assert!(
            pool.exchange("invalid".into(), &endpoint, query(1), async {
                Ok(Box::new(client) as BoxDnsIo)
            })
            .await
            .is_err()
        );
        task.await.unwrap();
        assert!(pool.idle.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn mismatched_dns_question_is_rejected_before_recycling() {
        use hickory_proto::{
            op::{Message, MessageType, OpCode, Query},
            rr::{Name, RecordType},
        };
        let mut request = Message::new(321, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        let mut response = Message::response(321, OpCode::Query);
        response.add_query(Query::query(
            Name::from_ascii("wrong.example.").unwrap(),
            RecordType::A,
        ));
        let response = response.to_vec().unwrap();
        let pool = DnsStreamPool::default();
        let endpoint = DnsEndpoint::parse("tcp://127.0.0.1").unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let length = server.read_u16().await.unwrap();
            let mut request = vec![0; usize::from(length)];
            server.read_exact(&mut request).await.unwrap();
            server
                .write_all(&(response.len() as u16).to_be_bytes())
                .await
                .unwrap();
            server.write_all(&response).await.unwrap();
        });
        let error = pool
            .exchange(
                "question".into(),
                &endpoint,
                request.to_vec().unwrap(),
                async { Ok(Box::new(client) as BoxDnsIo) },
            )
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("does not match"));
        server.await.unwrap();
        assert!(pool.idle.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn idle_pool_is_bounded_and_closed_peer_redials() {
        let pool = DnsStreamPool::default();
        let endpoint = DnsEndpoint::parse("tcp://127.0.0.1").unwrap();
        let mut servers = Vec::new();
        for key in 0..MAX_IDLE_CONNECTIONS + 2 {
            let (io, server) = echo_pair();
            servers.push(server);
            pool.exchange(key.to_string(), &endpoint, query(1), async { Ok(io) })
                .await
                .unwrap();
        }
        assert_eq!(pool.idle.lock().unwrap().len(), MAX_IDLE_CONNECTIONS);
        assert!(!pool.idle.lock().unwrap().contains_key("0"));
        // Closing the peer leaves a stale pooled stream. Its failed exchange
        // must transparently redial, then retain only the new healthy stream.
        drop(servers);
        tokio::task::yield_now().await;
        let (io, _server) = echo_pair();
        assert_eq!(
            pool.exchange(
                (MAX_IDLE_CONNECTIONS + 1).to_string(),
                &endpoint,
                query(9),
                async { Ok(io) }
            )
            .await
            .unwrap(),
            response(9)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stale_pool_redial_cannot_extend_query_deadline() {
        let pool = DnsStreamPool::default();
        let endpoint = DnsEndpoint::parse("tcp://127.0.0.1").unwrap();
        let (io, server) = echo_pair();
        pool.exchange("deadline".into(), &endpoint, query(1), async { Ok(io) })
            .await
            .unwrap();
        drop(server);
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        let error = super::super::failure::within_deadline(
            started + Duration::from_secs(5),
            pool.exchange("deadline".into(), &endpoint, query(2), async {
                tokio::time::sleep(Duration::from_secs(6)).await;
                bail!("fresh connection outlived the query")
            }),
        )
        .await
        .unwrap_err();
        assert!(super::super::failure::is_timeout(&error));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        assert!(pool.idle.lock().unwrap().is_empty());
    }

    #[derive(Clone, Copy)]
    enum HttpFixture {
        Echo,
        WrongType,
        Redirect,
        Oversized,
        WrongId,
        Age(&'static str),
    }

    fn ttl_answer(id: u16) -> Vec<u8> {
        use hickory_proto::{
            op::{Edns, Message, OpCode},
            rr::{
                Name, RData, Record,
                rdata::{A, SOA},
            },
        };
        let name = Name::from_ascii("example.com.").unwrap();
        let mut answer = Message::response(id, OpCode::Query);
        answer.add_answer(Record::from_rdata(
            name.clone(),
            300,
            RData::A(A("192.0.2.1".parse().unwrap())),
        ));
        answer.add_authority(Record::from_rdata(
            name.clone(),
            300,
            RData::SOA(SOA::new(name.clone(), name.clone(), 1, 60, 60, 3600, 30)),
        ));
        answer.add_additional(Record::from_rdata(
            name,
            300,
            RData::A(A("192.0.2.2".parse().unwrap())),
        ));
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true).set_max_payload(1232);
        answer.set_edns(edns);
        answer.to_vec().unwrap()
    }

    fn certificate() -> CertificateDer<'static> {
        CertificateDer::from(include_bytes!("../proxy/testdata/localhost-cert.der").to_vec())
    }
    fn trusted_pool() -> DnsStreamPool {
        let mut roots = RootCertStore::empty();
        roots.add(certificate()).unwrap();
        DnsStreamPool::with_roots(roots)
    }

    async fn serve_tls(
        protocol: &'static str,
        fixture: HttpFixture,
    ) -> (SocketAddr, AbortOnDrop, Arc<AtomicUsize>) {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../proxy/testdata/localhost-key.der").to_vec(),
        ));
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate()], key)
        .unwrap();
        if protocol == "h2" {
            config.alpn_protocols = vec![b"h2".to_vec()];
        }
        if protocol == "http1" {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    socket = listener.accept() => {
                        let (socket, _) = socket.unwrap();
                        count.fetch_add(1, Ordering::SeqCst);
                        let acceptor = acceptor.clone();
                        tasks.spawn(async move {
                            let Ok(mut stream) = acceptor.accept(socket).await else { return };
                            assert_eq!(stream.get_ref().1.server_name(), Some("localhost"));
                            if protocol == "dot" {
                                while let Ok(length) = stream.read_u16().await {
                                    let mut bytes = vec![0; usize::from(length)];
                                    stream.read_exact(&mut bytes).await.unwrap();
                                    bytes[2] |= 0x80;
                                    stream.write_all(&length.to_be_bytes()).await.unwrap();
                                    stream.write_all(&bytes).await.unwrap();
                                }
                            } else {
                                let service = hyper::service::service_fn(move |request: Request<Incoming>| async move {
                                    assert_eq!(request.method(), hyper::Method::POST);
                                    assert_eq!(request.uri().path(), "/dns-query");
                                    assert_eq!(request.headers()[header::CONTENT_TYPE], "application/dns-message");
                                    let mut bytes = request.into_body().collect().await.unwrap().to_bytes().to_vec();
                                    bytes[2] |= 0x80;
                                    let content_type = if matches!(fixture, HttpFixture::WrongType) { "text/plain" } else { "application/dns-message" };
                                    let status = if matches!(fixture, HttpFixture::Redirect) { 302 } else { 200 };
                                    if matches!(fixture, HttpFixture::Oversized) { bytes.resize(MAX_DNS_BYTES + 1, 0); }
                                    if matches!(fixture, HttpFixture::WrongId) { bytes[0] ^= 1; }
                                    let mut response = Response::builder().status(status)
                                        .header(header::CONTENT_TYPE, content_type)
                                        .header(header::LOCATION, "https://example.invalid/dns-query");
                                    if let HttpFixture::Age(age) = fixture {
                                        bytes = ttl_answer(u16::from_be_bytes([bytes[0], bytes[1]]));
                                        response = response.header(header::AGE, age);
                                    }
                                    Ok::<_, Infallible>(response.body(Full::new(Bytes::from(bytes))).unwrap())
                                });
                                if protocol == "h2" {
                                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(stream), service).await;
                                } else {
                                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                                }
                            }
                        });
                    }
                    Some(result) = tasks.join_next(), if !tasks.is_empty() => { result.unwrap(); }
                }
            }
        });
        (address, AbortOnDrop(task), accepted)
    }

    async fn tls_query(
        pool: &DnsStreamPool,
        endpoint: &DnsEndpoint,
        address: SocketAddr,
        id: u16,
    ) -> Result<Vec<u8>> {
        timeout(
            Duration::from_secs(3),
            pool.exchange("tls".into(), endpoint, query(id), async {
                Ok(Box::new(TcpStream::connect(address).await?) as BoxDnsIo)
            }),
        )
        .await
        .context("TLS test timed out")?
    }

    #[tokio::test]
    async fn dot_and_doh_http1_http2_verify_names_and_reuse_connections() {
        for (protocol, scheme) in [("dot", "tls"), ("http1", "https"), ("h2", "https")] {
            let (address, _server, count) = serve_tls(protocol, HttpFixture::Echo).await;
            let endpoint =
                DnsEndpoint::parse(&format!("{scheme}://localhost:{}", address.port())).unwrap();
            let pool = trusted_pool();
            for id in [12, 34] {
                assert_eq!(
                    tls_query(&pool, &endpoint, address, id).await.unwrap(),
                    response(id)
                );
            }
            assert_eq!(count.load(Ordering::SeqCst), 1, "{protocol} was not reused");
            let untrusted = DnsStreamPool::default();
            assert!(
                tls_query(&untrusted, &endpoint, address, 56).await.is_err(),
                "public trust accepted private fixture"
            );
            let wrong_name =
                DnsEndpoint::parse(&format!("{scheme}://wrong.invalid:{}", address.port()))
                    .unwrap();
            let pool = trusted_pool();
            assert!(
                tls_query(&pool, &wrong_name, address, 78).await.is_err(),
                "TLS checked bootstrap IP instead of configured name"
            );
        }
    }

    #[tokio::test]
    async fn doh_rejects_redirect_wrong_type_oversized_body_and_wrong_id() {
        for fixture in [
            HttpFixture::Redirect,
            HttpFixture::WrongType,
            HttpFixture::Oversized,
            HttpFixture::WrongId,
        ] {
            let (address, _server, count) = serve_tls("http1", fixture).await;
            let endpoint =
                DnsEndpoint::parse(&format!("https://localhost:{}/dns-query", address.port()))
                    .unwrap();
            let pool = trusted_pool();
            assert!(tls_query(&pool, &endpoint, address, 1).await.is_err());
            assert_eq!(
                count.load(Ordering::SeqCst),
                1,
                "invalid response caused an unsolicited redirect/dial"
            );
            assert!(pool.idle.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn doh_http_age_reduces_all_record_ttls_without_altering_edns_or_soa_minimum() {
        use hickory_proto::{op::Message, rr::RData};
        for protocol in ["http1", "h2"] {
            for (age, remaining) in [("120", 180), ("400", 0)] {
                let (address, _server, _) = serve_tls(protocol, HttpFixture::Age(age)).await;
                let endpoint =
                    DnsEndpoint::parse(&format!("https://localhost:{}", address.port())).unwrap();
                let bytes = tls_query(&trusted_pool(), &endpoint, address, 123)
                    .await
                    .unwrap();
                let message = Message::from_vec(&bytes).unwrap();
                assert_eq!(message.metadata.id, 123);
                for record in message
                    .answers
                    .iter()
                    .chain(&message.authorities)
                    .chain(&message.additionals)
                {
                    assert_eq!(record.ttl, remaining);
                }
                let RData::SOA(soa) = &message.authorities[0].data else {
                    panic!("SOA missing")
                };
                assert_eq!(soa.minimum, 30);
                let edns = message.edns.unwrap();
                assert!(edns.flags().dnssec_ok);
                assert_eq!(edns.max_payload(), 1232);
            }
        }
    }

    #[test]
    fn doh_age_rejects_malformed_values_and_expires_overflowing_ages() {
        let mut headers = hyper::HeaderMap::new();
        assert_eq!(doh_age(&headers).unwrap(), 0);
        for invalid in ["-1", "+1", "1.5", "120, 240", ""] {
            headers.insert(header::AGE, invalid.parse().unwrap());
            assert!(doh_age(&headers).is_err(), "accepted Age {invalid}");
        }
        headers.insert(
            header::AGE,
            "999999999999999999999999999999999999".parse().unwrap(),
        );
        assert_eq!(doh_age(&headers).unwrap(), u64::MAX);
        headers.append(header::AGE, "1".parse().unwrap());
        assert!(doh_age(&headers).is_err());
    }
}
