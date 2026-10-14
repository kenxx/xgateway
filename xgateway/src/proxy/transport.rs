use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{
    Request,
    header::{HOST, LOCATION},
};
use hyper_util::rt::TokioIo;
use shadowsocks::relay::socks5::Address;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

use super::{NodeSelector, SsClient, node_definition_id, transport_client};
use crate::{
    config::NodeConfig,
    dns::{DirectDnsTransport, DnsPreviewAttempt, DnsTransport, ExchangeFuture},
    group::HealthProbe,
    providers::{DirectDownloader, DownloadFuture, ProviderDownloader},
};

pub struct ProxyDnsTransport {
    selector: Arc<dyn NodeSelector>,
    ss: SsClient,
    pub timeout: Duration,
    preview_trace: Option<Mutex<PreviewTrace>>,
}
const PREVIEW_TRACE_LIMIT: usize = 64;
#[derive(Default)]
struct PreviewTrace {
    attempts: Vec<DnsPreviewAttempt>,
    truncated: bool,
}
impl ProxyDnsTransport {
    pub fn new(selector: Arc<dyn NodeSelector>) -> Self {
        Self {
            selector,
            ss: SsClient::default(),
            timeout: Duration::from_secs(3),
            preview_trace: None,
        }
    }
    /// One diagnostic owns one recorder and an independent selector snapshot.
    /// Ordinary DNS exchanges never append to this trace.
    pub fn new_recording(selector: Arc<dyn NodeSelector>) -> Self {
        Self {
            preview_trace: Some(Mutex::new(PreviewTrace::default())),
            ..Self::new(selector)
        }
    }
    /// Read after the diagnostic finishes or its future has been cancelled.
    /// Entries are registered before I/O, so cancellation retains actual nodes.
    pub fn preview_trace(&self) -> (Vec<DnsPreviewAttempt>, bool) {
        self.preview_trace
            .as_ref()
            .map_or((Vec::new(), false), |trace| {
                let trace = trace.lock().expect("diagnostic trace lock poisoned");
                (trace.attempts.clone(), trace.truncated)
            })
    }
    fn record_preview(
        &self,
        server: SocketAddr,
        via: &str,
        tcp: bool,
        node: Option<&NodeConfig>,
        succeeded: bool,
        selection_failed: bool,
    ) {
        let _ = self.push_preview(
            server,
            via,
            tcp,
            node,
            if succeeded { "succeeded" } else { "failed" },
            if succeeded {
                None
            } else {
                Some(if selection_failed {
                    "node_selection_failed"
                } else {
                    "transport_failed"
                })
            },
        );
    }
    fn push_preview(
        &self,
        server: SocketAddr,
        via: &str,
        tcp: bool,
        node: Option<&NodeConfig>,
        status: &'static str,
        error_code: Option<&'static str>,
    ) -> Option<usize> {
        let trace = self.preview_trace.as_ref()?;
        let mut trace = trace.lock().expect("diagnostic trace lock poisoned");
        if trace.attempts.len() >= PREVIEW_TRACE_LIMIT {
            trace.truncated = true;
            return None;
        }
        let index = trace.attempts.len();
        trace.attempts.push(DnsPreviewAttempt {
            server,
            protocol: if tcp { "tcp" } else { "udp" },
            via: via.into(),
            node: node.map(|node| node.name.clone()),
            node_definition_id: node.map(node_definition_id),
            status,
            error_code,
        });
        Some(index)
    }
    fn begin_preview(
        &self,
        server: SocketAddr,
        via: &str,
        tcp: bool,
        node: Option<&NodeConfig>,
    ) -> Option<usize> {
        // A completed exchange replaces this conservative terminal outcome.
        // Dropping a suspended future leaves its attempted node intact.
        self.push_preview(
            server,
            via,
            tcp,
            node,
            "failed",
            Some("diagnostic_cancelled"),
        )
    }
    fn finish_preview(&self, index: Option<usize>, succeeded: bool) {
        if let (Some(trace), Some(index)) = (&self.preview_trace, index) {
            let mut trace = trace.lock().expect("diagnostic trace lock poisoned");
            if let Some(attempt) = trace.attempts.get_mut(index) {
                attempt.status = if succeeded { "succeeded" } else { "failed" };
                attempt.error_code = if succeeded {
                    None
                } else {
                    Some("transport_failed")
                };
            }
        }
    }
}
impl ProxyDnsTransport {
    fn exchange_with<'a>(
        &'a self,
        server: SocketAddr,
        via: &'a str,
        request: Vec<u8>,
        tcp: bool,
        preview: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            if via == "DIRECT" {
                let attempt = if preview {
                    self.begin_preview(server, via, tcp, None)
                } else {
                    None
                };
                let result = DirectDnsTransport {
                    timeout: self.timeout,
                }
                .exchange(server, via, request, tcp)
                .await;
                if preview {
                    self.finish_preview(attempt, result.is_ok());
                }
                return result;
            }
            let selection = if preview {
                self.selector
                    .select_preview(via, transport_client(), server)
            } else {
                self.selector.select(via, transport_client(), server)
            };
            let selected = match selection {
                Ok(selected) => selected,
                Err(error) => {
                    if preview {
                        self.record_preview(server, via, tcp, None, false, true);
                    }
                    return Err(error);
                }
            };
            let attempt = if preview {
                self.begin_preview(server, via, tcp, Some(&selected.node))
            } else {
                None
            };
            let result = timeout(self.timeout, async {
                if tcp {
                    let mut stream = self.ss.connect(&selected.node, server.into()).await?;
                    let length = u16::try_from(request.len()).context("DNS TCP query too long")?;
                    stream.write_all(&length.to_be_bytes()).await?;
                    stream.write_all(&request).await?;
                    let length = stream.read_u16().await?;
                    if length < 12 {
                        bail!("short proxied TCP DNS response")
                    }
                    let mut answer = vec![0; usize::from(length)];
                    stream.read_exact(&mut answer).await?;
                    if request.len() < 2 || answer[..2] != request[..2] {
                        bail!("proxied TCP DNS transaction ID mismatch")
                    }
                    Ok(answer)
                } else {
                    let mut session = self.ss.udp(&selected.node, server.into()).await?;
                    session.send(&request).await?;
                    let receiver = session.receiver();
                    let mut answer = vec![0; 65_536];
                    loop {
                        let (length, control) = receiver.recv(&mut answer).await?;
                        if session.accept_response(&control)
                            && length >= 12
                            && request.len() >= 2
                            && answer[..2] == request[..2]
                        {
                            answer.truncate(length);
                            return Ok(answer);
                        }
                    }
                }
            })
            .await
            .context("proxied DNS request timed out")
            .and_then(|r: Result<Vec<u8>>| r);
            if preview {
                self.finish_preview(attempt, result.is_ok());
            } else {
                match &result {
                    Ok(_) => selected.groups.passive_success(&selected.node.name),
                    Err(_) => selected.groups.passive_failure(&selected.node.name),
                }
            }
            result
        })
    }
}
impl DnsTransport for ProxyDnsTransport {
    fn exchange<'a>(
        &'a self,
        server: SocketAddr,
        via: &'a str,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        self.exchange_with(server, via, request, tcp, false)
    }
    fn exchange_preview<'a>(
        &'a self,
        server: SocketAddr,
        via: &'a str,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        self.exchange_with(server, via, request, tcp, true)
    }
}

pub struct ProxyDownloader {
    selector: Arc<dyn NodeSelector>,
    ss: SsClient,
    direct: DirectDownloader,
}
impl ProxyDownloader {
    pub fn new(selector: Arc<dyn NodeSelector>) -> Self {
        Self {
            selector,
            ss: SsClient::default(),
            direct: DirectDownloader::default(),
        }
    }
}
impl ProviderDownloader for ProxyDownloader {
    fn download<'a>(&'a self, url: &'a str, via: &'a str) -> DownloadFuture<'a> {
        Box::pin(async move {
            if via == "DIRECT" {
                return self.direct.download(url, via).await;
            }
            let mut url = reqwest::Url::parse(url)?;
            timeout(Duration::from_secs(30), async {
                for _ in 0..10 {
                    validate_http_url(&url)?;
                    let host = url.host_str().context("missing HTTP host")?;
                    let port = url.port_or_known_default().context("missing HTTP port")?;
                    let selected = if let Ok(ip) = host.parse() {
                        self.selector
                            .select(via, transport_client(), SocketAddr::new(ip, port))?
                    } else {
                        self.selector
                            .select_hostname(via, transport_client(), host, port)?
                    };
                    let io = match http_stream(&self.ss, &selected.node, &url).await {
                        Ok(io) => {
                            selected.groups.passive_success(&selected.node.name);
                            io
                        }
                        Err(error) => {
                            selected.groups.passive_failure(&selected.node.name);
                            return Err(error);
                        }
                    };
                    let (mut sender, connection) =
                        hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
                    let connection = tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    let guard = AbortOnDrop(connection.abort_handle());
                    let request = Request::builder()
                        .method("GET")
                        .uri(request_path(&url))
                        .header(HOST, authority(&url)?)
                        .header("Connection", "close")
                        .body(Empty::<Bytes>::new())?;
                    let mut response = sender.send_request(request).await?;
                    if response.status().is_redirection() {
                        let location = response
                            .headers()
                            .get(LOCATION)
                            .context("HTTP redirect has no Location")?
                            .to_str()?;
                        url = url.join(location)?;
                        drop(guard);
                        continue;
                    }
                    if !response.status().is_success() {
                        bail!("provider HTTP response {}", response.status())
                    }
                    if response
                        .headers()
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok())
                        .is_some_and(|n| n > 64 * 1024 * 1024)
                    {
                        bail!("provider exceeds 64 MiB limit")
                    }
                    let mut bytes = Vec::new();
                    while let Some(frame) = response.body_mut().frame().await {
                        let frame = frame?;
                        if let Ok(data) = frame.into_data() {
                            if bytes.len() + data.len() > 64 * 1024 * 1024 {
                                bail!("provider exceeds 64 MiB limit")
                            }
                            bytes.extend_from_slice(&data);
                        }
                    }
                    drop(guard);
                    return Ok(bytes);
                }
                bail!("provider redirect limit exceeded")
            })
            .await
            .context("provider download timed out")?
        })
    }
}
struct AbortOnDrop(tokio::task::AbortHandle);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort()
    }
}

#[derive(Default)]
pub struct SsHealthProbe {
    ss: SsClient,
}
impl HealthProbe for SsHealthProbe {
    fn probe<'a>(
        &'a self,
        node: Arc<NodeConfig>,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Duration>> + Send + 'a>> {
        Box::pin(async move {
            let url = reqwest::Url::parse(url)?;
            validate_http_url(&url)?;
            timeout(Duration::from_secs(10), async {
                let start = Instant::now();
                let mut stream = http_stream(&self.ss, &node, &url).await?;
                let request = format!(
                    "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    request_path(&url),
                    authority(&url)?
                );
                stream.write_all(request.as_bytes()).await?;
                stream.flush().await?;
                let mut first = [0];
                stream
                    .read_exact(&mut first)
                    .await
                    .context("health URL closed before first HTTP byte")?;
                let first_byte = start.elapsed();
                // An arbitrary byte is insufficient to demonstrate an HTTP
                // probe succeeded. Bound the status line while retaining the
                // latency measured at the first byte, before headers or body.
                let mut status = vec![first[0]];
                while status.last() != Some(&b'\n') && status.len() < 4096 {
                    status.push(stream.read_u8().await?)
                }
                let line = std::str::from_utf8(&status).context("invalid HTTP status line")?;
                let mut fields = line.split_whitespace();
                if !fields
                    .next()
                    .is_some_and(|v| matches!(v, "HTTP/1.0" | "HTTP/1.1"))
                    || !fields
                        .next()
                        .and_then(|v| v.parse::<u16>().ok())
                        .is_some_and(|v| (200..400).contains(&v))
                {
                    bail!("health URL did not return a successful HTTP status")
                }
                Ok(first_byte)
            })
            .await
            .context("Shadowsocks health probe timed out")?
        })
    }
}

pub(super) trait HttpIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> HttpIo for T {}
type BoxIo = Box<dyn HttpIo>;

async fn http_stream(ss: &SsClient, node: &NodeConfig, url: &reqwest::Url) -> Result<BoxIo> {
    http_stream_with_roots(ss, node, url, None).await
}

pub(super) async fn http_stream_with_roots(
    ss: &SsClient,
    node: &NodeConfig,
    url: &reqwest::Url,
    roots: Option<RootCertStore>,
) -> Result<BoxIo> {
    validate_http_url(url)?;
    let host = url.host_str().context("HTTP URL has no host")?;
    let port = url
        .port_or_known_default()
        .context("HTTP URL has no port")?;
    let destination = match host.parse() {
        Ok(ip) => Address::SocketAddress(SocketAddr::new(ip, port)),
        Err(_) => Address::DomainNameAddress(host.to_owned(), port),
    };
    let stream = ss.connect(node, destination).await?;
    if url.scheme() == "https" {
        let roots = roots.unwrap_or_else(|| {
            RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
        });
        let provider = tokio_rustls::rustls::crypto::ring::default_provider();
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let name = ServerName::try_from(host.to_owned()).context("invalid TLS server name")?;
        Ok(Box::new(
            connector
                .connect(name, stream)
                .await
                .context("TLS over Shadowsocks")?,
        ))
    } else {
        Ok(Box::new(stream))
    }
}
fn validate_http_url(url: &reqwest::Url) -> Result<()> {
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        bail!("expected HTTP(S) URL without credentials")
    }
    Ok(())
}
fn authority(url: &reqwest::Url) -> Result<String> {
    let host = url.host_str().context("missing HTTP host")?;
    Ok(if let Some(port) = url.port() {
        format!("{host}:{port}")
    } else {
        host.to_owned()
    })
}
fn request_path(url: &reqwest::Url) -> String {
    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    }
}

#[cfg(test)]
mod diagnostic_trace_tests {
    use super::*;
    use crate::proxy::SelectedNode;

    struct UnusedSelector;
    impl NodeSelector for UnusedSelector {
        fn select(&self, _: &str, _: SocketAddr, _: SocketAddr) -> Result<SelectedNode> {
            bail!("unused")
        }
    }
    #[test]
    fn preview_trace_is_bounded_and_does_not_record_into_regular_transport() {
        let server = "127.0.0.1:53".parse().unwrap();
        let recording = ProxyDnsTransport::new_recording(Arc::new(UnusedSelector));
        for _ in 0..PREVIEW_TRACE_LIMIT + 2 {
            recording.record_preview(server, "DIRECT", false, None, true, false);
        }
        let (attempts, truncated) = recording.preview_trace();
        assert_eq!(attempts.len(), PREVIEW_TRACE_LIMIT);
        assert!(truncated);
        assert!(attempts.iter().all(|attempt| attempt.node.is_none()
            && attempt.node_definition_id.is_none()
            && attempt.error_code.is_none()));
        let normal = ProxyDnsTransport::new(Arc::new(UnusedSelector));
        normal.record_preview(server, "proxy", true, None, false, true);
        let (attempts, truncated) = normal.preview_trace();
        assert!(attempts.is_empty());
        assert!(!truncated);
    }
}
