use anyhow::{Context, Result, bail};
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{
    Request,
    header::{AUTHORIZATION, HOST, HeaderValue, LOCATION},
};
use hyper_util::rt::TokioIo;
use rustls_platform_verifier::BuilderVerifierExt;
use shadowsocks::relay::socks5::Address;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

use super::diagnostics::{ProbeResponseError, TransportStage};
use super::{
    NodeSelector, RejectedTarget, SsClient, resolved_target_definition_id, transport_client,
};
use crate::{
    config::{DnsUpstream, NodeConfig},
    dns::{
        DirectDnsTransport, DnsEndpoint, DnsPreviewAttempt, DnsProtocol, DnsTransport,
        ExchangeFuture,
        failure::{DnsFailure, category, ensure_budget, is_timeout, within_deadline},
        stream::{BoxDnsIo, DnsStreamPool},
        transport::{DnsDestination, destinations, effective_endpoint, legacy_upstream},
    },
    group::{HealthProbe, ResolvedTarget},
    providers::{DirectDownloader, DownloadFuture, ProviderDownloader},
    resources::{self, FdClass},
};

pub struct ProxyDnsTransport {
    selector: Arc<dyn NodeSelector>,
    ss: SsClient,
    pub timeout: Duration,
    preview_trace: Option<Mutex<PreviewTrace>>,
    direct: DirectDnsTransport,
    pub(super) streams: DnsStreamPool,
}
const PREVIEW_TRACE_LIMIT: usize = 64;

/// Record failures at the SS socket boundary before TLS/hyper wraps them.
/// A valid TLS alert, HTTP error or DNS mismatch never crosses this boundary
/// as an I/O error and therefore cannot penalize the shared proxy node.
#[derive(Debug)]
struct ProxyDnsIoFailure(io::Error);
impl std::fmt::Display for ProxyDnsIoFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", DnsFailure::ProxyIo, self.0)
    }
}
impl std::error::Error for ProxyDnsIoFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
struct ProxyDnsIo(BoxDnsIo);
fn proxy_io_result<T>(result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| io::Error::new(error.kind(), ProxyDnsIoFailure(error)))
}
impl AsyncRead for ProxyDnsIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_read(cx, buffer)
            .map(proxy_io_result)
    }
}
impl AsyncWrite for ProxyDnsIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0)
            .poll_write(cx, bytes)
            .map(proxy_io_result)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx).map(proxy_io_result)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx).map(proxy_io_result)
    }
}
fn proxy_io_failed(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<ProxyDnsIoFailure>()
            || cause
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .is_some_and(|inner| inner.is::<ProxyDnsIoFailure>())
    })
}
#[derive(Default)]
struct PreviewTrace {
    attempts: Vec<DnsPreviewAttempt>,
    truncated: bool,
}
impl ProxyDnsTransport {
    pub fn new(selector: Arc<dyn NodeSelector>) -> Self {
        Self {
            selector,
            ss: SsClient::default().with_fd_class(FdClass::Dns),
            timeout: Duration::from_secs(3),
            preview_trace: None,
            direct: DirectDnsTransport::default(),
            streams: DnsStreamPool::default(),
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
    fn push_preview(
        &self,
        server: &str,
        via: &str,
        protocol: &'static str,
        node: Option<&ResolvedTarget>,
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
            server: server.into(),
            protocol,
            via: via.into(),
            node: node
                .and_then(ResolvedTarget::node)
                .map(|node| node.name.clone()),
            node_definition_id: node
                .filter(|target| target.node().is_some())
                .map(resolved_target_definition_id),
            status: "failed",
            error_code,
        });
        Some(index)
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
    fn exchange_with<'a>(
        &'a self,
        endpoint: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        tcp: bool,
        preview: bool,
        deadline: tokio::time::Instant,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            let endpoint = effective_endpoint(endpoint, tcp);
            let protocol = endpoint.protocol_name();
            let via = upstream.via.as_str();
            let label = endpoint.url.as_ref().map_or_else(
                || {
                    if let Some(address) = endpoint.socket_addr() {
                        address.to_string()
                    } else {
                        format!("{}:{}", endpoint.host, endpoint.port)
                    }
                },
                |url| url.to_string(),
            );
            if via == "DIRECT" {
                let attempt = if preview {
                    self.push_preview(&label, via, protocol, None, Some("diagnostic_cancelled"))
                } else {
                    None
                };
                let result = self
                    .direct
                    .exchange_endpoint(&endpoint, upstream, request, false, deadline)
                    .await;
                if preview {
                    self.finish_preview(attempt, result.is_ok());
                }
                return result;
            }
            let mut last = anyhow::anyhow!("DNS upstream has no addresses");
            for target in destinations(&endpoint, upstream)? {
                ensure_budget(deadline)?;
                let selection = match &target {
                    DnsDestination::Socket(address) if address.is_ipv4() => {
                        if preview {
                            self.selector
                                .select_preview(via, transport_client(), *address)
                        } else {
                            self.selector.select(via, transport_client(), *address)
                        }
                    }
                    _ => {
                        let hostname = match &target {
                            DnsDestination::Hostname(host, _) => host.clone(),
                            DnsDestination::Socket(address) => address.ip().to_string(),
                        };
                        if preview {
                            self.selector.select_hostname_preview(
                                via,
                                transport_client(),
                                &hostname,
                                endpoint.port,
                            )
                        } else {
                            self.selector.select_hostname(
                                via,
                                transport_client(),
                                &hostname,
                                endpoint.port,
                            )
                        }
                    }
                };
                let selected = match selection {
                    Ok(selected) => selected,
                    Err(error) => {
                        if preview {
                            self.push_preview(
                                &label,
                                via,
                                protocol,
                                None,
                                Some("node_selection_failed"),
                            );
                        }
                        return Err(error);
                    }
                };
                let attempt = if preview {
                    self.push_preview(
                        &label,
                        via,
                        protocol,
                        Some(&selected.node),
                        Some("diagnostic_cancelled"),
                    )
                } else {
                    None
                };
                if matches!(selected.node, ResolvedTarget::Reject) {
                    if let (Some(trace), Some(index)) = (&self.preview_trace, attempt)
                        && let Some(attempt) = trace
                            .lock()
                            .expect("diagnostic trace lock poisoned")
                            .attempts
                            .get_mut(index)
                    {
                        attempt.error_code = Some("target_rejected");
                    }
                    return Err(RejectedTarget.into());
                }
                // A group can resolve to DIRECT, but DNS hostnames still need
                // explicit bootstrap IPs. Never call the host resolver, which
                // may point back to this same DNS listener.
                if matches!(selected.node, ResolvedTarget::Direct)
                    && matches!(target, DnsDestination::Hostname(..))
                {
                    if preview {
                        self.finish_preview(attempt, false);
                    }
                    bail!(
                        "DIRECT DNS hostname {} requires bootstrap IP addresses",
                        endpoint.host
                    );
                }
                let destination = match &target {
                    DnsDestination::Socket(address) => Address::SocketAddress(*address),
                    DnsDestination::Hostname(host, port) => {
                        Address::DomainNameAddress(host.clone(), *port)
                    }
                };
                let proxy = selected.node.node().is_some();
                let connecting = AtomicBool::new(false);
                let attempt_deadline = deadline.min(tokio::time::Instant::now() + self.timeout);
                let result = within_deadline(attempt_deadline, async {
                    if endpoint.protocol == DnsProtocol::Udp {
                        connecting.store(true, Ordering::Relaxed);
                        let mut session = self
                            .ss
                            .udp_target(&selected.node, destination)
                            .await
                            .context(if proxy {
                                DnsFailure::ProxyConnect
                            } else {
                                DnsFailure::UpstreamIo
                            })?;
                        connecting.store(false, Ordering::Relaxed);
                        session.send(&request).await.context(if proxy {
                            DnsFailure::ProxyIo
                        } else {
                            DnsFailure::UpstreamIo
                        })?;
                        let receiver = session.receiver();
                        let mut answer = vec![0; 65_536];
                        loop {
                            let (length, control) =
                                receiver.recv(&mut answer).await.context(if proxy {
                                    DnsFailure::ProxyIo
                                } else {
                                    DnsFailure::UpstreamIo
                                })?;
                            if session.accept_response(&control)
                                && length >= 12
                                && request.len() >= 2
                                && answer[..2] == request[..2]
                            {
                                answer.truncate(length);
                                let expected = hickory_proto::op::Message::from_vec(&request)?;
                                crate::dns::decode_upstream(&answer, &expected)?;
                                break Ok(answer);
                            }
                        }
                    } else {
                        // Pin a pooled connection to its actual node definition and target.
                        // Group switches/key rotation can never reuse another node's stream.
                        let key = format!(
                            "{via}|{}|{endpoint:?}|{target:?}",
                            resolved_target_definition_id(&selected.node)
                        );
                        self.streams
                            .exchange(key, &endpoint, request.clone(), async {
                                connecting.store(true, Ordering::Relaxed);
                                let stream = self
                                    .ss
                                    .connect_target(&selected.node, destination)
                                    .await
                                    .context(if proxy {
                                        DnsFailure::ProxyConnect
                                    } else {
                                        DnsFailure::UpstreamIo
                                    })?;
                                connecting.store(false, Ordering::Relaxed);
                                let stream = Box::new(stream) as BoxDnsIo;
                                Ok(if proxy {
                                    Box::new(ProxyDnsIo(stream)) as BoxDnsIo
                                } else {
                                    stream
                                })
                            })
                            .await
                    }
                })
                .await
                .map_err(|error| {
                    if proxy_io_failed(&error) {
                        error.context(DnsFailure::ProxyIo)
                    } else {
                        error
                    }
                });
                if preview {
                    self.finish_preview(attempt, result.is_ok());
                } else {
                    match &result {
                        Ok(_) => selected.passive_success(),
                        Err(error)
                            if proxy
                                && (matches!(
                                    category(error),
                                    Some(DnsFailure::ProxyConnect | DnsFailure::ProxyIo)
                                ) || proxy_io_failed(error)
                                    || (is_timeout(error)
                                        && connecting.load(Ordering::Relaxed))) =>
                        {
                            selected.passive_failure(error)
                        }
                        Err(_) => {}
                    }
                }
                match result {
                    Ok(answer) => return Ok(answer),
                    Err(error) if resources::is_local_resource_error(&error) => return Err(error),
                    Err(error) => last = error,
                }
            }
            Err(last)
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
        Box::pin(async move {
            self.exchange_with(
                &DnsEndpoint::parse(&server.to_string())?,
                &legacy_upstream(via),
                request,
                tcp,
                false,
                tokio::time::Instant::now() + self.timeout,
            )
            .await
        })
    }
    fn exchange_preview<'a>(
        &'a self,
        server: SocketAddr,
        via: &'a str,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.exchange_with(
                &DnsEndpoint::parse(&server.to_string())?,
                &legacy_upstream(via),
                request,
                tcp,
                true,
                tokio::time::Instant::now() + self.timeout,
            )
            .await
        })
    }
    fn exchange_server<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        self.exchange_with(
            server,
            upstream,
            request,
            tcp,
            false,
            tokio::time::Instant::now() + self.timeout,
        )
    }
    fn exchange_server_preview<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        self.exchange_with(
            server,
            upstream,
            request,
            tcp,
            true,
            tokio::time::Instant::now() + self.timeout,
        )
    }
    fn exchange_server_until<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        tcp: bool,
        deadline: tokio::time::Instant,
    ) -> ExchangeFuture<'a> {
        self.exchange_with(server, upstream, request, tcp, false, deadline)
    }
    fn exchange_server_preview_until<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        tcp: bool,
        deadline: tokio::time::Instant,
    ) -> ExchangeFuture<'a> {
        self.exchange_with(server, upstream, request, tcp, true, deadline)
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
            if via == "REJECT" {
                return Err(RejectedTarget.into());
            }
            download_http(&self.ss, url, Some((&*self.selector, via))).await
        })
    }
}

/// The same socket-owning transport serves DIRECT provider downloads. Unlike
/// an opaque HTTP client pool, every live/connecting socket keeps its FD ticket.
pub(crate) async fn download_direct(url: &str) -> Result<Vec<u8>> {
    download_http(&SsClient::default(), url, None).await
}

async fn download_http(
    ss: &SsClient,
    url: &str,
    selector: Option<(&dyn NodeSelector, &str)>,
) -> Result<Vec<u8>> {
    let mut url = reqwest::Url::parse(url)?;
    // reqwest's DIRECT downloader accepted URL userinfo as HTTP Basic auth.
    // Strip it from the URL before routing and never carry it across origins.
    let mut authorization = if selector.is_none() {
        take_url_authorization(&mut url)?
    } else {
        None
    };
    timeout(Duration::from_secs(30), async {
        for redirects in 0..=10 {
            validate_http_url(&url)?;
            let host = http_host(&url)?;
            let port = url.port_or_known_default().context("missing HTTP port")?;
            let selected = if let Some((selector, via)) = selector {
                Some(if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                    selector.select(via, transport_client(), SocketAddr::new(ip.into(), port))?
                } else {
                    selector.select_hostname(via, transport_client(), &host, port)?
                })
            } else {
                None
            };
            let direct = ResolvedTarget::Direct;
            let target = selected.as_ref().map_or(&direct, |selected| &selected.node);
            let io = match http_stream(ss, target, &url).await {
                Ok(io) => io,
                Err(error) => {
                    if let Some(selected) = &selected {
                        selected.passive_failure(&error);
                    }
                    return Err(error);
                }
            };
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
            let connection = tokio::spawn(async move {
                let _ = connection.await;
            });
            let guard = AbortOnDrop(connection.abort_handle());
            let mut request = Request::builder()
                .method("GET")
                .uri(request_path(&url))
                .header(HOST, authority(&url)?)
                .header("Connection", "close");
            if let Some(authorization) = &authorization {
                request = request.header(AUTHORIZATION, authorization);
            }
            let request = request.body(Empty::<Bytes>::new())?;
            let mut response = sender.send_request(request).await?;
            // HTTP response bytes have crossed the authenticated SS transport;
            // merely opening the socket above could not establish node health.
            if let Some(selected) = &selected {
                selected.passive_success();
            }
            if response.status().is_redirection() {
                if redirects == 10 {
                    bail!("provider redirect limit exceeded")
                }
                let location = response
                    .headers()
                    .get(LOCATION)
                    .context("HTTP redirect has no Location")?
                    .to_str()?;
                let next = url.join(location)?;
                validate_http_url(&next)?;
                if next.origin() != url.origin() {
                    authorization = None;
                }
                url = next;
                drop(response);
                drop(sender);
                drop(guard);
                let _ = connection.await;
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
            drop(response);
            drop(sender);
            drop(guard);
            let _ = connection.await;
            return Ok(bytes);
        }
        bail!("provider redirect limit exceeded")
    })
    .await
    .context("provider download timed out")?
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
        self.probe_route(ResolvedTarget::Proxy(node), url, Duration::from_secs(10))
    }
    fn probe_direct<'a>(
        &'a self,
        url: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Duration>> + Send + 'a>> {
        self.probe_route(ResolvedTarget::Direct, url, Duration::from_secs(10))
    }
    fn probe_target_with_timeout<'a>(
        &'a self,
        target: ResolvedTarget,
        url: &'a str,
        deadline: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Duration>> + Send + 'a>> {
        self.probe_route(target, url, deadline)
    }
}
impl SsHealthProbe {
    fn probe_route<'a>(
        &'a self,
        target: ResolvedTarget,
        url: &'a str,
        deadline: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Duration>> + Send + 'a>> {
        Box::pin(async move {
            let url = reqwest::Url::parse(url).context(TransportStage::ProbeUrl)?;
            validate_http_url(&url).context(TransportStage::ProbeUrl)?;
            let mut stage = TransportStage::ProbeUrl;
            timeout(deadline, async {
                let start = Instant::now();
                let mut stream =
                    http_target_stream_with_roots(&self.ss, &target, &url, None, Some(&mut stage))
                        .await?;
                stage = TransportStage::ProbeRequest;
                let request = format!(
                    "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    request_path(&url),
                    authority(&url)?
                );
                stream.write_all(request.as_bytes()).await.context(stage)?;
                stream.flush().await.context(stage)?;
                stage = TransportStage::ProbeResponse;
                let mut first = [0];
                stream.read_exact(&mut first).await.context(stage)?;
                let first_byte = start.elapsed();
                // An arbitrary byte is insufficient to demonstrate an HTTP
                // probe succeeded. Bound the status line while retaining the
                // latency measured at the first byte, before headers or body.
                let mut status = vec![first[0]];
                stage = TransportStage::ProbeStatus;
                while status.last() != Some(&b'\n') && status.len() < 4096 {
                    status.push(stream.read_u8().await.context(stage)?)
                }
                let line =
                    std::str::from_utf8(&status).context(ProbeResponseError::InvalidStatus)?;
                let mut fields = line.split_whitespace();
                if status.last() != Some(&b'\n')
                    || !fields
                        .next()
                        .is_some_and(|v| matches!(v, "HTTP/1.0" | "HTTP/1.1"))
                {
                    return Err(ProbeResponseError::InvalidStatus.into());
                }
                let code = fields
                    .next()
                    .filter(|v| v.len() == 3)
                    .and_then(|v| v.parse::<u16>().ok())
                    .ok_or(ProbeResponseError::InvalidStatus)?;
                if !(200..400).contains(&code) {
                    return Err(ProbeResponseError::Status(code).into());
                }
                Ok(first_byte)
            })
            .await
            .map_err(|error| anyhow::Error::new(error).context(stage))?
        })
    }
}

type BoxIo = super::client::OutboundStream;

#[derive(Clone, Debug)]
struct PlatformTlsFailure(Arc<anyhow::Error>);
impl std::fmt::Display for PlatformTlsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}
impl std::error::Error for PlatformTlsFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref().as_ref())
    }
}
type PlatformTlsResult = std::result::Result<Arc<ClientConfig>, PlatformTlsFailure>;
static PLATFORM_HTTP_TLS: Mutex<Option<PlatformTlsResult>> = Mutex::new(None);

/// Warm the platform CA verifier before listeners admit traffic. A missing CA
/// store is reported to the caller but need not prevent plain HTTP operation.
pub fn prepare_http_tls() -> Result<()> {
    platform_http_tls().map(|_| ())
}

fn platform_http_tls() -> Result<Arc<ClientConfig>> {
    let mut cached = PLATFORM_HTTP_TLS
        .lock()
        .expect("platform TLS cache poisoned");
    if let Some(result) = &*cached {
        return result.clone().map_err(Into::into);
    }
    let result: Result<Arc<ClientConfig>> = (|| {
        let provider = tokio_rustls::rustls::crypto::ring::default_provider();
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?;
        let verified = builder.with_platform_verifier().map_err(|error| {
            // Native CA loading can swallow EMFILE/ENFILE and report an empty
            // trust store. Preserve the local-resource cause while exhausted.
            if let Err(probe) = std::fs::File::open("/dev/null")
                && matches!(probe.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
            {
                return anyhow::Error::from(probe).context("initialize platform HTTP TLS");
            }
            anyhow::Error::from(error).context("initialize platform HTTP TLS")
        })?;
        Ok(Arc::new(verified.with_no_client_auth()))
    })();
    let result = result.map_err(|error| PlatformTlsFailure(Arc::new(error)));
    // A transient descriptor shortage must remain recoverable. Configuration
    // failures are cached so ordinary requests never repeatedly scan CA files.
    if !result
        .as_ref()
        .err()
        .is_some_and(|error| resources::is_local_resource_error(error.0.as_ref()))
    {
        *cached = Some(result.clone());
    }
    result.map_err(Into::into)
}

async fn http_stream(ss: &SsClient, target: &ResolvedTarget, url: &reqwest::Url) -> Result<BoxIo> {
    http_target_stream_with_roots(ss, target, url, None, None).await
}

#[cfg(test)]
pub(super) async fn http_stream_with_roots(
    ss: &SsClient,
    node: &NodeConfig,
    url: &reqwest::Url,
    roots: Option<RootCertStore>,
) -> Result<BoxIo> {
    http_target_stream_with_roots(
        ss,
        &ResolvedTarget::Proxy(Arc::new(node.clone())),
        url,
        roots,
        None,
    )
    .await
}

async fn http_target_stream_with_roots(
    ss: &SsClient,
    target: &ResolvedTarget,
    url: &reqwest::Url,
    roots: Option<RootCertStore>,
    mut stage: Option<&mut TransportStage>,
) -> Result<BoxIo> {
    validate_http_url(url)?;
    let host = http_host(url)?;
    let port = url
        .port_or_known_default()
        .context("HTTP URL has no port")?;
    let destination = match host.parse() {
        Ok(ip) => Address::SocketAddress(SocketAddr::new(ip, port)),
        Err(_) => Address::DomainNameAddress(host.clone(), port),
    };
    // Resolve TLS configuration before consuming an outbound socket. Normal
    // DIRECT requests reuse the verifier initialized before listener startup.
    if let Some(stage) = stage.as_deref_mut() {
        *stage = TransportStage::TlsConfiguration;
    }
    let tls_config = if url.scheme() == "https" {
        if roots.is_none() && matches!(target, ResolvedTarget::Direct) {
            Some(platform_http_tls().context(TransportStage::TlsConfiguration)?)
        } else {
            let provider = tokio_rustls::rustls::crypto::ring::default_provider();
            let builder = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()?;
            let config = match roots {
                Some(roots) => builder.with_root_certificates(roots),
                None => builder.with_root_certificates(RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                )),
            }
            .with_no_client_auth();
            Some(Arc::new(config))
        }
    } else {
        None
    };
    if let Some(stage) = stage.as_deref_mut() {
        *stage = match target {
            ResolvedTarget::Direct => TransportStage::DirectConnect,
            _ => TransportStage::NodeConnect,
        };
    }
    let stream = ss.connect_target(target, destination).await?;
    if let Some(config) = tls_config {
        if let Some(stage) = stage {
            *stage = TransportStage::TlsHandshake;
        }
        let connector = TlsConnector::from(config);
        let name = ServerName::try_from(host.to_owned()).context("invalid TLS server name")?;
        Ok(Box::new(
            connector
                .connect(name, stream)
                .await
                .context(TransportStage::TlsHandshake)?,
        ))
    } else {
        Ok(stream)
    }
}
fn http_host(url: &reqwest::Url) -> Result<String> {
    Ok(match url.host().context("HTTP URL has no host")? {
        url::Host::Domain(host) => host.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    })
}

fn take_url_authorization(url: &mut reqwest::Url) -> Result<Option<HeaderValue>> {
    if url.username().is_empty() && url.password().is_none() {
        return Ok(None);
    }
    let username = percent_encoding::percent_decode_str(url.username())
        .decode_utf8()
        .context("provider URL username is not UTF-8")?;
    let password = percent_encoding::percent_decode_str(url.password().unwrap_or_default())
        .decode_utf8()
        .context("provider URL password is not UTF-8")?;
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    let mut authorization = HeaderValue::from_str(&format!("Basic {encoded}"))?;
    authorization.set_sensitive(true);
    url.set_username("")
        .map_err(|_| anyhow::anyhow!("provider URL cannot contain a username"))?;
    url.set_password(None)
        .map_err(|_| anyhow::anyhow!("provider URL cannot contain a password"))?;
    Ok(Some(authorization))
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
        let server = "127.0.0.1:53";
        let recording = ProxyDnsTransport::new_recording(Arc::new(UnusedSelector));
        for _ in 0..PREVIEW_TRACE_LIMIT + 2 {
            let index = recording.push_preview(server, "DIRECT", "udp", None, None);
            recording.finish_preview(index, true);
        }
        let (attempts, truncated) = recording.preview_trace();
        assert_eq!(attempts.len(), PREVIEW_TRACE_LIMIT);
        assert!(truncated);
        assert!(attempts.iter().all(|attempt| attempt.node.is_none()
            && attempt.node_definition_id.is_none()
            && attempt.error_code.is_none()));
        let normal = ProxyDnsTransport::new(Arc::new(UnusedSelector));
        normal.push_preview(server, "proxy", "tcp", None, Some("node_selection_failed"));
        let (attempts, truncated) = normal.preview_trace();
        assert!(attempts.is_empty());
        assert!(!truncated);
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;
    use crate::resources::FdBudget;
    use tokio::net::{TcpListener, TcpStream};

    async fn read_request(stream: &mut TcpStream) -> String {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 4096);
            request.push(stream.read_u8().await.unwrap());
        }
        String::from_utf8(request).unwrap()
    }

    #[test]
    fn provider_url_auth_and_ipv6_are_preserved_without_credentials_in_request_target() {
        let mut url =
            reqwest::Url::parse("https://user%40name:p%3Ass@[::1]:8443/list?q=1").unwrap();
        let authorization = take_url_authorization(&mut url).unwrap().unwrap();
        assert!(authorization.is_sensitive());
        assert_eq!(
            authorization,
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("user@name:p:ss")
            )
        );
        assert_eq!(http_host(&url).unwrap(), "::1");
        assert_eq!(authority(&url).unwrap(), "[::1]:8443");
        assert_eq!(request_path(&url), "/list?q=1");
        assert_eq!(url.username(), "");
        assert!(url.password().is_none());
        validate_http_url(&url).unwrap();
        assert!(matches!(
            ServerName::try_from(http_host(&url).unwrap()).unwrap(),
            ServerName::IpAddress(_)
        ));
    }

    #[tokio::test]
    async fn direct_download_keeps_auth_on_same_origin_and_strips_it_on_redirect() {
        let same = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let foreign = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let foreign_url = format!("http://{}/list", foreign.local_addr().unwrap());
        let url = format!(
            "http://user%40name:p%3Ass@{}/list",
            same.local_addr().unwrap()
        );
        let expected = format!(
            "authorization: Basic {}",
            base64::engine::general_purpose::STANDARD.encode("user@name:p:ss")
        );
        let server = tokio::spawn(async move {
            for location in ["/next".to_owned(), foreign_url] {
                let (mut stream, _) = same.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                assert!(request.contains(&expected));
                assert!(!request.contains("user%40name"));
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
            let (mut stream, _) = foreign.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            assert!(!request.contains("authorization:"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let budget = FdBudget::with_capacity(1, 0, 0);
        let client = SsClient::default().with_fd_budget(budget.clone());
        assert_eq!(
            timeout(Duration::from_secs(3), download_http(&client, &url, None))
                .await
                .unwrap()
                .unwrap(),
            b"ok"
        );
        server.await.unwrap();
        assert_eq!(budget.snapshot().used_total, 0);
    }

    #[tokio::test]
    async fn direct_download_supports_ipv6_literals() {
        let listener = match TcpListener::bind("[::1]:0").await {
            Ok(listener) => listener,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
                ) =>
            {
                eprintln!("IPv6 loopback is unavailable: {error}");
                return;
            }
            Err(error) => panic!("bind IPv6 HTTP fixture: {error}"),
        };
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            assert!(request.contains(&format!("host: {address}")));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let budget = FdBudget::with_capacity(1, 0, 0);
        let client = SsClient::default().with_fd_budget(budget.clone());
        let body = timeout(
            Duration::from_secs(3),
            download_http(&client, &format!("http://{address}/list"), None),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(body, b"ok");
        server.await.unwrap();
        assert_eq!(budget.snapshot().used_total, 0);
    }

    #[tokio::test]
    async fn downloader_releases_redirect_socket_and_cancellation_closes_owned_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/redirect", listener.local_addr().unwrap());
        let (body_started, body_received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            read_request(&mut first).await;
            first
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: /body\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            // The first socket must close before following the redirect. With
            // capacity one, a request-only or pooled reservation gets caught.
            assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
            let (mut second, _) = listener.accept().await.unwrap();
            read_request(&mut second).await;
            second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
                .await
                .unwrap();
            body_started.send(()).unwrap();
            // Leave the body unfinished so cancellation owns the cleanup.
            assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
        });
        let budget = FdBudget::with_capacity(1, 0, 0);
        let client = SsClient::default().with_fd_budget(budget.clone());
        let download = tokio::spawn(async move { download_http(&client, &url, None).await });
        timeout(Duration::from_secs(3), body_received)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(budget.snapshot().used_proxy, 1);
        download.abort();
        assert!(download.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(3), async {
            while budget.snapshot().used_total != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
