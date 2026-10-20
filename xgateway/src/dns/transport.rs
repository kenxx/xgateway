use super::{
    DnsEndpoint, DnsProtocol,
    failure::{DnsFailure, classify, ensure_budget, within_deadline},
    stream::{BoxDnsIo, DnsStreamPool},
};
use crate::{
    config::DnsUpstream,
    resources::{self, Budgeted, FdClass},
};
use anyhow::{Context, Result, bail};
use std::{future::Future, net::SocketAddr, pin::Pin, time::Duration};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::Instant,
};

pub type ExchangeFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;

/// `via` is the configured proxy group, independently of the DNS routing target.
pub trait DnsTransport: Send + Sync {
    fn exchange<'a>(
        &'a self,
        server: SocketAddr,
        via: &'a str,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a>;
    fn exchange_preview<'a>(
        &'a self,
        server: SocketAddr,
        via: &'a str,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        if via == "DIRECT" {
            self.exchange(server, via, request, tcp)
        } else {
            Box::pin(async { bail!("diagnostic_transport_unavailable") })
        }
    }
    /// Explicit upstream protocols are independent of the downstream socket.
    /// Legacy implementations remain usable for numeric plain DNS endpoints.
    fn exchange_server<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        downstream_tcp: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            if !matches!(server.protocol, DnsProtocol::Udp | DnsProtocol::Tcp) {
                bail!("DNS transport does not support encrypted upstreams")
            }
            let address = server
                .socket_addr()
                .context("DNS transport requires a numeric upstream")?;
            self.exchange(
                address,
                &upstream.via,
                request,
                server.effective_tcp(downstream_tcp),
            )
            .await
        })
    }
    fn exchange_server_preview<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        downstream_tcp: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            if !matches!(server.protocol, DnsProtocol::Udp | DnsProtocol::Tcp) {
                bail!("DNS transport does not support encrypted upstreams")
            }
            let address = server
                .socket_addr()
                .context("DNS transport requires a numeric upstream")?;
            self.exchange_preview(
                address,
                &upstream.via,
                request,
                server.effective_tcp(downstream_tcp),
            )
            .await
        })
    }
    /// Absolute query budget; the default also bounds older/custom transports.
    fn exchange_server_until<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        downstream_tcp: bool,
        deadline: Instant,
    ) -> ExchangeFuture<'a> {
        Box::pin(within_deadline(
            deadline,
            self.exchange_server(server, upstream, request, downstream_tcp),
        ))
    }
    fn exchange_server_preview_until<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        downstream_tcp: bool,
        deadline: Instant,
    ) -> ExchangeFuture<'a> {
        Box::pin(within_deadline(
            deadline,
            self.exchange_server_preview(server, upstream, request, downstream_tcp),
        ))
    }
}

/// A hostname is sent to the SS remote only when no explicit bootstrap exists.
/// DIRECT never consults the host resolver (which may point back to xgateway).
#[derive(Clone, Debug)]
pub(crate) enum DnsDestination {
    Socket(SocketAddr),
    Hostname(String, u16),
}
pub(crate) fn destinations(
    server: &DnsEndpoint,
    upstream: &DnsUpstream,
) -> Result<Vec<DnsDestination>> {
    if let Some(address) = server.socket_addr() {
        return Ok(vec![DnsDestination::Socket(address)]);
    }
    if let Some(addresses) = upstream.bootstrap_ips(&server.host) {
        if addresses.is_empty() {
            bail!("DNS bootstrap address list is empty")
        }
        return Ok(addresses
            .iter()
            .map(|ip| DnsDestination::Socket(SocketAddr::new(*ip, server.port)))
            .collect());
    }
    if upstream.via == "DIRECT" {
        bail!(
            "DIRECT DNS hostname {} requires bootstrap IP addresses",
            server.host
        )
    }
    if server.protocol == DnsProtocol::Udp {
        bail!(
            "UDP DNS hostname {} requires bootstrap IP addresses",
            server.host
        )
    }
    Ok(vec![DnsDestination::Hostname(
        server.host.clone(),
        server.port,
    )])
}
pub(crate) fn effective_endpoint(server: &DnsEndpoint, downstream_tcp: bool) -> DnsEndpoint {
    if server.protocol == DnsProtocol::Udp && server.effective_tcp(downstream_tcp) {
        server.with_tcp()
    } else {
        server.clone()
    }
}
pub(crate) fn legacy_upstream(via: &str) -> DnsUpstream {
    DnsUpstream {
        name: String::new(),
        servers: Vec::new(),
        via: via.into(),
        bootstrap: Default::default(),
    }
}

pub struct DirectDnsTransport {
    pub timeout: Duration,
    pub(crate) streams: DnsStreamPool,
}
impl Default for DirectDnsTransport {
    fn default() -> Self {
        Self::with_timeout(Duration::from_secs(3))
    }
}
impl DirectDnsTransport {
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout,
            streams: DnsStreamPool::default(),
        }
    }
    pub(crate) async fn exchange_endpoint(
        &self,
        server: &DnsEndpoint,
        upstream: &DnsUpstream,
        request: Vec<u8>,
        downstream_tcp: bool,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        if upstream.via != "DIRECT" {
            bail!(
                "DNS upstream requires proxy group {}; direct transport cannot use it",
                upstream.via
            )
        }
        let server = effective_endpoint(server, downstream_tcp);
        let targets = destinations(&server, upstream)?;
        let mut last = anyhow::anyhow!("DNS upstream has no addresses");
        // All addresses share the caller's deadline. A per-attempt cap still
        // allows a quick retry when the query has budget left.
        for target in targets {
            ensure_budget(deadline)?;
            let DnsDestination::Socket(address) = target else {
                unreachable!("DIRECT destination is numeric")
            };
            let result = within_deadline(deadline.min(Instant::now() + self.timeout), async {
                if server.protocol == DnsProtocol::Udp {
                    exchange_udp(address, &request)
                        .await
                        .map_err(|error| classify(error, DnsFailure::UpstreamIo))
                } else {
                    let key = format!("DIRECT|{server:?}|{address}");
                    self.streams
                        .exchange(key, &server, request.clone(), async {
                            // Ownership stays below TLS/HTTP and travels into the
                            // idle pool or HTTP connection driver with the socket.
                            let permit = resources::global().try_acquire(FdClass::Dns, 1)?;
                            let stream = TcpStream::connect(address)
                                .await
                                .context("connect DNS upstream")
                                .context(DnsFailure::UpstreamIo)?;
                            Ok(Box::new(Budgeted::new(stream, permit)) as BoxDnsIo)
                        })
                        .await
                }
            })
            .await;
            match result {
                Ok(answer) => return Ok(answer),
                Err(error) if resources::is_local_resource_error(&error) => return Err(error),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}
impl DnsTransport for DirectDnsTransport {
    fn exchange<'a>(
        &'a self,
        server: SocketAddr,
        via: &'a str,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            self.exchange_endpoint(
                &DnsEndpoint::parse(&server.to_string())?,
                &legacy_upstream(via),
                request,
                tcp,
                Instant::now() + self.timeout,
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
        Box::pin(self.exchange_endpoint(
            server,
            upstream,
            request,
            tcp,
            Instant::now() + self.timeout,
        ))
    }
    fn exchange_server_preview<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a> {
        self.exchange_server(server, upstream, request, tcp)
    }
    fn exchange_server_until<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        tcp: bool,
        deadline: Instant,
    ) -> ExchangeFuture<'a> {
        Box::pin(self.exchange_endpoint(server, upstream, request, tcp, deadline))
    }
    fn exchange_server_preview_until<'a>(
        &'a self,
        server: &'a DnsEndpoint,
        upstream: &'a DnsUpstream,
        request: Vec<u8>,
        tcp: bool,
        deadline: Instant,
    ) -> ExchangeFuture<'a> {
        self.exchange_server_until(server, upstream, request, tcp, deadline)
    }
}
async fn exchange_udp(server: SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
    let permit = resources::global().try_acquire(FdClass::Dns, 1)?;
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    let socket = Budgeted::new(socket, permit);
    socket.connect(server).await?;
    socket.send(request).await?;
    let mut answer = vec![0; 65_535];
    loop {
        let length = socket.recv(&mut answer).await?;
        if length >= 12 && request.len() >= 2 && answer[..2] == request[..2] {
            answer.truncate(length);
            let expected = hickory_proto::op::Message::from_vec(request)?;
            super::decode_upstream(&answer, &expected)?;
            return Ok(answer);
        }
    }
}
