use anyhow::{Context, Result, bail};
use std::{future::Future, net::SocketAddr, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

pub type ExchangeFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;

/// `via` is the configured proxy group, independently of the DNS routing target.
/// Implementations must preserve DNS-over-TCP framing and provide a deadline.
pub trait DnsTransport: Send + Sync {
    fn exchange<'a>(
        &'a self,
        server: SocketAddr,
        via: &'a str,
        request: Vec<u8>,
        tcp: bool,
    ) -> ExchangeFuture<'a>;
    /// The default supports DIRECT diagnostics; proxy transports must explicitly
    /// supply a selection path that does not advance their production scheduler.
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
            Box::pin(async { anyhow::bail!("diagnostic_transport_unavailable") })
        }
    }
}

pub struct DirectDnsTransport {
    pub timeout: Duration,
}
impl Default for DirectDnsTransport {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
        }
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
            if via != "DIRECT" {
                bail!("DNS upstream requires proxy group {via}; direct transport cannot use it");
            }
            timeout(self.timeout, async move {
                if tcp {
                    let mut stream = TcpStream::connect(server)
                        .await
                        .context("connect TCP DNS upstream")?;
                    let length =
                        u16::try_from(request.len()).context("DNS query exceeds TCP frame size")?;
                    stream.write_all(&length.to_be_bytes()).await?;
                    stream.write_all(&request).await?;
                    let length = stream.read_u16().await?;
                    if length < 12 {
                        bail!("upstream TCP DNS frame too short");
                    }
                    let mut answer = vec![0; usize::from(length)];
                    stream.read_exact(&mut answer).await?;
                    Ok(answer)
                } else {
                    let bind = if server.is_ipv4() {
                        "0.0.0.0:0"
                    } else {
                        "[::]:0"
                    };
                    let socket = UdpSocket::bind(bind).await?;
                    socket.connect(server).await?;
                    socket.send(&request).await?;
                    let mut answer = vec![0; 65_535];
                    loop {
                        let length = socket.recv(&mut answer).await?;
                        // Ignore delayed/spoofed IDs; the connected socket also
                        // restricts datagrams to the configured upstream endpoint.
                        if length >= 12 && request.len() >= 2 && answer[..2] == request[..2] {
                            answer.truncate(length);
                            return Ok(answer);
                        }
                    }
                }
            })
            .await
            .context("DNS upstream timed out")?
        })
    }
}
