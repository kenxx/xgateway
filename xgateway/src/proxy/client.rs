//! Shadowsocks 2022 transport. Encryption and protocol parsing belong to the
//! upstream crate; this module owns session IDs, deadlines and replay windows.
use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::{Context as _, Result, bail};
use shadowsocks::{
    config::ServerType,
    context::{Context, SharedContext},
    net::{ConnectOpts, TcpStream, UdpSocket},
    relay::{
        socks5::Address,
        tcprelay::ProxyClientStream,
        udprelay::{ProxySocket, options::UdpSocketControlData},
    },
};
use tokio::{io::AsyncWriteExt, time::timeout};

use super::diagnostics::TransportStage;

use crate::{
    config::NodeConfig,
    group::ResolvedTarget,
    resources::{self, Budgeted, FdBudget, FdClass, FdPermit},
};

/// A deliberate policy rejection is terminal: callers must not retry another
/// route or DNS server, which could turn a rejected request into an allowed one.
#[derive(Debug)]
pub struct RejectedTarget;
impl std::fmt::Display for RejectedTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("proxy group selected REJECT")
    }
}
impl std::error::Error for RejectedTarget {}
pub fn is_rejected_target(error: &anyhow::Error) -> bool {
    error.is::<RejectedTarget>()
}

pub(super) trait OutboundIo:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> OutboundIo for T {}
pub(super) type OutboundStream = Box<dyn OutboundIo>;

pub type SsStream = Budgeted<ProxyClientStream<TcpStream>>;
static TCP_OPTIONS: std::sync::LazyLock<ConnectOpts> = std::sync::LazyLock::new(|| {
    let mut options = ConnectOpts::default();
    options.tcp.nodelay = super::tcp_copy::nodelay_enabled();
    options
});

#[derive(Clone)]
pub struct SsClient {
    context: SharedContext,
    pub timeout: Duration,
    fd_class: FdClass,
    budget: Arc<FdBudget>,
}

impl Default for SsClient {
    fn default() -> Self {
        Self {
            context: Context::new_shared(ServerType::Local),
            timeout: Duration::from_secs(10),
            fd_class: FdClass::Proxy,
            budget: resources::global().clone(),
        }
    }
}

impl SsClient {
    /// DNS sockets retain their protected allocation while idle in the stream pool.
    pub(crate) fn with_fd_class(mut self, class: FdClass) -> Self {
        self.fd_class = class;
        self
    }

    #[cfg(test)]
    pub(super) fn with_fd_budget(mut self, budget: Arc<FdBudget>) -> Self {
        self.budget = budget;
        self
    }

    pub(super) async fn connect_target(
        &self,
        target: &ResolvedTarget,
        destination: Address,
    ) -> Result<OutboundStream> {
        if matches!(target, ResolvedTarget::Reject) {
            return Err(RejectedTarget.into());
        }
        let permit = self.budget.try_acquire(self.fd_class, 1)?;
        self.connect_target_with_permit(target, destination, permit)
            .await
    }

    pub(super) async fn connect_target_with_permit(
        &self,
        target: &ResolvedTarget,
        destination: Address,
        permit: FdPermit,
    ) -> Result<OutboundStream> {
        match target {
            ResolvedTarget::Reject => Err(RejectedTarget.into()),
            ResolvedTarget::Proxy(node) => Ok(Box::new(
                self.connect_with_permit(node, destination, permit).await?,
            )),
            ResolvedTarget::Direct => {
                // Local egress never traverses the LAN ingress classifier. Do
                // not copy the transparent listener's SO_MARK to this socket:
                // it identifies an accepted proxy flow, not an outbound one.
                let stream = timeout(self.timeout, async {
                    match destination {
                        Address::SocketAddress(address) => {
                            tokio::net::TcpStream::connect(address).await
                        }
                        Address::DomainNameAddress(host, port) => {
                            tokio::net::TcpStream::connect((host.as_str(), port)).await
                        }
                    }
                })
                .await
                .context(TransportStage::DirectConnect)?
                .context(TransportStage::DirectConnect)?;
                if super::tcp_copy::nodelay_enabled() {
                    stream
                        .set_nodelay(true)
                        .context(TransportStage::DirectConnect)?;
                }
                Ok(Box::new(Budgeted::new(stream, permit)))
            }
        }
    }

    pub(super) async fn udp_target(
        &self,
        target: &ResolvedTarget,
        destination: Address,
    ) -> Result<OutboundUdpSession> {
        match target {
            ResolvedTarget::Reject => Err(RejectedTarget.into()),
            ResolvedTarget::Proxy(node) => Ok(OutboundUdpSession::Proxy(
                self.udp(node, destination).await?,
            )),
            ResolvedTarget::Direct => {
                let Address::SocketAddress(address) = destination else {
                    bail!("DIRECT UDP requires a numeric destination")
                };
                let permit = self.budget.try_acquire(self.fd_class, 1)?;
                let socket = tokio::net::UdpSocket::bind(if address.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                })
                .await?;
                socket.connect(address).await?;
                Ok(OutboundUdpSession::Direct(Arc::new(Budgeted::new(
                    socket, permit,
                ))))
            }
        }
    }

    pub async fn connect(&self, node: &NodeConfig, destination: Address) -> Result<SsStream> {
        let permit = self.budget.try_acquire(self.fd_class, 1)?;
        self.connect_with_permit(node, destination, permit).await
    }

    async fn connect_with_permit(
        &self,
        node: &NodeConfig,
        destination: Address,
        permit: FdPermit,
    ) -> Result<SsStream> {
        let server = node
            .prepared_server()
            .context(TransportStage::NodeConfiguration)?;
        // A domain node may race one IPv4 and one IPv6 socket. Keep its
        // additional ticket until the connect future has dropped the loser.
        let dialing = if matches!(
            server.addr(),
            shadowsocks::config::ServerAddr::DomainName(_, _)
        ) {
            Some(self.budget.try_acquire(permit.class(), 1)?)
        } else {
            None
        };
        timeout(self.timeout, async {
            let mut stream = Budgeted::new(
                ProxyClientStream::connect_with_opts(
                    self.context.clone(),
                    &server,
                    destination,
                    &TCP_OPTIONS,
                )
                .await
                .context(TransportStage::NodeConnect)?,
                permit,
            );
            drop(dialing);
            // A single empty write sends the encrypted destination header with
            // SS2022 padding. Without it server-first protocols (SSH/SMTP) can
            // deadlock while both sides wait for the other's first payload.
            stream
                .write(&[])
                .await
                .context(TransportStage::NodeHandshake)?;
            stream
                .flush()
                .await
                .context(TransportStage::NodeHandshake)?;
            Ok::<_, anyhow::Error>(stream)
        })
        .await
        .context(TransportStage::NodeConnect)?
    }

    pub async fn udp(&self, node: &NodeConfig, destination: Address) -> Result<SsUdpSession> {
        let server = node.prepared_server()?;
        let permit = self.budget.try_acquire(self.fd_class, 1)?;
        let mut socket = timeout(
            self.timeout,
            ProxySocket::connect(self.context.clone(), &server),
        )
        .await
        .context("Shadowsocks UDP connection timed out")??;
        socket.set_send_timeout(Some(self.timeout));
        let mut control = UdpSocketControlData::default();
        control.client_session_id = rand::random();
        Ok(SsUdpSession {
            socket: Arc::new(Budgeted::new(
                super::udp_buffer::Buffered::new(socket),
                permit,
            )),
            destination,
            control,
            replay: HashMap::new(),
        })
    }
}

/// A DIRECT association is a connected socket, so only the selected endpoint
/// can send replies. SS associations additionally authenticate replay metadata.
pub(super) enum OutboundUdpSession {
    Proxy(SsUdpSession),
    Direct(Arc<Budgeted<tokio::net::UdpSocket>>),
}
impl OutboundUdpSession {
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        match self {
            Self::Proxy(session) => session.send(payload).await,
            Self::Direct(socket) => {
                socket.send(payload).await?;
                Ok(())
            }
        }
    }
    pub fn receiver(&self) -> OutboundUdpReceiver {
        match self {
            Self::Proxy(session) => OutboundUdpReceiver::Proxy(session.receiver()),
            Self::Direct(socket) => OutboundUdpReceiver::Direct(socket.clone()),
        }
    }
    pub fn accept_response(&mut self, control: &Option<UdpSocketControlData>) -> bool {
        match (self, control) {
            (Self::Proxy(session), Some(control)) => session.accept_response(control),
            (Self::Direct(_), None) => true,
            _ => false,
        }
    }
}
pub(super) enum OutboundUdpReceiver {
    Proxy(SsUdpReceiver),
    Direct(Arc<Budgeted<tokio::net::UdpSocket>>),
}
impl OutboundUdpReceiver {
    pub async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, Option<UdpSocketControlData>)> {
        match self {
            Self::Proxy(receiver) => {
                let (length, control) = receiver.recv(buffer).await?;
                Ok((length, Some(control)))
            }
            Self::Direct(socket) => Ok((socket.recv(buffer).await?, None)),
        }
    }
}

/// One encrypted association per client/destination pair. A monotonically
/// increasing packet ID is mandatory in SS2022; the crate's default control
/// data alone would reuse nonces and session IDs across packets.
pub struct SsUdpSession {
    socket: Arc<Budgeted<super::udp_buffer::Buffered<ProxySocket<UdpSocket>>>>,
    destination: Address,
    control: UdpSocketControlData,
    replay: HashMap<u64, ReplayWindow>,
}

impl SsUdpSession {
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.control.packet_id = self
            .control
            .packet_id
            .checked_add(1)
            .context("UDP session counter exhausted")?;
        self.socket
            .send_with_ctrl(&self.destination, &self.control, payload)
            .await?;
        Ok(())
    }

    /// Receive separately from send so full duplex sessions do not serialize
    /// outgoing packets behind an unanswered earlier datagram.
    pub fn receiver(&self) -> SsUdpReceiver {
        SsUdpReceiver {
            socket: self.socket.clone(),
            destination: self.destination.clone(),
            client_session_id: self.control.client_session_id,
        }
    }

    pub fn accept_response(&mut self, control: &UdpSocketControlData) -> bool {
        if control.client_session_id != self.control.client_session_id {
            return false;
        }
        if !self.replay.contains_key(&control.server_session_id) && self.replay.len() >= 8 {
            return false;
        }
        self.replay
            .entry(control.server_session_id)
            .or_default()
            .accept(control.packet_id)
    }
}

pub struct SsUdpReceiver {
    socket: Arc<Budgeted<super::udp_buffer::Buffered<ProxySocket<UdpSocket>>>>,
    destination: Address,
    client_session_id: u64,
}

impl SsUdpReceiver {
    pub async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, UdpSocketControlData)> {
        loop {
            let (length, destination, _, control) = match self.socket.recv_with_ctrl(buffer).await {
                Ok(value) => value,
                Err(shadowsocks::relay::udprelay::proxy_socket::ProxySocketError::IoError(
                    error,
                )) => return Err(error.into()),
                Err(error) => {
                    super::udp_diagnostics::INVALID_RESPONSE
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tracing::debug!(%error, "discard invalid encrypted UDP response");
                    continue;
                }
            };
            let Some(control) = control else {
                super::udp_diagnostics::UNEXPECTED_RESPONSE
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                continue;
            };
            if destination != self.destination
                || control.client_session_id != self.client_session_id
            {
                super::udp_diagnostics::UNEXPECTED_RESPONSE
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                continue;
            }
            return Ok((length, control));
        }
    }
}

/// Bounded sliding replay window allows reordering without accepting an
/// already authenticated packet twice. The protocol crate authenticates the
/// header, timestamp, server session and client session before this check.
#[derive(Default)]
struct ReplayWindow {
    highest: Option<u64>,
    bits: [u64; 16],
}
impl ReplayWindow {
    fn accept(&mut self, packet: u64) -> bool {
        let Some(highest) = self.highest else {
            self.highest = Some(packet);
            self.bits[0] = 1;
            return true;
        };
        if packet > highest {
            let delta = packet - highest;
            let mut next = [0u64; 16];
            if delta < 1024 {
                // Shift whole words and carry instead of testing 1024 bits.
                let words = delta as usize / 64;
                let shift = delta as usize % 64;
                for (index, value) in next.iter_mut().enumerate().skip(words) {
                    *value = self.bits[index - words] << shift;
                    if shift != 0 && index > words {
                        *value |= self.bits[index - words - 1] >> (64 - shift);
                    }
                }
            }
            self.bits = next;
            self.highest = Some(packet);
        }
        let age = self.highest.unwrap() - packet;
        if age >= 1024 {
            return false;
        }
        let age = age as usize;
        let bit = 1 << (age % 64);
        if self.bits[age / 64] & bit != 0 {
            return false;
        }
        self.bits[age / 64] |= bit;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_matches_set_model_across_word_boundaries() {
        let mut window = ReplayWindow::default();
        let mut seen = std::collections::BTreeSet::new();
        let mut highest = 0u64;
        let mut random = 17u64;
        for index in 0..20_000u64 {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let packet = if index % 3 == 0 {
                highest.saturating_sub(random % 1200)
            } else {
                highest.saturating_add([1, 63, 64, 65, 1023, 1024][(random % 6) as usize])
            };
            highest = highest.max(packet);
            seen.retain(|old| highest - *old < 1024);
            let expected = highest - packet < 1024 && seen.insert(packet);
            assert_eq!(window.accept(packet), expected, "packet {packet}");
        }
    }

    #[test]
    fn replay_reordering_and_window_bounds() {
        let mut window = ReplayWindow::default();
        assert!(window.accept(70));
        assert!(window.accept(69));
        assert!(!window.accept(70));
        assert!(window.accept(1025));
        assert!(window.accept(1024));
        assert!(!window.accept(1));
        assert!(window.accept(u64::MAX));
        assert!(!window.accept(u64::MAX));
        assert!(window.accept(u64::MAX - 1));
    }
}
