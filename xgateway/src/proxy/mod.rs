//! Per-group transparent TCP/UDP relay. Node selection happens only once when
//! creating a flow; each task retains its selected node and group generation.
mod client;
mod counter_history;
mod diagnostics;
mod sessions;
mod tcp_copy;
mod traffic;
mod transparent;
mod transport;
mod udp_buffer;
pub(crate) mod udp_diagnostics;

pub use client::{RejectedTarget, SsClient, SsStream, SsUdpSession, is_rejected_target};
pub(crate) use diagnostics::{TransportStage, health_error_message};
pub use sessions::{
    AttributedSessionCountersSnapshot, BatchReservation, FlowControl, FlowIdentity,
    NamedSessionCountersSnapshot, SessionAttribution, SessionCountersSnapshot, SessionLookupError,
    SessionProtocol, SessionRegistry, SessionScan, SessionSnapshot, SessionState,
    TerminationResult, UnmanagedFlows, node_definition_id, resolved_target_definition_id,
};
use sessions::{SessionHandle, SessionTask};
pub use traffic::{TrafficScan, TrafficSnapshot, traffic_snapshot};
pub(crate) use transport::download_direct;
pub use transport::{ProxyDnsTransport, ProxyDownloader, SsHealthProbe, prepare_http_tls};

#[cfg(test)]
use crate::config::NodeConfig;
use crate::group::{GroupManager, ResolvedTarget};
use crate::resources::{self, Budgeted, FdClass, FdPermit};
use anyhow::{Result, bail};
use std::{
    collections::HashMap,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch},
    task::JoinSet,
    time::{Instant, interval, sleep_until},
};
use traffic::{CountingStream, Traffic};
use transparent::{OriginalDatagram, PacketBuffer, ReplySockets, TransparentUdp};

const MAX_TCP_CONNECTIONS: usize = 16_384;

/// Capturing both objects keeps passive health reports attached to the same
/// generation that selected the node, including during deleted-group draining.
pub struct SelectedNode {
    pub node: ResolvedTarget,
    pub groups: Arc<GroupManager>,
    pub attribution: SessionAttribution,
    pub upstream_destination: Option<SocketAddr>,
}
impl SelectedNode {
    fn passive_success(&self) {
        if let Some(node) = self.node.node() {
            self.groups.passive_success(&node.name);
        }
    }
    fn passive_failure(&self, error: &anyhow::Error) {
        // A local allocation failure says nothing about the selected node.
        if resources::is_local_resource_error(error) {
            return;
        }
        if let Some(node) = self.node.node() {
            self.groups.passive_failure_with_error(&node.name, error);
        }
    }
}
pub trait NodeSelector: Send + Sync {
    fn udp_idle(&self) -> Option<Duration> {
        None
    }
    fn select(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SelectedNode>;
    fn select_flow(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
        _protocol: SessionProtocol,
    ) -> Result<SelectedNode> {
        self.select(group, client, destination)
    }
    /// Diagnostics require an independent scheduler snapshot. Implementations
    /// must explicitly provide this; falling back to select would mutate live
    /// round robin and could publish passive health observations.
    fn select_preview(
        &self,
        _group: &str,
        _client: SocketAddr,
        _destination: SocketAddr,
    ) -> Result<SelectedNode> {
        bail!("diagnostic_transport_unavailable")
    }
    fn select_hostname(
        &self,
        group: &str,
        client: SocketAddr,
        hostname: &str,
        port: u16,
    ) -> Result<SelectedNode> {
        let _ = hostname;
        self.select(
            group,
            client,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
        )
    }
    fn select_hostname_preview(
        &self,
        group: &str,
        client: SocketAddr,
        _hostname: &str,
        port: u16,
    ) -> Result<SelectedNode> {
        self.select_preview(
            group,
            client,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
        )
    }
}

/// Convenient selector for a static group table. Runtime implementations can
/// atomically load a replacement table and supply a DNS domain to select_target.
pub struct StaticSelector(pub Arc<GroupManager>);
impl NodeSelector for StaticSelector {
    fn select_hostname_preview(
        &self,
        group: &str,
        client: SocketAddr,
        hostname: &str,
        port: u16,
    ) -> Result<SelectedNode> {
        StaticSelector(Arc::new(self.0.diagnostic_clone()))
            .select_hostname(group, client, hostname, port)
    }
    fn select(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SelectedNode> {
        let (std::net::IpAddr::V4(client), std::net::IpAddr::V4(destination)) =
            (client.ip(), destination.ip())
        else {
            bail!("IPv4 proxy selection required")
        };
        Ok(SelectedNode {
            upstream_destination: None,
            node: self.0.select_target(group, client, destination, None)?,
            groups: self.0.clone(),
            attribution: SessionAttribution::default(),
        })
    }
    fn select_preview(
        &self,
        group: &str,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> Result<SelectedNode> {
        StaticSelector(Arc::new(self.0.diagnostic_clone())).select(group, client, destination)
    }
    fn select_hostname(
        &self,
        group: &str,
        client: SocketAddr,
        hostname: &str,
        _port: u16,
    ) -> Result<SelectedNode> {
        let std::net::IpAddr::V4(client) = client.ip() else {
            bail!("IPv4 proxy selection required")
        };
        Ok(SelectedNode {
            upstream_destination: None,
            node: self
                .0
                .select_target(group, client, Ipv4Addr::UNSPECIFIED, Some(hostname))?,
            groups: self.0.clone(),
            attribution: SessionAttribution::default(),
        })
    }
}

trait UdpReplies: Send + Sync {
    fn send<'a>(
        &'a self,
        source: SocketAddr,
        client: SocketAddr,
        packet: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
}
impl UdpReplies for ReplySockets {
    fn send<'a>(
        &'a self,
        source: SocketAddr,
        client: SocketAddr,
        packet: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(ReplySockets::send(self, source, client, packet))
    }
}

pub struct ProxyServer {
    group: String,
    target: u16,
    tcp: Budgeted<TcpListener>,
    udp: TransparentUdp,
    selector: Arc<dyn NodeSelector>,
    ss: SsClient,
    udp_idle: Duration,
    registry: Arc<SessionRegistry>,
    flow_control: Arc<dyn FlowControl>,
}
impl ProxyServer {
    pub async fn bind(
        group_name: String,
        target: u16,
        bind: SocketAddr,
        selector: Arc<dyn NodeSelector>,
        udp_idle: Duration,
    ) -> Result<Self> {
        Self::bind_managed(
            group_name,
            target,
            bind,
            selector,
            udp_idle,
            SessionRegistry::new(format!("inst{:016x}", rand::random::<u64>())),
            Arc::new(UnmanagedFlows),
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn bind_managed(
        group_name: String,
        target: u16,
        bind: SocketAddr,
        selector: Arc<dyn NodeSelector>,
        udp_idle: Duration,
        registry: Arc<SessionRegistry>,
        flow_control: Arc<dyn FlowControl>,
    ) -> Result<Self> {
        if xgateway_common::target_group(target).is_none() || udp_idle.is_zero() {
            bail!("invalid group target or UDP timeout")
        }
        let tcp = transparent::tcp_listener(bind, target)?;
        let local = tcp.local_addr()?;
        let udp = TransparentUdp::bind(local, target)?;
        Ok(Self {
            group: group_name,
            target,
            tcp,
            udp,
            selector,
            ss: SsClient::default(),
            udp_idle,
            registry,
            flow_control,
        })
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.tcp.local_addr()?)
    }

    /// The runtime keeps this task alive while its group has FLOW references;
    /// true shutdown means normal completion or a forced drain deadline and
    /// cancels both accepted TCP tasks and outstanding UDP associations.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<()> {
        let mut tcp_tasks = JoinSet::new();
        let mut udp_tasks = JoinSet::new();
        let mut sessions: HashMap<UdpKey, UdpAssociation> = HashMap::new();
        let replies = Arc::new(ReplySockets::new(self.udp_idle));
        let mut cleanup = interval(self.udp_idle.min(Duration::from_secs(30)));
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {if changed.is_err() || *shutdown.borrow() {break}},
                accepted = resources::accept_tcp(&self.tcp, FdClass::Proxy, 2), if tcp_tasks.len() < MAX_TCP_CONNECTIONS => {
                    let (stream, client, outbound) = accepted?;
                    let destination = match transparent::original_tcp_destination(&stream, self.target) {
                        Ok(destination) => destination,
                        Err(error) => {tracing::warn!(%error, "discard TCP connection without original destination"); continue}
                    };
                    let selected = match self.selector.select_flow(&self.group, client, destination, SessionProtocol::Tcp) {
                        Ok(selected) => selected,
                        Err(error) => {tracing::warn!(group=%self.group,%error,"cannot select TCP node"); continue}
                    };
                    let owner = match self.registry.register_target(SessionProtocol::Tcp, client, destination, self.target,
                        &self.group, &selected.node, selected.attribution.clone(), self.flow_control.clone()) {
                        Ok(owner) => owner,
                        Err(error) => {tracing::warn!(%error, "cannot register TCP proxy session"); continue}
                    };
                    let handle = owner.handle();
                    let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                    let traffic = Traffic::selected(&self.group, selected.node.name());
                    let ss = self.ss.clone();
                    let session=SessionTask::new(owner,tcp_session(stream, destination, selected, ss, traffic, handle, Some(outbound)));
                    tcp_tasks.spawn(async move {
                        if let Err(error) = session.run().await {
                            tracing::debug!(%error, "TCP proxy session ended");
                        }
                    });
                },
                packet = self.udp.recv() => {
                    let packet = match packet {Ok(packet) => packet, Err(error) => {tracing::debug!(%error,"discard invalid original-destination datagram"); continue}};
                    dispatch_udp_managed(packet, &self.group, self.target, self.selector.clone(), &self.ss, self.udp_idle, replies.clone(), &mut sessions, &mut udp_tasks, Some(self.registry.clone()), self.flow_control.clone());
                },
                Some(joined) = tcp_tasks.join_next(), if !tcp_tasks.is_empty() => {if let Err(error) = joined {tracing::warn!(%error,"TCP proxy task failed")}},
                Some(joined) = udp_tasks.join_next(), if !udp_tasks.is_empty() => {
                    match joined {Ok((key, sender)) => {if sessions.get(&key).is_some_and(|current|current.sender.same_channel(&sender)) {sessions.remove(&key);}}, Err(error) => {if !error.is_cancelled() {tracing::warn!(%error,"UDP proxy task failed")}}}
                },
                _ = cleanup.tick() => {replies.prune(); sessions.retain(|_, association| !association.sender.is_closed()); self.registry.prune();}
            }
        }
        tcp_tasks.abort_all();
        udp_tasks.abort_all();
        while tcp_tasks.join_next().await.is_some() {}
        while udp_tasks.join_next().await.is_some() {}
        Ok(())
    }
}

async fn tcp_session<S>(
    mut stream: S,
    destination: SocketAddr,
    selected: SelectedNode,
    ss: SsClient,
    traffic: Arc<Traffic>,
    handle: SessionHandle,
    outbound: Option<FdPermit>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + std::os::fd::AsFd,
{
    // Cancellation drops the downstream with linger zero, attempting an RST.
    // A normally completed relay restores the default close behavior.
    if tcp_copy::nodelay_enabled() {
        socket2::SockRef::from(&stream).set_tcp_nodelay(true)?;
    }
    let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    let destination = selected.upstream_destination.unwrap_or(destination);
    let upstream_result = match outbound {
        Some(permit) => {
            ss.connect_target_with_permit(&selected.node, destination.into(), permit)
                .await
        }
        None => ss.connect_target(&selected.node, destination.into()).await,
    };
    let upstream = match upstream_result {
        Ok(upstream) => upstream,
        Err(error) => {
            selected.passive_failure(&error);
            handle.begin_closing();
            return Err(error);
        }
    };
    handle.active();
    let closing = handle.clone();
    let mut upstream = CountingStream::with_session(upstream, traffic, handle, selected);
    // Downstream application failures do not make a shared node unhealthy.
    let result = tcp_copy::relay(&mut stream, &mut upstream).await;
    closing.begin_closing();
    let _ = socket2::SockRef::from(&stream).set_linger(None);
    result.map(|_| ()).map_err(Into::into)
}

type UdpKey = (SocketAddr, SocketAddr);
struct UdpAssociation {
    sender: mpsc::Sender<PacketBuffer>,
    last_client: Arc<Mutex<Instant>>,
    abort: tokio::task::AbortHandle,
    handle: Option<SessionHandle>,
}
fn udp_idle(selector: &dyn NodeSelector, fallback: Duration) -> Duration {
    selector
        .udp_idle()
        .filter(|idle| !idle.is_zero())
        .unwrap_or(fallback)
}
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn dispatch_udp(
    packet: OriginalDatagram,
    group: &str,
    selector: Arc<dyn NodeSelector>,
    ss: &SsClient,
    idle: Duration,
    replies: Arc<dyn UdpReplies>,
    sessions: &mut HashMap<UdpKey, UdpAssociation>,
    tasks: &mut JoinSet<(UdpKey, mpsc::Sender<PacketBuffer>)>,
) {
    dispatch_udp_managed(
        packet,
        group,
        xgateway_common::group_target(0),
        selector,
        ss,
        idle,
        replies,
        sessions,
        tasks,
        None,
        Arc::new(UnmanagedFlows),
    );
}
#[allow(clippy::too_many_arguments)]
fn dispatch_udp_managed(
    packet: OriginalDatagram,
    group: &str,
    target: u16,
    selector: Arc<dyn NodeSelector>,
    ss: &SsClient,
    idle: Duration,
    replies: Arc<dyn UdpReplies>,
    sessions: &mut HashMap<UdpKey, UdpAssociation>,
    tasks: &mut JoinSet<(UdpKey, mpsc::Sender<PacketBuffer>)>,
    registry: Option<Arc<SessionRegistry>>,
    flow_control: Arc<dyn FlowControl>,
) {
    let key = (packet.client, packet.destination);
    let current_idle = udp_idle(&*selector, idle);
    if let Some(association) = sessions.get(&key) {
        let mut last_client = association.last_client.lock().unwrap();
        if !association.sender.is_closed()
            && last_client.elapsed() < current_idle
            && association
                .handle
                .as_ref()
                .is_none_or(SessionHandle::accepting_current_flow)
        {
            // FLOW uses client ingress last_seen. Refresh at listener receipt,
            // even when a full actor queue causes this datagram to be dropped.
            *last_client = Instant::now();
            udp_diagnostics::enqueue(&association.sender, packet.packet);
            return;
        }
        // The data plane will create a fresh FLOW after the same client idle
        // deadline. Do not reuse the old selected node while its actor waits
        // for the next configuration polling tick.
        association.abort.abort();
    }
    sessions.remove(&key);
    if sessions.len() >= 16_384 {
        tracing::warn!("UDP session limit reached");
        return;
    }
    let selected = match selector.select_flow(
        group,
        packet.client,
        packet.destination,
        SessionProtocol::Udp,
    ) {
        Ok(selected) => selected,
        Err(error) => {
            tracing::debug!(%error,"cannot select UDP node");
            return;
        }
    };
    let owner = if let Some(registry) = registry {
        match registry.register_target(
            SessionProtocol::Udp,
            key.0,
            key.1,
            target,
            group,
            &selected.node,
            selected.attribution.clone(),
            flow_control,
        ) {
            Ok(owner) => Some(owner),
            Err(error) => {
                tracing::debug!(%error, "cannot register UDP association");
                return;
            }
        }
    } else {
        None
    };
    let handle = owner.as_ref().map(|owner| owner.handle());
    let traffic = Traffic::selected(group, selected.node.name());
    let (sender, receiver) = mpsc::channel(512);
    udp_diagnostics::enqueue(&sender, packet.packet);
    let last_client = Arc::new(Mutex::new(Instant::now()));
    let actor_activity = last_client.clone();
    let actor_sender = sender.clone();
    let ss = ss.clone();
    let actor_handle = handle.clone();
    let abort = tasks.spawn(async move {
        let io = udp_session(
            key,
            selected,
            ss,
            idle,
            replies,
            receiver,
            traffic,
            selector,
            actor_activity,
            actor_handle,
        );
        let result = if let Some(owner) = owner {
            SessionTask::new(owner, io).run().await
        } else {
            io.await
        };
        if let Err(error) = result {
            tracing::debug!(%error,"UDP proxy session ended")
        }
        (key, actor_sender)
    });
    sessions.insert(
        key,
        UdpAssociation {
            sender,
            last_client,
            abort,
            handle,
        },
    );
}

#[allow(clippy::too_many_arguments)]
async fn udp_session(
    key: UdpKey,
    selected: SelectedNode,
    ss: SsClient,
    idle: Duration,
    replies: Arc<dyn UdpReplies>,
    mut incoming: mpsc::Receiver<PacketBuffer>,
    traffic: Arc<Traffic>,
    selector: Arc<dyn NodeSelector>,
    last_client: Arc<Mutex<Instant>>,
    handle: Option<SessionHandle>,
) -> Result<()> {
    if matches!(selected.node, ResolvedTarget::Reject) {
        // Keep the decision for this UDP flow until its normal idle deadline.
        // Reselecting after each rejected datagram would let load balancing
        // bypass REJECT on the following packet. No upstream socket is opened.
        let mut config_poll = interval(Duration::from_secs(1));
        loop {
            let deadline = *last_client.lock().unwrap() + udp_idle(&*selector, idle);
            if Instant::now() >= deadline {
                break;
            }
            tokio::select! {
                _ = sleep_until(deadline) => {},
                _ = config_poll.tick() => {},
                packet = incoming.recv() => {
                    if packet.is_none() || handle.as_ref().is_some_and(|handle| !handle.accepting()) {
                        break;
                    }
                }
            }
        }
        return Ok(());
    }
    let destination = selected.upstream_destination.unwrap_or(key.1);
    let mut session = match ss.udp_target(&selected.node, destination.into()).await {
        Ok(session) => session,
        Err(error) => {
            selected.passive_failure(&error);
            return Err(error);
        }
    };
    if let Some(handle) = &handle {
        handle.active();
    }
    let receiver = session.receiver();
    let mut buffer = vec![0; 65_536];
    let mut config_poll = interval(Duration::from_secs(1));
    loop {
        let deadline = {
            let activity = last_client.lock().unwrap();
            let deadline = *activity + udp_idle(&*selector, idle);
            if Instant::now() >= deadline {
                break;
            }
            deadline
        };
        tokio::select! {
            // Listener receipt may refresh activity after this iteration's
            // deadline was calculated. Recheck the shared clock before exit.
            _ = sleep_until(deadline) => {},
            _ = config_poll.tick() => {},
            packet = incoming.recv() => {
                let Some(packet) = packet else {break};
                if handle.as_ref().is_some_and(|handle| !handle.accepting()) { break }
                if let Err(error) = session.send(&packet).await {selected.passive_failure(&error); return Err(error)}
                traffic.record_upload(packet.len());
                if let Some(handle) = &handle { handle.upload(packet.len()); }
            },
            response = receiver.recv(&mut buffer) => {
                let (length, control) = response?;
                if !session.accept_response(&control) {udp_diagnostics::REPLAY_OR_SESSION.fetch_add(1, std::sync::atomic::Ordering::Relaxed); continue}
                if handle.as_ref().is_some_and(|handle| !handle.accepting()) { break }
                selected.passive_success();
                replies.send(key.1, key.0, &buffer[..length]).await?;
                traffic.record_download(length);
                if let Some(handle) = &handle { handle.download(length); }
            }
        }
    }
    Ok(())
}

pub(crate) fn transport_client() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

#[cfg(test)]
mod tests;
