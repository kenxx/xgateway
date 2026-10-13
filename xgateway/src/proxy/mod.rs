//! Per-group transparent TCP/UDP relay. Node selection happens only once when
//! creating a flow; each task retains its selected node and group generation.
mod client;
mod traffic;
mod transparent;
mod transport;

pub use client::{SsClient, SsStream, SsUdpSession};
pub use traffic::{TrafficSnapshot, traffic_snapshot};
pub use transport::{ProxyDnsTransport, ProxyDownloader, SsHealthProbe};

use crate::{config::NodeConfig, group::GroupManager};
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
    io::copy_bidirectional,
    net::TcpListener,
    sync::{mpsc, watch},
    task::JoinSet,
    time::{Instant, interval, sleep_until},
};
use traffic::{CountingStream, Traffic};
use transparent::{OriginalDatagram, ReplySockets, TransparentUdp};

const MAX_TCP_CONNECTIONS: usize = 16_384;

/// Capturing both objects keeps passive health reports attached to the same
/// generation that selected the node, including during deleted-group draining.
pub struct SelectedNode {
    pub node: Arc<NodeConfig>,
    pub groups: Arc<GroupManager>,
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
}

/// Convenient selector for a static group table. Runtime implementations can
/// atomically load a replacement table and supply a DNS domain to select_node.
pub struct StaticSelector(pub Arc<GroupManager>);
impl NodeSelector for StaticSelector {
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
            node: self.0.select_node(group, client, destination, None)?,
            groups: self.0.clone(),
        })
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
            node: self
                .0
                .select_node(group, client, Ipv4Addr::UNSPECIFIED, Some(hostname))?,
            groups: self.0.clone(),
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
    tcp: TcpListener,
    udp: TransparentUdp,
    selector: Arc<dyn NodeSelector>,
    ss: SsClient,
    udp_idle: Duration,
}
impl ProxyServer {
    pub async fn bind(
        group_name: String,
        target: u16,
        bind: SocketAddr,
        selector: Arc<dyn NodeSelector>,
        udp_idle: Duration,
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
                accepted = self.tcp.accept(), if tcp_tasks.len() < MAX_TCP_CONNECTIONS => {
                    let (mut stream, client) = accepted?;
                    let destination = match transparent::original_tcp_destination(&stream, self.target) {
                        Ok(destination) => destination,
                        Err(error) => {tracing::warn!(%error, "discard TCP connection without original destination"); continue}
                    };
                    let selected = match self.selector.select(&self.group, client, destination) {
                        Ok(selected) => selected,
                        Err(error) => {tracing::warn!(group=%self.group,%error,"cannot select TCP node"); continue}
                    };
                    let traffic = Traffic::selected(&self.group, &selected.node.name);
                    let ss = self.ss.clone();
                    tcp_tasks.spawn(async move {
                        let upstream = match ss.connect(&selected.node, destination.into()).await {
                            Ok(upstream) => {selected.groups.passive_success(&selected.node.name); upstream},
                            Err(error) => {selected.groups.passive_failure(&selected.node.name); tracing::debug!(node=%selected.node.name,%error,"TCP proxy connection failed"); return}
                        };
                        let mut upstream = CountingStream::new(upstream, traffic);
                        // A downstream RST or normal application failure must
                        // not mark an otherwise reachable shared node unhealthy.
                        if let Err(error) = copy_bidirectional(&mut stream, &mut upstream).await {tracing::debug!(node=%selected.node.name,%error,"TCP proxy connection ended")}
                    });
                },
                packet = self.udp.recv() => {
                    let packet = match packet {Ok(packet) => packet, Err(error) => {tracing::debug!(%error,"discard invalid original-destination datagram"); continue}};
                    dispatch_udp(packet, &self.group, self.selector.clone(), &self.ss, self.udp_idle, replies.clone(), &mut sessions, &mut udp_tasks);
                },
                Some(joined) = tcp_tasks.join_next(), if !tcp_tasks.is_empty() => {if let Err(error) = joined {tracing::warn!(%error,"TCP proxy task failed")}},
                Some(joined) = udp_tasks.join_next(), if !udp_tasks.is_empty() => {
                    match joined {Ok((key, sender)) => {if sessions.get(&key).is_some_and(|current|current.sender.same_channel(&sender)) {sessions.remove(&key);}}, Err(error) => {if !error.is_cancelled() {tracing::warn!(%error,"UDP proxy task failed")}}}
                },
                _ = cleanup.tick() => {replies.prune(); sessions.retain(|_, association| !association.sender.is_closed());}
            }
        }
        tcp_tasks.abort_all();
        udp_tasks.abort_all();
        while tcp_tasks.join_next().await.is_some() {}
        while udp_tasks.join_next().await.is_some() {}
        Ok(())
    }
}

type UdpKey = (SocketAddr, SocketAddr);
struct UdpAssociation {
    sender: mpsc::Sender<Vec<u8>>,
    last_client: Arc<Mutex<Instant>>,
    abort: tokio::task::AbortHandle,
}
fn udp_idle(selector: &dyn NodeSelector, fallback: Duration) -> Duration {
    selector
        .udp_idle()
        .filter(|idle| !idle.is_zero())
        .unwrap_or(fallback)
}
#[allow(clippy::too_many_arguments)]
fn dispatch_udp(
    packet: OriginalDatagram,
    group: &str,
    selector: Arc<dyn NodeSelector>,
    ss: &SsClient,
    idle: Duration,
    replies: Arc<dyn UdpReplies>,
    sessions: &mut HashMap<UdpKey, UdpAssociation>,
    tasks: &mut JoinSet<(UdpKey, mpsc::Sender<Vec<u8>>)>,
) {
    let key = (packet.client, packet.destination);
    let current_idle = udp_idle(&*selector, idle);
    if let Some(association) = sessions.get(&key) {
        let mut last_client = association.last_client.lock().unwrap();
        if !association.sender.is_closed() && last_client.elapsed() < current_idle {
            // FLOW uses client ingress last_seen. Refresh at listener receipt,
            // even when a full actor queue causes this datagram to be dropped.
            *last_client = Instant::now();
            let _ = association.sender.try_send(packet.packet);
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
    let selected = match selector.select(group, packet.client, packet.destination) {
        Ok(selected) => selected,
        Err(error) => {
            tracing::debug!(%error,"cannot select UDP node");
            return;
        }
    };
    let traffic = Traffic::selected(group, &selected.node.name);
    let (sender, receiver) = mpsc::channel(128);
    let _ = sender.try_send(packet.packet);
    let last_client = Arc::new(Mutex::new(Instant::now()));
    let actor_activity = last_client.clone();
    let actor_sender = sender.clone();
    let ss = ss.clone();
    let abort = tasks.spawn(async move {
        if let Err(error) = udp_session(
            key,
            selected,
            ss,
            idle,
            replies,
            receiver,
            traffic,
            selector,
            actor_activity,
        )
        .await
        {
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
    mut incoming: mpsc::Receiver<Vec<u8>>,
    traffic: Arc<Traffic>,
    selector: Arc<dyn NodeSelector>,
    last_client: Arc<Mutex<Instant>>,
) -> Result<()> {
    let mut session = match ss.udp(&selected.node, key.1.into()).await {
        Ok(session) => session,
        Err(error) => {
            selected.groups.passive_failure(&selected.node.name);
            return Err(error);
        }
    };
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
                if let Err(error) = session.send(&packet).await {selected.groups.passive_failure(&selected.node.name); return Err(error)}
                traffic.record_upload(packet.len());
            },
            response = receiver.recv(&mut buffer) => {
                let (length, control) = response?;
                if !session.accept_response(&control) {continue}
                selected.groups.passive_success(&selected.node.name);
                replies.send(key.1, key.0, &buffer[..length]).await?;
                traffic.record_download(length);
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
