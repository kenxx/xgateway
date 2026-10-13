//! DHCPv4 for the configured LAN. Leases become visible only after SQLite commits.

use crate::{
    config::{DhcpConfig, LanConfig},
    store::{Lease, Store, normalize_mac},
};
use anyhow::{Context, Result, bail};
use dhcproto::{
    Decodable, Decoder, Encodable, Encoder,
    v4::{DhcpOption, HType, Message, MessageType, Opcode, OptionCode},
};
use ipnet::Ipv4Net;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, watch},
};

const OFFER_SECONDS: i64 = 60;
const DECLINE_SECONDS: i64 = 600;

#[derive(Clone, Copy)]
struct Offer {
    ip: Ipv4Addr,
    xid: u32,
    expires_at: i64,
}

/// A single service owns this state, so simultaneous clients cannot reserve one address.
pub struct LeaseManager {
    store: Store,
    subnet: Ipv4Net,
    server: Ipv4Addr,
    range: [Ipv4Addr; 2],
    lease_seconds: u32,
    reservations: HashMap<String, Ipv4Addr>,
    leases: HashMap<String, Lease>,
    offers: HashMap<String, Offer>,
    declined: HashMap<Ipv4Addr, i64>,
}

impl LeaseManager {
    pub async fn new(config: &DhcpConfig, lan: &LanConfig, store: Store) -> Result<Self> {
        Self::new_at(config, lan, store, unix_now()?).await
    }

    pub async fn new_at(
        config: &DhcpConfig,
        lan: &LanConfig,
        store: Store,
        now: i64,
    ) -> Result<Self> {
        Self::restore(config, lan, store, now, None).await
    }

    async fn restore(
        config: &DhcpConfig,
        lan: &LanConfig,
        store: Store,
        now: i64,
        previous: Option<&Self>,
    ) -> Result<Self> {
        let lease_seconds =
            u32::try_from(config.lease.as_secs()).context("DHCP lease exceeds u32 seconds")?;
        if lease_seconds == 0 {
            bail!("DHCP lease must be at least one second");
        }
        let subnet = lan.address;
        let server = subnet.addr();
        let usable = |ip: Ipv4Addr| {
            subnet.contains(&ip)
                && ip != subnet.network()
                && ip != subnet.broadcast()
                && ip != server
        };
        if config.range[0] > config.range[1]
            || !usable(config.range[0])
            || !usable(config.range[1])
            || (config.range[0] <= server && server <= config.range[1])
        {
            bail!("invalid DHCP pool for LAN subnet");
        }
        let mut reservations = HashMap::new();
        for reservation in &config.static_leases {
            let mac = normalize_mac(&reservation.mac)?;
            if !usable(reservation.ip)
                || reservations.values().any(|ip| *ip == reservation.ip)
                || reservations.insert(mac, reservation.ip).is_some()
            {
                bail!("invalid or duplicate DHCP reservation");
            }
        }
        let mut manager = Self {
            store,
            subnet,
            server,
            range: config.range,
            lease_seconds,
            reservations,
            leases: HashMap::new(),
            offers: HashMap::new(),
            declined: HashMap::new(),
        };
        for lease in manager.store.load_leases(now).await? {
            // During a live refresh, withdrawn leases still occupy their address until
            // expiry/release. A newly configured reservation must not duplicate an active client.
            let previously_active = previous.is_some_and(|previous| {
                previous
                    .leases
                    .get(&lease.mac)
                    .is_some_and(|old| old.ip == lease.ip && old.expires_at > now)
            });
            if manager.allowed(&lease.mac, lease.ip) || previously_active {
                manager.leases.insert(lease.mac.clone(), lease);
            } else {
                manager.store.delete_lease(&lease.mac).await?;
            }
        }
        if let Some(previous) = previous {
            manager.declined = previous
                .declined
                .iter()
                .filter(|(_, until)| **until > now)
                .map(|(ip, until)| (*ip, *until))
                .collect();
            for (mac, offer) in &previous.offers {
                if offer.expires_at > now && manager.available(mac, offer.ip) {
                    manager.offers.insert(mac.clone(), *offer);
                }
            }
        }
        Ok(manager)
    }

    async fn refresh(&self, config: &DhcpConfig, lan: &LanConfig, now: i64) -> Result<Self> {
        if lan.address != self.subnet {
            bail!("changing the DHCP LAN address requires restarting the service");
        }
        Self::restore(config, lan, self.store.clone(), now, Some(self)).await
    }

    pub fn active_leases(&self, now: i64) -> usize {
        self.leases
            .values()
            .filter(|lease| lease.expires_at > now)
            .count()
    }

    fn cleanup(&mut self, now: i64) {
        self.leases.retain(|_, lease| lease.expires_at > now);
        self.offers.retain(|_, offer| offer.expires_at > now);
        self.declined.retain(|_, until| *until > now);
    }

    fn allowed(&self, mac: &str, ip: Ipv4Addr) -> bool {
        if !self.subnet.contains(&ip)
            || ip == self.server
            || ip == self.subnet.network()
            || ip == self.subnet.broadcast()
        {
            return false;
        }
        if let Some(reserved) = self.reservations.get(mac) {
            return *reserved == ip;
        }
        ip >= self.range[0]
            && ip <= self.range[1]
            && !self.reservations.values().any(|reserved| *reserved == ip)
    }

    fn available(&self, mac: &str, ip: Ipv4Addr) -> bool {
        self.allowed(mac, ip)
            && !self.declined.contains_key(&ip)
            && !self
                .leases
                .iter()
                .any(|(owner, lease)| owner != mac && lease.ip == ip)
            && !self
                .offers
                .iter()
                .any(|(owner, offer)| owner != mac && offer.ip == ip)
    }

    fn offer_address(&self, mac: &str, requested: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        if let Some(ip) = self.reservations.get(mac) {
            return self.available(mac, *ip).then_some(*ip);
        }
        if let Some(lease) = self.leases.get(mac)
            && self.available(mac, lease.ip)
        {
            return Some(lease.ip);
        }
        if let Some(offer) = self.offers.get(mac)
            && self.available(mac, offer.ip)
        {
            return Some(offer.ip);
        }
        if let Some(ip) = requested
            && self.available(mac, ip)
        {
            return Some(ip);
        }
        (u32::from(self.range[0])..=u32::from(self.range[1]))
            .map(Ipv4Addr::from)
            .find(|ip| self.available(mac, *ip))
    }

    fn reply(&self, request: &Message, kind: MessageType, ip: Ipv4Addr, lease: bool) -> Message {
        let mut reply = Message::new_with_id(
            request.xid(),
            if kind == MessageType::Nak {
                Ipv4Addr::UNSPECIFIED
            } else {
                request.ciaddr()
            },
            ip,
            self.server,
            request.giaddr(),
            request.chaddr(),
        );
        reply
            .set_opcode(Opcode::BootReply)
            .set_flags(request.flags());
        reply.opts_mut().insert(DhcpOption::MessageType(kind));
        reply
            .opts_mut()
            .insert(DhcpOption::ServerIdentifier(self.server));
        if let Some(DhcpOption::ClientIdentifier(identifier)) =
            request.opts().get(OptionCode::ClientIdentifier)
        {
            reply
                .opts_mut()
                .insert(DhcpOption::ClientIdentifier(identifier.clone()));
        }
        if kind != MessageType::Nak {
            reply
                .opts_mut()
                .insert(DhcpOption::SubnetMask(self.subnet.netmask()));
            reply
                .opts_mut()
                .insert(DhcpOption::Router(vec![self.server]));
            reply
                .opts_mut()
                .insert(DhcpOption::DomainNameServer(vec![self.server]));
            reply
                .opts_mut()
                .insert(DhcpOption::BroadcastAddr(self.subnet.broadcast()));
            if lease {
                reply
                    .opts_mut()
                    .insert(DhcpOption::AddressLeaseTime(self.lease_seconds));
                reply
                    .opts_mut()
                    .insert(DhcpOption::Renewal(self.lease_seconds / 2));
                reply.opts_mut().insert(DhcpOption::Rebinding(
                    ((u64::from(self.lease_seconds) * 7) / 8) as u32,
                ));
            }
        }
        reply
    }

    /// Process a client request. Persistence failure returns an error and never produces an ACK.
    pub async fn handle(&mut self, request: &Message, now: i64) -> Result<Option<Message>> {
        if request.opcode() != Opcode::BootRequest
            || request.htype() != HType::Eth
            || request.hlen() != 6
            || now < 0
        {
            return Ok(None);
        }
        let address = request.chaddr();
        if address[0] & 1 != 0 || address.iter().all(|octet| *octet == 0) {
            return Ok(None);
        }
        if !request.giaddr().is_unspecified() && !self.subnet.contains(&request.giaddr()) {
            return Ok(None);
        }
        let mac = address
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        let Some(DhcpOption::MessageType(kind)) = request.opts().get(OptionCode::MessageType)
        else {
            return Ok(None);
        };
        let requested = match request.opts().get(OptionCode::RequestedIpAddress) {
            Some(DhcpOption::RequestedIpAddress(ip)) => Some(*ip),
            _ => None,
        };
        let server_id = match request.opts().get(OptionCode::ServerIdentifier) {
            Some(DhcpOption::ServerIdentifier(ip)) => Some(*ip),
            _ => None,
        };
        self.cleanup(now);
        if server_id.is_some_and(|ip| ip != self.server) {
            if *kind == MessageType::Request {
                self.offers.remove(&mac);
            }
            return Ok(None);
        }
        match kind {
            MessageType::Discover => {
                if !request.ciaddr().is_unspecified() {
                    return Ok(None);
                }
                let Some(ip) = self.offer_address(&mac, requested) else {
                    return Ok(None);
                };
                self.offers.insert(
                    mac,
                    Offer {
                        ip,
                        xid: request.xid(),
                        expires_at: now.saturating_add(OFFER_SECONDS),
                    },
                );
                Ok(Some(self.reply(request, MessageType::Offer, ip, true)))
            }
            MessageType::Request => {
                let selecting = server_id.is_some();
                let renewing = !request.ciaddr().is_unspecified();
                if (renewing && (selecting || requested.is_some()))
                    || (!renewing && requested.is_none())
                {
                    return Ok(None);
                }
                let ip = if renewing {
                    request.ciaddr()
                } else {
                    requested.unwrap()
                };
                let owns_lease = self.leases.get(&mac).is_some_and(|lease| lease.ip == ip);
                let owns_offer = self
                    .offers
                    .get(&mac)
                    .is_some_and(|offer| offer.ip == ip && offer.xid == request.xid());
                let reserved = self
                    .reservations
                    .get(&mac)
                    .is_some_and(|reserved| *reserved == ip);
                let valid_state = if selecting {
                    owns_offer || owns_lease
                } else {
                    owns_lease || reserved
                };
                if !self.available(&mac, ip) || !valid_state {
                    // RFC 2131 INIT-REBOOT: an unknown but in-subnet client receives silence.
                    if !selecting && !renewing && self.available(&mac, ip) && !valid_state {
                        return Ok(None);
                    }
                    return Ok(Some(self.reply(
                        request,
                        MessageType::Nak,
                        Ipv4Addr::UNSPECIFIED,
                        false,
                    )));
                }
                let hostname = match request.opts().get(OptionCode::Hostname) {
                    Some(DhcpOption::Hostname(hostname)) => Some(hostname.clone()),
                    _ => self
                        .leases
                        .get(&mac)
                        .and_then(|lease| lease.hostname.clone()),
                };
                let lease = Lease {
                    mac: mac.clone(),
                    ip,
                    hostname,
                    updated_at: now,
                    expires_at: now
                        .checked_add(i64::from(self.lease_seconds))
                        .context("DHCP lease timestamp overflow")?,
                };
                self.store.upsert_lease(&lease).await?;
                self.leases.insert(mac.clone(), lease);
                self.offers.remove(&mac);
                Ok(Some(self.reply(request, MessageType::Ack, ip, true)))
            }
            MessageType::Release => {
                if server_id != Some(self.server) || requested.is_some() {
                    return Ok(None);
                }
                if self
                    .leases
                    .get(&mac)
                    .is_some_and(|lease| lease.ip == request.ciaddr())
                {
                    self.store.delete_lease(&mac).await?;
                    self.leases.remove(&mac);
                    self.offers.remove(&mac);
                }
                Ok(None)
            }
            MessageType::Decline => {
                if server_id != Some(self.server) || !request.ciaddr().is_unspecified() {
                    return Ok(None);
                }
                if let Some(ip) = requested {
                    let owns_lease = self.leases.get(&mac).is_some_and(|lease| lease.ip == ip);
                    let owns_offer = self.offers.get(&mac).is_some_and(|offer| offer.ip == ip);
                    if owns_lease || owns_offer {
                        self.store.delete_lease(&mac).await?;
                        self.leases.remove(&mac);
                        self.offers.remove(&mac);
                        self.declined
                            .insert(ip, now.saturating_add(DECLINE_SECONDS));
                    }
                }
                Ok(None)
            }
            MessageType::Inform => {
                let ip = request.ciaddr();
                if requested.is_some()
                    || ip.is_unspecified()
                    || !self.subnet.contains(&ip)
                    || ip == self.subnet.network()
                    || ip == self.subnet.broadcast()
                {
                    return Ok(None);
                }
                Ok(Some(self.reply(
                    request,
                    MessageType::Ack,
                    Ipv4Addr::UNSPECIFIED,
                    false,
                )))
            }
            _ => Ok(None),
        }
    }
}

pub struct DhcpService {
    interface: String,
    manager: LeaseManager,
}

/// An acknowledged configuration change used by the runtime's staged reload.
pub struct DhcpUpdate {
    pub config: DhcpConfig,
    pub lan: LanConfig,
    pub result: oneshot::Sender<Result<()>>,
}

impl DhcpService {
    pub async fn new(config: &DhcpConfig, lan: &LanConfig, store: Store) -> Result<Self> {
        Ok(Self {
            interface: lan.interface.clone(),
            manager: LeaseManager::new(config, lan, store).await?,
        })
    }

    /// Bind before tc is attached. Call `serve` once all listeners are ready.
    pub fn bind(&self) -> Result<UdpSocket> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_broadcast(true)?;
        socket
            .bind_device(Some(self.interface.as_bytes()))
            .context("bind DHCP socket to LAN device")?;
        socket
            .bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67).into())
            .context("bind DHCP UDP port 67")?;
        socket.set_nonblocking(true)?;
        Ok(UdpSocket::from_std(socket.into())?)
    }

    pub async fn run(self, shutdown: watch::Receiver<bool>) -> Result<()> {
        let socket = self.bind()?;
        self.serve(socket, shutdown).await
    }

    pub async fn serve(mut self, socket: UdpSocket, shutdown: watch::Receiver<bool>) -> Result<()> {
        self.serve_inner(socket, shutdown, None, None, None).await
    }

    /// Apply DHCP settings on the existing listener, retaining live lease ownership.
    pub async fn serve_with_updates(
        mut self,
        socket: UdpSocket,
        shutdown: watch::Receiver<bool>,
        updates: watch::Receiver<(DhcpConfig, LanConfig)>,
    ) -> Result<()> {
        self.serve_inner(socket, shutdown, None, Some(updates), None)
            .await
    }

    /// Commit a configuration change only when its result can still be acknowledged.
    pub async fn serve_with_commands(
        mut self,
        socket: UdpSocket,
        shutdown: watch::Receiver<bool>,
        commands: mpsc::Receiver<DhcpUpdate>,
    ) -> Result<()> {
        self.serve_inner(socket, shutdown, None, None, Some(commands))
            .await
    }

    async fn serve_inner(
        &mut self,
        socket: UdpSocket,
        mut shutdown: watch::Receiver<bool>,
        test_port: Option<u16>,
        mut updates: Option<watch::Receiver<(DhcpConfig, LanConfig)>>,
        mut commands: Option<mpsc::Receiver<DhcpUpdate>>,
    ) -> Result<()> {
        let mut buffer = vec![0_u8; 4096];
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            tokio::select! {
                biased;
                changed = shutdown.changed() => { if changed.is_err() || *shutdown.borrow() { return Ok(()); } }
                command = next_command(&mut commands) => {
                    if let Some(command) = command {
                        // A timed-out reload drops its result receiver; it must not apply later.
                        if command.result.is_closed() { continue; }
                        let refreshed = if command.lan.interface != self.interface {
                            Err(anyhow::anyhow!("changing the DHCP LAN interface requires restarting the service"))
                        } else {
                            match unix_now() {
                                Ok(now) => self.manager.refresh(&command.config, &command.lan, now).await,
                                Err(error) => Err(error),
                            }
                        };
                        match refreshed {
                            Ok(manager) => {
                                if command.result.is_closed() { continue; }
                                let previous = std::mem::replace(&mut self.manager, manager);
                                if command.result.send(Ok(())).is_err() {
                                    self.manager = previous;
                                } else {
                                    tracing::info!("DHCP configuration committed on existing socket");
                                }
                            }
                            Err(error) => { let _ = command.result.send(Err(error)); }
                        }
                    }
                }
                update = next_update(&mut updates) => {
                    if let Some((config, lan)) = update {
                        if lan.interface != self.interface {
                            tracing::error!("DHCP update rejected: LAN interface changed");
                            continue;
                        }
                        match self.manager.refresh(&config, &lan, unix_now()?).await {
                            Ok(manager) => {
                                self.manager = manager;
                                tracing::info!("DHCP configuration updated on existing socket");
                            }
                            Err(error) => tracing::error!(%error, "DHCP configuration update rejected"),
                        }
                    }
                }
                received = socket.recv_from(&mut buffer) => {
                    let (length, source) = received?;
                    let request = match decode_packet(&buffer[..length]) {
                        Ok(message) => message,
                        Err(error) => { tracing::debug!(%error, "ignore malformed DHCP packet"); continue; }
                    };
                    if test_port.is_none() && ((request.giaddr().is_unspecified() && source.port() != 68)
                        || (!request.giaddr().is_unspecified() && source.port() != 67)) { continue; }
                    match self.manager.handle(&request, unix_now()?).await {
                        Ok(Some(response)) => {
                            let payload = encode_packet(&response)?;
                            let destination = test_port.map(|port| SocketAddr::new(source.ip(), port))
                                .unwrap_or_else(|| response_destination(&request, &response));
                            if let Err(error) = socket.send_to(&payload, destination).await { tracing::warn!(%error, %destination, "DHCP reply failed"); }
                        }
                        Ok(None) => {}
                        Err(error) => { tracing::error!(%error, "DHCP request failed; no reply sent"); }
                    }
                }
            }
        }
    }
}

async fn next_command(commands: &mut Option<mpsc::Receiver<DhcpUpdate>>) -> Option<DhcpUpdate> {
    let Some(receiver) = commands.as_mut() else {
        return std::future::pending().await;
    };
    if let Some(command) = receiver.recv().await {
        Some(command)
    } else {
        *commands = None;
        None
    }
}

async fn next_update(
    updates: &mut Option<watch::Receiver<(DhcpConfig, LanConfig)>>,
) -> Option<(DhcpConfig, LanConfig)> {
    let Some(receiver) = updates.as_mut() else {
        return std::future::pending().await;
    };
    if receiver.changed().await.is_ok() {
        Some(receiver.borrow_and_update().clone())
    } else {
        *updates = None;
        None
    }
}

pub fn decode_packet(packet: &[u8]) -> Result<Message> {
    if packet.len() < 240 || packet[236..240] != [99, 130, 83, 99] {
        bail!("invalid DHCP header or magic cookie");
    }
    // dhcproto exposes chaddr as a slice indexed by hlen; reject invalid lengths before accessing it.
    if packet[2] > 16 {
        bail!("DHCP hardware address is too long");
    }
    Message::decode(&mut Decoder::new(packet)).context("decode DHCPv4 packet")
}

pub fn encode_packet(message: &Message) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    message
        .encode(&mut Encoder::new(&mut bytes))
        .context("encode DHCPv4 packet")?;
    bytes.resize(bytes.len().max(300), 0);
    Ok(bytes)
}

fn response_destination(request: &Message, response: &Message) -> SocketAddr {
    if !request.giaddr().is_unspecified() {
        return SocketAddrV4::new(request.giaddr(), 67).into();
    }
    let nak = matches!(
        response.opts().get(OptionCode::MessageType),
        Some(DhcpOption::MessageType(MessageType::Nak))
    );
    let ip = if nak || request.flags().broadcast() || request.ciaddr().is_unspecified() {
        // Before configuration, no ARP entry is guaranteed. Broadcast is the reliable RFC 2131 fallback.
        Ipv4Addr::BROADCAST
    } else {
        request.ciaddr()
    };
    SocketAddrV4::new(ip, 68).into()
}

fn unix_now() -> Result<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock predates Unix epoch")?
            .as_secs(),
    )
    .context("Unix timestamp overflow")
}

#[cfg(test)]
mod tests;
