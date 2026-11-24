//! DHCPv4 actors for independent LANs. Leases become visible only after SQLite commits.

mod control;
mod persistence;
pub use control::*;
pub use persistence::RevokeEffect;

use crate::{
    config::{DhcpConfig, LanConfig},
    store::{DEFAULT_LAN_ID, Lease, Store, normalize_mac, validate_lan_id},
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
    sync::Arc,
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
    lan_id: String,
    subnet: Ipv4Net,
    server: Ipv4Addr,
    range: [Ipv4Addr; 2],
    lease_seconds: u32,
    reservations: HashMap<String, Ipv4Addr>,
    leases: HashMap<String, Lease>,
    offers: HashMap<String, Offer>,
    declined: HashMap<Ipv4Addr, i64>,
    identities: HashMap<String, LeaseIdentity>,
    guards: HashMap<String, RevocationGuard>,
    clock: Arc<dyn DhcpClock>,
}

impl LeaseManager {
    pub async fn new(config: &DhcpConfig, lan: &LanConfig, store: Store) -> Result<Self> {
        Self::new_for_lan(DEFAULT_LAN_ID, config, lan, store).await
    }

    pub async fn new_for_lan(
        lan_id: &str,
        config: &DhcpConfig,
        lan: &LanConfig,
        store: Store,
    ) -> Result<Self> {
        Self::new_for_lan_at(lan_id, config, lan, store, unix_now()?).await
    }

    pub async fn new_at(
        config: &DhcpConfig,
        lan: &LanConfig,
        store: Store,
        now: i64,
    ) -> Result<Self> {
        Self::new_for_lan_at(DEFAULT_LAN_ID, config, lan, store, now).await
    }

    pub async fn new_for_lan_at(
        lan_id: &str,
        config: &DhcpConfig,
        lan: &LanConfig,
        store: Store,
        now: i64,
    ) -> Result<Self> {
        Self::restore(
            lan_id,
            config,
            lan,
            store,
            now,
            None,
            Arc::new(SystemDhcpClock),
        )
        .await
    }

    async fn restore(
        lan_id: &str,
        config: &DhcpConfig,
        lan: &LanConfig,
        store: Store,
        now: i64,
        previous: Option<&Self>,
        clock: Arc<dyn DhcpClock>,
    ) -> Result<Self> {
        validate_lan_id(lan_id)?;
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
        let current_clock = clock.sample()?;
        let mut manager = Self {
            store: store.clone(),
            lan_id: lan_id.to_owned(),
            subnet,
            server,
            range: config.range,
            lease_seconds,
            reservations,
            leases: HashMap::new(),
            offers: HashMap::new(),
            declined: HashMap::new(),
            identities: store.dhcp_identities(lan_id).await?.into_iter().collect(),
            guards: HashMap::new(),
            clock,
        };
        for mut guard in store.dhcp_guards(lan_id).await? {
            if guard.boot_id != current_clock.boot_id {
                let remaining = if current_clock.utc_trusted {
                    guard
                        .hold_until
                        .saturating_sub(current_clock.unix_seconds)
                        .max(0)
                } else {
                    i64::from(guard.lease_duration) + 60
                };
                guard.boot_id = current_clock.boot_id.clone();
                guard.deadline_ms = current_clock
                    .boottime_ms
                    .checked_add(
                        remaining
                            .checked_mul(1000)
                            .context("DHCP guard duration overflow")?,
                    )
                    .context("DHCP guard deadline overflow")?;
                if !current_clock.utc_trusted {
                    guard.hold_until = current_clock.unix_seconds.saturating_add(remaining);
                    guard.degraded = true;
                }
                store.persist_dhcp_guard(guard.clone()).await?;
            }
            if guard.active(&current_clock) {
                manager.guards.insert(guard.lease_id.clone(), guard);
            }
        }
        store
            .expire_dhcp_guards(lan_id, current_clock.clone())
            .await?;
        // Read every persisted row before deciding whether its promise has expired.
        // UTC filtering here would lose leases after a clock jump or a shortened ACK.
        for lease in manager.store.all_lan_leases(lan_id).await? {
            let identity = manager
                .identities
                .entry(lease.mac.clone())
                .or_insert_with(|| {
                    LeaseIdentity {
                        lease_id: new_lease_id(),
                        client_fingerprint: "mac-only".into(),
                        granted_at: lease.updated_at,
                        // Legacy rows have no boot provenance; use cross-boot recovery.
                        boot_id: String::new(),
                        ack_deadline_ms: 0,
                        ack_expires_at: lease.expires_at,
                        lease_duration: u32::try_from(
                            lease.expires_at.saturating_sub(lease.updated_at).max(0),
                        )
                        .unwrap_or(u32::MAX),
                    }
                });
            if identity.boot_id != current_clock.boot_id {
                identity.recover(&current_clock)?;
                store
                    .persist_dhcp_identity(lan_id, lease.mac.clone(), identity.clone())
                    .await?;
            }
            if identity.active(&current_clock) {
                // Configuration changes cannot withdraw an ACK already held by a client.
                manager.leases.insert(lease.mac.clone(), lease);
            }
        }
        store
            .expire_dhcp_leases(lan_id, current_clock.clone())
            .await?;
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
        manager
            .identities
            .retain(|mac, _| manager.leases.contains_key(mac));
        Ok(manager)
    }

    async fn refresh(&self, config: &DhcpConfig, lan: &LanConfig, now: i64) -> Result<Self> {
        if lan.address != self.subnet {
            bail!("changing the DHCP LAN address requires restarting the service");
        }
        Self::restore(
            &self.lan_id,
            config,
            lan,
            self.store.clone(),
            now,
            Some(self),
            self.clock.clone(),
        )
        .await
    }

    /// Count addresses occupied by ACK promises. The legacy UTC argument is not
    /// used as an allocation clock; callers that inject time should use DhcpClock.
    pub fn active_leases(&self, _now: i64) -> usize {
        match self.clock.sample() {
            Ok(clock) => self
                .leases
                .values()
                .filter(|lease| self.lease_active(lease, &clock))
                .count(),
            Err(_) => self.leases.len(),
        }
    }

    fn lease_active(&self, lease: &Lease, clock: &ClockSample) -> bool {
        self.identities
            .get(&lease.mac)
            .is_none_or(|identity| identity.active(clock))
    }

    fn cleanup(&mut self, now: i64) {
        if let Ok(clock) = self.clock.sample() {
            self.leases.retain(|mac, _| {
                self.identities
                    .get(mac)
                    .is_none_or(|identity| identity.active(&clock))
            });
            self.identities
                .retain(|mac, _| self.leases.contains_key(mac));
            self.guards.retain(|_, guard| guard.active(&clock));
        }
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
            && !self.guards.values().any(|guard| guard.ip == ip)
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
        let guards_before = self.guards.len();
        let leases_before = self.leases.len();
        self.cleanup(now);
        if self.leases.len() != leases_before {
            self.store
                .expire_dhcp_leases(&self.lan_id, self.clock.sample()?)
                .await?;
        }
        if self.guards.len() != guards_before {
            self.store
                .expire_dhcp_guards(&self.lan_id, self.clock.sample()?)
                .await?;
        }
        if server_id.is_some_and(|ip| ip != self.server) {
            if *kind == MessageType::Request {
                self.offers.remove(&mac);
            }
            return Ok(None);
        }
        let fingerprint = client_fingerprint(request);
        let identity_matches = self
            .identities
            .get(&mac)
            .is_none_or(|identity| identity.client_fingerprint == fingerprint);
        match kind {
            MessageType::Discover => {
                if !identity_matches {
                    return Ok(None);
                }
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
                if !identity_matches || !self.available(&mac, ip) || !valid_state {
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
                    lan_id: self.lan_id.clone(),
                    mac: mac.clone(),
                    ip,
                    hostname,
                    updated_at: now,
                    expires_at: now
                        .checked_add(i64::from(self.lease_seconds))
                        .context("DHCP lease timestamp overflow")?,
                };
                let clock = self.clock.sample()?;
                let previous = self.identities.get(&mac).filter(|_| owns_lease);
                let ack_deadline = clock
                    .boottime_ms
                    .checked_add(i64::from(self.lease_seconds) * 1000)
                    .context("ACK deadline overflow")?;
                let identity = LeaseIdentity {
                    lease_id: previous
                        .map(|v| v.lease_id.clone())
                        .unwrap_or_else(new_lease_id),
                    client_fingerprint: fingerprint,
                    granted_at: previous.map(|v| v.granted_at).unwrap_or(now),
                    boot_id: clock.boot_id.clone(),
                    ack_deadline_ms: previous
                        .filter(|v| v.boot_id == clock.boot_id)
                        .map(|v| v.ack_deadline_ms.max(ack_deadline))
                        .unwrap_or(ack_deadline),
                    ack_expires_at: previous
                        .map(|v| v.ack_expires_at.max(lease.expires_at))
                        .unwrap_or(lease.expires_at),
                    lease_duration: previous
                        .map(|v| v.lease_duration.max(self.lease_seconds))
                        .unwrap_or(self.lease_seconds),
                };
                self.store
                    .commit_dhcp_ack(lease.clone(), identity.clone(), clock.boottime_ms)
                    .await?;
                self.identities.insert(mac.clone(), identity);
                self.leases.insert(mac.clone(), lease);
                self.offers.remove(&mac);
                Ok(Some(self.reply(request, MessageType::Ack, ip, true)))
            }
            MessageType::Release => {
                if server_id != Some(self.server) || requested.is_some() {
                    return Ok(None);
                }
                if identity_matches
                    && self
                        .leases
                        .get(&mac)
                        .is_some_and(|lease| lease.ip == request.ciaddr())
                {
                    self.store.release_dhcp_lease(&self.lan_id, &mac).await?;
                    self.leases.remove(&mac);
                    self.identities.remove(&mac);
                    self.offers.remove(&mac);
                }
                Ok(None)
            }
            MessageType::Decline => {
                if server_id != Some(self.server) || !request.ciaddr().is_unspecified() {
                    return Ok(None);
                }
                if let Some(ip) = requested.filter(|_| identity_matches) {
                    let owns_lease = self.leases.get(&mac).is_some_and(|lease| lease.ip == ip);
                    let owns_offer = self.offers.get(&mac).is_some_and(|offer| offer.ip == ip);
                    if owns_lease || owns_offer {
                        self.store.release_dhcp_lease(&self.lan_id, &mac).await?;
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
    management: Option<mpsc::Receiver<DhcpControl>>,
}

/// An acknowledged configuration change used by the runtime's staged reload.
pub struct DhcpUpdate {
    pub config: DhcpConfig,
    pub lan: LanConfig,
    /// Production reloads hold the actor at the prepared state until every LAN
    /// and the routing maps are ready. Dropping the sender abandons the update.
    pub activation: watch::Receiver<bool>,
    pub result: oneshot::Sender<Result<()>>,
}

impl DhcpService {
    pub async fn new(config: &DhcpConfig, lan: &LanConfig, store: Store) -> Result<Self> {
        Self::new_for_lan(DEFAULT_LAN_ID, config, lan, store).await
    }

    pub async fn new_for_lan(
        lan_id: &str,
        config: &DhcpConfig,
        lan: &LanConfig,
        store: Store,
    ) -> Result<Self> {
        Ok(Self {
            interface: lan.interface.clone(),
            manager: LeaseManager::new_for_lan(lan_id, config, lan, store).await?,
            management: None,
        })
    }

    /// The receiver stays with the socket owner, including ACK send and SQLite commit.
    pub fn management_handle(&mut self) -> DhcpLanHandle {
        let (sender, receiver) = mpsc::channel(64);
        self.management = Some(receiver);
        DhcpLanHandle {
            lan_id: self.manager.lan_id.clone(),
            sender,
        }
    }

    /// Bind before tc is attached. Call `serve` once all listeners are ready.
    pub fn bind(&self) -> Result<UdpSocket> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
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
                control = next_control(&mut self.management) => {
                    if let Some(control)=control {
                        match control {
                            DhcpControl::Snapshot {limit,result} => { let _=result.send(self.manager.view(limit)); }
                            DhcpControl::Revoke {mac,expected,effect,result} => { let outcome=self.manager.revoke_with_effect(&mac,&expected,effect).await; let _=result.send(outcome); }
                        }
                    }
                }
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
                                if command.result.send(Ok(())).is_err() { continue; }
                                let mut activation = command.activation;
                                // Keep lease mutations paused between preparing the
                                // manager and making it authoritative.
                                tokio::select! {
                                    biased;
                                    _ = shutdown.wait_for(|stop| *stop) => return Ok(()),
                                    result = activation.wait_for(|activate| *activate) => {
                                        if result.is_err() { continue; }
                                    }
                                }
                                self.manager = manager;
                                tracing::info!("DHCP configuration committed on existing socket");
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
                            match tokio::time::timeout(std::time::Duration::from_secs(5),socket.send_to(&payload,destination)).await { Ok(Ok(_))=>{}, Ok(Err(error))=>tracing::warn!(%error,%destination,"DHCP reply failed"),Err(_)=>tracing::warn!(%destination,"DHCP reply send timed out; intent remains reserved") }
                        }
                        Ok(None) => {}
                        Err(error) => { tracing::error!(%error, "DHCP request failed; no reply sent"); }
                    }
                }
            }
        }
    }
}

async fn next_control(commands: &mut Option<mpsc::Receiver<DhcpControl>>) -> Option<DhcpControl> {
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
