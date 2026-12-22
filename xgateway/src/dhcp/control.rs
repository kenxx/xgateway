use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// CLOCK_BOOTTIME includes suspend; UTC is used only for display and trusted cross-boot recovery.
#[derive(Clone, Debug)]
pub struct ClockSample {
    pub boot_id: String,
    pub boottime_ms: i64,
    pub unix_seconds: i64,
    pub utc_trusted: bool,
}
pub trait DhcpClock: Send + Sync {
    fn sample(&self) -> Result<ClockSample>;
}
pub struct SystemDhcpClock;
impl DhcpClock for SystemDhcpClock {
    fn sample(&self) -> Result<ClockSample> {
        let mut value = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let boottime_ms = value
            .tv_sec
            .checked_mul(1000)
            .and_then(|v| v.checked_add(value.tv_nsec / 1_000_000))
            .context("DHCP monotonic clock overflow")?;
        Ok(ClockSample {
            boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .to_owned(),
            boottime_ms,
            unix_seconds: unix_now()?,
            utc_trusted: std::path::Path::new("/run/systemd/timesync/synchronized").exists(),
        })
    }
}
#[derive(Clone, Debug)]
pub(crate) struct LeaseIdentity {
    pub lease_id: String,
    pub client_fingerprint: String,
    pub granted_at: i64,
    pub boot_id: String,
    pub ack_deadline_ms: i64,
    pub ack_expires_at: i64,
    pub lease_duration: u32,
}
impl LeaseIdentity {
    /// An ACK may be lost, so even a later shorter lease cannot withdraw this promise.
    pub(crate) fn active(&self, clock: &ClockSample) -> bool {
        self.boot_id != clock.boot_id || self.ack_deadline_ms > clock.boottime_ms
    }

    /// Persist the conversion once per boot so daemon restarts do not extend the hold.
    pub(crate) fn recover(&mut self, clock: &ClockSample) -> Result<()> {
        if self.boot_id == clock.boot_id {
            return Ok(());
        }
        let remaining = if clock.utc_trusted {
            self.ack_expires_at
                .saturating_sub(clock.unix_seconds)
                .max(0)
        } else {
            i64::from(self.lease_duration) + 60
        };
        self.ack_deadline_ms = clock
            .boottime_ms
            .checked_add(
                remaining
                    .checked_mul(1000)
                    .context("ACK duration overflow")?,
            )
            .context("ACK deadline overflow")?;
        self.boot_id = clock.boot_id.clone();
        if !clock.utc_trusted {
            self.ack_expires_at = clock.unix_seconds.saturating_add(remaining);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct RevocationGuard {
    pub lan_id: String,
    pub lease_id: String,
    pub mac: String,
    pub ip: Ipv4Addr,
    pub hold_until: i64,
    pub boot_id: String,
    pub deadline_ms: i64,
    pub lease_duration: u32,
    pub degraded: bool,
}
impl RevocationGuard {
    pub(crate) fn active(&self, clock: &ClockSample) -> bool {
        self.boot_id != clock.boot_id || self.deadline_ms > clock.boottime_ms
    }
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct DhcpItem {
    pub lan_id: String,
    pub kind: &'static str,
    pub lease_id: Option<String>,
    pub mac: String,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub client_id_fingerprint: Option<String>,
    pub static_binding: bool,
    pub granted_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub hold_until: Option<i64>,
    pub can_revoke: bool,
    pub degraded: bool,
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct DhcpPoolView {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub size: u64,
    pub active_dynamic: usize,
    pub active_static_in_pool: usize,
    pub offers: usize,
    pub held_by_guards: usize,
    pub reserved_in_pool: usize,
    pub unavailable_unique_ips: usize,
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct DhcpView {
    pub lan_id: String,
    pub pool: DhcpPoolView,
    pub items: Vec<DhcpItem>,
    pub total: usize,
    pub truncated: bool,
    pub degraded: bool,
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct RevokeResult {
    pub revoked: RevocationGuard,
    pub already_revoked: bool,
    pub client_notified: bool,
}

impl LeaseManager {
    pub async fn new_with_clock(
        config: &DhcpConfig,
        lan: &LanConfig,
        store: Store,
        clock: Arc<dyn DhcpClock>,
    ) -> Result<Self> {
        Self::new_for_lan_with_clock(DEFAULT_LAN_ID, config, lan, store, clock).await
    }
    pub async fn new_for_lan_with_clock(
        lan_id: &str,
        config: &DhcpConfig,
        lan: &LanConfig,
        store: Store,
        clock: Arc<dyn DhcpClock>,
    ) -> Result<Self> {
        let now = clock.sample()?.unix_seconds;
        Self::restore(lan_id, config, lan, store, now, None, clock).await
    }
    pub fn view(&self, limit: usize) -> Result<DhcpView> {
        let clock = self.clock.sample()?;
        let now = clock.unix_seconds;
        let in_pool = |ip: Ipv4Addr| ip >= self.range[0] && ip <= self.range[1];
        let mut items = Vec::new();
        let mut unavailable = BTreeSet::new();
        let mut active_reservations = BTreeSet::new();
        let mut pool = DhcpPoolView {
            start: self.range[0],
            end: self.range[1],
            size: u64::from(u32::from(self.range[1]) - u32::from(self.range[0])) + 1,
            active_dynamic: 0,
            active_static_in_pool: 0,
            offers: 0,
            held_by_guards: 0,
            reserved_in_pool: 0,
            unavailable_unique_ips: 0,
        };
        for lease in self
            .leases
            .values()
            .filter(|lease| self.lease_active(lease, &clock))
        {
            let identity = self.identities.get(&lease.mac);
            let static_binding = self.reservations.get(&lease.mac) == Some(&lease.ip);
            if static_binding {
                active_reservations.insert(lease.mac.as_str());
            }
            if in_pool(lease.ip) {
                unavailable.insert(lease.ip);
                if static_binding {
                    pool.active_static_in_pool += 1;
                } else {
                    pool.active_dynamic += 1;
                }
            }
            items.push(DhcpItem {
                lan_id: self.lan_id.clone(),
                kind: "lease",
                lease_id: identity.map(|v| v.lease_id.clone()),
                mac: lease.mac.clone(),
                ip: lease.ip,
                hostname: lease.hostname.clone(),
                client_id_fingerprint: identity.map(|v| v.client_fingerprint.clone()),
                static_binding,
                granted_at: identity.map(|v| v.granted_at),
                expires_at: Some(lease.expires_at),
                hold_until: identity.map(|identity| {
                    clock.unix_seconds.saturating_add(
                        identity
                            .ack_deadline_ms
                            .saturating_sub(clock.boottime_ms)
                            .saturating_add(999)
                            / 1000,
                    )
                }),
                can_revoke: !static_binding && identity.is_some(),
                degraded: false,
            });
        }
        for (mac, &ip) in &self.reservations {
            if in_pool(ip) {
                pool.reserved_in_pool += 1;
                unavailable.insert(ip);
            }
            // The active lease already represents this exact MAC/IP reservation.
            // Leave a separate row when a client is still using an old address.
            if active_reservations.contains(mac.as_str()) {
                continue;
            }
            items.push(DhcpItem {
                lan_id: self.lan_id.clone(),
                kind: "reservation",
                lease_id: None,
                mac: mac.clone(),
                ip,
                hostname: None,
                client_id_fingerprint: None,
                static_binding: true,
                granted_at: None,
                expires_at: None,
                hold_until: None,
                can_revoke: false,
                degraded: false,
            });
        }
        for guard in self.guards.values().filter(|v| v.active(&clock)) {
            if in_pool(guard.ip) {
                pool.held_by_guards += 1;
                unavailable.insert(guard.ip);
            }
            items.push(DhcpItem {
                lan_id: self.lan_id.clone(),
                kind: "guard",
                lease_id: Some(guard.lease_id.clone()),
                mac: guard.mac.clone(),
                ip: guard.ip,
                hostname: None,
                client_id_fingerprint: None,
                static_binding: false,
                granted_at: None,
                expires_at: None,
                hold_until: Some(guard.hold_until),
                can_revoke: false,
                degraded: guard.degraded,
            });
        }
        for offer in self.offers.values().filter(|v| v.expires_at > now) {
            if in_pool(offer.ip) {
                pool.offers += 1;
                unavailable.insert(offer.ip);
            }
        }
        for (&ip, &until) in &self.declined {
            if until > now && in_pool(ip) {
                unavailable.insert(ip);
            }
        }
        pool.unavailable_unique_ips = unavailable.len();
        items.sort_by(|a, b| (a.ip, a.kind, &a.mac).cmp(&(b.ip, b.kind, &b.mac)));
        let total = items.len();
        let degraded = items.iter().any(|v| v.degraded);
        items.truncate(limit.min(10_000));
        Ok(DhcpView {
            lan_id: self.lan_id.clone(),
            pool,
            items,
            truncated: total > limit.min(10_000),
            total,
            degraded,
        })
    }
    pub async fn revoke(&mut self, mac: &str, expected: &str) -> Result<RevokeResult> {
        self.revoke_with_effect(mac, expected, None).await
    }
    pub async fn revoke_with_effect(
        &mut self,
        mac: &str,
        expected: &str,
        effect: Option<RevokeEffect>,
    ) -> Result<RevokeResult> {
        let mac = normalize_mac(mac)?;
        let clock = self.clock.sample()?;
        self.guards.retain(|_, v| v.active(&clock));
        if expected.is_empty() {
            bail!("expected_lease_id_required");
        }
        if let Some(lease) = self
            .leases
            .get(&mac)
            .filter(|lease| self.lease_active(lease, &clock))
        {
            let identity = self.identities.get(&mac).context("lease_conflict")?;
            if identity.lease_id != expected {
                bail!("lease_conflict");
            }
            if self.reservations.get(&mac) == Some(&lease.ip) {
                bail!("lease_static");
            }
            // ACK intent was persisted before send; no owner command can interleave with that send.
            let deadline = if identity.boot_id == clock.boot_id {
                identity.ack_deadline_ms
            } else {
                let remaining = if clock.utc_trusted {
                    identity
                        .ack_expires_at
                        .saturating_sub(clock.unix_seconds)
                        .max(0)
                } else {
                    i64::from(identity.lease_duration)
                };
                clock
                    .boottime_ms
                    .checked_add(
                        remaining
                            .checked_mul(1000)
                            .context("guard duration overflow")?,
                    )
                    .context("guard deadline overflow")?
            };
            let guard = RevocationGuard {
                lan_id: self.lan_id.clone(),
                lease_id: identity.lease_id.clone(),
                mac: mac.clone(),
                ip: lease.ip,
                hold_until: if identity.boot_id != clock.boot_id && !clock.utc_trusted {
                    clock
                        .unix_seconds
                        .checked_add(i64::from(identity.lease_duration) + 60)
                        .context("guard UTC overflow")?
                } else {
                    identity
                        .ack_expires_at
                        .max(lease.expires_at)
                        .checked_add(60)
                        .context("guard UTC overflow")?
                },
                boot_id: clock.boot_id.clone(),
                deadline_ms: deadline
                    .checked_add(60_000)
                    .context("guard deadline overflow")?,
                lease_duration: identity.lease_duration,
                degraded: identity.boot_id != clock.boot_id && !clock.utc_trusted,
            };
            self.store.revoke_dhcp_lease(guard.clone(), effect).await?;
            self.leases.remove(&mac);
            self.identities.remove(&mac);
            self.offers.remove(&mac);
            self.guards.insert(guard.lease_id.clone(), guard.clone());
            Ok(RevokeResult {
                revoked: guard,
                already_revoked: false,
                client_notified: false,
            })
        } else if let Some(guard) = self.guards.get(expected).filter(|v| v.mac == mac) {
            Ok(RevokeResult {
                revoked: guard.clone(),
                already_revoked: true,
                client_notified: false,
            })
        } else {
            bail!("lease_not_found");
        }
    }
}

pub enum DhcpControl {
    Snapshot {
        limit: usize,
        result: oneshot::Sender<Result<DhcpView>>,
    },
    Revoke {
        mac: String,
        expected: String,
        effect: Option<RevokeEffect>,
        result: oneshot::Sender<Result<RevokeResult>>,
    },
}
#[derive(Clone)]
pub struct DhcpLanHandle {
    pub(super) lan_id: String,
    pub(crate) sender: mpsc::Sender<DhcpControl>,
}
impl DhcpLanHandle {
    pub fn lan_id(&self) -> &str {
        &self.lan_id
    }
    pub async fn snapshot(&self, limit: usize) -> Result<DhcpView> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(DhcpControl::Snapshot { limit, result: tx })
            .await
            .map_err(|_| anyhow::anyhow!("DHCP owner stopped"))?;
        rx.await.context("DHCP snapshot canceled")?
    }
    pub async fn revoke(&self, mac: &str, expected: &str) -> Result<RevokeResult> {
        self.revoke_with_effect(mac, expected, None).await
    }
    pub async fn revoke_with_effect(
        &self,
        mac: &str,
        expected: &str,
        effect: Option<RevokeEffect>,
    ) -> Result<RevokeResult> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(DhcpControl::Revoke {
                mac: mac.into(),
                expected: expected.into(),
                effect,
                result: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("DHCP owner stopped"))?;
        rx.await.context("DHCP revoke canceled")?
    }
}

/// Management routes each operation to the actor that owns that LAN's socket.
#[derive(Clone)]
pub struct DhcpHandle {
    lans: BTreeMap<String, DhcpLanHandle>,
}
impl DhcpHandle {
    pub fn aggregate(lans: BTreeMap<String, DhcpLanHandle>) -> Self {
        Self { lans }
    }

    pub fn lan(&self, lan_id: &str) -> Result<DhcpLanHandle> {
        self.lans.get(lan_id).cloned().context("lan_not_found")
    }

    pub fn lan_ids(&self) -> Vec<String> {
        self.lans.keys().cloned().collect()
    }

    pub async fn snapshot_all(&self, limit: usize) -> Result<Vec<DhcpView>> {
        let mut views = Vec::with_capacity(self.lans.len());
        let mut remaining = limit.min(10_000);
        for handle in self.lans.values() {
            let view = handle.snapshot(remaining).await?;
            remaining = remaining.saturating_sub(view.items.len());
            views.push(view);
        }
        Ok(views)
    }

    fn only_lan(&self) -> Result<&DhcpLanHandle> {
        if self.lans.len() != 1 {
            bail!("lan_required");
        }
        self.lans.values().next().context("DHCP owner stopped")
    }

    /// Existing callers may omit a scope only when there is a single LAN.
    pub async fn snapshot(&self, limit: usize) -> Result<DhcpView> {
        self.only_lan()?.snapshot(limit).await
    }

    pub async fn revoke(&self, mac: &str, expected: &str) -> Result<RevokeResult> {
        self.revoke_with_effect(mac, expected, None).await
    }

    pub async fn revoke_with_effect(
        &self,
        mac: &str,
        expected: &str,
        effect: Option<RevokeEffect>,
    ) -> Result<RevokeResult> {
        self.only_lan()?
            .revoke_with_effect(mac, expected, effect)
            .await
    }
}

impl From<DhcpLanHandle> for DhcpHandle {
    fn from(handle: DhcpLanHandle) -> Self {
        Self::aggregate(BTreeMap::from([(handle.lan_id.clone(), handle)]))
    }
}

pub(crate) fn new_lease_id() -> String {
    format!("lease_{:032x}", rand::random::<u128>())
}
pub(crate) fn client_fingerprint(request: &Message) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    // Separate absent identifier from a bounded fingerprint of the complete bytes.
    match request.opts().get(OptionCode::ClientIdentifier) {
        Some(DhcpOption::ClientIdentifier(value)) => {
            let digest = Sha256::digest(value);
            let mut fingerprint = String::with_capacity(3 + digest.len() * 2);
            fingerprint.push_str("id:");
            for byte in digest {
                write!(fingerprint, "{byte:02x}").expect("writing to String cannot fail");
            }
            fingerprint
        }
        _ => "mac-only".into(),
    }
}
