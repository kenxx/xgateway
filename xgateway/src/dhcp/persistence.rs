//! DHCP identities and address guards share the lease transaction.
use super::{ClockSample, LeaseIdentity, RevocationGuard};
use crate::store::{DHCP_LEASE_OCCUPIED_SQL, Lease, Store, normalize_mac, validate_lan_id};
use anyhow::{Context, Result, bail};
use rusqlite::{OptionalExtension, Transaction, params};

pub type RevokeEffect = Box<dyn FnOnce(&Transaction<'_>) -> Result<()> + Send>;

impl Store {
    pub(crate) async fn dhcp_identities(
        &self,
        lan_id: &str,
    ) -> Result<Vec<(String, LeaseIdentity)>> {
        validate_lan_id(lan_id)?;
        let lan_id = lan_id.to_owned();
        self.with_connection(move |connection| {
            let mut statement = connection.prepare(
                "SELECT mac, lease_id, client_fingerprint, granted_at, boot_id,
                   ack_deadline_ms, ack_expires_at, lease_duration
                 FROM dhcp_identity WHERE lan_id = ?1 ORDER BY mac",
            )?;
            Ok(statement
                .query_map([lan_id], |row| {
                    Ok((
                        row.get(0)?,
                        LeaseIdentity {
                            lease_id: row.get(1)?,
                            client_fingerprint: row.get(2)?,
                            granted_at: row.get(3)?,
                            boot_id: row.get(4)?,
                            ack_deadline_ms: row.get(5)?,
                            ack_expires_at: row.get(6)?,
                            lease_duration: row.get(7)?,
                        },
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await
    }

    pub(crate) async fn dhcp_guards(&self, lan_id: &str) -> Result<Vec<RevocationGuard>> {
        validate_lan_id(lan_id)?;
        let lan_id = lan_id.to_owned();
        self.with_connection(move |connection| {
            let mut statement = connection.prepare(
                "SELECT lease_id, mac, ip, hold_until, boot_id, deadline_ms, lease_duration, degraded
                 FROM dhcp_revocation_guard WHERE lan_id = ?1 ORDER BY lease_id",
            )?;
            let rows = statement.query_map([&lan_id], |row| Ok((
                row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?, row.get::<_, String>(4)?, row.get::<_, i64>(5)?,
                row.get::<_, u32>(6)?, row.get::<_, bool>(7)?,
            )))?;
            rows.map(|row| {
                let (lease_id, mac, ip, hold_until, boot_id, deadline_ms, lease_duration, degraded) = row?;
                Ok(RevocationGuard {
                    lan_id: lan_id.clone(), lease_id, mac,
                    ip: ip.parse().context("invalid DHCP guard address")?,
                    hold_until, boot_id, deadline_ms, lease_duration, degraded,
                })
            }).collect()
        }).await
    }

    /// Persist ACK intent before returning the packet to the only socket owner.
    pub(crate) async fn commit_dhcp_ack(
        &self,
        lease: Lease,
        identity: LeaseIdentity,
        start: i64,
    ) -> Result<()> {
        validate_lan_id(&lease.lan_id)?;
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            let guarded: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM dhcp_revocation_guard
                 WHERE lan_id = ?1 AND ip = ?2 AND (boot_id != ?3 OR deadline_ms > ?4))",
                params![lease.lan_id, lease.ip.to_string(), identity.boot_id, start],
                |row| row.get(0),
            )?;
            if guarded {
                bail!("address_guarded");
            }
            expire_leases(
                &tx,
                &lease.lan_id,
                &ClockSample {
                    boot_id: identity.boot_id.clone(),
                    boottime_ms: start,
                    unix_seconds: lease.updated_at,
                    // Legacy rows must be normalized by restore before ACK allocation.
                    utc_trusted: false,
                },
            )?;
            tx.execute(
                "INSERT INTO dhcp_lease(lan_id, mac, ip, hostname, expires_at, updated_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(lan_id, mac) DO UPDATE SET ip = excluded.ip,
                   hostname = excluded.hostname, expires_at = excluded.expires_at,
                   updated_at = excluded.updated_at",
                params![
                    lease.lan_id,
                    lease.mac,
                    lease.ip.to_string(),
                    lease.hostname,
                    lease.expires_at,
                    lease.updated_at
                ],
            )?;
            write_identity(&tx, &lease.lan_id, &lease.mac, &identity)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn release_dhcp_lease(&self, lan_id: &str, mac: &str) -> Result<()> {
        self.delete_lan_lease(lan_id, mac).await
    }

    pub(crate) async fn persist_dhcp_identity(
        &self,
        lan_id: &str,
        mac: String,
        identity: LeaseIdentity,
    ) -> Result<()> {
        validate_lan_id(lan_id)?;
        let lan_id = lan_id.to_owned();
        let mac = normalize_mac(&mac)?;
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            write_identity(&tx, &lan_id, &mac, &identity)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn persist_dhcp_guard(&self, guard: RevocationGuard) -> Result<()> {
        validate_lan_id(&guard.lan_id)?;
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            write_guard(&tx, &guard)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn expire_dhcp_guards(&self, lan_id: &str, clock: ClockSample) -> Result<()> {
        validate_lan_id(lan_id)?;
        let lan_id = lan_id.to_owned();
        self.with_connection(move |connection| {
            connection.execute(
                "DELETE FROM dhcp_revocation_guard WHERE lan_id = ?1 AND boot_id = ?2 AND deadline_ms <= ?3",
                params![lan_id, clock.boot_id, clock.boottime_ms],
            )?;
            Ok(())
        }).await
    }

    pub(crate) async fn expire_dhcp_leases(&self, lan_id: &str, clock: ClockSample) -> Result<()> {
        validate_lan_id(lan_id)?;
        let lan_id = lan_id.to_owned();
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            expire_leases(&tx, &lan_id, &clock)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn revoke_dhcp_lease(
        &self,
        guard: RevocationGuard,
        effect: Option<RevokeEffect>,
    ) -> Result<()> {
        validate_lan_id(&guard.lan_id)?;
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            let current: Option<String> = tx
                .query_row(
                    "SELECT lease_id FROM dhcp_identity WHERE lan_id = ?1 AND mac = ?2",
                    params![guard.lan_id, guard.mac],
                    |row| row.get(0),
                )
                .optional()?;
            if current.as_deref() != Some(guard.lease_id.as_str()) {
                bail!("lease_conflict");
            }
            let affected = tx.execute(
                "DELETE FROM dhcp_lease WHERE lan_id = ?1 AND mac = ?2 AND ip = ?3",
                params![guard.lan_id, guard.mac, guard.ip.to_string()],
            )?;
            if affected != 1 {
                bail!("lease_conflict");
            }
            tx.execute(
                "DELETE FROM dhcp_identity WHERE lan_id = ?1 AND mac = ?2 AND lease_id = ?3",
                params![guard.lan_id, guard.mac, guard.lease_id],
            )?;
            write_guard(&tx, &guard)?;
            if let Some(effect) = effect {
                effect(&tx)?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

fn expire_leases(tx: &Transaction<'_>, lan_id: &str, clock: &ClockSample) -> Result<()> {
    tx.execute(
        &format!(
            "DELETE FROM dhcp_lease WHERE rowid IN (
               SELECT l.rowid FROM dhcp_lease l LEFT JOIN dhcp_identity i
                 ON i.lan_id = l.lan_id AND i.mac = l.mac
               WHERE l.lan_id = ?2 AND NOT ({DHCP_LEASE_OCCUPIED_SQL}))",
        ),
        params![
            clock.unix_seconds,
            lan_id,
            clock.boot_id,
            clock.boottime_ms,
            clock.utc_trusted
        ],
    )?;
    tx.execute(
        "DELETE FROM dhcp_identity WHERE lan_id = ?1 AND NOT EXISTS(
           SELECT 1 FROM dhcp_lease WHERE dhcp_lease.lan_id = dhcp_identity.lan_id
           AND dhcp_lease.mac = dhcp_identity.mac)",
        [lan_id],
    )?;
    Ok(())
}

fn write_identity(
    tx: &Transaction<'_>,
    lan_id: &str,
    mac: &str,
    identity: &LeaseIdentity,
) -> Result<()> {
    tx.execute(
        "INSERT INTO dhcp_identity(lan_id, mac, lease_id, client_fingerprint, granted_at,
           boot_id, ack_deadline_ms, ack_expires_at, lease_duration)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(lan_id, mac) DO UPDATE SET lease_id = excluded.lease_id,
           client_fingerprint = excluded.client_fingerprint, granted_at = excluded.granted_at,
           boot_id = excluded.boot_id, ack_deadline_ms = excluded.ack_deadline_ms,
           ack_expires_at = excluded.ack_expires_at, lease_duration = excluded.lease_duration",
        params![
            lan_id,
            mac,
            identity.lease_id,
            identity.client_fingerprint,
            identity.granted_at,
            identity.boot_id,
            identity.ack_deadline_ms,
            identity.ack_expires_at,
            identity.lease_duration
        ],
    )?;
    Ok(())
}

fn write_guard(tx: &Transaction<'_>, guard: &RevocationGuard) -> Result<()> {
    tx.execute(
        "INSERT INTO dhcp_revocation_guard(lan_id, lease_id, mac, ip, hold_until, boot_id,
           deadline_ms, lease_duration, degraded) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(lan_id, lease_id) DO UPDATE SET hold_until = excluded.hold_until,
           boot_id = excluded.boot_id, deadline_ms = excluded.deadline_ms, degraded = excluded.degraded",
        params![guard.lan_id, guard.lease_id, guard.mac, guard.ip.to_string(), guard.hold_until,
            guard.boot_id, guard.deadline_ms, guard.lease_duration, guard.degraded],
    )?;
    Ok(())
}
