//! DHCP identities and address guards share the lease transaction.
use super::{ClockSample, LeaseIdentity, RevocationGuard};
use crate::store::{Lease, Store};
use anyhow::{Context, Result, bail};
use rusqlite::{OptionalExtension, Transaction, params};

pub type RevokeEffect = Box<dyn FnOnce(&Transaction<'_>) -> Result<()> + Send>;

impl Store {
    pub(crate) async fn initialize_dhcp_control(&self) -> Result<()> {
        self.with_connection(|connection| {
            connection.execute_batch(
                "CREATE TABLE IF NOT EXISTS dhcp_identity (
                   mac TEXT PRIMARY KEY, lease_id TEXT NOT NULL UNIQUE,
                   client_fingerprint TEXT NOT NULL, granted_at INTEGER NOT NULL,
                   boot_id TEXT NOT NULL, ack_deadline_ms INTEGER NOT NULL, ack_expires_at INTEGER NOT NULL,
                   lease_duration INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS dhcp_revocation_guard (
                   lease_id TEXT PRIMARY KEY, mac TEXT NOT NULL, ip TEXT NOT NULL,
                   hold_until INTEGER NOT NULL, boot_id TEXT NOT NULL,
                   deadline_ms INTEGER NOT NULL, lease_duration INTEGER NOT NULL,
                   degraded INTEGER NOT NULL
                 );",
            )?;
            Ok(())
        }).await
    }

    pub(crate) async fn dhcp_identities(&self) -> Result<Vec<(String, LeaseIdentity)>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare("SELECT mac, lease_id, client_fingerprint, granted_at, boot_id, ack_deadline_ms, ack_expires_at, lease_duration FROM dhcp_identity ORDER BY mac")?;
            Ok(statement.query_map([], |row| Ok((row.get(0)?, LeaseIdentity {
                lease_id: row.get(1)?, client_fingerprint: row.get(2)?, granted_at: row.get(3)?,
                boot_id: row.get(4)?, ack_deadline_ms: row.get(5)?, ack_expires_at: row.get(6)?, lease_duration: row.get(7)?,
            })))?.collect::<rusqlite::Result<Vec<_>>>()?)
        }).await
    }

    pub(crate) async fn dhcp_guards(&self) -> Result<Vec<RevocationGuard>> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare("SELECT lease_id, mac, ip, hold_until, boot_id, deadline_ms, lease_duration, degraded FROM dhcp_revocation_guard ORDER BY lease_id")?;
            let rows = statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, i64>(3)?, row.get::<_, String>(4)?, row.get::<_, i64>(5)?, row.get::<_, u32>(6)?, row.get::<_, bool>(7)?)))?;
            rows.map(|row| { let (lease_id,mac,ip,hold_until,boot_id,deadline_ms,lease_duration,degraded)=row?;
                Ok(RevocationGuard { lease_id, mac, ip: ip.parse().context("invalid DHCP guard address")?, hold_until, boot_id, deadline_ms, lease_duration, degraded })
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
        self.with_connection(move |connection| {
            let tx=connection.transaction()?;
            let guarded:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM dhcp_revocation_guard WHERE ip=?1 AND (boot_id!=?2 OR deadline_ms>?3))",params![lease.ip.to_string(),identity.boot_id,start],|row|row.get(0))?;
            if guarded {bail!("address_guarded");}
            tx.execute("DELETE FROM dhcp_lease WHERE expires_at <= ?1", [lease.updated_at])?;
            tx.execute("DELETE FROM dhcp_identity WHERE NOT EXISTS(SELECT 1 FROM dhcp_lease WHERE dhcp_lease.mac=dhcp_identity.mac)",[])?;
            tx.execute("INSERT INTO dhcp_lease(mac,ip,hostname,expires_at,updated_at) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip,hostname=excluded.hostname,expires_at=excluded.expires_at,updated_at=excluded.updated_at",params![lease.mac,lease.ip.to_string(),lease.hostname,lease.expires_at,lease.updated_at])?;
            write_identity(&tx,&lease.mac,&identity)?;
            tx.commit()?;
            Ok(())
        }).await
    }

    pub(crate) async fn release_dhcp_lease(&self, mac: &str) -> Result<()> {
        let mac = crate::store::normalize_mac(mac)?;
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            tx.execute("DELETE FROM dhcp_lease WHERE mac=?1", [&mac])?;
            tx.execute("DELETE FROM dhcp_identity WHERE mac=?1", [&mac])?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn persist_dhcp_identity(
        &self,
        mac: String,
        identity: LeaseIdentity,
    ) -> Result<()> {
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            write_identity(&tx, &mac, &identity)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn persist_dhcp_guard(&self, guard: RevocationGuard) -> Result<()> {
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            write_guard(&tx, &guard)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn expire_dhcp_guards(&self, clock: ClockSample) -> Result<()> {
        self.with_connection(move |connection| {
            connection.execute(
                "DELETE FROM dhcp_revocation_guard WHERE boot_id=?1 AND deadline_ms<=?2",
                params![clock.boot_id, clock.boottime_ms],
            )?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn revoke_dhcp_lease(
        &self,
        guard: RevocationGuard,
        effect: Option<RevokeEffect>,
    ) -> Result<()> {
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            let current: Option<String> = tx
                .query_row(
                    "SELECT lease_id FROM dhcp_identity WHERE mac=?1",
                    [&guard.mac],
                    |row| row.get(0),
                )
                .optional()?;
            if current.as_deref() != Some(guard.lease_id.as_str()) {
                bail!("lease_conflict");
            }
            let affected = tx.execute(
                "DELETE FROM dhcp_lease WHERE mac=?1 AND ip=?2",
                params![guard.mac, guard.ip.to_string()],
            )?;
            if affected != 1 {
                bail!("lease_conflict");
            }
            tx.execute(
                "DELETE FROM dhcp_identity WHERE mac=?1 AND lease_id=?2",
                params![guard.mac, guard.lease_id],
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

fn write_identity(tx: &Transaction<'_>, mac: &str, identity: &LeaseIdentity) -> Result<()> {
    tx.execute("INSERT INTO dhcp_identity(mac,lease_id,client_fingerprint,granted_at,boot_id,ack_deadline_ms,ack_expires_at,lease_duration) VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(mac) DO UPDATE SET lease_id=excluded.lease_id,client_fingerprint=excluded.client_fingerprint,granted_at=excluded.granted_at,boot_id=excluded.boot_id,ack_deadline_ms=excluded.ack_deadline_ms,ack_expires_at=excluded.ack_expires_at,lease_duration=excluded.lease_duration",params![mac,identity.lease_id,identity.client_fingerprint,identity.granted_at,identity.boot_id,identity.ack_deadline_ms,identity.ack_expires_at,identity.lease_duration])?;
    Ok(())
}
fn write_guard(tx: &Transaction<'_>, guard: &RevocationGuard) -> Result<()> {
    tx.execute("INSERT INTO dhcp_revocation_guard(lease_id,mac,ip,hold_until,boot_id,deadline_ms,lease_duration,degraded) VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(lease_id) DO UPDATE SET hold_until=excluded.hold_until,boot_id=excluded.boot_id,deadline_ms=excluded.deadline_ms,degraded=excluded.degraded",params![guard.lease_id,guard.mac,guard.ip.to_string(),guard.hold_until,guard.boot_id,guard.deadline_ms,guard.lease_duration,guard.degraded])?;
    Ok(())
}
