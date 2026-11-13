//! Durable DHCP leases and select-group choices. SQLite never runs on Tokio workers.

use crate::dhcp::ClockSample;
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

mod capacity;
pub(crate) use capacity::ensure_optional_history_capacity;
pub use capacity::{StorageMaintenance, StorageUsage};

const SCHEMA_VERSION: i64 = 2;
pub const DEFAULT_LAN_ID: &str = "default";

// Keep reads and transactional deletion identical. A foreign boot remains occupied
// until LeaseManager has persisted its trusted-UTC or conservative recovery.
pub(crate) const DHCP_LEASE_OCCUPIED_SQL: &str =
    "CASE WHEN i.mac IS NULL THEN (?5 = 0 OR l.expires_at > ?1)
     ELSE i.boot_id != ?3 OR i.ack_deadline_ms > ?4 END";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub lan_id: String,
    pub mac: String,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub expires_at: i64,
    pub updated_at: i64,
}

/// Clones share a writer and a separate WAL reader for traffic reports.
/// Each operation runs in `spawn_blocking`; in-memory fixtures share one connection.
#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
    traffic_reader: Arc<Mutex<Connection>>,
    path: Arc<Option<PathBuf>>,
    operations: Arc<AtomicU64>,
    traffic_revision: Arc<AtomicU64>,
    limits: capacity::Limits,
    pub(crate) traffic_buffer: Arc<tokio::sync::Mutex<crate::traffic::buffer::Buffer>>,
}

impl Store {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_owned();
        let reader_path = path.clone();
        let database_path = (path != Path::new(":memory:")).then(|| path.clone());
        let connection = tokio::task::spawn_blocking(move || -> Result<Connection> {
            let mut connection = Connection::open(&path)
                .with_context(|| format!("open SQLite store {}", path.display()))?;
            connection.set_prepared_statement_cache_capacity(64);
            connection.busy_timeout(std::time::Duration::from_secs(5))?;
            capacity::configure(&connection)?;
            connection.pragma_update(None, "journal_mode", "WAL")?;
            connection.pragma_update(None, "synchronous", "NORMAL")?;
            let transaction = connection.transaction()?;
            transaction.execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);",
            )?;
            let versions = {
                let mut statement = transaction.prepare("SELECT version FROM schema_version")?;
                statement
                    .query_map([], |row| row.get::<_, i64>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            match versions.as_slice() {
                [] => {
                    create_dhcp_tables(&transaction)?;
                    transaction.execute(
                        "INSERT INTO schema_version (version) VALUES (?1)",
                        [SCHEMA_VERSION],
                    )?;
                }
                [1] => {
                    // V1 had no LAN identity. Keep its complete history attached to the
                    // legacy LAN rather than guessing an owner from a new address pool.
                    transaction.execute_batch(
                        "CREATE TABLE IF NOT EXISTS dhcp_identity (
                           mac TEXT PRIMARY KEY, lease_id TEXT NOT NULL UNIQUE,
                           client_fingerprint TEXT NOT NULL, granted_at INTEGER NOT NULL,
                           boot_id TEXT NOT NULL, ack_deadline_ms INTEGER NOT NULL,
                           ack_expires_at INTEGER NOT NULL, lease_duration INTEGER NOT NULL
                         );
                         CREATE TABLE IF NOT EXISTS dhcp_revocation_guard (
                           lease_id TEXT PRIMARY KEY, mac TEXT NOT NULL, ip TEXT NOT NULL,
                           hold_until INTEGER NOT NULL, boot_id TEXT NOT NULL,
                           deadline_ms INTEGER NOT NULL, lease_duration INTEGER NOT NULL,
                           degraded INTEGER NOT NULL
                         );
                         ALTER TABLE dhcp_lease RENAME TO dhcp_lease_v1;
                         ALTER TABLE dhcp_identity RENAME TO dhcp_identity_v1;
                         ALTER TABLE dhcp_revocation_guard RENAME TO dhcp_revocation_guard_v1;",
                    )?;
                    create_dhcp_tables(&transaction)?;
                    transaction.execute_batch(
                        "INSERT INTO dhcp_lease
                           SELECT 'default', mac, ip, hostname, expires_at, updated_at FROM dhcp_lease_v1;
                         INSERT INTO dhcp_identity
                           SELECT 'default', mac, lease_id, client_fingerprint, granted_at,
                             boot_id, ack_deadline_ms, ack_expires_at, lease_duration FROM dhcp_identity_v1;
                         INSERT INTO dhcp_revocation_guard
                           SELECT 'default', lease_id, mac, ip, hold_until, boot_id,
                             deadline_ms, lease_duration, degraded FROM dhcp_revocation_guard_v1;
                         DROP TABLE dhcp_lease_v1;
                         DROP TABLE dhcp_identity_v1;
                         DROP TABLE dhcp_revocation_guard_v1;",
                    )?;
                    transaction.execute("UPDATE schema_version SET version = ?1", [SCHEMA_VERSION])?;
                }
                [SCHEMA_VERSION] => create_dhcp_tables(&transaction)?,
                _ => bail!(
                    "unsupported SQLite schema version: {versions:?}; expected {SCHEMA_VERSION}"
                ),
            }
            transaction.execute_batch(
                "CREATE TABLE IF NOT EXISTS group_selection (
                     group_name TEXT PRIMARY KEY,
                     member TEXT NOT NULL,
                     updated_at INTEGER NOT NULL
                 );",
            )?;
            crate::traffic::schema(&transaction)?;
            transaction.commit()?;
            Ok(connection)
        })
        .await
        .context("SQLite open task failed")??;
        let connection = Arc::new(Mutex::new(connection));
        let traffic_reader = if reader_path == Path::new(":memory:") {
            connection.clone()
        } else {
            Arc::new(Mutex::new(
                tokio::task::spawn_blocking(move || -> Result<Connection> {
                    let reader = Connection::open_with_flags(
                        &reader_path,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                    )?;
                    reader.set_prepared_statement_cache_capacity(64);
                    reader.busy_timeout(std::time::Duration::from_secs(5))?;
                    reader.pragma_update(None, "query_only", true)?;
                    Ok(reader)
                })
                .await
                .context("SQLite traffic reader open task failed")??,
            ))
        };
        Ok(Self {
            connection,
            traffic_reader,
            path: Arc::new(database_path),
            operations: Arc::new(AtomicU64::new(0)),
            traffic_revision: Arc::new(AtomicU64::new(0)),
            limits: capacity::Limits::default(),
            traffic_buffer: Default::default(),
        })
    }

    pub(crate) async fn with_connection<T, F>(&self, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let operations = self.operations.clone();
        let path = self.path.clone();
        let limits = self.limits;
        let revision = self.traffic_revision.clone();
        Self::on_connection(self.connection.clone(), move |connection| {
            let changes = connection.total_changes();
            let result = action(connection);
            if connection.total_changes() != changes {
                // Pure reads must not turn UI/event polling into history writes.
                // In-memory fixtures use synthetic clocks and explicit maintenance.
                let maintain = path.is_some() && operations.fetch_add(1, Ordering::Relaxed) % 32 == 31;
                if maintain && let Err(error) = capacity::maintain(connection, path.as_ref().as_deref(), limits, chrono::Utc::now().timestamp()) {
                    tracing::warn!(%error, "storage maintenance deferred; gateway state remains available");
                }
                revision.fetch_add(1, Ordering::Release);
            }
            result
        }).await
    }

    /// Optional telemetry must leave room for DHCP and recovery transactions.
    /// A rejected collection retains its cumulative counters for retry.
    pub(crate) async fn with_traffic_writer<T, F>(
        &self,
        now: i64,
        reserve_bytes: u64,
        action: F,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let path = self.path.clone();
        let limits = self.limits;
        let revision = self.traffic_revision.clone();
        Self::on_connection(self.connection.clone(), move |connection| {
            capacity::admit_history(
                connection,
                path.as_ref().as_deref(),
                limits,
                now,
                reserve_bytes,
            )?;
            let result = action(connection);
            revision.fetch_add(1, Ordering::Release);
            result
        })
        .await
    }

    pub async fn storage_usage(&self) -> Result<StorageUsage> {
        let path = self.path.clone();
        let limits = self.limits;
        Self::on_connection(self.connection.clone(), move |connection| {
            capacity::usage(connection, path.as_ref().as_deref(), limits)
        })
        .await
    }

    pub async fn maintain_capacity(&self, now: i64) -> Result<StorageMaintenance> {
        let path = self.path.clone();
        let limits = self.limits;
        Self::on_connection(self.connection.clone(), move |connection| {
            capacity::maintain(connection, path.as_ref().as_deref(), limits, now)
        })
        .await
    }

    pub(crate) async fn with_traffic_reader<T, F>(&self, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        Self::on_connection(self.traffic_reader.clone(), action).await
    }

    pub(crate) fn traffic_reader_is_shared(&self) -> bool {
        Arc::ptr_eq(&self.connection, &self.traffic_reader)
    }

    pub(crate) fn traffic_write_revision(&self) -> u64 {
        self.traffic_revision.load(Ordering::Acquire)
    }

    async fn on_connection<T, F>(connection: Arc<Mutex<Connection>>, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        tokio::task::spawn_blocking(move || {
            let mut guard = connection
                .lock()
                .map_err(|_| anyhow::anyhow!("SQLite connection lock poisoned"))?;
            action(&mut guard)
        })
        .await
        .context("SQLite operation task failed")?
    }

    /// Renew one client atomically; a conflicting live address is never reassigned.
    pub async fn upsert_lease(&self, lease: &Lease) -> Result<()> {
        let mut lease = lease.clone();
        validate_lan_id(&lease.lan_id)?;
        lease.mac = normalize_mac(&lease.mac)?;
        if lease.expires_at <= lease.updated_at || lease.updated_at < 0 {
            bail!("lease expiry must be later than its nonnegative update timestamp");
        }
        self.with_connection(move |connection| {
            let transaction = connection.transaction()?;
            transaction.execute(
                "DELETE FROM dhcp_lease WHERE lan_id = ?1 AND expires_at <= ?2
                 AND NOT EXISTS(SELECT 1 FROM dhcp_identity i
                   WHERE i.lan_id = dhcp_lease.lan_id AND i.mac = dhcp_lease.mac)",
                params![lease.lan_id, lease.updated_at],
            )?;
            transaction
                .execute(
                    "INSERT INTO dhcp_lease (lan_id, mac, ip, hostname, expires_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(lan_id, mac) DO UPDATE SET ip=excluded.ip, hostname=excluded.hostname,
                    expires_at=excluded.expires_at, updated_at=excluded.updated_at",
                    params![
                        lease.lan_id,
                        lease.mac,
                        lease.ip.to_string(),
                        lease.hostname,
                        lease.expires_at,
                        lease.updated_at
                    ],
                )
                .context("persist DHCP lease (address may already belong to another client)")?;
            transaction.commit()?;
            Ok(())
        })
        .await
    }

    /// Latest advertised lease expiry in UTC; allocation must use `load_dhcp_leases`.
    pub async fn load_leases(&self, now: i64) -> Result<Vec<Lease>> {
        self.query_leases(None, Some(now), None).await
    }

    pub async fn load_lan_leases(&self, lan_id: &str, now: i64) -> Result<Vec<Lease>> {
        validate_lan_id(lan_id)?;
        self.query_leases(Some(lan_id.to_owned()), Some(now), None)
            .await
    }

    /// Addresses still occupied by the longest persisted ACK promise.
    pub async fn load_dhcp_leases(&self, clock: &ClockSample) -> Result<Vec<Lease>> {
        self.query_leases(None, Some(clock.unix_seconds), Some(clock.clone()))
            .await
    }

    pub(crate) async fn all_lan_leases(&self, lan_id: &str) -> Result<Vec<Lease>> {
        validate_lan_id(lan_id)?;
        self.query_leases(Some(lan_id.to_owned()), None, None).await
    }

    async fn query_leases(
        &self,
        lan_id: Option<String>,
        now: Option<i64>,
        clock: Option<ClockSample>,
    ) -> Result<Vec<Lease>> {
        self.with_connection(move |connection| {
            let mut statement = connection.prepare(&format!(
                "SELECT l.lan_id, l.mac, l.ip, l.hostname, l.expires_at, l.updated_at
                 FROM dhcp_lease l LEFT JOIN dhcp_identity i ON i.lan_id = l.lan_id AND i.mac = l.mac
                 WHERE (?1 IS NULL OR CASE WHEN ?3 IS NULL THEN l.expires_at > ?1
                   ELSE {DHCP_LEASE_OCCUPIED_SQL} END)
                 AND (?2 IS NULL OR l.lan_id = ?2) ORDER BY l.lan_id, l.mac",
            ))?;
            let rows = statement.query_map(params![
                now, lan_id, clock.as_ref().map(|v| &v.boot_id),
                clock.as_ref().map(|v| v.boottime_ms),
                clock.as_ref().map(|v| v.utc_trusted),
            ], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?;
            rows.map(|row| {
                let (lan_id, mac, ip, hostname, expires_at, updated_at) = row?;
                Ok(Lease {
                    lan_id,
                    mac: normalize_mac(&mac)?,
                    ip: ip.parse().context("invalid IPv4 address in SQLite lease")?,
                    hostname,
                    expires_at,
                    updated_at,
                })
            })
            .collect()
        })
        .await
    }

    pub async fn delete_lease(&self, mac: &str) -> Result<()> {
        self.delete_lan_lease(DEFAULT_LAN_ID, mac).await
    }

    pub async fn delete_lan_lease(&self, lan_id: &str, mac: &str) -> Result<()> {
        validate_lan_id(lan_id)?;
        let lan_id = lan_id.to_owned();
        let mac = normalize_mac(mac)?;
        self.with_connection(move |connection| {
            let tx = connection.transaction()?;
            tx.execute(
                "DELETE FROM dhcp_lease WHERE lan_id = ?1 AND mac = ?2",
                params![lan_id, mac],
            )?;
            tx.execute(
                "DELETE FROM dhcp_identity WHERE lan_id = ?1 AND mac = ?2",
                params![lan_id, mac],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn get_selection(&self, group: &str) -> Result<Option<String>> {
        let group = group.to_owned();
        self.with_connection(move |connection| {
            Ok(connection
                .query_row(
                    "SELECT member FROM group_selection WHERE group_name = ?1",
                    [group],
                    |row| row.get(0),
                )
                .optional()?)
        })
        .await
    }

    pub async fn load_selections(&self) -> Result<HashMap<String, String>> {
        self.with_connection(|connection| {
            let mut statement =
                connection.prepare("SELECT group_name, member FROM group_selection")?;
            Ok(statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn set_selection(&self, group: &str, member: &str, now: i64) -> Result<()> {
        self.set_selections(HashMap::from([(group.to_owned(), member.to_owned())]), now)
            .await
    }

    pub async fn set_selections(
        &self,
        selections: HashMap<String, String>,
        now: i64,
    ) -> Result<()> {
        if selections
            .iter()
            .any(|(group, member)| group.is_empty() || member.is_empty())
        {
            bail!("group and member names cannot be empty");
        }
        self.with_connection(move |connection| {
            let transaction = connection.transaction()?;
            for (group, member) in selections {
                transaction.execute(
                    "INSERT INTO group_selection (group_name, member, updated_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT(group_name) DO UPDATE SET member=excluded.member, updated_at=excluded.updated_at",
                    params![group, member, now]
                )?;
            }
            transaction.commit()?;
            Ok(())
        }).await
    }
    /// Restore an exact selection snapshot, removing rows added by an aborted reload.
    pub async fn replace_selections(
        &self,
        selections: HashMap<String, String>,
        now: i64,
    ) -> Result<()> {
        if selections
            .iter()
            .any(|(group, member)| group.is_empty() || member.is_empty())
        {
            bail!("group and member names cannot be empty");
        }
        self.with_connection(move |connection| {
            let transaction = connection.transaction()?;
            transaction.execute("DELETE FROM group_selection", [])?;
            for (group, member) in selections {
                transaction.execute(
                    "INSERT INTO group_selection (group_name, member, updated_at) VALUES (?1, ?2, ?3)",
                    params![group, member, now],
                )?;
            }
            transaction.commit()?;
            Ok(())
        }).await
    }
}

fn create_dhcp_tables(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS dhcp_lease (
           lan_id TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL, hostname TEXT,
           expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
           PRIMARY KEY(lan_id, mac), UNIQUE(lan_id, ip)
         );
         CREATE TABLE IF NOT EXISTS dhcp_identity (
           lan_id TEXT NOT NULL, mac TEXT NOT NULL, lease_id TEXT NOT NULL,
           client_fingerprint TEXT NOT NULL, granted_at INTEGER NOT NULL,
           boot_id TEXT NOT NULL, ack_deadline_ms INTEGER NOT NULL,
           ack_expires_at INTEGER NOT NULL, lease_duration INTEGER NOT NULL,
           PRIMARY KEY(lan_id, mac), UNIQUE(lan_id, lease_id)
         );
         CREATE TABLE IF NOT EXISTS dhcp_revocation_guard (
           lan_id TEXT NOT NULL, lease_id TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL,
           hold_until INTEGER NOT NULL, boot_id TEXT NOT NULL, deadline_ms INTEGER NOT NULL,
           lease_duration INTEGER NOT NULL, degraded INTEGER NOT NULL,
           PRIMARY KEY(lan_id, lease_id)
         );",
    )?;
    Ok(())
}

pub(crate) fn validate_lan_id(lan_id: &str) -> Result<()> {
    if lan_id.is_empty() || lan_id.trim() != lan_id {
        bail!("LAN identity must be a nonempty name without surrounding whitespace");
    }
    Ok(())
}

pub fn normalize_mac(mac: &str) -> Result<String> {
    let octets = mac.split(':').collect::<Vec<_>>();
    if octets.len() != 6
        || octets
            .iter()
            .any(|part| part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        bail!("invalid Ethernet MAC address {mac:?}");
    }
    Ok(mac.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(mac: &str, ip: &str, expires_at: i64) -> Lease {
        Lease {
            lan_id: DEFAULT_LAN_ID.into(),
            mac: mac.into(),
            ip: ip.parse().unwrap(),
            hostname: Some("client".into()),
            expires_at,
            updated_at: 100,
        }
    }

    #[tokio::test]
    async fn multi_lan_v1_migration_preserves_default_leases_identities_guards_and_selections() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy.db");
        let legacy = Connection::open(&path).unwrap();
        legacy
            .execute_batch(
                "CREATE TABLE schema_version (version INTEGER NOT NULL);
             INSERT INTO schema_version VALUES (1);
             CREATE TABLE dhcp_lease (
               mac TEXT PRIMARY KEY, ip TEXT NOT NULL UNIQUE, hostname TEXT,
               expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             );
             CREATE TABLE dhcp_identity (
               mac TEXT PRIMARY KEY, lease_id TEXT NOT NULL UNIQUE,
               client_fingerprint TEXT NOT NULL, granted_at INTEGER NOT NULL,
               boot_id TEXT NOT NULL, ack_deadline_ms INTEGER NOT NULL,
               ack_expires_at INTEGER NOT NULL, lease_duration INTEGER NOT NULL
             );
             CREATE TABLE dhcp_revocation_guard (
               lease_id TEXT PRIMARY KEY, mac TEXT NOT NULL, ip TEXT NOT NULL,
               hold_until INTEGER NOT NULL, boot_id TEXT NOT NULL,
               deadline_ms INTEGER NOT NULL, lease_duration INTEGER NOT NULL,
               degraded INTEGER NOT NULL
             );
             CREATE TABLE group_selection (
               group_name TEXT PRIMARY KEY, member TEXT NOT NULL, updated_at INTEGER NOT NULL
             );
             INSERT INTO dhcp_lease VALUES
               ('aa:bb:cc:dd:ee:01', '10.0.0.100', 'legacy-client', 500, 100),
               ('aa:bb:cc:dd:ee:02', '10.0.0.102', NULL, 50, 1);
             INSERT INTO dhcp_identity VALUES
               ('aa:bb:cc:dd:ee:01', 'lease_original', 'id:original', 90,
                'legacy-boot', 499000, 550, 450);
             INSERT INTO dhcp_revocation_guard VALUES
               ('lease_revoked', 'aa:bb:cc:dd:ee:03', '10.0.0.101', 700,
                'guard-boot', 600000, 3600, 1);
             INSERT INTO group_selection VALUES ('proxy', 'hk1', 90);",
            )
            .unwrap();
        drop(legacy);

        let store = Store::open(&path).await.unwrap();
        let all = store.load_leases(0).await.unwrap();
        assert_eq!(all.len(), 2, "migration must retain expired history too");
        assert!(all.iter().all(|lease| lease.lan_id == DEFAULT_LAN_ID));
        let active = store.load_lan_leases(DEFAULT_LAN_ID, 100).await.unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].hostname.as_deref(), Some("legacy-client"));
        assert_eq!(active[0].ip, "10.0.0.100".parse::<Ipv4Addr>().unwrap());
        assert_eq!((active[0].expires_at, active[0].updated_at), (500, 100));
        let identities = store.dhcp_identities(DEFAULT_LAN_ID).await.unwrap();
        assert_eq!(identities.len(), 1);
        let (mac, identity) = &identities[0];
        assert_eq!(mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(identity.lease_id, "lease_original");
        assert_eq!(identity.client_fingerprint, "id:original");
        assert_eq!(identity.granted_at, 90);
        assert_eq!(identity.boot_id, "legacy-boot");
        assert_eq!(identity.ack_deadline_ms, 499000);
        assert_eq!(identity.ack_expires_at, 550);
        assert_eq!(identity.lease_duration, 450);
        let guards = store.dhcp_guards(DEFAULT_LAN_ID).await.unwrap();
        assert_eq!(guards.len(), 1);
        let guard = &guards[0];
        assert_eq!(guard.lan_id, DEFAULT_LAN_ID);
        assert_eq!(guard.lease_id, "lease_revoked");
        assert_eq!(guard.mac, "aa:bb:cc:dd:ee:03");
        assert_eq!(guard.ip, "10.0.0.101".parse::<Ipv4Addr>().unwrap());
        assert_eq!(guard.hold_until, 700);
        assert_eq!(guard.boot_id, "guard-boot");
        assert_eq!(guard.deadline_ms, 600000);
        assert_eq!(guard.lease_duration, 3600);
        assert!(guard.degraded);
        assert!(store.load_lan_leases("guest", 0).await.unwrap().is_empty());
        assert!(store.dhcp_identities("guest").await.unwrap().is_empty());
        assert!(store.dhcp_guards("guest").await.unwrap().is_empty());
        assert_eq!(
            store.get_selection("proxy").await.unwrap().as_deref(),
            Some("hk1")
        );
        store
            .with_connection(|connection| {
                let version: i64 =
                    connection
                        .query_row("SELECT version FROM schema_version", [], |row| row.get(0))?;
                assert_eq!(version, SCHEMA_VERSION);
                let selection_time: i64 = connection.query_row(
                    "SELECT updated_at FROM group_selection WHERE group_name = 'proxy'",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(selection_time, 90);
                Ok(())
            })
            .await
            .unwrap();
        drop(store);

        let store = Store::open(&path).await.unwrap();
        assert_eq!(store.load_leases(0).await.unwrap(), all);
        assert_eq!(
            store.dhcp_identities(DEFAULT_LAN_ID).await.unwrap()[0]
                .1
                .lease_id,
            "lease_original"
        );
        assert_eq!(
            store.dhcp_guards(DEFAULT_LAN_ID).await.unwrap()[0].lease_id,
            "lease_revoked"
        );
    }

    #[tokio::test]
    async fn multi_lan_v1_without_control_tables_keeps_legacy_rows_when_new_lan_writes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy-leases-only.db");
        let legacy = Connection::open(&path).unwrap();
        legacy
            .execute_batch(
                "CREATE TABLE schema_version (version INTEGER NOT NULL);
             INSERT INTO schema_version VALUES (1);
             CREATE TABLE dhcp_lease (
               mac TEXT PRIMARY KEY, ip TEXT NOT NULL UNIQUE, hostname TEXT,
               expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             );
             INSERT INTO dhcp_lease VALUES
               ('aa:bb:cc:dd:ee:01', '10.0.0.100', 'legacy', 150, 100);",
            )
            .unwrap();
        drop(legacy);
        let store = Store::open(&path).await.unwrap();
        assert!(
            store
                .dhcp_identities(DEFAULT_LAN_ID)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(store.dhcp_guards(DEFAULT_LAN_ID).await.unwrap().is_empty());
        let original = store.load_lan_leases(DEFAULT_LAN_ID, 0).await.unwrap();
        assert_eq!(original.len(), 1);
        let mut guest = lease("aa:bb:cc:dd:ee:01", "10.1.0.100", 900);
        guest.lan_id = "guest".into();
        guest.updated_at = 200;
        store.upsert_lease(&guest).await.unwrap();
        assert_eq!(
            store.load_lan_leases(DEFAULT_LAN_ID, 0).await.unwrap(),
            original,
            "a new LAN must not prune legacy history in an unconfigured default LAN"
        );
        assert_eq!(
            store.load_lan_leases("guest", 200).await.unwrap(),
            vec![guest]
        );
    }

    #[tokio::test]
    async fn multi_lan_store_expiry_conflicts_and_delete_preserve_other_lan() {
        let store = Store::open(":memory:").await.unwrap();
        let original = lease("aa:bb:cc:dd:ee:01", "10.0.0.100", 150);
        let mut guest = lease("aa:bb:cc:dd:ee:01", "10.1.0.100", 900);
        guest.lan_id = "guest".into();
        store.upsert_lease(&original).await.unwrap();
        store.upsert_lease(&guest).await.unwrap();
        let mut occupied = lease("aa:bb:cc:dd:ee:02", "10.0.0.101", 900);
        store.upsert_lease(&occupied).await.unwrap();
        let mut conflict = original.clone();
        conflict.ip = occupied.ip;
        conflict.updated_at = 200;
        conflict.expires_at = 900;
        assert!(store.upsert_lease(&conflict).await.is_err());
        assert_eq!(
            store
                .load_lan_leases(DEFAULT_LAN_ID, 100)
                .await
                .unwrap()
                .len(),
            2,
            "a rejected write must roll back its expired-row deletion"
        );
        assert_eq!(
            store.load_lan_leases("guest", 100).await.unwrap(),
            vec![guest.clone()]
        );

        occupied.updated_at = 200;
        store.upsert_lease(&occupied).await.unwrap();
        assert_eq!(
            store.load_lan_leases(DEFAULT_LAN_ID, 100).await.unwrap(),
            vec![occupied]
        );
        assert_eq!(
            store.load_lan_leases("guest", 100).await.unwrap(),
            vec![guest.clone()]
        );
        store
            .delete_lan_lease(DEFAULT_LAN_ID, &guest.mac)
            .await
            .unwrap();
        assert_eq!(
            store.load_lan_leases("guest", 100).await.unwrap(),
            vec![guest.clone()]
        );
        store.delete_lan_lease("guest", &guest.mac).await.unwrap();
        assert!(
            store
                .load_lan_leases("guest", 100)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .load_lan_leases(DEFAULT_LAN_ID, 100)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn leases_and_selections_survive_reopen_and_expired_are_filtered() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("gateway.db");
        let store = Store::open(&path).await.unwrap();
        store
            .upsert_lease(&lease("AA:BB:CC:DD:EE:01", "10.0.0.2", 300))
            .await
            .unwrap();
        store
            .upsert_lease(&lease("aa:bb:cc:dd:ee:02", "10.0.0.3", 150))
            .await
            .unwrap();
        store.set_selection("proxy", "hk1", 100).await.unwrap();
        drop(store);
        let store = Store::open(&path).await.unwrap();
        let leases = store.load_leases(200).await.unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(
            store.get_selection("proxy").await.unwrap().as_deref(),
            Some("hk1")
        );
        assert_eq!(store.load_selections().await.unwrap()["proxy"], "hk1");
    }

    #[tokio::test]
    async fn conflicting_update_rolls_back_without_losing_previous_lease() {
        let store = Store::open(":memory:").await.unwrap();
        let original = lease("aa:bb:cc:dd:ee:01", "10.0.0.2", 300);
        store.upsert_lease(&original).await.unwrap();
        store
            .upsert_lease(&lease("aa:bb:cc:dd:ee:02", "10.0.0.3", 300))
            .await
            .unwrap();
        let conflict = lease("aa:bb:cc:dd:ee:01", "10.0.0.3", 400);
        assert!(store.upsert_lease(&conflict).await.is_err());
        let leases = store.load_leases(100).await.unwrap();
        assert_eq!(leases[0], original);
        assert_eq!(leases.len(), 2);
    }

    #[tokio::test]
    async fn expired_address_can_be_reused_and_clones_serialize_writes() {
        let store = Store::open(":memory:").await.unwrap();
        store
            .upsert_lease(&lease("aa:bb:cc:dd:ee:01", "10.0.0.2", 150))
            .await
            .unwrap();
        let mut replacement = lease("aa:bb:cc:dd:ee:02", "10.0.0.2", 400);
        replacement.updated_at = 200;
        store.clone().upsert_lease(&replacement).await.unwrap();
        assert_eq!(store.load_leases(200).await.unwrap(), vec![replacement]);
    }

    #[tokio::test]
    async fn rejects_future_or_ambiguous_schema_versions() {
        for versions in [&[3_i64][..], &[1_i64, 1][..]] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("future.db");
            let connection = Connection::open(&path).unwrap();
            connection
                .execute_batch("CREATE TABLE schema_version (version INTEGER NOT NULL)")
                .unwrap();
            for version in versions {
                connection
                    .execute("INSERT INTO schema_version VALUES (?1)", [version])
                    .unwrap();
            }
            drop(connection);
            assert!(Store::open(&path).await.is_err());
        }
    }

    #[tokio::test]
    async fn replace_selections_restores_exact_snapshot_and_removes_candidate_groups() {
        let store = Store::open(":memory:").await.unwrap();
        let original = HashMap::from([("proxy".into(), "hk1".into())]);
        store.set_selections(original.clone(), 100).await.unwrap();
        store
            .set_selections(
                HashMap::from([
                    ("proxy".into(), "jp1".into()),
                    ("candidate-only".into(), "hk1".into()),
                ]),
                101,
            )
            .await
            .unwrap();
        store
            .replace_selections(original.clone(), 102)
            .await
            .unwrap();
        assert_eq!(store.load_selections().await.unwrap(), original);
        assert!(
            store
                .get_selection("candidate-only")
                .await
                .unwrap()
                .is_none()
        );
        store.replace_selections(HashMap::new(), 103).await.unwrap();
        assert!(store.load_selections().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalid_selection_snapshot_never_erases_previous_choices() {
        let store = Store::open(":memory:").await.unwrap();
        let original = HashMap::from([("proxy".into(), "hk1".into())]);
        store.set_selections(original.clone(), 100).await.unwrap();
        for invalid in [
            HashMap::from([("".into(), "jp1".into())]),
            HashMap::from([("proxy".into(), "".into())]),
        ] {
            assert!(store.replace_selections(invalid, 101).await.is_err());
            assert_eq!(store.load_selections().await.unwrap(), original);
        }
    }

    #[tokio::test]
    async fn failed_selection_insert_rolls_back_the_delete_and_all_inserts() {
        let store = Store::open(":memory:").await.unwrap();
        let original = HashMap::from([("proxy".into(), "hk1".into())]);
        store.set_selections(original.clone(), 100).await.unwrap();
        store
            .with_connection(|connection| {
                connection.execute_batch(
                    "CREATE TRIGGER reject_bad_selection BEFORE INSERT ON group_selection
                 WHEN NEW.member = 'bad' BEGIN SELECT RAISE(ABORT, 'invalid member'); END;",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let rejected = HashMap::from([
            ("proxy".into(), "jp1".into()),
            ("candidate".into(), "bad".into()),
        ]);
        assert!(store.replace_selections(rejected, 101).await.is_err());
        assert_eq!(store.load_selections().await.unwrap(), original);
    }
}
