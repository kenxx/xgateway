//! Durable client and node traffic. L3 and proxy payload are separate measures.
pub(crate) mod buffer;
#[cfg(test)]
mod destination_tests;
mod destinations;
mod persistence;
mod query;
#[cfg(test)]
mod tests;

use crate::store::Store;
use anyhow::Result;
pub use query::TrafficQuery;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

pub const RETENTION_DAYS: i64 = 31;
pub const SAMPLE_SECONDS: u64 = 5;
pub const FLUSH_SECONDS: u64 = 30;
pub const MAINTENANCE_SECONDS: i64 = 300;
pub const RETENTION_SECONDS: i64 = RETENTION_DAYS * 86_400;
pub const MINUTE_RETENTION_HOURS: i64 = 48;
pub const MINUTE_RETENTION_SECONDS: i64 = MINUTE_RETENTION_HOURS * 3600;
const PROXY_KEY_LIMIT: usize = 16_384;

#[derive(Clone, Debug)]
pub struct Reading {
    pub source: String,
    pub lan: String,
    pub ip: String,
    pub mac: Option<String>,
    /// None is LAN L3; Some is an actual selected proxy node's payload.
    pub node: Option<String>,
    /// Capture attribution with the sample; never retroactively relabel history.
    pub user_id: Option<String>,
    pub upload: u64,
    pub download: u64,
}

#[derive(Clone, Default)]
pub struct Batch {
    pub epoch: String,
    pub at: i64,
    pub readings: Vec<Reading>,
    /// Complete live source identities, including presently unattributed ones.
    /// None preserves checkpoints for callers that cannot prove retirement.
    pub active_sources: Option<BTreeSet<String>>,
    pub l3_lost: (u64, u64),
    pub proxy_lost: (u64, u64),
    pub destinations: Vec<DestinationReading>,
    pub destination_lost: Option<(u64, u64)>,
    pub attachments_complete: bool,
}

#[derive(Clone, Debug)]
pub struct DestinationReading {
    pub source: String,
    /// None keeps a per-source checkpoint for an interface no longer configured.
    pub lan: Option<String>,
    pub ip: String,
    pub destination_ip: String,
    /// DNS candidate observed at collection time; never an asserted hostname.
    pub domain: Option<String>,
    pub upload: u64,
    pub download: u64,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Totals {
    pub upload: u128,
    pub download: u128,
    pub proxy_upload: u128,
    pub proxy_download: u128,
}
impl Totals {
    fn add(&mut self, value: Self) {
        self.upload += value.upload;
        self.download += value.download;
        self.proxy_upload += value.proxy_upload;
        self.proxy_download += value.proxy_download;
    }
    pub fn json(self) -> Value {
        json!({"upload_bytes":self.upload.to_string(),"download_bytes":self.download.to_string(),
            "total_bytes":(self.upload+self.download).to_string(),
            "proxy_upload_bytes":self.proxy_upload.to_string(),"proxy_download_bytes":self.proxy_download.to_string(),
            "proxy_total_bytes":(self.proxy_upload+self.proxy_download).to_string()})
    }
}

/// Initially an address identity, not a claim that a DHCP address uniquely
/// identifies a physical device. Future MAC/user bindings need no counter reset.
pub fn client_id(lan: &str, ip: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(lan.as_bytes());
    hash.update([0]);
    hash.update(ip.as_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = String::with_capacity(68);
    id.push_str("cip_");
    for byte in hash.finalize() {
        id.push(HEX[(byte >> 4) as usize] as char);
        id.push(HEX[(byte & 15) as usize] as char);
    }
    id
}

#[derive(Default)]
pub struct ProxyCounters {
    pub upload: AtomicU64,
    pub download: AtomicU64,
}
impl ProxyCounters {
    pub fn record(&self, bytes: usize, upload: bool) {
        let counter = if upload { &self.upload } else { &self.download };
        counter.fetch_add(bytes as u64, Ordering::Relaxed);
    }
    fn values(&self) -> (u64, u64) {
        (
            self.upload.load(Ordering::Relaxed),
            self.download.load(Ordering::Relaxed),
        )
    }
}
struct ProxyCell {
    id: u64,
    counters: Arc<ProxyCounters>,
}
#[derive(Default)]
pub struct ProxyMeter {
    cells: Mutex<BTreeMap<(IpAddr, String), ProxyCell>>,
    next: AtomicU64,
    overflow: Arc<ProxyCounters>,
}
pub struct ProxySample {
    pub ip: IpAddr,
    pub node: String,
    pub source: String,
    pub upload: u64,
    pub download: u64,
}
impl ProxyMeter {
    pub fn counter(&self, ip: IpAddr, node: &str) -> Arc<ProxyCounters> {
        let mut cells = self.cells.lock().unwrap();
        let key = (ip, node.to_owned());
        if let Some(cell) = cells.get(&key) {
            return cell.counters.clone();
        }
        if cells.len() >= PROXY_KEY_LIMIT {
            return self.overflow.clone();
        }
        let counters = Arc::new(ProxyCounters::default());
        cells.insert(
            key,
            ProxyCell {
                id: self.next.fetch_add(1, Ordering::Relaxed),
                counters: counters.clone(),
            },
        );
        counters
    }
    pub fn snapshot(&self) -> Vec<ProxySample> {
        self.cells
            .lock()
            .unwrap()
            .iter()
            .map(|((ip, node), cell)| {
                let (upload, download) = cell.counters.values();
                ProxySample {
                    ip: *ip,
                    node: node.clone(),
                    source: format!("proxy:{}", cell.id),
                    upload,
                    download,
                }
            })
            .collect()
    }
    /// Only retire unreferenced counters AFTER their snapshot was committed.
    /// A fresh incarnation gets a new source ID, so checkpoint reuse cannot
    /// lose bytes after a short session closes between consecutive polls.
    pub fn acknowledge(&self, captured: &[ProxySample]) {
        let mut cells = self.cells.lock().unwrap();
        for sample in captured {
            let key = (sample.ip, sample.node.clone());
            if cells.get(&key).is_some_and(|cell| {
                format!("proxy:{}", cell.id) == sample.source
                    && Arc::strong_count(&cell.counters) == 1
                    && cell.counters.values() == (sample.upload, sample.download)
            }) {
                cells.remove(&key);
            }
        }
    }
    pub fn lost(&self) -> (u64, u64) {
        self.overflow.values()
    }
}

impl Store {
    pub async fn record_traffic(&self, batch: Batch) -> Result<()> {
        buffer::validate(&batch)?;
        let guard = self.traffic_buffer.clone().lock_owned().await;
        let guard = self.flush_traffic_locked(guard).await?;
        let committed = Arc::new(buffer::CommittedTraffic::capture(&batch)?);
        let reserve = buffer::reserve(std::slice::from_ref(&batch));
        self.with_traffic_writer(batch.at, reserve, move |connection| {
            let mut guard = guard;
            persistence::record(connection, batch)?;
            guard.committed = Some(committed);
            Ok(())
        })
        .await
    }
    pub async fn traffic(&self, query: TrafficQuery) -> Result<Value> {
        self.with_traffic_snapshot(move |connection, pending| {
            query::read(connection, &query, pending)
        })
        .await
    }
    pub async fn traffic_metrics(&self, now: i64) -> Result<String> {
        self.with_traffic_snapshot(move |connection, pending| {
            query::metrics(connection, now, pending)
        })
        .await
    }
    async fn with_traffic_snapshot<T, F>(&self, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&rusqlite::Connection, &query::pending::Overlay) -> Result<T> + Send + 'static,
    {
        // File-backed reads wait for the reader connection BEFORE acquiring the
        // buffer gate. Queued reports must not block sampling or WAL commits.
        // In-memory fixtures share the writer, so retain the writer lock order.
        let prelocked = if self.traffic_reader_is_shared() {
            Some(self.traffic_buffer.clone().lock_owned().await)
        } else {
            None
        };
        let buffer = self.traffic_buffer.clone();
        let store = self.clone();
        self.with_traffic_reader(move |connection| {
            let mut guard = prelocked.unwrap_or_else(|| buffer.blocking_lock_owned());
            // Read versions BEFORE pinning a WAL snapshot. A concurrent commit
            // may force a cache miss, but can never label an old plan as new.
            let database_version: i64 =
                connection.pragma_query_value(None, "data_version", |row| row.get(0))?;
            let version = (database_version, store.traffic_write_revision());
            let tx = connection.transaction()?;
            // Pin the WAL snapshot before releasing the buffer gate. A later
            // flush can then proceed without being counted twice in this read.
            tx.query_row("SELECT COUNT(*) FROM traffic_health", [], |row| {
                row.get::<_, i64>(0)
            })?;
            let pinned_version: i64 =
                tx.pragma_query_value(None, "data_version", |row| row.get(0))?;
            let pinned_version = (pinned_version, store.traffic_write_revision());
            // A writer racing snapshot acquisition makes this plan one-shot.
            let version = (version == pinned_version).then_some(version);
            let snapshot = guard.snapshot();
            drop(guard);
            let overlay = snapshot.overlay(&tx, version)?;
            action(&tx, &overlay)
        })
        .await
    }
}

pub(crate) use persistence::prune_for_capacity;
pub(crate) use persistence::schema;
