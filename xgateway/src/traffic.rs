//! Durable client and node traffic. L3 and proxy payload are separate measures.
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

#[derive(Default)]
pub struct Batch {
    pub epoch: String,
    pub at: i64,
    pub readings: Vec<Reading>,
    /// Complete live source identities, including presently unattributed ones.
    /// None preserves checkpoints for callers that cannot prove retirement.
    pub active_sources: Option<BTreeSet<String>>,
    pub l3_lost: (u64, u64),
    pub proxy_lost: (u64, u64),
    pub attachments_complete: bool,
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
    let digest: String = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("cip_{digest}")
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
        anyhow::ensure!(
            batch.readings.len() <= 65_536,
            "traffic sample exceeds reading capacity"
        );
        let identity_bytes = batch.readings.iter().fold(0u64, |total, reading| {
            total.saturating_add(
                (reading.source.len()
                    + reading.lan.len()
                    + reading.ip.len()
                    + reading.mac.as_ref().map_or(0, String::len)
                    + reading.node.as_ref().map_or(0, String::len)
                    + reading.user_id.as_ref().map_or(0, String::len)) as u64,
            )
        });
        let reserve_bytes = (1024 * 1024u64)
            .saturating_add((batch.readings.len() as u64).saturating_mul(2048))
            .saturating_add(identity_bytes.saturating_mul(12));
        self.with_traffic_writer(batch.at, reserve_bytes, move |connection| {
            persistence::record(connection, batch)
        })
        .await
    }
    pub async fn traffic(&self, query: TrafficQuery) -> Result<Value> {
        self.with_traffic_reader(move |connection| query::read(connection, &query))
            .await
    }
    pub async fn traffic_metrics(&self, now: i64) -> Result<String> {
        self.with_traffic_reader(move |connection| query::metrics(connection, now))
            .await
    }
}

pub(crate) use persistence::prune_for_capacity;
pub(crate) use persistence::schema;
