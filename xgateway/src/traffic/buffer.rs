//! Bounded five-second samples, committed every thirty seconds.
use super::*;
use anyhow::ensure;
use tokio::{sync::OwnedMutexGuard, time::Instant};

const MAX_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUFFER_SAMPLES: usize = 64;
const MAX_BUFFER_RESERVE: u64 = 64 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct Buffer {
    pub(super) pending: Vec<Batch>,
    pub(super) committed: Option<Arc<CommittedTraffic>>,
    bytes: usize,
    reserve: u64,
    deadline: Option<Instant>,
    maintenance_at: Option<i64>,
    snapshot: Option<Arc<Snapshot>>,
}

/// Exact proxy counters from a successfully committed sample. Keep the latest
/// receipt in the buffer so cancellation cannot lose the retirement evidence.
pub(crate) struct CommittedTraffic {
    epoch: String,
    proxy: Vec<ProxySample>,
}

impl CommittedTraffic {
    pub(super) fn capture(batch: &Batch) -> Result<Self> {
        let proxy = batch
            .readings
            .iter()
            .filter_map(|reading| {
                reading.node.as_ref().map(|node| {
                    Ok(ProxySample {
                        ip: reading.ip.parse()?,
                        node: node.clone(),
                        source: reading.source.clone(),
                        upload: reading.upload,
                        download: reading.download,
                    })
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            epoch: batch.epoch.clone(),
            proxy,
        })
    }

    pub(crate) fn acknowledge(&self, epoch: &str, meter: &ProxyMeter) {
        if self.epoch == epoch {
            meter.acknowledge(&self.proxy);
        }
    }
}

type Overlay = super::query::pending::Overlay;
type DatabaseVersion = (i64, u64);

struct CachedOverlay {
    version: DatabaseVersion,
    value: Arc<Overlay>,
}

pub(super) struct Snapshot {
    batches: Vec<Batch>,
    cached: Mutex<Option<CachedOverlay>>,
}

impl Snapshot {
    pub fn overlay(
        &self,
        connection: &rusqlite::Connection,
        version: Option<DatabaseVersion>,
    ) -> Result<Arc<Overlay>> {
        let Some(version) = version else {
            return Ok(Arc::new(super::query::pending::prepare(
                connection,
                &self.batches,
            )?));
        };
        let mut cached = self
            .cached
            .lock()
            .map_err(|_| anyhow::anyhow!("traffic overlay cache poisoned"))?;
        if let Some(cached) = cached.as_ref()
            && cached.version == version
        {
            return Ok(cached.value.clone());
        }
        let value = Arc::new(super::query::pending::prepare(connection, &self.batches)?);
        *cached = Some(CachedOverlay {
            version,
            value: value.clone(),
        });
        Ok(value)
    }
}

impl Buffer {
    pub(super) fn snapshot(&mut self) -> Arc<Snapshot> {
        self.snapshot
            .get_or_insert_with(|| {
                Arc::new(Snapshot {
                    batches: self.pending.clone(),
                    cached: Mutex::new(None),
                })
            })
            .clone()
    }
}

pub(super) fn validate(batch: &Batch) -> Result<usize> {
    ensure!(
        !batch.epoch.is_empty() && batch.at >= 0,
        "invalid traffic sample epoch/time"
    );
    ensure!(
        batch.readings.len() <= 65_536,
        "traffic sample exceeds reading capacity"
    );
    if let Some(active) = &batch.active_sources {
        ensure!(
            active.len() + 2 + usize::from(batch.destination_lost.is_some()) <= 65_538,
            "traffic source snapshot exceeds checkpoint capacity"
        );
    }
    destinations::validate(batch)?;
    for reading in &batch.readings {
        reading.ip.parse::<std::net::Ipv4Addr>()?;
        crate::store::validate_lan_id(&reading.lan)?;
        ensure!(
            reading.lan.len() <= 256
                && reading.source.len() <= 256
                && reading
                    .node
                    .as_ref()
                    .is_none_or(|n| !n.is_empty() && n.len() <= 256)
                && reading.user_id.as_ref().is_none_or(|u| u.len() <= 256),
            "invalid or oversized traffic identity"
        );
        ensure!(
            batch
                .active_sources
                .as_ref()
                .is_none_or(|active| active.contains(&reading.source)),
            "traffic reading missing from complete source snapshot"
        );
    }
    Ok(memory_bytes(batch))
}

fn memory_bytes(batch: &Batch) -> usize {
    batch.epoch.len()
        + std::mem::size_of::<Batch>()
        + batch
            .destinations
            .iter()
            .map(|r| {
                std::mem::size_of::<DestinationReading>()
                    + r.source.len()
                    + r.lan.as_ref().map_or(0, String::len)
                    + r.ip.len()
                    + r.destination_ip.len()
                    + r.domain.as_ref().map_or(0, String::len)
            })
            .sum::<usize>()
        + batch.active_sources.as_ref().map_or(0, |active| {
            active.iter().map(|s| s.len() + 64).sum::<usize>()
        })
        + batch
            .readings
            .iter()
            .map(|reading| {
                std::mem::size_of::<Reading>()
                    + reading.source.len()
                    + reading.lan.len()
                    + reading.ip.len()
                    + reading.mac.as_ref().map_or(0, String::len)
                    + reading.node.as_ref().map_or(0, String::len)
                    + reading.user_id.as_ref().map_or(0, String::len)
            })
            .sum::<usize>()
}

pub(super) fn reserve(batches: &[Batch]) -> u64 {
    // A single transaction dirties shared B-tree pages once, but reserve for
    // the entire batch rather than underestimating a burst of new identities.
    batches.iter().fold(1024 * 1024, |total, batch| {
        total
            .saturating_add(
                ((batch.readings.len() + batch.destinations.len()) as u64).saturating_mul(2048),
            )
            .saturating_add((memory_bytes(batch) as u64).saturating_mul(12))
    })
}

impl Store {
    /// Returns the latest committed counters, which may precede this sample
    /// when capacity forced an early flush. Pending counters are never receipts.
    pub(crate) async fn sample_traffic(
        &self,
        batch: Batch,
    ) -> Result<Option<Arc<CommittedTraffic>>> {
        let bytes = validate(&batch)?;
        ensure!(
            bytes <= MAX_BUFFER_BYTES,
            "traffic sample exceeds memory budget"
        );
        let reserve = reserve(std::slice::from_ref(&batch));
        let mut guard = self.traffic_buffer.clone().lock_owned().await;
        if guard.bytes + bytes > MAX_BUFFER_BYTES
            || guard.reserve.saturating_add(reserve) > MAX_BUFFER_RESERVE
            || guard.pending.len() >= MAX_BUFFER_SAMPLES
            || guard
                .pending
                .first()
                .is_some_and(|first| first.epoch != batch.epoch)
        {
            guard = self.flush_traffic_locked(guard).await?;
        }
        guard
            .deadline
            .get_or_insert_with(|| Instant::now() + std::time::Duration::from_secs(FLUSH_SECONDS));
        guard.pending.push(batch);
        guard.snapshot = None;
        guard.bytes += bytes;
        guard.reserve = guard
            .reserve
            .saturating_add(reserve.saturating_sub(1024 * 1024));
        if guard
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            guard = self.flush_traffic_locked(guard).await?;
        }
        Ok(guard.committed.clone())
    }

    pub(crate) async fn flush_traffic(&self) -> Result<()> {
        let guard = self.traffic_buffer.clone().lock_owned().await;
        self.flush_traffic_locked(guard).await?;
        Ok(())
    }

    pub(super) async fn flush_traffic_locked(
        &self,
        guard: OwnedMutexGuard<Buffer>,
    ) -> Result<OwnedMutexGuard<Buffer>> {
        let Some(last) = guard.pending.last() else {
            return Ok(guard);
        };
        let at = last.at;
        let committed = Arc::new(CommittedTraffic::capture(last)?);
        let reserve = reserve(&guard.pending);
        self.with_traffic_writer(at, reserve, move |connection| {
            let mut guard = guard;
            let maintain = guard
                .maintenance_at
                .is_none_or(|previous| at.saturating_sub(previous) >= MAINTENANCE_SECONDS);
            persistence::record_many(connection, &guard.pending, maintain)?;
            // Keep ownership through commit and clearing, even if the caller
            // cancels while spawn_blocking is completing the transaction.
            guard.pending.clear();
            guard.committed = Some(committed);
            guard.snapshot = None;
            guard.bytes = 0;
            guard.reserve = 0;
            guard.deadline = Some(Instant::now() + std::time::Duration::from_secs(FLUSH_SECONDS));
            if maintain {
                guard.maintenance_at = Some(at);
            }
            Ok(guard)
        })
        .await
    }
}

#[cfg(test)]
mod tests;
