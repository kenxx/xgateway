//! Share bounded kernel observations across API clients and metrics scrapes.
use super::*;
use xgateway_common::{FlowEntry, FlowKey, Stats, StatsKey};

pub(super) struct Sample<T> {
    pub value: T,
    pub observed_at: String,
    generation: u32,
    captured: Instant,
}

pub(super) struct SampleCache<T>(Mutex<Option<Arc<Sample<T>>>>);
impl<T> Default for SampleCache<T> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}
impl<T> SampleCache<T> {
    pub fn get(
        &self,
        generation: u32,
        capture: impl FnOnce() -> Result<T>,
    ) -> Result<Arc<Sample<T>>> {
        // Hold this gate through capture so concurrent readers do not trigger
        // duplicate map scans. Kernel mutations never acquire this gate.
        let mut cached = self
            .0
            .lock()
            .map_err(|_| anyhow!("telemetry cache lock poisoned"))?;
        if let Some(sample) = cached.as_ref()
            && sample.generation == generation
            && sample.captured.elapsed() < Duration::from_secs(crate::traffic::SAMPLE_SECONDS)
        {
            return Ok(sample.clone());
        }
        let observed_at = chrono::Utc::now().to_rfc3339();
        let captured = Instant::now();
        let sample = Arc::new(Sample {
            value: capture()?,
            observed_at,
            generation,
            captured,
        });
        *cached = Some(sample.clone());
        Ok(sample)
    }
}

type Flows = crate::bpf::MapSample<(FlowKey, FlowEntry)>;
type RuleStats = (crate::bpf::MapSample<(StatsKey, Stats)>, Stats);

#[derive(Default)]
pub(super) struct Telemetry {
    flows: SampleCache<Flows>,
    stats: SampleCache<RuleStats>,
}
impl Telemetry {
    pub fn flows(&self, bpf: &Mutex<Bpf>, generation: u32) -> Result<Arc<Sample<Flows>>> {
        self.flows.get(generation, || {
            bpf.lock()
                .map_err(|_| anyhow!("BPF lock poisoned"))?
                .bounded_flows(10_000)
        })
    }
    pub fn stats(&self, bpf: &Mutex<Bpf>, generation: u32) -> Result<Arc<Sample<RuleStats>>> {
        self.stats.get(generation, || {
            let bpf = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
            Ok((bpf.bounded_stats(10_000)?, bpf.stats_lost()?))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shares_scans_and_refreshes_on_generation_change_or_expiry() {
        let cache = SampleCache::default();
        let first = cache.get(1, || Ok(10)).unwrap();
        let again = cache.get(1, || panic!("duplicate scan")).unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        let next = cache.get(2, || Ok(20)).unwrap();
        assert_eq!(next.value, 20);
        drop(next);
        if let Some(sample) = cache.0.lock().unwrap().as_mut() {
            Arc::get_mut(sample).unwrap().captured -= Duration::from_secs(6);
        }
        assert_eq!(cache.get(2, || Ok(30)).unwrap().value, 30);
    }
    #[test]
    fn failed_capture_does_not_publish_or_extend_stale_data() {
        let cache = SampleCache::<u32>::default();
        assert!(cache.get(1, || bail!("capture failed")).is_err());
        assert_eq!(cache.get(1, || Ok(42)).unwrap().value, 42);
        assert!(cache.get(2, || bail!("capture failed")).is_err());
        assert_eq!(cache.get(2, || Ok(43)).unwrap().value, 43);
    }

    #[test]
    fn concurrent_readers_share_one_capture() {
        let cache = Arc::new(SampleCache::default());
        let captures = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let (cache, captures, barrier) = (cache.clone(), captures.clone(), barrier.clone());
                scope.spawn(move || {
                    barrier.wait();
                    assert_eq!(
                        cache
                            .get(1, || {
                                captures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                Ok(42)
                            })
                            .unwrap()
                            .value,
                        42
                    );
                });
            }
        });
        assert_eq!(captures.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
