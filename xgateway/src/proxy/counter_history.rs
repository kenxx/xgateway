//! Keep live counter owners and a bounded tail of unreferenced detail.
//! Lifetime totals belong to the caller, and are never evicted here.
use std::{collections::BTreeMap, sync::Arc};

pub(super) const IDLE_COUNTER_LIMIT: usize = 4096;

pub(super) struct CounterHistory<K, V> {
    pub entries: BTreeMap<K, Arc<V>>,
    pub evicted: u64,
    insertions: usize,
}
impl<K, V> Default for CounterHistory<K, V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            evicted: 0,
            insertions: 0,
        }
    }
}
impl<K: Ord, V: Default> CounterHistory<K, V> {
    pub fn counter(&mut self, key: K) -> Arc<V> {
        // Amortize scans; at most 255 additional idle identities accumulate
        // between sweeps. Referenced entries are bounded by session ownership.
        self.insertions += 1;
        if self.insertions >= 256 {
            self.compact();
            self.insertions = 0;
        }
        self.entries.entry(key).or_default().clone()
    }
}
impl<K: Ord, V> CounterHistory<K, V> {
    pub fn compact(&mut self) {
        let mut discard = self
            .entries
            .values()
            .filter(|v| Arc::strong_count(v) == 1)
            .count()
            .saturating_sub(IDLE_COUNTER_LIMIT);
        self.entries.retain(|_, value| {
            if discard != 0 && Arc::strong_count(value) == 1 {
                discard -= 1;
                self.evicted = self.evicted.saturating_add(1);
                false
            } else {
                true
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retired_details_are_bounded_without_evicting_live_owners() {
        let mut history = CounterHistory::<u32, u64>::default();
        let live = history.counter(0);
        // Cover multiple amortized sweeps and a final partial interval.
        let inserted = IDLE_COUNTER_LIMIT + 2 * 256 + 1;
        for key in 1..=inserted {
            history.counter(key as u32);
        }
        history.compact();
        assert_eq!(history.entries.len(), IDLE_COUNTER_LIMIT + 1);
        assert!(Arc::ptr_eq(&history.entries[&0], &live));
        assert_eq!(history.evicted as usize, inserted - IDLE_COUNTER_LIMIT);
        drop(live);
        history.compact();
        assert_eq!(history.entries.len(), IDLE_COUNTER_LIMIT);
    }
}
