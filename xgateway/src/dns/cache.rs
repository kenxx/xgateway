//! Indexed eviction for the answer cache and reverse DNS metadata. Expiration
//! and capacity eviction never scan the table on a query's critical path.
use std::{
    collections::{BTreeSet, HashMap},
    hash::Hash,
    ops::Deref,
    time::Instant,
};

pub(super) trait TimedEntry {
    fn expires_at(&self) -> Instant;
    fn eviction_at(&self) -> Instant;
}

pub(super) struct TimedCache<K, V> {
    entries: HashMap<K, V>,
    expires: BTreeSet<(Instant, K)>,
    eviction: BTreeSet<(Instant, K)>,
}

impl<K, V> Default for TimedCache<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            expires: BTreeSet::new(),
            eviction: BTreeSet::new(),
        }
    }
}

impl<K, V> Deref for TimedCache<K, V> {
    type Target = HashMap<K, V>;
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl<K: Clone + Eq + Hash + Ord, V: TimedEntry> TimedCache<K, V> {
    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        let value = self.entries.remove(key)?;
        self.expires.remove(&(value.expires_at(), key.clone()));
        self.eviction.remove(&(value.eviction_at(), key.clone()));
        Some(value)
    }

    pub(super) fn insert(&mut self, key: K, value: V) {
        self.remove(&key);
        self.expires.insert((value.expires_at(), key.clone()));
        self.eviction.insert((value.eviction_at(), key.clone()));
        self.entries.insert(key, value);
    }

    pub(super) fn insert_bounded(&mut self, key: K, value: V, limit: usize, now: Instant) {
        if limit == 0 {
            return;
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= limit {
            // A full table only needs one vacancy. Prefer an expired entry,
            // then preserve this cache's configured eviction ordering.
            let expired = self.expires.first().filter(|(at, _)| *at <= now);
            if let Some((_, oldest)) = expired.or_else(|| self.eviction.first()) {
                let oldest = oldest.clone();
                self.remove(&oldest);
            }
        }
        self.insert(key, value);
    }

    pub(super) fn expire(&mut self, now: Instant, limit: usize) -> usize {
        let mut removed = 0;
        while removed < limit {
            let Some((_, key)) = self.expires.first().filter(|(at, _)| *at <= now) else {
                break;
            };
            let key = key.clone();
            self.remove(&key);
            removed += 1;
        }
        removed
    }

    /// Administrative filtering may scan all entries, but always keeps both
    /// indexes in sync. Business queries never use this operation.
    pub(super) fn retain(&mut self, mut keep: impl FnMut(&K, &V) -> bool) {
        let removed: Vec<_> = self
            .entries
            .iter()
            .filter(|(key, value)| !keep(key, value))
            .map(|(key, _)| key.clone())
            .collect();
        for key in removed {
            self.remove(&key);
        }
    }

    #[cfg(test)]
    pub(super) fn update_all(&mut self, mut update: impl FnMut(&mut V)) {
        let keys: Vec<_> = self.entries.keys().cloned().collect();
        for key in keys {
            let mut value = self.remove(&key).unwrap();
            update(&mut value);
            self.insert(key, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct Entry {
        inserted: Instant,
        deadline: Instant,
    }
    impl TimedEntry for Entry {
        fn expires_at(&self) -> Instant {
            self.deadline
        }
        fn eviction_at(&self) -> Instant {
            self.inserted
        }
    }

    #[test]
    fn full_cache_prefers_expired_entries_and_replacement_keeps_indexes_bounded() {
        let now = Instant::now();
        let mut cache = TimedCache::default();
        cache.insert(
            1,
            Entry {
                inserted: now,
                deadline: now + Duration::from_secs(60),
            },
        );
        cache.insert(
            2,
            Entry {
                inserted: now + Duration::from_secs(1),
                deadline: now + Duration::from_secs(2),
            },
        );
        cache.insert_bounded(
            3,
            Entry {
                inserted: now + Duration::from_secs(3),
                deadline: now + Duration::from_secs(60),
            },
            2,
            now + Duration::from_secs(3),
        );
        assert!(cache.contains_key(&1));
        assert!(!cache.contains_key(&2));
        // Vary deadlines so every replacement exercises index removal.
        for offset in 0..32 {
            cache.insert_bounded(
                3,
                Entry {
                    inserted: now + Duration::from_secs(3),
                    deadline: now + Duration::from_secs(70 + offset),
                },
                2,
                now,
            );
            assert_eq!(
                (cache.len(), cache.expires.len(), cache.eviction.len()),
                (2, 2, 2)
            );
        }
        cache.insert_bounded(
            4,
            Entry {
                inserted: now + Duration::from_secs(4),
                deadline: now + Duration::from_secs(60),
            },
            2,
            now,
        );
        assert!(!cache.contains_key(&1));
        cache.retain(|key, _| *key == 4);
        assert_eq!(
            (cache.len(), cache.expires.len(), cache.eviction.len()),
            (1, 1, 1)
        );
        assert_eq!(cache.expire(now + Duration::from_secs(100), 32), 1);
        assert!(cache.expires.is_empty() && cache.eviction.is_empty());
    }

    #[test]
    fn expiry_work_is_bounded_even_after_a_large_deadline_burst() {
        let now = Instant::now();
        let mut cache = TimedCache::default();
        for key in 0..1024 {
            cache.insert(
                key,
                Entry {
                    inserted: now,
                    deadline: now,
                },
            );
        }
        assert_eq!(cache.expire(now, 32), 32);
        assert_eq!(cache.len(), 992);
        // One new key at capacity removes only the vacancy it needs.
        cache.insert_bounded(
            1024,
            Entry {
                inserted: now,
                deadline: now + Duration::from_secs(1),
            },
            992,
            now,
        );
        assert_eq!(
            (cache.len(), cache.expires.len(), cache.eviction.len()),
            (992, 992, 992)
        );
    }

    #[test]
    fn full_cache_insertion_does_not_inspect_every_entry() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        struct Tracked(Entry, Arc<AtomicUsize>);
        impl TimedEntry for Tracked {
            fn expires_at(&self) -> Instant {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0.deadline
            }
            fn eviction_at(&self) -> Instant {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0.inserted
            }
        }
        let now = Instant::now();
        let inspected = Arc::new(AtomicUsize::new(0));
        let mut cache = TimedCache::default();
        for key in 0..4096 {
            cache.insert(
                key,
                Tracked(
                    Entry {
                        inserted: now,
                        deadline: now + Duration::from_secs(60),
                    },
                    inspected.clone(),
                ),
            );
        }
        inspected.store(0, Ordering::Relaxed);
        cache.insert_bounded(
            4096,
            Tracked(
                Entry {
                    inserted: now,
                    deadline: now + Duration::from_secs(60),
                },
                inspected.clone(),
            ),
            4096,
            now,
        );
        assert_eq!(cache.len(), 4096);
        assert!(
            inspected.load(Ordering::Relaxed) <= 8,
            "capacity eviction scanned cached values"
        );
    }
}
