//! A bounded, deduplicated sample of a changing kernel map.
use anyhow::Result;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct MapSample<T> {
    pub items: Vec<T>,
    pub complete: bool,
    pub scanned: usize,
}
pub(super) fn bounded_sample<K: Eq + std::hash::Hash + Copy, V, E: Into<anyhow::Error>>(
    mut entries: impl Iterator<Item = std::result::Result<(K, V), E>>,
    limit: usize,
    retain: impl Fn(&(K, V)) -> bool,
) -> Result<MapSample<(K, V)>> {
    let limit = limit.min(10_000);
    let started = Instant::now();
    let mut items = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut scanned = 0;
    loop {
        if items.len() >= limit
            || scanned >= 50_000
            || started.elapsed() >= Duration::from_millis(100)
        {
            return Ok(MapSample {
                items,
                complete: false,
                scanned,
            });
        }
        match entries.next() {
            Some(Ok(item)) => {
                scanned += 1;
                if retain(&item) && seen.insert(item.0) {
                    items.push(item);
                }
            }
            Some(Err(error)) => {
                let error = error.into();
                if error
                    .downcast_ref::<aya::maps::MapError>()
                    .is_some_and(|error| matches!(error, aya::maps::MapError::KeyNotFound))
                {
                    scanned += 1;
                } else {
                    return Err(error);
                }
            }
            None => {
                return Ok(MapSample {
                    items,
                    complete: true,
                    scanned,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
