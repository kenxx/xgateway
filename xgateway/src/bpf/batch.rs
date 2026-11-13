//! Kernel bucket cursors survive key deletion and resume bounded maintenance.
use anyhow::{Context, Result};
use aya::maps::MapData;
use std::os::fd::{AsFd, AsRawFd};
use xgateway_common::FlowKey;

/// Hash batch cursors are bucket positions, not the last key. Concurrent LRU
/// eviction cannot restart a scan at its first key and stall the control plane.
#[derive(Default)]
pub(super) struct BatchCursor<V, K = FlowKey> {
    cursor: u64,
    started: bool,
    done: bool,
    rows: std::collections::VecDeque<(K, V)>,
}
impl<V: aya::Pod + Default, K: aya::Pod + Default> BatchCursor<V, K> {
    pub fn complete(&self) -> bool {
        self.done && self.rows.is_empty()
    }

    /// One bounded step of a sweep; unlike periodic maintenance, a caller
    /// observing completion must not silently start a second sweep.
    pub fn read(&mut self, map: &MapData, budget: usize) -> Result<Vec<(K, V)>> {
        std::iter::from_fn(|| self.next(map)).take(budget).collect()
    }

    fn next(&mut self, map: &MapData) -> Option<Result<(K, V)>> {
        if let Some(row) = self.rows.pop_front() {
            return Some(Ok(row));
        }
        if self.done {
            return None;
        }
        #[repr(C)]
        struct Batch {
            in_batch: u64,
            out_batch: u64,
            keys: u64,
            values: u64,
            count: u32,
            map_fd: u32,
            elem_flags: u64,
            flags: u64,
        }
        let mut keys = vec![K::default(); 256];
        let mut values = vec![V::default(); 256];
        loop {
            let mut output = 0u64;
            let mut attr = Batch {
                in_batch: if self.started {
                    (&self.cursor as *const u64) as u64
                } else {
                    0
                },
                out_batch: (&mut output as *mut u64) as u64,
                keys: keys.as_mut_ptr() as u64,
                values: values.as_mut_ptr() as u64,
                count: keys.len() as u32,
                map_fd: map.fd().as_fd().as_raw_fd() as u32,
                elem_flags: 0,
                flags: 0,
            };
            let result = unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    24u32,
                    &mut attr as *mut Batch,
                    std::mem::size_of::<Batch>(),
                )
            };
            let error = std::io::Error::last_os_error();
            if result != 0 && error.raw_os_error() == Some(libc::ENOSPC) && keys.len() < 262_144 {
                // A bucket must fit in one batch; grow for a pathological collision.
                keys.resize(keys.len() * 2, K::default());
                values.resize(keys.len(), V::default());
                continue;
            }
            if result != 0 && error.raw_os_error() != Some(libc::ENOENT) {
                self.done = true;
                return Some(Err(error).context("bounded hash batch lookup"));
            }
            self.done = result != 0;
            self.cursor = output;
            self.started = true;
            let count = (attr.count as usize).min(keys.len());
            for index in 0..count {
                self.rows.push_back((keys[index], values[index]));
            }
            if let Some(row) = self.rows.pop_front() {
                return Some(Ok(row));
            }
            // A successful empty batch without progress would otherwise loop.
            self.done = true;
            return None;
        }
    }
}

pub(super) struct MapBatches<'a, V> {
    map: &'a MapData,
    cursor: BatchCursor<V>,
}
impl<'a, V: aya::Pod + Default> MapBatches<'a, V> {
    pub fn new(map: &'a MapData) -> Self {
        Self {
            map,
            cursor: BatchCursor::default(),
        }
    }
}
impl<V: aya::Pod + Default> Iterator for MapBatches<'_, V> {
    type Item = Result<(FlowKey, V)>;
    fn next(&mut self) -> Option<Self::Item> {
        self.cursor.next(self.map)
    }
}

pub(super) fn scan_budget<V: aya::Pod + Default, K: aya::Pod + Default>(
    map: &MapData,
    cursor: &mut BatchCursor<V, K>,
    budget: usize,
) -> Result<Vec<(K, V)>> {
    if cursor.complete() {
        *cursor = BatchCursor::default();
    }
    cursor.read(map, budget)
}

/// Independent bucket scans accumulate generation identities, not full rows.
/// A configuration switch restarts the round; partial rounds never prove absence.
#[derive(Default)]
pub(super) struct GenerationScan {
    generation: Option<u32>,
    flow: BatchCursor<xgateway_common::FlowEntry>,
    sessions: BatchCursor<xgateway_common::FlowEntry>,
    flow_done: bool,
    session_done: bool,
    seen: std::collections::BTreeSet<u32>,
    unknown: bool,
}
impl GenerationScan {
    pub(super) fn progress(
        &mut self,
        generation: u32,
        flow: &MapData,
        sessions: &MapData,
    ) -> Result<(std::collections::BTreeSet<u32>, bool)> {
        if self.generation != Some(generation) || (self.flow_done && self.session_done) {
            *self = Self {
                generation: Some(generation),
                ..Self::default()
            };
        }
        let start = std::time::Instant::now();
        for (cursor, map, done) in [
            (&mut self.flow, flow, &mut self.flow_done),
            (&mut self.sessions, sessions, &mut self.session_done),
        ] {
            if *done {
                continue;
            }
            for _ in 0..2048 {
                if start.elapsed() > std::time::Duration::from_millis(20) {
                    break;
                }
                match cursor.next(map) {
                    Some(Ok((_, entry))) if entry.cookie != 0 => {
                        self.unknown |= entry.generation == 0;
                        self.seen.insert(entry.generation);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => {
                        self.generation = None;
                        return Err(error);
                    }
                    None => {
                        *done = true;
                        break;
                    }
                }
            }
        }
        Ok((
            self.seen.clone(),
            self.flow_done && self.session_done && !self.unknown,
        ))
    }
}
