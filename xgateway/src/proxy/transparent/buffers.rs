//! Owned UDP payloads return their capacity when sent, dropped or cancelled.
use std::{
    ops::Deref,
    sync::{Arc, LazyLock, Mutex},
};

const SIZES: [usize; 4] = [256, 2048, 16_384, 65_535];
const MAX_RETAINED_BYTES: usize = 2 * 1024 * 1024;
const MAX_PER_CLASS: usize = 128;
static EXTRA_QUEUE: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(2 * 1024 * 1024)));
static POOL: LazyLock<Mutex<Pool>> = LazyLock::new(Mutex::default);

#[derive(Default)]
struct Pool {
    free: [Vec<Vec<u8>>; 4],
    bytes: usize,
}
impl Pool {
    fn take(&mut self, class: usize) -> Option<Vec<u8>> {
        let packet = self.free[class].pop()?;
        self.bytes -= packet.capacity();
        Some(packet)
    }
    fn put(&mut self, mut packet: Vec<u8>) {
        let Some(class) = SIZES.iter().position(|&size| packet.capacity() == size) else {
            return;
        };
        if self.free[class].len() >= MAX_PER_CLASS
            || self.bytes + packet.capacity() > MAX_RETAINED_BYTES
        {
            return;
        }
        packet.clear();
        self.bytes += packet.capacity();
        self.free[class].push(packet);
    }
}

#[derive(Debug)]
pub struct PacketBuffer {
    data: Vec<u8>,
    extra_queue: Option<tokio::sync::OwnedSemaphorePermit>,
}
impl PacketBuffer {
    /// Only queue entries beyond the original 128-packet allowance consume
    /// this process-wide byte budget. Capacity includes retained allocation.
    pub(crate) fn reserve_extra_queue(&mut self) -> bool {
        self.reserve_queue_from(EXTRA_QUEUE.clone())
    }
    fn reserve_queue_from(&mut self, budget: Arc<tokio::sync::Semaphore>) -> bool {
        let Ok(bytes) = u32::try_from(self.data.capacity().saturating_add(64)) else {
            return false;
        };
        self.extra_queue = budget.try_acquire_many_owned(bytes).ok();
        self.extra_queue.is_some()
    }
    pub fn copy_from_slice(bytes: &[u8]) -> Self {
        let class = SIZES.iter().position(|&size| bytes.len() <= size);
        let mut data = class
            .and_then(|class| POOL.lock().unwrap().take(class))
            .unwrap_or_else(|| Vec::with_capacity(class.map_or(bytes.len(), |i| SIZES[i])));
        data.extend_from_slice(bytes);
        Self {
            data,
            extra_queue: None,
        }
    }
}
impl Deref for PacketBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.data
    }
}
impl AsRef<[u8]> for PacketBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}
impl From<Vec<u8>> for PacketBuffer {
    fn from(data: Vec<u8>) -> Self {
        Self {
            data,
            extra_queue: None,
        }
    }
}
impl Drop for PacketBuffer {
    fn drop(&mut self) {
        POOL.lock().unwrap().put(std::mem::take(&mut self.data));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_queue_capacity_is_bounded_and_returns_on_cancellation() {
        let budget = Arc::new(tokio::sync::Semaphore::new(1024));
        let mut packets: Vec<_> = (0..3)
            .map(|_| PacketBuffer::copy_from_slice(&[0; 64]))
            .collect();
        for packet in &mut packets {
            assert!(packet.reserve_queue_from(budget.clone()));
        }
        assert_eq!(budget.available_permits(), 64);
        let mut excess = PacketBuffer::copy_from_slice(&[0; 64]);
        assert!(!excess.reserve_queue_from(budget.clone()));
        drop(packets);
        assert_eq!(budget.available_permits(), 1024);
        assert!(excess.reserve_queue_from(budget.clone()));
        drop(excess);
        assert_eq!(budget.available_permits(), 1024);
        // Exercise the production pool too in the standalone kernel fixture.
        assert!(PacketBuffer::copy_from_slice(&[0; 64]).reserve_extra_queue());
    }

    #[test]
    fn payload_capacity_and_reuse_preserve_empty_small_and_large_datagrams() {
        for length in [0, 64, 256, 1200, 2048, 2049, 16_384, 16_385, 65_507] {
            let bytes: Vec<_> = (0..length).map(|i| i as u8).collect();
            let packet = PacketBuffer::copy_from_slice(&bytes);
            assert_eq!(packet.as_ref(), bytes);
            assert_eq!(
                packet.data.capacity(),
                SIZES.into_iter().find(|&s| length <= s).unwrap()
            );
        }
        let mut pool = Pool::default();
        let allocation = Vec::with_capacity(SIZES[1]);
        let pointer = allocation.as_ptr();
        pool.put(allocation);
        let reused = pool.take(1).unwrap();
        assert_eq!(reused.as_ptr(), pointer);
        assert_eq!(pool.bytes, 0);
    }

    #[test]
    fn idle_pool_is_bounded_by_bytes_and_class_and_rejects_foreign_capacity() {
        let mut pool = Pool::default();
        pool.put(Vec::with_capacity(999));
        assert_eq!(pool.bytes, 0);
        for &size in &SIZES {
            for _ in 0..256 {
                pool.put(Vec::with_capacity(size));
            }
        }
        assert!(pool.bytes <= MAX_RETAINED_BYTES);
        assert!(pool.free.iter().all(|class| class.len() <= MAX_PER_CLASS));
        assert_eq!(
            pool.bytes,
            pool.free.iter().flatten().map(Vec::capacity).sum::<usize>()
        );
    }

    #[tokio::test]
    async fn queued_payloads_return_capacity_when_receiver_is_cancelled() {
        let (sender, receiver) = tokio::sync::mpsc::channel(128);
        for _ in 0..128 {
            sender
                .try_send(PacketBuffer::copy_from_slice(&[42; 64]))
                .unwrap();
        }
        assert!(
            sender
                .try_send(PacketBuffer::copy_from_slice(&[7; 64]))
                .is_err()
        );
        drop(receiver);
        assert!(sender.is_closed());
        // Drop drains queued owners; a subsequent payload must have no stale bytes.
        assert_eq!(PacketBuffer::copy_from_slice(b"next").as_ref(), b"next");
        assert!(POOL.lock().unwrap().bytes <= MAX_RETAINED_BYTES);
    }
}
