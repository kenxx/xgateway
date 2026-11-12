//! Measures userspace payload allocation only, not recvmsg, SS or forwarding.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    hint::black_box,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};
#[path = "../../xgateway/src/proxy/transparent/buffers.rs"]
mod buffers;
use buffers::PacketBuffer;

struct CountingAllocator;
static CALLS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        CALLS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        CALLS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        CALLS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, size) }
    }
}
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn legacy(bytes: &[u8]) -> Vec<u8> {
    let mut data = vec![0; 65_535];
    data[..bytes.len()].copy_from_slice(bytes);
    data.truncate(bytes.len());
    data
}
fn measure<T: AsRef<[u8]>>(
    name: &str,
    size: usize,
    burst: usize,
    repeats: usize,
    make: impl Fn(&[u8]) -> T,
) {
    let input = vec![42; size];
    let mut queue = Vec::with_capacity(burst);
    // Warm both allocators and all queue slots; exclude setup from counters/time.
    for _ in 0..burst {
        queue.push(make(&input));
    }
    queue.clear();
    let calls = CALLS.load(Ordering::Relaxed);
    let bytes = BYTES.load(Ordering::Relaxed);
    let started = Instant::now();
    for _ in 0..repeats {
        for _ in 0..burst {
            let packet = make(black_box(&input));
            assert_eq!(black_box(packet.as_ref()), input);
            queue.push(packet);
        }
        black_box(&queue);
        queue.clear();
    }
    let nanos = started.elapsed().as_nanos();
    let calls = CALLS.load(Ordering::Relaxed) - calls;
    let bytes = BYTES.load(Ordering::Relaxed) - bytes;
    println!(
        "{{\"variant\":\"{name}\",\"payload\":{size},\"burst\":{burst},\"packets\":{},\"allocation_calls\":{calls},\"allocated_bytes\":{bytes},\"wall_ns\":{nanos}}}",
        burst * repeats
    );
}
fn main() {
    for _ in 0..5 {
        for size in [64, 1200] {
            for (burst, repeats) in [(1, 10_000), (128, 100)] {
                measure("main", size, burst, repeats, legacy);
                measure(
                    "pooled",
                    size,
                    burst,
                    repeats,
                    PacketBuffer::copy_from_slice,
                );
            }
        }
    }
}
