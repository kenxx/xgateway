//! Reproducible structure-only measurement. Inputs remain alive, as provider
//! snapshots do. Allocation counts exclude input generation; RSS includes it.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    hint::black_box,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};
use xgateway::rules::{Decision, Matcher, compile::IpMatcher, domain::DomainMatcher};
struct Meter;
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);
static CALLS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
fn allocated(size: usize) {
    CALLS.fetch_add(1, Relaxed);
    BYTES.fetch_add(size as u64, Relaxed);
    let live = LIVE.fetch_add(size as u64, Relaxed) + size as u64;
    PEAK.fetch_max(live, Relaxed);
}
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            allocated(layout.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            allocated(layout.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as u64, Relaxed);
        unsafe { System.dealloc(p, layout) }
    }
    unsafe fn realloc(&self, p: *mut u8, old: Layout, size: usize) -> *mut u8 {
        let next = unsafe { System.realloc(p, old, size) };
        if !next.is_null() {
            LIVE.fetch_sub(old.size() as u64, Relaxed);
            allocated(size);
        }
        next
    }
}
#[global_allocator]
static ALLOCATOR: Meter = Meter;
fn status_bytes(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix(field)
                .map(|n| n.split_whitespace().next().unwrap().parse::<u64>().unwrap() * 1024)
        })
        .unwrap()
}
fn measure<T>(kind: &str, count: usize, compile: impl Fn() -> T, query: impl Fn(&T)) {
    let live = LIVE.load(Relaxed);
    let calls = CALLS.load(Relaxed);
    let bytes = BYTES.load(Relaxed);
    PEAK.store(live, Relaxed);
    let started = Instant::now();
    let old = compile();
    let build_ns = started.elapsed().as_nanos();
    let retained = LIVE.load(Relaxed) - live;
    let allocated = BYTES.load(Relaxed) - bytes;
    let allocations = CALLS.load(Relaxed) - calls;
    let build_peak = PEAK.load(Relaxed) - live;
    let resident = status_bytes("VmRSS:");
    let started = Instant::now();
    query(&old);
    let lookup_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    let new = compile();
    let reload_ns = started.elapsed().as_nanos();
    let reload_peak = PEAK.load(Relaxed) - live;
    let reload_rss = status_bytes("VmRSS:");
    let vm_hwm = status_bytes("VmHWM:");
    drop(old); // Existing connections may retain this entire snapshot in practice.
    let after_retire = LIVE.load(Relaxed) - live;
    black_box(&new);
    println!(
        "{{\"kind\":\"{kind}\",\"count\":{count},\"build_ns\":{build_ns},\"retained_bytes\":{retained},\"allocation_calls\":{allocations},\"allocated_bytes\":{allocated},\"build_peak_bytes\":{build_peak},\"rss_bytes\":{resident},\"lookup_ns\":{lookup_ns},\"queries\":100000,\"reload_ns\":{reload_ns},\"reload_peak_bytes\":{reload_peak},\"reload_rss_bytes\":{reload_rss},\"vm_hwm_bytes\":{vm_hwm},\"after_retire_bytes\":{after_retire}}}"
    );
}
fn main() {
    let count = std::env::args().nth(1).unwrap().parse::<usize>().unwrap();
    let kind = std::env::args().nth(2).unwrap();
    let decision = Decision {
        target: 2,
        rule_id: 0,
    }; // Provider expansion shares rule ID.
    if kind == "domain" {
        let inputs = (0..count)
            .map(|n| Matcher::DomainSuffix(format!("r{n}.group{}.example.com", n % 128)))
            .collect::<Vec<_>>();
        let queries = (0..1000)
            .map(|n| format!("www.r{}.group{}.example.com", n % count, n % 128))
            .collect::<Vec<_>>();
        measure(
            &kind,
            count,
            || DomainMatcher::compile(inputs.iter().map(|m| (m, decision))).unwrap(),
            |matcher| {
                for n in 0..100000 {
                    assert_eq!(
                        black_box(matcher).decide(black_box(&queries[n % 1000])),
                        Some(decision)
                    );
                }
            },
        );
    } else {
        let inputs = (0..count)
            .map(|n| {
                (
                    ipnet::Ipv4Net::new(
                        std::net::Ipv4Addr::from((n as u32).wrapping_mul(65537)),
                        32,
                    )
                    .unwrap(),
                    decision,
                )
            })
            .collect::<Vec<_>>();
        measure(
            "ip",
            count,
            || IpMatcher::compile(inputs.iter().copied()),
            |matcher| {
                for n in 0..100000 {
                    assert_eq!(
                        black_box(matcher).decide(black_box(inputs[n % count].0.network())),
                        Some(decision)
                    );
                }
            },
        );
    }
}
