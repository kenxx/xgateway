//! Allocation and RSS comparison for a whole Geosite provider and a candidate.
//! Input generation is excluded from live allocation deltas; RSS includes it.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};
use xgateway::rules::{RuleSet, Rules};
struct Meter;
static LIVE: AtomicU64 = AtomicU64::new(0);
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            LIVE.fetch_add(layout.size() as u64, Relaxed);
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
            LIVE.fetch_add(size as u64, Relaxed);
        }
        next
    }
}
#[global_allocator]
static ALLOCATOR: Meter = Meter;
fn varint(output: &mut Vec<u8>, mut value: usize) {
    while value >= 128 {
        output.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    output.push(value as u8);
}
fn field(output: &mut Vec<u8>, number: u8, bytes: &[u8]) {
    output.push(number * 8 + 2);
    varint(output, bytes.len());
    output.extend_from_slice(bytes);
}
fn input(count: usize) -> Vec<u8> {
    let mut site = Vec::new();
    field(&mut site, 1, b"cn");
    for i in 0..count {
        let mut domain = vec![8, 2];
        field(&mut domain, 2, format!("site-{i}.example").as_bytes());
        if i % 4 == 0 {
            let mut attr = Vec::new();
            field(&mut attr, 1, b"ads");
            field(&mut domain, 3, &attr);
        }
        field(&mut site, 2, &domain);
    }
    let mut list = Vec::new();
    field(&mut list, 1, &site);
    list
}
fn rss() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmRSS:")
                .map(|v| v.split_whitespace().next().unwrap().parse::<u64>().unwrap() * 1024)
        })
        .unwrap()
}
fn main() {
    let count: usize = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "100000".into())
        .parse()
        .unwrap();
    let bytes = input(count);
    let before = LIVE.load(Relaxed);
    let provider = RuleSet::geosite_dat(&bytes).unwrap();
    let parsed = LIVE.load(Relaxed);
    let candidate = provider.clone();
    let cloned = LIVE.load(Relaxed);
    let rss_with_candidate = rss();
    assert_eq!(
        candidate.category("cn@ads").unwrap().len(),
        count.div_ceil(4)
    );
    drop(candidate);
    let providers = std::collections::BTreeMap::from([("geosite".into(), provider)]);
    let compile_before = LIVE.load(Relaxed);
    let compiled = Rules::compile(
        &["GEOSITE,cn,REJECT".into(), "MATCH,DIRECT".into()],
        &Default::default(),
        &providers,
    )
    .unwrap();
    let compile_after = LIVE.load(Relaxed);
    assert_eq!(
        compiled
            .domain_decision("www.site-1.example")
            .unwrap()
            .target,
        1
    );
    assert!(compiled.domain_decision("other.example").is_none());
    println!(
        "{}",
        serde_json::json!({"entries":count,"input_bytes":bytes.len(),"provider_live_bytes":parsed-before,"candidate_clone_bytes":cloned-parsed,"rss_with_candidate_bytes":rss_with_candidate,"compiled_live_bytes":compile_after-compile_before,"rss_with_compiled_bytes":rss()})
    );
}
