//! Paired production-path benchmark installed only in disposable source trees.
//! No implementation is copied: only deterministic protobuf/config inputs and
//! an allocator meter live here. Network/BPF/database publication are excluded.
use anyhow::{Result, bail};
use prost::Message;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    hint::black_box,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use xgateway::{
    api::candidates::{self, Fetch, FileInput, Source},
    config::{Config, GroupConfig, GroupKind, LbStrategy, NodeConfig, ProviderConfig},
    group::GroupManager,
    providers::{DownloadFuture, ProviderDownloader, parse_provider},
    rules::{Matcher, Rules},
};

#[cfg(engineering_allocation_counts)]
use std::alloc::{GlobalAlloc, Layout, System};
#[cfg(engineering_allocation_counts)]
struct Meter;
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);
static CALLS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
#[cfg(engineering_allocation_counts)]
fn allocated(size: usize) {
    CALLS.fetch_add(1, Relaxed);
    BYTES.fetch_add(size as u64, Relaxed);
    let live = LIVE.fetch_add(size as u64, Relaxed) + size as u64;
    PEAK.fetch_max(live, Relaxed);
}
#[cfg(engineering_allocation_counts)]
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            allocated(layout.size());
        }
        pointer
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            allocated(layout.size());
        }
        pointer
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as u64, Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, old: Layout, size: usize) -> *mut u8 {
        let next = unsafe { System.realloc(pointer, old, size) };
        if !next.is_null() {
            LIVE.fetch_sub(old.size() as u64, Relaxed);
            allocated(size);
        }
        next
    }
}
#[cfg(engineering_allocation_counts)]
#[global_allocator]
static ALLOCATOR: Meter = Meter;

fn cpu_ns() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) }, 0);
    ((usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) as u64 * 1_000_000
        + (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) as u64)
        * 1000
}
fn status_bytes(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix(field).map(|tail| {
                tail.split_whitespace()
                    .next()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    * 1024
            })
        })
        .unwrap()
}
fn measure<T>(action: impl FnOnce() -> T) -> (T, Value) {
    let live = LIVE.load(Relaxed);
    let calls = CALLS.load(Relaxed);
    let bytes = BYTES.load(Relaxed);
    PEAK.store(live, Relaxed);
    let cpu_before = cpu_ns();
    let started = Instant::now();
    let output = action();
    let wall_ns = started.elapsed().as_nanos();
    let cpu_ns = cpu_ns() - cpu_before;
    let retained_bytes = LIVE.load(Relaxed) as i128 - live as i128;
    let peak_live_bytes = PEAK.load(Relaxed);
    let allocation_calls = CALLS.load(Relaxed) - calls;
    let allocated_bytes = BYTES.load(Relaxed) - bytes;
    let rss_bytes = status_bytes("VmRSS:");
    let vm_hwm_bytes = status_bytes("VmHWM:");
    (
        output,
        json!({"wall_ns":wall_ns,"cpu_ns":cpu_ns,"retained_bytes":cfg!(engineering_allocation_counts).then_some(retained_bytes),
        "allocation_calls":cfg!(engineering_allocation_counts).then_some(allocation_calls),"allocated_bytes":cfg!(engineering_allocation_counts).then_some(allocated_bytes),
        "peak_extra_bytes":cfg!(engineering_allocation_counts).then_some(peak_live_bytes.saturating_sub(live)),"peak_live_bytes":cfg!(engineering_allocation_counts).then_some(peak_live_bytes),
        "rss_bytes":rss_bytes,"vm_hwm_bytes":vm_hwm_bytes}),
    )
}

// Minimal fixture encoder using the pinned v2fly common.proto field numbers.
// Decoding/validation is always the production parse_provider implementation.
#[derive(Clone, PartialEq, Message)]
struct GeoSiteList {
    #[prost(message, repeated, tag = "1")]
    entry: Vec<GeoSite>,
}
#[derive(Clone, PartialEq, Message)]
struct GeoSite {
    #[prost(string, tag = "1")]
    country_code: String,
    #[prost(message, repeated, tag = "2")]
    domain: Vec<Domain>,
}
#[derive(Clone, PartialEq, Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attribute: Vec<Attribute>,
}
#[derive(Clone, PartialEq, Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(bool, tag = "2")]
    value: bool,
}
fn geosite_bytes(count: usize) -> Vec<u8> {
    let domain = (0..count)
        .map(|index| {
            let mut attribute = Vec::new();
            if index % 2 == 0 {
                attribute.push(Attribute {
                    key: "ads".into(),
                    value: false,
                });
            }
            if index % 3 == 0 {
                attribute.push(Attribute {
                    key: "mobile".into(),
                    value: true,
                });
            }
            Domain {
                kind: 2,
                value: format!("r{index}.g{}.example.com", index % 64),
                attribute,
            }
        })
        .collect();
    GeoSiteList {
        entry: vec![GeoSite {
            country_code: "bench".into(),
            domain,
        }],
    }
    .encode_to_vec()
}
fn provider(kind: &str, url: &str) -> ProviderConfig {
    ProviderConfig {
        provider_type: kind.into(),
        behavior: (kind == "clash").then(|| "domain".into()),
        path: None,
        url: Some(url.into()),
        interval: Duration::from_secs(3600),
        via: "DIRECT".into(),
    }
}
const CONFIG: &str = r#"lan:
  interface: bench0
  address: 10.88.0.1/24
wan:
  interface: bench1
storage:
  path: /unused-engineering-bench.db
dhcp:
  range: [10.88.0.100, 10.88.0.200]
  lease: 12h
dns:
  listen-port: 53
  grace: 60s
  upstreams:
    - name: direct
      servers: [1.1.1.1]
      via: DIRECT
  default-upstream: direct
rule-providers:
  large:
    type: geosite-dat
    url: https://fixture.invalid/large
    interval: 1h
    via: DIRECT
  small:
    type: clash
    behavior: domain
    url: https://fixture.invalid/small
    interval: 1h
    via: DIRECT
rules:
  - RULE-SET,small,DIRECT
  - GEOSITE,bench@ads@mobile,DIRECT
  - GEOSITE,bench,REJECT
  - MATCH,DIRECT
"#;
fn input_config() -> Config {
    Config::parse(CONFIG).unwrap()
}

fn root_input() -> FileInput {
    FileInput {
        path: PathBuf::from("/unused-engineering-bench.yaml"),
        bytes: Arc::new(CONFIG.as_bytes().to_vec()),
        sha256: candidates::sha256(CONFIG.as_bytes()),
    }
}
struct Download {
    large: Arc<Vec<u8>>,
    small: &'static [u8],
    allow_large: bool,
    calls: AtomicUsize,
}
impl ProviderDownloader for Download {
    fn download<'a>(&'a self, url: &'a str, via: &'a str) -> DownloadFuture<'a> {
        Box::pin(async move {
            assert_eq!(via, "DIRECT");
            self.calls.fetch_add(1, Relaxed);
            match url {
                "https://fixture.invalid/large" if self.allow_large => {
                    Ok(self.large.as_ref().clone())
                }
                "https://fixture.invalid/small" => Ok(self.small.to_vec()),
                _ => bail!("unexpected fixture request: {url}"),
            }
        })
    }
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
fn warm_workers(runtime: &tokio::runtime::Runtime) {
    // Equal tiny production prepare/update calls warm executor/TLS/thread-local
    // initialization. Actual large inputs are built only after this warmup.
    let source = Source::Effective {
        config: Box::new(input_config()),
        root: root_input(),
    };
    let downloader = Arc::new(Download {
        large: Arc::new(geosite_bytes(1)),
        small: b"old.fixture\n",
        allow_large: true,
        calls: AtomicUsize::new(0),
    });
    let inputs = runtime
        .block_on(candidates::prepare(
            source,
            Path::new("/unused-engineering-bench.yaml"),
            Path::new("/unused-cache"),
            downloader.clone(),
            Fetch::Validate,
            &[3; 32],
        ))
        .unwrap();
    runtime
        .block_on(candidates::update_effective(
            &inputs,
            &BTreeSet::from(["small".into()]),
            downloader,
            &[3; 32],
        ))
        .unwrap();
}
fn decision_checksum(rules: &Rules, count: usize, queries: usize, updated: bool) -> u64 {
    let mut sum = 0_u64;
    for n in 0..queries {
        let index = n % count;
        let query = format!("www.r{index}.g{}.example.com", index % 64);
        let decision = rules.decide(Some(&query), Ipv4Addr::new(192, 0, 2, 1));
        let expected = if index % 6 == 0 { (0, 1) } else { (1, 2) };
        assert_eq!((decision.target, decision.rule_id), expected);
        sum = sum
            .wrapping_mul(131)
            .wrapping_add(u64::from(decision.rule_id));
    }
    let name = if updated {
        "new.fixture"
    } else {
        "old.fixture"
    };
    assert_eq!(rules.decide(Some(name), Ipv4Addr::LOCALHOST).rule_id, 0);
    sum
}
fn provider_case(case: &str, count: usize, queries: usize) -> Value {
    let runtime = runtime();
    warm_workers(&runtime);
    let large = Arc::new(geosite_bytes(count));
    let fixture_sha256 = candidates::sha256(&large);
    let mut stages = BTreeMap::new();
    if case == "geosite-parse" {
        let spec = provider("geosite-dat", "https://fixture.invalid/large");
        let (parsed, metric) = measure(|| parse_provider(&spec, black_box(&large)).unwrap());
        stages.insert("parse", metric);
        assert_eq!(parsed.rules.len(), count);
        let selected = parsed.category("bench@ads@mobile").unwrap();
        assert_eq!(selected.len(), count.div_ceil(6));
        for (position, rule) in selected.iter().enumerate() {
            assert_eq!(
                rule,
                &Matcher::DomainSuffix(format!(
                    "r{}.g{}.example.com",
                    position * 6,
                    position * 6 % 64
                ))
            );
        }
        return json!({"case":case,"count":count,"queries":0,"fixture_sha256":fixture_sha256,
            "checks":{"entries":count,"conjunctive_attribute_entries":selected.len()},"stages":stages});
    }
    let downloader = Arc::new(Download {
        large: large.clone(),
        small: b"old.fixture\n",
        allow_large: true,
        calls: AtomicUsize::new(0),
    });
    let source = Source::Effective {
        config: Box::new(input_config()),
        root: root_input(),
    };
    let (inputs, initial) = measure(|| {
        runtime
            .block_on(candidates::prepare(
                source,
                Path::new("/unused-engineering-bench.yaml"),
                Path::new("/unused-cache"),
                downloader.clone(),
                Fetch::Validate,
                &[3; 32],
            ))
            .unwrap()
    });
    assert_eq!(downloader.calls.load(Relaxed), 2);
    let (rules, compile) = measure(|| {
        Rules::compile(&inputs.config.rules, &BTreeMap::new(), &inputs.providers).unwrap()
    });
    let (checksum, lookup) = measure(|| decision_checksum(&rules, count, queries, false));
    if case == "provider-prepare" {
        stages.insert("prepare", initial);
        stages.insert("compile", compile);
        stages.insert("lookup", lookup);
        return json!({"case":case,"count":count,"queries":queries,"fixture_sha256":fixture_sha256,
            "checks":{"entries":inputs.providers["large"].rules.len(),"downloads":2,"checksum":checksum.to_string()},"stages":stages});
    }
    assert_eq!(case, "provider-update");
    let small = Arc::new(Download {
        large,
        small: b"new.fixture\n",
        allow_large: false,
        calls: AtomicUsize::new(0),
    });
    let names = BTreeSet::from(["small".into()]);
    let (next, update) = measure(|| {
        runtime
            .block_on(candidates::update_effective(
                &inputs,
                &names,
                small.clone(),
                &[3; 32],
            ))
            .unwrap()
    });
    assert_eq!(small.calls.load(Relaxed), 1);
    let (next_rules, compile) =
        measure(|| Rules::compile(&next.config.rules, &BTreeMap::new(), &next.providers).unwrap());
    assert_eq!(
        decision_checksum(&next_rules, count, queries, true),
        checksum
    );
    assert!(Arc::ptr_eq(
        &next.provider_bytes["large"],
        &inputs.provider_bytes["large"]
    ));
    stages.insert("update_one_provider", update);
    stages.insert("compile_with_old_generation_retained", compile);
    let (_, released) = measure(|| {
        drop(inputs);
        drop(rules);
    });
    stages.insert("release_old_generation", released);
    black_box(&next_rules);
    black_box(&next);
    json!({"case":case,"count":count,"queries":queries,"fixture_sha256":fixture_sha256,
        "checks":{"entries":count,"update_downloads":1,"checksum":checksum.to_string(),"large_raw_bytes_shared":true},"stages":stages})
}

fn group_case(case: &str, count: usize, queries: usize) -> Value {
    let nodes: Vec<NodeConfig> = (0..count).map(|index| serde_json::from_value(json!({
        "name":format!("node-{index:04}"),"type":"ss2022","address":format!("127.0.0.1:{}",10000+index),
        "method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA=="})).unwrap()).collect();
    let members = nodes
        .iter()
        .map(|node| node.name.clone())
        .collect::<Vec<_>>();
    let kind = match case {
        "group-select" => GroupKind::Select {
            default: members[0].clone(),
            members,
        },
        "group-round-robin" | "group-consistent-hashing" => GroupKind::Lb {
            members,
            strategy: if case == "group-round-robin" {
                LbStrategy::RoundRobin
            } else {
                LbStrategy::ConsistentHashing
            },
            url: "https://fixture.invalid/health".into(),
            interval: Duration::from_secs(300),
        },
        _ => panic!("unknown group case"),
    };
    let groups = vec![GroupConfig {
        name: "bench".into(),
        kind,
    }];
    let fixture_sha256 = candidates::sha256(&serde_json::to_vec(&groups).unwrap());
    let (manager, build) = measure(|| GroupManager::new(&groups, &nodes).unwrap());
    let domains = (0..1024)
        .map(|index| format!("d{index}.fixture.example"))
        .collect::<Vec<_>>();
    let (checksum, selection) = measure(|| {
        let mut checksum = 0_u64;
        for index in 0..queries {
            let target = manager
                .select_target(
                    "bench",
                    Ipv4Addr::new(10, 88, 0, 2),
                    Ipv4Addr::new(192, 0, 2, 1),
                    Some(black_box(&domains[index % domains.len()])),
                )
                .unwrap();
            let selected: usize = target
                .name()
                .strip_prefix("node-")
                .unwrap()
                .parse()
                .unwrap();
            assert!(selected < count);
            if case == "group-select" {
                assert_eq!(selected, 0);
            }
            if case == "group-round-robin" {
                assert_eq!(selected, index % count);
            }
            checksum = checksum.wrapping_mul(131).wrapping_add(selected as u64);
        }
        checksum
    });
    let (next, reload) = measure(|| manager.prepare_reload(&groups, &nodes).unwrap());
    // Verify the new configuration can still resolve after the old one retires.
    drop(manager);
    assert!(
        next.select_target(
            "bench",
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            Some("check.fixture")
        )
        .is_ok()
    );
    json!({"case":case,"count":count,"queries":queries,"fixture_sha256":fixture_sha256,
        "checks":{"selected":queries,"checksum":checksum.to_string()},
        "stages":{"build":build,"select":selection,"prepare_reload_with_old_retained":reload}})
}
fn main() -> Result<()> {
    let arguments = std::env::args().collect::<Vec<_>>();
    let case = arguments.get(1).expect("case");
    let count: usize = arguments.get(2).expect("count").parse()?;
    let queries: usize = arguments.get(3).expect("queries").parse()?;
    assert!((1..=100000).contains(&count) && queries > 0);
    let mut output = if case.starts_with("group-") {
        group_case(case, count, queries)
    } else {
        provider_case(case, count, queries)
    };
    output["allocation_counters"] = json!(cfg!(engineering_allocation_counts));
    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}
