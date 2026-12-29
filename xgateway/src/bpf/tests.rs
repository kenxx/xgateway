use super::{Bpf, control::program_test_run, schema::map_data};
use aya::{
    maps::{Array, HashMap, MapData, PerCpuHashMap},
    programs::{MultiProgLink, SchedClassifier},
};
use std::{
    os::fd::{AsFd, AsRawFd},
    time::{Duration, Instant},
};
use xgateway_common::{
    Config, DIRECT, FlowEntry, FlowKey, GUARD_TERMINATING, REJECT, Stats, StatsKey, TcpGuard,
};

/// Run explicitly on the Debian gateway with CAP_BPF/CAP_NET_ADMIN:
/// XGATEWAY_EBPF_OBJECT=target/bpfel-unknown-none/release/xgateway-ebpf \
/// cargo test -p xgateway bpf_kernel_verifier -- --ignored
#[test]
#[ignore = "requires Linux >=6.6 and CAP_BPF/CAP_NET_ADMIN"]
fn bpf_kernel_verifier() {
    let object = std::env::var("XGATEWAY_EBPF_OBJECT")
        .expect("set XGATEWAY_EBPF_OBJECT to the compiled object");
    let mut bpf = Bpf::load(object).expect("create real BPF maps");
    verify_history_generation_scan(&mut bpf);
    bpf.set_config(Config {
        dns_port: 53,
        fwmark: 1,
        generation: 1,
        ..Config::default()
    })
    .unwrap();
    bpf.set_group_port(0, 7890).unwrap();
    bpf.attach("lo")
        .expect("kernel verifier accepts classifier and pinned protection hook");
    verify_expiry_race_and_guard_fragments(&mut bpf);
    verify_reclamation_budget(&mut bpf);
    verify_lifecycle_reference_sweep(&mut bpf);
    verify_dns_reclamation_budget(&mut bpf);
    use xgateway_common::{GUARD_CAPACITY, GUARD_CLOSED, ipv4_key};
    let target = FlowKey {
        saddr: ipv4_key([203, 0, 113, 9]),
        daddr: ipv4_key([203, 0, 113, 10]),
        sport: 49000,
        dport: 49000,
        proto: 6,
        _pad: [0; 3],
    };
    let mut flow = FlowEntry::new(2, 11, 3, 1);
    flow.cookie = 123;
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
        .unwrap()
        .insert(target, flow, 0)
        .unwrap();
    let bucket = xgateway_common::flow_lock_index(target);
    Array::<_, u64>::try_from(bpf.ebpf.map_mut("FLOW_LOCK").unwrap())
        .unwrap()
        .set(bucket, 1, 0)
        .unwrap();
    let busy = bpf.reserve_tcp_guard(target, 123).unwrap_err();
    assert!(busy.to_string().contains("control busy"));
    assert_eq!(bpf.flow_identity(target).unwrap().unwrap().cookie, 123);
    assert!(bpf.tcp_guards().unwrap().is_empty());
    let mut target_packet = [0u8; 54];
    target_packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    target_packet[14] = 0x45;
    target_packet[16..18].copy_from_slice(&40u16.to_be_bytes());
    target_packet[23] = 6;
    target_packet[26..30].copy_from_slice(&target.saddr.to_ne_bytes());
    target_packet[30..34].copy_from_slice(&target.daddr.to_ne_bytes());
    target_packet[34..36].copy_from_slice(&target.sport.to_be_bytes());
    target_packet[36..38].copy_from_slice(&target.dport.to_be_bytes());
    target_packet[46] = 0x50;
    target_packet[47] = 0x02;
    let classifier: &SchedClassifier = bpf
        .ebpf
        .program("xgateway_ingress")
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        program_test_run(classifier.fd().unwrap().as_fd().as_raw_fd(), &target_packet).unwrap(),
        2,
        "packet contention drops without publishing a stale decision"
    );
    assert_eq!(bpf.flow_identity(target).unwrap().unwrap().cookie, 123);
    Array::<_, u64>::try_from(bpf.ebpf.map_mut("FLOW_LOCK").unwrap())
        .unwrap()
        .set(bucket, 0, 0)
        .unwrap();
    // Exhaust the rule/generation counter capacity, then execute one real
    // classifier packet. Global unassigned counters remain exact and L3.
    {
        let mut stats =
            PerCpuHashMap::<_, StatsKey, Stats>::try_from(bpf.ebpf.map_mut("STATS").unwrap())
                .unwrap();
        let zero = aya::maps::PerCpuValues::try_from(vec![
            Stats::default();
            aya::util::nr_cpus().unwrap()
        ])
        .unwrap();
        for rule_id in 0..8192 {
            stats
                .insert(
                    StatsKey {
                        generation: 999,
                        rule_id,
                        target: DIRECT,
                    },
                    aya::maps::PerCpuValues::try_from(zero.to_vec()).unwrap(),
                    0,
                )
                .unwrap();
        }
    }
    let mut packet = [0u8; 54];
    packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    packet[14] = 0x45;
    packet[16..18].copy_from_slice(&40u16.to_be_bytes());
    packet[22] = 64;
    packet[23] = 6;
    packet[26..30].copy_from_slice(&[203, 0, 113, 20]);
    packet[30..34].copy_from_slice(&[203, 0, 113, 21]);
    packet[34..36].copy_from_slice(&49999u16.to_be_bytes());
    packet[36..38].copy_from_slice(&4433u16.to_be_bytes());
    packet[46] = 0x50;
    packet[47] = 2;
    let fd = bpf
        .ebpf
        .program("xgateway_ingress")
        .unwrap()
        .fd()
        .unwrap()
        .as_fd()
        .as_raw_fd();
    program_test_run(fd, &packet).unwrap();
    let lost = bpf.stats_lost().unwrap();
    assert_eq!(
        (lost.packets, lost.bytes, lost.flows_created),
        (1, 40, 1),
        "counter overflow accounts 40 IPv4 bytes, not 54 Ethernet bytes"
    );
    // Ordinary and persistent protection can each be detached externally.
    // Repair must preserve decisions/maps and report actual capability.
    let map_ids: Vec<_> = bpf
        .host_metadata()
        .unwrap()
        .maps
        .into_iter()
        .map(|map| (map.name, map.id))
        .collect();
    bpf.detach();
    assert!(!bpf.tcp_termination_supported());
    bpf.reconcile_attachment("lo").unwrap();
    assert_eq!(bpf.flow_identity(target).unwrap().unwrap().cookie, 123);
    #[repr(C)]
    struct DetachAttr {
        link_fd: u32,
        _pad: u32,
    }
    let mut detached = DetachAttr {
        link_fd: bpf.guard_links.get("lo").unwrap().fd().unwrap().as_raw_fd() as u32,
        _pad: 0,
    };
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_bpf,
                34u32,
                &mut detached as *mut DetachAttr,
                std::mem::size_of::<DetachAttr>(),
            )
        },
        0,
        "detach real TCX guardian: {}",
        std::io::Error::last_os_error()
    );
    assert!(
        !bpf.tcp_termination_supported(),
        "detached pinned guardian disables capability"
    );
    assert!(
        !bpf.host_metadata().unwrap().protection_attached,
        "known detached guardian is observable, not unknown/error"
    );
    bpf.reconcile_attachment("lo").unwrap();
    assert!(bpf.tcp_termination_supported());
    assert_eq!(
        bpf.flow_identity(target).unwrap().unwrap().cookie,
        123,
        "reconcile never clears FLOW"
    );
    assert_eq!(
        bpf.host_metadata()
            .unwrap()
            .maps
            .into_iter()
            .map(|map| (map.name, map.id))
            .collect::<Vec<_>>(),
        map_ids,
        "repair never replaces maps"
    );
    // A FLOW-only orphan must roll back safely even without registry metadata
    // and even if its cache entry disappears while reservation is pending.
    assert!(bpf.reserve_tcp_guard_new(target, 123).unwrap());
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
        .unwrap()
        .remove(&target)
        .unwrap();
    assert!(bpf.cancel_tcp_guard(target, 123).unwrap());
    assert_eq!(bpf.flow_identity(target).unwrap().unwrap().cookie, 123);
    bpf.reclaim_guards().unwrap();
    bpf.reserve_tcp_guard(target, 123).unwrap();
    bpf.close_tcp_guard(target, 123).unwrap();
    let mut poison = FlowEntry::new(DIRECT, xgateway_common::RECOVERED_RULE, 0, 1);
    poison.cookie = 456;
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
        .unwrap()
        .insert(target, poison, 0)
        .unwrap();
    bpf.set_config(Config {
        default_target: REJECT,
        default_rule_id: 44,
        generation: 22,
        dns_port: 53,
        fwmark: 1,
        ..Config::default()
    })
    .unwrap();
    let classifier: &SchedClassifier = bpf
        .ebpf
        .program("xgateway_ingress")
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        program_test_run(classifier.fd().unwrap().as_fd().as_raw_fd(), &target_packet).unwrap(),
        2,
        "CLOSED fresh SYN must classify current REJECT, ignoring a stale DIRECT cache"
    );
    let classified = bpf.flow_identity(target).unwrap().unwrap();
    assert_eq!(
        (classified.target, classified.rule_id, classified.generation),
        (REJECT, 44, 22)
    );
    assert_ne!(classified.cookie, poison.cookie);
    assert_eq!(
        bpf.tcp_guards().unwrap()[0].1.state(),
        GUARD_CLOSED,
        "a rejected new SYN cannot release protection"
    );
    assert_eq!(
        Array::<_, u64>::try_from(bpf.ebpf.map("FLOW_LOCK").unwrap())
            .unwrap()
            .get(&bucket, 0)
            .unwrap(),
        0,
        "all classifier return paths release the tuple bucket"
    );
    HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
        .unwrap()
        .remove(&target)
        .unwrap();
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
        .unwrap()
        .insert(target, flow, 0)
        .unwrap();
    bpf.set_config(Config {
        dns_port: 53,
        fwmark: 1,
        generation: 1,
        ..Config::default()
    })
    .unwrap();
    let old_owner = bpf.owner;
    {
        let mut map =
            HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
                .unwrap();
        for index in 0..GUARD_CAPACITY {
            let key = FlowKey {
                saddr: ipv4_key([198, 18, (index >> 8) as u8, index as u8]),
                ..target
            };
            map.insert(key, TcpGuard::new(1, GUARD_CLOSED, old_owner), 0)
                .unwrap();
        }
    }
    let error = bpf.reserve_tcp_guard(target, 123).unwrap_err();
    assert!(error.to_string().contains("capacity exhausted"));
    assert_eq!(
        bpf.flow_identity(target).unwrap().unwrap().cookie,
        123,
        "capacity rejection has no cancellation effects"
    );
    {
        let mut map =
            HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
                .unwrap();
        map.remove(&FlowKey {
            saddr: ipv4_key([198, 18, 0, 0]),
            ..target
        })
        .unwrap();
    }
    bpf.reserve_tcp_guard(target, 123).unwrap();
    assert_eq!(
        bpf.tcp_guards()
            .unwrap()
            .into_iter()
            .find(|(key, _)| *key == target)
            .unwrap()
            .1
            .state(),
        GUARD_TERMINATING
    );
    drop(bpf); // process death removes classification, preserving protection.
    let mut recovered = Bpf::load(std::env::var("XGATEWAY_EBPF_OBJECT").unwrap()).unwrap();
    let guard = recovered
        .tcp_guards()
        .unwrap()
        .into_iter()
        .find(|(key, _)| *key == target)
        .unwrap()
        .1;
    assert_eq!(
        guard.state(),
        GUARD_CLOSED,
        "dead owner TERMINATING safely recovers as CLOSED: old owner={old_owner}, new owner={}, guard={guard:?}",
        recovered.owner
    );
    assert_eq!(guard.owner, old_owner);
    assert_ne!(recovered.owner, old_owner, "protection owner never reused");
    assert!(
        recovered.close_tcp_guard(target, 123).is_err(),
        "new owner cannot pretend to finish old owner's operation"
    );
    let keys: Vec<_> = recovered
        .tcp_guards()
        .unwrap()
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    let mut map =
        HashMap::<_, FlowKey, TcpGuard>::try_from(recovered.ebpf.map_mut("TCP_GUARD").unwrap())
            .unwrap();
    for key in keys {
        map.remove(&key).unwrap();
    }
    // Concurrent key deletion/recreation cannot send a hash batch cursor
    // back to its first key. Reading remains bounded while writers churn.
    let data = map_data(recovered.ebpf.map("FLOW").unwrap()).unwrap();
    let cloned = MapData::from_fd(data.fd().as_fd().try_clone_to_owned().unwrap()).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writing = stop.clone();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let ready = barrier.clone();
    let thread = std::thread::spawn(move || {
        let mut map =
            HashMap::<_, FlowKey, FlowEntry>::try_from(aya::maps::Map::LruHashMap(cloned)).unwrap();
        for index in 0..16_384 {
            let key = FlowKey {
                sport: index,
                ..target
            };
            let mut flow = FlowEntry::new(DIRECT, 1, 1, 1);
            flow.cookie = u64::from(index) + 1;
            map.insert(key, flow, 0).unwrap();
        }
        ready.wait();
        let mut ordinal = 0u64;
        while !writing.load(std::sync::atomic::Ordering::Relaxed) {
            ordinal += 1;
            let key = FlowKey {
                sport: (ordinal % 4096) as u16,
                ..target
            };
            let mut flow = FlowEntry::new(DIRECT, 1, 1, 1);
            flow.cookie = ordinal;
            map.insert(key, flow, 0).unwrap();
            let _ = map.remove(&key);
        }
    });
    barrier.wait();
    let begin = Instant::now();
    let scan = recovered.bounded_flows(10_000).unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    thread.join().unwrap();
    assert!(begin.elapsed() < Duration::from_secs(2));
    assert!(scan.scanned <= 50_000 && scan.items.len() <= 10_000);
    verify_client_traffic(&mut recovered);
    verify_interface_recreation_requires_restart(&mut recovered);
}

#[test]
#[ignore = "requires the eBPF ELF object and CAP_BPF/CAP_NET_ADMIN"]
fn bpf_kernel_dhcp_egress_binding() {
    let object = std::env::var("XGATEWAY_EBPF_OBJECT").expect("compiled eBPF object");
    let mut bpf = Bpf::load(object).unwrap();
    bpf.set_config(Config {
        dns_port: 53,
        fwmark: 1,
        generation: 1,
        flags: xgateway_common::DHCP_EGRESS_ENABLED | xgateway_common::BLOCK_QUIC,
        ..Config::default()
    })
    .unwrap();
    bpf.attach("lo").unwrap();
    let source = xgateway_common::ipv4_key([198, 51, 100, 61]);
    let foreign = xgateway_common::ipv4_key([203, 0, 113, 61]);
    let binding = xgateway_common::dhcp_egress_key(0, source);
    let mut map =
        HashMap::<_, u64, u16>::try_from(bpf.ebpf.map_mut("DHCP_EGRESS").unwrap()).unwrap();
    map.insert(binding, 3, 0).unwrap();
    let classifier: &SchedClassifier = bpf
        .ebpf
        .program("xgateway_ingress")
        .unwrap()
        .try_into()
        .unwrap();
    let fd = classifier.fd().unwrap().as_fd().as_raw_fd();
    for (proto, dport, length) in [(6, 443u16, 40usize), (17, 443, 28), (17, 53, 28)] {
        let mut packet = [0u8; 54];
        packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        packet[14] = 0x45;
        packet[16..18].copy_from_slice(&(length as u16).to_be_bytes());
        packet[23] = proto;
        packet[26..30].copy_from_slice(&source.to_ne_bytes());
        packet[30..34].copy_from_slice(&foreign.to_ne_bytes());
        packet[34..36].copy_from_slice(&49152u16.to_be_bytes());
        packet[36..38].copy_from_slice(&dport.to_be_bytes());
        if proto == 6 {
            packet[46] = 0x50;
            packet[47] = 0x02;
        } else {
            packet[38..40].copy_from_slice(&8u16.to_be_bytes());
        }
        let key = FlowKey {
            saddr: source,
            daddr: foreign,
            sport: 49152,
            dport,
            proto,
            _pad: [0; 3],
        };
        assert_eq!(program_test_run(fd, &packet[..14 + length]).unwrap(), 2);
        let decision = bpf.flow_identity(key).unwrap().unwrap();
        assert_eq!(
            decision.target, 3,
            "bound packet must precede default and DNS policy"
        );
        assert_eq!(decision.rule_id, xgateway_common::RECOVERED_RULE);
    }
    let mut map =
        HashMap::<_, u64, u16>::try_from(bpf.ebpf.map_mut("DHCP_EGRESS").unwrap()).unwrap();
    map.remove(&binding).unwrap();
}

fn verify_client_traffic(bpf: &mut Bpf) {
    use xgateway_common::{CidrPrefix, ipv4_key};
    bpf.set_config(Config {
        lan_addr: ipv4_key([10, 88, 0, 1]),
        dns_port: 53,
        fwmark: 1,
        default_target: DIRECT,
        generation: 1,
        ..Config::default()
    })
    .unwrap();
    bpf.set_lan_prefixes(&[CidrPrefix {
        prefix_len: 24,
        address: ipv4_key([10, 88, 0, 0]),
    }])
    .unwrap();
    for name in ["xgateway_ingress", "xgateway_egress"] {
        let program: &mut SchedClassifier = bpf.ebpf.program_mut(name).unwrap().try_into().unwrap();
        program.load().unwrap();
    }
    let fd = |name: &str| {
        bpf.ebpf
            .program(name)
            .unwrap()
            .fd()
            .unwrap()
            .as_fd()
            .as_raw_fd()
    };
    let mut packet = [0u8; 54];
    packet[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    packet[14] = 0x45;
    packet[16..18].copy_from_slice(&40u16.to_be_bytes());
    packet[23] = 6;
    packet[26..30].copy_from_slice(&[10, 88, 0, 2]);
    packet[30..34].copy_from_slice(&[198, 51, 100, 2]);
    packet[34..36].copy_from_slice(&51000u16.to_be_bytes());
    packet[36..38].copy_from_slice(&443u16.to_be_bytes());
    packet[46] = 0x50;
    packet[47] = 2;
    assert_eq!(
        program_test_run(fd("xgateway_ingress"), &packet).unwrap(),
        u32::MAX
    );
    let mut reply = packet;
    reply[..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    reply[26..30].copy_from_slice(&[198, 51, 100, 2]);
    reply[30..34].copy_from_slice(&[10, 88, 0, 2]);
    reply[34..36].copy_from_slice(&443u16.to_be_bytes());
    reply[36..38].copy_from_slice(&51000u16.to_be_bytes());
    assert_eq!(
        program_test_run(fd("xgateway_egress"), &reply).unwrap(),
        u32::MAX
    );
    packet[23] = 1;
    program_test_run(fd("xgateway_ingress"), &packet).unwrap();
    let sample = bpf.client_traffic().unwrap();
    let values: Vec<_> = sample
        .iter()
        .filter(|(key, _)| key.ip == ipv4_key([10, 88, 0, 2]))
        .map(|(_, value)| value)
        .collect();
    // TEST_RUN can populate ingress_ifindex and ifindex differently; real
    // interface attachment is exercised by the namespace packet tests.
    assert_eq!(
        (
            values.iter().map(|value| value.upload).sum::<u64>(),
            values.iter().map(|value| value.download).sum::<u64>()
        ),
        (80, 40),
        "IPv4 TCP/ICMP and return traffic are counted outside proxy I/O"
    );
    assert!(values.iter().all(|value| value.mac == [2, 0, 0, 0, 0, 2]));
    assert_eq!(bpf.client_traffic_lost().unwrap(), (0, 0));
    let destinations = bpf.destination_traffic().unwrap();
    let counters: Vec<_> = destinations
        .iter()
        .filter(|(key, _)| {
            key.ip == ipv4_key([10, 88, 0, 2]) && key.destination == ipv4_key([198, 51, 100, 2])
        })
        .map(|(_, value)| value)
        .collect();
    assert_eq!(
        (
            counters.iter().map(|v| v.upload).sum::<u64>(),
            counters.iter().map(|v| v.download).sum::<u64>()
        ),
        (80, 40)
    );
    assert_eq!(bpf.destination_traffic_lost().unwrap(), (0, 0));
}

fn verify_expiry_race_and_guard_fragments(bpf: &mut Bpf) {
    use xgateway_common::{FIN_TIMEOUT_NS, GUARD_CLOSED, ipv4_key};
    let key = FlowKey {
        saddr: ipv4_key([203, 0, 113, 40]),
        daddr: ipv4_key([203, 0, 113, 41]),
        sport: 49001,
        dport: 4433,
        proto: 6,
        _pad: [0; 3],
    };
    let mut old = FlowEntry::new(DIRECT, 1, 1, 1);
    old.cookie = 900;
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
        .unwrap()
        .insert(key, old, 0)
        .unwrap();
    let mut packet = [0u8; 54];
    packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    packet[14] = 0x45;
    packet[16..18].copy_from_slice(&40u16.to_be_bytes());
    packet[22] = 64;
    packet[23] = key.proto;
    packet[26..30].copy_from_slice(&key.saddr.to_ne_bytes());
    packet[30..34].copy_from_slice(&key.daddr.to_ne_bytes());
    packet[34..36].copy_from_slice(&key.sport.to_be_bytes());
    packet[36..38].copy_from_slice(&key.dport.to_be_bytes());
    packet[46] = 0x50;
    packet[47] = 0x10;
    let ingress = bpf
        .ebpf
        .program("xgateway_ingress")
        .unwrap()
        .fd()
        .unwrap()
        .as_fd()
        .as_raw_fd();
    // The real classifier refreshes the same incarnation after userspace sampled it.
    program_test_run(ingress, &packet).unwrap();
    let refreshed = bpf.flow_identity(key).unwrap().unwrap();
    assert_eq!(refreshed.cookie, old.cookie);
    assert!(refreshed.last_seen_ns > old.last_seen_ns);
    assert!(
        !bpf.expire_flow_cache(key, old, refreshed.timestamp() + 1, 1, 1)
            .unwrap()
    );
    assert_eq!(bpf.flow_identity(key).unwrap().unwrap(), refreshed);
    assert!(
        !bpf.expire_flow_cache(key, refreshed, refreshed.timestamp(), 1, 1)
            .unwrap()
    );
    let mut stale_cookie = refreshed;
    stale_cookie.cookie -= 1;
    assert!(
        !bpf.expire_flow_cache(key, stale_cookie, refreshed.timestamp() + 1, 1, 1)
            .unwrap()
    );
    bpf.register_session(key, refreshed.cookie).unwrap();
    assert!(
        bpf.expire_flow_cache(key, refreshed, refreshed.timestamp() + 1, 1, 1)
            .unwrap()
    );
    assert_eq!(
        bpf.flow_identity(key).unwrap().unwrap().cookie,
        refreshed.cookie,
        "expiry preserves SESSION_META"
    );
    bpf.unregister_session(key, refreshed.cookie).unwrap();
    let mut closing = old;
    closing.touch(10, true);
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap())
        .unwrap()
        .insert(key, closing, 0)
        .unwrap();
    program_test_run(ingress, &packet).unwrap();
    assert_eq!(
        bpf.flow_identity(key).unwrap().unwrap().last_seen_ns,
        closing.last_seen_ns
    );
    assert!(
        !bpf.expire_flow_cache(key, closing, 10 + FIN_TIMEOUT_NS - 1, 1, 1)
            .unwrap()
    );
    assert!(
        bpf.expire_flow_cache(key, closing, 10 + FIN_TIMEOUT_NS, 1, 1)
            .unwrap()
    );
    let guard = bpf
        .ebpf
        .program("xgateway_guard")
        .unwrap()
        .fd()
        .unwrap()
        .as_fd()
        .as_raw_fd();
    for populated in [false, true] {
        if populated {
            HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
                .unwrap()
                .insert(key, TcpGuard::new(old.cookie, GUARD_CLOSED, bpf.owner), 0)
                .unwrap();
        }
        for attached in [true, false] {
            if !attached {
                bpf.detach();
            }
            // Both first and subsequent fragments pass the persistent hook for UDP.
            for fragment in [0x2000u16, 1] {
                packet[20..22].copy_from_slice(&fragment.to_be_bytes());
                for destination in [[0, 0, 0, 0], [10, 88, 0, 9], [203, 0, 113, 41]] {
                    packet[30..34].copy_from_slice(&destination);
                    packet[23] = 17;
                    assert_eq!(program_test_run(guard, &packet).unwrap(), 0);
                    if attached {
                        assert_eq!(
                            program_test_run(ingress, &packet).unwrap(),
                            if destination == [0, 0, 0, 0] {
                                u32::MAX
                            } else {
                                2
                            },
                            "active classifier owns local/forwarded UDP fragment policy"
                        );
                    }
                    packet[23] = 6;
                    assert_eq!(
                        program_test_run(guard, &packet).unwrap(),
                        2,
                        "unidentifiable TCP fragments retain persistent protection"
                    );
                }
            }
            if !attached {
                bpf.reconcile_attachment("lo").unwrap();
            }
        }
    }
    HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
        .unwrap()
        .remove(&key)
        .unwrap();
    // Avoid influencing the later overflow-counter fixture.
    let keys: Vec<_> = bpf
        .stats()
        .unwrap()
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    let mut stats =
        PerCpuHashMap::<_, StatsKey, Stats>::try_from(bpf.ebpf.map_mut("STATS").unwrap()).unwrap();
    for key in keys {
        stats.remove(&key).unwrap();
    }
}

fn verify_interface_recreation_requires_restart(bpf: &mut Bpf) {
    let ip = |args: &[&str]| {
        assert!(
            std::process::Command::new("ip")
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    };
    ip(&[
        "link",
        "add",
        "xg-recreated",
        "type",
        "veth",
        "peer",
        "name",
        "xg-recreated-p",
    ]);
    ip(&[
        "link",
        "add",
        "xg-recreated-w",
        "type",
        "veth",
        "peer",
        "name",
        "xg-recreated-u",
    ]);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut config =
        crate::config::Config::parse(include_str!("../../../config.example.yaml")).unwrap();
    config.lans[0].interface = "xg-recreated".into();
    config.wan.interface = "xg-recreated-w".into();
    config.storage.path = directory.path().join("host.db");
    let sysctl = "/proc/sys/net/ipv4/conf/xg-recreated/rp_filter";
    std::fs::write(sysctl, "2").unwrap();
    let mut network = runtime
        .block_on(crate::network::NetworkState::setup(&config))
        .unwrap();
    bpf.set_config(Config {
        dns_port: 53,
        fwmark: 1,
        ..Default::default()
    })
    .unwrap();
    bpf.attach("xg-recreated").unwrap();
    let previous = bpf.lan_interfaces["xg-recreated"];
    ip(&["link", "del", "xg-recreated"]);
    ip(&[
        "link",
        "add",
        "xg-recreated",
        "type",
        "veth",
        "peer",
        "name",
        "xg-recreated-p",
    ]);
    assert!(
        bpf.validate_interface_instances()
            .unwrap_err()
            .to_string()
            .contains("restart_required")
    );
    assert!(
        bpf.reconcile_attachment("xg-recreated")
            .unwrap_err()
            .to_string()
            .contains("restart_required")
    );
    assert_eq!(bpf.lan_interfaces["xg-recreated"], previous);
    ip(&[
        "address",
        "add",
        &config.lans[0].address.to_string(),
        "dev",
        "xg-recreated",
    ]);
    std::fs::write(sysctl, "0").unwrap();
    runtime.block_on(network.cleanup()).unwrap();
    assert_eq!(
        std::fs::read_to_string(sysctl).unwrap().trim(),
        "0",
        "cleanup must not restore the deleted device's baseline into its replacement"
    );
    let addresses = std::process::Command::new("ip")
        .args(["-4", "-j", "address", "show", "dev", "xg-recreated"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&addresses.stdout)
            .contains(&config.lans[0].address.addr().to_string()),
        "cleanup must leave the replacement's address intact"
    );
    let ownership = runtime
        .block_on(crate::api::host::HostOwnership::open(&config.storage.path))
        .unwrap();
    assert!(
        runtime
            .block_on(ownership.original("net.ipv4.conf.xg-recreated.rp_filter"))
            .unwrap()
            .is_none()
    );
    // A subsequent clean acquisition must restore this new administrative value.
    std::fs::write(sysctl, "1").unwrap();
    let mut next = runtime
        .block_on(crate::network::NetworkState::setup(&config))
        .unwrap();
    assert_eq!(std::fs::read_to_string(sysctl).unwrap().trim(), "0");
    runtime.block_on(next.cleanup()).unwrap();
    assert_eq!(std::fs::read_to_string(sysctl).unwrap().trim(), "1");
    ip(&["link", "del", "xg-recreated"]);
    ip(&["link", "del", "xg-recreated-w"]);
}

fn verify_reclamation_budget(bpf: &mut Bpf) {
    use xgateway_common::{GUARD_CLOSED, GUARD_RELEASED, ipv4_key};
    let keys: Vec<_> = (0..4096u16)
        .map(|sport| FlowKey {
            saddr: ipv4_key([198, 19, 0, 1]),
            daddr: ipv4_key([198, 19, 0, 2]),
            sport,
            dport: 443,
            proto: 6,
            _pad: [0; 3],
        })
        .collect();
    {
        let mut guards =
            HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
                .unwrap();
        for (index, key) in keys.iter().enumerate() {
            guards
                .insert(
                    *key,
                    TcpGuard::new(
                        index as u64 + 1,
                        if index % 2 == 0 {
                            GUARD_RELEASED
                        } else {
                            GUARD_CLOSED
                        },
                        bpf.owner,
                    ),
                    0,
                )
                .unwrap();
        }
    }
    {
        let mut sessions =
            HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("SESSION_META").unwrap())
                .unwrap();
        for (index, key) in keys.iter().enumerate() {
            sessions
                .insert(
                    *key,
                    FlowEntry {
                        cookie: if index % 2 == 0 { 0 } else { index as u64 + 1 },
                        ..Default::default()
                    },
                    0,
                )
                .unwrap();
        }
    }
    let mut guards_before = bpf.tcp_guards().unwrap().len();
    let mut sessions_before =
        HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map("SESSION_META").unwrap())
            .unwrap()
            .iter()
            .count();
    for _ in 0..64 {
        bpf.reclaim_guards().unwrap();
        let guards_after = bpf.tcp_guards().unwrap().len();
        let sessions_after =
            HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map("SESSION_META").unwrap())
                .unwrap()
                .iter()
                .count();
        assert!(guards_before - guards_after <= 128, "guard deletion budget");
        assert!(
            sessions_before - sessions_after <= 128,
            "session deletion budget"
        );
        guards_before = guards_after;
        sessions_before = sessions_after;
    }
    assert_eq!(
        guards_before, 2048,
        "resumed scans eventually reclaim every released guard"
    );
    assert_eq!(
        sessions_before, 2048,
        "resumed scans eventually reclaim every released session"
    );
    {
        let mut guards =
            HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
                .unwrap();
        for key in &keys {
            let _ = guards.remove(key);
        }
    }
    {
        let mut sessions =
            HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("SESSION_META").unwrap())
                .unwrap();
        for key in &keys {
            let _ = sessions.remove(key);
        }
    }
    bpf.guard_reclaim_cursor = Default::default();
    bpf.session_reclaim_cursor = Default::default();
}

fn verify_lifecycle_reference_sweep(bpf: &mut Bpf) {
    use std::collections::{BTreeMap, BTreeSet};
    use xgateway_common::{DnsEntry, ipv4_key};
    let key = |sport| FlowKey {
        saddr: ipv4_key([198, 18, 220, 1]),
        daddr: ipv4_key([198, 18, 220, 2]),
        sport,
        dport: 443,
        proto: 6,
        _pad: [0; 3],
    };
    let flow = |target, generation, cookie| FlowEntry {
        cookie,
        ..FlowEntry::new(target, 0, generation, 1)
    };
    {
        let mut flows =
            HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap()).unwrap();
        for port in 0..12_000 {
            flows
                .insert(key(port), flow(DIRECT, 9001, u64::from(port) + 100_000), 0)
                .unwrap();
        }
        flows
            .insert(key(20_000), flow(60, 9002, 200_000), 0)
            .unwrap();
        flows
            .insert(key(20_002), flow(63, 9006, 200_002), 0)
            .unwrap();
    }
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("SESSION_META").unwrap())
        .unwrap()
        .insert(key(20_001), flow(61, 9003, 200_001), 0)
        .unwrap();
    let old_dns = ipv4_key([198, 18, 221, 1]);
    let expired_dns = ipv4_key([198, 18, 221, 2]);
    bpf.upsert_dns(old_dns, DnsEntry::new_at_generation(62, 0, u64::MAX, 9004))
        .unwrap();
    bpf.upsert_dns(expired_dns, DnsEntry::new_at_generation(64, 0, 0, 9005))
        .unwrap();
    // Queued SYN: no registry owner or SESSION_META. Its only proof after
    // reserve is the guard's recovery payload, which cancel can restore.
    bpf.reserve_tcp_guard(key(20_002), 200_002).unwrap();
    assert!(bpf.flow_identity(key(20_002)).unwrap().is_none());
    assert!(!bpf.bounded_flows(10_000).unwrap().complete);
    let references = bpf.lifecycle_references(1).unwrap();
    for generation in 9001..=9004 {
        assert!(references.generations.contains(&generation));
    }
    assert!(references.generations.contains(&9006));
    assert!(
        !references.generations.contains(&9005),
        "expired DNS cannot recreate attribution"
    );
    assert!(BTreeSet::from([60, 61, 62, 63]).is_subset(&references.targets));
    let now = Instant::now();
    let mut registry =
        crate::lifecycle::GroupRegistry::from_targets(&BTreeMap::from([("removed".into(), 64)]))
            .unwrap()
            .prepare(&[], now)
            .unwrap();
    let released = registry.release_drained(&references.targets, now, Duration::from_secs(3600));
    assert_eq!(
        released.len(),
        1,
        "12k unrelated flows must not prevent an empty target retiring"
    );
    assert!(!released[0].forced);
    assert_eq!(bpf.target_tcp_flows(60).unwrap().len(), 1);
    assert_eq!(
        bpf.target_tcp_flows(61).unwrap().len(),
        1,
        "evicted FLOW retains socket proof"
    );
    assert_eq!(
        bpf.target_tcp_flows(63).unwrap().len(),
        1,
        "pending guard remains recoverable"
    );
    bpf.withdraw_target_dns(62).unwrap();
    assert!(!bpf.lifecycle_references(1).unwrap().targets.contains(&62));
    assert!(
        bpf.withdraw_target_dns(DIRECT).is_err(),
        "active routing cannot be withdrawn"
    );
    assert!(bpf.cancel_tcp_guard(key(20_002), 200_002).unwrap());
    assert_eq!(
        bpf.flow_identity(key(20_002)).unwrap().unwrap().generation,
        9006
    );
    assert!(
        bpf.lifecycle_references(1)
            .unwrap()
            .generations
            .contains(&9006)
    );
    {
        let mut flows =
            HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap()).unwrap();
        for port in (0..12_000).chain([20_000, 20_002]) {
            flows.remove(&key(port)).unwrap();
        }
    }
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("SESSION_META").unwrap())
        .unwrap()
        .remove(&key(20_001))
        .unwrap();
    HashMap::<_, FlowKey, TcpGuard>::try_from(bpf.ebpf.map_mut("TCP_GUARD").unwrap())
        .unwrap()
        .remove(&key(20_002))
        .unwrap();
    HashMap::<_, u32, DnsEntry>::try_from(bpf.ebpf.map_mut("DNS_IP").unwrap())
        .unwrap()
        .remove(&expired_dns)
        .unwrap();
    bpf.guard_reclaim_cursor = Default::default();
    bpf.session_reclaim_cursor = Default::default();
}

fn verify_dns_reclamation_budget(bpf: &mut Bpf) {
    use xgateway_common::DnsEntry;
    let keys: Vec<u32> = (0..4096).map(|offset| 0xcb00_0000 + offset).collect();
    for key in &keys {
        bpf.upsert_dns(*key, DnsEntry::new_at_generation(DIRECT, 0, 0, 9010))
            .unwrap();
    }
    // Leave stale expired values buffered inside a real kernel batch cursor.
    bpf.dns_cleanup_cursor
        .read(map_data(bpf.ebpf.map("DNS_IP").unwrap()).unwrap(), 1)
        .unwrap();
    for key in &keys {
        bpf.upsert_dns(*key, DnsEntry::new_at_generation(DIRECT, 0, u64::MAX, 9011))
            .unwrap();
    }
    assert_eq!(
        bpf.expire_dns(1).unwrap(),
        0,
        "a refresh between batches must survive stale cursor rows"
    );
    for key in keys.iter().step_by(2) {
        bpf.upsert_dns(*key, DnsEntry::new_at_generation(DIRECT, 0, 0, 9012))
            .unwrap();
    }
    let mut removed = 0;
    for _ in 0..128 {
        let count = bpf.expire_dns(1).unwrap();
        assert!(count <= 128, "DNS deletion budget");
        removed += count;
    }
    assert_eq!(
        removed,
        keys.len() / 2,
        "resumed scans eventually reclaim all expired entries"
    );
    let mut dns =
        HashMap::<_, u32, DnsEntry>::try_from(bpf.ebpf.map_mut("DNS_IP").unwrap()).unwrap();
    for (index, key) in keys.iter().enumerate() {
        if index % 2 == 0 {
            assert!(matches!(
                dns.get(key, 0),
                Err(aya::maps::MapError::KeyNotFound)
            ));
        } else {
            assert_eq!(dns.get(key, 0).unwrap().generation, 9011);
            dns.remove(key).unwrap();
        }
    }
    bpf.dns_cleanup_cursor = Default::default();
}

/// Run after the eBPF build, without root or any kernel BPF capabilities:
/// XGATEWAY_EBPF_OBJECT=target/bpfel-unknown-none/release/xgateway-ebpf \
/// cargo test -p xgateway bpf_object_schema -- --ignored
#[test]
#[ignore = "requires the separately built eBPF ELF object, no privileges"]
fn bpf_object_schema() {
    use aya_obj::{Object, ProgramSection, maps::PinningType};
    let path = std::env::var("XGATEWAY_EBPF_OBJECT")
        .expect("set XGATEWAY_EBPF_OBJECT to the compiled object");
    let bytes = std::fs::read(path).expect("read compiled eBPF object");
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(
        u16::from_le_bytes([bytes[18], bytes[19]]),
        247,
        "ELF machine must be eBPF"
    );
    let object = Object::parse(&bytes).expect("Aya must parse actual BPF ELF");
    assert_eq!(object.license.to_bytes(), b"GPL");
    let schema = [
        ("FLOW", 9, 16, 24, 262_144, 0),
        ("DNS_IP", 9, 4, 16, 65_536, 0),
        ("CIDR", 11, 8, 8, 131_072, 1),
        ("GROUP_PORT", 2, 4, 2, 64, 0),
        ("LOCAL_TCP", 1, 8, 4, 4096, 1),
        ("CONFIG", 1, 4, 24, xgateway_common::MAX_LANS * 2 + 1, 0),
        (
            "INTERNAL_ROUTES",
            11,
            12,
            4,
            xgateway_common::MAX_INTERNAL_ROUTES,
            1,
        ),
        (
            "RETURN_NETWORKS",
            11,
            8,
            4,
            xgateway_common::MAX_INTERNAL_ROUTES,
            1,
        ),
        ("LAN_PREFIXES", 11, 8, 4, xgateway_common::MAX_LANS * 2, 1),
        ("DHCP_EGRESS", 1, 8, 2, xgateway_common::MAX_DHCP_EGRESS, 0),
        ("FLOW_LOCK", 2, 4, 8, xgateway_common::FLOW_LOCK_BUCKETS, 0),
        ("FLOW_CONTENTION", 6, 4, 8, 2, 0),
        ("STATS", 5, 8, 24, 8_192, 0),
        ("STATS_LOST", 6, 4, 24, 1, 0),
        (
            "CLIENT_TRAFFIC",
            5,
            8,
            32,
            xgateway_common::traffic::CLIENT_TRAFFIC_CAPACITY,
            0,
        ),
        ("CLIENT_TRAFFIC_LOST", 6, 4, 32, 1, 0),
        (
            "DEST_TRAFFIC",
            5,
            12,
            32,
            xgateway_common::traffic::DESTINATION_TRAFFIC_CAPACITY,
            0,
        ),
        ("DEST_LOST", 6, 4, 32, 1, 0),
        ("TCP_GUARD", 1, 16, 32, 65_536, 1),
        ("GUARD_META", 2, 4, 16, 1, 0),
        ("CONTROL", 2, 4, 80, 1, 0),
        ("OWNER", 2, 4, 8, 1, 0),
        ("SESSION_META", 1, 16, 24, 262_144, 1),
    ];
    let named_maps: std::collections::BTreeSet<_> = object
        .maps
        .keys()
        .filter(|name| !name.starts_with('.'))
        .map(String::as_str)
        .collect();
    let expected_maps: std::collections::BTreeSet<_> = schema.iter().map(|entry| entry.0).collect();
    assert_eq!(named_maps, expected_maps, "complete gateway map inventory");
    for (name, map) in object.maps.iter().filter(|(name, _)| name.starts_with('.')) {
        assert!(
            name.starts_with(".rodata"),
            "unexpected compiler auxiliary map {name}"
        );
        assert_eq!(
            map.map_type(),
            2,
            "read-only data must use an Array: {name}"
        );
        assert_eq!(map.key_size(), 4, "read-only Array key: {name}");
        assert_eq!(map.max_entries(), 1, "read-only Array capacity: {name}");
        assert!(map.value_size() > 0, "read-only Array payload: {name}");
        assert_eq!(map.map_flags(), 128, "BPF_F_RDONLY_PROG required: {name}");
        assert_eq!(
            map.pinning(),
            PinningType::None,
            "compiler map must not be pinned: {name}"
        );
    }
    for (name, kind, key, value, capacity, flags) in schema {
        let map = object
            .maps
            .get(name)
            .unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(
            (
                map.map_type(),
                map.key_size(),
                map.value_size(),
                map.max_entries(),
                map.map_flags()
            ),
            (kind, key, value, capacity, flags),
            "map schema {name}"
        );
        assert_eq!(
            map.pinning(),
            if name == "TCP_GUARD" || name == "GUARD_META" {
                PinningType::ByName
            } else {
                PinningType::None
            },
            "map pinning {name}"
        );
    }
    assert_eq!(object.programs.len(), 4);
    assert!(matches!(
        object
            .programs
            .get("xgateway_egress")
            .expect("tc egress accounting program")
            .section,
        ProgramSection::SchedClassifier
    ));
    let program = object
        .programs
        .get("xgateway_ingress")
        .expect("tc ingress program symbol");
    assert!(matches!(program.section, ProgramSection::SchedClassifier));
    let instructions = &object
        .functions
        .get(&program.function_key())
        .unwrap()
        .instructions;
    assert!(!instructions.is_empty());
    let helpers: std::collections::BTreeSet<_> = object
        .functions
        .values()
        .flat_map(|function| &function.instructions)
        .filter(|insn| insn.code == 0x85 && insn.src_reg() == 0)
        .map(|insn| insn.imm)
        .collect();
    assert!(
        object
            .functions
            .values()
            .flat_map(|function| &function.instructions)
            .any(|insn| insn.code == 0xdb && insn.imm == 0xf1),
        "kernel conditional invalidation and allocation must contain atomic CMPXCHG"
    );
    for (helper, name) in [
        (1, "map_lookup"),
        (2, "map_update"),
        (3, "map_delete"),
        (5, "ktime_get_ns"),
        (26, "skb_load_bytes"),
        (69, "fib_lookup"),
        (84, "sk_lookup_tcp"),
        (85, "sk_lookup_udp"),
        (86, "sk_release"),
        (95, "sk_fullsock"),
        (99, "skc_lookup_tcp"),
        (124, "sk_assign"),
    ] {
        assert!(
            helpers.contains(&helper),
            "compiled program must call {name}"
        );
    }
}

fn verify_history_generation_scan(bpf: &mut Bpf) {
    let key = |index: u16| FlowKey {
        saddr: xgateway_common::ipv4_key([198, 18, 0, 1]),
        daddr: xgateway_common::ipv4_key([198, 18, 0, 2]),
        sport: 20000 + index,
        dport: 443,
        proto: 6,
        _pad: [0; 3],
    };
    {
        let mut flow =
            HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap()).unwrap();
        for index in 0..12001u16 {
            let mut entry = FlowEntry::new(2, 0, 100 + u32::from(index % 3), 1);
            entry.cookie = u64::from(index) + 1;
            flow.insert(key(index), entry, 0).unwrap();
        }
    }
    let mut proof = FlowEntry::new(2, 0, 211, 1);
    proof.cookie = 999999;
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("SESSION_META").unwrap())
        .unwrap()
        .insert(key(15000), proof, 0)
        .unwrap();
    assert!(
        !bpf.generation_references(1).unwrap().1,
        "large history scan must remain partial"
    );
    let mut complete = false;
    for _ in 0..1000 {
        let (generations, done) = bpf.generation_references(2).unwrap();
        if done {
            for generation in [100, 101, 102, 211] {
                assert!(generations.contains(&generation));
            }
            complete = true;
            break;
        }
    }
    assert!(
        complete,
        "bucket cursors must finish beyond the public 10,000-row sample limit"
    );
    {
        let mut flow =
            HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("FLOW").unwrap()).unwrap();
        for index in 0..12001u16 {
            flow.remove(&key(index)).unwrap();
        }
    }
    HashMap::<_, FlowKey, FlowEntry>::try_from(bpf.ebpf.map_mut("SESSION_META").unwrap())
        .unwrap()
        .remove(&key(15000))
        .unwrap();
    let (generations, complete) = bpf.generation_references(3).unwrap();
    assert!(complete);
    for old in [100, 101, 102, 211] {
        assert!(!generations.contains(&old));
    }
}
