#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    EbpfContext,
    bindings::{
        BPF_FIB_LKUP_RET_NOT_FWDED, BPF_FIB_LOOKUP_SKIP_NEIGH, TC_ACT_OK, TC_ACT_SHOT,
        bpf_fib_lookup as FibLookup, bpf_sock, bpf_sock_tuple,
    },
    helpers::{
        bpf_fib_lookup, bpf_ktime_get_ns, bpf_sk_assign, bpf_sk_fullsock, bpf_sk_lookup_tcp,
        bpf_sk_lookup_udp, bpf_sk_release, bpf_skb_load_bytes, bpf_skc_lookup_tcp,
    },
    macros::{classifier, map, socket_filter},
    maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, PerCpuHashMap, lpm_trie::Key},
    programs::{SkBuffContext, TcContext},
};
use core::{ffi::c_void, mem, sync::atomic::Ordering};
use xgateway_common::LocalTcpKey;
mod traffic;
use xgateway_common::{
    Action, CONTROL_CANCEL, CONTROL_CLOSE, CONTROL_EVICT, CONTROL_EXPIRE, CONTROL_INVALIDATE,
    CONTROL_OWNER, CONTROL_RECLAIM, CONTROL_RECLAIM_SESSION, CONTROL_RECOVER, CONTROL_REGISTER,
    CONTROL_RESERVE, CONTROL_UNREGISTER, COOKIE_MAX, CidrEntry, Config, DnsEntry,
    FLOW_LOCK_BUCKETS, FlowCommand, FlowEntry, FlowKey, GUARD_CAPACITY, GUARD_CLOSED,
    GUARD_RELEASED, GUARD_TERMINATING, GuardMeta, MAX_GROUPS, MAX_LANS, Stats, StatsKey, TcpGuard,
    flow_action, flow_lock_index, new_flow,
    packet::{self, PacketReader, ParseError},
    recover_flow, socket_mark_target,
};

#[map]
static FLOW: LruHashMap<FlowKey, FlowEntry> = LruHashMap::with_max_entries(262_144, 0);
#[map]
static DNS_IP: LruHashMap<u32, DnsEntry> = LruHashMap::with_max_entries(65_536, 0);
#[map]
static CIDR: LpmTrie<u32, CidrEntry> = LpmTrie::with_max_entries(131_072, 1);
#[map]
static GROUP_PORT: Array<u16> = Array::with_max_entries(MAX_GROUPS, 0);
#[map]
static LOCAL_TCP: HashMap<LocalTcpKey, u32> = HashMap::with_max_entries(4096, 1);
#[map]
static CONFIG: HashMap<u32, Config> = HashMap::with_max_entries(MAX_LANS * 2 + 1, 0);
#[map]
static DHCP_EGRESS: HashMap<u64, u16> =
    HashMap::with_max_entries(xgateway_common::MAX_DHCP_EGRESS, 0);
#[map]
static INTERNAL_ROUTES: LpmTrie<[u8; 8], u32> =
    LpmTrie::with_max_entries(xgateway_common::MAX_INTERNAL_ROUTES, 1);
#[map]
static RETURN_NETWORKS: LpmTrie<u32, u32> =
    LpmTrie::with_max_entries(xgateway_common::MAX_INTERNAL_ROUTES, 1);
#[map]
static LAN_PREFIXES: LpmTrie<u32, u32> = LpmTrie::with_max_entries(MAX_LANS * 2, 1);
#[map]
static FLOW_LOCK: Array<u64> = Array::with_max_entries(FLOW_LOCK_BUCKETS, 0);
// Drop/retry-only diagnostics. Existing map layouts and pinned state stay intact.
#[map]
static FLOW_CONTENTION: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

#[inline(always)]
fn record_contention(index: u32) {
    if let Some(value) = FLOW_CONTENTION.get_ptr_mut(index) {
        unsafe {
            *value = (*value).wrapping_add(1);
        }
    }
}
#[map]
static STATS: PerCpuHashMap<StatsKey, Stats> = PerCpuHashMap::with_max_entries(8_192, 0);
#[map]
static STATS_LOST: PerCpuArray<Stats> = PerCpuArray::with_max_entries(1, 0);

// Only the protection state is pinned. Ordinary classification and its maps
// retain process lifetime, preserving pre-existing DIRECT connections.
#[map]
static TCP_GUARD: HashMap<FlowKey, TcpGuard> = HashMap::pinned(GUARD_CAPACITY, 1);
#[map]
static GUARD_META: Array<GuardMeta> = Array::pinned(1, 0);
#[map]
static SESSION_META: HashMap<FlowKey, FlowEntry> = HashMap::with_max_entries(262_144, 1);
#[map]
static CONTROL: Array<FlowCommand> = Array::with_max_entries(1, 0);
#[map]
static OWNER: Array<u64> = Array::with_max_entries(1, 0);

#[inline(always)]
fn atomic(pointer: *mut u64) -> AtomicWord {
    AtomicWord(pointer)
}
struct AtomicWord(*mut u64);
impl AtomicWord {
    #[inline(always)]
    fn compare_exchange(
        self,
        old: u64,
        new: u64,
        _success: Ordering,
        _failure: Ordering,
    ) -> Result<u64, u64> {
        let (value, success) = unsafe {
            core::intrinsics::atomic_cxchg::<
                u64,
                { core::intrinsics::AtomicOrdering::SeqCst },
                { core::intrinsics::AtomicOrdering::SeqCst },
            >(self.0, old, new)
        };
        if success { Ok(value) } else { Err(value) }
    }
    #[inline(always)]
    fn store(self, value: u64, _ordering: Ordering) {
        unsafe { core::ptr::write_volatile(self.0, value) }
    }
}

/// No userspace read/delete gap and no packet can publish an old recovery after
/// a control transition. The bounded wait also tolerates the short map/socket
/// helper calls made by the owner; it cannot wait indefinitely for a preempted CPU.
struct FlowLock(*mut u64);
impl FlowLock {
    #[inline(always)]
    fn acquire(key: FlowKey) -> Result<Self, ()> {
        let pointer = FLOW_LOCK.get_ptr_mut(flow_lock_index(key)).ok_or(())?;
        for _ in 0..1024 {
            // Poll without a locked write while another CPU owns the bucket.
            // Repeated failed CAS otherwise bounces its cache line and delays
            // the very owner we are waiting for. The uncontended path is one CAS.
            if unsafe { core::ptr::read_volatile(pointer) } != 0 {
                continue;
            }
            if atomic(pointer)
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(Self(pointer));
            }
        }
        Err(())
    }
}
impl Drop for FlowLock {
    #[inline(always)]
    fn drop(&mut self) {
        let _ = atomic(self.0).compare_exchange(1, 0, Ordering::Release, Ordering::Relaxed);
    }
}

#[inline(always)]
fn allocate(pointer: *mut u64, maximum: u64) -> Result<u64, ()> {
    // Bounded CAS never wraps after exhaustion and provides a unique value
    // under concurrent ingress CPUs. Contention fails closed, then TCP retries.
    for _ in 0..32 {
        let old = unsafe { core::ptr::read_volatile(pointer) };
        if old >= maximum {
            return Err(());
        }
        if atomic(pointer)
            .compare_exchange(old, old + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(old + 1);
        }
    }
    Err(())
}
#[inline(always)]
fn next_cookie() -> Result<u64, ()> {
    let meta = GUARD_META.get_ptr_mut(0).ok_or(())?;
    allocate(unsafe { &mut (*meta).next_cookie }, COOKIE_MAX)
}

/// Executed by BPF_PROG_TEST_RUN, so the compare and mutation occur inside the
/// kernel. The process serializes commands; kernel packets may run concurrently.
#[socket_filter]
pub fn xgateway_control(_ctx: SkBuffContext) -> i64 {
    match control() {
        Ok(value) => value,
        Err(()) => 4,
    }
}

#[inline(always)]
fn control() -> Result<i64, ()> {
    let command = *CONTROL.get(0).ok_or(())?;
    if command.operation == CONTROL_OWNER {
        let meta = GUARD_META.get_ptr_mut(0).ok_or(())?;
        let allocated = allocate(unsafe { &mut (*meta).next_owner }, u64::MAX)?;
        let owner = OWNER.get_ptr_mut(0).ok_or(())?;
        atomic(owner).store(allocated, Ordering::Relaxed);
        return Ok(0);
    }
    let _critical = match FlowLock::acquire(command.key) {
        Ok(guard) => guard,
        Err(()) => {
            record_contention(1);
            return Ok(6);
        } // No mutation occurred.
    };
    let owner = *OWNER.get(0).ok_or(())?;
    if owner == 0 || owner != command.owner {
        return Ok(3);
    }
    if command.operation == CONTROL_REGISTER {
        let Some(flow) = FLOW.get_ptr_mut(&command.key) else {
            return Ok(1);
        };
        let value = unsafe { *flow };
        if value.cookie == 0 || value.cookie != command.cookie {
            return Ok(1);
        }
        if SESSION_META.insert(&command.key, &value, 0).is_err() {
            return Ok(2);
        }
        if atomic(unsafe { &mut (*flow).cookie })
            .compare_exchange(
                value.cookie,
                value.cookie,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_err()
        {
            if let Some(meta) = SESSION_META.get_ptr_mut(&command.key) {
                let _ = atomic(unsafe { &mut (*meta).cookie }).compare_exchange(
                    value.cookie,
                    0,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
            return Ok(1);
        }
        return Ok(0);
    }
    if command.operation == CONTROL_RECLAIM_SESSION {
        if let Some(meta) = SESSION_META.get_ptr_mut(&command.key) {
            if unsafe { (*meta).cookie } == 0 {
                SESSION_META.remove(&command.key).map_err(|_| ())?;
                return Ok(0);
            }
        }
        return Ok(1);
    }
    if command.operation == CONTROL_EXPIRE {
        if let Some(flow) = FLOW.get_ptr_mut(&command.key) {
            let current = unsafe { *flow };
            if current.cookie != 0
                && current.cookie == command.cookie
                && current.last_seen_ns == command.expected_last_seen_ns
                && current.expired(
                    command.key.proto,
                    command.now_ns,
                    command.tcp_idle_ns,
                    command.udp_idle_ns,
                )
            {
                atomic(unsafe { &mut (*flow).cookie }).store(0, Ordering::Relaxed);
                return Ok(0);
            }
        }
        return Ok(1);
    }
    if command.operation == CONTROL_INVALIDATE
        || command.operation == CONTROL_UNREGISTER
        || command.operation == CONTROL_EVICT
    {
        let mut matched = false;
        if command.operation != CONTROL_UNREGISTER {
            if let Some(flow) = FLOW.get_ptr_mut(&command.key) {
                matched = atomic(unsafe { &mut (*flow).cookie })
                    .compare_exchange(command.cookie, 0, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok();
            }
        }
        if command.operation != CONTROL_EVICT {
            if let Some(meta) = SESSION_META.get_ptr_mut(&command.key) {
                matched = atomic(unsafe { &mut (*meta).cookie })
                    .compare_exchange(command.cookie, 0, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                    || matched;
            }
        }
        return Ok(if matched { 0 } else { 1 });
    }
    if command.operation == CONTROL_RESERVE {
        if command.cookie == 0 || command.cookie > COOKIE_MAX || command.key.proto != packet::TCP {
            return Ok(3);
        }
        if let Some(guard) = TCP_GUARD.get_ptr_mut(&command.key) {
            let old = unsafe { *guard };
            if old.cookie() == command.cookie
                && old.owner == owner
                && old.state() == GUARD_TERMINATING
            {
                return Ok(5);
            }
            if old.state() != GUARD_RELEASED {
                return Ok(1);
            }
            // Only this serialized control path reserves entries. Classifiers
            // never change RELEASED into a protected state, so reclaim is safe.
            TCP_GUARD.remove(&command.key).map_err(|_| ())?;
        }
        let proof = unsafe { FLOW.get(&command.key) }
            .copied()
            .filter(|flow| flow.cookie == command.cookie)
            .or_else(|| {
                unsafe { SESSION_META.get(&command.key) }
                    .copied()
                    .filter(|flow| flow.cookie == command.cookie)
            });
        let Some(proof) = proof else {
            return Ok(1);
        };
        let guard = TcpGuard::for_flow(proof, GUARD_TERMINATING, owner);
        if TCP_GUARD.insert(&command.key, &guard, 1).is_err() {
            return Ok(2);
        }
        let flow_cookie = FLOW
            .get_ptr_mut(&command.key)
            .map(|flow| unsafe { (*flow).cookie })
            .unwrap_or(0);
        let meta_cookie = SESSION_META
            .get_ptr_mut(&command.key)
            .map(|meta| unsafe { (*meta).cookie })
            .unwrap_or(0);
        let mut matched = (flow_cookie == command.cookie || meta_cookie == command.cookie)
            && (flow_cookie == 0 || flow_cookie == command.cookie)
            && (meta_cookie == 0 || meta_cookie == command.cookie);
        if matched && flow_cookie != 0 {
            if let Some(flow) = FLOW.get_ptr_mut(&command.key) {
                matched = atomic(unsafe { &mut (*flow).cookie })
                    .compare_exchange(command.cookie, 0, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok();
            }
        }
        if !matched {
            // No cancellation has happened. Retire our own unsuccessful guard.
            if let Some(current) = TCP_GUARD.get_ptr_mut(&command.key) {
                let _ = atomic(unsafe { &mut (*current).state_cookie }).compare_exchange(
                    guard.state_cookie,
                    TcpGuard::new(command.cookie, GUARD_RELEASED, owner).state_cookie,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
            return Ok(1);
        }
        return Ok(0);
    }
    let Some(guard) = TCP_GUARD.get_ptr_mut(&command.key) else {
        return Ok(1);
    };
    let old = unsafe { *guard };
    if command.operation == CONTROL_RECLAIM {
        if old.state() == GUARD_RELEASED {
            TCP_GUARD.remove(&command.key).map_err(|_| ())?;
            return Ok(0);
        }
        return Ok(1);
    }
    if command.operation == CONTROL_CANCEL {
        if old.owner != owner || old.cookie() != command.cookie || old.state() != GUARD_TERMINATING
        {
            return Ok(1);
        }
        // A failed batch has never cancelled this session. Restore its exact
        // GROUP cache before releasing protection, including when the socket
        // naturally closes immediately afterwards. Missing/new proof stays shut.
        let mut restored = old.recovery();
        if restored.cookie != command.cookie || restored.target < 2 {
            return Ok(1);
        }
        if let Some(meta) = SESSION_META.get_ptr_mut(&command.key) {
            let cookie = unsafe { (*meta).cookie };
            if cookie != 0 && cookie != command.cookie {
                return Ok(1);
            }
        }
        if let Some(current) = FLOW.get_ptr_mut(&command.key) {
            let cached = unsafe { *current };
            if cached.cookie != 0 && cached.cookie != command.cookie {
                return Ok(1);
            }
            if cached.target == restored.target
                && cached.rule_id == restored.rule_id
                && cached.generation == restored.generation
            {
                restored.last_seen_ns = cached.last_seen_ns;
            }
        }
        if FLOW.insert(&command.key, &restored, 0).is_err() {
            return Ok(2);
        }
        let from = TcpGuard::new(command.cookie, GUARD_TERMINATING, owner).state_cookie;
        let to = TcpGuard::new(command.cookie, GUARD_RELEASED, owner).state_cookie;
        return Ok(
            if atomic(unsafe { &mut (*guard).state_cookie })
                .compare_exchange(from, to, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                0
            } else {
                1
            },
        );
    }
    if command.operation == CONTROL_CLOSE {
        if old.owner != owner || old.cookie() != command.cookie {
            return Ok(1);
        }
        let from = TcpGuard::new(command.cookie, GUARD_TERMINATING, owner).state_cookie;
        let to = TcpGuard::new(command.cookie, GUARD_CLOSED, owner).state_cookie;
        return Ok(
            if old.state_cookie == to
                || atomic(unsafe { &mut (*guard).state_cookie })
                    .compare_exchange(from, to, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                0
            } else {
                1
            },
        );
    }
    if command.operation == CONTROL_RECOVER {
        // Exclusive namespace process lock establishes that previous_owner died.
        if old.owner != command.previous_owner
            || old.owner == owner
            || old.cookie() != command.cookie
        {
            return Ok(1);
        }
        let from = TcpGuard::new(command.cookie, GUARD_TERMINATING, old.owner).state_cookie;
        let to = TcpGuard::new(command.cookie, GUARD_CLOSED, old.owner).state_cookie;
        return Ok(
            if atomic(unsafe { &mut (*guard).state_cookie })
                .compare_exchange(from, to, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                0
            } else {
                1
            },
        );
    }
    Ok(3)
}

/// Runs after the ordinary classifier. TCX_NEXT from that classifier reaches
/// this pinned hook; when the classifier dies, CLOSED also drops fresh SYN.
#[classifier]
pub fn xgateway_guard(ctx: TcContext) -> i32 {
    let p = match packet::parse(&Reader(&ctx)) {
        Ok(p) => p,
        Err(_) => return TC_ACT_OK,
    };
    if p.key.proto == packet::TCP {
        // The persistent hook protects TCP only. UDP fragment policy belongs
        // to the active classifier, including its local-address exemption.
        if p.fragmented {
            return TC_ACT_SHOT;
        }
        if let Some(guard) = unsafe { TCP_GUARD.get(&p.key) } {
            if guard.state() != GUARD_RELEASED {
                return TC_ACT_SHOT;
            }
        }
    }
    TC_ACT_OK
}

struct Reader<'a>(&'a TcContext);
impl PacketReader for Reader<'_> {
    #[inline(always)]
    fn read(&self, offset: usize, out: &mut [u8]) -> bool {
        // skb_load_bytes also reads nonlinear skbs, unlike data/data_end parsing.
        unsafe {
            bpf_skb_load_bytes(
                self.0.as_ptr(),
                offset as u32,
                out.as_mut_ptr().cast(),
                out.len() as u32,
            ) == 0
        }
    }
}

// Keep parser scratch arrays out of the frame that calls classification.
// The packet metadata remains available for accounting after ingress returns.
#[inline(never)]
fn parse_ingress_packet(ctx: &TcContext) -> Result<packet::ParsedPacket, ParseError> {
    packet::parse_ingress(&Reader(ctx))
}

#[classifier]
pub fn xgateway_ingress(ctx: TcContext) -> i32 {
    let parsed = match parse_ingress_packet(&ctx) {
        Ok(p) => p,
        Err(ParseError::Unsupported) => {
            traffic::account(&ctx, true);
            return -1;
        }
        Err(_) => return TC_ACT_SHOT,
    };
    let p = parsed.packet;
    match ingress(&ctx, p) {
        Ok(action) => {
            if action == TC_ACT_OK {
                if p.fragmented {
                    traffic::account(&ctx, true);
                } else {
                    traffic::account_ingress(&ctx, parsed);
                }
                -1
            } else {
                action
            }
        }
        Err(()) => TC_ACT_SHOT,
    }
}

#[inline(always)]
fn ingress(ctx: &TcContext, p: packet::Packet) -> Result<i32, ()> {
    let _critical = match FlowLock::acquire(p.key) {
        Ok(guard) => guard,
        Err(()) => {
            record_contention(0);
            return Err(());
        }
    };
    let guard = if p.key.proto == packet::TCP {
        unsafe { TCP_GUARD.get(&p.key) }.copied()
    } else {
        None
    };
    if let Some(guard) = guard {
        if guard.state() == GUARD_TERMINATING || (guard.state() == GUARD_CLOSED && !p.pure_syn()) {
            return Err(());
        }
    }
    let handoff = p.pure_syn() && guard.is_some_and(|guard| guard.state() == GUARD_CLOSED);
    let action = classify(ctx, p, handoff)?;
    if action == TC_ACT_OK && handoff {
        let previous = guard.ok_or(())?;
        let current = TCP_GUARD.get_ptr_mut(&p.key).ok_or(())?;
        let released =
            TcpGuard::new(previous.cookie(), GUARD_RELEASED, previous.owner).state_cookie;
        atomic(unsafe { &mut (*current).state_cookie })
            .compare_exchange(
                previous.state_cookie,
                released,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .map_err(|_| ())?;
    }
    Ok(action)
}

#[inline(never)]
fn classify(ctx: &TcContext, p: packet::Packet, handoff: bool) -> Result<i32, ()> {
    let ifindex =
        unsafe { (*ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>()).ingress_ifindex };
    // Key zero is used only by the legacy single-LAN API and packet fixtures.
    // Production multi-LAN publication removes it, so an unknown ingress fails
    // closed rather than assigning a listener on another LAN.
    let config = unsafe { CONFIG.get(&ifindex).or_else(|| CONFIG.get(&0)) }
        .copied()
        .ok_or(())?;
    let binding = if config.flags & xgateway_common::DHCP_EGRESS_ENABLED != 0 {
        unsafe { DHCP_EGRESS.get(&xgateway_common::dhcp_egress_key(ifindex, p.key.saddr)) }.copied()
    } else {
        None
    };
    // The ingress guard checks above still apply to connections protected by a
    // previous configuration. Ordinary LAN traffic follows Linux routing before
    // DNS interception, destination policy, or proxy socket assignment.
    let gateway_dns = p.key.daddr == config.lan_addr
        && (p.key.dport == 53 || binding.is_some() && p.key.dport == config.dns_port);
    if !gateway_dns
        && (p.key.daddr == config.lan_addr
            || binding.is_none() && LAN_PREFIXES.get(&Key::new(32, p.key.daddr)).is_some())
    {
        return Ok(TC_ACT_OK);
    }
    if !gateway_dns
        && binding.is_none()
        && config.flags & xgateway_common::INTERNAL_ROUTES_ENABLED != 0
        && INTERNAL_ROUTES
            .get(&Key::new(
                64,
                xgateway_common::internal_route_key(ifindex, p.key.daddr),
            ))
            .is_some()
    {
        // Matching internal traffic is explicitly kernel-routed, before proxy
        // policy and DNS interception; the gateway's own DNS stays local.
        return Ok(TC_ACT_OK);
    }
    if !gateway_dns
        && binding.is_none()
        && config.flags & xgateway_common::RETURN_NETWORKS_ENABLED != 0
        && RETURN_NETWORKS.get(&Key::new(32, p.key.daddr)).is_some()
    {
        return Ok(TC_ACT_OK);
    }
    if p.key.proto == packet::TCP && !p.fragmented {
        let endpoint = LocalTcpKey {
            address: p.key.daddr,
            port: p.key.dport,
            _pad: 0,
        };
        if unsafe { LOCAL_TCP.get(&endpoint) }.is_some() && local_destination(ctx, p.key) {
            return Ok(TC_ACT_OK);
        }
    }
    // Later IP fragments have no transport tuple. Never forward them past an
    // unclassified proxy/reject policy; PMTU and TCP avoid fragmentation.
    if p.fragmented {
        return Err(());
    }
    if p.dhcp_bootstrap() {
        return Ok(TC_ACT_OK);
    }
    if p.key.dport == 53 && binding.is_none() {
        let local = if p.key.proto == packet::TCP && !p.pure_syn() {
            None
        } else {
            Some((config.lan_addr, config.dns_port))
        };
        let socket = lookup(ctx, p.key, local);
        return assign(ctx, socket, config.fwmark);
    }

    let now = unsafe { bpf_ktime_get_ns() };
    let mut established = SocketRef::empty();
    let mut cached = unsafe { FLOW.get(&p.key) }
        .copied()
        .filter(|entry| entry.cookie != 0);
    if p.pure_syn() && (handoff || cached.is_some_and(|entry| entry.closing() || entry.target >= 2))
    {
        let prior = lookup(ctx, p.key, None);
        let live = !handoff
            && !prior.is_null()
            && cached.is_some_and(|entry| socket_mark_target(prior.mark) == Some(entry.target));
        release(prior);
        if !live {
            if let Some(old) = cached {
                if let Some(current) = FLOW.get_ptr_mut(&p.key) {
                    let _ = atomic(unsafe { &mut (*current).cookie }).compare_exchange(
                        old.cookie,
                        0,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
                if let Some(meta) = SESSION_META.get_ptr_mut(&p.key) {
                    let _ = atomic(unsafe { &mut (*meta).cookie }).compare_exchange(
                        old.cookie,
                        0,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
            }
            cached = None;
        }
    }
    let created = cached.is_none();
    let mut flow = if let Some(entry) = cached {
        entry
    } else if p.key.proto == packet::UDP || p.pure_syn() {
        let mut entry = if let Some(target) = binding {
            FlowEntry::new(
                target,
                xgateway_common::RECOVERED_RULE,
                config.generation,
                now,
            )
        } else {
            let dns = unsafe { DNS_IP.get(&p.key.daddr) }.copied();
            let cidr = CIDR.get(&Key::new(32, p.key.daddr)).copied();
            new_flow(config, dns, cidr, now)
        };
        entry.cookie = next_cookie()?;
        FLOW.insert(&p.key, &entry, 0).map_err(|_| ())?;
        entry
    } else {
        // A socket's inherited SO_MARK recovers its group even when the original
        // FLOW entry was evicted. src_port is the original destination and cannot
        // identify the listening group of a transparent accepted TCP connection.
        established = lookup(ctx, p.key, None);
        let socket_mark = if established.is_null() {
            None
        } else {
            let mark = established.mark;
            match socket_mark_target(mark) {
                Some(_) => Some(mark),
                None => {
                    // A local socket without our marker must never be treated as
                    // one of our proxy listeners. It is not assignable here.
                    release(established);
                    established = SocketRef::empty();
                    None
                }
            }
        };
        let metadata = unsafe { SESSION_META.get(&p.key) }.copied().filter(|meta| {
            meta.cookie != 0 && Some(meta.target) == socket_mark.and_then(socket_mark_target)
        });
        if binding.is_some() && binding != socket_mark.and_then(socket_mark_target) {
            release(established);
            return Err(());
        }
        let mut entry = metadata.unwrap_or_else(|| recover_flow(config, socket_mark, now));
        entry.last_seen_ns = now;
        if entry.cookie == 0 {
            entry.cookie = match next_cookie() {
                Ok(cookie) => cookie,
                Err(()) => {
                    release(established);
                    return Err(());
                }
            };
        }
        if FLOW.insert(&p.key, &entry, 0).is_err() {
            release(established);
            return Err(());
        }
        entry
    };

    if flow.touch(now, p.fin()) && !p.rst() {
        // A failed last_seen refresh must not change an established decision.
        if let Some(current) = FLOW.get_ptr_mut(&p.key) {
            // Updating only the timestamp cannot resurrect an invalidated cookie.
            if unsafe { (*current).cookie } == flow.cookie {
                atomic(unsafe { &mut (*current).last_seen_ns })
                    .store(flow.last_seen_ns, Ordering::Relaxed);
            }
        }
    }
    if binding.is_none() {
        count(flow, u64::from(p.ip_len), created);
    }
    if flow.target >= 2 && p.key.proto == packet::TCP && !p.pure_syn() {
        if established.is_null() {
            established = lookup(ctx, p.key, None);
        }
        // Never associate a fixed proxy flow with an unrelated local socket.
        if !established.is_null() && socket_mark_target(established.mark) != Some(flow.target) {
            release(established);
            established = SocketRef::empty();
        }
    }
    let action = match flow_action(
        flow,
        p.key.proto,
        p.key.dport,
        p.pure_syn(),
        if binding.is_some() { 0 } else { config.flags },
        !established.is_null(),
    ) {
        Action::Pass => {
            release(established);
            Ok(TC_ACT_OK)
        }
        Action::Drop => {
            release(established);
            Ok(TC_ACT_SHOT)
        }
        Action::AssignListener(group) => {
            release(established);
            let port = *GROUP_PORT.get(group).ok_or(())?;
            if port == 0 {
                return Err(());
            }
            let socket = lookup(ctx, p.key, Some((config.lan_addr, port)));
            assign(ctx, socket, config.fwmark)
        }
        Action::AssignEstablished => assign(ctx, established, config.fwmark),
    };
    if p.rst() {
        if let Some(current) = FLOW.get_ptr_mut(&p.key) {
            let _ = atomic(unsafe { &mut (*current).cookie }).compare_exchange(
                flow.cookie,
                0,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
    }
    action
}

#[inline(always)]
fn count(flow: FlowEntry, bytes: u64, created: bool) {
    let key = StatsKey {
        generation: flow.generation,
        rule_id: flow.rule_id,
        target: flow.target,
    };
    if let Some(counter) = STATS.get_ptr_mut(&key) {
        unsafe {
            (*counter).packets = (*counter).packets.wrapping_add(1);
            (*counter).bytes = (*counter).bytes.wrapping_add(bytes);
            (*counter).flows_created = (*counter).flows_created.wrapping_add(u64::from(created));
        }
    } else {
        if STATS
            .insert(
                &key,
                &Stats {
                    packets: 1,
                    bytes,
                    flows_created: u64::from(created),
                },
                0,
            )
            .is_err()
        {
            // Global totals remain accountable if generation/rule keys exhaust
            // capacity. Attribution becomes incomplete, explicitly observable.
            if let Some(lost) = STATS_LOST.get_ptr_mut(0) {
                unsafe {
                    (*lost).packets = (*lost).packets.wrapping_add(1);
                    (*lost).bytes = (*lost).bytes.wrapping_add(bytes);
                    (*lost).flows_created = (*lost).flows_created.wrapping_add(u64::from(created));
                }
            }
        }
    }
}

#[inline(always)]
fn local_destination(ctx: &TcContext, key: FlowKey) -> bool {
    let ifindex =
        unsafe { (*ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>()).ingress_ifindex };
    local_destination_on(ctx, key, ifindex)
}

#[inline(always)]
fn local_destination_on(ctx: &TcContext, key: FlowKey, ifindex: u32) -> bool {
    let mut fib: FibLookup = unsafe { mem::zeroed() };
    fib.family = 2;
    fib.l4_protocol = packet::TCP;
    fib.sport = key.sport.to_be();
    fib.dport = key.dport.to_be();
    fib.ifindex = ifindex;
    fib.__bindgen_anon_3.ipv4_src = key.saddr;
    fib.__bindgen_anon_4.ipv4_dst = key.daddr;
    // RTN_LOCAL returns NOT_FWDED. A stale alias in LOCAL_TCP whose route has
    // become ordinary forwarding returns SUCCESS and cannot bypass proxy rules.
    unsafe {
        bpf_fib_lookup(
            ctx.as_ptr(),
            &mut fib,
            mem::size_of::<FibLookup>() as i32,
            BPF_FIB_LOOKUP_SKIP_NEIGH,
        ) == BPF_FIB_LKUP_RET_NOT_FWDED as i64
    }
}

#[derive(Clone, Copy)]
struct SocketRef {
    pointer: *mut bpf_sock,
    mark: u32,
}
impl SocketRef {
    #[inline(always)]
    fn empty() -> Self {
        Self {
            pointer: core::ptr::null_mut(),
            mark: 0,
        }
    }
    #[inline(always)]
    fn is_null(self) -> bool {
        self.pointer.is_null()
    }
}

#[inline(always)]
fn lookup(ctx: &TcContext, key: FlowKey, local: Option<(u32, u16)>) -> SocketRef {
    // The helper consumes a network-byte-order IPv4 tuple. Flow ports are host
    // order, while addresses retain the original bytes as stored in the map.
    let (daddr, dport) = local.unwrap_or((key.daddr, key.dport));
    let mut tuple: bpf_sock_tuple = unsafe { mem::zeroed() };
    unsafe {
        tuple.__bindgen_anon_1.ipv4.saddr = key.saddr;
        tuple.__bindgen_anon_1.ipv4.daddr = daddr;
        tuple.__bindgen_anon_1.ipv4.sport = key.sport.to_be();
        tuple.__bindgen_anon_1.ipv4.dport = dport.to_be();
        if key.proto == packet::TCP && local.is_none() {
            // Preserve request_sock for the third TCP handshake packet. The
            // full-socket lookup converts NEW_SYN_RECV to its listener; assigning
            // that listener instead of the request_sock resets the final ACK.
            let pointer = bpf_skc_lookup_tcp(ctx.as_ptr(), &mut tuple, 12, u64::MAX, 0);
            if pointer.is_null() {
                return SocketRef::empty();
            }
            let full = bpf_sk_fullsock(pointer);
            let mark = if !full.is_null() {
                // This is a borrowed view of the same acquired reference.
                (*full).mark
            } else if (*pointer).state == 12 {
                // TCP_NEW_SYN_RECV
                let listener = bpf_sk_lookup_tcp(ctx.as_ptr(), &mut tuple, 12, u64::MAX, 0);
                if listener.is_null() {
                    bpf_sk_release(pointer.cast());
                    return SocketRef::empty();
                }
                let mark = (*listener).mark;
                bpf_sk_release(listener.cast());
                mark
            } else {
                // TIME_WAIT has no live proxy socket to receive this packet.
                bpf_sk_release(pointer.cast());
                return SocketRef::empty();
            };
            SocketRef { pointer, mark }
        } else {
            let pointer = if key.proto == packet::TCP {
                bpf_sk_lookup_tcp(ctx.as_ptr(), &mut tuple, 12, u64::MAX, 0)
            } else {
                bpf_sk_lookup_udp(ctx.as_ptr(), &mut tuple, 12, u64::MAX, 0)
            };
            if pointer.is_null() {
                SocketRef::empty()
            } else {
                SocketRef {
                    pointer,
                    mark: (*pointer).mark,
                }
            }
        }
    }
}

#[inline(always)]
fn release(socket: SocketRef) {
    if !socket.is_null() {
        unsafe {
            bpf_sk_release(socket.pointer.cast());
        }
    }
}

#[inline(always)]
fn assign(ctx: &TcContext, socket: SocketRef, fwmark: u32) -> Result<i32, ()> {
    if socket.is_null() {
        return Err(());
    }
    let result = unsafe { bpf_sk_assign(ctx.as_ptr(), socket.pointer.cast::<c_void>(), 0) };
    release(socket);
    if result != 0 {
        return Err(());
    }
    unsafe {
        (*ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>()).mark = fwmark;
    }
    Ok(TC_ACT_OK)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
