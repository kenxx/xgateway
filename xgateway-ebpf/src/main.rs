#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    bindings::{TC_ACT_OK, TC_ACT_SHOT, bpf_sock, bpf_sock_tuple},
    helpers::{
        bpf_ktime_get_ns, bpf_sk_assign, bpf_sk_fullsock, bpf_sk_lookup_tcp, bpf_sk_lookup_udp,
        bpf_sk_release, bpf_skb_load_bytes, bpf_skc_lookup_tcp,
    },
    macros::{classifier, map},
    maps::{Array, LpmTrie, LruHashMap, PerCpuHashMap, lpm_trie::Key},
    programs::TcContext,
};
use core::{ffi::c_void, mem};
use xgateway_common::{
    Action, CidrEntry, Config, DnsEntry, FlowEntry, FlowKey, MAX_GROUPS, Stats, StatsKey,
    flow_action, new_flow,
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
static CONFIG: Array<Config> = Array::with_max_entries(1, 0);
#[map]
static STATS: PerCpuHashMap<StatsKey, Stats> = PerCpuHashMap::with_max_entries(8_192, 0);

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

#[classifier]
pub fn xgateway_ingress(ctx: TcContext) -> i32 {
    match ingress(&ctx) {
        Ok(action) => action,
        Err(()) => TC_ACT_SHOT,
    }
}

#[inline(always)]
fn ingress(ctx: &TcContext) -> Result<i32, ()> {
    let p = match packet::parse(&Reader(ctx)) {
        Ok(p) => p,
        Err(ParseError::Unsupported) => return Ok(TC_ACT_OK),
        Err(_) => return Err(()),
    };
    let config = *CONFIG.get(0).ok_or(())?;
    if p.key.daddr == config.lan_addr {
        return Ok(TC_ACT_OK);
    }
    // Later IP fragments have no transport tuple. Never forward them past an
    // unclassified proxy/reject policy; PMTU and TCP avoid fragmentation.
    if p.fragmented {
        return Err(());
    }
    if p.dhcp_bootstrap() {
        return Ok(TC_ACT_OK);
    }
    if p.key.dport == 53 {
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
    let mut flow = if let Some(entry) = unsafe { FLOW.get(&p.key) } {
        *entry
    } else if p.key.proto == packet::UDP || p.pure_syn() {
        let dns = unsafe { DNS_IP.get(&p.key.daddr) }.copied();
        let cidr = CIDR.get(&Key::new(32, p.key.daddr)).copied();
        let entry = new_flow(config, dns, cidr, now);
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
        let entry = recover_flow(config, socket_mark, now);
        if FLOW.insert(&p.key, &entry, 0).is_err() {
            release(established);
            return Err(());
        }
        entry
    };

    if flow.touch(now, p.fin()) && !p.rst() {
        // A failed last_seen refresh must not change an established decision.
        let _ = FLOW.insert(&p.key, &flow, 0);
    }
    count(flow, ctx.len() as u64);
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
        config.flags,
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
        let _ = FLOW.remove(&p.key);
    }
    action
}

#[inline(always)]
fn count(flow: FlowEntry, bytes: u64) {
    let key = StatsKey {
        rule_id: flow.rule_id,
        target: flow.target,
    };
    if let Some(counter) = STATS.get_ptr_mut(&key) {
        unsafe {
            (*counter).packets = (*counter).packets.wrapping_add(1);
            (*counter).bytes = (*counter).bytes.wrapping_add(bytes);
        }
    } else {
        let _ = STATS.insert(&key, &Stats { packets: 1, bytes }, 0);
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
