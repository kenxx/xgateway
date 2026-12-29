//! Count at the client boundary, including software flowtable forwarding.
use super::*;
use xgateway_common::traffic::{CLIENT_TRAFFIC_CAPACITY, ClientTraffic, ClientTrafficKey};
use xgateway_common::traffic::{DESTINATION_TRAFFIC_CAPACITY, DestinationTrafficKey};

#[map]
static CLIENT_TRAFFIC: PerCpuHashMap<ClientTrafficKey, ClientTraffic> =
    PerCpuHashMap::with_max_entries(CLIENT_TRAFFIC_CAPACITY, 0);
#[map]
static CLIENT_TRAFFIC_LOST: PerCpuArray<ClientTraffic> = PerCpuArray::with_max_entries(1, 0);
#[map]
static DEST_TRAFFIC: PerCpuHashMap<DestinationTrafficKey, ClientTraffic> =
    PerCpuHashMap::with_max_entries(DESTINATION_TRAFFIC_CAPACITY, 0);
#[map]
static DEST_LOST: PerCpuArray<ClientTraffic> = PerCpuArray::with_max_entries(1, 0);

#[classifier]
pub fn xgateway_egress(ctx: TcContext) -> i32 {
    account(&ctx, false);
    -1
}

#[inline(never)]
pub(super) fn account(ctx: &TcContext, upload: bool) {
    let Some(p) = xgateway_common::traffic::parse(&Reader(ctx), upload) else {
        return;
    };
    account_packet(ctx, p, upload);
}

#[inline(never)]
pub(super) fn account_ingress(ctx: &TcContext, packet: packet::ParsedPacket) {
    if let Some(p) = xgateway_common::traffic::TrafficPacket::from_ingress(packet) {
        account_packet(ctx, p, true);
    }
}

#[inline(always)]
fn account_packet(ctx: &TcContext, p: xgateway_common::traffic::TrafficPacket, upload: bool) {
    let skb = unsafe { &*ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>() };
    // Keep both context accesses at fixed offsets. A conditional field load
    // lets LLVM select between context pointers, which TC's verifier rejects.
    let ingress_index = unsafe { core::ptr::read_volatile(&skb.ingress_ifindex) };
    let egress_index = unsafe { core::ptr::read_volatile(&skb.ifindex) };
    let ifindex = if upload { ingress_index } else { egress_index };
    let Some(config) = (unsafe { CONFIG.get(&ifindex).or_else(|| CONFIG.get(&0)) }) else {
        return;
    };
    let (client, remote) = if upload {
        (p.source, p.destination)
    } else {
        (p.destination, p.source)
    };
    let direct = LAN_PREFIXES.get(&Key::new(32, client)).is_some();
    let routed = config.flags & xgateway_common::RETURN_NETWORKS_ENABLED != 0
        && RETURN_NETWORKS
            .get(&Key::new(32, client))
            .is_some_and(|owner| *owner == ifindex);
    if (!direct && !routed)
        || LAN_PREFIXES.get(&Key::new(32, remote)).is_some()
        || (config.flags & xgateway_common::RETURN_NETWORKS_ENABLED != 0
            && RETURN_NETWORKS.get(&Key::new(32, remote)).is_some())
        || remote == config.lan_addr
        || (matches!(p.protocol, 6 | 17)
            && if upload {
                p.destination_port == 53
            } else {
                p.source_port == 53
            })
    {
        return;
    }
    // Local aliases (including a management address on WAN) are not Internet
    // traffic. Marked transparent packets still have a remote original target.
    let key = FlowKey {
        saddr: p.source,
        daddr: p.destination,
        sport: p.source_port,
        dport: p.destination_port,
        proto: p.protocol,
        _pad: [0; 3],
    };
    let client_to_remote = if upload {
        key
    } else {
        FlowKey {
            saddr: key.daddr,
            daddr: key.saddr,
            sport: key.dport,
            dport: key.sport,
            proto: key.proto,
            _pad: [0; 3],
        }
    };
    if local_destination_on(ctx, client_to_remote, ifindex) {
        return;
    }
    let key = ClientTrafficKey {
        ifindex,
        ip: client,
    };
    let existing = match CLIENT_TRAFFIC.get_ptr_mut(&key) {
        Some(counter) => Some(counter),
        None => {
            // Never replace a counter initialized concurrently on another CPU.
            let _ = CLIENT_TRAFFIC.insert(&key, &ClientTraffic::default(), 1);
            CLIENT_TRAFFIC.get_ptr_mut(&key)
        }
    };
    let bytes = p.bytes(skb.len, skb.gso_segs);
    let destination_key = DestinationTrafficKey {
        ifindex,
        ip: client,
        destination: remote,
    };
    let destination_counter = match DEST_TRAFFIC.get_ptr_mut(&destination_key) {
        Some(counter) => Some(counter),
        None => {
            let _ = DEST_TRAFFIC.insert(&destination_key, &ClientTraffic::default(), 1);
            DEST_TRAFFIC.get_ptr_mut(&destination_key)
        }
    }
    .or_else(|| DEST_LOST.get_ptr_mut(0));
    if let Some(counter) = destination_counter {
        unsafe {
            if upload {
                (*counter).upload = (*counter).upload.wrapping_add(bytes);
            } else {
                (*counter).download = (*counter).download.wrapping_add(bytes);
            }
        }
    }
    let (counter, known) = match existing {
        Some(counter) => (Some(counter), true),
        None => (CLIENT_TRAFFIC_LOST.get_ptr_mut(0), false),
    };
    if let Some(counter) = counter {
        unsafe {
            if upload {
                (*counter).upload = (*counter).upload.wrapping_add(bytes);
            } else {
                (*counter).download = (*counter).download.wrapping_add(bytes);
            }
            if known {
                (*counter).mac = if direct { p.mac } else { [0; 6] };
                (*counter).last_seen_ns = bpf_ktime_get_ns();
            }
        }
    }
}
