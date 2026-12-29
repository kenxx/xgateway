#![no_std]

pub mod packet;
pub mod traffic;

pub type Target = u16;
pub const DIRECT: Target = 0;
pub const REJECT: Target = 1;
pub const MAX_GROUPS: u32 = 64;
pub const MAX_DHCP_EGRESS: u32 = 4_096;
pub const BLOCK_QUIC: u32 = 1;
pub const DHCP_EGRESS_ENABLED: u32 = 1 << 1;
pub const INTERNAL_ROUTES_ENABLED: u32 = 1 << 2;
pub const RETURN_NETWORKS_ENABLED: u32 = 1 << 3;
pub const MAX_INTERNAL_ROUTES_PER_LAN: u32 = 128;
pub const MAX_INTERNAL_ROUTES: u32 = MAX_LANS * MAX_INTERNAL_ROUTES_PER_LAN;

/// Interface identity precedes the address in the LPM key on every architecture.
#[inline(always)]
pub fn internal_route_key(ifindex: u32, address: u32) -> [u8; 8] {
    let ifindex = ifindex.to_be_bytes();
    let address = address.to_ne_bytes();
    [
        ifindex[0], ifindex[1], ifindex[2], ifindex[3], address[0], address[1], address[2],
        address[3],
    ]
}
pub const CLOSING: u64 = 1 << 63;
pub const TIME_MASK: u64 = !CLOSING;
pub const REFRESH_NS: u64 = 1_000_000_000;
pub const FIN_TIMEOUT_NS: u64 = 60_000_000_000;
pub const RECOVERED_RULE: u16 = u16::MAX;
pub const FLOW_LOCK_BUCKETS: u32 = 65_536;
const GROUP_SOCKET_MARK: u32 = 0x5847_0000;

/// Maps store addresses as their four bytes on the wire, including on LE hosts.
pub const fn ipv4_key(octets: [u8; 4]) -> u32 {
    u32::from_ne_bytes(octets)
}

pub const fn dhcp_egress_key(ifindex: u32, address: u32) -> u64 {
    ((ifindex as u64) << 32) | address as u64
}
pub const fn group_target(group: u32) -> Target {
    group as Target + 2
}
pub const fn target_group(target: Target) -> Option<u32> {
    if target >= 2 && target < MAX_GROUPS as u16 + 2 {
        Some((target - 2) as u32)
    } else {
        None
    }
}
/// Set SO_MARK on transparent listeners; Linux inherits it onto accepted sockets.
/// This lets the data plane recover the original group after FLOW LRU eviction.
pub const fn group_socket_mark(target: Target) -> u32 {
    GROUP_SOCKET_MARK | target as u32
}
pub const fn socket_mark_target(mark: u32) -> Option<Target> {
    let target = (mark & 0xffff) as Target;
    if mark & 0xffff_0000 == GROUP_SOCKET_MARK && target_group(target).is_some() {
        Some(target)
    } else {
        None
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsEntry {
    pub target: Target,
    pub rule_id: u16,
    pub generation: u32,
    pub expire_ns: u64,
}
impl DnsEntry {
    pub const fn new_at_generation(
        target: Target,
        rule_id: u16,
        expire_ns: u64,
        generation: u32,
    ) -> Self {
        Self {
            target,
            rule_id,
            generation,
            expire_ns,
        }
    }
    pub const fn new(target: Target, rule_id: u16, expire_ns: u64) -> Self {
        Self {
            target,
            rule_id,
            generation: 0,
            expire_ns,
        }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CidrEntry {
    pub target: Target,
    pub rule_id: u16,
    pub generation: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CidrPrefix {
    pub prefix_len: u32,
    pub address: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LocalTcpKey {
    pub address: u32,
    pub port: u16,
    pub _pad: u16,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub saddr: u32,
    pub daddr: u32,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}
/// Packet publication and conditional control mutations share this bucket.
/// Collisions serialize unrelated tuples without changing their identities.
pub const fn flow_lock_index(key: FlowKey) -> u32 {
    let mut hash = key.saddr ^ key.daddr.rotate_left(13);
    hash ^= (key.sport as u32) << 16 | key.dport as u32;
    hash ^= (key.proto as u32).wrapping_mul(0x9e37_79b9);
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x85eb_ca6b);
    hash ^= hash >> 13;
    hash & (FLOW_LOCK_BUCKETS - 1)
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowEntry {
    pub target: Target,
    pub rule_id: u16,
    pub generation: u32,
    pub last_seen_ns: u64,
    /// Nonzero, monotonically allocated incarnation. Zero is an invalidated tombstone.
    pub cookie: u64,
}
impl FlowEntry {
    pub const fn new(target: Target, rule_id: u16, generation: u32, now_ns: u64) -> Self {
        Self {
            target,
            rule_id,
            generation,
            last_seen_ns: now_ns & TIME_MASK,
            cookie: 0,
        }
    }
    pub const fn closing(self) -> bool {
        self.last_seen_ns & CLOSING != 0
    }
    pub const fn timestamp(self) -> u64 {
        self.last_seen_ns & TIME_MASK
    }
    /// FIN time is retained until cleanup: later ACKs cannot extend closing life.
    pub fn touch(&mut self, now_ns: u64, fin: bool) -> bool {
        if self.closing() {
            return false;
        }
        if fin {
            self.last_seen_ns = (now_ns & TIME_MASK) | CLOSING;
            return true;
        }
        if now_ns.saturating_sub(self.timestamp()) >= REFRESH_NS {
            self.last_seen_ns = now_ns & TIME_MASK;
            return true;
        }
        false
    }
    pub const fn expired(self, proto: u8, now_ns: u64, tcp_idle_ns: u64, udp_idle_ns: u64) -> bool {
        let timeout = if self.closing() {
            FIN_TIMEOUT_NS
        } else if proto == packet::TCP {
            tcp_idle_ns
        } else {
            udp_idle_ns
        };
        now_ns.saturating_sub(self.timestamp()) >= timeout
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub lan_addr: u32,
    pub dns_port: u16,
    pub default_target: Target,
    pub flags: u32,
    pub generation: u32,
    pub fwmark: u32,
    pub default_rule_id: u16,
    pub _pad: u16,
}

/// Maximum number of independently addressed LAN ingress interfaces.
pub const MAX_LANS: u32 = 32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StatsKey {
    pub generation: u32,
    pub rule_id: u16,
    pub target: Target,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub packets: u64,
    pub bytes: u64,
    pub flows_created: u64,
}

pub const fn new_flow(
    config: Config,
    dns: Option<DnsEntry>,
    cidr: Option<CidrEntry>,
    now_ns: u64,
) -> FlowEntry {
    if let Some(entry) = dns
        && entry.expire_ns > now_ns
    {
        return FlowEntry::new(
            entry.target,
            entry.rule_id,
            if entry.generation == 0 {
                config.generation
            } else {
                entry.generation
            },
            now_ns,
        );
    }
    if let Some(entry) = cidr {
        return FlowEntry::new(
            entry.target,
            entry.rule_id,
            if entry.generation == 0 {
                config.generation
            } else {
                entry.generation
            },
            now_ns,
        );
    }
    FlowEntry::new(
        config.default_target,
        config.default_rule_id,
        config.generation,
        now_ns,
    )
}

pub const fn recover_flow(_config: Config, socket_mark: Option<u32>, now_ns: u64) -> FlowEntry {
    let target = match socket_mark {
        Some(mark) => match socket_mark_target(mark) {
            Some(target) => target,
            None => DIRECT,
        },
        None => DIRECT,
    };
    FlowEntry::new(target, RECOVERED_RULE, 0, now_ns)
}

/// Guards are never evicted or expired. A released slot can be reclaimed by the
/// serialized control program, while CLOSED remains until an active classifier
/// successfully handles a fresh SYN. The protection hook survives daemon death.
pub const GUARD_CAPACITY: u32 = 65_536;
pub const GUARD_TERMINATING: u64 = 1;
pub const GUARD_CLOSED: u64 = 2;
pub const GUARD_RELEASED: u64 = 3;
pub const COOKIE_MAX: u64 = u64::MAX >> 2;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpGuard {
    /// cookie << 2 | state, changed with a kernel atomic CAS.
    pub state_cookie: u64,
    pub owner: u64,
    /// Original decision survives FLOW eviction while a reservation is pending.
    pub target: Target,
    pub rule_id: u16,
    pub generation: u32,
    pub last_seen_ns: u64,
}
impl TcpGuard {
    pub const fn new(cookie: u64, state: u64, owner: u64) -> Self {
        Self {
            state_cookie: (cookie << 2) | state,
            owner,
            target: DIRECT,
            rule_id: RECOVERED_RULE,
            generation: 0,
            last_seen_ns: 0,
        }
    }
    pub const fn for_flow(flow: FlowEntry, state: u64, owner: u64) -> Self {
        Self {
            state_cookie: (flow.cookie << 2) | state,
            owner,
            target: flow.target,
            rule_id: flow.rule_id,
            generation: flow.generation,
            last_seen_ns: flow.last_seen_ns,
        }
    }
    pub const fn recovery(self) -> FlowEntry {
        FlowEntry {
            target: self.target,
            rule_id: self.rule_id,
            generation: self.generation,
            last_seen_ns: self.last_seen_ns,
            cookie: self.cookie(),
        }
    }
    pub const fn cookie(self) -> u64 {
        self.state_cookie >> 2
    }
    pub const fn state(self) -> u64 {
        self.state_cookie & 3
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuardMeta {
    pub next_cookie: u64,
    pub next_owner: u64,
}
pub const CONTROL_INVALIDATE: u32 = 1;
pub const CONTROL_RESERVE: u32 = 2;
pub const CONTROL_CLOSE: u32 = 3;
pub const CONTROL_RECOVER: u32 = 4;
pub const CONTROL_RECLAIM: u32 = 5;
pub const CONTROL_OWNER: u32 = 6;
pub const CONTROL_REGISTER: u32 = 7;
pub const CONTROL_RECLAIM_SESSION: u32 = 8;
pub const CONTROL_UNREGISTER: u32 = 9;
pub const CONTROL_EVICT: u32 = 10;
pub const CONTROL_CANCEL: u32 = 11;
pub const CONTROL_EXPIRE: u32 = 12;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowCommand {
    pub key: FlowKey,
    pub cookie: u64,
    pub owner: u64,
    pub previous_owner: u64,
    /// Expiry commands compare the sampled timestamp and deadline under FlowLock.
    pub expected_last_seen_ns: u64,
    pub now_ns: u64,
    pub tcp_idle_ns: u64,
    pub udp_idle_ns: u64,
    pub operation: u32,
    pub _pad: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Pass,
    Drop,
    AssignListener(u32),
    AssignEstablished,
}
pub const fn flow_action(
    flow: FlowEntry,
    proto: u8,
    dport: u16,
    pure_syn: bool,
    flags: u32,
    established: bool,
) -> Action {
    if flow.target == DIRECT {
        return Action::Pass;
    }
    if flow.target == REJECT {
        return Action::Drop;
    }
    let Some(group) = target_group(flow.target) else {
        return Action::Drop;
    };
    if proto == packet::UDP && dport == 443 && flags & BLOCK_QUIC != 0 {
        return Action::Drop;
    }
    if proto == packet::UDP || pure_syn {
        return Action::AssignListener(group);
    }
    if established {
        Action::AssignEstablished
    } else {
        Action::Drop
    }
}

#[cfg(feature = "aya")]
mod pod {
    // Every ABI structure above has explicit padding and only POD fields.
    unsafe impl aya::Pod for super::DnsEntry {}
    unsafe impl aya::Pod for super::CidrEntry {}
    unsafe impl aya::Pod for super::LocalTcpKey {}
    unsafe impl aya::Pod for super::FlowKey {}
    unsafe impl aya::Pod for super::FlowEntry {}
    unsafe impl aya::Pod for super::Config {}
    unsafe impl aya::Pod for super::StatsKey {}
    unsafe impl aya::Pod for super::Stats {}
    unsafe impl aya::Pod for super::TcpGuard {}
    unsafe impl aya::Pod for super::GuardMeta {}
    unsafe impl aya::Pod for super::FlowCommand {}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn abi_has_no_implicit_padding() {
        assert_eq!(core::mem::size_of::<DnsEntry>(), 16);
        assert_eq!(core::mem::size_of::<CidrEntry>(), 8);
        assert_eq!(core::mem::size_of::<FlowKey>(), 16);
        assert_eq!(core::mem::size_of::<LocalTcpKey>(), 8);
        assert_eq!(core::mem::size_of::<FlowEntry>(), 24);
        assert_eq!(core::mem::size_of::<Config>(), 24);
        assert_eq!(core::mem::offset_of!(DnsEntry, expire_ns), 8);
        assert_eq!(core::mem::size_of::<StatsKey>(), 8);
        assert_eq!(core::mem::size_of::<TcpGuard>(), 32);
        assert_eq!(core::mem::size_of::<FlowCommand>(), 80);
        assert_eq!(core::mem::offset_of!(FlowEntry, cookie), 16);
    }
    #[test]
    fn termination_guard_encoding_preserves_full_cookie_and_owner() {
        for cookie in [1, 19, COOKIE_MAX] {
            for state in [GUARD_TERMINATING, GUARD_CLOSED, GUARD_RELEASED] {
                let guard = TcpGuard::new(cookie, state, 82);
                assert_eq!(
                    (guard.cookie(), guard.state(), guard.owner),
                    (cookie, state, 82)
                );
            }
        }
        let old = StatsKey {
            generation: 8,
            rule_id: 3,
            target: 2,
        };
        let current = StatsKey {
            generation: 9,
            ..old
        };
        assert_ne!(
            old, current,
            "old FLOW counters must not alias a reindexed rule"
        );
    }
    #[test]
    fn dns_ttl_then_cidr_then_match() {
        let config = Config {
            default_target: REJECT,
            default_rule_id: 5,
            generation: 8,
            ..Config::default()
        };
        let dns = DnsEntry::new(2, 1, 10);
        let cidr = CidrEntry {
            target: DIRECT,
            rule_id: 3,
            generation: 8,
        };
        assert_eq!(new_flow(config, Some(dns), Some(cidr), 9).target, 2);
        assert_eq!(new_flow(config, Some(dns), Some(cidr), 10).target, DIRECT);
        let default = new_flow(config, Some(dns), None, 10);
        assert_eq!(
            (default.target, default.rule_id, default.generation),
            (REJECT, 5, 8)
        );
    }
    #[test]
    fn classification_generation_comes_from_matched_entry_during_publication() {
        let old_config = Config {
            generation: 3,
            default_target: DIRECT,
            ..Config::default()
        };
        let new_dns = DnsEntry::new_at_generation(2, 7, 100, 4);
        let new_cidr = CidrEntry {
            target: 2,
            rule_id: 8,
            generation: 4,
        };
        assert_eq!(new_flow(old_config, Some(new_dns), None, 1).generation, 4);
        assert_eq!(new_flow(old_config, None, Some(new_cidr), 1).generation, 4);
        let next_config = Config {
            generation: 4,
            ..old_config
        };
        let old_dns = DnsEntry::new_at_generation(2, 1, 100, 3);
        assert_eq!(new_flow(next_config, Some(old_dns), None, 1).generation, 3);
        assert_eq!(new_flow(next_config, None, None, 1).generation, 4);
    }
    #[test]
    fn fixed_flows_do_not_reclassify_when_rules_change() {
        let flow = FlowEntry::new(4, 7, 1, 0);
        let changed = Config {
            default_target: DIRECT,
            generation: 2,
            ..Config::default()
        };
        assert_eq!(new_flow(changed, None, None, 1).target, DIRECT);
        assert_eq!(
            flow_action(flow, packet::TCP, 443, false, 0, true),
            Action::AssignEstablished
        );
        assert_eq!(
            flow_action(flow, packet::TCP, 443, false, 0, false),
            Action::Drop
        );
        assert_eq!(flow.generation, 1);
    }
    #[test]
    fn rejection_and_quic_never_fall_back_to_direct() {
        assert_eq!(
            flow_action(
                FlowEntry::new(REJECT, 0, 0, 0),
                packet::TCP,
                80,
                true,
                0,
                false
            ),
            Action::Drop
        );
        assert_eq!(
            flow_action(
                FlowEntry::new(2, 0, 0, 0),
                packet::UDP,
                443,
                false,
                BLOCK_QUIC,
                false
            ),
            Action::Drop
        );
        assert_eq!(
            flow_action(
                FlowEntry::new(2, 0, 0, 0),
                packet::UDP,
                53,
                false,
                BLOCK_QUIC,
                false
            ),
            Action::AssignListener(0)
        );
    }
    #[test]
    fn closing_clock_is_not_refreshed() {
        let mut flow = FlowEntry::new(2, 1, 0, 0);
        assert!(!flow.touch(REFRESH_NS - 1, false));
        assert!(flow.touch(REFRESH_NS, false));
        assert!(flow.touch(2 * REFRESH_NS, true));
        assert!(!flow.touch(50 * REFRESH_NS, false));
        assert!(!flow.expired(
            packet::TCP,
            61 * REFRESH_NS,
            1_000 * REFRESH_NS,
            180 * REFRESH_NS
        ));
        assert!(flow.expired(
            packet::TCP,
            62 * REFRESH_NS,
            1_000 * REFRESH_NS,
            180 * REFRESH_NS
        ));
    }
    #[test]
    fn listener_mark_recovers_the_original_group() {
        for group in 0..MAX_GROUPS {
            let target = group_target(group);
            assert_eq!(socket_mark_target(group_socket_mark(target)), Some(target));
        }
        assert_eq!(socket_mark_target(1), None);
        assert_eq!(socket_mark_target(group_socket_mark(DIRECT)), None);
    }
    #[test]
    fn evicted_proxy_and_preexisting_direct_tcp_flows_recover_without_current_rules() {
        let config = Config {
            default_target: REJECT,
            generation: 4,
            ..Config::default()
        };
        let proxy = recover_flow(config, Some(group_socket_mark(7)), 123);
        assert_eq!(
            (proxy.target, proxy.rule_id, proxy.generation),
            (7, RECOVERED_RULE, 0)
        );
        let direct = recover_flow(config, None, 123);
        assert_eq!(direct.target, DIRECT);
        assert_eq!(recover_flow(config, Some(100), 123).target, DIRECT);
    }
    #[test]
    fn protocol_idle_timeout_is_independent_of_generation() {
        let flow = FlowEntry::new(DIRECT, 1, 100, 200);
        assert!(!flow.expired(packet::UDP, 379, 1000, 180));
        assert!(flow.expired(packet::UDP, 380, 1000, 180));
        assert!(!flow.expired(packet::TCP, 1199, 1000, 180));
        assert!(flow.expired(packet::TCP, 1200, 1000, 180));
    }
    #[test]
    fn flow_lock_bucket_is_shared_and_bounded() {
        let key = FlowKey {
            saddr: ipv4_key([10, 88, 0, 2]),
            daddr: ipv4_key([10, 99, 0, 2]),
            sport: 55000,
            dport: 8080,
            proto: packet::TCP,
            _pad: [0; 3],
        };
        assert_eq!(flow_lock_index(key), flow_lock_index(key));
        for port in 0..=u16::MAX {
            assert!(flow_lock_index(FlowKey { sport: port, ..key }) < FLOW_LOCK_BUCKETS);
        }
        assert_ne!(
            flow_lock_index(key),
            flow_lock_index(FlowKey {
                proto: packet::UDP,
                ..key
            })
        );
    }
}
