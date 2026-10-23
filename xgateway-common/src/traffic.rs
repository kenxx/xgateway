//! LAN-side IPv4 accounting, independent of routing and proxy decisions.
use crate::{ipv4_key, packet::PacketReader};

pub const CLIENT_TRAFFIC_CAPACITY: u32 = 16_384;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClientTrafficKey {
    pub ifindex: u32,
    pub ip: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientTraffic {
    pub upload: u64,
    pub download: u64,
    pub last_seen_ns: u64,
    pub mac: [u8; 6],
    pub _pad: [u8; 2],
}

pub struct TrafficPacket {
    pub source: u32,
    pub destination: u32,
    pub mac: [u8; 6],
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub ip_len: u32,
    pub l3_offset: u32,
    pub headers: u32,
}

/// Unlike the classifier parser, accounting includes ICMP and other IPv4
/// protocols. Headers are read through skb_load_bytes, including nonlinear skbs.
#[inline(always)]
pub fn parse(reader: &(impl PacketReader + ?Sized), upload: bool) -> Option<TrafficPacket> {
    let mut ethernet = [0u8; 14];
    if !reader.read(0, &mut ethernet) {
        return None;
    }
    let mut kind = u16::from_be_bytes([ethernet[12], ethernet[13]]);
    let mut offset = 14;
    for _ in 0..2 {
        if kind == 0x8100 || kind == 0x88a8 {
            let mut vlan = [0u8; 4];
            if !reader.read(offset, &mut vlan) {
                return None;
            }
            kind = u16::from_be_bytes([vlan[2], vlan[3]]);
            offset += 4;
        }
    }
    if kind != 0x0800 {
        return None;
    }
    let mut ip = [0u8; 20];
    if !reader.read(offset, &mut ip) || ip[0] >> 4 != 4 || ip[0] & 15 < 5 {
        return None;
    }
    let ihl = u32::from(ip[0] & 15) * 4;
    let ip_len = u32::from(u16::from_be_bytes([ip[2], ip[3]]));
    if ip_len < ihl {
        return None;
    }
    let mut last = [0u8; 1];
    if !reader.read(offset + ip_len as usize - 1, &mut last) {
        return None;
    }
    let mut result = TrafficPacket {
        source: ipv4_key([ip[12], ip[13], ip[14], ip[15]]),
        destination: ipv4_key([ip[16], ip[17], ip[18], ip[19]]),
        mac: [0; 6],
        protocol: ip[9],
        source_port: 0,
        destination_port: 0,
        ip_len,
        l3_offset: offset as u32,
        headers: ihl,
    };
    let mac_offset = if upload { 6 } else { 0 };
    result
        .mac
        .copy_from_slice(&ethernet[mac_offset..mac_offset + 6]);
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff == 0 && matches!(ip[9], 6 | 17) {
        let mut ports = [0u8; 4];
        if !reader.read(offset + ihl as usize, &mut ports) {
            return None;
        }
        result.source_port = u16::from_be_bytes([ports[0], ports[1]]);
        result.destination_port = u16::from_be_bytes([ports[2], ports[3]]);
        if ip[9] == 6 {
            let mut flags = [0u8; 1];
            if !reader.read(offset + ihl as usize + 12, &mut flags) || flags[0] >> 4 < 5 {
                return None;
            }
            result.headers += u32::from(flags[0] >> 4) * 4;
        } else {
            result.headers += 8;
        }
    }
    Some(result)
}

impl TrafficPacket {
    #[inline(always)]
    pub fn bytes(&self, skb_len: u32, gso_segs: u32) -> u64 {
        // A GRO/GSO skb contains one copy of the headers. Account for headers
        // repeated on the wire without counting Ethernet/VLAN framing or padding.
        if gso_segs > 1 {
            u64::from(skb_len.saturating_sub(self.l3_offset))
                + u64::from(gso_segs - 1) * u64::from(self.headers)
        } else {
            u64::from(self.ip_len)
        }
    }
}

#[cfg(feature = "aya")]
unsafe impl aya::Pod for ClientTrafficKey {}
#[cfg(feature = "aya")]
unsafe impl aya::Pod for ClientTraffic {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accounts_icmp_vlan_direction_and_segmentation() {
        let mut frame = [0u8; 70];
        frame[..12].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        frame[12..18].copy_from_slice(&[0x81, 0, 0, 7, 8, 0]);
        frame[18] = 0x45;
        frame[20..22].copy_from_slice(&52u16.to_be_bytes());
        frame[27] = 1;
        let packet = parse(frame.as_slice(), true).unwrap();
        assert_eq!(packet.mac, [7, 8, 9, 10, 11, 12]);
        assert_eq!(packet.bytes(70, 1), 52);
        assert_eq!(
            parse(frame.as_slice(), false).unwrap().mac,
            [1, 2, 3, 4, 5, 6]
        );
        frame[27] = 6;
        frame[50] = 0x50;
        let packet = parse(frame.as_slice(), true).unwrap();
        assert_eq!(packet.bytes(1078, 2), 1100);
        frame[16] = 0x86;
        frame[17] = 0xdd;
        assert!(parse(frame.as_slice(), true).is_none());
    }
}
