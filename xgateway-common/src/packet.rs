use crate::{FlowKey, ipv4_key};
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

pub trait PacketReader {
    fn read(&self, offset: usize, out: &mut [u8]) -> bool;
}
impl PacketReader for [u8] {
    #[inline(always)]
    fn read(&self, offset: usize, out: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(out.len()) else {
            return false;
        };
        let Some(bytes) = self.get(offset..end) else {
            return false;
        };
        out.copy_from_slice(bytes);
        true
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub key: FlowKey,
    pub tcp_flags: u8,
    pub fragmented: bool,
    pub ip_len: u16,
}

/// Keep classification arguments small: accounting metadata is not carried
/// through the classifier's BPF call frames or stored in a map.
#[derive(Clone, Copy, Debug)]
pub struct ParsedPacket {
    pub packet: Packet,
    pub l3_offset: u16,
    pub headers: u16,
    pub source_mac: [u8; 6],
}
impl Packet {
    pub const fn pure_syn(self) -> bool {
        self.key.proto == TCP && self.tcp_flags & (SYN | ACK | FIN | RST) == SYN
    }
    pub const fn fin(self) -> bool {
        self.key.proto == TCP && self.tcp_flags & FIN != 0
    }
    pub const fn rst(self) -> bool {
        self.key.proto == TCP && self.tcp_flags & RST != 0
    }
    /// DHCP discover/rebinding must reach the local server before MATCH policy.
    /// Unicast renewals to the gateway are already covered by the LAN bypass.
    pub const fn dhcp_bootstrap(self) -> bool {
        self.key.proto == UDP
            && self.key.sport == 68
            && self.key.dport == 67
            && (self.key.saddr == 0 || self.key.daddr == u32::MAX)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    Truncated,
    Malformed,
    Unsupported,
}

#[inline(always)]
pub fn parse(reader: &(impl PacketReader + ?Sized)) -> Result<Packet, ParseError> {
    parse_ingress(reader).map(|parsed| parsed.packet)
}

#[inline(always)]
pub fn parse_ingress(reader: &(impl PacketReader + ?Sized)) -> Result<ParsedPacket, ParseError> {
    let mut ethernet = [0u8; 14];
    if !reader.read(0, &mut ethernet) {
        return Err(ParseError::Truncated);
    }
    let mut ether_type = u16::from_be_bytes([ethernet[12], ethernet[13]]);
    let mut offset = 14;
    // Linux normally strips the VLAN header, but QinQ and unstripped frames work.
    for _ in 0..2 {
        if ether_type == 0x8100 || ether_type == 0x88a8 {
            let mut vlan = [0u8; 4];
            if !reader.read(offset, &mut vlan) {
                return Err(ParseError::Truncated);
            }
            ether_type = u16::from_be_bytes([vlan[2], vlan[3]]);
            offset += 4;
        }
    }
    if ether_type != 0x0800 {
        return Err(ParseError::Unsupported);
    }
    let mut ip = [0u8; 20];
    if !reader.read(offset, &mut ip) {
        return Err(ParseError::Truncated);
    }
    if ip[0] >> 4 != 4 || ip[0] & 15 < 5 {
        return Err(ParseError::Malformed);
    }
    let ip_header_len = (ip[0] & 15) as usize * 4;
    let ip_len = u16::from_be_bytes([ip[2], ip[3]]);
    if (ip_len as usize) < ip_header_len {
        return Err(ParseError::Malformed);
    }
    if ip[9] != TCP && ip[9] != UDP {
        return Err(ParseError::Unsupported);
    }
    let fragments = u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0;
    let mut parsed = ParsedPacket {
        packet: Packet {
            key: FlowKey {
                saddr: ipv4_key([ip[12], ip[13], ip[14], ip[15]]),
                daddr: ipv4_key([ip[16], ip[17], ip[18], ip[19]]),
                sport: 0,
                dport: 0,
                proto: ip[9],
                _pad: [0; 3],
            },
            tcp_flags: 0,
            fragmented: fragments,
            ip_len,
        },
        l3_offset: offset as u16,
        headers: ip_header_len as u16,
        source_mac: ethernet[6..12].try_into().unwrap(),
    };
    let packet = &mut parsed.packet;
    if fragments {
        return Ok(parsed);
    }
    offset += ip_header_len;
    if packet.key.proto == TCP {
        let mut tcp = [0u8; 20];
        if !reader.read(offset, &mut tcp) {
            return Err(ParseError::Truncated);
        }
        if tcp[12] >> 4 < 5 || (ip_len as usize) < ip_header_len + (tcp[12] >> 4) as usize * 4 {
            return Err(ParseError::Malformed);
        }
        packet.key.sport = u16::from_be_bytes([tcp[0], tcp[1]]);
        packet.key.dport = u16::from_be_bytes([tcp[2], tcp[3]]);
        packet.tcp_flags = tcp[13];
        parsed.headers += u16::from(tcp[12] >> 4) * 4;
    } else {
        let mut udp = [0u8; 8];
        if !reader.read(offset, &mut udp) {
            return Err(ParseError::Truncated);
        }
        let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if udp_len < 8 || udp_len > ip_len as usize - ip_header_len {
            return Err(ParseError::Malformed);
        }
        packet.key.sport = u16::from_be_bytes([udp[0], udp[1]]);
        packet.key.dport = u16::from_be_bytes([udp[2], udp[3]]);
        parsed.headers += 8;
    }
    // Verify the total IPv4 payload is actually present, including header options.
    let mut last = [0u8; 1];
    if !reader.read(offset - ip_header_len + ip_len as usize - 1, &mut last) {
        return Err(ParseError::Truncated);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tcp() -> [u8; 54] {
        let mut p = [0; 54];
        p[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        p[14] = 0x45;
        p[16..18].copy_from_slice(&40u16.to_be_bytes());
        p[23] = TCP;
        p[26..30].copy_from_slice(&[10, 0, 0, 2]);
        p[30..34].copy_from_slice(&[8, 8, 8, 8]);
        p[34..36].copy_from_slice(&40000u16.to_be_bytes());
        p[36..38].copy_from_slice(&443u16.to_be_bytes());
        p[46] = 0x50;
        p[47] = SYN;
        p
    }
    #[test]
    fn tcp_syn_and_padding() {
        let bytes = tcp();
        let p = parse(bytes.as_slice()).unwrap();
        assert!(p.pure_syn());
        assert_eq!(p.key.dport, 443);
        assert_eq!(p.key.sport, 40000);
        assert_eq!(p.key.saddr.to_ne_bytes(), [10, 0, 0, 2]);
        assert_eq!(p.key._pad, [0; 3]);
    }
    #[test]
    fn syn_ack_is_not_a_new_connection() {
        let mut bytes = tcp();
        bytes[47] |= ACK;
        assert!(!parse(bytes.as_slice()).unwrap().pure_syn());
    }
    #[test]
    fn closing_syn_flags_cannot_start_a_new_connection() {
        for flags in [SYN | FIN, SYN | RST, SYN | FIN | RST, SYN | ACK | RST] {
            let mut bytes = tcp();
            bytes[47] = flags;
            assert!(
                !parse(bytes.as_slice()).unwrap().pure_syn(),
                "closing SYN flags {flags:#x} must not release termination protection"
            );
        }
        let mut bytes = tcp();
        bytes[47] = SYN | 0xc0; // ECN negotiation is a valid initial SYN.
        assert!(parse(bytes.as_slice()).unwrap().pure_syn());
    }
    #[test]
    fn truncated_and_invalid_ipv4_are_rejected() {
        let mut bytes = tcp();
        assert_eq!(parse(&bytes[..53]), Err(ParseError::Truncated));
        bytes[14] = 0x44;
        assert_eq!(parse(bytes.as_slice()), Err(ParseError::Malformed));
    }
    #[test]
    fn fragments_are_identified_without_reading_fake_ports() {
        let mut bytes = tcp();
        bytes[20..22].copy_from_slice(&0x2000u16.to_be_bytes());
        let p = parse(bytes.as_slice()).unwrap();
        assert!(p.fragmented);
        assert_eq!(p.key.dport, 0);
    }
    #[test]
    fn tagged_ipv4_works() {
        let original = tcp();
        let mut bytes = [0; 58];
        bytes[..12].copy_from_slice(&original[..12]);
        bytes[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        bytes[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        bytes[18..].copy_from_slice(&original[14..]);
        assert!(parse(bytes.as_slice()).unwrap().pure_syn());
    }
    #[test]
    fn udp_length_and_protocol_are_validated() {
        let mut bytes = tcp();
        bytes[23] = UDP;
        bytes[38..40].copy_from_slice(&20u16.to_be_bytes());
        let parsed = parse(bytes.as_slice()).unwrap();
        assert_eq!(parsed.key.proto, UDP);
        assert_eq!(parsed.key.dport, 443);
        bytes[38..40].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(parse(bytes.as_slice()), Err(ParseError::Malformed));
        bytes[38..40].copy_from_slice(&21u16.to_be_bytes());
        assert_eq!(parse(bytes.as_slice()), Err(ParseError::Malformed));
        bytes[23] = 1;
        assert_eq!(parse(bytes.as_slice()), Err(ParseError::Unsupported));
    }
    #[test]
    fn ipv4_options_and_fin_rst_flags() {
        let original = tcp();
        let mut bytes = [0; 58];
        bytes[..34].copy_from_slice(&original[..34]);
        bytes[38..].copy_from_slice(&original[34..]);
        bytes[14] = 0x46;
        bytes[16..18].copy_from_slice(&44u16.to_be_bytes());
        bytes[51] = FIN | RST;
        let parsed = parse(bytes.as_slice()).unwrap();
        assert!(parsed.fin());
        assert!(parsed.rst());
        assert!(!parsed.pure_syn());
        assert_eq!(parsed.key.dport, 443);
    }
    #[test]
    fn dhcp_bootstrap_and_rebinding_do_not_enter_proxy_rules() {
        let mut p = Packet {
            key: FlowKey {
                proto: UDP,
                sport: 68,
                dport: 67,
                saddr: 0,
                daddr: u32::MAX,
                ..FlowKey::default()
            },
            tcp_flags: 0,
            fragmented: false,
            ip_len: 300,
        };
        assert!(p.dhcp_bootstrap());
        p.key.saddr = ipv4_key([10, 88, 0, 100]);
        assert!(p.dhcp_bootstrap());
        p.key.daddr = ipv4_key([8, 8, 8, 8]);
        assert!(!p.dhcp_bootstrap());
        p.key.daddr = u32::MAX;
        p.key.sport = 50000;
        assert!(!p.dhcp_bootstrap());
    }
}
