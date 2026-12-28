// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! IPv4 as far as the relay needs it (RFC 791): the header's form, its addresses, and the UDP packets the DHCP client
//! writes. The relay never looks past the header: Windows' own stack reads the rest.

use std::net::Ipv4Addr;

/// The largest packet that crosses: the hotspot's MTU (Ethernet's).
pub const MTU: usize = 1500;
/// The shortest header.
pub const HEADER: usize = 20;
pub const UDP: u8 = 17;

/// What the relay reads of a packet's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: u8,
    /// The header's length in bytes.
    pub header_len: usize,
    /// The whole packet's length, as the header gives it.
    pub total_len: usize,
}

/// The header of an IPv4 packet in `bytes`, when it is one: version 4, a header of 20 to 60 bytes that fits, a total
/// length from the header's to [`MTU`] that `bytes` holds (bytes past it, an Ethernet frame's padding, are not part
/// of the packet), and a header checksum that holds.
pub fn header(bytes: &[u8]) -> Option<Header> {
    let first = *bytes.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(first & 0x0f) * 4;
    if header_len < HEADER || bytes.len() < header_len {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if total_len < header_len || total_len > MTU || total_len > bytes.len() {
        return None;
    }
    if checksum(&bytes[..header_len]) != 0 {
        return None;
    }
    let address = |at: usize| Ipv4Addr::new(bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]);
    Some(Header { source: address(12), destination: address(16), protocol: bytes[9], header_len, total_len })
}

/// The Internet checksum (RFC 1071) of `bytes`; 0 over a header with its checksum in place means it holds.
pub fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        let word = u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A UDP datagram in an IPv4 packet, without options; UDP's checksum is left at 0 (allowed over IPv4).
pub fn udp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
    id: u16,
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = HEADER + udp_len;
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0, 0, 64, UDP, 0, 0]);
    p.extend_from_slice(&source.octets());
    p.extend_from_slice(&destination.octets());
    let sum = checksum(&p[..HEADER]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(&source_port.to_be_bytes());
    p.extend_from_slice(&destination_port.to_be_bytes());
    p.extend_from_slice(&(udp_len as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}

/// The UDP datagram in a packet whose header is `header`: its ports and payload, when the packet is UDP, not a
/// fragment, and the UDP length fits.
pub fn udp<'a>(bytes: &'a [u8], header: &Header) -> Option<(u16, u16, &'a [u8])> {
    if header.protocol != UDP {
        return None;
    }
    // More fragments, or a fragment offset: not a whole datagram.
    let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
    if flags & 0x3fff != 0 {
        return None;
    }
    let datagram = bytes.get(header.header_len..header.total_len)?;
    if datagram.len() < 8 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([datagram[4], datagram[5]]));
    if length < 8 || length > datagram.len() {
        return None;
    }
    Some((
        u16::from_be_bytes([datagram[0], datagram[1]]),
        u16::from_be_bytes([datagram[2], datagram[3]]),
        &datagram[8..length],
    ))
}

/// The subnet of `address` with a prefix of `prefix` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    pub address: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix.min(32)))
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.address) & self.mask()
    }

    /// An address of the subnet a packet may be relayed to: in it, and neither its network nor its broadcast address.
    pub fn is_host(&self, ip: Ipv4Addr) -> bool {
        let host = u32::from(ip) & !self.mask();
        self.contains(ip) && host != 0 && host != !self.mask()
    }

    /// The prefix length of a mask, when it is one (contiguous ones).
    pub fn prefix_of(mask: Ipv4Addr) -> Option<u8> {
        let bits = u32::from(mask);
        let ones = bits.leading_ones();
        (bits.checked_shl(ones).unwrap_or(0) == 0).then_some(ones as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_udp_packet_reads_back() {
        let (a, b) = (Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::BROADCAST);
        let packet = udp_packet(a, b, 68, 67, b"hello", 7);
        let h = header(&packet).unwrap();
        assert_eq!((h.source, h.destination, h.protocol, h.header_len, h.total_len), (a, b, UDP, 20, 33));
        assert_eq!(udp(&packet, &h), Some((68, 67, &b"hello"[..])));
        // Padding after the packet is not part of it.
        let mut padded = packet.clone();
        padded.extend_from_slice(&[0; 13]);
        assert_eq!(header(&padded).unwrap().total_len, 33);
    }

    #[test]
    fn malformed_headers_are_refused() {
        let packet = udp_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 1, 2, &[0; 4], 1);
        let mut v6 = packet.clone();
        v6[0] = 0x65;
        assert_eq!(header(&v6), None);
        let mut short_ihl = packet.clone();
        short_ihl[0] = 0x44;
        assert_eq!(header(&short_ihl), None);
        let mut long = packet.clone();
        long[2..4].copy_from_slice(&2000u16.to_be_bytes());
        assert_eq!(header(&long), None);
        let mut bad_sum = packet.clone();
        bad_sum[8] = 1;
        assert_eq!(header(&bad_sum), None);
        assert_eq!(header(&packet[..19]), None);
        assert_eq!(header(&[]), None);
        // A fragment is no whole datagram.
        let mut fragment = packet.clone();
        fragment[6] = 0x20;
        let sum = checksum(&{
            let mut h = fragment[..20].to_vec();
            h[10] = 0;
            h[11] = 0;
            h
        });
        fragment[10..12].copy_from_slice(&sum.to_be_bytes());
        let h = header(&fragment).unwrap();
        assert_eq!(udp(&fragment, &h), None);
    }

    #[test]
    fn subnets_tell_hosts_from_their_network_and_broadcast() {
        let s = Subnet { address: Ipv4Addr::new(192, 168, 49, 23), prefix: 24 };
        assert!(s.is_host(Ipv4Addr::new(192, 168, 49, 1)));
        assert!(!s.is_host(Ipv4Addr::new(192, 168, 49, 0)));
        assert!(!s.is_host(Ipv4Addr::new(192, 168, 49, 255)));
        assert!(!s.is_host(Ipv4Addr::new(192, 168, 50, 1)));
        assert_eq!(Subnet::prefix_of(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(Subnet::prefix_of(Ipv4Addr::new(255, 255, 255, 255)), Some(32));
        assert_eq!(Subnet::prefix_of(Ipv4Addr::new(255, 0, 255, 0)), None);
        assert_eq!(Subnet::prefix_of(Ipv4Addr::new(0, 0, 0, 0)), Some(0));
    }
}
