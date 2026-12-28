// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! ARP for IPv4 over Ethernet (RFC 826): the one packet form there is, and a small table of neighbours.

use std::net::Ipv4Addr;

use super::Mac;

/// The length of an ARP packet for IPv4 over Ethernet.
pub const LEN: usize = 28;
pub const REQUEST: u16 = 1;
pub const REPLY: u16 = 2;
/// Neighbours kept, at most: the hotspot's gateway, and a few others of its subnet.
pub const MAX_NEIGHBOURS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arp {
    pub operation: u16,
    pub sender_mac: Mac,
    pub sender_ip: Ipv4Addr,
    pub target_mac: Mac,
    pub target_ip: Ipv4Addr,
}

impl Arp {
    /// An ARP packet for IPv4 over Ethernet (hardware type 1, protocol 0x0800, lengths 6 and 4), a request or a
    /// reply; anything else is `None`. Bytes past the packet (an Ethernet frame's padding) are ignored.
    pub fn parse(bytes: &[u8]) -> Option<Arp> {
        let b = bytes.get(..LEN)?;
        if b[0..2] != [0, 1] || b[2..4] != [0x08, 0x00] || b[4] != 6 || b[5] != 4 {
            return None;
        }
        let operation = u16::from_be_bytes([b[6], b[7]]);
        if operation != REQUEST && operation != REPLY {
            return None;
        }
        let mac = |at: usize| -> Mac { b[at..at + 6].try_into().expect("six bytes") };
        let ip = |at: usize| Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]);
        Some(Arp { operation, sender_mac: mac(8), sender_ip: ip(14), target_mac: mac(18), target_ip: ip(24) })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(LEN);
        b.extend_from_slice(&[0, 1, 0x08, 0x00, 6, 4]);
        b.extend_from_slice(&self.operation.to_be_bytes());
        b.extend_from_slice(&self.sender_mac);
        b.extend_from_slice(&self.sender_ip.octets());
        b.extend_from_slice(&self.target_mac);
        b.extend_from_slice(&self.target_ip.octets());
        b
    }

    pub fn request(own_mac: Mac, own_ip: Ipv4Addr, target: Ipv4Addr) -> Arp {
        Arp { operation: REQUEST, sender_mac: own_mac, sender_ip: own_ip, target_mac: [0; 6], target_ip: target }
    }

    /// The answer to `request`, which asked for `own_ip`.
    pub fn reply_to(request: &Arp, own_mac: Mac, own_ip: Ipv4Addr) -> Arp {
        Arp {
            operation: REPLY,
            sender_mac: own_mac,
            sender_ip: own_ip,
            target_mac: request.sender_mac,
            target_ip: request.sender_ip,
        }
    }
}

/// The neighbours' MAC addresses, at most [`MAX_NEIGHBOURS`]: the one used least recently goes first.
#[derive(Debug, Default)]
pub struct Table {
    /// Most recently used last.
    entries: Vec<(Ipv4Addr, Mac)>,
}

impl Table {
    pub fn get(&mut self, ip: Ipv4Addr) -> Option<Mac> {
        let at = self.entries.iter().position(|(i, _)| *i == ip)?;
        let entry = self.entries.remove(at);
        self.entries.push(entry);
        Some(entry.1)
    }

    /// Learns `ip` at `mac`. A group or zero MAC is never learnt.
    pub fn learn(&mut self, ip: Ipv4Addr, mac: Mac) {
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return;
        }
        self.entries.retain(|(i, _)| *i != ip);
        if self.entries.len() >= MAX_NEIGHBOURS {
            self.entries.remove(0);
        }
        self.entries.push((ip, mac));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_and_its_reply_round_trip() {
        let request = Arp::request([2, 0, 0, 0, 0, 1], Ipv4Addr::new(192, 168, 49, 23), Ipv4Addr::new(192, 168, 49, 1));
        let bytes = request.to_bytes();
        assert_eq!(bytes.len(), LEN);
        assert_eq!(Arp::parse(&bytes), Some(request));
        // Padding after it is ignored; a short packet or another protocol is not ARP for IPv4.
        let mut padded = bytes.clone();
        padded.extend_from_slice(&[0; 18]);
        assert_eq!(Arp::parse(&padded), Some(request));
        assert_eq!(Arp::parse(&bytes[..27]), None);
        let mut ipv6 = bytes.clone();
        ipv6[2] = 0x86;
        assert_eq!(Arp::parse(&ipv6), None);
        let mut other = bytes;
        other[7] = 3;
        assert_eq!(Arp::parse(&other), None);
        let reply = Arp::reply_to(&request, [2, 0, 0, 0, 0, 2], Ipv4Addr::new(192, 168, 49, 1));
        assert_eq!((reply.target_mac, reply.target_ip), (request.sender_mac, request.sender_ip));
    }

    #[test]
    fn the_table_is_bounded_and_keeps_the_ones_in_use() {
        let mut table = Table::default();
        let ip = |n: u8| Ipv4Addr::new(10, 0, 0, n);
        for n in 0..MAX_NEIGHBOURS as u8 {
            table.learn(ip(n), [2, 0, 0, 0, 0, n]);
        }
        assert_eq!(table.get(ip(0)), Some([2, 0, 0, 0, 0, 0]));
        table.learn(ip(200), [2, 0, 0, 0, 0, 200]);
        assert_eq!(table.len(), MAX_NEIGHBOURS);
        assert_eq!(table.get(ip(1)), None, "the least recently used went");
        assert!(table.get(ip(0)).is_some());
        table.learn(ip(5), [0xff; 6]);
        assert_eq!(table.get(ip(5)), Some([2, 0, 0, 0, 0, 5]), "a broadcast MAC is not learnt");
    }
}
