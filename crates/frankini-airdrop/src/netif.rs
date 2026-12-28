// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The host's end of the AWDL link, for the lab: a [`Netif`] that logs what AWDL delivers and the peers it
//! adds and removes, and sends only the IPv6 packets queued into it.
//!
//! On Windows the real one is a Wintun adapter named `awdl0`. Wintun is a layer-3 adapter: Windows hands it
//! IPv6 packets with no link-layer header and keeps no neighbour cache for it. So `recv` reads a packet and
//! derives its addresses from the IPv6 ones ([`Ipv6Packet::from_ip`]: a peer's link-local address is the
//! modified EUI-64 of its AWDL address, NET-2), `deliver` writes the packet's IPv6 part, and `peer_up` /
//! `peer_down` have nothing to do on the adapter.

use std::io;

use owly_awdl::driver::Netif;
use owly_awdl::{Ipv6Packet, MacAddr};
use tokio::sync::mpsc;

/// A network interface that logs.
pub struct LogNetif {
    outbound: mpsc::Receiver<Ipv6Packet>,
}

impl LogNetif {
    /// The interface, and where to queue packets for it to send.
    pub fn new() -> (LogNetif, mpsc::Sender<Ipv6Packet>) {
        let (tx, rx) = mpsc::channel(64);
        (LogNetif { outbound: rx }, tx)
    }
}

impl Netif for LogNetif {
    async fn recv(&mut self) -> io::Result<Ipv6Packet> {
        match self.outbound.recv().await {
            Some(packet) => Ok(packet),
            // Nothing more to send: wait for ever, as an idle interface does.
            None => std::future::pending().await,
        }
    }

    fn deliver(&mut self, packet: Ipv6Packet) {
        tracing::info!("deliver {}", describe(&packet));
    }

    fn peer_up(&mut self, mac: MacAddr) {
        tracing::info!("neighbour entry {} -> {mac}", mac.link_local());
    }

    fn peer_down(&mut self, mac: MacAddr) {
        tracing::info!("neighbour entry {} removed", mac.link_local());
    }
}

/// One line on an IPv6 packet: addresses, protocol and, for ICMPv6, its type.
pub fn describe(packet: &Ipv6Packet) -> String {
    let d = &packet.data;
    let Some((src, dst)) = packet.addrs() else {
        return format!("{} bytes, not IPv6", d.len());
    };
    let next = d.get(6).copied().unwrap_or(0);
    let what = match next {
        6 => match (d.get(40..44), d.get(53)) {
            (Some(p), Some(flags)) => {
                let names = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH")];
                let set: Vec<&str> = names.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, n)| *n).collect();
                format!(
                    "TCP {} -> {} [{}]",
                    u16::from_be_bytes([p[0], p[1]]),
                    u16::from_be_bytes([p[2], p[3]]),
                    set.join(" ")
                )
            }
            _ => "TCP".to_string(),
        },
        17 => match d.get(40..44).map(|p| (u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]]))) {
            Some((_, 5353)) | Some((5353, _)) => format!("UDP mDNS{}", mdns_kind(d)),
            Some((from, to)) => format!("UDP {from} -> {to}"),
            None => "UDP".to_string(),
        },
        58 => match d.get(40) {
            Some(128) => "ICMPv6 echo request".to_string(),
            Some(129) => "ICMPv6 echo reply".to_string(),
            Some(135) => "ICMPv6 neighbour solicitation".to_string(),
            Some(136) => "ICMPv6 neighbour advertisement".to_string(),
            Some(t) => format!("ICMPv6 type {t}"),
            None => "ICMPv6".to_string(),
        },
        n => format!("protocol {n}"),
    };
    format!("{what}, {} bytes, {src} -> {dst}", d.len())
}

/// Whether an mDNS message is a query or a response, with its counts of questions and answers.
fn mdns_kind(d: &[u8]) -> String {
    let Some(h) = d.get(48..60) else { return String::new() };
    let response = h[2] & 0x80 != 0;
    let (questions, answers) = (u16::from_be_bytes([h[4], h[5]]), u16::from_be_bytes([h[6], h[7]]));
    format!(" {} ({questions} questions, {answers} answers)", if response { "response" } else { "query" })
}
