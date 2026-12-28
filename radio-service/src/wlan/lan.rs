// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The joined network, as the worker runs it over the station: a lease from the network's DHCP server, ARP, and the
//! relay of IPv4 unicast packets between the network and the broker, within the leased subnet only.
//!
//! - **Lease**: DISCOVER, the first OFFER, REQUEST, ACK; what is not answered is sent again after 1, 2 and 3 s and given
//!   up 4 s later. A NAK starts over as the next of those tries, not as a first one, and the whole takes 10 s at most
//!   ([`LEASE_TIME`]; no address is guessed). Renewed at T1 (the server's, when it is at least [`MIN_RENEWAL`], or half
//!   the lease) with a REQUEST to the server, ended by a NAK or at the lease's end. When the gateway the phone
//!   announced is given, the lease must hold it: a network that hands out another subnet is not the one asked for.
//!   Otherwise the gateway is the lease's router, or its server.
//! - **From the network to the broker**: Ethernet frames for us or broadcast; ARP is answered and learnt from;
//!   IPv4 crosses only when it is well formed, for our address, from a host of the subnet. Everything else stays here.
//! - **From the broker to the network**: only packets from our address to another host of the subnet; the
//!   neighbour's MAC from the table, or asked for with ARP while a few packets wait (at most [`MAX_WAITING`] of them
//!   for each of at most [`MAX_RESOLVING`] addresses, three tries a second apart).
//!
//! No clock of its own: the caller gives the time to every call and calls [`Lan::tick`] by [`Lan::next_deadline`].

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::arp::{self, Arp};
use super::dhcp::{self, Message, Reply};
use super::ipv4::{self, Subnet};
use super::{Mac, BROADCAST_MAC, ETHERTYPE_ARP, ETHERTYPE_IPV4};

/// The waits before each DHCP message is sent again; after the last, the lease is given up.
pub const DHCP_WAITS: [Duration; 4] =
    [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(3), Duration::from_secs(4)];
/// How long the network has to give an address, from [`Lan::start`] on: the waits above in all.
pub const LEASE_TIME: Duration = Duration::from_secs(10);
/// The shortest lease taken as such (a shorter one is taken as this long), and the soonest one is renewed.
pub const MIN_LEASE: Duration = Duration::from_secs(60);
pub const MIN_RENEWAL: Duration = Duration::from_secs(30);
/// Addresses being resolved at once, and packets waiting for each.
pub const MAX_RESOLVING: usize = 4;
pub const MAX_WAITING: usize = 8;
/// ARP requests for one address, a second apart.
pub const ARP_TRIES: u8 = 3;
pub const ARP_WAIT: Duration = Duration::from_secs(1);
/// What the caller's queue of outputs may hold before the oldest packets are dropped.
pub const MAX_OUTPUTS: usize = 256;

/// The address the network gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
    pub server: Ipv4Addr,
    pub length: Duration,
}

/// What the network logic asks of the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// An Ethernet payload to send on the network (through the station).
    Send { destination: Mac, ethertype: u16, payload: Vec<u8> },
    /// An IPv4 packet for the broker (link kind 4).
    ToBroker(Vec<u8>),
    /// The lease was given (or renewed with another address, mask or gateway).
    Up(Lease),
    /// The network can no longer be used: why.
    Down(&'static str),
}

#[derive(Debug, Clone, Copy)]
enum State {
    Idle,
    Discovering { tries: usize, until: Duration },
    Requesting { offer: Reply, server_mac: Mac, tries: usize, until: Duration },
    Bound { lease: Lease, server_mac: Mac, renew_at: Duration, ends_at: Duration, renewing: Option<(usize, Duration)> },
    Ended,
}

struct Resolving {
    ip: Ipv4Addr,
    packets: VecDeque<Vec<u8>>,
    tries: u8,
    until: Duration,
}

/// The joined network's IPv4 side.
pub struct Lan {
    own: Mac,
    /// The gateway the phone announced, when known; the lease must hold it.
    gateway: Option<Ipv4Addr>,
    xid: u32,
    began: Duration,
    state: State,
    neighbours: arp::Table,
    resolving: Vec<Resolving>,
    out: VecDeque<Out>,
    ip_id: u16,
    /// Packets dropped because the outputs were not taken in time.
    pub dropped: u64,
}

impl Lan {
    /// `xid` is the DHCP exchange's random identifier.
    pub fn new(own: Mac, gateway: Option<Ipv4Addr>, xid: u32) -> Lan {
        Lan {
            own,
            gateway,
            xid,
            began: Duration::ZERO,
            state: State::Idle,
            neighbours: arp::Table::default(),
            resolving: Vec::new(),
            out: VecDeque::new(),
            ip_id: 1,
            dropped: 0,
        }
    }

    /// Asks the network for an address (once the station is connected).
    pub fn start(&mut self, now: Duration) {
        self.began = now;
        self.discover(now, 0);
    }

    pub fn lease(&self) -> Option<Lease> {
        match self.state {
            State::Bound { lease, .. } => Some(lease),
            _ => None,
        }
    }

    /// The next output for the caller.
    pub fn poll(&mut self) -> Option<Out> {
        self.out.pop_front()
    }

    fn emit(&mut self, out: Out) {
        if self.out.len() >= MAX_OUTPUTS {
            // The oldest packet goes; a change of state never does.
            if let Some(at) = self.out.iter().position(|o| matches!(o, Out::Send { .. } | Out::ToBroker(_))) {
                self.out.remove(at);
                self.dropped += 1;
            }
        }
        self.out.push_back(out);
    }

    fn end(&mut self, why: &'static str) {
        if !matches!(self.state, State::Ended) {
            self.state = State::Ended;
            self.resolving.clear();
            self.neighbours.clear();
            self.emit(Out::Down(why));
        }
    }

    /// When [`Lan::tick`] should run next.
    pub fn next_deadline(&self) -> Option<Duration> {
        let state = match self.state {
            State::Discovering { until, .. } | State::Requesting { until, .. } => Some(until),
            State::Bound { renew_at, ends_at, renewing, .. } => {
                Some(renewing.map_or(renew_at, |(_, until)| until).min(ends_at))
            }
            State::Idle | State::Ended => None,
        };
        let arp = self.resolving.iter().map(|r| r.until).min();
        match (state, arp) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn secs(&self, now: Duration) -> u16 {
        now.saturating_sub(self.began).as_secs().min(u64::from(u16::MAX)) as u16
    }

    fn broadcast_dhcp(&mut self, message: Message) {
        let packet = ipv4::udp_packet(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            dhcp::CLIENT_PORT,
            dhcp::SERVER_PORT,
            &message.to_bytes(),
            self.next_id(),
        );
        self.emit(Out::Send { destination: BROADCAST_MAC, ethertype: ETHERTYPE_IPV4, payload: packet });
    }

    fn next_id(&mut self) -> u16 {
        self.ip_id = self.ip_id.wrapping_add(1);
        self.ip_id
    }

    /// Until when try `tries` waits for its answer; none when there is no such try, or no time left for it.
    fn lease_wait(&self, now: Duration, tries: usize) -> Option<Duration> {
        let wait = DHCP_WAITS.get(tries)?;
        let deadline = self.began + LEASE_TIME;
        (now < deadline).then(|| deadline.min(now + *wait))
    }

    fn discover(&mut self, now: Duration, tries: usize) {
        let Some(until) = self.lease_wait(now, tries) else {
            self.end("no address from the network");
            return;
        };
        let message = Message {
            kind: dhcp::DISCOVER,
            xid: self.xid,
            own: self.own,
            secs: self.secs(now),
            ciaddr: None,
            requested: None,
            server: None,
        };
        self.broadcast_dhcp(message);
        self.state = State::Discovering { tries, until };
    }

    fn request(&mut self, now: Duration, offer: Reply, server_mac: Mac, tries: usize) {
        let Some(until) = self.lease_wait(now, tries) else {
            self.end("no address from the network");
            return;
        };
        let message = Message {
            kind: dhcp::REQUEST,
            xid: self.xid,
            own: self.own,
            secs: self.secs(now),
            ciaddr: None,
            requested: Some(offer.address),
            server: offer.server,
        };
        self.broadcast_dhcp(message);
        self.state = State::Requesting { offer, server_mac, tries, until };
    }

    fn renew(&mut self, now: Duration, lease: Lease, server_mac: Mac, tries: usize) -> Option<(usize, Duration)> {
        let wait = DHCP_WAITS.get(tries.min(DHCP_WAITS.len() - 1))?;
        let message = Message {
            kind: dhcp::REQUEST,
            xid: self.xid,
            own: self.own,
            secs: 0,
            ciaddr: Some(lease.address),
            requested: None,
            server: None,
        };
        let packet = ipv4::udp_packet(
            lease.address,
            lease.server,
            dhcp::CLIENT_PORT,
            dhcp::SERVER_PORT,
            &message.to_bytes(),
            self.next_id(),
        );
        self.emit(Out::Send { destination: server_mac, ethertype: ETHERTYPE_IPV4, payload: packet });
        Some((tries, now + *wait))
    }

    pub fn tick(&mut self, now: Duration) {
        match self.state {
            State::Discovering { tries, until } if now >= until => self.discover(now, tries + 1),
            State::Requesting { offer, server_mac, tries, until } if now >= until => {
                self.request(now, offer, server_mac, tries + 1)
            }
            State::Bound { ends_at, .. } if now >= ends_at => self.end("the lease ended"),
            State::Bound { lease, server_mac, renew_at, ends_at, renewing } => {
                let due = match renewing {
                    Some((tries, until)) if now >= until => Some(tries + 1),
                    None if now >= renew_at => Some(0),
                    _ => None,
                };
                if let Some(tries) = due {
                    let renewing = self.renew(now, lease, server_mac, tries);
                    self.state = State::Bound { lease, server_mac, renew_at, ends_at, renewing };
                }
            }
            _ => {}
        }
        // Addresses that did not answer: their packets go.
        let mut asked = Vec::new();
        self.resolving.retain_mut(|r| {
            if now < r.until {
                return true;
            }
            if r.tries >= ARP_TRIES {
                return false;
            }
            r.tries += 1;
            r.until = now + ARP_WAIT;
            asked.push(r.ip);
            true
        });
        for ip in asked {
            self.ask(ip);
        }
    }

    /// Stops: nothing more is sent or relayed.
    pub fn stop(&mut self) {
        self.state = State::Ended;
        self.resolving.clear();
        self.neighbours.clear();
    }

    /// An Ethernet payload the station received (decrypted), from `source` to `destination`.
    pub fn received(&mut self, now: Duration, source: Mac, destination: Mac, ethertype: u16, payload: &[u8]) {
        if destination != self.own && destination != BROADCAST_MAC {
            return;
        }
        match ethertype {
            ETHERTYPE_ARP => self.arp(payload),
            ETHERTYPE_IPV4 => self.ipv4(now, source, payload),
            _ => {}
        }
    }

    fn arp(&mut self, payload: &[u8]) {
        let (Some(arp), Some(lease)) = (Arp::parse(payload), self.lease()) else { return };
        let subnet = Subnet { address: lease.address, prefix: lease.prefix };
        if !subnet.is_host(arp.sender_ip) || arp.sender_ip == lease.address {
            return;
        }
        if arp.operation == arp::REQUEST && arp.target_ip == lease.address {
            self.neighbours.learn(arp.sender_ip, arp.sender_mac);
            let reply = Arp::reply_to(&arp, self.own, lease.address);
            self.emit(Out::Send { destination: arp.sender_mac, ethertype: ETHERTYPE_ARP, payload: reply.to_bytes() });
        } else if arp.operation == arp::REPLY && arp.target_ip == lease.address && arp.target_mac == self.own {
            // Learnt only from answers to our own questions, or from questions to us: never from a third party's
            // traffic.
            if let Some(at) = self.resolving.iter().position(|r| r.ip == arp.sender_ip) {
                self.neighbours.learn(arp.sender_ip, arp.sender_mac);
                let resolved = self.resolving.remove(at);
                for packet in resolved.packets {
                    self.emit(Out::Send { destination: arp.sender_mac, ethertype: ETHERTYPE_IPV4, payload: packet });
                }
            }
        }
    }

    fn ipv4(&mut self, now: Duration, source: Mac, payload: &[u8]) {
        let Some(header) = ipv4::header(payload) else { return };
        let packet = &payload[..header.total_len];
        if let Some((dhcp::SERVER_PORT, dhcp::CLIENT_PORT, message)) = ipv4::udp(packet, &header) {
            self.dhcp(now, source, message);
            return;
        }
        let Some(lease) = self.lease() else { return };
        let subnet = Subnet { address: lease.address, prefix: lease.prefix };
        if header.destination != lease.address || !subnet.is_host(header.source) || header.source == lease.address {
            return;
        }
        self.emit(Out::ToBroker(packet.to_vec()));
    }

    fn dhcp(&mut self, now: Duration, source: Mac, message: &[u8]) {
        let Some(reply) = dhcp::parse_reply(message, self.own, self.xid) else { return };
        match self.state {
            State::Discovering { tries, .. } if reply.kind == dhcp::OFFER && reply.server.is_some() => {
                self.request(now, reply, source, tries)
            }
            State::Requesting { offer, server_mac, tries, .. } if reply.server == offer.server => match reply.kind {
                dhcp::ACK if reply.address == offer.address => self.bound(now, reply, server_mac),
                dhcp::NAK => self.discover(now, tries + 1),
                _ => {}
            },
            State::Bound { lease, server_mac, renewing: Some(_), .. } if reply.server == Some(lease.server) => {
                match reply.kind {
                    dhcp::ACK if reply.address == lease.address => self.bound(now, reply, server_mac),
                    dhcp::NAK => self.end("the network took the address back"),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn bound(&mut self, now: Duration, reply: Reply, server_mac: Mac) {
        let Some(server) = reply.server else { return };
        let prefix = reply.mask.and_then(Subnet::prefix_of).unwrap_or(24);
        let subnet = Subnet { address: reply.address, prefix };
        if !(8..=30).contains(&prefix) || !subnet.is_host(reply.address) {
            self.end("the network gave an unusable address");
            return;
        }
        let gateway = self.gateway.or(reply.router).unwrap_or(server);
        if !subnet.is_host(gateway) || gateway == reply.address {
            self.end("the network's addresses are not the hotspot's");
            return;
        }
        let length = reply.lease.unwrap_or(Duration::from_secs(3600)).max(MIN_LEASE);
        let renewal = reply.renewal.filter(|r| (MIN_RENEWAL..length).contains(r)).unwrap_or(length / 2);
        let lease = Lease { address: reply.address, prefix, gateway, server, length };
        let changed = self.lease() != Some(lease);
        self.state = State::Bound { lease, server_mac, renew_at: now + renewal, ends_at: now + length, renewing: None };
        if changed {
            self.emit(Out::Up(lease));
        }
    }

    fn ask(&mut self, ip: Ipv4Addr) {
        let Some(lease) = self.lease() else { return };
        let request = Arp::request(self.own, lease.address, ip);
        self.emit(Out::Send { destination: BROADCAST_MAC, ethertype: ETHERTYPE_ARP, payload: request.to_bytes() });
    }

    /// An IPv4 packet from the broker (Windows' stack, through fsq0): sent on when it goes from our address to another
    /// host of the subnet.
    pub fn from_broker(&mut self, now: Duration, packet: &[u8]) {
        let Some(lease) = self.lease() else { return };
        let Some(header) = ipv4::header(packet) else { return };
        let subnet = Subnet { address: lease.address, prefix: lease.prefix };
        if header.source != lease.address || !subnet.is_host(header.destination) || header.destination == lease.address
        {
            return;
        }
        let packet = packet[..header.total_len].to_vec();
        if let Some(mac) = self.neighbours.get(header.destination) {
            self.emit(Out::Send { destination: mac, ethertype: ETHERTYPE_IPV4, payload: packet });
            return;
        }
        if let Some(waiting) = self.resolving.iter_mut().find(|r| r.ip == header.destination) {
            if waiting.packets.len() >= MAX_WAITING {
                waiting.packets.pop_front();
                self.dropped += 1;
            }
            waiting.packets.push_back(packet);
            return;
        }
        if self.resolving.len() >= MAX_RESOLVING {
            self.dropped += 1;
            return;
        }
        self.resolving.push(Resolving {
            ip: header.destination,
            packets: VecDeque::from([packet]),
            tries: 1,
            until: now + ARP_WAIT,
        });
        self.ask(header.destination);
    }
}

#[cfg(test)]
mod tests;
