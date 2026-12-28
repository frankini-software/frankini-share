// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

use super::*;
use crate::wlan::dhcp::testing::reply;

const OWN: Mac = [2, 0, 0, 0, 0, 0x10];
const PHONE: Mac = [0x5a, 0, 0, 0, 0, 1];
const OTHER: Mac = [0x5a, 0, 0, 0, 0, 2];
const XID: u32 = 0x1234_5678;

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 49, last)
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn drain(lan: &mut Lan) -> Vec<Out> {
    std::iter::from_fn(|| lan.poll()).collect()
}

/// The DHCP message in a frame the client sent: its type and the IPv4 destination.
fn dhcp_sent(out: &Out) -> Option<(u8, Ipv4Addr, Mac)> {
    let Out::Send { destination, ethertype: ETHERTYPE_IPV4, payload } = out else { return None };
    let header = ipv4::header(payload)?;
    let (68, 67, message) = ipv4::udp(payload, &header)? else { return None };
    let kind = message.windows(3).find(|w| w[0] == 53 && w[1] == 1).map(|w| w[2])?;
    Some((kind, header.destination, *destination))
}

/// The phone's DHCP server answering `kind`.
fn from_phone(lan: &mut Lan, now: Duration, kind: u8, address: Ipv4Addr, lease: u32) {
    let message = reply(kind, XID, OWN, address, ip(1), lease);
    let packet = ipv4::udp_packet(ip(1), Ipv4Addr::BROADCAST, 67, 68, &message, 9);
    lan.received(now, PHONE, BROADCAST_MAC, ETHERTYPE_IPV4, &packet);
}

/// A Lan with an address: 192.168.49.23/24 from the phone at .1.
fn bound() -> Lan {
    let mut lan = Lan::new(OWN, Some(ip(1)), XID);
    lan.start(secs(0));
    from_phone(&mut lan, secs(0), dhcp::OFFER, ip(23), 3600);
    from_phone(&mut lan, secs(0), dhcp::ACK, ip(23), 3600);
    drain(&mut lan);
    lan
}

/// A TCP-like packet (protocol 6), as Windows sends it over fsq0.
fn packet(source: Ipv4Addr, destination: Ipv4Addr, len: usize) -> Vec<u8> {
    let mut p = ipv4::udp_packet(source, destination, 50000, 9000, &vec![7; len], 3);
    p[9] = 6;
    p[10] = 0;
    p[11] = 0;
    let sum = ipv4::checksum(&p[..20]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p
}

#[test]
fn a_lease_is_taken_from_the_phone_s_hotspot() {
    let mut lan = Lan::new(OWN, Some(ip(1)), XID);
    lan.start(secs(0));
    let sent = drain(&mut lan);
    assert_eq!(dhcp_sent(&sent[0]), Some((dhcp::DISCOVER, Ipv4Addr::BROADCAST, BROADCAST_MAC)));
    from_phone(&mut lan, secs(0), dhcp::OFFER, ip(23), 3600);
    assert_eq!(dhcp_sent(&drain(&mut lan)[0]), Some((dhcp::REQUEST, Ipv4Addr::BROADCAST, BROADCAST_MAC)));
    from_phone(&mut lan, secs(1), dhcp::ACK, ip(23), 3600);
    let lease = Lease { address: ip(23), prefix: 24, gateway: ip(1), server: ip(1), length: secs(3600) };
    assert_eq!(drain(&mut lan), vec![Out::Up(lease)]);
    assert_eq!(lan.lease(), Some(lease));
    assert_eq!(lan.next_deadline(), Some(secs(1801)), "renewed at half the lease");
}

#[test]
fn an_unanswered_dhcp_is_sent_again_then_given_up() {
    let mut lan = Lan::new(OWN, Some(ip(1)), XID);
    lan.start(secs(0));
    drain(&mut lan);
    for _ in 0..3 {
        let now = lan.next_deadline().unwrap();
        lan.tick(now);
        assert_eq!(dhcp_sent(&drain(&mut lan)[0]).map(|d| d.0), Some(dhcp::DISCOVER));
    }
    let now = lan.next_deadline().unwrap();
    assert_eq!(now, secs(10), "within 10 s in all");
    lan.tick(now);
    assert_eq!(drain(&mut lan), vec![Out::Down("no address from the network")]);
    assert_eq!(lan.next_deadline(), None);
}

#[test]
fn a_network_that_keeps_refusing_is_given_up() {
    let mut lan = Lan::new(OWN, Some(ip(1)), XID);
    lan.start(secs(0));
    let mut refusals = 0;
    while !drain(&mut lan).contains(&Out::Down("no address from the network")) {
        from_phone(&mut lan, secs(0), dhcp::OFFER, ip(23), 3600);
        from_phone(&mut lan, secs(0), dhcp::NAK, ip(23), 0);
        refusals += 1;
        assert!(refusals <= DHCP_WAITS.len());
    }
    // One refusal is not the end: an address taken meanwhile by another.
    let mut lan = Lan::new(OWN, Some(ip(1)), XID);
    lan.start(secs(0));
    from_phone(&mut lan, secs(0), dhcp::OFFER, ip(23), 3600);
    from_phone(&mut lan, secs(0), dhcp::NAK, ip(23), 0);
    from_phone(&mut lan, secs(0), dhcp::OFFER, ip(24), 3600);
    from_phone(&mut lan, secs(0), dhcp::ACK, ip(24), 3600);
    assert_eq!(lan.lease().map(|l| l.address), Some(ip(24)));
}

#[test]
fn a_network_that_answers_late_every_time_has_ten_seconds_in_all() {
    let mut lan = Lan::new(OWN, Some(ip(1)), XID);
    lan.start(secs(0));
    let just_before = |lan: &Lan| lan.next_deadline().unwrap() - Duration::from_millis(1);
    let mut last = secs(0);
    while let Some(until) = lan.next_deadline() {
        assert!(until <= LEASE_TIME, "{until:?}");
        last = until;
        let now = just_before(&lan);
        from_phone(&mut lan, now, dhcp::OFFER, ip(23), 3600);
        lan.tick(until);
    }
    assert!(last <= LEASE_TIME);
    assert!(drain(&mut lan).contains(&Out::Down("no address from the network")));
}

#[test]
fn a_renewal_time_that_would_never_rest_is_not_taken() {
    for (renewal, at) in [(0, 1800), (1, 1800), (30, 30), (900, 900), (3600, 1800)] {
        let mut lan = Lan::new(OWN, Some(ip(1)), XID);
        lan.start(secs(0));
        from_phone(&mut lan, secs(0), dhcp::OFFER, ip(23), 3600);
        // The renewal time goes before the end of the options.
        let mut message = reply(dhcp::ACK, XID, OWN, ip(23), ip(1), 3600);
        let end = message.iter().rposition(|b| *b == 255).unwrap();
        message.splice(end..end, [58, 4].into_iter().chain(u32::to_be_bytes(renewal)));
        let packet = ipv4::udp_packet(ip(1), Ipv4Addr::BROADCAST, 67, 68, &message, 9);
        lan.received(secs(0), PHONE, BROADCAST_MAC, ETHERTYPE_IPV4, &packet);
        assert_eq!(lan.next_deadline(), Some(secs(at)), "T1 {renewal}");
    }
}

#[test]
fn a_lease_outside_the_announced_hotspot_is_refused() {
    let mut lan = Lan::new(OWN, Some(Ipv4Addr::new(10, 1, 1, 1)), XID);
    lan.start(secs(0));
    from_phone(&mut lan, secs(0), dhcp::OFFER, ip(23), 3600);
    from_phone(&mut lan, secs(0), dhcp::ACK, ip(23), 3600);
    assert!(drain(&mut lan).contains(&Out::Down("the network's addresses are not the hotspot's")));
    assert_eq!(lan.lease(), None);
}

#[test]
fn without_an_announced_gateway_the_lease_s_router_is_it() {
    let mut lan = Lan::new(OWN, None, XID);
    lan.start(secs(0));
    from_phone(&mut lan, secs(0), dhcp::OFFER, ip(23), 3600);
    from_phone(&mut lan, secs(0), dhcp::ACK, ip(23), 3600);
    assert_eq!(lan.lease().map(|l| l.gateway), Some(ip(1)));
}

#[test]
fn replies_for_another_client_or_exchange_are_ignored() {
    let mut lan = Lan::new(OWN, Some(ip(1)), XID);
    lan.start(secs(0));
    drain(&mut lan);
    let message = reply(dhcp::OFFER, XID + 1, OWN, ip(23), ip(1), 3600);
    let packet = ipv4::udp_packet(ip(1), Ipv4Addr::BROADCAST, 67, 68, &message, 9);
    lan.received(secs(0), PHONE, BROADCAST_MAC, ETHERTYPE_IPV4, &packet);
    let other = reply(dhcp::OFFER, XID, [2, 0, 0, 0, 0, 0x11], ip(23), ip(1), 3600);
    let packet = ipv4::udp_packet(ip(1), Ipv4Addr::BROADCAST, 67, 68, &other, 9);
    lan.received(secs(0), PHONE, BROADCAST_MAC, ETHERTYPE_IPV4, &packet);
    assert!(drain(&mut lan).is_empty());
}

#[test]
fn packets_cross_only_within_the_subnet_and_for_our_address() {
    let mut lan = bound();
    // From the phone to us: to the broker.
    let good = packet(ip(1), ip(23), 100);
    lan.received(secs(2), PHONE, OWN, ETHERTYPE_IPV4, &good);
    assert_eq!(drain(&mut lan), vec![Out::ToBroker(good.clone())]);
    // With an Ethernet frame's padding after it: only the packet crosses.
    let mut padded = good.clone();
    padded.extend_from_slice(&[0; 10]);
    lan.received(secs(2), PHONE, OWN, ETHERTYPE_IPV4, &padded);
    assert_eq!(drain(&mut lan), vec![Out::ToBroker(good)]);
    // Not for us, from outside the subnet, a broadcast, another station's frame: nothing.
    lan.received(secs(2), PHONE, OWN, ETHERTYPE_IPV4, &packet(ip(1), ip(24), 10));
    lan.received(secs(2), PHONE, OWN, ETHERTYPE_IPV4, &packet(Ipv4Addr::new(8, 8, 8, 8), ip(23), 10));
    lan.received(secs(2), PHONE, OWN, ETHERTYPE_IPV4, &packet(ip(1), ip(255), 10));
    lan.received(secs(2), PHONE, OTHER, ETHERTYPE_IPV4, &packet(ip(1), ip(23), 10));
    lan.received(secs(2), PHONE, OWN, 0x86dd, &[0x60; 60]);
    assert!(drain(&mut lan).is_empty());
}

#[test]
fn the_broker_s_packets_wait_for_arp_then_go_to_the_neighbour() {
    let mut lan = bound();
    let first = packet(ip(23), ip(1), 50);
    let second = packet(ip(23), ip(1), 60);
    lan.from_broker(secs(2), &first);
    lan.from_broker(secs(2), &second);
    let asked = drain(&mut lan);
    assert_eq!(asked.len(), 1, "one question for both");
    let Out::Send { destination: BROADCAST_MAC, ethertype: ETHERTYPE_ARP, payload } = &asked[0] else {
        panic!("{asked:?}")
    };
    let question = Arp::parse(payload).unwrap();
    assert_eq!((question.sender_ip, question.target_ip), (ip(23), ip(1)));
    // A reply that nobody asked for teaches nothing; the right one sends what waited.
    let stray = Arp { operation: arp::REPLY, sender_mac: OTHER, sender_ip: ip(7), target_mac: OWN, target_ip: ip(23) };
    lan.received(secs(2), OTHER, OWN, ETHERTYPE_ARP, &stray.to_bytes());
    assert!(drain(&mut lan).is_empty());
    let answer = Arp::reply_to(&question, PHONE, ip(1));
    lan.received(secs(2), PHONE, OWN, ETHERTYPE_ARP, &answer.to_bytes());
    assert_eq!(
        drain(&mut lan),
        vec![
            Out::Send { destination: PHONE, ethertype: ETHERTYPE_IPV4, payload: first },
            Out::Send { destination: PHONE, ethertype: ETHERTYPE_IPV4, payload: second },
        ]
    );
    // Known now: straight on.
    let third = packet(ip(23), ip(1), 70);
    lan.from_broker(secs(3), &third);
    assert_eq!(drain(&mut lan), vec![Out::Send { destination: PHONE, ethertype: ETHERTYPE_IPV4, payload: third }]);
    // Not from our address, or not to a host of the subnet: never sent.
    lan.from_broker(secs(3), &packet(ip(99), ip(1), 10));
    lan.from_broker(secs(3), &packet(ip(23), Ipv4Addr::new(8, 8, 8, 8), 10));
    lan.from_broker(secs(3), &packet(ip(23), ip(255), 10));
    lan.from_broker(secs(3), &[0x45; 10]);
    assert!(drain(&mut lan).is_empty());
}

#[test]
fn an_address_that_does_not_answer_is_asked_three_times_and_its_packets_go() {
    let mut lan = bound();
    for n in 0..20 {
        lan.from_broker(secs(2), &packet(ip(23), ip(1), n));
    }
    assert_eq!(lan.dropped, 20 - MAX_WAITING as u64);
    drain(&mut lan);
    let mut questions = 0;
    let mut now = secs(2);
    for _ in 0..5 {
        let Some(next) = lan.next_deadline().filter(|d| *d < secs(100)) else { break };
        now = next;
        lan.tick(now);
        questions += drain(&mut lan).iter().filter(|o| matches!(o, Out::Send { ethertype: ETHERTYPE_ARP, .. })).count();
    }
    assert_eq!(questions, usize::from(ARP_TRIES) - 1);
    // The answer comes too late: nothing waits any more.
    let answer = Arp { operation: arp::REPLY, sender_mac: PHONE, sender_ip: ip(1), target_mac: OWN, target_ip: ip(23) };
    lan.received(now, PHONE, OWN, ETHERTYPE_ARP, &answer.to_bytes());
    assert!(drain(&mut lan).is_empty());
    // At most a few addresses are resolved at once.
    for n in 0..10u8 {
        lan.from_broker(now, &packet(ip(23), ip(100 + n), 1));
    }
    assert_eq!(drain(&mut lan).len(), MAX_RESOLVING);
}

#[test]
fn a_question_for_our_address_is_answered() {
    let mut lan = bound();
    let question = Arp::request(PHONE, ip(1), ip(23));
    lan.received(secs(2), PHONE, BROADCAST_MAC, ETHERTYPE_ARP, &question.to_bytes());
    let out = drain(&mut lan);
    let Out::Send { destination: PHONE, ethertype: ETHERTYPE_ARP, payload } = &out[0] else { panic!("{out:?}") };
    let answer = Arp::parse(payload).unwrap();
    assert_eq!((answer.operation, answer.sender_mac, answer.sender_ip), (arp::REPLY, OWN, ip(23)));
    // A question for someone else, or from outside the subnet, is left alone.
    lan.received(secs(2), PHONE, BROADCAST_MAC, ETHERTYPE_ARP, &Arp::request(PHONE, ip(1), ip(24)).to_bytes());
    lan.received(
        secs(2),
        PHONE,
        BROADCAST_MAC,
        ETHERTYPE_ARP,
        &Arp::request(PHONE, Ipv4Addr::new(10, 0, 0, 1), ip(23)).to_bytes(),
    );
    assert!(drain(&mut lan).is_empty());
}

#[test]
fn the_lease_is_renewed_at_t1_and_ends_without_an_answer() {
    let mut lan = bound();
    lan.tick(secs(1800));
    let renewal = drain(&mut lan);
    assert_eq!(dhcp_sent(&renewal[0]), Some((dhcp::REQUEST, ip(1), PHONE)), "unicast to the server");
    from_phone(&mut lan, secs(1801), dhcp::ACK, ip(23), 3600);
    assert!(drain(&mut lan).is_empty(), "the same lease: nothing to tell");
    assert_eq!(lan.next_deadline(), Some(secs(1801 + 1800)));
    // Then no answer at all: it ends with the lease.
    let mut now = secs(1801);
    while let Some(next) = lan.next_deadline() {
        now = next;
        lan.tick(now);
        if drain(&mut lan).contains(&Out::Down("the lease ended")) {
            break;
        }
    }
    assert_eq!(now, secs(1801 + 3600));
    // A NAK on a renewal ends it at once.
    let mut lan = bound();
    lan.tick(secs(1800));
    drain(&mut lan);
    from_phone(&mut lan, secs(1800), dhcp::NAK, ip(23), 0);
    assert_eq!(drain(&mut lan), vec![Out::Down("the network took the address back")]);
}

#[test]
fn outputs_not_taken_are_bounded() {
    let mut lan = bound();
    let good = packet(ip(1), ip(23), 10);
    for _ in 0..(MAX_OUTPUTS + 50) {
        lan.received(secs(2), PHONE, OWN, ETHERTYPE_IPV4, &good);
    }
    assert_eq!(drain(&mut lan).len(), MAX_OUTPUTS);
    assert_eq!(lan.dropped, 50);
}
