// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

use super::*;
use crate::wlan::dhcp::{self, testing::reply};
use crate::wlan::{ipv4, BROADCAST_MAC, ETHERTYPE_IPV4};

const OWN: Mac = [2, 0, 0, 0, 0, 0x10];
const PHONE: Mac = [0x5a, 0, 0, 0, 0, 1];
const XID: u32 = 42;

/// A station that records what is sent, and can refuse.
#[derive(Default)]
struct Fake {
    sent: Vec<(Mac, u16, Vec<u8>)>,
    broken: bool,
}

impl Station for Fake {
    fn address(&self) -> Mac {
        OWN
    }
    fn poll(&mut self, _wait: Duration) -> Option<StationEvent> {
        None
    }
    fn send(&mut self, destination: Mac, ethertype: u16, payload: &[u8]) -> Result<(), &'static str> {
        if self.broken {
            return Err("the link ended");
        }
        self.sent.push((destination, ethertype, payload.to_vec()));
        Ok(())
    }
}

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 49, last)
}

fn dhcp_from_phone(kind: u8) -> StationEvent {
    let message = reply(kind, XID, OWN, ip(23), ip(1), 3600);
    let payload = ipv4::udp_packet(ip(1), Ipv4Addr::BROADCAST, 67, 68, &message, 1);
    StationEvent::Received { source: PHONE, destination: BROADCAST_MAC, ethertype: ETHERTYPE_IPV4, payload }
}

fn reports(join: &mut Join) -> Vec<Report> {
    std::iter::from_fn(|| join.next_report()).collect()
}

fn up(station: &mut Fake) -> Join {
    let mut join = Join::new(OWN, Some(ip(1)), XID);
    let now = Duration::ZERO;
    join.station_event(station, now, StationEvent::Connected { bssid: PHONE, channel: 149 });
    join.station_event(station, now, dhcp_from_phone(dhcp::OFFER));
    join.station_event(station, now, dhcp_from_phone(dhcp::ACK));
    join
}

#[test]
fn a_join_reports_up_with_its_lease_then_carries_packets_both_ways() {
    let mut station = Fake::default();
    let mut join = Join::new(OWN, Some(ip(1)), XID);
    // Nothing crosses before the station is connected.
    join.from_broker(&mut station, Duration::ZERO, &[0x45; 40]);
    assert!(station.sent.is_empty());
    join.station_event(&mut station, Duration::ZERO, StationEvent::Connected { bssid: PHONE, channel: 149 });
    assert_eq!(station.sent.len(), 1, "a DHCP DISCOVER");
    join.station_event(&mut station, Duration::ZERO, dhcp_from_phone(dhcp::OFFER));
    join.station_event(&mut station, Duration::ZERO, dhcp_from_phone(dhcp::ACK));
    let told = reports(&mut join);
    let [Report::Up { bssid: PHONE, channel: 149, lease }] = told.as_slice() else { panic!("{told:?}") };
    assert_eq!((lease.address, lease.prefix, lease.gateway), (ip(23), 24, ip(1)));
    // From the phone: to the broker.
    let mut packet = ipv4::udp_packet(ip(1), ip(23), 9000, 50000, b"x", 2);
    packet[9] = 6;
    packet[10..12].copy_from_slice(&[0, 0]);
    let sum = ipv4::checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    join.station_event(
        &mut station,
        Duration::ZERO,
        StationEvent::Received { source: PHONE, destination: OWN, ethertype: ETHERTYPE_IPV4, payload: packet.clone() },
    );
    assert_eq!(reports(&mut join), vec![Report::Packet(packet)]);
}

#[test]
fn every_end_is_one_down_and_nothing_crosses_after() {
    let mut station = Fake::default();
    let mut join = up(&mut station);
    reports(&mut join);
    join.station_event(&mut station, Duration::ZERO, StationEvent::Ended("BeaconLoss".into()));
    join.stop();
    assert_eq!(reports(&mut join), vec![Report::Down("BeaconLoss".into())]);
    assert!(join.is_down());
    let sent = station.sent.len();
    join.station_event(&mut station, Duration::ZERO, dhcp_from_phone(dhcp::ACK));
    join.from_broker(&mut station, Duration::ZERO, &[0x45; 40]);
    assert_eq!(station.sent.len(), sent);
    assert!(reports(&mut join).is_empty());
}

#[test]
fn a_station_that_cannot_send_ends_the_join() {
    let mut station = Fake { broken: true, ..Fake::default() };
    let mut join = Join::new(OWN, None, XID);
    join.station_event(&mut station, Duration::ZERO, StationEvent::Connected { bssid: PHONE, channel: 6 });
    assert_eq!(reports(&mut join), vec![Report::Down("the network could not be sent to: the link ended".into())]);
}

#[test]
fn a_join_that_never_gets_up_is_down_at_its_limit() {
    let mut station = Fake::default();
    // The station still at it.
    let mut join = Join::new(OWN, Some(ip(1)), XID);
    assert_eq!(join.next_deadline(), Some(JOIN_LIMIT));
    join.tick(&mut station, JOIN_LIMIT - Duration::from_millis(1));
    assert!(!join.is_down());
    join.tick(&mut station, JOIN_LIMIT);
    assert_eq!(reports(&mut join), vec![Report::Down("the network was not joined in time".into())]);
    // Connected late: the lease has only the time left.
    let mut join = Join::new(OWN, Some(ip(1)), XID);
    let late = JOIN_LIMIT - Duration::from_millis(500);
    join.station_event(&mut station, late, StationEvent::Connected { bssid: PHONE, channel: 149 });
    assert_eq!(join.next_deadline(), Some(JOIN_LIMIT));
    join.tick(&mut station, JOIN_LIMIT);
    assert!(join.is_down());
    // Once up, the limit is over.
    let mut join = up(&mut station);
    assert!(join.next_deadline().unwrap() > JOIN_LIMIT);
    join.tick(&mut station, JOIN_LIMIT);
    assert!(!join.is_down());
}

#[test]
fn no_lease_within_ten_seconds_is_down() {
    let mut station = Fake::default();
    let mut join = Join::new(OWN, Some(ip(1)), XID);
    join.station_event(&mut station, Duration::ZERO, StationEvent::Connected { bssid: PHONE, channel: 6 });
    while let Some(next) = join.next_deadline() {
        join.tick(&mut station, next);
    }
    assert_eq!(reports(&mut join), vec![Report::Down("no address from the network".into())]);
}

/// A station that plays a phone's hotspot: connected at once, then its DHCP server answers.
struct Hotspot {
    script: std::collections::VecDeque<StationEvent>,
    sent: usize,
}

impl Station for Hotspot {
    fn address(&self) -> Mac {
        OWN
    }
    fn poll(&mut self, _wait: Duration) -> Option<StationEvent> {
        self.script.pop_front()
    }
    fn send(&mut self, _destination: Mac, _ethertype: u16, _payload: &[u8]) -> Result<(), &'static str> {
        self.sent += 1;
        Ok(())
    }
}

#[test]
fn a_driven_join_reports_up_relays_and_stops_on_the_broker_s_word() {
    let mut station = Hotspot {
        script: [
            StationEvent::Connected { bssid: PHONE, channel: 149 },
            dhcp_from_phone(dhcp::OFFER),
            dhcp_from_phone(dhcp::ACK),
        ]
        .into(),
        sent: 0,
    };
    let (commands, taken) = std::sync::mpsc::channel();
    let start = std::time::Instant::now();
    let mut told = Vec::new();
    commands.send(Command::Packet(vec![0x45; 20])).unwrap();
    let handle = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        commands.send(Command::Stop).unwrap();
        commands
    });
    drive(
        &mut station,
        Some(ip(1)),
        XID,
        &taken,
        |r| {
            told.push(r);
            true
        },
        || start.elapsed(),
    );
    drop(handle.join());
    assert!(matches!(told.first(), Some(Report::Up { .. })), "{told:?}");
    assert_eq!(told.last(), Some(&Report::Down("stopped".into())));
    assert_eq!(station.sent, 2, "DISCOVER and REQUEST");
}

#[test]
fn a_broker_gone_ends_the_driven_join() {
    let mut station = Hotspot { script: [StationEvent::Connected { bssid: PHONE, channel: 1 }].into(), sent: 0 };
    let (commands, taken) = std::sync::mpsc::channel::<Command>();
    drop(commands);
    let start = std::time::Instant::now();
    let mut told = Vec::new();
    drive(
        &mut station,
        None,
        XID,
        &taken,
        |r| {
            told.push(r);
            true
        },
        || start.elapsed(),
    );
    assert_eq!(told, vec![Report::Down("stopped".into())]);
}
