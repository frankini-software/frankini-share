// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Property tests of the upgrade parsers, which read what a phone offers: [`negotiation_of`], [`read_introduction`],
//! [`wifi_lan_targets`] and [`hotspot_of`], fed thousands of hostile values (built field by field, and mutated from
//! real frames). They run in every `cargo test`; a seeded generator makes every failure replayable.
//!
//! What must hold whatever comes in: no panic, and what comes out is only what may be acted on: IPv4 targets with a
//! port that can be connected to, no more than were offered, and a hotspot with a valid name and password.

use prost::Message;

use super::*;

/// A small deterministic generator.
pub(in crate::quickshare) struct XorShift(pub u64);

impl XorShift {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    pub fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    pub fn bytes(&mut self, most: usize) -> Vec<u8> {
        let length = self.below(most + 1);
        (0..length).map(|_| self.next() as u8).collect()
    }

    /// A port as a phone might write it: the edges of both types, or anything.
    fn port(&mut self) -> Option<i32> {
        const EDGES: [i32; 8] = [-1, 0, 1, 80, 65_535, 65_536, i32::MIN, i32::MAX];
        match self.below(4) {
            0 => None,
            1 | 2 => Some(EDGES[self.below(EDGES.len())]),
            _ => Some(self.next() as i32),
        }
    }

    /// An address field: four bytes most of the time, otherwise any length, or none.
    fn address(&mut self) -> Option<Vec<u8>> {
        match self.below(5) {
            0 => None,
            1 => Some(self.bytes(20)),
            _ => Some((0..4).map(|_| self.next() as u8).collect()),
        }
    }

    /// Text with what makes names hard: control characters, invisible ones, several bytes per character.
    pub fn text(&mut self, most: usize) -> String {
        const PIECES: [&str; 10] = ["a", "Z", "0", " ", "\u{0}", "\n", "\u{202E}", "é", "\u{1F600}", "DIRECT-"];
        let count = self.below(most + 1);
        (0..count).map(|_| PIECES[self.below(PIECES.len())]).collect()
    }

    /// `whole` with a few of its bytes changed, cut off or added.
    pub fn mutated(&mut self, whole: &[u8]) -> Vec<u8> {
        let mut bytes = whole.to_vec();
        for _ in 0..=self.below(6) {
            match self.below(4) {
                0 if !bytes.is_empty() => {
                    let at = self.below(bytes.len());
                    bytes[at] = self.next() as u8;
                }
                1 if !bytes.is_empty() => {
                    let at = self.below(bytes.len());
                    bytes.truncate(at);
                }
                2 => {
                    let at = self.below(bytes.len() + 1);
                    let extra = self.bytes(8);
                    bytes.splice(at..at, extra);
                }
                _ => bytes.extend(self.bytes(32)),
            }
        }
        bytes
    }
}

fn candidates(rng: &mut XorShift) -> Vec<nc::ServiceAddress> {
    (0..rng.below(24)).map(|_| nc::ServiceAddress { ip_address: rng.address(), port: rng.port() }).collect()
}

fn hostile_info(rng: &mut XorShift) -> bwu::UpgradePathInfo {
    let mut info = bwu::UpgradePathInfo { medium: Some(rng.below(12) as i32 - 1), ..Default::default() };
    if !rng.chance(4) {
        info.wifi_lan_socket = Some(bwu::upgrade_path_info::WifiLanSocket {
            ip_address: rng.address(),
            wifi_port: rng.port(),
            address_candidates: candidates(rng),
        });
    }
    if !rng.chance(4) {
        const GATEWAYS: [&str; 7] = ["192.168.49.1", "0.0.0.0", "999.1.1.1", "", "1.2.3", "::1", "8.8.8.8"];
        let gateway = if rng.chance(3) { rng.text(16) } else { GATEWAYS[rng.below(GATEWAYS.len())].to_string() };
        info.wifi_hotspot_credentials = Some(bwu::upgrade_path_info::WifiHotspotCredentials {
            ssid: (!rng.chance(8)).then(|| rng.text(40)),
            password: (!rng.chance(8)).then(|| rng.text(70)),
            port: rng.port(),
            gateway: (!rng.chance(5)).then_some(gateway),
            frequency: (!rng.chance(3)).then(|| rng.next() as i32),
            address_candidates: candidates(rng),
        });
    }
    info
}

/// What may be acted on of an offer, checked against what it said.
fn check(info: &bwu::UpgradePathInfo) {
    let targets = wifi_lan_targets(info);
    if let Some(socket) = &info.wifi_lan_socket {
        assert!(targets.len() <= socket.address_candidates.len().max(1));
    } else {
        assert!(targets.is_empty());
    }
    assert!(targets.iter().all(|target| target.port() != 0));

    if let Some(hotspot) = hotspot_of(info) {
        let credentials = info.wifi_hotspot_credentials.as_ref().unwrap();
        assert!((1..=32).contains(&hotspot.ssid.len()), "{:?}", hotspot.ssid);
        let password = hotspot.password.chars().count();
        assert!(password == 0 || (8..=63).contains(&password), "a password of {password} characters");
        assert!(!hotspot.targets.is_empty());
        assert!(hotspot.targets.len() <= credentials.address_candidates.len().max(1));
        assert!(hotspot.targets.iter().all(|target| target.port() != 0 && !target.ip().is_unspecified()));
        assert!(hotspot.frequency.is_none_or(|mhz| mhz > 0));
        // The password never reaches a log line.
        if !hotspot.password.is_empty() {
            assert!(!format!("{hotspot:?}").contains(&hotspot.password));
        }
    }
    // Describing it for the log never fails either.
    let _ = offered_addresses(info);
}

#[test]
fn hostile_offers_give_only_what_may_be_acted_on() {
    let mut rng = XorShift(0x5eed_0f0f_fe25);
    for _ in 0..20_000 {
        let info = hostile_info(&mut rng);
        check(&info);
        let frame = negotiation(EventType::UpgradePathAvailable, |frame| frame.upgrade_path_info = Some(info.clone()));
        let (event, negotiation) = negotiation_of(&frame).expect("a negotiation frame");
        assert_eq!(event, EventType::UpgradePathAvailable);
        assert_eq!(negotiation.upgrade_path_info.as_ref(), Some(&info));
    }
}

#[test]
fn mutated_frames_never_panic_and_still_give_only_what_may_be_acted_on() {
    let mut rng = XorShift(0x0bad_c0ffee);
    let seeds: Vec<Vec<u8>> = [
        path_available(&[Ipv4Addr::new(192, 168, 1, 5), Ipv4Addr::new(10, 0, 0, 7)], 4242),
        hotspot_available("DIRECT-ab", "password1", Ipv4Addr::new(192, 168, 49, 1), 5000),
        client_introduction("AbCd", true),
        introduction_ack(),
        last_write(),
        safe_to_close(),
        failure(5),
    ]
    .iter()
    .map(|frame| frame.encode_to_vec())
    .collect();
    for _ in 0..20_000 {
        let seed = rng.below(seeds.len());
        let bytes = rng.mutated(&seeds[seed]);
        let Ok(frame) = nc::OfflineFrame::decode(bytes.as_slice()) else { continue };
        if let Some((endpoint_id, _)) = read_introduction(&frame) {
            assert_eq!(negotiation_of(&frame).map(|(event, _)| event), Some(EventType::ClientIntroduction));
            let _ = endpoint_id;
        }
        if let Some((_, negotiation)) = negotiation_of(&frame) {
            if let Some(info) = &negotiation.upgrade_path_info {
                check(info);
            }
        }
    }
}

#[test]
fn random_bytes_are_never_taken_for_more_than_they_say() {
    let mut rng = XorShift(0x1234_5678_9abc);
    for _ in 0..20_000 {
        let bytes = rng.bytes(200);
        let Ok(frame) = nc::OfflineFrame::decode(bytes.as_slice()) else { continue };
        if let Some((_, negotiation)) = negotiation_of(&frame) {
            if let Some(info) = &negotiation.upgrade_path_info {
                check(info);
            }
        }
        let _ = read_introduction(&frame);
    }
}
