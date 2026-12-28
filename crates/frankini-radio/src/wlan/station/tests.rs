// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The station against a simulated access point: beacons and probe responses, open authentication or SAE (our
//! [`SaeResponder`]), association, our own [`Authenticator`] for the handshake (AKM 2 or 8, with an IGTK when
//! management frames are protected), CCMP both ways, BIP and SA Query. Time is simulated in steps of 2 ms; frames
//! sent on another channel than the AP's are lost.

use super::*;
use crate::wlan::authenticator::Authenticator;
use crate::wlan::bip::BipKey;
use crate::wlan::eapol::{info, Gtk, Igtk, KeyFrame};
use crate::wlan::frames::{Announce, AssocRequest, CAP_ESS, CAP_PRIVACY};
use crate::wlan::ie::{caps, Rsn, Suite};
use crate::wlan::keys::Akm;
use crate::wlan::sae::SaeResponder;
use crate::wlan::sae::{PasswordToken, SaeOutput, Variant};

const AP: Mac = [0x02, 0xaa, 0xaa, 0xaa, 0xaa, 0x01];
const STA: Mac = [0x02, 0x55, 0x55, 0x55, 0x55, 0x02];
const PEER: Mac = [0x02, 0x33, 0x33, 0x33, 0x33, 0x03];
const SSID: &[u8] = b"DIRECT-ab-Galaxy";
const PASSPHRASE: &[u8] = b"qJ7mW2xT9aPz4kLr";
const IPV4: u16 = 0x0800;
const STEP: Duration = Duration::from_millis(2);

#[derive(Default)]
struct TestRadio {
    channel: u8,
    sent: Vec<(u8, Vec<u8>)>,
    installed: Vec<(Option<Mac>, u8)>,
    counter: u8,
    /// How long a scan's switch and a calibrated tuning take (the stick: a few ms, and 160-440 ms).
    scan_switch: Duration,
    calibration: Duration,
    calibrated: Vec<u8>,
}

impl Radio for TestRadio {
    fn send(&mut self, frame: &[u8]) {
        self.sent.push((self.channel, frame.to_vec()));
    }
    fn scan_channel(&mut self, channel: u8) -> Duration {
        self.channel = channel;
        self.scan_switch
    }
    fn set_channel(&mut self, channel: u8) -> Duration {
        self.channel = channel;
        self.calibrated.push(channel);
        self.calibration
    }
    fn key_installed(&mut self, key: InstalledKey<'_>) {
        self.installed.push((key.peer, key.id));
    }
    fn random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.counter = self.counter.wrapping_add(29);
            *b = self.counter;
        }
    }
}

/// An access point with one station at most.
struct SimAp {
    announce: Announce,
    pmk: [u8; 32],
    /// The RSN element it puts in message 3 (normally the one it announces).
    m3_rsne: Vec<u8>,
    sequence: u16,
    outbox: Vec<Vec<u8>>,
    station: Option<Mac>,
    authenticator: Option<Authenticator>,
    pairwise: Option<ccmp::Key>,
    group: ccmp::Key,
    gtk: Gtk,
    beaconing: bool,
    next_beacon: Duration,
    next_retransmit: Option<Duration>,
    received: Vec<(Mac, u16, Vec<u8>)>,
    unprotected_data: usize,
    null_frames: usize,
    assoc_status: u16,
    lose_next_message_4: bool,
    deaf_to_auth: bool,
    auth_requests: usize,
    probe_requests: usize,
    deauths: Vec<u16>,
    /// SAE: the password, the variant the AP takes, an anti-clogging token it requires, the PMK SAE gave.
    password: Vec<u8>,
    sae: Option<SaeResponder>,
    sae_token: Option<Vec<u8>>,
    sae_pmk: Option<[u8; 32]>,
    /// Whether the beacons carry the RSN Extension element saying H2E.
    rsnx: bool,
    /// Management frame protection agreed with the station, the AP's IGTK, SA Query behaviour.
    pmf: bool,
    igtk: BipKey,
    answers_sa_query: bool,
    sa_queries: usize,
    sa_query_responses: usize,
}

impl SimAp {
    fn new(channel: u8, passphrase: &[u8]) -> SimAp {
        let rsn = Rsn::wpa2_personal();
        let gtk = Gtk { id: 1, tx: true, key: vec![0x6b; 16] };
        SimAp {
            m3_rsne: rsn.to_element(),
            announce: Announce { bssid: AP, ssid: SSID.to_vec(), channel, beacon_interval: 100, rsn },
            pmk: *keys::psk(passphrase, SSID).unwrap(),
            sequence: 0,
            outbox: Vec::new(),
            station: None,
            authenticator: None,
            pairwise: None,
            group: ccmp::Key::new(&[0x6b; 16], 1, 0),
            gtk,
            beaconing: true,
            next_beacon: Duration::ZERO,
            next_retransmit: None,
            received: Vec::new(),
            unprotected_data: 0,
            null_frames: 0,
            assoc_status: frames::STATUS_SUCCESS,
            lose_next_message_4: false,
            deaf_to_auth: false,
            auth_requests: 0,
            probe_requests: 0,
            deauths: Vec::new(),
            password: passphrase.to_vec(),
            sae: None,
            sae_token: None,
            sae_pmk: None,
            rsnx: false,
            pmf: false,
            igtk: BipKey::new(&[0x7e; 16], 4, 0),
            answers_sa_query: true,
            sa_queries: 0,
            sa_query_responses: 0,
        }
    }

    /// A WPA3-Personal AP: SAE only, PMF required, BIP-CMAC-128 announced, with or without H2E.
    fn wpa3(channel: u8, password: &[u8], h2e: bool) -> SimAp {
        let mut ap = SimAp::new(channel, b"unused passphrase");
        ap.password = password.to_vec();
        let rsn = Rsn {
            akms: vec![Suite::AKM_SAE],
            capabilities: caps::MFPC | caps::MFPR | 0x000c,
            pmkid_count: Some(0),
            group_management: Some(Suite::BIP_CMAC),
            ..Rsn::wpa2_personal()
        };
        ap.m3_rsne = rsn.to_element();
        ap.announce.rsn = rsn;
        ap.rsnx = h2e;
        ap
    }

    /// A beacon or probe response with the RSN Extension element when the AP says H2E.
    fn announcement(&self, bytes: Vec<u8>) -> Vec<u8> {
        if self.rsnx {
            [bytes, crate::wlan::ie::rsnx_h2e()].concat()
        } else {
            bytes
        }
    }

    /// A management frame to the station, protected with the pairwise key.
    fn protected_management(&mut self, frame: Vec<u8>) -> Vec<u8> {
        self.pairwise.as_mut().unwrap().protect(&frame).unwrap()
    }

    fn deauthenticate_protected(&mut self, reason: u16) {
        let sequence = self.seq();
        let station = self.station.unwrap();
        let frame = self.protected_management(frames::goodbye(false, &station, &AP, &AP, sequence, reason));
        self.outbox.push(frame);
    }

    /// A broadcast deauthentication with BIP (`forged`: protected with another IGTK).
    fn deauthenticate_group(&mut self, reason: u16, forged: bool) {
        let sequence = self.seq();
        let frame = frames::goodbye(false, &BROADCAST_ADDR, &AP, &AP, sequence, reason);
        let protected = if forged {
            BipKey::new(&[0x01; 16], 4, 50).protect(&frame).unwrap()
        } else {
            self.igtk.protect(&frame).unwrap()
        };
        self.outbox.push(protected);
    }

    fn sa_query_request(&mut self) {
        let sequence = self.seq();
        let station = self.station.unwrap();
        let frame = self.protected_management(frames::sa_query(false, &station, &AP, &AP, sequence, [0x12, 0x34]));
        self.outbox.push(frame);
    }

    fn seq(&mut self) -> u16 {
        self.sequence = (self.sequence + 1) & 0x0fff;
        self.sequence
    }

    fn tick(&mut self, now: Duration) {
        if self.beaconing && now >= self.next_beacon {
            let sequence = self.seq();
            let beacon = self.announcement(self.announce.beacon(sequence, now.as_micros() as u64));
            self.outbox.push(beacon);
            self.next_beacon = now + Duration::from_micros(102_400);
        }
        if self.next_retransmit.is_some_and(|at| now >= at) {
            if let Some(frame) = self.authenticator.as_mut().and_then(|a| a.retransmit()) {
                self.send_eapol(&frame);
            }
            self.next_retransmit = Some(now + Duration::from_secs(1));
        }
    }

    /// An EAPOL frame to the station, protected once the AP has the pairwise key.
    fn send_eapol(&mut self, eapol: &[u8]) {
        let station = self.station.unwrap();
        self.send_data(station, ETHERTYPE_EAPOL, eapol);
    }

    fn send_data(&mut self, to: Mac, ethertype: u16, payload: &[u8]) {
        let sequence = self.seq();
        let plain = frames::data(Direction::FromAp, &AP, &PEER, &to, sequence, None, ethertype, payload);
        let frame = match &mut self.pairwise {
            Some(key) => key.protect(&plain).unwrap(),
            None => plain,
        };
        self.outbox.push(frame);
    }

    fn send_group(&mut self, ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let sequence = self.seq();
        let plain = frames::data(Direction::FromAp, &AP, &PEER, &BROADCAST_ADDR, sequence, None, ethertype, payload);
        let frame = self.group.protect(&plain).unwrap();
        self.outbox.push(frame.clone());
        frame
    }

    fn rekey(&mut self, key: [u8; 16], id: u8) {
        self.gtk = Gtk { id, tx: true, key: key.to_vec() };
        self.group = ccmp::Key::new(&key, id, 0);
        let frame = self.authenticator.as_mut().unwrap().rekey_group(self.gtk.clone(), 0).unwrap();
        self.send_eapol(&frame);
    }

    fn deauthenticate(&mut self, reason: u16) {
        let sequence = self.seq();
        let station = self.station.unwrap();
        self.outbox.push(frames::goodbye(false, &station, &AP, &AP, sequence, reason));
    }

    fn receive(&mut self, now: Duration, bytes: &[u8]) {
        let Some(frame) = Frame::parse(bytes) else { return };
        if frames::probe_request_ssid(&frame).is_some() {
            self.probe_requests += 1;
        }
        if frames::probe_request_ssid(&frame).is_some_and(|ssid| ssid.is_empty() || ssid == SSID) {
            let sequence = self.seq();
            let response = self.announcement(self.announce.probe_response(&frame.addr2, sequence, 0));
            self.outbox.push(response);
            return;
        }
        if frame.addr1 != AP {
            return;
        }
        // Protected management frames from the station: opened with the pairwise key.
        if frame.kind == frames::TYPE_MANAGEMENT && frame.is_protected() {
            let Some(Ok(opened)) = self.pairwise.as_mut().map(|key| key.open(bytes)) else { return };
            let plain = Frame::parse(&opened.frame).unwrap();
            if let Some(reason) = frames::reason(&plain) {
                self.deauths.push(reason);
            }
            match frames::parse_sa_query(&plain) {
                Some((false, id)) => {
                    self.sa_queries += 1;
                    if self.answers_sa_query {
                        let sequence = self.seq();
                        let station = self.station.unwrap();
                        let response =
                            self.protected_management(frames::sa_query(true, &station, &AP, &AP, sequence, id));
                        self.outbox.push(response);
                    }
                }
                Some((true, _)) => self.sa_query_responses += 1,
                None => {}
            }
            return;
        }
        if let Some(reason) = frames::reason(&frame) {
            self.deauths.push(reason);
            return;
        }
        if let Some(auth) = Auth::parse(&frame).filter(|a| a.algorithm == crate::wlan::sae::ALGORITHM) {
            self.auth_requests += 1;
            if self.deaf_to_auth {
                return;
            }
            let fields = Auth::fields(&frame).to_vec();
            if self.sae.is_none() {
                let variant = if auth.status == crate::wlan::sae::STATUS_SAE_HASH_TO_ELEMENT {
                    Variant::HashToElement
                } else {
                    Variant::HuntingAndPecking
                };
                let pwe = match variant {
                    Variant::HuntingAndPecking => {
                        crate::wlan::sae::pwe_hunting_and_pecking(&frame.addr2, &AP, &self.password).unwrap()
                    }
                    Variant::HashToElement => {
                        PasswordToken::derive(SSID, &self.password, None).unwrap().pwe(&frame.addr2, &AP)
                    }
                };
                self.sae = Some(SaeResponder::new(variant, pwe, self.sae_token.clone()));
            }
            let mut random = |buf: &mut [u8]| buf.fill(0x3d);
            let outputs = self
                .sae
                .as_mut()
                .unwrap()
                .receive(auth.transaction, auth.status, &fields, &mut random)
                .unwrap_or_default();
            for output in outputs {
                match output {
                    SaeOutput::Send { transaction, status, fields } => {
                        let sequence = self.seq();
                        self.outbox.push(
                            Auth { algorithm: crate::wlan::sae::ALGORITHM, transaction, status }.frame_with(
                                &fields,
                                &frame.addr2,
                                &AP,
                                &AP,
                                sequence,
                            ),
                        );
                    }
                    SaeOutput::Accepted { pmk, .. } => self.sae_pmk = Some(*pmk),
                }
            }
            return;
        }
        if let Some(auth) = Auth::parse(&frame).filter(|a| a.transaction == 1) {
            self.auth_requests += 1;
            if self.deaf_to_auth {
                return;
            }
            let sequence = self.seq();
            self.outbox.push(Auth { algorithm: auth.algorithm, transaction: 2, status: 0 }.frame(
                &frame.addr2,
                &AP,
                &AP,
                sequence,
            ));
            return;
        }
        if let Some(request) = AssocRequest::parse(&frame) {
            let sequence = self.seq();
            let response = AssocResponse {
                capability: CAP_ESS | CAP_PRIVACY,
                status: self.assoc_status,
                aid: 1,
                wmm: request.wmm,
            };
            self.outbox.push(response.frame(&frame.addr2, &AP, self.announce.channel, sequence));
            if self.assoc_status == frames::STATUS_SUCCESS {
                self.station = Some(frame.addr2);
                let mut random = |buf: &mut [u8]| buf.fill(0x5a);
                let sta_rsn = request.rsne.as_ref().and_then(|e| Rsn::parse(&e[2..]).ok()).unwrap();
                let akm = if sta_rsn.akms.contains(&Suite::AKM_SAE) { Akm::Sae } else { Akm::Psk };
                let pmk =
                    if akm == Akm::Sae { self.sae_pmk.expect("SAE accepted before association") } else { self.pmk };
                self.pmf = sta_rsn.capabilities & caps::MFPC != 0 && self.announce.rsn.capabilities & caps::MFPC != 0;
                let igtk = self.pmf.then(|| Igtk { id: 4, ipn: 0, key: vec![0x7e; 16] });
                let mut authenticator = Authenticator::new(
                    &pmk,
                    AP,
                    frame.addr2,
                    self.m3_rsne.clone(),
                    request.rsne.clone().unwrap_or_default(),
                    self.gtk.clone(),
                    self.group.last_pn(),
                    &mut random,
                )
                .with_akm(akm, igtk);
                let m1 = authenticator.start();
                self.authenticator = Some(authenticator);
                self.send_eapol(&m1);
                self.next_retransmit = Some(now + Duration::from_secs(1));
            }
            return;
        }
        if frame.kind == frames::TYPE_DATA && !frame.is_data() {
            self.null_frames += 1;
            return;
        }
        let plain;
        let (frame, protected) = if frame.is_protected() {
            let Some(key) = &mut self.pairwise else { return };
            plain = match key.open(bytes) {
                Ok(opened) => opened.frame,
                Err(_) => return,
            };
            (Frame::parse(&plain).unwrap(), true)
        } else {
            (frame, false)
        };
        let Some((source, _, ethertype, payload)) = frames::ethernet(&frame) else { return };
        if ethertype == ETHERTYPE_EAPOL {
            let Some(authenticator) = &mut self.authenticator else { return };
            let is_message_4 = !authenticator.is_complete()
                && KeyFrame::parse(&payload).is_ok_and(|k| k.has(info::PAIRWISE | info::SECURE) && !k.has(info::ACK));
            if self.lose_next_message_4 && is_message_4 {
                self.lose_next_message_4 = false;
                return;
            }
            let Ok(outputs) = authenticator.receive(&payload) else { return };
            for output in outputs {
                match output {
                    Output::Send(eapol) => self.send_eapol(&eapol),
                    Output::InstallPtk(tk) => self.pairwise = Some(ccmp::Key::new(&tk, 0, 0)),
                    Output::Complete => self.next_retransmit = None,
                    Output::InstallGtk { .. } | Output::InstallIgtk(_) => {}
                }
            }
        } else if protected {
            self.received.push((source, ethertype, payload));
        } else {
            self.unprotected_data += 1;
        }
    }
}

const BROADCAST_ADDR: Mac = [0xff; 6];

struct World {
    station: Station,
    radio: TestRadio,
    ap: SimAp,
    now: Duration,
    events: Vec<Event>,
}

impl World {
    fn new(channels: Vec<u8>, ap_channel: u8, ap_passphrase: &[u8]) -> World {
        World {
            station: Station::new(SSID, PASSPHRASE, STA, channels).unwrap(),
            radio: TestRadio::default(),
            ap: SimAp::new(ap_channel, ap_passphrase),
            now: Duration::from_secs(1),
            events: Vec::new(),
        }
    }

    fn deliver(&mut self) {
        for _ in 0..32 {
            let up = std::mem::take(&mut self.radio.sent);
            let down = std::mem::take(&mut self.ap.outbox);
            if up.is_empty() && down.is_empty() {
                break;
            }
            for (channel, frame) in up {
                if channel == self.ap.announce.channel {
                    self.ap.receive(self.now, &frame);
                }
            }
            for frame in down {
                if self.radio.channel == self.ap.announce.channel {
                    self.station.receive(&mut self.radio, self.now, &frame, self.ap.announce.channel);
                }
            }
        }
        while let Some(event) = self.station.poll_event() {
            self.events.push(event);
        }
    }

    fn run(&mut self, time: Duration) {
        let end = self.now + time;
        while self.now < end {
            self.ap.tick(self.now);
            self.station.tick(&mut self.radio, self.now);
            self.deliver();
            self.now += STEP;
        }
    }

    /// Starts the station; its first frames go out at the next step of [`World::run`].
    fn start(&mut self) {
        self.station.start(&mut self.radio, self.now);
    }

    fn connect(&mut self) {
        self.start();
        self.run(Duration::from_secs(2));
        assert_eq!(self.station.phase(), Phase::Connected, "{:?}", self.events);
    }

    fn ended(&self) -> Option<End> {
        self.events.iter().find_map(|e| match e {
            Event::Ended(end) => Some(*end),
            _ => None,
        })
    }

    fn received(&self) -> Vec<(u16, Vec<u8>)> {
        self.events
            .iter()
            .filter_map(|e| match e {
                Event::Received { ethertype, payload, .. } => Some((*ethertype, payload.clone())),
                _ => None,
            })
            .collect()
    }
}

#[test]
fn it_finds_the_network_on_its_channel_connects_and_carries_encrypted_data_both_ways() {
    let mut world = World::new(vec![1, 6, 44], 44, PASSPHRASE);
    world.connect();
    assert!(matches!(world.events[0], Event::Connected { bssid: AP, channel: 44, aid: 1 }), "{:?}", world.events);
    // One pairwise key and one group key, each installed once.
    assert_eq!(world.radio.installed, vec![(Some(AP), 0), (None, 1)]);
    world.station.send(&mut world.radio, world.now, PEER, IPV4, b"an IPv4 packet").unwrap();
    world.deliver();
    assert_eq!(world.ap.received, vec![(STA, IPV4, b"an IPv4 packet".to_vec())]);
    assert_eq!(world.ap.unprotected_data, 0);
    world.ap.send_data(STA, IPV4, b"the answer");
    world.ap.send_group(IPV4, b"to everyone");
    world.deliver();
    assert_eq!(world.received(), vec![(IPV4, b"the answer".to_vec()), (IPV4, b"to everyone".to_vec())]);
}

#[test]
fn a_wrong_passphrase_ends_in_a_handshake_timeout_and_a_deauthentication() {
    let mut world = World::new(vec![44], 44, b"another passphrase");
    world.start();
    world.run(HANDSHAKE_TIMEOUT + Duration::from_secs(1));
    assert_eq!(world.ended(), Some(End::Timeout("4-way handshake")));
    assert_eq!(world.ap.deauths, vec![frames::REASON_4WAY_TIMEOUT]);
    assert!(world.radio.installed.is_empty());
    assert_eq!(world.station.phase(), Phase::Idle);
}

#[test]
fn a_network_nowhere_is_not_found_after_three_rounds() {
    let mut world = World::new(vec![1, 6], 44, PASSPHRASE);
    world.start();
    world.run(SCAN_DWELL_ACTIVE * 2 * u32::from(SCAN_ROUNDS) + Duration::from_millis(50));
    assert_eq!(world.ended(), Some(End::NotFound));
    let probes = world.radio.sent.len();
    assert_eq!(probes, 0, "every probe was delivered or lost, none left");
}

#[test]
fn a_wpa2_network_that_requires_pmf_is_joined_with_protection() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.ap.announce.rsn.capabilities = caps::MFPC | caps::MFPR;
    world.ap.m3_rsne = world.ap.announce.rsn.to_element();
    world.connect();
    assert!(world.ap.pmf);
    // Our deauthentication goes out protected, and the AP reads it.
    world.station.stop(&mut world.radio);
    world.deliver();
    assert_eq!(world.ap.deauths, vec![frames::REASON_LEAVING]);
}

#[test]
fn a_network_without_psk_is_found_but_not_joined() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.ap.announce.rsn.akms = vec![Suite::AKM_SAE];
    world.start();
    world.run(SCAN_DWELL_ACTIVE * u32::from(SCAN_ROUNDS) + Duration::from_millis(50));
    // SAE announced without MFPC: not joined.
    assert!(matches!(world.ended(), Some(End::Unsupported(why)) if why.contains("SAE")), "{:?}", world.ended());
}

#[test]
fn a_refused_association_ends_with_its_status() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.ap.assoc_status = 17;
    world.start();
    world.run(Duration::from_secs(1));
    assert_eq!(world.ended(), Some(End::AssocRejected(17)));
}

#[test]
fn an_ap_that_stops_answering_ends_in_a_timeout_after_the_retries() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    // The AP answers probes but not authentication requests.
    world.ap.deaf_to_auth = true;
    world.start();
    world.run(REQUEST_TIMEOUT * u32::from(REQUEST_TRIES) + Duration::from_millis(50));
    assert_eq!(world.ended(), Some(End::Timeout("authentication")));
    assert_eq!(world.ap.auth_requests, usize::from(REQUEST_TRIES));
}

#[test]
fn a_deauthentication_from_the_ap_ends_the_link() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.connect();
    world.ap.deauthenticate(frames::REASON_INACTIVITY);
    world.deliver();
    assert_eq!(world.ended(), Some(End::Deauthenticated(frames::REASON_INACTIVITY)));
    assert!(world.station.send(&mut world.radio, world.now, PEER, IPV4, b"x").is_err());
}

#[test]
fn a_deauthentication_from_someone_else_is_ignored() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.connect();
    let forged = frames::goodbye(false, &STA, &PEER, &PEER, 1, 1);
    world.station.receive(&mut world.radio, world.now, &forged, 44);
    world.deliver();
    assert_eq!(world.station.phase(), Phase::Connected);
}

#[test]
fn an_ap_that_stops_beaconing_is_lost() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.connect();
    world.ap.beaconing = false;
    world.run(Duration::from_millis(1100));
    assert_eq!(world.ended(), Some(End::BeaconLoss));
}

#[test]
fn an_idle_station_sends_a_keepalive() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.connect();
    world.run(KEEPALIVE + Duration::from_millis(10));
    assert_eq!(world.ap.null_frames, 1);
    assert_eq!(world.station.phase(), Phase::Connected);
}

#[test]
fn a_lost_message_4_is_recovered_without_installing_the_key_twice() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.ap.lose_next_message_4 = true;
    world.start();
    world.run(Duration::from_secs(3));
    assert_eq!(world.station.phase(), Phase::Connected);
    assert!(world.ap.authenticator.as_ref().unwrap().is_complete(), "the AP got message 4 on the retransmission");
    assert_eq!(world.radio.installed, vec![(Some(AP), 0), (None, 1)]);
    // The retransmitted message 3 came unprotected (the AP had no PTK yet), so the second message 4 went out
    // unprotected too, which the AP could read. Data afterwards works both ways.
    world.station.send(&mut world.radio, world.now, PEER, IPV4, b"after").unwrap();
    world.deliver();
    assert_eq!(world.ap.received.last().map(|r| r.2.clone()), Some(b"after".to_vec()));
}

#[test]
fn a_changed_rsn_element_in_message_3_ends_the_link() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    let mut downgraded = Rsn::wpa2_personal();
    downgraded.pairwise = vec![Suite::TKIP, Suite::CCMP];
    world.ap.m3_rsne = downgraded.to_element();
    world.start();
    world.run(Duration::from_secs(1));
    assert_eq!(world.ended(), Some(End::Handshake("the RSN element of message 3 is not the one the AP announced")));
    assert_eq!(world.ap.deauths, vec![frames::REASON_IE_DIFFERENT]);
    assert!(world.radio.installed.is_empty());
}

#[test]
fn unprotected_and_replayed_data_is_dropped() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.connect();
    // Unprotected data in the AP's name.
    let plain = frames::data(Direction::FromAp, &AP, &PEER, &STA, 99, None, IPV4, b"plain");
    world.station.receive(&mut world.radio, world.now, &plain, 44);
    // A protected group frame, then the same again.
    let group = world.ap.send_group(IPV4, b"once");
    world.deliver();
    world.station.receive(&mut world.radio, world.now, &group, 44);
    world.deliver();
    assert_eq!(world.received(), vec![(IPV4, b"once".to_vec())]);
}

#[test]
fn a_new_group_key_takes_over() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.connect();
    world.ap.rekey([0x21; 16], 2);
    world.deliver();
    assert_eq!(world.radio.installed.last(), Some(&(None, 2)));
    world.ap.send_group(IPV4, b"with key 2");
    world.deliver();
    assert_eq!(world.received(), vec![(IPV4, b"with key 2".to_vec())]);
}

#[test]
fn stopping_tells_the_ap() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.connect();
    world.station.stop(&mut world.radio);
    world.deliver();
    assert_eq!(world.ended(), Some(End::Stopped));
    assert_eq!(world.ap.deauths, vec![frames::REASON_LEAVING]);
}

#[test]
fn a_wpa2_network_is_not_joined_unprotected_nor_an_open_one() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.start();
    // An open network with the same name, heard first.
    let mut body = vec![0; 8];
    body.extend_from_slice(&[100, 0, 0x01, 0]);
    crate::wlan::ie::push(&mut body, crate::wlan::ie::SSID, SSID);
    let open = frames::management(frames::BEACON, &BROADCAST_ADDR, &PEER, &PEER, 1, &body);
    world.station.receive(&mut world.radio, world.now, &open, 44);
    assert_eq!(world.station.phase(), Phase::Scanning);
    // The real one is then joined.
    world.run(Duration::from_secs(2));
    assert_eq!(world.station.phase(), Phase::Connected);
}

#[test]
fn the_station_survives_arbitrary_frames_in_every_phase() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    world.start();
    let mut seed = 0x1234_5678_u32;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for round in 0..400 {
        let len = (next() % 160) as usize;
        let mut frame: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        // Half of them look like they come from the AP to us.
        if round % 2 == 0 && frame.len() >= 24 {
            frame[4..10].copy_from_slice(&STA);
            frame[10..16].copy_from_slice(&AP);
        }
        world.station.receive(&mut world.radio, world.now, &frame, 44);
        world.run(Duration::from_millis(10));
    }
}

/// The stick's switches take time; the dwell starts after them, so a slow switch does not eat the listening.
/// (The first hardware runs: a calibration on every scan channel, about 255 ms a hop, and nothing heard.)
#[test]
fn the_dwell_starts_once_the_radio_is_on_the_channel() {
    let mut world = World::new(vec![1, 6, 44], 44, PASSPHRASE);
    world.radio.scan_switch = Duration::from_millis(300);
    world.radio.calibration = Duration::from_millis(400);
    world.connect();
    // Calibrated once, on the network's channel only.
    assert_eq!(world.radio.calibrated, vec![44]);
}

#[test]
fn a_dfs_channel_is_scanned_passively() {
    let mut world = World::new(vec![100], 100, PASSPHRASE);
    // The AP's next beacon is 80 ms away.
    world.ap.next_beacon = world.now + Duration::from_millis(80);
    world.start();
    world.run(Duration::from_millis(70));
    assert_eq!((world.ap.probe_requests, world.ap.auth_requests), (0, 0), "nothing sent before a beacon");
    // The AP's beacon comes within the passive dwell, and only then does the station speak.
    world.run(Duration::from_secs(2));
    assert_eq!(world.station.phase(), Phase::Connected, "{:?}", world.events);
    assert_eq!(dwell(100), SCAN_DWELL_PASSIVE);
    assert_eq!(dwell(44), SCAN_DWELL_ACTIVE);
}

#[test]
fn a_scan_time_lets_the_scan_go_on_past_its_rounds() {
    let mut world = World::new(vec![1, 6], 44, PASSPHRASE);
    world.station.set_scan_time(Duration::from_secs(3));
    world.start();
    world.run(Duration::from_millis(2500));
    assert_eq!(world.ended(), None, "still scanning after 2.5 s: {:?}", world.events);
    world.run(Duration::from_millis(800));
    assert_eq!(world.ended(), Some(End::NotFound));
}

// ---- WPA3-Personal: SAE and management frame protection ----

fn wpa3_world(h2e: bool, ap_password: &[u8]) -> World {
    let mut world = World::new(vec![149], 149, PASSPHRASE);
    world.ap = SimAp::wpa3(149, ap_password, h2e);
    world
}

fn notes(world: &mut World) -> String {
    world.station.take_notes().into_iter().map(|(_, note)| note).collect::<Vec<_>>().join("\n")
}

#[test]
fn a_wpa3_network_is_joined_with_sae_hunting_and_pecking_pmf_and_the_igtk() {
    let mut world = wpa3_world(false, PASSPHRASE);
    world.connect();
    let notes = notes(&mut world);
    assert!(notes.contains("joining with Sae, management frame protection, SAE hunting-and-pecking"), "{notes}");
    assert!(notes.contains("SAE accepted") && notes.contains("integrity group key 4 installed"), "{notes}");
    assert!(world.ap.pmf);
    // The association request asked for SAE with MFPC and MFPR, in the AP's layout.
    let request = world.station.association_request().unwrap().to_vec();
    let request = Frame::parse(&request).unwrap();
    let rsne = crate::wlan::ie::find(&request.body[4..], crate::wlan::ie::RSN).unwrap();
    let rsn = Rsn::parse(rsne).unwrap();
    assert_eq!(rsn.akms, vec![Suite::AKM_SAE]);
    assert_eq!(rsn.capabilities & (caps::MFPC | caps::MFPR), caps::MFPC | caps::MFPR);
    assert_eq!(rsn.group_management, Some(Suite::BIP_CMAC));
    // Data both ways.
    world.station.send(&mut world.radio, world.now, PEER, IPV4, b"over WPA3").unwrap();
    world.deliver();
    assert_eq!(world.ap.received.last().map(|r| r.2.clone()), Some(b"over WPA3".to_vec()));
    world.ap.send_data(STA, IPV4, b"back");
    world.deliver();
    assert_eq!(world.received(), vec![(IPV4, b"back".to_vec())]);
}

#[test]
fn a_wpa3_network_that_says_h2e_is_joined_with_hash_to_element() {
    let mut world = wpa3_world(true, PASSPHRASE);
    world.connect();
    assert!(notes(&mut world).contains("SAE hash-to-element"));
    let request = world.station.association_request().unwrap().to_vec();
    let request = Frame::parse(&request).unwrap();
    assert_eq!(crate::wlan::ie::find(&request.body[4..], crate::wlan::ie::RSNX), Some(&[0x20][..]));
}

#[test]
fn a_transition_network_is_joined_with_sae() {
    let mut world = World::new(vec![44], 44, PASSPHRASE);
    let mut rsn = world.ap.announce.rsn.clone();
    rsn.akms = vec![Suite::AKM_PSK, Suite::AKM_SAE];
    rsn.capabilities = caps::MFPC;
    world.ap.m3_rsne = rsn.to_element();
    world.ap.announce.rsn = rsn;
    world.connect();
    assert!(notes(&mut world).contains("joining with Sae"));
}

#[test]
fn an_anti_clogging_token_is_sent_back_and_the_join_goes_on() {
    let mut world = wpa3_world(false, PASSPHRASE);
    world.ap.sae_token = Some(vec![0xc4; 32]);
    world.connect();
    assert!(notes(&mut world).contains("commit (with the AP's token) sent"));
}

#[test]
fn a_wrong_wpa3_password_ends_in_an_sae_timeout() {
    let mut world = wpa3_world(false, b"another password!");
    world.start();
    world.run(Duration::from_secs(3));
    assert_eq!(world.ended(), Some(End::Timeout("SAE authentication")));
    assert!(world.radio.installed.is_empty());
}

#[test]
fn with_pmf_a_forged_deauthentication_is_checked_with_an_sa_query_and_ignored() {
    let mut world = wpa3_world(false, PASSPHRASE);
    world.connect();
    // Someone sends an unprotected deauthentication in the AP's name; the AP answers our SA Query.
    world.ap.deauthenticate(frames::REASON_INACTIVITY);
    world.run(Duration::from_millis(1500));
    assert_eq!(world.ap.sa_queries, 1);
    assert_eq!(world.station.phase(), Phase::Connected, "{:?}", world.events);
    assert!(notes(&mut world).contains("SA Query answered"));
}

#[test]
fn with_pmf_an_unanswered_sa_query_ends_the_link() {
    let mut world = wpa3_world(false, PASSPHRASE);
    world.connect();
    world.ap.answers_sa_query = false;
    world.ap.deauthenticate(frames::REASON_INACTIVITY);
    world.run(SA_QUERY_MAX + Duration::from_millis(100));
    assert!(world.ap.sa_queries >= 3, "retried: {}", world.ap.sa_queries);
    assert_eq!(world.ended(), Some(End::Deauthenticated(frames::REASON_INACTIVITY)));
}

#[test]
fn with_pmf_a_protected_deauthentication_ends_the_link() {
    let mut world = wpa3_world(false, PASSPHRASE);
    world.connect();
    world.ap.deauthenticate_protected(frames::REASON_LEAVING);
    world.deliver();
    assert_eq!(world.ended(), Some(End::Deauthenticated(frames::REASON_LEAVING)));
}

#[test]
fn with_pmf_a_group_deauthentication_needs_a_valid_bip() {
    let mut world = wpa3_world(false, PASSPHRASE);
    world.connect();
    world.ap.deauthenticate_group(frames::REASON_INACTIVITY, true);
    world.deliver();
    assert_eq!(world.station.phase(), Phase::Connected);
    world.ap.deauthenticate_group(frames::REASON_INACTIVITY, false);
    world.deliver();
    assert_eq!(world.ended(), Some(End::Deauthenticated(frames::REASON_INACTIVITY)));
}

#[test]
fn with_pmf_the_station_answers_the_aps_sa_query_and_leaves_protected() {
    let mut world = wpa3_world(true, PASSPHRASE);
    world.connect();
    world.ap.sa_query_request();
    world.deliver();
    assert_eq!(world.ap.sa_query_responses, 1);
    world.station.stop(&mut world.radio);
    world.deliver();
    assert_eq!(world.ap.deauths, vec![frames::REASON_LEAVING]);
}

#[test]
fn a_wpa3_password_shorter_than_wpa2_allows_is_used_for_sae_only() {
    let mut world = wpa3_world(false, b"short");
    world.station = Station::new(SSID, b"short", STA, vec![149]).unwrap();
    world.connect();
    // The same password on a WPA2-only network: not joinable without a PSK.
    let mut wpa2 = World::new(vec![44], 44, PASSPHRASE);
    wpa2.station = Station::new(SSID, b"short", STA, vec![44]).unwrap();
    wpa2.start();
    wpa2.run(Duration::from_secs(1));
    assert!(matches!(wpa2.ended(), Some(End::Unsupported(_))), "{:?}", wpa2.ended());
}
