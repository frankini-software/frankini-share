// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! A station of a WPA2- or WPA3-Personal network, as pure logic: scan → authenticate (open system, or SAE for
//! WPA3) → associate → 4-way handshake → connected, with timeouts and retries at each step, deauthentication and
//! disassociation, beacon loss, and a keepalive.
//!
//! The network's choice ([`Rsn::choose`]): SAE when the network offers it and the password suits it (preferred in
//! a transition network), with management frame protection; PSK otherwise (with protection only when the network
//! requires it). With protection (PMF) the station's own deauthentication and SA Query frames go out protected with
//! CCMP, the AP's unicast deauthentication and disassociation are taken only protected, group-addressed ones only
//! with a valid BIP MMIE ([`super::bip`]); an unprotected one from the AP's address starts an SA Query (11.13): the
//! link ends only if the AP does not answer it, so a forged deauthentication cannot end it. It runs over a [`Radio`]: the caller feeds it the frames heard ([`Station::receive`]) and the
//! time ([`Station::tick`], by [`Station::next_deadline`]), and reads its [`Event`]s.
//!
//! Data is protected with CCMP in software ([`super::ccmp`]): frames reach the radio already encrypted, and arrive
//! from it still encrypted.
//!
//! EAPOL frames are answered protected exactly when the AP's frame was. Once our PTK is in place the AP may still
//! have none: when our message 4 is lost it retransmits message 3 unprotected and installs its own key only on a
//! message 4 it can read, so that answer must go out unprotected; a group message or a later rekey comes protected
//! and is answered so. (Sending every EAPOL frame protected once the PTK is in place would leave such an AP waiting
//! for a message 4 it cannot decrypt until the handshake times out.)
//!
//! **What the hardware adds**, in a `Radio` over `stick::Stick`:
//! - `send`: management frames on the management queue at the band's lowest OFDM/CCK rate (`tx::mgmt_descriptor`);
//!   data frames on a data queue (`Queue::Data`), with rate control; the TX report tells whether the AP acknowledged.
//! - `scan_channel`: `Stick::scan_channel`, a switch without calibrations; `set_channel`: `Stick::set_channel`,
//!   with the channel's calibrations, once the station settles on its network's channel (as rtw89 calibrates when
//!   a station is added, `rtw89_chip_rfk_channel`, and not on a scan's channels). Both block until the radio is
//!   there, and say how long that took: the dwell and the timeouts start after it.
//! - The station role in the firmware instead of the monitor one (`vif.rs`: `FWROLE_MAINTAIN` and `JOININFO` with
//!   the station role, `rtw89_mac_port_update` for a station: net type, BSSID, TBTT), and the address CAM entry
//!   naming the BSSID once associated (`set_addr_cam`), so the chip acknowledges our unicast frames and filters the
//!   BSS's. Power save stays off: the station never tells the AP it sleeps.
//! - `key_installed`: nothing while CCMP runs in software; with hardware CCMP, the key in the security CAM
//!   (`rtw89_cam_send_sec_key_cmd`, `H2C_CL_MAC_SEC_CAM`) and the WD's `sec_en`/`sec_cam_idx`.
//! - `random`: the system's random source (the worker has `getrandom`).

use std::collections::VecDeque;
use std::time::Duration;

use zeroize::Zeroizing;

use super::bip::BipKey;
use super::ccmp::{self, CcmpError};
use super::eapol::{self, KeyFrame, Output, Refusal};
use super::frames::{self, AssocRequest, AssocResponse, Auth, Bss, Direction, Frame};
use super::ie::{self, Choice, Credentials};
use super::keys::{self, KeyError, PMK_LEN, TK_LEN};
use super::sae::{self, PasswordToken, SaeOutput, SaeStation, SaeVerdict, Variant};
use super::supplicant::Supplicant;
use super::{is_group, Mac, ETHERTYPE_EAPOL};

/// How long the station stays on a channel while scanning, counted from when the radio is there: actively (a probe
/// request sent at once, the answers come within a few milliseconds; beacons are heard too) and passively (on a
/// DFS channel nothing may be sent before the network is heard: a beacon interval and some).
pub const SCAN_DWELL_ACTIVE: Duration = Duration::from_millis(100);
pub const SCAN_DWELL_PASSIVE: Duration = Duration::from_millis(120);
/// How many times the channel list is scanned before giving up (unless [`Station::set_scan_time`] says otherwise).
pub const SCAN_ROUNDS: u8 = 3;

/// Whether `channel` is a 5 GHz DFS channel (52-144), where a station may not send before it heard the network.
pub fn is_dfs(channel: u8) -> bool {
    (52..=144).contains(&channel)
}

/// How long a scan stays on `channel` once there.
pub fn dwell(channel: u8) -> Duration {
    if is_dfs(channel) {
        SCAN_DWELL_PASSIVE
    } else {
        SCAN_DWELL_ACTIVE
    }
}
/// How long an answer to an authentication or association request is waited for, and how many times each is sent.
pub const REQUEST_TIMEOUT: Duration = Duration::from_millis(300);
pub const REQUEST_TRIES: u8 = 3;
/// How long the whole 4-way handshake may take from the association on.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
/// How many beacon intervals without a beacon mean the AP is gone (and at least how long).
pub const BEACON_LOSS_INTERVALS: u32 = 10;
pub const BEACON_LOSS_MIN: Duration = Duration::from_secs(1);
/// After how long without sending anything the station sends a null function frame.
pub const KEEPALIVE: Duration = Duration::from_secs(30);
/// How long an SA Query waits for its answer before it is sent again, and how long in all before the link is taken
/// for lost (dot11AssociationSAQueryRetryTimeout and dot11AssociationSAQueryMaximumTimeout's usual values).
pub const SA_QUERY_RETRY: Duration = Duration::from_millis(201);
pub const SA_QUERY_MAX: Duration = Duration::from_secs(1);

/// What the station needs from the radio under it.
pub trait Radio {
    /// Sends an 802.11 frame (from its Frame Control, without FCS) on the current channel.
    fn send(&mut self, frame: &[u8]);
    /// Visits a 2.4 or 5 GHz channel for a scan (no calibration). Returns how long the switch took.
    fn scan_channel(&mut self, channel: u8) -> Duration;
    /// Tunes to the channel the station stays on, with its calibrations (nothing to do when it is already tuned
    /// and calibrated there). Returns how long that took.
    fn set_channel(&mut self, channel: u8) -> Duration;
    /// A key was installed: the pairwise key with `peer`, or group key `id`.
    fn key_installed(&mut self, key: InstalledKey<'_>);
    /// Fills `buf` with random bytes.
    fn random(&mut self, buf: &mut [u8]);
}

/// A key the station installed (see [`Radio::key_installed`]).
#[derive(Clone, Copy)]
pub struct InstalledKey<'a> {
    /// The AP for the pairwise key; `None` for a group key.
    pub peer: Option<Mac>,
    pub id: u8,
    pub tk: &'a [u8; TK_LEN],
}

impl std::fmt::Debug for InstalledKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstalledKey").field("peer", &self.peer).field("id", &self.id).finish_non_exhaustive()
    }
}

/// Why the station is no longer trying or connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// No network with the SSID answered or beaconed on the channels scanned.
    NotFound,
    /// The network was found but cannot be joined (see [`ie::Rsn::choose`]).
    Unsupported(&'static str),
    AuthRejected(u16),
    /// SAE failed: a wrong password (the confirms do not match), a group the AP does not take, a broken exchange.
    AuthFailed(&'static str),
    AssocRejected(u16),
    /// No answer at this step.
    Timeout(&'static str),
    /// The 4-way handshake ended (a downgrade attempt, unreadable key data).
    Handshake(&'static str),
    Deauthenticated(u16),
    Disassociated(u16),
    BeaconLoss,
    /// The key's packet numbers are used up (after 2^48 frames).
    KeyExhausted,
    /// [`Station::stop`].
    Stopped,
    /// The radio under the station failed (never from the station itself: its driver says so).
    RadioFailed,
}

/// What the station tells its caller.
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake is over: data can flow.
    Connected { bssid: Mac, channel: u8, aid: u16 },
    /// A data frame from the network, decrypted: the Ethernet source, destination, type and payload.
    Received { source: Mac, destination: Mac, ethertype: u16, payload: Vec<u8> },
    /// The station stopped; [`Station::start`] tries again.
    Ended(End),
}

impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Event::Connected { channel, aid, .. } => write!(f, "Connected(channel {channel}, aid {aid})"),
            Event::Received { ethertype, payload, .. } => {
                write!(f, "Received({ethertype:#06x}, {} bytes)", payload.len())
            }
            Event::Ended(end) => write!(f, "Ended({end:?})"),
        }
    }
}

/// Where the station is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Scanning,
    Authenticating,
    Associating,
    Handshake,
    Connected,
}

#[derive(Debug)]
enum State {
    Idle,
    Scanning { index: usize, round: u8, until: Duration, unusable: Option<&'static str> },
    Authenticating { tries: u8, until: Duration },
    Associating { tries: u8, until: Duration },
    Handshake { until: Duration },
    Connected,
}

/// The network the station chose and, once associated, the link to it.
struct Link {
    bss: Bss,
    /// Our RSN element, as sent in the association request.
    rsne: Vec<u8>,
    aid: u16,
    qos: bool,
    pairwise: Option<ccmp::Key>,
    group: [Option<ccmp::Key>; 4],
    last_beacon: Duration,
    last_sent: Duration,
    /// What we use on the network: the RSN element, AKM, management frame protection, SAE's variant.
    choice: Choice,
    /// The PMK: PSK's from the start, SAE's once SAE accepted.
    pmk: Option<Zeroizing<[u8; PMK_LEN]>>,
    sae: Option<SaeStation>,
    /// The IGTK, with management frame protection.
    igtk: Option<BipKey>,
    /// An SA Query in progress: its transaction id, when it started, when it is next sent, and the reason of the
    /// unprotected deauthentication or disassociation that started it.
    sa_query: Option<SaQuery>,
}

#[derive(Debug, Clone, Copy)]
struct SaQuery {
    id: [u8; 2],
    started: Duration,
    next: Duration,
    end: End,
}

impl Link {
    /// Whether management frames are protected now: PMF agreed and the pairwise key in place.
    fn protects_management(&self) -> bool {
        self.choice.pmf && self.pairwise.is_some()
    }
}

/// A station of one network.
pub struct Station {
    /// WPA2's PMK from the passphrase, when the passphrase is one (8 to 63 printable characters).
    psk_pmk: Option<Zeroizing<[u8; PMK_LEN]>>,
    /// The password for SAE (any length from 1 to 256 bytes).
    password: Option<Zeroizing<Vec<u8>>>,
    ssid: Vec<u8>,
    own: Mac,
    channels: Vec<u8>,
    /// How long a scan may go on, when set: rounds then continue until this has passed since the start.
    scan_time: Option<Duration>,
    scan_started: Duration,
    state: State,
    link: Option<Link>,
    supplicant: Option<Supplicant>,
    sequence: u16,
    events: VecDeque<Event>,
    /// The time of the last call that may change the phase, and the phases entered since the caller last looked.
    clock: Duration,
    history: Vec<(Duration, Phase)>,
    /// The last association request sent, whole (it holds nothing secret): for logs.
    association_request: Option<Vec<u8>>,
    /// What the handshake did, with times: for logs, nothing secret in it.
    notes: Vec<(Duration, String)>,
}

impl std::fmt::Debug for Station {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Station").field("state", &self.state).finish_non_exhaustive()
    }
}

/// The most events kept for the caller; older ones are dropped first (data, not the station's own state).
const MAX_EVENTS: usize = 256;

impl Station {
    /// A station that joins `ssid` with `passphrase` from our address `own`, looking on `channels` (the one a
    /// Quick Share offer names, or a list to scan; all common ones when empty). The PMK is derived here (PBKDF2, a
    /// few milliseconds).
    /// The password also serves SAE (WPA3-Personal), which takes any length.
    pub fn new(ssid: &[u8], passphrase: &[u8], own: Mac, channels: Vec<u8>) -> Result<Station, KeyError> {
        let psk = keys::psk(passphrase, ssid);
        if (1..=256).contains(&passphrase.len()) {
            let mut station = Station::empty(ssid, own, channels);
            station.psk_pmk = psk.ok();
            station.password = Some(Zeroizing::new(passphrase.to_vec()));
            return Ok(station);
        }
        Err(psk.err().unwrap_or(KeyError::BadPassphrase))
    }

    /// The same with the PMK already derived ([`keys::psk`]): WPA2-Personal only (no password for SAE).
    pub fn with_pmk(ssid: &[u8], pmk: &[u8; PMK_LEN], own: Mac, channels: Vec<u8>) -> Station {
        let mut station = Station::empty(ssid, own, channels);
        station.psk_pmk = Some(Zeroizing::new(*pmk));
        station
    }

    fn empty(ssid: &[u8], own: Mac, channels: Vec<u8>) -> Station {
        Station {
            psk_pmk: None,
            password: None,
            ssid: ssid.to_vec(),
            own,
            channels: if channels.is_empty() { vec![1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161] } else { channels },
            scan_time: None,
            scan_started: Duration::ZERO,
            state: State::Idle,
            link: None,
            supplicant: None,
            sequence: 0,
            events: VecDeque::new(),
            clock: Duration::ZERO,
            history: Vec::new(),
            association_request: None,
            notes: Vec::new(),
        }
    }

    /// What the station noted since the last call (each EAPOL frame received and sent, what the supplicant did with
    /// it, data frames from the AP it could not read), each with its time. Nothing secret in it.
    pub fn take_notes(&mut self) -> Vec<(Duration, String)> {
        std::mem::take(&mut self.notes)
    }

    fn note(&mut self, text: String) {
        if self.notes.len() < 256 {
            self.notes.push((self.clock, text));
        }
    }

    /// The last association request sent, from its MAC header on.
    pub fn association_request(&self) -> Option<&[u8]> {
        self.association_request.as_deref()
    }

    /// The phases entered since the last call, each with the time it was entered (the `now` of the call that made
    /// it; several can share one): for logs, since one received frame may go through more than one phase.
    pub fn take_history(&mut self) -> Vec<(Duration, Phase)> {
        std::mem::take(&mut self.history)
    }

    fn set_state(&mut self, state: State) {
        self.state = state;
        let phase = self.phase();
        if self.history.len() < 64 && self.history.last().map(|(_, p)| *p) != Some(phase) {
            self.history.push((self.clock, phase));
        }
    }

    /// The channels a scan visits, in order.
    pub fn channels(&self) -> &[u8] {
        &self.channels
    }

    /// Lets a scan go on for `time` from [`Station::start`] (round after round) instead of [`SCAN_ROUNDS`] rounds.
    pub fn set_scan_time(&mut self, time: Duration) {
        self.scan_time = Some(time);
    }

    pub fn phase(&self) -> Phase {
        match self.state {
            State::Idle => Phase::Idle,
            State::Scanning { .. } => Phase::Scanning,
            State::Authenticating { .. } => Phase::Authenticating,
            State::Associating { .. } => Phase::Associating,
            State::Handshake { .. } => Phase::Handshake,
            State::Connected => Phase::Connected,
        }
    }

    /// The network chosen, from the scan until the station ends.
    pub fn network(&self) -> Option<&Bss> {
        self.link.as_ref().map(|link| &link.bss)
    }

    /// The next event, oldest first.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    fn event(&mut self, event: Event) {
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    /// When [`Station::tick`] must be called next at the latest.
    pub fn next_deadline(&self) -> Option<Duration> {
        match &self.state {
            State::Idle => None,
            State::Scanning { until, .. }
            | State::Authenticating { until, .. }
            | State::Associating { until, .. }
            | State::Handshake { until } => Some(*until),
            State::Connected => self.link.as_ref().map(|link| {
                let normal = (link.last_beacon + beacon_loss(&link.bss)).min(link.last_sent + KEEPALIVE);
                link.sa_query.map_or(normal, |query| normal.min(query.next))
            }),
        }
    }

    fn next_sequence(&mut self) -> u16 {
        self.sequence = (self.sequence + 1) & 0x0fff;
        self.sequence
    }

    /// Starts (or starts again) with a scan of the channels.
    pub fn start(&mut self, radio: &mut dyn Radio, now: Duration) {
        self.clock = now;
        self.link = None;
        self.supplicant = None;
        self.scan_started = now;
        self.scan_channel(radio, now, 0, 0, None);
    }

    /// Leaves the network (deauthentication, reason "leaving") and stops.
    pub fn stop(&mut self, radio: &mut dyn Radio) {
        if let Some(link) = &self.link {
            if !matches!(self.state, State::Idle | State::Scanning { .. } | State::Authenticating { .. }) {
                let bssid = link.bss.bssid;
                let sequence = self.next_sequence();
                self.send_management(
                    radio,
                    frames::goodbye(false, &bssid, &self.own, &bssid, sequence, frames::REASON_LEAVING),
                );
            }
        }
        if !matches!(self.state, State::Idle) {
            self.end(End::Stopped);
        }
    }

    /// Sends a management frame to the AP, protected with the pairwise key when management frames are protected.
    fn send_management(&mut self, radio: &mut dyn Radio, frame: Vec<u8>) {
        let frame = match self.link.as_mut() {
            Some(link) if link.protects_management() => match link.pairwise.as_mut().map(|key| key.protect(&frame)) {
                Some(Ok(protected)) => protected,
                _ => return,
            },
            _ => frame,
        };
        radio.send(&frame);
    }

    fn end(&mut self, why: End) {
        self.set_state(State::Idle);
        self.link = None;
        self.supplicant = None;
        self.event(Event::Ended(why));
    }

    /// Ends after telling the AP (deauthentication with `reason`).
    fn leave(&mut self, radio: &mut dyn Radio, reason: u16, why: End) {
        if let Some(link) = &self.link {
            let bssid = link.bss.bssid;
            let sequence = self.next_sequence();
            self.send_management(radio, frames::goodbye(false, &bssid, &self.own, &bssid, sequence, reason));
        }
        self.end(why);
    }

    fn scan_channel(
        &mut self,
        radio: &mut dyn Radio,
        now: Duration,
        index: usize,
        round: u8,
        unusable: Option<&'static str>,
    ) {
        let channel = self.channels[index];
        let took = radio.scan_channel(channel);
        if !is_dfs(channel) {
            let sequence = self.next_sequence();
            radio.send(&frames::probe_request(&self.own, &self.ssid, channel, sequence));
        }
        self.set_state(State::Scanning { index, round, until: now + took + dwell(channel), unusable });
    }

    fn authenticate(&mut self, radio: &mut dyn Radio, now: Duration, tries: u8) {
        let Some(link) = &self.link else { return };
        let bssid = link.bss.bssid;
        let Some(variant) = link.choice.sae else {
            let sequence = self.next_sequence();
            radio.send(&Auth { algorithm: 0, transaction: 1, status: 0 }.frame(&bssid, &self.own, &bssid, sequence));
            self.set_state(State::Authenticating { tries, until: now + REQUEST_TIMEOUT });
            return;
        };
        // SAE: the first time, the password element and the commit; afterwards, the last message again.
        let output = if tries == 1 {
            let Some(password) = self.password.clone() else { return };
            let pwe = match variant {
                Variant::HuntingAndPecking => sae::pwe_hunting_and_pecking(&self.own, &bssid, &password),
                Variant::HashToElement => {
                    PasswordToken::derive(&self.ssid, &password, None).map(|pt| pt.pwe(&self.own, &bssid))
                }
            };
            let pwe = match pwe {
                Ok(pwe) => pwe,
                Err(error) => {
                    self.end(End::AuthFailed(error.as_str()));
                    return;
                }
            };
            let mut random = |buf: &mut [u8]| radio.random(buf);
            let (station, commit) = SaeStation::start(variant, pwe, &mut random);
            self.note(format!("SAE ({}) commit sent", variant_name(variant)));
            if let Some(link) = &mut self.link {
                link.sae = Some(station);
            }
            Some(commit)
        } else {
            self.link.as_mut().and_then(|link| link.sae.as_mut()).and_then(SaeStation::retransmit)
        };
        let Some(SaeOutput::Send { transaction, status, fields }) = output else {
            self.end(End::Timeout("SAE authentication"));
            return;
        };
        let sequence = self.next_sequence();
        radio.send(
            &Auth { algorithm: sae::ALGORITHM, transaction, status }
                .frame_with(&fields, &bssid, &self.own, &bssid, sequence),
        );
        self.set_state(State::Authenticating { tries, until: now + REQUEST_TIMEOUT });
    }

    /// An SAE authentication frame from the AP.
    fn sae_received(&mut self, radio: &mut dyn Radio, now: Duration, auth: Auth, fields: &[u8]) {
        // Status codes an SAE exchange carries; any other is the AP refusing us.
        if ![
            sae::STATUS_SUCCESS,
            sae::STATUS_ANTI_CLOGGING_TOKEN_REQUIRED,
            sae::STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED,
            sae::STATUS_UNKNOWN_PASSWORD_IDENTIFIER,
            sae::STATUS_SAE_HASH_TO_ELEMENT,
        ]
        .contains(&auth.status)
        {
            self.end(End::AuthRejected(auth.status));
            return;
        }
        let Some(station) = self.link.as_mut().and_then(|link| link.sae.as_mut()) else { return };
        let outputs = match station.receive(auth.transaction, auth.status, fields) {
            Ok(outputs) => outputs,
            Err(SaeVerdict::Ignored(why)) => {
                self.note(format!("SAE frame dropped: {why}"));
                return;
            }
            Err(SaeVerdict::Failed(error)) => {
                self.note(format!("SAE failed: {error}"));
                self.end(End::AuthFailed(error.as_str()));
                return;
            }
        };
        for output in outputs {
            match output {
                SaeOutput::Send { transaction, status, fields } => {
                    let Some(bssid) = self.link.as_ref().map(|link| link.bss.bssid) else { return };
                    let sequence = self.next_sequence();
                    radio.send(
                        &Auth { algorithm: sae::ALGORITHM, transaction, status }
                            .frame_with(&fields, &bssid, &self.own, &bssid, sequence),
                    );
                    let what = if transaction == 1 { "commit (with the AP's token)" } else { "confirm" };
                    self.note(format!("SAE {what} sent"));
                    if let State::Authenticating { tries, .. } = self.state {
                        self.set_state(State::Authenticating { tries, until: now + REQUEST_TIMEOUT });
                    }
                }
                SaeOutput::Accepted { pmk, .. } => {
                    self.note("SAE accepted: the AP's confirm matches".into());
                    if let Some(link) = &mut self.link {
                        link.pmk = Some(pmk);
                        link.sae = None;
                    }
                    self.associate(radio, now, 1);
                }
            }
        }
    }

    fn associate(&mut self, radio: &mut dyn Radio, now: Duration, tries: u8) {
        let Some(link) = &self.link else { return };
        let mut request = AssocRequest::for_network(&link.bss, &link.choice.rsn);
        request.rsne = Some(link.rsne.clone());
        if link.choice.sae == Some(Variant::HashToElement) {
            request.rsnx = Some(ie::rsnx_h2e());
        }
        let (bssid, channel) = (link.bss.bssid, link.bss.channel);
        let sequence = self.next_sequence();
        let frame = request.frame(&self.own, &bssid, channel, sequence);
        radio.send(&frame);
        self.association_request = Some(frame);
        self.set_state(State::Associating { tries, until: now + REQUEST_TIMEOUT });
    }

    /// Time passed: timeouts, retries, the next scan channel, beacon loss, keepalive.
    pub fn tick(&mut self, radio: &mut dyn Radio, now: Duration) {
        self.clock = now;
        match self.state {
            State::Idle => {}
            State::Scanning { index, round, until, unusable } if now >= until => {
                let more_rounds = match self.scan_time {
                    Some(time) => now < self.scan_started + time,
                    None => round + 1 < SCAN_ROUNDS,
                };
                if index + 1 < self.channels.len() {
                    self.scan_channel(radio, now, index + 1, round, unusable);
                } else if more_rounds {
                    self.scan_channel(radio, now, 0, round.saturating_add(1), unusable);
                } else {
                    self.end(unusable.map_or(End::NotFound, End::Unsupported));
                }
            }
            State::Authenticating { tries, until } if now >= until => {
                // SAE bounds its own retransmissions.
                let sae = self.link.as_ref().is_some_and(|link| link.choice.sae.is_some());
                if sae || tries < REQUEST_TRIES {
                    self.authenticate(radio, now, tries.saturating_add(1));
                } else {
                    self.end(End::Timeout("authentication"));
                }
            }
            State::Associating { tries, until } if now >= until => {
                if tries < REQUEST_TRIES {
                    self.associate(radio, now, tries + 1);
                } else {
                    self.end(End::Timeout("association"));
                }
            }
            State::Handshake { until } if now >= until => {
                self.leave(radio, frames::REASON_4WAY_TIMEOUT, End::Timeout("4-way handshake"));
            }
            State::Connected => {
                let Some(link) = &self.link else { return };
                if let Some(query) = link.sa_query.filter(|query| now >= query.next) {
                    if now >= query.started + SA_QUERY_MAX {
                        self.note("SA Query unanswered: the AP's deauthentication or disassociation stands".into());
                        self.end(query.end);
                    } else {
                        self.send_sa_query(radio, now, query);
                    }
                    return;
                }
                let Some(link) = &self.link else { return };
                if now >= link.last_beacon + beacon_loss(&link.bss) {
                    self.end(End::BeaconLoss);
                } else if now >= link.last_sent + KEEPALIVE {
                    let bssid = link.bss.bssid;
                    let sequence = self.next_sequence();
                    radio.send(&frames::null_function(&bssid, &self.own, sequence));
                    if let Some(link) = &mut self.link {
                        link.last_sent = now;
                    }
                }
            }
            _ => {}
        }
    }

    /// A frame heard on `channel` (from its Frame Control, without FCS).
    pub fn receive(&mut self, radio: &mut dyn Radio, now: Duration, bytes: &[u8], channel: u8) {
        self.clock = now;
        let Some(frame) = Frame::parse(bytes) else { return };
        if matches!(self.state, State::Scanning { .. }) {
            self.scanned(radio, now, &frame, channel);
            return;
        }
        let Some(bssid) = self.link.as_ref().map(|link| link.bss.bssid) else { return };
        if frame.addr2 != bssid {
            return;
        }
        if frame.is_management(frames::BEACON) {
            if let Some(link) = &mut self.link {
                link.last_beacon = now;
            }
            return;
        }
        let goodbye = frame.is_management(frames::DEAUTH) || frame.is_management(frames::DISASSOC);
        if goodbye && (frame.addr1 == self.own || is_group(&frame.addr1)) {
            self.goodbye_received(radio, now, bytes, &frame);
            return;
        }
        if frame.is_management(frames::ACTION) && frame.addr1 == self.own {
            self.action_received(radio, now, bytes, &frame);
            return;
        }
        match self.state {
            State::Authenticating { .. } => {
                let Some(auth) = Auth::parse(&frame).filter(|_| frame.addr1 == self.own) else { return };
                if auth.algorithm == sae::ALGORITHM {
                    self.sae_received(radio, now, auth, Auth::fields(&frame));
                    return;
                }
                if let Some(auth) = Some(auth).filter(|a| a.transaction == 2 && a.algorithm == 0) {
                    if auth.status == frames::STATUS_SUCCESS {
                        self.associate(radio, now, 1);
                    } else {
                        self.end(End::AuthRejected(auth.status));
                    }
                }
            }
            State::Associating { .. } => {
                if let Some(response) = AssocResponse::parse(&frame).filter(|_| frame.addr1 == self.own) {
                    self.associated(now, response);
                }
            }
            State::Handshake { .. } | State::Connected => {
                if frames::is_for_station(&frame, &self.own, &bssid) {
                    self.data(radio, now, bytes, &frame);
                }
            }
            State::Idle | State::Scanning { .. } => {}
        }
    }

    fn scanned(&mut self, radio: &mut dyn Radio, now: Duration, frame: &Frame<'_>, channel: u8) {
        let Some(bss) = Bss::parse(frame, channel) else { return };
        if bss.ssid != self.ssid {
            return;
        }
        let credentials = Credentials { sae: self.password.is_some(), psk: self.psk_pmk.is_some() };
        let chosen = match (&bss.rsn, &bss.rsne) {
            (Some(rsn), Some(_)) => rsn.choose(credentials, bss.sae_h2e),
            (None, Some(_)) => Err("the network's RSN element cannot be read"),
            (_, None) => Err("the network is not protected with WPA2 or WPA3"),
        };
        match chosen {
            Ok(choice) => {
                // The network's channel, calibrated: the station stays there.
                let took = radio.set_channel(bss.channel);
                let now = now + took;
                let pmk = if choice.sae.is_some() { None } else { self.psk_pmk.clone() };
                self.note(format!(
                    "joining with {:?}{}{}",
                    choice.akm,
                    if choice.pmf { ", management frame protection" } else { "" },
                    choice.sae.map(|v| format!(", SAE {}", variant_name(v))).unwrap_or_default()
                ));
                self.link = Some(Link {
                    rsne: choice.rsn.to_element(),
                    bss,
                    aid: 0,
                    qos: false,
                    pairwise: None,
                    group: [None, None, None, None],
                    last_beacon: now,
                    last_sent: now,
                    choice,
                    pmk,
                    sae: None,
                    igtk: None,
                    sa_query: None,
                });
                self.authenticate(radio, now, 1);
            }
            Err(why) => {
                if let State::Scanning { unusable, .. } = &mut self.state {
                    *unusable = Some(why);
                }
            }
        }
    }

    fn associated(&mut self, now: Duration, response: AssocResponse) {
        if response.status != frames::STATUS_SUCCESS {
            self.end(End::AssocRejected(response.status));
            return;
        }
        let Some(link) = &mut self.link else { return };
        let Some(ap_rsne) = link.bss.rsne.clone() else { return };
        let Some(pmk) = link.pmk.clone() else { return };
        link.aid = response.aid;
        link.qos = link.bss.wmm && response.wmm;
        link.last_beacon = now;
        let (akm, pmf) = (link.choice.akm, link.choice.pmf);
        self.supplicant =
            Some(Supplicant::with_akm(&pmk, link.bss.bssid, self.own, link.rsne.clone(), ap_rsne, akm, pmf));
        self.set_state(State::Handshake { until: now + HANDSHAKE_TIMEOUT });
    }

    /// A data frame from the AP to us or to a group.
    fn data(&mut self, radio: &mut dyn Radio, now: Duration, bytes: &[u8], frame: &Frame<'_>) {
        let Some(link) = &mut self.link else { return };
        let plain;
        let (frame, protected) = if frame.is_protected() {
            let key = if is_group(&frame.addr1) {
                let Ok((id, _)) = ccmp::peek(bytes) else { return };
                link.group[usize::from(id)].as_mut()
            } else {
                link.pairwise.as_mut()
            };
            let Some(key) = key else { return };
            plain = match key.open(bytes) {
                Ok(opened) => opened.frame,
                Err(error) => {
                    if matches!(self.state, State::Handshake { .. }) {
                        self.note(format!("a protected data frame from the AP did not open: {error}"));
                    }
                    return;
                }
            };
            let Some(frame) = Frame::parse(&plain) else { return };
            (frame, true)
        } else {
            (frame.clone(), false)
        };
        let Some((source, destination, ethertype, payload)) = frames::ethernet(&frame) else {
            if matches!(self.state, State::Handshake { .. }) && frame.is_data() {
                self.note(format!(
                    "a data frame from the AP without LLC/SNAP (flags {:#04x}, tid {:?})",
                    frame.flags, frame.tid
                ));
            }
            return;
        };
        if source == self.own {
            // Our own group frame, sent back by the AP.
            return;
        }
        if ethertype == ETHERTYPE_EAPOL {
            self.eapol(radio, now, &payload, protected);
        } else if protected && matches!(self.state, State::Connected) {
            self.event(Event::Received { source, destination, ethertype, payload });
        }
        // Anything else unprotected, or before the handshake ended, is dropped.
    }

    /// An EAPOL frame from the AP. The answer is protected exactly when the frame was: an AP that retransmits message
    /// 3 because message 4 was lost has no PTK yet and could not read a protected message 4, while a group message
    /// or a rekey comes protected and is answered so.
    fn eapol(&mut self, radio: &mut dyn Radio, now: Duration, payload: &[u8], protected: bool) {
        if self.supplicant.is_none() {
            return;
        }
        self.note(format!("received {}{}", eapol::describe(payload), if protected { " (protected)" } else { "" }));
        let Some(supplicant) = &mut self.supplicant else { return };
        let outputs = {
            let mut random = |buf: &mut [u8]| radio.random(buf);
            supplicant.receive(payload, &mut random)
        };
        let outputs = match outputs {
            Ok(outputs) => outputs,
            Err(Refusal::Ignored(why)) => {
                self.note(format!("dropped by the supplicant: {why}"));
                return;
            }
            Err(Refusal::Fatal(why)) => {
                self.note(format!("the supplicant ends the handshake: {why}"));
                self.leave(radio, frames::REASON_IE_DIFFERENT, End::Handshake(why));
                return;
            }
        };
        for output in outputs {
            match output {
                Output::Send(eapol) => {
                    let rsne = self.link.as_ref().map(|link| link.rsne.clone()).unwrap_or_default();
                    let key_data = KeyFrame::parse(&eapol).map(|key| key.key_data).unwrap_or_default();
                    let same = if key_data.is_empty() {
                        String::new()
                    } else if key_data == rsne {
                        format!("; its RSN element ({} bytes) is the association request's", rsne.len())
                    } else {
                        format!(
                            "; its key data ({} bytes) is NOT the association request's RSN element ({} bytes)",
                            key_data.len(),
                            rsne.len()
                        )
                    };
                    self.note(format!(
                        "sending {}{}{same}",
                        eapol::describe(&eapol),
                        if protected { " (protected)" } else { "" }
                    ));
                    if let Err(error) = self.send_ethernet(radio, now, None, ETHERTYPE_EAPOL, &eapol, protected) {
                        self.leave(radio, frames::REASON_UNSPECIFIED, error);
                        return;
                    }
                }
                Output::InstallPtk(tk) => {
                    self.note("pairwise key installed".into());
                    let Some(link) = &mut self.link else { return };
                    link.pairwise = Some(ccmp::Key::new(&tk, 0, 0));
                    radio.key_installed(InstalledKey { peer: Some(link.bss.bssid), id: 0, tk: &tk });
                }
                Output::InstallGtk { gtk, rsc } => {
                    self.note(format!("group key {} installed (RSC {rsc})", gtk.id));
                    let Some(link) = &mut self.link else { return };
                    let Ok(tk) = <[u8; TK_LEN]>::try_from(gtk.key.as_slice()) else { continue };
                    let tk = Zeroizing::new(tk);
                    link.group[usize::from(gtk.id & 3)] = Some(ccmp::Key::new(&tk, gtk.id, rsc));
                    radio.key_installed(InstalledKey { peer: None, id: gtk.id & 3, tk: &tk });
                }
                Output::InstallIgtk(igtk) => {
                    self.note(format!("integrity group key {} installed (IPN {})", igtk.id, igtk.ipn));
                    let Some(link) = &mut self.link else { return };
                    let Ok(key) = <[u8; TK_LEN]>::try_from(igtk.key.as_slice()) else { continue };
                    link.igtk = Some(BipKey::new(&key, igtk.id, igtk.ipn));
                }
                Output::Complete => {
                    let Some(link) = &self.link else { return };
                    let event = Event::Connected { bssid: link.bss.bssid, channel: link.bss.channel, aid: link.aid };
                    self.set_state(State::Connected);
                    self.event(event);
                }
            }
        }
    }

    /// Sends `payload` of `ethertype` to `destination` (the AP itself when `None`) through the AP, protected with the
    /// pairwise key when `protect` (and the key is in place).
    fn send_ethernet(
        &mut self,
        radio: &mut dyn Radio,
        now: Duration,
        destination: Option<Mac>,
        ethertype: u16,
        payload: &[u8],
        protect: bool,
    ) -> Result<(), End> {
        let sequence = self.next_sequence();
        let Some(link) = &mut self.link else { return Ok(()) };
        let bssid = link.bss.bssid;
        let tid = link.qos.then_some(0);
        let plain = frames::data(
            Direction::ToAp,
            &bssid,
            &self.own,
            &destination.unwrap_or(bssid),
            sequence,
            tid,
            ethertype,
            payload,
        );
        let frame = match link.pairwise.as_mut().filter(|_| protect) {
            Some(key) => match key.protect(&plain) {
                Ok(frame) => frame,
                Err(CcmpError::PnExhausted) => return Err(End::KeyExhausted),
                Err(_) => return Ok(()),
            },
            None => plain,
        };
        link.last_sent = now;
        radio.send(&frame);
        Ok(())
    }

    /// Sends an Ethernet payload to `destination` on the network. Only once connected.
    pub fn send(
        &mut self,
        radio: &mut dyn Radio,
        now: Duration,
        destination: Mac,
        ethertype: u16,
        payload: &[u8],
    ) -> Result<(), &'static str> {
        if !matches!(self.state, State::Connected) {
            return Err("not connected");
        }
        if let Err(end) = self.send_ethernet(radio, now, Some(destination), ethertype, payload, true) {
            self.leave(radio, frames::REASON_UNSPECIFIED, end);
            return Err("the link ended");
        }
        Ok(())
    }
}

impl Station {
    /// A deauthentication or disassociation from the AP's address, to us or to a group.
    fn goodbye_received(&mut self, radio: &mut dyn Radio, now: Duration, bytes: &[u8], frame: &Frame<'_>) {
        let deauth = frame.is_management(frames::DEAUTH);
        let end_of = |reason: u16| if deauth { End::Deauthenticated(reason) } else { End::Disassociated(reason) };
        let Some(link) = &mut self.link else { return };
        if !link.protects_management() {
            // Unprotected (no PMF): whoever can send in the AP's name can end the link, as with any WPA2 network.
            let Some(reason) = frames::reason(frame) else { return };
            if !matches!(self.state, State::Authenticating { .. }) || deauth {
                self.end(end_of(reason));
            }
            return;
        }
        if is_group(&frame.addr1) {
            match link.igtk.as_mut().map(|key| key.verify(bytes)) {
                Some(Ok(())) => {
                    let reason = frames::reason(frame).unwrap_or(0);
                    self.end(end_of(reason));
                }
                Some(Err(error)) => self.note(format!("a group deauthentication or disassociation dropped: {error}")),
                None => self.note("a group deauthentication or disassociation dropped: no IGTK".into()),
            }
            return;
        }
        if frame.is_protected() {
            let opened = link.pairwise.as_mut().map(|key| key.open(bytes));
            match opened {
                Some(Ok(opened)) => {
                    let reason = Frame::parse(&opened.frame).and_then(|plain| frames::reason(&plain)).unwrap_or(0);
                    self.end(end_of(reason));
                }
                _ => self.note("a protected deauthentication or disassociation did not open".into()),
            }
            return;
        }
        // Unprotected while management frames are protected: an SA Query decides (11.13).
        let reason = frames::reason(frame).unwrap_or(0);
        if link.sa_query.is_none() {
            let mut id = [0u8; 2];
            radio.random(&mut id);
            let query = SaQuery { id, started: now, next: now, end: end_of(reason) };
            self.note("an unprotected deauthentication or disassociation: SA Query sent".into());
            self.send_sa_query(radio, now, query);
        }
    }

    fn send_sa_query(&mut self, radio: &mut dyn Radio, now: Duration, mut query: SaQuery) {
        let Some(bssid) = self.link.as_ref().map(|link| link.bss.bssid) else { return };
        let sequence = self.next_sequence();
        self.send_management(radio, frames::sa_query(false, &bssid, &self.own, &bssid, sequence, query.id));
        query.next = now + SA_QUERY_RETRY;
        if let Some(link) = &mut self.link {
            link.sa_query = Some(query);
        }
    }

    /// An action frame from the AP to us: with management frame protection, only protected ones; SA Query requests
    /// are answered, the response to ours ends the query.
    fn action_received(&mut self, radio: &mut dyn Radio, _now: Duration, bytes: &[u8], frame: &Frame<'_>) {
        let Some(link) = &mut self.link else { return };
        if !link.protects_management() || !frame.is_protected() {
            return;
        }
        let Some(Ok(opened)) = link.pairwise.as_mut().map(|key| key.open(bytes)) else {
            self.note("a protected action frame did not open".into());
            return;
        };
        let Some(plain) = Frame::parse(&opened.frame) else { return };
        match frames::parse_sa_query(&plain) {
            Some((false, id)) => {
                let bssid = link.bss.bssid;
                let sequence = self.next_sequence();
                self.send_management(radio, frames::sa_query(true, &bssid, &self.own, &bssid, sequence, id));
            }
            Some((true, id)) if link.sa_query.is_some_and(|query| query.id == id) => {
                link.sa_query = None;
                self.note("SA Query answered: the AP is still there, the unprotected frame is ignored".into());
            }
            Some((true, _)) | None => {}
        }
    }
}

fn variant_name(variant: Variant) -> &'static str {
    match variant {
        Variant::HuntingAndPecking => "hunting-and-pecking",
        Variant::HashToElement => "hash-to-element",
    }
}

/// How long without a beacon from `bss` means it is gone.
fn beacon_loss(bss: &Bss) -> Duration {
    let interval = Duration::from_micros(u64::from(bss.beacon_interval.max(1)) * 1024);
    (interval * BEACON_LOSS_INTERVALS).max(BEACON_LOSS_MIN)
}

#[cfg(test)]
mod tests;
