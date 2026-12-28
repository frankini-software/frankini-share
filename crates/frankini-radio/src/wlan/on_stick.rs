// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The station on the stick: [`Stick::station`] puts the firmware's role on port 0
//! to a station's and runs a [`Station`] over the stick's frames, through a [`Radio`] that sends on the stick's
//! queues and tunes its channel. The radio service's worker runs it for each join of the stick's Wi-Fi.
//!
//! What follows the station's phases, as rtw89 follows mac80211's (`rtw89_core_sta_assoc` and friends):
//! - authenticating: the role's address CAM entry names the AP's BSSID;
//! - associated (the handshake starts): the join information connected in an infrastructure network and the port
//!   updated for it (beacon interval, DTIM period) — with [`Role::Station`] only;
//! - ended: the join information disconnected, the port without a link; when the station is dropped, the monitor
//!   role of the bring-up is back.
//!
//! [`Role::Monitor`] keeps the bring-up's monitor role and only sets the BSSID: the chip acknowledges unicast
//! frames to our address in either role (AWDL runs that way). It is the role on the chips whose layer has no station role
//! ([`Stick::has_station_role`]).
//!
//! A scan visits channels without calibrating them (`Stick::scan_channel`); the network's channel is calibrated
//! once the station chooses it (`Stick::set_channel`, then `Stick::prepare_tx`), as rtw89 calibrates when a station
//! is added and rtw88 before a station's first frame. What the scan
//! heard is kept ([`ScanLog`]): frames per channel and the networks, with their signal, to tell why a network was
//! not found.
//!
//! Every frame goes on the management queue with a TX report: management frames at the band's lowest rate (CCK
//! 1 Mb/s on 2.4 GHz, OFDM 6 Mb/s on 5 GHz), data at OFDM 6 Mb/s. Rate control and the data queues are phase 2.
//! The power-save state is never used: the station never tells the AP it sleeps, so the AP never buffers for it.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::frames::{Bss, Frame};
use super::station::{End, Event, InstalledKey, Phase, Radio, Station};
use super::Mac;
use crate::stick::{Outgoing, Queue, Rate, Stick};

/// What to join: from a Quick Share hotspot offer.
pub struct JoinRequest {
    /// 1 to 32 bytes.
    pub ssid: Vec<u8>,
    /// The network's password: 8 to 63 printable ASCII characters for WPA2 (PSK); WPA3 (SAE) takes 1 to 256 bytes.
    /// Never printed (not even by `Debug`).
    pub passphrase: Zeroizing<Vec<u8>>,
    /// The channel the offer's frequency names ([`super::ie::channel_of_frequency`]); `None` scans the common ones.
    pub channel: Option<u8>,
}

impl std::fmt::Debug for JoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinRequest")
            .field("ssid", &String::from_utf8_lossy(&self.ssid))
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

/// The firmware's role while the station runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A station's role, as rtw89 runs a station (the default where the chip's layer has it).
    Station,
    /// The bring-up's monitor role kept, the BSSID set.
    Monitor,
}

/// How a frame of the station goes out: its queue, rate and whether it is acknowledged.
pub fn outgoing(frame: &[u8], channel: u8) -> Outgoing {
    let management = frame.first().is_some_and(|fc| (fc >> 2) & 3 == 0);
    let to_group = frame.get(4).is_some_and(|a1| a1 & 1 == 1);
    let rate = if management && channel <= 14 { Rate::Legacy(2) } else { Rate::Legacy(12) };
    Outgoing { bytes: frame.to_vec(), rate, no_ack: to_group, queue: Queue::Management }
}

/// What the station on the stick has done so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames handed to the stick, and refused because its queue was full.
    pub sent: u64,
    pub refused: u64,
    /// TX reports: frames the AP acknowledged, and frames that ran out of attempts (or were dropped).
    pub acknowledged: u64,
    pub failed: u64,
    /// Keys installed (pairwise and group).
    pub keys: u32,
    /// Channel switches for the scan (without calibration), and tunings with the channel's calibrations.
    pub scan_switches: u32,
    pub calibrations: u32,
}

/// A network heard while the station ran: from its last beacon or probe response.
#[derive(Debug, Clone)]
pub struct Heard {
    pub bss: Bss,
    /// The channel it was heard on, and its signal then.
    pub heard_on: u8,
    pub rssi: Option<i8>,
}

/// What the station on the stick heard: frames with a good FCS per channel, and the networks (at most
/// [`ScanLog::MAX_NETWORKS`], the first ones heard).
#[derive(Debug, Clone, Default)]
pub struct ScanLog {
    pub frames: BTreeMap<u8, u32>,
    pub networks: Vec<Heard>,
}

impl ScanLog {
    pub const MAX_NETWORKS: usize = 64;

    fn heard(&mut self, bytes: &[u8], channel: u8, rssi: Option<i8>) {
        *self.frames.entry(channel).or_default() += 1;
        let Some(bss) = Frame::parse(bytes).and_then(|frame| Bss::parse(&frame, channel)) else { return };
        let heard = Heard { bss, heard_on: channel, rssi };
        if let Some(known) = self.networks.iter_mut().find(|n| n.bss.bssid == heard.bss.bssid) {
            *known = heard;
        } else if self.networks.len() < Self::MAX_NETWORKS {
            self.networks.push(heard);
        }
    }
}

/// The [`Radio`] of the station: the stick.
struct StickRadio<'a> {
    stick: &'a Stick,
    stats: Stats,
    error: Option<String>,
}

impl Radio for StickRadio<'_> {
    fn send(&mut self, frame: &[u8]) {
        match self.stick.send(outgoing(frame, self.stick.channel())) {
            Ok(()) => self.stats.sent += 1,
            Err(_) => self.stats.refused += 1,
        }
    }

    fn scan_channel(&mut self, channel: u8) -> Duration {
        let started = Instant::now();
        if self.stick.channel() != channel {
            self.stats.scan_switches += 1;
            if let Err(error) = self.stick.scan_channel(channel) {
                self.error.get_or_insert(format!("channel {channel}: {error}"));
            }
        }
        started.elapsed()
    }

    fn set_channel(&mut self, channel: u8) -> Duration {
        let started = Instant::now();
        if !self.stick.is_calibrated_on(channel) {
            self.stats.calibrations += 1;
            // The station joins on this channel: its calibration runs before the first frame (rtw88's
            // `rtw_ops_mgd_prepare_tx`).
            if let Err(error) = self.stick.set_channel(channel).and_then(|()| self.stick.prepare_tx()) {
                self.error.get_or_insert(format!("channel {channel}: {error}"));
            }
        }
        started.elapsed()
    }

    fn key_installed(&mut self, _key: InstalledKey<'_>) {
        // CCMP runs in software: the frames reach the stick already protected. With hardware CCMP (phase 2) the key
        // goes in the security CAM here (`rtw89_cam_send_sec_key_cmd`).
        self.stats.keys += 1;
    }

    fn random(&mut self, buf: &mut [u8]) {
        // A nonce of the handshake: without the system's random source there is no safe way on.
        getrandom::fill(buf).expect("the system's random source failed");
    }
}

/// The station running on the stick. Dropping it leaves the network (deauthentication) and gives the stick its
/// monitor role back.
pub struct StickStation<'a> {
    role: Role,
    station: Station,
    radio: StickRadio<'a>,
    start: Instant,
    phase: Phase,
    events: VecDeque<Event>,
    log: ScanLog,
}

impl std::fmt::Debug for StickStation<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StickStation").field("role", &self.role).field("phase", &self.phase).finish_non_exhaustive()
    }
}

impl Stick {
    /// Joins the network of `request` as a station, in the firmware's station role where the chip's layer has it and
    /// in its monitor role elsewhere. The Wi-Fi part must not be running AWDL. See [`StickStation`].
    pub fn station(&self, request: &JoinRequest) -> Result<StickStation<'_>, String> {
        self.station_with_role(request, if self.has_station_role() { Role::Station } else { Role::Monitor })
    }

    /// As [`Stick::station`], in the firmware role `role`.
    pub fn station_with_role(&self, request: &JoinRequest, role: Role) -> Result<StickStation<'_>, String> {
        self.station_with(request, role, None)
    }

    /// As [`Stick::station_with_role`], scanning for `scan_time` (round after round) when given.
    pub fn station_with(
        &self,
        request: &JoinRequest,
        role: Role,
        scan_time: Option<Duration>,
    ) -> Result<StickStation<'_>, String> {
        let channels = request.channel.into_iter().collect();
        let mut station =
            Station::new(&request.ssid, &request.passphrase, self.address(), channels).map_err(|e| e.to_string())?;
        if let Some(time) = scan_time {
            station.set_scan_time(time);
        }
        if role == Role::Station {
            self.role_station()?;
        }
        let mut joined = StickStation {
            role,
            station,
            radio: StickRadio { stick: self, stats: Stats::default(), error: None },
            start: Instant::now(),
            phase: Phase::Idle,
            events: VecDeque::new(),
            log: ScanLog::default(),
        };
        let now = joined.now();
        joined.station.start(&mut joined.radio, now);
        joined.follow_phase();
        Ok(joined)
    }
}

impl StickStation<'_> {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    /// Our address on the network: the stick's.
    pub fn address(&self) -> Mac {
        self.radio.stick.address()
    }

    pub fn phase(&self) -> Phase {
        self.station.phase()
    }

    pub fn stats(&self) -> Stats {
        self.radio.stats
    }

    /// The phases the station entered since the last call, with their times since the station started.
    pub fn take_history(&mut self) -> Vec<(Duration, Phase)> {
        self.station.take_history()
    }

    /// What the station noted since the last call (EAPOL steps and the like), with times; nothing secret.
    pub fn take_notes(&mut self) -> Vec<(Duration, String)> {
        self.station.take_notes()
    }

    /// The time since the station started, the clock of [`StickStation::take_history`].
    pub fn elapsed(&self) -> Duration {
        self.now()
    }

    /// The last association request sent (no secrets in it).
    pub fn association_request(&self) -> Option<&[u8]> {
        self.station.association_request()
    }

    /// What was heard so far.
    pub fn scan_log(&self) -> &ScanLog {
        &self.log
    }

    /// The channels the scan visits, in order.
    pub fn scan_plan(&self) -> &[u8] {
        self.station.channels()
    }

    /// The first error of the stick under the station, once it ended with [`End::RadioFailed`].
    pub fn radio_error(&self) -> Option<&str> {
        self.radio.error.as_deref()
    }

    /// Runs the station for at most `wait`: frames received, timers, the firmware following its phases. Returns
    /// the next event as soon as there is one.
    pub fn poll(&mut self, wait: Duration) -> Option<Event> {
        if let Some(event) = self.events.pop_front() {
            return Some(event);
        }
        let until = Instant::now() + wait;
        loop {
            let next_tick = self.station.next_deadline().map(|at| self.start + at);
            let next = next_tick.map_or(until, |at| at.min(until));
            match self.radio.stick.recv(next.saturating_duration_since(Instant::now())) {
                Ok(Some(frame)) => {
                    self.log.heard(&frame.bytes, frame.channel, frame.rssi);
                    let now = self.now();
                    self.station.receive(&mut self.radio, now, &frame.bytes, frame.channel);
                }
                Ok(None) => {}
                Err(error) => {
                    self.radio.error.get_or_insert(error);
                }
            }
            let now = self.now();
            self.station.tick(&mut self.radio, now);
            self.follow_phase();
            self.count_reports();
            if self.radio.error.is_some() && self.station.phase() != Phase::Idle {
                self.station.stop(&mut self.radio);
                while self.station.poll_event().is_some() {}
                self.events.push_back(Event::Ended(End::RadioFailed));
                self.follow_phase();
            }
            while let Some(event) = self.station.poll_event() {
                self.events.push_back(event);
            }
            if let Some(event) = self.events.pop_front() {
                return Some(event);
            }
            if Instant::now() >= until {
                return None;
            }
        }
    }

    /// Sends an Ethernet payload to `destination` on the network (connected only).
    pub fn send(&mut self, destination: Mac, ethertype: u16, payload: &[u8]) -> Result<(), &'static str> {
        let now = self.now();
        self.station.send(&mut self.radio, now, destination, ethertype, payload)
    }

    /// Leaves the network and gives the stick its monitor role back (as dropping it does).
    pub fn stop(self) {}

    fn count_reports(&mut self) {
        for report in self.radio.stick.take_tx_reports() {
            if report.result == 0 {
                self.radio.stats.acknowledged += 1;
            } else {
                self.radio.stats.failed += 1;
            }
        }
    }

    /// The firmware follows the station's phase changes.
    fn follow_phase(&mut self) {
        let phase = self.station.phase();
        if phase == self.phase {
            return;
        }
        let before = std::mem::replace(&mut self.phase, phase);
        let stick = self.radio.stick;
        let done = match phase {
            Phase::Authenticating => match self.station.network() {
                Some(bss) => stick.set_bssid(bss.bssid),
                None => Ok(()),
            },
            Phase::Handshake if self.role == Role::Station => match self.station.network() {
                Some(bss) => stick.station_associated(bss.bssid, bss.beacon_interval, bss.dtim_period),
                None => Ok(()),
            },
            Phase::Idle if matches!(before, Phase::Handshake | Phase::Connected) && self.role == Role::Station => {
                stick.station_left()
            }
            Phase::Idle | Phase::Scanning => stick.set_bssid([0; 6]),
            _ => Ok(()),
        };
        if let Err(error) = done {
            self.radio.error.get_or_insert(error);
        }
    }
}

impl Drop for StickStation<'_> {
    fn drop(&mut self) {
        self.station.stop(&mut self.radio);
        self.follow_phase();
        let stick = self.radio.stick;
        let _ = match self.role {
            Role::Station => stick.role_monitor(),
            Role::Monitor => stick.set_bssid([0; 6]),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wlan::frames::{self, Direction};

    const AP: Mac = [0x02, 0xaa, 0xaa, 0xaa, 0xaa, 0x01];
    const STA: Mac = [0x02, 0x55, 0x55, 0x55, 0x55, 0x02];

    #[test]
    fn management_frames_go_at_the_lowest_rate_of_the_band_and_broadcast_without_ack() {
        let probe = frames::probe_request(&STA, b"x", 6, 1);
        let out = outgoing(&probe, 6);
        assert_eq!((out.rate, out.no_ack, out.queue), (Rate::Legacy(2), true, Queue::Management));
        let out = outgoing(&probe, 44);
        assert_eq!((out.rate, out.no_ack), (Rate::Legacy(12), true));
        let auth = frames::Auth { algorithm: 0, transaction: 1, status: 0 }.frame(&AP, &STA, &AP, 2);
        let out = outgoing(&auth, 6);
        assert_eq!((out.rate, out.no_ack), (Rate::Legacy(2), false));
        assert_eq!(out.bytes, auth);
    }

    #[test]
    fn data_goes_at_6_mbps_on_both_bands_and_is_acknowledged() {
        let data = frames::data(Direction::ToAp, &AP, &STA, &AP, 3, None, 0x0800, b"ip");
        for channel in [1, 44] {
            let out = outgoing(&data, channel);
            assert_eq!((out.rate, out.no_ack, out.queue), (Rate::Legacy(12), false, Queue::Management));
        }
        assert!(outgoing(&data, 1).rate.code().is_some());
    }

    #[test]
    fn the_scan_log_counts_frames_per_channel_and_keeps_each_network_once() {
        use crate::wlan::frames::Announce;
        use crate::wlan::ie::Rsn;
        let announce = Announce {
            bssid: AP,
            ssid: b"FrankiniTest".to_vec(),
            channel: 149,
            beacon_interval: 100,
            rsn: Rsn::wpa2_personal(),
        };
        let mut log = ScanLog::default();
        log.heard(&announce.beacon(1, 0), 149, Some(-60));
        log.heard(&announce.beacon(2, 0), 149, Some(-55));
        log.heard(&[0x48, 0, 0], 36, None);
        assert_eq!(log.frames.get(&149), Some(&2));
        assert_eq!(log.frames.get(&36), Some(&1));
        assert_eq!(log.networks.len(), 1);
        assert_eq!(
            (log.networks[0].rssi, log.networks[0].heard_on, log.networks[0].bss.channel),
            (Some(-55), 149, 149)
        );
    }

    #[test]
    fn a_join_request_never_prints_its_passphrase() {
        let request = JoinRequest {
            ssid: b"DIRECT-ab".to_vec(),
            passphrase: Zeroizing::new(b"very secret words".to_vec()),
            channel: Some(44),
        };
        let printed = format!("{request:?}");
        assert!(printed.contains("DIRECT-ab") && printed.contains("44"));
        assert!(!printed.contains("secret"));
    }
}
