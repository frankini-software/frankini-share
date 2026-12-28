// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! VHT for AWDL data: unicast data frames to a peer that announces VHT (an IEEE 802.11 container TLV holding a
//! VHT Capabilities element, as iPhones send) go out as VHT, acknowledged, at an MCS adapted per peer from the chip's
//! TX reports, when the radio sends VHT (the RTL8851B, the RTL8822B and the AIC8800D80; not the ESP32 board); every
//! other frame keeps the rate owly-awdl chose.
//!
//! They go 20 MHz wide ([`TX_WIDTH`]), on the primary channel, whatever width the stick receives: a peer's reception
//! of our 40 or 80 MHz frames has not been shown to work yet, and 20 MHz is what every AWDL peer receives.
//!
//! Rate adaptation, per peer, per TX report (one per frame; frames in A-MPDUs report when a report number is
//! free): start at MCS 4; a report of a frame sent at the first attempt adds to a clean run, and 16 in a row step up one
//! MCS (up to 8, the highest at 20 MHz for one stream); a report of a frame that needed three attempts or more, or
//! failed, steps down one (to 0); two attempts end the clean run. A run of [`FALL_BACK_AFTER`] failed frames in a row
//! falls back: the peer's data keeps owly-awdl's own (legacy) rate for [`LEGACY_FOR`], then VHT is tried again from
//! MCS 0. Stepping down alone does not help a peer that receives none of our VHT frames at any MCS. Reports that come
//! during the fallback are of VHT frames sent before it, and change nothing.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use frankini_radio::phy::Bandwidth;
use frankini_radio::stick::{Rate, TxReport};

use crate::frames::{self, IE_VHT_CAPABILITIES, TLV_IEEE80211_CONTAINER};

pub const START_MCS: u8 = 4;
/// The highest VHT MCS at 20 MHz with one stream (MCS 9 is not defined there).
pub const MAX_MCS: u8 = 8;
/// Clean reports in a row before stepping up.
pub const STEP_UP_AFTER: u32 = 16;
/// The width VHT data goes at.
pub const TX_WIDTH: Bandwidth = Bandwidth::Mhz20;
/// Failed frames in a row that make a peer fall back to the legacy rate, and for how long.
pub const FALL_BACK_AFTER: u32 = 4;
pub const LEGACY_FOR: Duration = Duration::from_secs(10);

/// The sender of an AWDL action frame and whether it announces VHT; `None` for other frames, and for one whose TLVs
/// run past it before a VHT element.
pub fn announces_vht(frame: &[u8]) -> Option<([u8; 6], bool)> {
    if !frames::is_awdl_action(frame) {
        return None;
    }
    let sender = frames::sender(frame)?;
    let mut walk = frames::tlvs(frame);
    for tlv in walk.by_ref() {
        if tlv.kind == TLV_IEEE80211_CONTAINER
            && frames::elements(tlv.value(frame)).any(|(id, _)| id == IE_VHT_CAPABILITIES)
        {
            return Some((sender, true));
        }
    }
    walk.overrun().is_none().then_some((sender, false))
}

/// One peer's rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateControl {
    pub mcs: u8,
    clean: u32,
    /// Failed frames in a row.
    failed: u32,
    /// Until when the peer's data keeps the legacy rate.
    legacy_until: Option<Instant>,
}

impl Default for RateControl {
    fn default() -> Self {
        RateControl { mcs: START_MCS, clean: 0, failed: 0, legacy_until: None }
    }
}

/// What a TX report changed for a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// VHT at this MCS from now on.
    Mcs(u8),
    /// A run of failures: the legacy rate for [`LEGACY_FOR`], then VHT from MCS 0.
    Legacy,
}

impl RateControl {
    /// One TX report of a frame sent at this peer's rate (`result` 0 when it was acknowledged), at `now`.
    pub fn report(&mut self, result: u8, attempts: u8, now: Instant) -> Option<Change> {
        // Frames sent before the fallback report during it: the fallback already answered them.
        if self.legacy(now) {
            return None;
        }
        let before = self.mcs;
        if result != 0 {
            self.clean = 0;
            self.failed += 1;
            if self.failed >= FALL_BACK_AFTER {
                self.failed = 0;
                self.mcs = 0;
                self.legacy_until = Some(now + LEGACY_FOR);
                return Some(Change::Legacy);
            }
            self.mcs = self.mcs.saturating_sub(1);
        } else if attempts >= 3 {
            self.failed = 0;
            self.clean = 0;
            self.mcs = self.mcs.saturating_sub(1);
        } else if attempts <= 1 {
            self.failed = 0;
            self.clean += 1;
            if self.clean >= STEP_UP_AFTER {
                self.mcs = (self.mcs + 1).min(MAX_MCS);
                self.clean = 0;
            }
        } else {
            self.failed = 0;
            self.clean = 0;
        }
        (self.mcs != before).then_some(Change::Mcs(self.mcs))
    }

    /// Whether the peer's data keeps the legacy rate at `now`.
    pub fn legacy(&self, now: Instant) -> bool {
        self.legacy_until.is_some_and(|until| now < until)
    }
}

/// The VHT choice for all peers.
#[derive(Debug, Clone)]
pub struct VhtPolicy {
    /// Whether the radio sends VHT at all.
    sends_vht: bool,
    peers: HashMap<[u8; 6], RateControl>,
    /// Peers that fell back to the legacy rate, so far.
    pub fallbacks: u64,
}

impl VhtPolicy {
    /// The policy of a radio that sends VHT (`sends_vht`) or not.
    pub fn new(sends_vht: bool) -> VhtPolicy {
        VhtPolicy { sends_vht, peers: HashMap::new(), fallbacks: 0 }
    }

    /// A frame heard: a peer announcing VHT is taken on (a peer that stops announcing it is dropped).
    pub fn heard(&mut self, frame: &[u8]) {
        match announces_vht(frame) {
            Some((peer, true)) => {
                self.peers.entry(peer).or_default();
            }
            Some((peer, false)) => {
                self.peers.remove(&peer);
            }
            None => {}
        }
    }

    /// Takes `peer` on as announcing VHT.
    pub fn add_peer(&mut self, peer: [u8; 6]) {
        self.peers.entry(peer).or_default();
    }

    /// Keeps the peers `valid` says are still there (the node's valid peers): one that left forgets its rate.
    pub fn retain(&mut self, valid: impl Fn(&[u8; 6]) -> bool) {
        self.peers.retain(|peer, _| valid(peer));
    }

    pub fn peer_mcs(&self, peer: [u8; 6]) -> Option<u8> {
        self.peers.get(&peer).map(|c| c.mcs)
    }

    /// The rate and acknowledgement for `frame` at `now`: VHT at [`TX_WIDTH`], acknowledged, for unicast data to a VHT
    /// peer that has not fallen back, when the radio sends VHT; otherwise `None` (keep the node's
    /// choice).
    pub fn rate_for(&self, frame: &[u8], now: Instant) -> Option<Rate> {
        if !self.sends_vht {
            return None;
        }
        let data = frame.first().is_some_and(|fc| (fc >> 2) & 0x3 == 2);
        let to: [u8; 6] = frame.get(4..10)?.try_into().ok()?;
        if !data || to[0] & 1 != 0 {
            return None;
        }
        let control = self.peers.get(&to).filter(|c| !c.legacy(now))?;
        Some(Rate::Vht { mcs: control.mcs, sgi: false, bw: TX_WIDTH })
    }

    /// A TX report at `now`: a VHT frame's outcome moves its peer's rate. Returns the peer and what changed.
    pub fn report(&mut self, r: &TxReport, now: Instant) -> Option<([u8; 6], Change)> {
        let (Some(to), Some(Rate::Vht { .. })) = (r.to, r.rate) else { return None };
        let control = self.peers.get_mut(&to)?;
        let change = control.report(r.result, r.attempts, now)?;
        if change == Change::Legacy {
            self.fallbacks += 1;
        }
        Some((to, change))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; 6] = [0x72, 0x82, 0x0a, 0x6a, 0xe5, 0xbd];

    fn psf(with_vht: bool) -> Vec<u8> {
        let mut f = vec![0xd0, 0, 0, 0];
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&PEER);
        f.extend_from_slice(&frames::AWDL_BSSID);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&[127, 0x00, 0x17, 0xf2, 8, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        f.extend_from_slice(&[21, 2, 0, 0x4a, 2]);
        if with_vht {
            // As the iPhone's capture: IE 191 with 12 bytes.
            let ie = [0xbf, 0x0c, 0x32, 0x00, 0x80, 0x03, 0xfa, 0xff, 0x00, 0x00, 0xfa, 0xff, 0x00, 0x00];
            f.extend_from_slice(&[17, ie.len() as u8, 0]);
            f.extend_from_slice(&ie);
        }
        f
    }

    fn data_to(peer: [u8; 6]) -> Vec<u8> {
        let mut f = vec![0x08, 0, 0, 0];
        f.extend_from_slice(&peer);
        f.extend_from_slice(&[2; 6]);
        f.extend_from_slice(&frames::AWDL_BSSID);
        f.extend_from_slice(&[0, 0]);
        f
    }

    fn report(result: u8, attempts: u8, mcs: u8) -> TxReport {
        TxReport {
            sn: 1,
            result,
            attempts,
            submitted: None,
            reported: std::time::Instant::now(),
            to: Some(PEER),
            rate: Some(Rate::Vht { mcs, sgi: false, bw: TX_WIDTH }),
            seq: None,
        }
    }

    #[test]
    fn a_peer_announcing_vht_gets_vht_data_20_mhz_wide() {
        let now = Instant::now();
        assert_eq!(announces_vht(&psf(true)), Some((PEER, true)));
        assert_eq!(announces_vht(&psf(false)), Some((PEER, false)));
        let mut p = VhtPolicy::new(true);
        assert_eq!(p.rate_for(&data_to(PEER), now), None);
        p.heard(&psf(true));
        // Whatever the stick receives, sent 20 MHz wide.
        assert_eq!(
            p.rate_for(&data_to(PEER), now),
            Some(Rate::Vht { mcs: START_MCS, sgi: false, bw: Bandwidth::Mhz20 })
        );
        // Action frames and multicast keep the node's rate.
        assert_eq!(p.rate_for(&psf(true), now), None);
        assert_eq!(p.rate_for(&data_to([0x33, 0x33, 0, 0, 0, 0xfb]), now), None);
        // A radio that sends no VHT (the ESP32 board): nothing changes.
        let mut narrow = VhtPolicy::new(false);
        narrow.heard(&psf(true));
        assert_eq!(narrow.rate_for(&data_to(PEER), now), None);
        // A peer that stops announcing VHT is dropped.
        p.heard(&psf(false));
        assert_eq!(p.rate_for(&data_to(PEER), now), None);
        // So is one that left the node's peers.
        p.heard(&psf(true));
        p.retain(|peer| *peer != PEER);
        assert_eq!(p.peer_mcs(PEER), None);
    }

    #[test]
    fn clean_runs_step_up_and_failures_step_down_per_report() {
        let now = Instant::now();
        let mut p = VhtPolicy::new(true);
        p.heard(&psf(true));
        for _ in 0..STEP_UP_AFTER - 1 {
            assert_eq!(p.report(&report(0, 1, 4), now), None);
        }
        assert_eq!(p.report(&report(0, 1, 4), now), Some((PEER, Change::Mcs(5))));
        // Two attempts end the clean run without a step.
        assert_eq!(p.report(&report(0, 2, 5), now), None);
        // Three failed frames step down three times.
        assert_eq!(p.report(&report(1, 4, 5), now), Some((PEER, Change::Mcs(4))));
        assert_eq!(p.report(&report(1, 4, 5), now), Some((PEER, Change::Mcs(3))));
        assert_eq!(p.report(&report(1, 4, 5), now), Some((PEER, Change::Mcs(2))));
        // Bounded at 0 and 8.
        let mut c = RateControl { mcs: 0, ..RateControl::default() };
        assert_eq!(c.report(0, 8, now), None);
        let mut c = RateControl { mcs: MAX_MCS, ..RateControl::default() };
        for _ in 0..STEP_UP_AFTER {
            assert_eq!(c.report(0, 1, now), None);
        }
        // Reports of legacy frames do not count.
        let mut legacy = report(1, 4, 0);
        legacy.rate = Some(Rate::Legacy(12));
        assert_eq!(p.report(&legacy, now), None);
    }

    #[test]
    fn a_run_of_failures_falls_back_to_the_legacy_rate_then_tries_vht_again() {
        let now = Instant::now();
        let mut p = VhtPolicy::new(true);
        p.heard(&psf(true));
        // A success between failures breaks the run.
        for _ in 0..FALL_BACK_AFTER - 1 {
            p.report(&report(1, 8, 4), now);
        }
        p.report(&report(0, 1, 1), now);
        assert!(p.rate_for(&data_to(PEER), now).is_some());
        for _ in 0..FALL_BACK_AFTER - 1 {
            assert!(matches!(p.report(&report(1, 8, 1), now), Some((PEER, Change::Mcs(_))) | None));
        }
        assert_eq!(p.report(&report(1, 8, 0), now), Some((PEER, Change::Legacy)));
        assert_eq!(p.fallbacks, 1);
        // Reports of frames sent before the fallback change nothing during it.
        for _ in 0..2 * FALL_BACK_AFTER {
            assert_eq!(p.report(&report(1, 8, 3), now + LEGACY_FOR / 4), None);
        }
        assert_eq!(p.fallbacks, 1);
        // The node's own rate meanwhile, then VHT from MCS 0.
        assert_eq!(p.rate_for(&data_to(PEER), now + LEGACY_FOR / 2), None);
        assert_eq!(
            p.rate_for(&data_to(PEER), now + LEGACY_FOR),
            Some(Rate::Vht { mcs: 0, sgi: false, bw: Bandwidth::Mhz20 })
        );
    }
}
