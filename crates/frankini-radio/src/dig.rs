// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Dynamic initial gain (DIG) as the RTL8851B has it: packet-detection thresholds and the segment AGC, set from
//! the signal of the stations we talk to and from the false alarms of the channel.
//!
//! The logic follows Realtek's rtw89 driver for Linux (phy.c: `rtw89_phy_dig` and its helpers; Copyright (c)
//! Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause). On this chip the driver does
//! not set the LNA/TIA/RX-baseband initial gain (`support_igi` is false); what it sets is:
//!
//! - the OFDM packet-detection lower bound: with a link, packets weaker than the link's signal minus a margin are
//!   not detected, so a strong peer's packets are not broken by weaker ones detected inside them; without a link,
//!   the bound is 0 (everything detected);
//! - the CCK packet-detection lower bound, the same way;
//! - whether the segment AGC follows the packet AGC, on when the channel is noisy above the link's signal.
//!
//! Spatial reuse of the packet detection stays off, unlike Linux, which turns it on with the dynamic bound. It
//! lets the PHY skip PPDUs it takes for another BSS's, which needs our own BSS (BSSID, colour) to tell them apart;
//! there is none here (AWDL, frames to stations we are not associated with), and with it on the PHY drops the
//! responses addressed to us: every ACK from an access point we send to was missed, so each frame ended at the
//! retry limit, from the first DIG period on, while beacons were still received.
//!
//! A "link" here is the weakest of the stations we exchange frames with (for AWDL, its valid peers); signals
//! are in dB above -110 dBm, as Linux keeps them. The noise level comes from the false alarms per period: Linux
//! counts them with the IFS-CLM block, here they are the PHY counters' failed detections (break, search failed,
//! L-SIG parity and rate errors, spoofing) and CCK CCAs without a CRC result, over the same 32 µs units.

use crate::phy::{Bandwidth, Counters};
use crate::wifi::Chip;

const RSSI_NOLINK: u8 = 22;
const IGI_RSSI_MIN: u8 = 10;
const ABS_IGI_MIN: u8 = 0xc;
const IGI_OFFSET_MAX: u8 = 25;
const IGI_OFFSET_MUL: u8 = 2;
const IGI_MAX_PERFORMANCE_MODE: u8 = 0x5a;
const IGI_RSSI_MAX: i32 = 110;
const PD_LOW_TH_OFFSET: u8 = 16;
/// The sub-band filter compensation of the 802.11ax generation.
const PD_TH_SB_FLTR_CMP_VAL: u8 = 7;
const PD_TH_MIN_RSSI: u8 = 8;
const PD_TH_MAX_RSSI: u8 = 70;
const CCKPD_TH_MIN_RSSI: i32 = -18;
const FA_TH_2G: [u16; 4] = [22, 44, 66, 88];
const FA_TH_5G: [u16; 4] = [4, 8, 12, 16];
const FA_TH_NOLINK: [u16; 4] = [196, 352, 440, 528];

const SEG0R_PD: u32 = 0x4860;
const PD_LOWER_BOUND: u32 = 0x7c0;
const PD_SPATIAL_REUSE_EN: u32 = 1 << 30;
const BMODE_PDTH_EN: u32 = 0x4b74;
const BMODE_PDTH_LIMIT_EN: u32 = 1 << 30;
const BMODE_PDTH: u32 = 0x4b64;
const BMODE_PDTH_LOWER_BOUND: u32 = 0xff00_0000;
/// Path 0 and 1, primary and secondary 20 MHz: the segment AGC follows the packet AGC (bit 5).
const PAGCUGC_FOLLOW: [u32; 4] = [0x46e8, 0x46ec, 0x47a8, 0x47ac];

/// What DIG writes to the chip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    /// OFDM packet-detection lower bound (0-31, in 2 dB steps above the floor).
    pub pd_lower_bound: u32,
    /// CCK packet-detection lower bound, in dB relative to -110 dBm (a signed byte).
    pub cck_pd_lower_bound: i32,
    pub cck_limit: bool,
    pub sdagc_follows_pagc: bool,
}

/// The DIG state kept between periods.
#[derive(Debug, Clone)]
pub struct Dig {
    /// The link signal and the false-alarm adjusted one, in dB above -110 dBm.
    igi_rssi: u8,
    igi_fa_rssi: u8,
    fa_rssi_offset: u8,
    linked_before: bool,
    /// The noise level of the last period (0-4).
    pub noisy_level: u8,
}

impl Default for Dig {
    fn default() -> Self {
        Dig { igi_rssi: RSSI_NOLINK, igi_fa_rssi: RSSI_NOLINK, fa_rssi_offset: 0, linked_before: false, noisy_level: 0 }
    }
}

/// A signal in dBm as Linux's DIG unit: dB above -110 dBm, at least 0.
pub fn rssi_unit(dbm: i8) -> u8 {
    (i32::from(dbm) + IGI_RSSI_MAX).clamp(0, 127) as u8
}

/// The false alarms of a period in Linux's per-mil units: count × 1000 / period in 32 µs units, at most 999.
pub fn fa_permil(false_alarms: u32, period_ms: u32) -> u16 {
    let period = (period_ms * 250) >> 3;
    if period == 0 {
        return 0;
    }
    ((false_alarms * 1000 + period / 2) / period).min(999) as u16
}

/// The false alarms between two readings of the PHY counters (16-bit, wrapping).
pub fn false_alarms(before: &Counters, after: &Counters) -> u32 {
    let d = |a: u32, b: u32| (b.wrapping_sub(a)) & 0xffff;
    let ofdm = d(before.brk, after.brk)
        + d(before.search_fail, after.search_fail)
        + d(before.parity_error, after.parity_error)
        + d(before.rate_error, after.rate_error)
        + d(before.spoofing, after.spoofing);
    let cck_cca = d(before.cck_cca, after.cck_cca);
    let cck_decoded = d(before.cck_ok, after.cck_ok) + d(before.cck_error, after.cck_error);
    ofdm + cck_cca.saturating_sub(cck_decoded)
}

/// The margin the width adds, in dB (`PD_TH_BW*_CMP_VAL`): the same power over a wider packet leaves less of it in each
/// 20 MHz.
fn width_margin(width: Bandwidth) -> u8 {
    match width {
        Bandwidth::Mhz20 => 0,
        Bandwidth::Mhz40 => 3,
        Bandwidth::Mhz80 => 6,
    }
}

impl Dig {
    /// The setting without a link, as `rtw89_phy_dig_reset` leaves it: everything detected, segment AGC on its own.
    pub fn reset(&mut self) -> Setting {
        *self = Dig::default();
        Setting { pd_lower_bound: 0, cck_pd_lower_bound: 0, cck_limit: false, sdagc_follows_pagc: false }
    }

    /// One DIG period (`__rtw89_phy_dig`): `link` is the weakest linked station's signal in dBm (None without a
    /// link), `fa_permil` the false alarms of the period, `width` the channel's.
    pub fn update(&mut self, link: Option<i8>, fa_permil: u16, is_5g: bool, width: Bandwidth) -> Setting {
        let linked = link.is_some();
        self.igi_rssi = link.map_or(RSSI_NOLINK, rssi_unit);
        if linked != self.linked_before {
            self.igi_fa_rssi = self.igi_rssi;
        }
        self.linked_before = linked;
        let fa_th = match (linked, is_5g) {
            (false, _) => FA_TH_NOLINK,
            (true, false) => FA_TH_2G,
            (true, true) => FA_TH_5G,
        };
        // The noise level and the offset it adds to the signal used for the thresholds.
        let noisy = fa_th.iter().take_while(|th| fa_permil >= **th).count() as u8;
        let mut offset = self.fa_rssi_offset;
        if noisy == 0 && offset < 2 {
            offset = 0;
        } else {
            offset += noisy * IGI_OFFSET_MUL;
        }
        self.fa_rssi_offset = offset.min(IGI_OFFSET_MAX);
        self.noisy_level = noisy;
        let igi_min = self.igi_rssi.saturating_sub(IGI_RSSI_MIN);
        let dyn_max = (igi_min + IGI_OFFSET_MAX).min(IGI_MAX_PERFORMANCE_MODE);
        let dyn_min = igi_min.max(ABS_IGI_MIN);
        self.igi_fa_rssi =
            if dyn_max >= dyn_min { (self.igi_fa_rssi + self.fa_rssi_offset).clamp(dyn_min, dyn_max) } else { dyn_max };
        // Packet detection: the bound follows the lower of the two signals, minus the margin ("under region").
        let under = PD_LOW_TH_OFFSET + PD_TH_SB_FLTR_CMP_VAL + width_margin(width);
        let final_rssi = self.igi_fa_rssi.min(self.igi_rssi);
        let ofdm_cca_th = final_rssi.clamp(PD_TH_MIN_RSSI + under, PD_TH_MAX_RSSI + under);
        let pd = u32::from(ofdm_cca_th - under - PD_TH_MIN_RSSI) >> 1;
        let cck = (i32::from(final_rssi) - i32::from(under)).max(CCKPD_TH_MIN_RSSI) - IGI_RSSI_MAX;
        Setting {
            pd_lower_bound: pd,
            cck_pd_lower_bound: cck,
            cck_limit: true,
            sdagc_follows_pagc: self.igi_fa_rssi > self.igi_rssi,
        }
    }
}

impl Chip {
    pub fn set_dig(&self, s: Setting) -> Result<(), String> {
        self.phy_write32_mask(SEG0R_PD, PD_LOWER_BOUND, s.pd_lower_bound)?;
        self.phy_write32_mask(SEG0R_PD, PD_SPATIAL_REUSE_EN, 0)?;
        self.phy_write32_mask(BMODE_PDTH_EN, BMODE_PDTH_LIMIT_EN, u32::from(s.cck_limit))?;
        self.phy_write32_mask(BMODE_PDTH, BMODE_PDTH_LOWER_BOUND, s.cck_pd_lower_bound as u8 as u32)?;
        for address in PAGCUGC_FOLLOW {
            self.phy_write32_mask(address, 1 << 5, u32::from(s.sdagc_follows_pagc))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_link_everything_is_detected() {
        let mut dig = Dig::default();
        let s = dig.update(None, 0, true, Bandwidth::Mhz20);
        // 22 is below the floor of 8 + 23: the bound is 0.
        assert_eq!(s.pd_lower_bound, 0);
        assert!(!s.sdagc_follows_pagc);
        assert_eq!(dig.reset().pd_lower_bound, 0);
    }

    #[test]
    fn a_strong_link_raises_the_detection_bound() {
        let mut dig = Dig::default();
        // -36 dBm is 74: (74 - 23 - 8) / 2 = 21; CCK: 74 - 23 - 110 = -59.
        let s = dig.update(Some(-36), 0, true, Bandwidth::Mhz20);
        assert_eq!(s.pd_lower_bound, 21);
        assert_eq!(s.cck_pd_lower_bound, -59);
        assert!(!s.sdagc_follows_pagc);
        // A weak link (-86 dBm, 24) keeps the bound at 0.
        assert_eq!(Dig::default().update(Some(-86), 0, true, Bandwidth::Mhz20).pd_lower_bound, 0);
    }

    #[test]
    fn a_wider_channel_lowers_the_detection_bound() {
        // -36 dBm is 74: at 40 MHz (74 - 26 - 8) / 2 = 20, at 80 MHz (74 - 29 - 8) / 2 = 18.
        let at = |width| Dig::default().update(Some(-36), 0, true, width);
        assert_eq!(at(Bandwidth::Mhz40).pd_lower_bound, 20);
        assert_eq!(at(Bandwidth::Mhz80).pd_lower_bound, 18);
        assert_eq!(at(Bandwidth::Mhz80).cck_pd_lower_bound, -65);
    }

    #[test]
    fn false_alarms_raise_the_signal_used_and_let_the_segment_agc_follow() {
        let mut dig = Dig::default();
        dig.update(Some(-60), 0, true, Bandwidth::Mhz20);
        // Noise level 4 at 5 GHz (16 per mil or more): offset 8, the used signal rises above the link's.
        let s = dig.update(Some(-60), 20, true, Bandwidth::Mhz20);
        assert_eq!(dig.noisy_level, 4);
        assert!(s.sdagc_follows_pagc);
        assert_eq!(s.pd_lower_bound, (50 - 23 - 8) / 2);
    }

    #[test]
    fn false_alarms_per_mil_use_32_microsecond_units() {
        // 2000 ms = 62500 units of 32 µs; 625 false alarms = 10 per mil.
        assert_eq!(fa_permil(625, 2000), 10);
        assert_eq!(fa_permil(1_000_000, 2000), 999);
    }
}
