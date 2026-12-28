// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Carrier frequency offset (CFO) tracking: the crystal trimmed towards the station we talk to, so our frames
//! (and our acknowledgements) reach it on its own frequency.
//!
//! The logic follows Realtek's rtw89 driver for Linux (phy.c: `rtw89_phy_cfo_dm` and its helpers; Copyright (c)
//! Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause). Every 2 s the average
//! offset of the linked station's OFDM frames (the PPDU status's frequency-domain CFO, in quarter kHz) moves the
//! crystal's capacitor setting by one or three steps while it is above 2 kHz, within 64 steps of the efuse value;
//! the remainder is handed to the BB's digital compensation. Without a link the crystal steps back to the efuse
//! value.

use crate::wifi::Chip;

/// Thresholds in quarter kHz.
const ENABLE_TH: i32 = 2 << 2;
const STOP_TH: i32 = 2 << 2;
const STOP_TH_4: i32 = 30 << 2;
const STOP_TH_3: i32 = 20 << 2;
const STOP_TH_2: i32 = 10 << 2;
const STOP_TH_1: i32 = 3 << 2;
const SW_COMP_FINE_TUNE: i32 = 2 << 2;
const PERIOD_CNT: u32 = 15;
const BOUND: i32 = 64;
const DCFO_COMP_SHIFT: u32 = 12;

const XTAL_ON_CTRL3: u32 = 0x28c;
const XTAL_SC_XO: u32 = 0x7f00;
const XTAL_SC_XI: u32 = 0x7f;
/// The BB's residual CFO register and the digital compensation of path S0.
const DCFO: u32 = 0x4264;
const DCFO_COMP_S0: u32 = 0x4b20;
const DCFO_COMP_S0_MASK: u32 = 0x3fff;

/// What one tracking period decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// The crystal setting to write, if it changes.
    pub crystal_cap: Option<u8>,
    /// The digital compensation input (`dcfo_avg`), when there is one to apply.
    pub dcfo: Option<i32>,
    /// The average offset of the period, in quarter kHz.
    pub average: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct CfoTrack {
    default_cap: u8,
    pub crystal_cap: u8,
    is_adjust: bool,
    divergence_lock: bool,
    lock_count: u32,
    /// Offsets of the period: sum and count, in quarter kHz. A fast transfer brings tens of thousands of frames.
    tail: i64,
    count: i64,
}

impl CfoTrack {
    /// Starts at the efuse's crystal setting.
    pub fn new(default_cap: u8) -> CfoTrack {
        let cap = default_cap & 0x7f;
        CfoTrack {
            default_cap: cap,
            crystal_cap: cap,
            is_adjust: false,
            divergence_lock: false,
            lock_count: 0,
            tail: 0,
            count: 0,
        }
    }

    /// One OFDM frame of the linked station, its offset in quarter kHz.
    pub fn sample(&mut self, cfo: i32) {
        self.tail += i64::from(cfo);
        self.count += 1;
    }

    fn upper(&self) -> u8 {
        (i32::from(self.default_cap) + BOUND).min(0x7f) as u8
    }

    fn lower(&self) -> u8 {
        (i32::from(self.default_cap) - BOUND).max(0x1) as u8
    }

    /// One step back towards the efuse value (`rtw89_phy_cfo_reset`).
    fn reset(&mut self) -> Option<u8> {
        self.is_adjust = false;
        if self.crystal_cap == self.default_cap {
            return None;
        }
        self.crystal_cap =
            if self.crystal_cap > self.default_cap { self.crystal_cap - 1 } else { self.crystal_cap + 1 };
        Some(self.crystal_cap)
    }

    /// The crystal setting after an average offset `cfo` (`rtw89_phy_cfo_crystal_cap_adjust`).
    fn adjust(&mut self, cfo: i32) -> Option<u8> {
        if cfo == 0 {
            return None;
        }
        let abs = cfo.abs();
        if !self.is_adjust {
            if abs > ENABLE_TH {
                self.is_adjust = true;
            }
        } else if abs <= STOP_TH {
            self.is_adjust = false;
        }
        if !self.is_adjust {
            return None;
        }
        let sign = cfo.signum();
        let step = if abs > STOP_TH_4 || abs > STOP_TH_3 {
            3
        } else if abs > STOP_TH_2 || abs > STOP_TH_1 {
            1
        } else {
            return None;
        };
        let cap = (i32::from(self.crystal_cap) + step * sign).clamp(0, 127) as u8;
        if cap == self.crystal_cap {
            return None;
        }
        self.crystal_cap = cap;
        Some(cap)
    }

    /// One tracking period (`rtw89_phy_cfo_dm`), `linked` when a station is named.
    pub fn period(&mut self, linked: bool) -> Step {
        let (tail, count) = (self.tail, self.count);
        self.tail = 0;
        self.count = 0;
        if !linked {
            return Step { crystal_cap: self.reset(), dcfo: None, average: None };
        }
        if count == 0 {
            return Step { crystal_cap: None, dcfo: None, average: None };
        }
        // Averages of 16-bit offsets: they fit again.
        let average = (tail / count) as i32;
        let mut dcfo = ((tail << DCFO_COMP_SHIFT) / count) as i32;
        if self.divergence_lock {
            self.lock_count += 1;
            if self.lock_count > PERIOD_CNT {
                self.divergence_lock = false;
                self.lock_count = 0;
                return Step { crystal_cap: None, dcfo: None, average: Some(average) };
            }
            return Step { crystal_cap: self.reset(), dcfo: None, average: Some(average) };
        }
        if self.crystal_cap >= self.upper() || self.crystal_cap <= self.lower() {
            self.divergence_lock = true;
            return Step { crystal_cap: self.reset(), dcfo: None, average: Some(average) };
        }
        let cap = self.adjust(average);
        if cap.is_some() {
            // The crystal moved: the digital compensation is eased by the fine-tune margin.
            if dcfo > 0 {
                dcfo -= SW_COMP_FINE_TUNE << DCFO_COMP_SHIFT;
            } else {
                dcfo += SW_COMP_FINE_TUNE << DCFO_COMP_SHIFT;
            }
        }
        Step { crystal_cap: cap, dcfo: Some(dcfo), average: Some(average) }
    }
}

impl Chip {
    /// Writes the crystal's capacitor setting (both sides, `rtw89_phy_cfo_set_crystal_cap` for this chip).
    pub fn set_crystal_cap(&self, cap: u8) -> Result<(), String> {
        self.write32_mask(XTAL_ON_CTRL3, XTAL_SC_XO, u32::from(cap))?;
        self.write32_mask(XTAL_ON_CTRL3, XTAL_SC_XI, u32::from(cap))
    }

    /// The BB's digital compensation of the residual offset (`rtw89_dcfo_comp`).
    pub fn set_dcfo(&self, dcfo: i32) -> Result<(), String> {
        if dcfo == 0 {
            return Ok(());
        }
        let current = self.phy_read32_mask(DCFO, 0xff)? as i32;
        let value = dcfo / 625 + dcfo.signum() * current;
        self.phy_write32_mask(DCFO_COMP_S0, DCFO_COMP_S0_MASK, value as u32 & DCFO_COMP_S0_MASK)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_large_offset_moves_the_crystal_three_steps_then_one() {
        let mut t = CfoTrack::new(0x4f);
        for _ in 0..10 {
            t.sample(28 << 2);
        }
        let s = t.period(true);
        assert_eq!((s.crystal_cap, s.average), (Some(0x52), Some(28 << 2)));
        t.sample(5 << 2);
        assert_eq!(t.period(true).crystal_cap, Some(0x53));
        // Within 2 kHz the tracking stops.
        t.sample(1 << 2);
        assert_eq!(t.period(true).crystal_cap, None);
        // A negative offset moves it down.
        t.sample(-(25 << 2));
        assert_eq!(t.period(true).crystal_cap, Some(0x50));
    }

    #[test]
    fn a_period_full_of_frames_has_the_average_of_a_quiet_one() {
        let after = |frames: u32, offset: i32| {
            let mut t = CfoTrack::new(0x4f);
            (0..frames).for_each(|_| t.sample(offset));
            t.period(true)
        };
        for offset in [1 << 2, 28 << 2, -(28 << 2), i32::from(i16::MAX), i32::from(i16::MIN)] {
            assert_eq!(after(100_000, offset), after(1, offset), "{offset}");
        }
    }

    #[test]
    fn without_a_link_the_crystal_returns_step_by_step() {
        let mut t = CfoTrack::new(0x4f);
        t.sample(40 << 2);
        t.period(true);
        assert_eq!(t.crystal_cap, 0x52);
        assert_eq!(t.period(false).crystal_cap, Some(0x51));
        assert_eq!(t.period(false).crystal_cap, Some(0x50));
        assert_eq!(t.period(false).crystal_cap, Some(0x4f));
        assert_eq!(t.period(false).crystal_cap, None);
        // No samples, no change.
        assert_eq!(t.period(true), Step { crystal_cap: None, dcfo: None, average: None });
    }
}
