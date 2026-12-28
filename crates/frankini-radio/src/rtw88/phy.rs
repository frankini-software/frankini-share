// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The PHY of the RTL8822B: the BB, AGC and RF tables with their conditions, RF register access, the TX and RX
//! paths, a 20 MHz channel (BB, RF, CCA and the board's front end), the energy detection, TX power by rate under
//! the regulatory limits, and the firmware's IQ calibration.
//!
//! The values and the order follow Realtek's rtw88 driver for Linux (phy.c `rtw_parse_tbl_phy_cond`,
//! `rtw_phy_cfg_*`, `rtw_phy_read_rf`, `rtw_phy_write_rf_reg_sipi`, `rtw_phy_get_tx_power_index` and the by-rate
//! and limit configuration, rtw8822b.c `rtw8822b_phy_set_param`, `rtw8822b_config_trx_mode`,
//! `rtw8822b_set_channel`, `rtw8822b_adaptivity_init`, `rtw8822b_do_iqk`, `rtw8822b_set_tx_power_index`;
//! Copyright (c) 2018-2019 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use std::time::Duration;

use super::efuse::{Efuse, PathPower};
use super::reg::*;
use super::table;
use super::usb::delay;
use super::Chip;
use crate::phy::{Bandwidth, Chan};

/// The regulation whose TX power limits apply: ETSI (rtw88's `RTW_REGD_ETSI`), as the RTL8851B side applies
/// Italy's (`crate::monitor::COUNTRY`).
pub const REGD_ETSI: u8 = 2;
const REGD_MAX: usize = 13;
const MAX_POWER_INDEX: i8 = 0x3f;
/// Rate sections: CCK, OFDM, HT 1SS, HT 2SS, VHT 1SS, VHT 2SS (rtw88's order).
const RATE_SECTIONS: [&[u8]; 6] = [
    &[0x00, 0x01, 0x02, 0x03],
    &[0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b],
    &[0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13],
    &[0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b],
    &[0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35],
    &[0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f],
];
const DESC_RATES: usize = 0x54;
const CHANNELS_5G: [u8; 49] = [
    36, 38, 40, 42, 44, 46, 48, 52, 54, 56, 58, 60, 62, 64, 100, 102, 104, 106, 108, 110, 112, 116, 118, 120, 122, 124,
    126, 128, 132, 134, 136, 138, 140, 142, 144, 149, 151, 153, 155, 157, 159, 161, 165, 167, 169, 171, 173, 175, 177,
];

/// What the tables' conditions compare (rtw88's `struct rtw_phy_cond` of the driver).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cond {
    pub cut: u8,
    pub pkg: u8,
    pub intf: u8,
    pub rfe: u8,
}

impl Cond {
    /// A USB chip of `cut` on board type `rfe` (rtw88's `rtw_phy_setup_phy_cond`; the package is unknown: 15).
    pub fn usb(cut: u8, rfe: u8) -> Cond {
        Cond { cut: if cut != 0 { cut } else { 15 }, pkg: 15, intf: 1 << 1, rfe }
    }

    /// Whether a table's positive condition word matches.
    fn matches(&self, word: u32) -> bool {
        let cut = ((word >> 24) & 0xf) as u8;
        let pkg = ((word >> 12) & 0xf) as u8;
        let intf = ((word >> 8) & 0xf) as u8;
        let rfe = (word & 0xff) as u8;
        (cut == 0 || cut == self.cut)
            && (pkg == 0 || pkg == self.pkg)
            && (intf == 0 || intf == self.intf)
            && rfe == self.rfe
    }
}

/// The (address, value) pairs of a table that apply to `cond` (rtw88's `rtw_parse_tbl_phy_cond`).
pub fn select(table: &[u32], cond: Cond) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let (mut matched, mut skipped) = (true, false);
    let mut positive = 0u32;
    for &[a, d] in table.as_chunks::<2>().0 {
        if a & (1 << 31) != 0 {
            match (a >> 28) & 0x3 {
                3 => {
                    matched = true;
                    skipped = false;
                }
                2 => matched = !skipped,
                _ => positive = a,
            }
        } else if a & (1 << 30) != 0 {
            if !skipped {
                if cond.matches(positive) {
                    matched = true;
                    skipped = true;
                } else {
                    matched = false;
                    skipped = false;
                }
            } else {
                matched = false;
            }
        } else if matched {
            out.push((a, d));
        }
    }
    out
}

/// The TX and RX paths: A, or A and B.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Paths {
    pub tx: u8,
    pub rx: u8,
}

impl Paths {
    pub fn of(two: bool) -> Paths {
        if two {
            Paths { tx: 0x3, rx: 0x3 }
        } else {
            Paths { tx: 0x1, rx: 0x1 }
        }
    }

    pub fn count(self) -> usize {
        if self.rx == 0x3 {
            2
        } else {
            1
        }
    }
}

/// The CCA values of a front end for 1 and 2 RX paths at 2.4 and 5 GHz: registers 0x82c, 0x830, 0x838.
struct CcaCut {
    reg82c: [u32; 4],
    reg830: [u32; 4],
    reg838: [u32; 4],
}

const CCA_IFEM: CcaCut = CcaCut {
    reg82c: [0x75c97010, 0x75c97010, 0x75c97010, 0x75c97010],
    reg830: [0x79a0eaaa, 0x79a0eaac, 0x79a0eaaa, 0x79a0eaaa],
    reg838: [0x87765541, 0x87746341, 0x87765541, 0x87746341],
};

const CCA_EFEM: CcaCut = CcaCut {
    reg82c: [0x75b86010, 0x75b76010, 0x75b86010, 0x75b76010],
    reg830: [0x79a0eaa8, 0x79a0eaac, 0x79a0eaa8, 0x79a0eaaa],
    reg838: [0x87766451, 0x87766431, 0x87766451, 0x87766431],
};

const CCA_IFEM_EXT: CcaCut = CcaCut {
    reg82c: [0x75da8010, 0x75da8010, 0x75da8010, 0x75da8010],
    reg830: [0x79a0eaaa, 0x97a0eaac, 0x79a0eaaa, 0x79a0eaaa],
    reg838: [0x87765541, 0x86666341, 0x87765561, 0x86666361],
};

/// The board types rtw88 supports: their CCA tables, front end and channel settings; by-rate and limit tables.
#[derive(Clone, Copy)]
struct Board {
    cca_2g: &'static CcaCut,
    cca_5g: &'static CcaCut,
    /// Internal front end at 2.4 GHz and external at 5 GHz (type 2), else internal with the extended CCA.
    ifem2g_efem5g: bool,
    by_rate: &'static [table::PgRow],
    limits: &'static [table::LimitRow],
}

fn board(rfe: u8) -> Result<Board, String> {
    let ext =
        |by_rate, limits| Board { cca_2g: &CCA_IFEM_EXT, cca_5g: &CCA_IFEM_EXT, ifem2g_efem5g: false, by_rate, limits };
    match rfe {
        2 => Ok(Board {
            cca_2g: &CCA_IFEM,
            cca_5g: &CCA_EFEM,
            ifem2g_efem5g: true,
            by_rate: table::BB_PG_TYPE2,
            limits: table::TXPWR_LMT_TYPE2,
        }),
        3 => Ok(ext(table::BB_PG_TYPE3, table::TXPWR_LMT_TYPE0)),
        5 => Ok(ext(table::BB_PG_TYPE5, table::TXPWR_LMT_TYPE5)),
        _ => Err(format!("board type {rfe} is not one rtw88 supports (2, 3, 5)")),
    }
}

/// The 5 GHz sub-bands.
fn band_1(ch: u8) -> bool {
    (36..=48).contains(&ch)
}
fn band_2(ch: u8) -> bool {
    (52..=64).contains(&ch)
}
fn band_3(ch: u8) -> bool {
    (100..=144).contains(&ch)
}
fn band_4(ch: u8) -> bool {
    (149..=177).contains(&ch)
}

/// The RF band-edge value of a 5 GHz channel (`low_band`, `middle_band`, `high_band`).
fn rf_be(channel: u8) -> Option<u32> {
    const LOW: [u8; 15] = [0x7, 0x6, 0x6, 0x5, 0x0, 0x0, 0x7, 0xff, 0x6, 0x5, 0x0, 0x0, 0x7, 0x6, 0x6];
    const MIDDLE: [u8; 23] = [
        0x6, 0x5, 0x0, 0x0, 0x7, 0x6, 0x6, 0xff, 0x0, 0x0, 0x7, 0x6, 0x6, 0x5, 0x0, 0xff, 0x7, 0x6, 0x6, 0x5, 0x0, 0x0,
        0x7,
    ];
    const HIGH: [u8; 15] = [0x5, 0x5, 0x0, 0x7, 0x7, 0x6, 0x5, 0xff, 0x0, 0x7, 0x7, 0x6, 0x5, 0x5, 0x0];
    let v = if channel <= 14 {
        0
    } else if band_1(channel) || band_2(channel) {
        *LOW.get(usize::from(channel - 36) >> 1)?
    } else if band_3(channel) {
        *MIDDLE.get(usize::from(channel - 100) >> 1)?
    } else if band_4(channel) {
        *HIGH.get(usize::from(channel - 149) >> 1)?
    } else {
        return None;
    };
    Some(u32::from(v))
}

/// The bandwidth code of rtw88 (`RTW_CHANNEL_WIDTH_*`): 0, 1, 2.
pub fn bw_code(bw: Bandwidth) -> u8 {
    match bw {
        Bandwidth::Mhz20 => 0,
        Bandwidth::Mhz40 => 1,
        Bandwidth::Mhz80 => 2,
    }
}

/// RF register 0x18 for `center` at width `bw`, from its current value.
pub fn rf18(old: u32, center: u8, bw: Bandwidth) -> u32 {
    let band_mask = (1 << 16) | (1 << 9) | (1 << 8);
    let rfsi_mask = (1 << 18) | (1 << 17);
    let bw_mask = (1 << 11) | (1 << 10);
    let mut v = old & !(band_mask | 0xff | rfsi_mask | bw_mask);
    if center > 14 {
        v |= (1 << 16) | (1 << 8);
    }
    v |= u32::from(center);
    if center > 144 {
        v |= 1 << 18;
    } else if center >= 80 {
        v |= 1 << 17;
    }
    v | match bw {
        Bandwidth::Mhz20 => (1 << 11) | (1 << 10),
        Bandwidth::Mhz40 => 1 << 11,
        Bandwidth::Mhz80 => 1 << 10,
    }
}

/// The channel group of a channel in the efuse's power tables (rtw88's `rtw_get_channel_group`).
pub fn channel_group(channel: u8, rate: u8) -> Option<usize> {
    Some(match channel {
        1 | 2 | 36 | 38 | 40 | 42 => 0,
        3..=5 | 44 | 46 | 48 | 50 => 1,
        6..=8 | 52 | 54 | 56 | 58 => 2,
        9..=11 | 60 | 62 | 64 => 3,
        12 | 13 | 100 | 102 | 104 | 106 => 4,
        14 => {
            if rate <= 0x03 {
                5
            } else {
                4
            }
        }
        108 | 110 | 112 | 114 => 5,
        116 | 118 | 120 | 122 => 6,
        124 | 126 | 128 | 130 => 7,
        132 | 134 | 136 | 138 => 8,
        140 | 142 | 144 => 9,
        149 | 151 | 153 | 155 => 10,
        157 | 159 | 161 => 11,
        165 | 167 | 169 | 171 => 12,
        173 | 175 | 177 => 13,
        _ => return None,
    })
}

fn channel_index(channel: u8) -> Option<usize> {
    if (1..=14).contains(&channel) {
        Some(usize::from(channel - 1))
    } else {
        CHANNELS_5G.iter().position(|c| *c == channel)
    }
}

fn rate_section(rate: u8) -> Option<usize> {
    RATE_SECTIONS.iter().position(|s| s.contains(&rate))
}

/// TX power by rate and the regulatory limits at 20, 40 and 80 MHz, relative to each rate section's base rate,
/// as rtw88 keeps them after `rtw_phy_tx_power_by_rate_config` and `rtw_phy_tx_power_limit_config`.
#[derive(Debug, Clone)]
pub struct TxPower {
    /// By band (2.4, 5), path, descriptor rate.
    by_rate: [[[i8; DESC_RATES]; 2]; 2],
    /// By width, rate section, channel index, for the regulation.
    limit_2g: [[[i8; 14]; 6]; 3],
    limit_5g: [[[i8; 49]; 6]; 3],
}

/// The channels whose limits apply at each width up to the tuned one (rtw88's `cch_by_bw`): the primary at 20
/// MHz, the 40 MHz pair's centre, the 80 MHz block's centre.
fn center_by_width(chan: Chan) -> [u8; 3] {
    let at = |bw| {
        if chan.bw == Bandwidth::Mhz20 {
            chan.channel
        } else {
            Chan { bw, ..chan }.center()
        }
    };
    [chan.channel, at(Bandwidth::Mhz40), at(Bandwidth::Mhz80)]
}

impl TxPower {
    /// From a board's tables, for `regd`.
    fn new(by_rate_rows: &[table::PgRow], limit_rows: &[table::LimitRow], regd: u8) -> TxPower {
        let mut by_rate = [[[0i8; DESC_RATES]; 2]; 2];
        for &(band, path, _tx_num, addr, _mask, data) in by_rate_rows {
            let (band, path) = (usize::from(band), usize::from(path));
            if band > 1 || path > 1 || !(0x20..=0x4c).contains(&(addr & 0xff)) {
                continue;
            }
            let offset = (addr & 0xff) - 0x20;
            let first = if offset < 0x1c { offset as u8 } else { 0x2c + (offset as u8 - 0x1c) };
            for i in 0..4 {
                let bcd = (data >> (i * 8)) as u8;
                by_rate[band][path][usize::from(first) + i as usize] = ((bcd >> 4) * 10 + (bcd & 0xf)) as i8;
            }
        }
        // Limits for every regulation (the world-wide one the minimum of all), then the cross-reference of HT and
        // VHT at 5 GHz for 20 and 40 MHz.
        let mut limits_2g = vec![[[[MAX_POWER_INDEX; 14]; 6]; 3]; REGD_MAX];
        let mut limits_5g = vec![[[[MAX_POWER_INDEX; 49]; 6]; 3]; REGD_MAX];
        let mut configured = 0u32;
        let ww = REGD_MAX - 1;
        for &(r, band, bw, rs, ch, limit) in limit_rows {
            let (r, bw, rs) = (usize::from(r), usize::from(bw), usize::from(rs));
            if bw > 2 || rs >= 6 || r >= ww {
                continue;
            }
            configured |= 1 << r;
            let limit = limit.clamp(-MAX_POWER_INDEX, MAX_POWER_INDEX);
            let Some(index) = channel_index(ch) else { continue };
            let table = if band == 0 { &mut limits_2g[r][bw][rs][..] } else { &mut limits_5g[r][bw][rs][..] };
            let Some(slot) = table.get_mut(index) else { continue };
            *slot = limit;
            let w = if band == 0 { &mut limits_2g[ww][bw][rs][..] } else { &mut limits_5g[ww][bw][rs][..] };
            w[index] = w[index].min(limit);
        }
        let regd = if configured & (1 << regd) != 0 { usize::from(regd) } else { ww };
        let mut limit_2g = limits_2g[regd];
        let mut limit_5g = limits_5g[regd];
        for by_width in &mut limit_5g[..2] {
            let [_, _, ht_1ss, ht_2ss, vht_1ss, vht_2ss] = by_width;
            for (ht, vht) in [(ht_1ss, vht_1ss), (ht_2ss, vht_2ss)] {
                for (h, v) in ht.iter_mut().zip(vht.iter_mut()) {
                    if *h == MAX_POWER_INDEX {
                        *h = *v;
                    } else if *v == MAX_POWER_INDEX {
                        *v = *h;
                    }
                }
            }
        }
        // Relative to each section's base rate (its highest, MCS7 for VHT), path A's base for the limits.
        for (band, by_band) in by_rate.iter_mut().enumerate() {
            for (path, by_path) in by_band.iter_mut().enumerate() {
                for rates in RATE_SECTIONS {
                    let base_rate = if rates.len() == 10 { rates[rates.len() - 3] } else { rates[rates.len() - 1] };
                    let base = by_path[usize::from(base_rate)];
                    if path == 0 {
                        let rs = rate_section(rates[0]).unwrap();
                        for bw in 0..3 {
                            let limits = if band == 0 { &mut limit_2g[bw][rs][..] } else { &mut limit_5g[bw][rs][..] };
                            limits.iter_mut().for_each(|l| *l = l.saturating_sub(base));
                        }
                    }
                    for &rate in rates {
                        by_path[usize::from(rate)] -= base;
                    }
                }
            }
        }
        TxPower { by_rate, limit_2g, limit_5g }
    }

    /// For the board type `rfe` and regulation `regd`.
    pub fn for_board(rfe: u8, regd: u8) -> Result<TxPower, String> {
        let board = board(rfe)?;
        Ok(TxPower::new(board.by_rate, board.limits, regd))
    }

    /// The power index of `rate` on `path` tuned to `chan` (rtw88's `rtw_phy_get_tx_power_index`, no SAR, no
    /// remnant): the efuse's base of the centre channel's group for the width, the by-rate offset, the lowest
    /// limit from 20 MHz to the width (CCK and OFDM at 20 MHz, HT at most 40).
    pub fn index(&self, power: &PathPower, path: usize, rate: u8, chan: Chan) -> Option<u8> {
        let center = chan.center();
        let group = channel_group(center, rate)?;
        let is_mcs = rate >= 0x0c;
        let base = if center <= 14 {
            let p = &power.g2;
            let mut b = i32::from(if rate <= 0x03 { p.cck_base[group.min(5)] } else { p.bw40_base[group.min(4)] });
            if (0x04..=0x0b).contains(&rate) {
                b += i32::from(p.ht_1s_ofdm);
            }
            if is_mcs && chan.bw == Bandwidth::Mhz20 {
                b += i32::from(p.ht_1s_bw20);
            }
            b
        } else {
            let p = &power.g5;
            let base40 = i32::from(*p.bw40_base.get(group)?);
            if !is_mcs {
                base40 + i32::from(p.ht_1s_ofdm)
            } else {
                match chan.bw {
                    Bandwidth::Mhz20 => base40 + i32::from(p.ht_1s_bw20),
                    Bandwidth::Mhz40 => base40,
                    Bandwidth::Mhz80 => {
                        let upper = i32::from(*p.bw40_base.get(group + 1)?);
                        (base40 + upper) / 2 + i32::from(p.vht_1s_bw80)
                    }
                }
            }
        };
        let rs = rate_section(rate)?;
        let widest = match rs {
            0 | 1 => 0,
            2 | 3 => usize::from(bw_code(chan.bw)).min(1),
            _ => usize::from(bw_code(chan.bw)),
        };
        let mut limit = MAX_POWER_INDEX;
        for (bw, ch) in center_by_width(chan).iter().enumerate().take(widest + 1) {
            let index = channel_index(*ch)?;
            let l = if *ch <= 14 { self.limit_2g[bw][rs][index] } else { self.limit_5g[bw][rs][index] };
            limit = limit.min(l);
        }
        let offset = self.by_rate[usize::from(center > 14)][path][usize::from(rate)];
        Some((base + i32::from(offset.min(limit))).clamp(0, i32::from(MAX_POWER_INDEX)) as u8)
    }

    /// The TXAGC register writes of a path tuned to `chan`: (register, four indexes), CCK only at 2.4 GHz.
    pub fn registers(&self, power: &PathPower, path: usize, chan: Chan) -> Vec<(u32, u32)> {
        // Each register holds the four rates whose codes share bits 7-2 (the VHT sections of ten rates straddle
        // registers).
        let mut writes: Vec<(u32, u32)> = Vec::new();
        for rate in RATE_SECTIONS.iter().flat_map(|s| s.iter().copied()) {
            let index = if rate <= 0x03 && chan.is_5g { 0 } else { self.index(power, path, rate, chan).unwrap_or(0) };
            let register = REG_TXAGC[path] + u32::from(rate & 0xfc);
            let byte = u32::from(index) << ((rate & 0x3) * 8);
            match writes.iter_mut().find(|w| w.0 == register) {
                Some(w) => w.1 |= byte,
                None => writes.push((register, byte)),
            }
        }
        writes
    }
}

/// What the PHY keeps: the board, its paths and its power.
pub struct Phy {
    pub cond: Cond,
    pub paths: Paths,
    pub rfe: u8,
    pub power: TxPower,
    pub efuse_power: [PathPower; 2],
    pub crystal_cap: u8,
}

impl Phy {
    pub fn new(efuse: &Efuse, cut: u8, two_paths: bool) -> Result<Phy, String> {
        board(efuse.rfe_option)?;
        Ok(Phy {
            cond: Cond::usb(cut, efuse.rfe_option),
            paths: Paths::of(two_paths),
            rfe: efuse.rfe_option,
            power: TxPower::for_board(efuse.rfe_option, REGD_ETSI)?,
            efuse_power: efuse.power,
            crystal_cap: efuse.crystal_cap,
        })
    }
}

/// The write of `rtw_write32s_mask`: 0xc00-0xcff and 0xe00-0xeff have the same layout.
fn write32s_mask(chip: &Chip, address: u32, mask: u32, value: u32) -> Result<(), String> {
    chip.write32_mask(address, mask, value)?;
    chip.write32_mask(address + 0x200, mask, value)
}

impl Chip {
    /// An RF register of `path` (0 = A, 1 = B), read through its direct mirror.
    pub fn read_rf(&self, path: usize, address: u32, mask: u32) -> Result<u32, String> {
        self.read32_mask(RF_BASE_ADDR[path] + ((address & 0xff) << 2), mask & RFREG_MASK)
    }

    /// Writes an RF register of `path` through the SIPI.
    pub fn write_rf(&self, path: usize, address: u32, mask: u32, value: u32) -> Result<(), String> {
        let address = address & 0xff;
        let mask = mask & RFREG_MASK;
        let data = if mask != RFREG_MASK {
            let old = self.read_rf(path, address, RFREG_MASK)?;
            (old & !mask) | ((value << mask.trailing_zeros()) & mask)
        } else {
            value
        };
        self.write32(RF_SIPI_ADDR[path], ((address << 20) | (data & 0xfffff)) & 0x0fff_ffff)?;
        delay(Duration::from_micros(13));
        Ok(())
    }

    fn load_mac(&self, cond: Cond) -> Result<usize, String> {
        let lines = select(table::MAC, cond);
        for &(a, d) in &lines {
            self.write8(a, d as u8)?;
        }
        Ok(lines.len())
    }

    fn load_bb(&self, table: &[u32], cond: Cond) -> Result<usize, String> {
        let lines = select(table, cond);
        for &(a, d) in &lines {
            match a {
                0xfe => delay(Duration::from_millis(50)),
                0xfd => delay(Duration::from_millis(5)),
                0xfc => delay(Duration::from_millis(1)),
                0xfb => delay(Duration::from_micros(50)),
                0xfa => delay(Duration::from_micros(5)),
                0xf9 => delay(Duration::from_micros(1)),
                _ => self.write32(a, d)?,
            }
        }
        Ok(lines.len())
    }

    fn load_rf(&self, path: usize, table: &[u32], cond: Cond) -> Result<usize, String> {
        let lines = select(table, cond);
        for &(a, d) in &lines {
            match a {
                0xffe => delay(Duration::from_millis(50)),
                0xfe => delay(Duration::from_micros(100)),
                _ => {
                    self.write_rf(path, a, RFREG_MASK, d)?;
                    delay(Duration::from_micros(1));
                }
            }
        }
        Ok(lines.len())
    }

    /// `rtw8822b_phy_set_param`: BB and RF on, the tables, the crystal, the paths, the front end, the energy
    /// detection. Returns the lines written per table (MAC, BB, AGC, RF A, RF B).
    pub fn phy_set_param(&self, phy: &Phy) -> Result<[usize; 5], String> {
        self.set8(REG_SYS_FUNC_EN, BIT_FEN_BB_RSTB | BIT_FEN_BB_GLB_RST)?;
        self.set8(REG_RF_CTRL, BIT_RF_EN | BIT_RF_RSTB | BIT_RF_SDM_RSTB)?;
        self.set32(REG_WLRF1, BIT_WLRF1_BBRF_EN)?;
        self.clear32(REG_RXPSEL, BIT_RX_PSEL_RST)?;
        let mut lines = [0usize; 5];
        lines[0] = self.load_mac(phy.cond)?;
        lines[1] = self.load_bb(table::BB, phy.cond)?;
        lines[2] = self.load_bb(table::AGC, phy.cond)?;
        lines[3] = self.load_rf(0, table::RF_A, phy.cond)?;
        if phy.paths.count() > 1 {
            lines[4] = self.load_rf(1, table::RF_B, phy.cond)?;
        }
        let cap = u32::from(phy.crystal_cap & 0x3f);
        self.write32_mask(0x24, 0x7e00_0000, cap)?;
        self.write32_mask(0x28, 0x7e, cap)?;
        self.set32(REG_RXPSEL, BIT_RX_PSEL_RST)?;
        self.config_trx_mode(phy, 0)?;
        self.adaptivity_init()?;
        // rtw8822b_phy_rfe_init: chip top mux, RFE from s0 or s1, input or output.
        self.write32_mask(0x64, (1 << 29) | (1 << 28), 0x3)?;
        self.write32_mask(0x4c, (1 << 26) | (1 << 25), 0x0)?;
        self.write32_mask(0x40, 1 << 2, 0x1)?;
        self.write32_mask(0x1990, 0x3f, 0x30)?;
        self.write32_mask(0x1990, (1 << 11) | (1 << 10), 0x3)?;
        self.write32_mask(0x974, 0x3f, 0x3f)?;
        self.write32_mask(0x974, (1 << 11) | (1 << 10), 0x3)?;
        Ok(lines)
    }

    /// The TX and RX paths (`rtw8822b_config_trx_mode`); `channel` is the one tuned (0 before any).
    pub fn config_trx_mode(&self, phy: &Phy, channel: u8) -> Result<(), String> {
        let Paths { tx, rx } = phy.paths;
        let board = board(phy.rfe)?;
        let a = (tx | rx) & 0x1 != 0;
        let b = (tx | rx) & 0x2 != 0;
        self.write32_mask(REG_AGCTR_A, 0xffff, if a { 0x3231 } else { 0x1111 })?;
        self.write32_mask(REG_AGCTR_B, 0xffff, if b { 0x3231 } else { 0x1111 })?;
        self.write32_mask(REG_CDDTXP, (1 << 19) | (1 << 18), 0x3)?;
        self.write32_mask(REG_TXPSEL, (1 << 29) | (1 << 28), 0x1)?;
        self.write32_mask(REG_TXPSEL, 1 << 30, 0x1)?;
        if tx & 0x1 != 0 {
            self.write32_mask(REG_CDDTXP, 0xfff0_0000, 0x001)?;
            self.write32_mask(REG_ADCINI, 0xf000_0000, 0x8)?;
        } else if tx & 0x2 != 0 {
            self.write32_mask(REG_CDDTXP, 0xfff0_0000, 0x002)?;
            self.write32_mask(REG_ADCINI, 0xf000_0000, 0x4)?;
        }
        self.write32_mask(REG_TXPSEL1, 0xfff0, if tx == 0x1 || tx == 0x2 { 0x01 } else { 0x43 })?;
        self.write32_mask(REG_TXPSEL, 0xff, u32::from(tx << 4 | tx))?;
        self.write32_mask(REG_RXDESC, 1 << 22, 0)?;
        self.write32_mask(REG_RXDESC, 1 << 18, 0)?;
        if rx & 0x1 != 0 {
            self.write32_mask(REG_ADCINI, 0x0f00_0000, 0x0)?;
        } else if rx & 0x2 != 0 {
            self.write32_mask(REG_ADCINI, 0x0f00_0000, 0x5)?;
        }
        self.write32_mask(REG_RXPSEL, 0xff, u32::from(rx << 4 | rx))?;
        let mrc = u32::from(!(rx == 0x1 || rx == 0x2));
        self.write32_mask(REG_ANTWT, 1 << 16, mrc)?;
        self.write32_mask(REG_HTSTFWT, 1 << 28, mrc)?;
        self.write32_mask(REG_MRC, 1 << 23, mrc)?;
        // The RF mode table: up to 100 tries for the LUT write address to stick.
        let mut ok = false;
        for _ in 0..100 {
            self.write_rf(0, RF_LUTWE, RFREG_MASK, 0x80000)?;
            self.write_rf(0, RF_LUTWA, RFREG_MASK, 0x00001)?;
            delay(Duration::from_micros(2));
            if self.read_rf(0, 0x33, RFREG_MASK)? == 0x00001 {
                ok = true;
                break;
            }
        }
        if !ok {
            return Err("the RF mode table could not be written".into());
        }
        self.write_rf(0, RF_LUTWE, RFREG_MASK, 0x80000)?;
        self.write_rf(0, RF_LUTWA, RFREG_MASK, 0x00001)?;
        self.write_rf(0, RF_LUTWD1, RFREG_MASK, 0x00034)?;
        self.write_rf(0, RF_LUTWD0, RFREG_MASK, 0x4080c)?;
        self.write_rf(0, RF_LUTWE, RFREG_MASK, 0x00000)?;
        self.write_rf(0, RF_LUTWE, RFREG_MASK, 0x00000)?;
        self.toggle_igi(phy)?;
        self.set_cca(phy, &board, 1, Bandwidth::Mhz20)?;
        self.set_rfe(phy, &board, channel)
    }

    /// `rtw8822b_toggle_igi`: the gain nudged and back, the RX paths reselected.
    fn toggle_igi(&self, phy: &Phy) -> Result<(), String> {
        let igi = self.read32_mask(REG_RXIGI_A, 0x7f)?;
        for reg in [REG_RXIGI_A, REG_RXIGI_B] {
            self.write32_mask(reg, 0x7f, igi.wrapping_sub(2) & 0x7f)?;
            self.write32_mask(reg, 0x7f, igi)?;
        }
        self.write32_mask(REG_RXPSEL, 0xff, 0)?;
        self.write32_mask(REG_RXPSEL, 0xff, u32::from(phy.paths.rx | phy.paths.rx << 4))
    }

    /// `rtw8822b_set_channel_cca` for `channel` (the centre channel) at width `bw`.
    fn set_cca(&self, phy: &Phy, board: &Board, channel: u8, bw: Bandwidth) -> Result<(), String> {
        let two = phy.paths.count() > 1;
        let (cca, col) = if channel <= 14 {
            (board.cca_2g, if two { 1 } else { 0 })
        } else {
            (board.cca_5g, if two { 3 } else { 2 })
        };
        let (r82c, mut r830, r838) = (cca.reg82c[col], cca.reg830[col], cca.reg838[col]);
        let efem = board.ifem2g_efem5g && channel > 14;
        // An internal front end: the extended CCA set of board types 3 and 5 is rtw88's "RFE type".
        let rfe_type = !board.ifem2g_efem5g;
        let bw40 = bw == Bandwidth::Mhz40;
        if !efem
            && ((phy.cond.cut == 1 && (col == 1 || col == 3) && bw40)
                || (!rfe_type && col == 3 && bw40)
                || (phy.rfe == 5 && col == 3))
        {
            r830 = 0x79a0ea28;
        }
        self.write32(REG_CCASEL, r82c)?;
        self.write32(REG_PDMFTH, r830)?;
        self.write32(REG_CCA2ND, r838)?;
        if efem && phy.cond.cut != 1 {
            self.write32(REG_L1WT, 0x9194b2b9)?;
        }
        if bw == Bandwidth::Mhz20 && (band_2(channel) || band_3(channel)) {
            self.write32_mask(REG_CCA2ND, 0xf0, 0x4)?;
        }
        Ok(())
    }

    /// The front end's switches for `channel` (`rtw8822b_set_channel_rfe_efem` / `_ifem`).
    fn set_rfe(&self, phy: &Phy, board: &Board, channel: u8) -> Result<(), String> {
        let Paths { tx, rx } = phy.paths;
        let g2 = channel <= 14;
        let trsw = if rx == 0x3 || tx == 0x3 {
            0xa501
        } else if rx == tx {
            0xa500
        } else {
            0xa005
        };
        if board.ifem2g_efem5g {
            if g2 {
                write32s_mask(self, REG_RFESEL0, 0xffffff, 0x705770)?;
                write32s_mask(self, REG_RFESEL8, 0xff00, 0x57)?;
                write32s_mask(self, REG_RFECTL, 1 << 4, 0)?;
            } else {
                write32s_mask(self, REG_RFESEL0, 0xffffff, 0x177517)?;
                write32s_mask(self, REG_RFESEL8, 0xff00, 0x75)?;
                write32s_mask(self, REG_RFECTL, 1 << 5, 0)?;
            }
            write32s_mask(self, REG_RFEINV, (1 << 11) | (1 << 10) | 0x3f, 0)?;
            write32s_mask(self, REG_TRSW, 0xffff, trsw)
        } else {
            if g2 {
                write32s_mask(self, REG_RFESEL0, 0xffffff, 0x745774)?;
                write32s_mask(self, REG_RFESEL8, 0xff00, 0x57)?;
            } else {
                write32s_mask(self, REG_RFESEL0, 0xffffff, 0x477547)?;
                write32s_mask(self, REG_RFESEL8, 0xff00, 0x75)?;
            }
            write32s_mask(self, REG_RFEINV, (1 << 11) | (1 << 10) | 0x3f, 0)?;
            write32s_mask(self, REG_TRSW, 0xffff, if g2 { trsw } else { 0xa5a5 })
        }
    }

    /// `rtw8822b_adaptivity_init`: energy detection on with its thresholds at the top.
    fn adaptivity_init(&self) -> Result<(), String> {
        self.set_edcca(0x7f, 0x7f)?;
        self.clear32(REG_TX_PTCL_CTRL, 1 << 15)?;
        self.set32(0x0524, 1 << 11)?;
        self.write32_mask(0x0944, (1 << 29) | (1 << 28), 1)?;
        self.write32_mask(0x08a0, 0x3, 0)?;
        self.set32(0x08dc, 1 << 5)
    }

    fn set_edcca(&self, l2h: u8, h2l: u8) -> Result<(), String> {
        self.write32_mask(0x08a4, 0xff, u32::from(l2h))?;
        self.write32_mask(0x08a4, 0xff00, u32::from(h2l))
    }

    /// The energy detection thresholds under ETSI's adaptivity (rtw88's `rtw8822b_adaptivity` in its
    /// adaptivity mode, `l2h_th_ini_ad` = -14 + 50), from the current gain.
    pub fn adaptivity(&self) -> Result<(), String> {
        let igi = self.read32_mask(REG_RXIGI_A, 0x7f)? as i32;
        let l2h = igi.min(36);
        let h2l = l2h - 7;
        self.set_edcca(l2h as u8, h2l.max(0) as u8)
    }

    /// The BB, MAC and RF of `chan` (20, 40 or 80 MHz around its primary channel), then its TX power
    /// (`rtw8822b_set_channel` with the centre channel and the primary's place, `rtw_phy_set_tx_power_level`).
    pub fn set_channel(&self, phy: &Phy, chan: Chan) -> Result<(), String> {
        let board = board(phy.rfe)?;
        let center = chan.center();
        let primary = chan.primary_index();
        let be = rf_be(center).filter(|v| *v != 0xff).ok_or_else(|| format!("channel {center} is not supported"))?;
        // BB
        if center <= 14 {
            self.write32_mask(REG_RXPSEL, 1 << 28, 0x1)?;
            self.write32_mask(REG_CCK_CHECK, 1 << 7, 0x0)?;
            self.write32_mask(REG_ENTXCCK, 1 << 18, 0x0)?;
            self.write32_mask(REG_RXCCAMSK, 0xfc00, 15)?;
            self.write32_mask(REG_ACGG2TBL, 0x1f, 0x0)?;
            self.write32_mask(REG_CLKTRK, 0x1ffe_0000, 0x96a)?;
            if center == 14 {
                self.write32(REG_TXSF2, 0x0000_6577)?;
                self.write32_mask(REG_TXSF6, 0xffff, 0x0000)?;
            } else {
                self.write32(REG_TXSF2, 0x384f_6577)?;
                self.write32_mask(REG_TXSF6, 0xffff, 0x1525)?;
            }
            self.write32_mask(REG_RFEINV, 0x300, 0x2)?;
        } else {
            self.write32_mask(REG_ENTXCCK, 1 << 18, 0x1)?;
            self.write32_mask(REG_CCK_CHECK, 1 << 7, 0x1)?;
            self.write32_mask(REG_RXPSEL, 1 << 28, 0x0)?;
            self.write32_mask(REG_RXCCAMSK, 0xfc00, 34)?;
            let gain_table = if band_1(center) || band_2(center) {
                1
            } else if band_3(center) {
                2
            } else {
                3
            };
            self.write32_mask(REG_ACGG2TBL, 0x1f, gain_table)?;
            let clock = if band_1(center) {
                0x494
            } else if band_2(center) {
                0x453
            } else if (100..=116).contains(&center) {
                0x452
            } else {
                0x412
            };
            self.write32_mask(REG_CLKTRK, 0x1ffe_0000, clock)?;
            self.write32_mask(0x0cbc, 0x300, 0x1)?;
        }
        let adc = self.read32(REG_ADCCLK)?;
        match chan.bw {
            Bandwidth::Mhz20 => self.write32(REG_ADCCLK, adc & 0xffcf_fc00)?,
            Bandwidth::Mhz40 => {
                if primary == 1 {
                    self.set32(REG_RXSB, 1 << 4)?;
                } else {
                    self.clear32(REG_RXSB, 1 << 4)?;
                }
                self.write32(REG_ADCCLK, (adc & 0xff3f_f300) | (u32::from(primary & 0xf) << 2) | 1)?;
            }
            Bandwidth::Mhz80 => {
                self.write32(REG_ADCCLK, (adc & 0xfcef_cf00) | (u32::from(primary & 0xf) << 2) | 2)?;
            }
        }
        self.write32_mask(REG_ADC160, 1 << 30, 0x1)?;
        if chan.bw == Bandwidth::Mhz80 && (phy.rfe == 2 || phy.rfe == 3) {
            self.write32_mask(REG_L1PKWT, 0xf000, 0x6)?;
            self.write32_mask(REG_ADC40, 1 << 10, 0x1)?;
        }
        // MAC
        self.set_channel_mac(center, chan.bw, primary)?;
        // RF
        let rf18 = rf18(self.read_rf(0, 0x18, RFREG_MASK)?, center, chan.bw);
        self.write_rf(0, RF_MALSEL, (1 << 17) | (1 << 16) | (1 << 15), be)?;
        self.write_rf(0, RF_LUTDBG, 1 << 18, u32::from(center == 144))?;
        self.write_rf(0, 0x18, RFREG_MASK, rf18)?;
        if phy.paths.count() > 1 {
            self.write_rf(1, 0x18, RFREG_MASK, rf18)?;
        }
        self.write_rf(0, RF_XTALX2, 1 << 19, 0)?;
        self.write_rf(0, RF_XTALX2, 1 << 19, 1)?;
        // RX DFIR
        let (acbb0, rxfir, txdfir) = match chan.bw {
            Bandwidth::Mhz40 => (0x1, 0x0, 0x0),
            Bandwidth::Mhz80 => (0x2, 0x1, 0x0),
            Bandwidth::Mhz20 => (0x2, 0x2, 0x1),
        };
        self.write32_mask(REG_ACBB0, (1 << 29) | (1 << 28), acbb0)?;
        self.write32_mask(REG_ACBBRXFIR, (1 << 29) | (1 << 28), rxfir)?;
        write32s_mask(self, REG_TXDFIR, 1 << 31, txdfir)?;
        self.toggle_igi(phy)?;
        self.set_cca(phy, &board, center, chan.bw)?;
        self.set_rfe(phy, &board, center)?;
        self.set_tx_power(phy, chan)?;
        self.adaptivity()
    }

    /// Writes the TX power indexes of every rate for `chan`.
    pub fn set_tx_power(&self, phy: &Phy, chan: Chan) -> Result<(), String> {
        for path in 0..phy.paths.count() {
            for (register, value) in phy.power.registers(&phy.efuse_power[path], path, chan) {
                self.write32(register, value)?;
            }
        }
        Ok(())
    }

    /// The firmware's IQ calibration (`rtw8822b_do_iqk`): asked by H2C, then up to 6 s for its done mark in RF
    /// register 0x08 of path A. Returns the fail mask (bit per path and direction), whether results were reloaded
    /// and the time the H2C took to go out.
    pub fn iqk(&self, queues: &super::mac::QueueMap, seq: &mut u16) -> Result<(u8, bool, Duration), String> {
        let begin = std::time::Instant::now();
        super::fw::send_iqk(self, queues, seq)?;
        let h2c = begin.elapsed();
        let mut done = false;
        // rtw88 looks every 20 ms for 6 s; here each look is one register read over USB, back to back, so that a
        // reload (a few milliseconds) is seen as soon as it ends.
        let deadline = std::time::Instant::now() + Duration::from_secs(6);
        while std::time::Instant::now() < deadline {
            if self.read_rf(0, RF_DTXLOK, RFREG_MASK)? == 0xabcde {
                done = true;
                break;
            }
        }
        self.write_rf(0, RF_DTXLOK, RFREG_MASK, 0)?;
        if !done {
            return Err("the firmware's IQ calibration did not finish in 6 s".into());
        }
        let reload = self.read32_mask(REG_IQKFAILMSK, 1 << 16)? != 0;
        let fail = self.read32_mask(REG_IQKFAILMSK, 0xff)? as u8;
        Ok((fail, reload, h2c))
    }

    /// The PHY's receive counters: (CCK OK, CCK errors, OFDM OK, OFDM errors, HT OK, HT errors, VHT OK, VHT errors,
    /// OFDM false alarms, CCK false alarms), cumulative, 16-bit (`rtw8822b_false_alarm_statistics` without the
    /// reset).
    pub fn counters(&self) -> Result<[u32; 10], String> {
        let split = |v: u32| [v & 0xffff, v >> 16];
        let [cck_ok, cck_err] = split(self.read32(0xf04)?);
        let [ofdm_ok, ofdm_err] = split(self.read32(0xf14)?);
        let [ht_ok, ht_err] = split(self.read32(0xf10)?);
        let [vht_ok, vht_err] = split(self.read32(0xf0c)?);
        let ofdm_fa = u32::from(self.read16(0xf48)?);
        let cck_fa = u32::from(self.read16(0xa5c)?);
        Ok([cck_ok, cck_err, ofdm_ok, ofdm_err, ht_ok, ht_err, vht_ok, vht_err, ofdm_fa, cck_fa])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IF: u32 = 0x8000_0000;
    const ELSE: u32 = 0xa000_0000;
    const ENDIF: u32 = 0xb000_0000;
    const CHECK: u32 = 0x4000_0000;

    #[test]
    fn conditions_choose_the_board_s_lines() {
        // if rfe 3 { a } else if rfe 5 { b } else { c } endif, then d.
        let table = [
            IF | 3,
            0,
            CHECK,
            0,
            0x100,
            1,
            IF | 0x1000_0000 | 5,
            0,
            CHECK,
            0,
            0x100,
            2,
            ELSE,
            0,
            0x100,
            3,
            ENDIF,
            0,
            0x200,
            4,
        ];
        let lines = |rfe| select(&table, Cond::usb(3, rfe));
        assert_eq!(lines(3), vec![(0x100, 1), (0x200, 4)]);
        assert_eq!(lines(5), vec![(0x100, 2), (0x200, 4)]);
        assert_eq!(lines(2), vec![(0x100, 3), (0x200, 4)]);
    }

    #[test]
    fn a_condition_on_the_interface_or_the_cut() {
        // USB (intf 2) with cut C: a PCIe-only branch is skipped; a USB one applies; a cut-D one does not.
        let table = [
            IF | 0x100 | 3,
            0,
            CHECK,
            0,
            0x10,
            1,
            ENDIF,
            0,
            IF | 0x200 | 3,
            0,
            CHECK,
            0,
            0x20,
            2,
            ENDIF,
            0,
            IF | 0x0400_0000 | 3,
            0,
            CHECK,
            0,
            0x30,
            3,
            ENDIF,
            0,
        ];
        assert_eq!(select(&table, Cond::usb(2, 3)), vec![(0x20, 2)]);
    }

    #[test]
    fn the_tables_select_lines_for_each_board() {
        for rfe in [2, 3, 5] {
            let cond = Cond::usb(3, rfe);
            assert!(select(table::MAC, cond).len() > 100);
            assert!(select(table::BB, cond).len() > 500, "BB for board {rfe}");
            assert!(select(table::AGC, cond).len() > 500, "AGC for board {rfe}");
            assert!(select(table::RF_A, cond).len() > 300, "RF A for board {rfe}");
            assert!(select(table::RF_B, cond).len() > 300, "RF B for board {rfe}");
        }
        // The boards' branches differ.
        assert_ne!(select(table::RF_A, Cond::usb(3, 2)), select(table::RF_A, Cond::usb(3, 3)));
        assert_ne!(select(table::AGC, Cond::usb(3, 2)), select(table::AGC, Cond::usb(3, 5)));
        assert!(board(4).is_err());
    }

    #[test]
    fn rf18_for_the_awdl_channels() {
        // 20 MHz bits 11 and 10 set; 5 GHz bits 16 and 8; channel 149 above 144: bit 18.
        let b20 = Bandwidth::Mhz20;
        assert_eq!(rf18(0, 6, b20), 6 | 0xc00);
        assert_eq!(rf18(0, 44, b20), 44 | 0xc00 | 0x10100);
        assert_eq!(rf18(0xff, 149, b20), 149 | 0xc00 | 0x10100 | 0x40000);
        // 80 MHz around 44 and 149: the centre channels 42 and 155, bit 10 alone.
        assert_eq!(rf18(0, 42, Bandwidth::Mhz80), 42 | 0x400 | 0x10100);
        assert_eq!(rf18(0, 155, Bandwidth::Mhz80), 155 | 0x400 | 0x10100 | 0x40000);
        assert_eq!(rf18(0, 46, Bandwidth::Mhz40), 46 | 0x800 | 0x10100);
        assert_eq!(rf_be(155), Some(0x7));
        assert_eq!(rf_be(42), Some(0x5));
        assert_eq!(rf_be(44), Some(0x0));
        assert_eq!(rf_be(149), Some(0x5));
        assert_eq!(rf_be(6), Some(0));
    }

    #[test]
    fn tx_power_from_the_efuse_the_rates_and_the_limits() {
        let power = TxPower::for_board(3, REGD_ETSI).unwrap();
        let mut path = PathPower::default();
        path.g2.cck_base = [0x2a; 6];
        path.g2.bw40_base = [0x2c; 5];
        path.g5.bw40_base = [0x28; 14];
        // The by-rate offsets are relative to each section's highest rate: 6 Mb/s is above 54 Mb/s.
        let c = |ch| Chan::new(ch).unwrap();
        let ofdm6 = power.index(&path, 0, 0x04, c(6)).unwrap();
        let ofdm54 = power.index(&path, 0, 0x0b, c(6)).unwrap();
        assert!(ofdm6 >= ofdm54, "{ofdm6} {ofdm54}");
        assert!(power.index(&path, 0, 0x04, c(44)).unwrap() <= 0x3f);
        assert!(power.index(&path, 0, 0x04, c(149)).is_some());
        // At 80 MHz: OFDM keeps its 20 MHz base; VHT takes the mean of the two groups' HT40 bases plus the 80 MHz
        // difference, under limits at 20, 40 and 80 MHz.
        path.g5.bw40_base[11] = 0x2a;
        path.g5.vht_1s_bw80 = -2;
        let wide = Chan::with_width(149, Bandwidth::Mhz80).unwrap();
        assert_eq!(power.index(&path, 0, 0x04, wide), power.index(&path, 0, 0x04, c(149)));
        assert!(power.index(&path, 0, 0x2c, wide).unwrap() <= 0x3f);
        assert!(power.registers(&path, 0, wide).len() == power.registers(&path, 0, c(149)).len());
        let regs = power.registers(&path, 0, c(149));
        assert_eq!(regs.first().map(|r| r.0), Some(0x1d00));
        assert!(regs.iter().all(|r| r.0 % 4 == 0));
        assert_eq!(regs.iter().filter(|r| r.0 == 0x1d00).count(), 1, "one write per register");
    }

    #[test]
    fn the_t3u_s_efuse_gives_nonzero_power_on_the_awdl_channels() {
        // Path A of the TP-Link Archer T3U as its efuse reads (board type 3).
        let mut path = PathPower::default();
        path.g2.cck_base = [37, 38, 39, 40, 40, 40];
        path.g2.bw40_base = [37; 5];
        path.g2.ht_1s_ofdm = 4;
        path.g2.ht_1s_bw20 = 1;
        path.g5.bw40_base = [38, 37, 37, 36, 33, 33, 33, 33, 33, 33, 34, 33, 33, 33];
        let power = TxPower::for_board(3, REGD_ETSI).unwrap();
        for chan in [
            Chan::new(6).unwrap(),
            Chan::with_width(44, Bandwidth::Mhz80).unwrap(),
            Chan::with_width(149, Bandwidth::Mhz80).unwrap(),
        ] {
            let regs = power.registers(&path, 0, chan);
            // The OFDM registers (0x1d04, 0x1d08) carry 6-54 Mb/s, the frames AWDL sends.
            for reg in [0x1d04, 0x1d08] {
                let value = regs.iter().find(|r| r.0 == reg).unwrap().1;
                assert!(value.to_le_bytes().iter().all(|b| *b > 20 && *b <= 0x3f), "{chan:?} {reg:#x} {value:08x}");
            }
        }
    }

    #[test]
    fn channel_groups() {
        assert_eq!(channel_group(6, 0x04), Some(2));
        assert_eq!(channel_group(44, 0x04), Some(1));
        assert_eq!(channel_group(149, 0x04), Some(10));
        assert_eq!(channel_group(14, 0x00), Some(5));
        assert_eq!(channel_group(15, 0x00), None);
    }
}
