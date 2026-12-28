// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The PHY of the RTL8851B: baseband (BB) registers, the radio (RF path A) behind them, the register tables from
//! the firmware file, the RF calibrations the receiver needs, and the tuning to a 2.4 GHz channel of 20 MHz.
//!
//! The sequences follow Realtek's rtw89 driver for Linux (phy.c, rtw8851b.c, rtw8851b_rfk.c,
//! rtw8851b_rfk_table.c, mac.c; Copyright (c) Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under
//! BSD-3-Clause).
//!
//! BB registers sit at MAC address 0x10000 and up. RF registers are 20 bits wide; those with bit 16 of the
//! address set are mapped directly into BB space at 0xE000, the others are reached through the "SWSI" serial
//! interface.

use std::time::{Duration, Instant};

use crate::rfk_table::{self, Op};
use crate::wifi::Chip;

const PHY_BASE: u32 = 0x10000;
const RF_DIRECT_BASE: u32 = 0xe000;
pub(crate) const RF_MASK: u32 = 0xfffff;
const RF_ADDR_DIRECT: u32 = 1 << 16;

const SWSI_DATA: u32 = 0x370;
const SWSI_BIT_MASK: u32 = 0x374;
const SWSI_READ_ADDR: u32 = 0x378;
const SWSI_STATUS: u32 = 0x174c;
const SWSI_W_BUSY: u32 = 1 << 24;
const SWSI_R_BUSY: u32 = 1 << 25;
const SWSI_R_DONE: u32 = 1 << 26;

/// What a BB/RF table entry with a delay code asks for.
fn table_delay(address: u32) -> Option<Duration> {
    match address {
        0xfe => Some(Duration::from_millis(50)),
        0xfd => Some(Duration::from_millis(5)),
        0xfc => Some(Duration::from_millis(1)),
        0xfb => Some(Duration::from_micros(50)),
        0xfa => Some(Duration::from_micros(5)),
        0xf9 => Some(Duration::from_micros(1)),
        _ => None,
    }
}

impl Chip {
    pub(crate) fn phy_write32(&self, address: u32, value: u32) -> Result<(), String> {
        self.write32(address + PHY_BASE, value)
    }

    pub(crate) fn phy_read32(&self, address: u32) -> Result<u32, String> {
        self.read32(address + PHY_BASE)
    }

    pub(crate) fn phy_write32_mask(&self, address: u32, mask: u32, value: u32) -> Result<(), String> {
        self.write32_mask(address + PHY_BASE, mask, value)
    }

    pub(crate) fn phy_read32_mask(&self, address: u32, mask: u32) -> Result<u32, String> {
        Ok((self.phy_read32(address)? & mask) >> mask.trailing_zeros())
    }

    pub(crate) fn phy_set(&self, address: u32, bits: u32) -> Result<(), String> {
        let value = self.phy_read32(address)?;
        self.phy_write32(address, value | bits)
    }

    pub(crate) fn phy_clear(&self, address: u32, bits: u32) -> Result<(), String> {
        let value = self.phy_read32(address)?;
        self.phy_write32(address, value & !bits)
    }

    /// Polls `(BB register & mask) >> shift` until `done` says so.
    pub(crate) fn phy_poll(
        &self,
        address: u32,
        mask: u32,
        limit: Duration,
        done: impl Fn(u32) -> bool,
    ) -> Result<u32, String> {
        let deadline = Instant::now() + limit;
        loop {
            let value = self.phy_read32_mask(address, mask)?;
            if done(value) {
                return Ok(value);
            }
            if Instant::now() >= deadline {
                return Err(format!("BB {address:04x}/{mask:08x} stays {value:x}"));
            }
        }
    }

    fn swsi_wait_idle(&self) -> Result<(), String> {
        self.phy_poll(SWSI_STATUS, SWSI_W_BUSY | SWSI_R_BUSY, Duration::from_millis(20), |v| v == 0)
            .map(|_| ())
            .map_err(|e| format!("RF serial interface busy: {e}"))
    }

    /// Reads RF register `address` of path A, the bits of `mask`.
    pub(crate) fn rf_read(&self, address: u32, mask: u32) -> Result<u32, String> {
        let mask = mask & RF_MASK;
        if address & RF_ADDR_DIRECT != 0 {
            return self.phy_read32_mask(RF_DIRECT_BASE + ((address & 0xff) << 2), mask);
        }
        self.swsi_wait_idle()?;
        self.phy_write32_mask(SWSI_READ_ADDR, 0x7ff, address & 0xff)?;
        self.phy_poll(SWSI_STATUS, SWSI_R_DONE, Duration::from_millis(20), |v| v != 0)
            .map_err(|e| format!("RF read {address:x}: {e}"))?;
        self.phy_read32_mask(SWSI_STATUS, mask)
    }

    /// Writes `data` into the bits of `mask` of RF register `address`, path A.
    pub(crate) fn rf_write(&self, address: u32, mask: u32, data: u32) -> Result<(), String> {
        let mask = mask & RF_MASK;
        if address & RF_ADDR_DIRECT != 0 {
            return self.phy_write32_mask(RF_DIRECT_BASE + ((address & 0xff) << 2), mask, data);
        }
        self.swsi_wait_idle()?;
        let mut data = data & RF_MASK;
        let masked = mask != RF_MASK;
        if masked {
            self.phy_write32_mask(SWSI_BIT_MASK, RF_MASK, mask)?;
            data = (data << mask.trailing_zeros()) & RF_MASK;
        }
        let command = u32::from(masked) << 31 | (address & 0xff) << 20 | data;
        self.phy_write32(SWSI_DATA, command)
    }

    /// Runs a calibration table.
    pub(crate) fn rfk(&self, ops: &[Op]) -> Result<(), String> {
        for op in ops {
            match *op {
                Op::Bb(address, mask, value) => self.phy_write32_mask(address, mask, value)?,
                Op::Rf(address, mask, value) => self.rf_write(address, mask, value)?,
                Op::Delay(us) => std::thread::sleep(Duration::from_micros(us)),
            }
        }
        Ok(())
    }
}

// ---- Board data ----

/// What the PHY needs from the efuse.
#[derive(Debug, Clone, Copy)]
pub struct Board {
    pub rfe_type: u8,
    /// Crystal trim (7 bits).
    pub xtal_cap: u8,
    /// ADC timing code from the PHY-cap area (5 bits).
    pub adc_td: u8,
    /// RX gain offsets of path A (`rtw89_gain_offset`: 2.4 GHz CCK, 2.4 GHz OFDM, 5 GHz low, mid, high), signed,
    /// in the efuse's units, when present.
    pub gain_offset: Option<[i8; 5]>,
    /// RX gain compensation of path A per sub-band (2.4 GHz, 5 GHz bands 1, 2 (unused), 3, 4), when present.
    pub gain_comp: Option<[i8; 5]>,
    /// The offset of the thermal meter of path A, as the RF register takes it, when present.
    pub thermal_trim: Option<u8>,
    /// The bias of the power amplifiers of path A (2.4 GHz, 5 GHz), when present.
    pub pa_bias: Option<(u8, u8)>,
}

fn sign4(nibble: u8) -> i8 {
    ((nibble << 4) as i8) >> 4
}

impl Board {
    /// From the logical efuse map and the PHY-cap area (from 0x580): ADC timing at 0x5AF, gain compensation at
    /// 0x5BB (2.4 GHz), 0x5BA, 0x5B9 and 0x5B8 (5 GHz bands 1, 3, 4), amplifier bias at 0x5DE, thermal trim at 0x5DF.
    pub fn from_efuse(map: &[u8], phycap: &[u8]) -> Self {
        let cap = |address: usize| phycap[address - 0x580];
        let offsets = [map[0x2d6], map[0x2d4], map[0x2d8], map[0x2da], map[0x2dc]];
        let gain_offset = offsets.iter().any(|b| *b != 0xff).then(|| offsets.map(|b| sign4(b >> 4)));
        let comps = [cap(0x5bb), cap(0x5ba), 0xff, cap(0x5b9), cap(0x5b8)];
        // Sub-band 2 does not exist; its compensation stays 0.
        let gain_comp = comps.iter().any(|b| *b != 0xff).then(|| {
            let mut comp = comps.map(|b| sign4(b & 0xf));
            comp[2] = 0;
            comp
        });
        let programmed = |byte: u8| (byte != 0xff).then_some(byte);
        Board {
            rfe_type: map[0x2ca],
            xtal_cap: map[0x2b9] & 0x7f,
            adc_td: cap(0x5af) & 0x1f,
            gain_offset,
            gain_comp,
            // The efuse has the sign in bit 0 and the size in bits 1-4, the register the sign in bit 3.
            thermal_trim: programmed(cap(0x5df)).map(|raw| (raw & 0x1) << 3 | (raw & 0x1f) >> 1),
            pa_bias: programmed(cap(0x5de)).map(|raw| (raw & 0xf, raw >> 4)),
        }
    }
}

// ---- Channels ----

/// A channel width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bandwidth {
    Mhz20,
    Mhz40,
    Mhz80,
}

impl Bandwidth {
    pub fn mhz(self) -> u32 {
        match self {
            Bandwidth::Mhz20 => 20,
            Bandwidth::Mhz40 => 40,
            Bandwidth::Mhz80 => 80,
        }
    }
}

/// A channel at 2.4 GHz (1-14) or 5 GHz: its primary 20 MHz channel and width (20 MHz unless built with
/// [`Chan::with_width`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chan {
    /// The primary 20 MHz channel.
    pub channel: u8,
    pub is_5g: bool,
    pub bw: Bandwidth,
}

impl Chan {
    /// The 20 MHz channel `channel`.
    pub fn new(channel: u8) -> Result<Self, String> {
        let valid_5g = match channel {
            36..=64 | 100..=144 => channel.is_multiple_of(4),
            149..=177 => channel % 4 == 1,
            _ => false,
        };
        match channel {
            1..=14 => Ok(Chan { channel, is_5g: false, bw: Bandwidth::Mhz20 }),
            _ if valid_5g => Ok(Chan { channel, is_5g: true, bw: Bandwidth::Mhz20 }),
            _ => Err(format!("channel {channel} is not a 20 MHz channel at 2.4 or 5 GHz")),
        }
    }

    /// The 40 or 80 MHz channel of 5 GHz whose primary 20 MHz channel is `primary` (the 40 MHz pairs and 80 MHz
    /// blocks of the 5 GHz plan: 36-48, 52-64, 100-112, 116-128, 132-144, 149-161).
    pub fn with_width(primary: u8, bw: Bandwidth) -> Result<Self, String> {
        let chan = Chan { bw, ..Chan::new(primary)? };
        if bw != Bandwidth::Mhz20 && (!chan.is_5g || chan.center_80().is_none()) {
            return Err(format!("channel {primary} has no {} MHz channel here", bw.mhz()));
        }
        Ok(chan)
    }

    /// The channel a radio `width` wide tunes `channel` to: at 5 GHz as wide as `width` where the 5 GHz plan has
    /// that channel, else 20 MHz.
    pub fn at_most(channel: u8, width: Bandwidth) -> Result<Self, String> {
        if channel > 14 && width != Bandwidth::Mhz20 {
            if let Ok(chan) = Chan::with_width(channel, width) {
                return Ok(chan);
            }
        }
        Chan::new(channel)
    }

    /// The centre channel of the 80 MHz block holding the primary channel.
    fn center_80(&self) -> Option<u8> {
        [42u8, 58, 106, 122, 138, 155].into_iter().find(|c| self.channel + 6 >= *c && self.channel <= c + 6)
    }

    /// The centre channel: the primary at 20 MHz, the middle of the 40 MHz pair or the 80 MHz block.
    pub fn center(&self) -> u8 {
        match self.bw {
            Bandwidth::Mhz20 => self.channel,
            Bandwidth::Mhz40 => {
                let c80 = self.center_80().unwrap_or(self.channel);
                if self.channel < c80 {
                    c80 - 4
                } else {
                    c80 + 4
                }
            }
            Bandwidth::Mhz80 => self.center_80().unwrap_or(self.channel),
        }
    }

    /// The primary channel's place in the width (`rtw89_sc_offset`): 0 at 20 MHz; 1 upper, 2 lower at 40 MHz;
    /// at 80 MHz 1 and 2 for the two inner 20 MHz channels (above, below the centre), 3 and 4 for the outer ones.
    pub fn primary_index(&self) -> u8 {
        let (center, primary) = (i32::from(self.center()), i32::from(self.channel));
        match self.bw {
            Bandwidth::Mhz20 => 0,
            Bandwidth::Mhz40 => {
                if primary > center {
                    1
                } else {
                    2
                }
            }
            Bandwidth::Mhz80 => {
                // In MHz: (offset from the centre - 10) / 20 steps of two.
                let offset = ((primary - center).abs() * 5 - 10) / 20;
                (if primary > center { 1 } else { 2 } + offset * 2) as u8
            }
        }
    }

    /// The TX sub-channel index of a `width`-wide transmission inside this channel (`rtw89_phy_get_txsc`).
    pub fn txsc(&self, width: Bandwidth) -> u8 {
        let (center, primary) = (self.center(), self.channel);
        if self.bw == width || self.bw == Bandwidth::Mhz20 {
            return 0;
        }
        match (self.bw, width) {
            (Bandwidth::Mhz40, _) => {
                if primary > center {
                    1
                } else {
                    2
                }
            }
            (Bandwidth::Mhz80, Bandwidth::Mhz20) => {
                if primary > center {
                    (primary - center) >> 1
                } else {
                    ((center - primary) >> 1) + 1
                }
            }
            (Bandwidth::Mhz80, _) => {
                if primary > center {
                    9
                } else {
                    10
                }
            }
            _ => 0,
        }
    }

    /// The sub-band (`rtw89_subband`, of the centre channel): 0 for 2.4 GHz, 1 (36-64), 3 (100-144), 4 (149-177).
    pub fn subband(&self) -> usize {
        match self.center() {
            1..=14 => 0,
            36..=64 => 1,
            100..=144 => 3,
            _ => 4,
        }
    }

    /// The band of the BB gain table: 0 for 2.4 GHz, 1-3 for 5 GHz low, mid, high.
    pub fn gain_band(&self) -> usize {
        match self.subband() {
            0 => 0,
            1 => 1,
            3 => 2,
            _ => 3,
        }
    }

    /// The centre frequency in MHz (of the whole width).
    pub fn freq(&self) -> u32 {
        let ch = u32::from(self.center());
        match (self.is_5g, ch) {
            (false, 14) => 2484,
            (false, _) => 2407 + 5 * ch,
            (true, _) => 5000 + 5 * ch,
        }
    }
}

// ---- BB gain table ----

/// The gain values of the BB gain table for one band, path A (`rtw89_phy_bb_gain_info`).
#[derive(Debug, Default, Clone)]
pub struct BandGain {
    pub lna: [i8; 7],
    pub tia: [i8; 2],
    pub rpl_20: i8,
    pub rpl_40: [i8; 9],
    pub rpl_80: [i8; 13],
}

/// The gain values for 2.4 GHz and the three 5 GHz bands.
pub type Gain = [BandGain; 4];

/// Reads the selected lines of the BB gain table: each "address" packs the kind of value (byte 3), the band
/// (byte 2), the path (byte 1) and a type or sub-channel/bandwidth (byte 0).
pub fn parse_gain(lines: &[(u32, u32)]) -> Gain {
    let mut gain = Gain::default();
    for &(arg, data) in lines {
        let [kind, path, band, cfg] = arg.to_le_bytes();
        if usize::from(band) >= gain.len() || path != 0 || (0xf9..=0xfe).contains(&arg) {
            continue;
        }
        let g = &mut gain[usize::from(band)];
        let bytes = data.to_le_bytes().map(|b| b as i8);
        match cfg {
            0 => match kind {
                0 => g.lna[..4].copy_from_slice(&bytes),
                1 => g.lna[4..].copy_from_slice(&bytes[..3]),
                2 => g.tia.copy_from_slice(&bytes[..2]),
                _ => {}
            },
            1 => {
                let (start, bw) = (kind & 0xf, kind >> 4);
                match (bw, start) {
                    (0, _) => g.rpl_20 = data as i8,
                    (1, 0) => g.rpl_40[0] = data as i8,
                    (1, 1) => g.rpl_40[1..3].copy_from_slice(&bytes[..2]),
                    (2, 0) => g.rpl_80[0] = data as i8,
                    (2, 1) => g.rpl_80[1..5].copy_from_slice(&bytes),
                    (2, 9) => g.rpl_80[9..11].copy_from_slice(&bytes[..2]),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    gain
}

// ---- Bring-up ----

/// What the PHY keeps between its steps.
pub struct Phy {
    pub board: Board,
    pub gain: Gain,
    /// RSSI offset bases read from the BB after its table is loaded.
    offset_base: i8,
    rssi_base: i8,
}

impl Phy {
    pub fn new(board: Board, gain: Gain) -> Self {
        Phy { board, gain, offset_base: 0, rssi_base: 0 }
    }
}

const RSTB_ASYNC: u32 = 0x704;
const S0_HW_SI_DIS: u32 = 0x1200;
const P0_TXPW_RSTB: u32 = 0x58dc;
pub(crate) const P0_TSSI_TRK: u32 = 0x5818;
const RXCCA: u32 = 0x2344;
const PD_CTRL: u32 = 0xc3c;
pub(crate) const ADC_FIFO: u32 = 0x20fc;
const P0_RPL1: u32 = 0x49b0;
const P1_RPL1: u32 = 0x4a00;
/// The power limit of each station the MAC knows, one word each (`R_AX_PWR_MACID_LMT_TABLE0` to `127`).
const PWR_MACID_LMT_TABLE: u32 = 0xd36c;
const PWR_MACID_LMT_COUNT: u32 = 128;
pub(crate) const RF_MOD: u32 = 0x00;
pub(crate) const RF_RSV1: u32 = 0x05;
/// RF modes of RF 0x00 bits 19:16.
pub(crate) const RF_MODE_RX: u32 = 0x3;
pub(crate) const RF_MODE_DPK: u32 = 0x5;

impl Chip {
    /// Loads the BB table (lines already selected for the board).
    pub fn bb_load(&self, lines: &[(u32, u32)]) -> Result<(), String> {
        for &(address, data) in lines {
            if let Some(delay) = table_delay(address) {
                std::thread::sleep(delay);
            } else if data != 0xbabe_cafe {
                self.phy_write32(address, data)?;
            }
        }
        Ok(())
    }

    fn bb_reset_all(&self) -> Result<(), String> {
        self.phy_write32_mask(S0_HW_SI_DIS, 0x7000_0000, 0x7)?;
        std::thread::sleep(Duration::from_micros(1));
        self.phy_write32_mask(RSTB_ASYNC, 0x2, 1)?;
        self.phy_write32_mask(RSTB_ASYNC, 0x2, 0)?;
        self.phy_write32_mask(S0_HW_SI_DIS, 0x7000_0000, 0x0)?;
        self.phy_write32_mask(RSTB_ASYNC, 0x2, 1)
    }

    /// Resets the BB keeping the TX power and TSSI state machines quiet meanwhile.
    pub fn bb_reset(&self) -> Result<(), String> {
        self.phy_write32_mask(P0_TXPW_RSTB, 0xc000_0000, 0x1)?;
        self.phy_set(P0_TSSI_TRK, 1 << 30)?;
        self.bb_reset_all()?;
        self.phy_write32_mask(P0_TXPW_RSTB, 0xc000_0000, 0x3)?;
        self.phy_clear(P0_TSSI_TRK, 1 << 30)
    }

    /// Loads the radio table of path A; returns the lines the firmware keeps a copy of (address 0x100 and up).
    pub fn rf_load(&self, lines: &[(u32, u32)]) -> Result<Vec<u32>, String> {
        let mut keep = Vec::new();
        for &(address, data) in lines {
            if address == 0xfe {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            self.rf_write(address, RF_MASK, data)?;
            if address >= 0x100 {
                keep.push(address << 20 | data);
            }
        }
        Ok(keep)
    }

    /// The calibration engine ("NCTL") ready, then its table and the 8851B's settings after it.
    pub fn nctl_init(&self, lines: &[(u32, u32)]) -> Result<(), String> {
        self.phy_set(0xc60, 0x3)?;
        self.phy_set(0xc6c, 0x1)?;
        self.phy_set(0x58ac, 0x0800_0000)?;
        self.phy_write32(0x8000, 0x8)?;
        let deadline = Instant::now() + Duration::from_millis(50);
        loop {
            self.phy_write32(0x8080, 0x4)?;
            if self.phy_read32(0x8080)? == 0x4 {
                break;
            }
            if Instant::now() >= deadline {
                return Err("the calibration engine (NCTL) did not answer".into());
            }
        }
        self.bb_load(lines)?;
        self.rfk(rfk_table::NCTL_POST)
    }

    /// Energy detection (EDCCA) as Linux sets it for a radio without an association: the TX-collision timer
    /// (`rtw89_phy_edcca_init`) and the detection levels at their maximum (`rtw89_phy_edcca_thre_calc` while no
    /// station is linked). The MAC holds back responses (ACK, CTS) while EDCCA reports the medium busy, so a low
    /// level left from the BB table keeps the chip from acknowledging. Returns the levels found.
    pub fn edcca_unlinked(&self) -> Result<u32, String> {
        const TX_COLLISION_T2R_ST: u32 = 0x0c70;
        const SEG0R_EDCCA_LVL: u32 = 0x4884;
        const EDCCA_MAX: u32 = 249;
        self.phy_write32_mask(TX_COLLISION_T2R_ST, 0x03f0_0000, 0x29)?;
        let before = self.phy_read32(SEG0R_EDCCA_LVL)?;
        for mask in [0x0000_00ff, 0x0000_ff00, 0xff00_0000] {
            self.phy_write32_mask(SEG0R_EDCCA_LVL, mask, EDCCA_MAX)?;
        }
        Ok(before)
    }

    /// The crystal trim from the efuse, and the BB's frequency-offset compensation (`rtw89_phy_cfo_init`).
    pub fn cfo_init(&self, board: &Board) -> Result<(), String> {
        self.write32_mask(0x28c, 0x7f00, u32::from(board.xtal_cap))?;
        self.write32_mask(0x28c, 0x7f, u32::from(board.xtal_cap))?;
        // The digital compensation starts at zero: the BB keeps it across a power cycle of the Wi-Fi part, and the
        // BB table does not set it, so a value left by an earlier session's CFO tracking would offset reception.
        self.phy_write32_mask(0x4b20, 0x3fff, 0)?;
        self.phy_write32_mask(0x4494, 1 << 29, 1)?;
        self.phy_write32_mask(0x4490, 0x0f00_0000, 8)?;
        self.write32_mask(0xd248, 0x7, 0x6)
    }

    /// The factory trim of the thermal meter and of the power amplifiers' bias (`rtw8851b_power_trim`), after the
    /// calibrations that do not depend on the channel, as in Linux.
    pub fn power_trim(&self, board: &Board) -> Result<(), String> {
        if let Some(offset) = board.thermal_trim {
            self.rf_write(0x43, 0xf0000, u32::from(offset))?;
        }
        if let Some((bias_2g, bias_5g)) = board.pa_bias {
            self.rf_write(0x60, 0xf000, u32::from(bias_2g))?;
            self.rf_write(0x60, 0xf0000, u32::from(bias_5g))?;
        }
        Ok(())
    }
}

impl Phy {
    /// `bb_sethw`: no sounding without NDP, no power limit per station, the RF front-end switch (T/R switch) GPIOs,
    /// forced TX path count off, and the RSSI offset bases.
    pub fn bb_sethw(&mut self, chip: &Chip) -> Result<(), String> {
        chip.phy_clear(0xd7c, 1 << 1)?;
        // The table is memory with no value of its own at power-on: what it happens to hold can be a limit that takes
        // some 40 dB off every frame.
        for station in 0..PWR_MACID_LMT_COUNT {
            chip.write32(PWR_MACID_LMT_TABLE + 4 * station, 0)?;
        }
        // GPIOs of the T/R switch.
        chip.phy_set(0x5868, 0x2)?;
        chip.phy_clear(0x5868, 0x4)?;
        chip.phy_clear(0x5868, 0xe0)?;
        chip.phy_write32(0x5880, 0x7777_7777)?;
        chip.phy_write32(0x5884, 0x7777_7777)?;
        chip.phy_write32(0x334, 0xffff_ffff)?;
        chip.phy_write32(0x338, 0)?;
        chip.phy_write32(0x33c, 0)?;
        chip.phy_write32(0x340, 0)?;
        for (tx_path, tx, rx, a, b) in [
            (0u32, 0u32, 0u32, 0u32, 1u32),
            (0, 0, 1, 1, 0),
            (0, 1, 0, 1, 0),
            (0, 1, 1, 1, 0),
            (1, 0, 0, 0, 1),
            (1, 0, 1, 1, 0),
            (1, 1, 0, 1, 0),
            (1, 1, 1, 1, 0),
        ] {
            let shift = 16 + (tx_path * 4 + tx * 2 + rx) * 2;
            chip.phy_write32_mask(0x5868, 0x3 << shift, a << 1 | b)?;
        }
        chip.clear32(0xd260, 1 << 5)?;
        chip.set32(0xd260, 1 << 6)?;
        self.offset_base = chip.phy_read32_mask(P0_RPL1, 0xff)? as u8 as i8;
        self.rssi_base = chip.phy_read32_mask(P1_RPL1, 0xff)? as u8 as i8;
        Ok(())
    }

    /// The RX gain offsets of the efuse applied to the RSSI computation for sub-band `subband`
    /// (`rtw8851b_set_gain_offset`).
    fn set_gain_offset(&self, chip: &Chip, subband: usize) -> Result<(), String> {
        if let Some(comp) = self.board.gain_comp {
            let value = (i32::from(comp[subband]) << 2).clamp(-128, 127);
            chip.phy_write32_mask(0x4acc, 0xff, value as u32)?;
        }
        let Some(offsets) = self.board.gain_offset else {
            return Ok(());
        };
        let ofdm_index = match subband {
            0 => 1,
            1 => 2,
            3 => 3,
            _ => 4,
        };
        let (cck, ofdm) = (-i32::from(offsets[0]), -i32::from(offsets[ofdm_index]));
        let base = i32::from(self.offset_base);
        let value = (-((ofdm << 2) + (base >> 2))).clamp(-128, 127);
        chip.phy_write32_mask(0x4694, 0x00ff_0000, value as u32)?;
        let value = ((ofdm << 4) + base).clamp(-128, 127);
        chip.phy_write32_mask(P0_RPL1, 0xff, value as u32)?;
        let value = ((ofdm << 4) + i32::from(self.rssi_base)).clamp(-128, 127);
        chip.phy_write32_mask(P1_RPL1, 0xff, value as u32)?;
        if subband == 0 {
            let value = ((cck << 3) + (base >> 1)).clamp(-64, 63);
            chip.phy_write32_mask(0x23ac, 0x7f, value as u32)?;
        }
        Ok(())
    }

    /// One receive path (A): its CCA and MCS limits, the gain offsets of `subband`, the TX power state machine
    /// reset.
    pub fn cfg_rx_path(&self, chip: &Chip, subband: usize) -> Result<(), String> {
        chip.phy_write32_mask(0x49c4, 0xf, 1)?;
        chip.phy_write32_mask(0x49c0, 0x3c000, 1)?;
        chip.phy_write32_mask(0x49c0, 0x3c0000, 1)?;
        chip.phy_write32_mask(0xd18, 0x300, 0)?;
        chip.phy_write32_mask(0xd18, 0x600000, 0)?;
        chip.phy_write32_mask(0xd80, 0x3fc0, 4)?;
        chip.phy_write32_mask(0xd80, 0x1c000, 0)?;
        chip.phy_write32_mask(0xd80, 0x3800000, 0)?;
        self.set_gain_offset(chip, subband)?;
        chip.phy_write32_mask(P0_TXPW_RSTB, 0xc000_0000, 1)?;
        chip.phy_write32_mask(P0_TXPW_RSTB, 0xc000_0000, 3)?;
        chip.phy_write32_mask(0x9a4, 0x1c, 0)
    }
}

// ---- Coexistence in the BB ----

impl Chip {
    /// Whether the BB shares path A with Bluetooth (BTG) for its RX gain control
    /// (`rtw8851b_ctrl_btg_bt_rx`). Linux shares it only while Bluetooth runs.
    pub fn ctrl_btg_rx(&self, shared: bool, is_5g: bool) -> Result<(), String> {
        let on = u32::from(shared);
        self.phy_write32_mask(0x4738, 1 << 19, on)?;
        self.phy_write32_mask(0x4738, 1 << 22, on)?;
        let (lna6, tia0) = match (shared, is_5g) {
            (true, _) => (0x20, 0x30),
            (false, false) => (0x80, 0x80),
            (false, true) => (0x1a, 0x2a),
        };
        self.phy_write32_mask(0x4688, 0xff00_0000, lna6)?;
        self.phy_write32_mask(0x4694, 0xff, tia0)?;
        self.phy_write32_mask(0x980, 0x1e_0000, if shared { 0x0 } else { 0xc })?;
        self.phy_write32_mask(0x49c4, 1 << 14, on)?;
        self.phy_write32_mask(0x49c0, 0x3c0_0000, on)?;
        self.phy_write32_mask(0x4420, 1 << 31, 1)?;
        self.phy_write32_mask(0xc6c, 1 << 21, on)
    }
}

// ---- PHY counters ----

/// What the baseband counted since its counters were reset.
#[derive(Debug, Clone, Copy)]
pub struct Counters {
    pub cck_cca: u32,
    pub cck_ok: u32,
    pub cck_error: u32,
    pub ofdm_cca: u32,
    pub legacy_ok: u32,
    pub legacy_error: u32,
    pub ht_ok: u32,
    pub ht_error: u32,
    pub he_ok: u32,
    /// OFDM PPDUs dropped: after a break, a failed search, an L-SIG parity or rate error, CCA spoofing.
    pub brk: u32,
    pub search_fail: u32,
    pub parity_error: u32,
    pub rate_error: u32,
    pub spoofing: u32,
}

impl Chip {
    pub fn counters_reset(&self) -> Result<(), String> {
        self.phy_clear(0x2388, 1 << 15)?;
        self.phy_set(0x2388, 1 << 15)?;
        self.phy_set(0x730, 0x2)?;
        self.phy_set(0x730, 0x1)?;
        self.phy_clear(0x730, 0x1)
    }

    pub fn counters(&self) -> Result<Counters, String> {
        self.phy_write32_mask(0x2388, 0x0180_0000, 0x2)?;
        let cck_cca = self.phy_read32_mask(0x1710, 0xffff)?;
        self.phy_write32_mask(0x2388, 0x0180_0000, 0x1)?;
        let cck = self.phy_read32(0x1714)?;
        let legacy = self.phy_read32(0x1a64)?;
        let ht = self.phy_read32(0x1a60)?;
        Ok(Counters {
            cck_cca,
            cck_ok: cck & 0xffff,
            cck_error: cck >> 16,
            ofdm_cca: self.phy_read32_mask(0x1a24, 0xffff)?,
            legacy_ok: legacy & 0xffff,
            legacy_error: legacy >> 16,
            ht_ok: ht & 0xffff,
            ht_error: ht >> 16,
            he_ok: self.phy_read32_mask(0x1a58, 0xffff)?,
            brk: self.phy_read32_mask(0x1a08, 0xffff_0000)?,
            search_fail: self.phy_read32_mask(0x1a20, 0xffff_0000)?,
            parity_error: self.phy_read32_mask(0x1a0c, 0xffff_0000)?,
            rate_error: self.phy_read32_mask(0x1a10, 0xffff)?,
            spoofing: self.phy_read32_mask(0x1a00, 0xffff)?,
        })
    }
}

// ---- Calibrations ----

impl Chip {
    /// Waits while the radio is in TX mode (RF 0x00 mode 2).
    pub(crate) fn wait_rx_mode(&self) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_millis(50);
        while self.rf_read(RF_MOD, 0xf0000)? == 2 {
            if Instant::now() >= deadline {
                break;
            }
        }
        Ok(())
    }

    /// Synthesizer amplitude calibration ("AACK").
    pub fn aack(&self) -> Result<bool, String> {
        let r05 = self.rf_read(RF_RSV1, RF_MASK)?;
        let rd3 = self.rf_read(0xd3, RF_MASK)?;
        self.rf_write(RF_MOD, 0xf0000, 0x3)?;
        self.rf_write(RF_RSV1, RF_MASK, 0)?;
        self.rf_write(0xd3, 0x10, 0)?;
        let mut ok = false;
        for _ in 0..4 {
            self.rf_write(0xca, RF_MASK, 0x8201e)?;
            self.rf_write(0xca, RF_MASK, 0x8201f)?;
            std::thread::sleep(Duration::from_micros(100));
            let deadline = Instant::now() + Duration::from_millis(10);
            while self.rf_read(0xd0, 1 << 16)? == 0 && Instant::now() < deadline {}
            self.rf_write(0xb3, 0x80, 1)?;
            let mut ib = [0u32; 4];
            for (i, v) in ib.iter_mut().enumerate() {
                self.rf_write(0xb2, 0x300, i as u32)?;
                *v = self.rf_read(0xc9, 0x1f)?;
            }
            self.rf_write(0xb3, 0x80, 0)?;
            if ib.iter().all(|v| *v != 0) {
                ok = true;
                break;
            }
        }
        self.rf_write(RF_RSV1, RF_MASK, r05)?;
        self.rf_write(0xd3, RF_MASK, rd3)?;
        Ok(ok)
    }

    /// RC calibration of the RX filters ("RCK"); returns the code found.
    pub fn rck(&self) -> Result<u32, String> {
        let r05 = self.rf_read(RF_RSV1, RF_MASK)?;
        self.rf_write(RF_RSV1, 0x1, 0)?;
        self.rf_write(RF_MOD, 0xf0000, 0x3)?;
        self.rf_write(0x1b, RF_MASK, 0x00240)?;
        let deadline = Instant::now() + Duration::from_millis(10);
        while self.rf_read(0x1c, 1 << 3)? == 0 && Instant::now() < deadline {}
        let code = self.rf_read(0x1b, 0x7c00)?;
        self.rf_write(0x1b, RF_MASK, code)?;
        self.rf_write(RF_RSV1, RF_MASK, r05)?;
        Ok(code)
    }

    /// ADC and DAC DC-offset calibrations ("DACK", with the ADC part "ADDCK"); returns (ADC I, ADC Q) codes.
    pub fn dack(&self) -> Result<(u32, u32), String> {
        // D-die RC calibration.
        self.phy_write32_mask(0xc0c4, 0x200, 1)?;
        self.phy_write32_mask(0xc0c4, 0x40, 1)?;
        let _ = self.phy_poll(0xc0c8, 0x8, Duration::from_millis(20), |v| v != 0);
        self.phy_write32_mask(0xc0c4, 0x40, 0)?;
        self.phy_write32_mask(0xc094, 0x200, 1)?;
        std::thread::sleep(Duration::from_micros(1));
        self.phy_write32_mask(0xc094, 0x200, 0)?;
        let rck_d = self.phy_read32_mask(0xc0c8, 0x7c00)?;
        self.phy_write32_mask(0xc0c4, 0x200, 0)?;
        self.phy_write32_mask(0xc0c4, 0x1f, rck_d)?;
        // Manual values off.
        self.rfk(rfk_table::DACK_MANUAL_OFF)?;
        self.rf_write(RF_MOD, RF_MASK, 0x337e1)?;
        self.rf_write(RF_RSV1, 0x1, 0)?;
        // ADC DC offset.
        self.phy_write32_mask(0xc0f4, 0x4, 1)?;
        self.phy_write32_mask(0xc0f4, 0x10, 1)?;
        self.phy_write32_mask(0xc0f4, 0x10, 0)?;
        std::thread::sleep(Duration::from_micros(1));
        self.phy_write32_mask(0xc0f4, 0x300, 1)?;
        if self.phy_poll(0xc0fc, 1, Duration::from_millis(20), |v| v != 0).is_err() {
            eprintln!("  warning: ADC DC calibration timed out");
        }
        self.phy_write32_mask(0xc0f4, 0x4, 0)?;
        self.phy_write32_mask(0xc0f4, 0x300, 0)?;
        let adc = (self.phy_read32_mask(0xc0fc, 0xffc00)?, self.phy_read32_mask(0xc0fc, 0x3ff)?);
        self.phy_write32_mask(0xc0f8, 0x0ffc_0000, adc.0)?;
        self.phy_write32_mask(0xc0f8, 0x0003_ff00, adc.1)?;
        self.phy_write32_mask(0xc0f8, 0x3000_0000, 0x3)?;
        self.rf_write(RF_MOD, RF_MASK, 0x40001)?;
        // DAC: MSB calibration of path 0.
        self.rfk(rfk_table::DACK_S0_1)?;
        self.phy_write32_mask(0xc000, 1 << 17, 0)?;
        self.phy_write32_mask(0xc000, 1 << 17, 1)?;
        self.phy_write32_mask(0xc004, 1, 1)?;
        let deadline = Instant::now() + Duration::from_millis(20);
        loop {
            let ok = self.phy_read32_mask(0xc040, 1 << 31)? != 0
                && self.phy_read32_mask(0xc064, 1 << 31)? != 0
                && self.phy_read32_mask(0xc05c, 1 << 2)? != 0
                && self.phy_read32_mask(0xc080, 1 << 2)? != 0;
            if ok {
                break;
            }
            if Instant::now() >= deadline {
                eprintln!("  warning: DAC calibration timed out");
                break;
            }
        }
        self.rfk(rfk_table::DACK_S0_2)?;
        // Back up the results and load them as fixed values.
        self.phy_write32_mask(0x12b8, 1 << 30, 1)?;
        let mut msbk = [[0u32; 16]; 2];
        let [msbk_s0, msbk_s1] = &mut msbk;
        for (i, (s0, s1)) in (0u32..).zip(msbk_s0.iter_mut().zip(msbk_s1.iter_mut())) {
            self.phy_write32_mask(0xc000, 0x1e, i)?;
            *s0 = self.phy_read32_mask(0xc05c, 0xff00_0000)?;
            self.phy_write32_mask(0xc020, 0x1e, i)?;
            *s1 = self.phy_read32_mask(0xc080, 0xff00_0000)?;
        }
        let biask = [self.phy_read32_mask(0xc048, 0xffc)?, self.phy_read32_mask(0xc06c, 0xffc)?];
        let dadck = [self.phy_read32_mask(0xc060, 0xff00_0000)? + 24, self.phy_read32_mask(0xc084, 0xff00_0000)? + 24];
        for index in 0..2 {
            let offset = if index == 0 { 0 } else { 0x14 };
            self.phy_write32_mask(0xc004, 1 << 17, 1)?;
            self.phy_write32_mask(0xc024, 1 << 17, 1)?;
            for (reg, first) in [(0xc200u32, 12usize), (0xc204, 8), (0xc208, 4), (0xc20c, 0)] {
                let value = (0..4).fold(0u32, |v, i| v | msbk[index][first + i] << (i * 8));
                self.phy_write32(reg + offset, value)?;
            }
            self.phy_write32(0xc210 + offset, biask[index] << 22 | dadck[index] << 14)?;
            self.phy_write32_mask(0xc210 + offset, 1, 1)?;
        }
        self.phy_write32_mask(0x12b8, 1 << 30, 0)?;
        // DAC DC offset.
        self.rfk(rfk_table::DADCK_SETUP)?;
        if self.phy_poll(0xc0fc, 1, Duration::from_millis(20), |v| v != 0).is_err() {
            eprintln!("  warning: DAC DC calibration timed out");
        }
        self.phy_write32_mask(0xc0f4, 0x400, 0)?;
        let i_dc = self.phy_read32_mask(0xc0fc, 0xfff0)?;
        self.phy_write32_mask(0xc0f4, 0x400, 1)?;
        let q_dc = self.phy_read32_mask(0xc0fc, 0xfff0)?;
        let signed = |v: u32| ((v << 20) as i32) >> 20;
        let ic = (0x80 - signed(i_dc) * 6) as u32;
        let qc = (0x80 - signed(q_dc) * 6) as u32;
        self.phy_write32_mask(0xc210, 0x003f_c000, ic)?;
        self.phy_write32_mask(0xc224, 0x003f_c000, qc)?;
        self.rfk(rfk_table::DADCK_POST)?;
        self.rf_write(RF_RSV1, 0x1, 1)?;
        Ok(adc)
    }

    /// One RX DC-offset calibration of the radio, its result stored for RF mode `rf_mode` (`_set_rx_dck`);
    /// returns the I and Q codes found.
    pub(crate) fn set_rx_dck(&self, rf_mode: u32) -> Result<(u32, u32), String> {
        self.rf_write(0x92, 0x1, 0)?;
        self.rf_write(0x92, 0x1, 1)?;
        let deadline = Instant::now() + Duration::from_millis(10);
        while self.rf_read(0x92, 1 << 8)? == 0 && Instant::now() < deadline {}
        self.rf_write(0x92, 0x1, 0)?;
        let i = self.rf_read(0x92, 0xf0000)?;
        let q = self.rf_read(0x93, 0xf0000)?;
        self.rf_write(0xee, 0x40, 1)?;
        self.rf_write(0x33, RF_MASK, rf_mode)?;
        self.rf_write(0x3f, RF_MASK, q << 4 | i)?;
        self.rf_write(0xee, 0x40, 0)?;
        Ok((i, q))
    }

    /// RX DC-offset calibration of the radio ("RX DCK") in RX mode, with TSSI tracking held when it runs;
    /// returns the I and Q codes found.
    pub fn rx_dck(&self, tssi_mode: bool) -> Result<(u32, u32), String> {
        self.wait_rx_mode()?;
        let r05 = self.rf_read(RF_RSV1, RF_MASK)?;
        if tssi_mode {
            self.phy_write32_mask(P0_TSSI_TRK, 1 << 30, 1)?;
        }
        self.rf_write(RF_RSV1, 0x1, 0)?;
        self.rf_write(RF_MOD, 0xf0000, RF_MODE_RX)?;
        let codes = self.set_rx_dck(RF_MODE_RX)?;
        self.rf_write(RF_RSV1, RF_MASK, r05)?;
        if tssi_mode {
            self.phy_write32_mask(P0_TSSI_TRK, 1 << 30, 0)?;
        }
        Ok(codes)
    }
}

// ---- IQ calibration (IQK), 20 MHz ----

/// The registers IQK changes and puts back.
const IQK_BACKUP_BB: [u32; 7] = [0xc0d4, 0xc0d8, 0xc0c4, 0xc0ec, 0xc0e8, 0x12a0, 0xc0f0];
const IQK_BACKUP_RF: [u32; 8] = [0xef, 0xde, 0x0, 0x1e, 0x2, 0x85, 0x90, 0x5];

pub(crate) const NCTL_CFG: u32 = 0x8000;
pub(crate) const NCTL_RPT: u32 = 0x8008;
pub(crate) const NCTL_N1: u32 = 0x8010;
const IQK_DIF2: u32 = 0x8024;
const IQK_DIF4: u32 = 0x802c;
const IQK_RXA: u32 = 0x8044;
pub(crate) const KIP_SYSCFG: u32 = 0x8088;
const CFIR_COEF: u32 = 0x810c;
const TXIQC: u32 = 0x8138;
pub(crate) const RXIQC: u32 = 0x813c;
const CFIR_LUT: u32 = 0x8154;
const KIP_IQP: u32 = 0x81cc;
pub(crate) const UPD_CLK: u32 = 0x5670;
const IQK_RFC_ON: u32 = 1 << 1;
const NCTL_RPT_FLAG: u32 = 1 << 26;

/// The result of an IQ calibration.
#[derive(Debug, Clone, Copy)]
pub struct IqkResult {
    pub lok_failed: bool,
    pub tx_failed: bool,
    pub rx_failed: bool,
    pub rx_iqc: u32,
    pub tx_iqc: u32,
}

impl Chip {
    /// Waits for the calibration engine to finish a command; returns whether it did not.
    fn iqk_check(&self) -> Result<bool, String> {
        let first = self.phy_poll(0xbff8, 0xff, Duration::from_millis(20), |v| v == 0x55).is_err();
        std::thread::sleep(Duration::from_micros(10));
        let second = self.phy_poll(0x80fc, 0xffff, Duration::from_millis(5), |v| v == 0x8000).is_err();
        std::thread::sleep(Duration::from_micros(10));
        self.phy_write32_mask(NCTL_N1, 0xff, 0)?;
        Ok(first || second)
    }

    /// One calibration command of the engine; returns whether it did not finish.
    fn iqk_one_shot(&self, rfc_on: bool, command: u32) -> Result<bool, String> {
        self.phy_write32_mask(UPD_CLK, IQK_RFC_ON, u32::from(rfc_on))?;
        self.phy_write32(NCTL_CFG, command + 1)?;
        let not_ready = self.iqk_check()?;
        self.phy_write32_mask(UPD_CLK, IQK_RFC_ON, 0)?;
        Ok(not_ready)
    }

    /// The DAC clock forced (`on`) to `value`, or left to the hardware.
    pub(crate) fn txck_force(&self, value: Option<u32>) -> Result<(), String> {
        self.phy_write32_mask(0x12a0, 0x8000, 0)?;
        if let Some(value) = value {
            self.phy_write32_mask(0x12a0, 0x7000, value)?;
            self.phy_write32_mask(0x12a0, 0x8000, 1)?;
        }
        Ok(())
    }

    /// The ADC clock forced to 960 MHz (`false`) or 1920 MHz (`true`), with the ADC filter settings for it.
    pub(crate) fn rxck_force(&self, fast: bool) -> Result<(), String> {
        self.phy_write32_mask(0x12a0, 0x80000, 0)?;
        self.phy_write32_mask(0x12a0, 0x70000, if fast { 3 } else { 2 })?;
        self.phy_write32_mask(0x12a0, 0x80000, 1)?;
        let data: [u32; 7] =
            if fast { [0x9, 0x0, 0x0, 0x3, 0xf, 0xa, 0x49] } else { [0x8, 0x2, 0x2, 0x4, 0xf, 0xa, 0x92] };
        self.phy_write32_mask(0xc0d4, 0x780, data[0])?;
        self.phy_write32_mask(0xc0d4, 0x7800, data[1])?;
        self.phy_write32_mask(0xc0d4, 0xc00_0000, data[2])?;
        self.phy_write32_mask(0xc0d8, 0x1e0, data[3])?;
        self.phy_write32_mask(0xc0c4, 0x3e_0000, data[4])?;
        self.phy_write32_mask(0xc0e8, 0xffff_0000, data[5])?;
        self.phy_write32_mask(0x12a0, 0xff80_0000, data[6])
    }

    /// LO leakage calibration; returns whether a step did not finish (`_iqk_2g_lok`, `_iqk_5g_lok`).
    fn iqk_lok(&self, is_5g: bool) -> Result<bool, String> {
        const TXBB: [u32; 10] = [0x02, 0x06, 0x0a, 0x0c, 0x0e, 0x10, 0x12, 0x14, 0x16, 0x17];
        const G_ITQT: [u32; 10] = [0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x12, 0x12, 0x12, 0x1b];
        const G_WA: [u32; 10] = [0x00, 0x04, 0x08, 0x0c, 0x0e, 0x10, 0x12, 0x14, 0x16, 0x17];
        const A_ITQT: [u32; 10] = [0x09, 0x09, 0x09, 0x12, 0x12, 0x12, 0x1b, 0x1b, 0x1b, 0x1b];
        const A_WA: [u32; 10] = [0x80, 0x84, 0x88, 0x8c, 0x8e, 0x90, 0x92, 0x94, 0x96, 0x97];
        let (itqt, wa) = if is_5g { (A_ITQT, A_WA) } else { (G_ITQT, G_WA) };
        let mut fail = false;
        self.rf_write(0xdf, 0x4, 0)?;
        self.rf_write(0x11, 0x3, 0)?;
        self.rf_write(0x11, 0x70, if is_5g { 7 } else { 6 })?;
        for i in 0..10 {
            self.rf_write(0x11, 0x1f000, TXBB[i])?;
            self.rf_write(0x33, 0xff, wa[i])?;
            self.phy_write32_mask(UPD_CLK, IQK_RFC_ON, 1)?;
            self.phy_write32_mask(KIP_IQP, 0x3f, itqt[i])?;
            self.phy_write32_mask(IQK_DIF4, 0xfff, 0x021)?;
            self.phy_write32(NCTL_CFG, 0x109 | 1 << 4)?;
            fail |= self.iqk_check()?;
            self.phy_write32_mask(NCTL_N1, 0xff, 0)?;
            self.phy_write32_mask(KIP_IQP, 0x3f, itqt[i])?;
            if is_5g {
                self.phy_write32_mask(IQK_DIF4, 0xfff, 0x021)?;
            }
            self.phy_write32(NCTL_CFG, 0x309 | 1 << 4)?;
            fail |= self.iqk_check()?;
            self.phy_write32_mask(NCTL_N1, 0xff, 0)?;
            self.phy_write32_mask(UPD_CLK, IQK_RFC_ON, 0)?;
        }
        Ok(fail)
    }

    /// TX IQ calibration at 5 GHz over two gain groups; returns whether it failed (`_txk_5g_group_sel`).
    fn iqk_txk_5g(&self, bw: u32) -> Result<bool, String> {
        const GROUP: [u32; 2] = [2, 3];
        const POWER_RANGE: [u32; 2] = [0x0, 0x0];
        const TRACK_RANGE: [u32; 2] = [0x7, 0x7];
        const GAIN_BB: [u32; 2] = [0x08, 0x0d];
        const ITQT: [u32; 2] = [0x12, 0x12];
        const ATT_SMXR: [u32; 2] = [0x0, 0x2];
        self.phy_write32(CFIR_COEF, 0x3333_2222)?;
        let mut not_ready = false;
        let mut narrow = 0;
        for gp in 0..2 {
            self.rf_write(0x11, 0x3, POWER_RANGE[gp])?;
            self.rf_write(0x11, 0x70, TRACK_RANGE[gp])?;
            self.rf_write(0x11, 0x1f000, GAIN_BB[gp])?;
            self.rf_write(0x60, 0x7, ATT_SMXR[gp])?;
            self.phy_write32_mask(CFIR_LUT, 0x100, 1)?;
            self.phy_write32_mask(CFIR_LUT, 0x8, 1)?;
            self.phy_write32_mask(CFIR_LUT, 0x4, 0)?;
            self.phy_write32_mask(CFIR_LUT, 0x3, GROUP[gp])?;
            self.phy_write32_mask(NCTL_N1, 0xff, 0)?;
            self.phy_write32_mask(IQK_DIF4, 0xfff, 0x11)?;
            self.phy_write32(KIP_IQP, ITQT[gp])?;
            self.iqk_one_shot(false, 0x418)?;
            narrow = self.phy_read32(TXIQC)? | 0x2;
            self.phy_write32(KIP_IQP, ITQT[gp])?;
            not_ready = self.iqk_one_shot(false, 0x018 | (0x8 + bw) << 8)?;
        }
        let failed = !not_ready && self.phy_read32(NCTL_RPT)? & NCTL_RPT_FLAG != 0;
        self.phy_write32(TXIQC, if failed { narrow | 0x2 } else { 0x4000_0000 })?;
        Ok(failed)
    }

    /// RX IQ calibration at 5 GHz over four gain groups; returns whether it failed (`_rxk_5g_group_sel`).
    fn iqk_rxk_5g(&self, bw: u32) -> Result<bool, String> {
        const RX_GAIN: [u32; 4] = [0x10c, 0x112, 0x28c, 0x292];
        const ATT_C2: [u32; 4] = [0xf, 0xf, 0xf, 0xf];
        const RX_AGC: [u32; 4] = [0x4, 0x5, 0x6, 0x7];
        let lut = |d4: u32, d5: u32| -> Result<(), String> {
            self.rf_write(0xef, RF_MASK, 0x1000)?;
            self.rf_write(0x33, RF_MASK, 0x4)?;
            self.rf_write(0x3f, RF_MASK, d4)?;
            self.rf_write(0x33, RF_MASK, 0x5)?;
            self.rf_write(0x3f, RF_MASK, d5)?;
            self.rf_write(0xef, RF_MASK, 0x0)
        };
        lut(0x17, 0x27)?;
        let rxa2 = self.rf_read(0x8c, 0x20)?;
        self.rf_write(RF_MOD, 0xf0000, 0xc)?;
        let mut not_ready = false;
        let mut narrow = 0;
        for gp in 0..4 {
            self.rf_write(RF_MOD, 0x3ff0, RX_GAIN[gp])?;
            self.rf_write(0x8c, 0xf, ATT_C2[gp])?;
            self.rf_write(0x8c, 0x20, 1)?;
            self.phy_write32_mask(CFIR_LUT, 0x100, 1)?;
            self.phy_write32_mask(CFIR_LUT, 0x8, 0)?;
            self.phy_write32_mask(CFIR_LUT, 0x7, gp as u32)?;
            self.rf_write(0x1e, RF_MASK, 0x80013)?;
            std::thread::sleep(Duration::from_micros(100));
            let rf0 = self.rf_read(RF_MOD, RF_MASK)?;
            self.phy_write32_mask(IQK_DIF2, 0xfffff, rf0)?;
            self.phy_write32_mask(IQK_RXA, 0xe000, RX_AGC[gp])?;
            self.phy_write32_mask(IQK_DIF4, 0xfff_0000, 0x11)?;
            self.iqk_one_shot(true, 0x718)?;
            self.rf_write(0x1e, 0x3f, 0x13)?;
            self.phy_write32_mask(IQK_DIF4, 0xfff_0000, 0x011)?;
            self.iqk_one_shot(true, 0x618)?;
            narrow = self.phy_read32(RXIQC)? | 0x2;
            not_ready = self.iqk_one_shot(true, 0x018 | (0xc + bw) << 8)?;
        }
        let failed = !not_ready && self.phy_read32(NCTL_RPT)? & NCTL_RPT_FLAG != 0;
        if failed {
            self.phy_write32_mask(0x8124, 0xf, 0)?;
            self.phy_write32(RXIQC, narrow | 0x2)?;
        } else {
            self.phy_write32(RXIQC, 0x4000_0000)?;
        }
        self.rf_write(0x8c, 0x20, rxa2)?;
        lut(0x37, 0x27)?;
        Ok(failed)
    }

    /// TX IQ calibration at 2.4 GHz (one gain group); returns whether it failed.
    fn iqk_txk_2g(&self, bw: u32) -> Result<bool, String> {
        self.phy_write32(CFIR_COEF, 0)?;
        self.rf_write(0x11, 0x3, 0)?;
        self.rf_write(0x11, 0x70, 6)?;
        self.rf_write(0x11, 0x1f000, 0x10)?;
        self.phy_write32(KIP_IQP, 0x12)?;
        self.phy_write32_mask(CFIR_LUT, 0x100, 1)?;
        self.phy_write32_mask(CFIR_LUT, 0x8, 1)?;
        self.phy_write32_mask(CFIR_LUT, 0x4, 0)?;
        self.phy_write32_mask(CFIR_LUT, 0x3, 0)?;
        self.phy_write32_mask(NCTL_N1, 0xff, 0)?;
        self.phy_write32_mask(IQK_DIF4, 0xfff, 0x11)?;
        self.iqk_one_shot(false, 0x418)?;
        let narrow = self.phy_read32(TXIQC)? | 0x2;
        self.phy_write32(KIP_IQP, 0x12)?;
        let not_ready = self.iqk_one_shot(false, 0x018 | (0x8 + bw) << 8)?;
        let failed = !not_ready && self.phy_read32(NCTL_RPT)? & NCTL_RPT_FLAG != 0;
        self.phy_write32(TXIQC, if failed { narrow | 0x2 } else { 0x4000_0000 })?;
        Ok(failed)
    }

    /// RX IQ calibration at 2.4 GHz over four gain groups; returns whether it failed.
    fn iqk_rxk_2g(&self, bw: u32) -> Result<bool, String> {
        const RX_GAIN: [u32; 4] = [0x10e, 0x116, 0x28e, 0x296];
        const ATT_C2: [u32; 4] = [0x0, 0xf, 0x0, 0xf];
        const RX_AGC: [u32; 4] = [0x0, 0x1, 0x2, 0x3];
        let mut not_ready = false;
        let mut narrow = 0;
        for gp in 0..4 {
            self.rf_write(0x00, 0x3ff0, RX_GAIN[gp])?;
            self.rf_write(0x83, 0xf00, ATT_C2[gp])?;
            self.phy_write32_mask(CFIR_LUT, 0x100, 1)?;
            self.phy_write32_mask(CFIR_LUT, 0x8, 0)?;
            self.phy_write32_mask(CFIR_LUT, 0x7, gp as u32)?;
            self.rf_write(0x1e, RF_MASK, 0x80013)?;
            std::thread::sleep(Duration::from_micros(10));
            let rf0 = self.rf_read(0x00, RF_MASK)?;
            self.phy_write32_mask(IQK_DIF2, 0xfffff, rf0)?;
            self.phy_write32_mask(IQK_RXA, 0xe000, RX_AGC[gp])?;
            self.phy_write32_mask(IQK_DIF4, 0xfff_0000, 0x11)?;
            self.iqk_one_shot(true, 0x718)?;
            self.rf_write(0x1e, 0x3f, 0x13)?;
            self.phy_write32_mask(IQK_DIF4, 0xfff_0000, 0x011)?;
            self.iqk_one_shot(true, 0x618)?;
            narrow = self.phy_read32(RXIQC)? | 0x2;
            not_ready = self.iqk_one_shot(true, 0x018 | (0xc + bw) << 8)?;
        }
        let failed = !not_ready && self.phy_read32(NCTL_RPT)? & NCTL_RPT_FLAG != 0;
        self.phy_write32(RXIQC, if failed { narrow | 0x2 } else { 0x4000_0000 })?;
        Ok(failed)
    }

    /// The IQ calibration of path A on the current channel (20 MHz): LO leakage, TX IQ and RX IQ,
    /// with the BB and RF settings it changes put back.
    pub fn iqk(&self, is_5g: bool, bw: u32) -> Result<IqkResult, String> {
        self.wait_rx_mode()?;
        let bb: Vec<u32> = IQK_BACKUP_BB.iter().map(|&a| self.phy_read32(a)).collect::<Result<_, _>>()?;
        let rf: Vec<u32> = IQK_BACKUP_RF.iter().map(|&a| self.rf_read(a, RF_MASK)).collect::<Result<_, _>>()?;
        // MAC/BB set up for the calibration: clocks forced (DAC 960 MHz, ADC 1920 MHz), AFE reset.
        self.rfk(rfk_table::IQK_MACBB)?;
        self.txck_force(Some(7))?;
        self.phy_write32_mask(UPD_CLK, 0x2000, 1)?;
        self.rxck_force(true)?;
        self.rfk(rfk_table::IQK_MACBB_BH)?;
        // Preset.
        self.rf_write(RF_RSV1, 0x1, 0)?;
        self.phy_write32(NCTL_RPT, 0x80)?;
        self.phy_write32(KIP_SYSCFG, 0x81ff_010a)?;
        // TX side: settings, LO leakage, TX IQ.
        self.rfk(if is_5g { rfk_table::IQK_TXK_5GHZ } else { rfk_table::IQK_TXK_2GHZ })?;
        let lok_failed = self.iqk_lok(is_5g)?;
        let tx_failed = if is_5g { self.iqk_txk_5g(bw)? } else { self.iqk_txk_2g(bw)? };
        // RX side: clocks (ADC 960 MHz), RX calibration mode, ADC FIFO reset, RX IQ.
        self.rf_write(0x8f, 0x1000, 1)?;
        self.phy_write32_mask(ADC_FIFO, 0xffff_0000, 0x0101)?;
        self.phy_write32_mask(UPD_CLK, 0x2000, 1)?;
        self.rxck_force(false)?;
        self.rfk(if bw == 2 { rfk_table::IQK_RXCLK_80 } else { rfk_table::IQK_RXCLK_OTHERS })?;
        self.rf_write(RF_MOD, 0xf0000, 0xc)?;
        self.rf_write(0x1e, 0x80000, 0)?;
        self.rf_write(0x1e, 0x80000, 1)?;
        self.phy_write32_mask(ADC_FIFO, 0xffff_0000, 0x0101)?;
        std::thread::sleep(Duration::from_micros(10));
        self.phy_write32_mask(ADC_FIFO, 0xffff_0000, 0x1111)?;
        let rx_failed = if is_5g { self.iqk_rxk_5g(bw)? } else { self.iqk_rxk_2g(bw)? };
        // Restore.
        self.phy_write32(NCTL_CFG, 0x0000_1219)?;
        std::thread::sleep(Duration::from_micros(10));
        self.iqk_check()?;
        self.rf_write(0xef, 0x4, 0)?;
        self.rf_write(0xdf, 0x1000, 0)?;
        self.phy_write32_mask(NCTL_N1, 0xff, 0)?;
        self.phy_write32(NCTL_RPT, 0)?;
        self.phy_write32(KIP_SYSCFG, 0x8000_0000)?;
        self.rfk(rfk_table::IQK_AFEBB_RESTORE)?;
        for (&address, &value) in IQK_BACKUP_BB.iter().zip(&bb) {
            self.phy_write32(address, value)?;
        }
        for (&address, &value) in IQK_BACKUP_RF.iter().zip(&rf) {
            self.rf_write(address, RF_MASK, value)?;
        }
        Ok(IqkResult {
            lok_failed,
            tx_failed,
            rx_failed,
            rx_iqc: self.phy_read32(RXIQC)?,
            tx_iqc: self.phy_read32(TXIQC)?,
        })
    }
}

// ---- Channel ----

const SCO_BARKER: [u32; 14] = [
    0x1cfea, 0x1d0e1, 0x1d1d7, 0x1d2cd, 0x1d3c3, 0x1d4b9, 0x1d5b0, 0x1d6a6, 0x1d79c, 0x1d892, 0x1d988, 0x1da7f,
    0x1db75, 0x1ddc4,
];
const SCO_CCK: [u32; 14] = [
    0x27de3, 0x27f35, 0x28088, 0x281da, 0x2832d, 0x2847f, 0x285d2, 0x28724, 0x28877, 0x289c9, 0x28b1c, 0x28c6e,
    0x28dc1, 0x290ed,
];

/// The sampling-clock offset compensation code of a channel (`rtw8851b_sco_mapping`).
fn sco_mapping(channel: u8) -> u32 {
    match channel {
        1 => 109,
        2..=6 => 108,
        7..=10 => 107,
        11..=14 => 106,
        36 | 38 => 51,
        40..=58 => 50,
        60..=64 => 49,
        100 | 102 => 48,
        104..=126 => 47,
        128..=151 => 46,
        153..=177 => 45,
        _ => 0,
    }
}

/// The channel index the BB keeps (`rtw89_encode_chan_idx`): the 2.4 GHz channel itself, or for 5 GHz the
/// index of the block (36, 100, 132, 149) in bits 7:4 and half the distance from its first channel in bits 3:0.
pub fn encode_chan_idx(chan: Chan) -> u32 {
    if !chan.is_5g {
        return u32::from(chan.channel);
    }
    const BASES: [(u32, u8); 4] = [(5, 149), (4, 132), (3, 100), (2, 36)];
    let (index, base) = BASES.into_iter().find(|(_, base)| chan.channel >= *base).unwrap_or((2, 36));
    index << 4 | u32::from((chan.channel - base) >> 1)
}

/// The spur frequency in MHz that a 5 GHz channel needs masked (`rtw8851b_spur_freq`, by centre channel).
fn spur_freq(chan: Chan) -> Option<i32> {
    match (chan.is_5g, chan.center()) {
        (true, 151 | 153 | 155 | 163) => Some(5760),
        (true, 54 | 58) => Some(5280),
        _ => None,
    }
}

/// Division rounding towards minus infinity; returns the quotient and the (non-negative) remainder.
fn div_floor(dividend: i32, divisor: i32) -> (i32, i32) {
    let (q, r) = (dividend / divisor, dividend % divisor);
    if r < 0 {
        (q - 1, r + divisor)
    } else {
        (q, r)
    }
}

/// The RF channel register (0x18) for a 20 MHz channel from its current value: band bits (17:16, 9:8) for
/// 5 GHz, channel in 7:0, power/LCK/TRX/BCN bits cleared, the "BW2" bit set.
pub fn rf18_for_channel(current: u32, chan: Chan) -> u32 {
    let mut value = current & !(0x30000 | 0x8000 | 0x4000 | 0x2000 | 0x300 | 0xff);
    value |= u32::from(chan.center());
    if chan.is_5g {
        value |= 1 << 16 | 1 << 8;
    }
    value &= !(0x8000 | 0x4000 | 0x2000 | 0x1000) & RF_MASK;
    value | 0x1000
}

impl Phy {
    /// Tunes to `chan` at its width (`set_channel_help` around `rtw8851b_set_channel`).
    pub fn set_channel(&self, chip: &Chip, chan: Chan) -> Result<(), String> {
        let channel = chan.channel;
        // Before: no PPDU reports, TSSI tracking held, ADC FIFO in reset, BB held in reset.
        chip.ppdu_status(false)?;
        chip.phy_write32_mask(P0_TXPW_RSTB, 0x4000_0000, 1)?;
        chip.phy_write32_mask(P0_TSSI_TRK, 1 << 30, 1)?;
        chip.phy_write32_mask(ADC_FIFO, 0xff00_0000, 0xf)?;
        std::thread::sleep(Duration::from_micros(40));
        chip.phy_write32_mask(RXCCA, 1 << 31, 1)?;
        chip.phy_write32_mask(PD_CTRL, 1 << 9, 1)?;
        chip.phy_write32_mask(S0_HW_SI_DIS, 0x7000_0000, 0x7)?;
        std::thread::sleep(Duration::from_micros(1));
        chip.phy_write32_mask(RSTB_ASYNC, 0x2, 0)?;

        // MAC: the RF mode of the width and the TX sub-carriers of the primary (`rtw8851b_set_channel_mac`); the
        // band mode, with CCK checks for 5 GHz.
        let rf_mode = match chan.bw {
            Bandwidth::Mhz20 => 0,
            Bandwidth::Mhz40 => 1,
            Bandwidth::Mhz80 => 2,
        };
        let rfmod = chip.read8(0xc010)?;
        chip.write8(0xc010, (rfmod & !0x3) | rf_mode)?;
        let sub_carrier = match chan.bw {
            Bandwidth::Mhz20 => 0,
            Bandwidth::Mhz40 => u32::from(chan.txsc(Bandwidth::Mhz20)),
            Bandwidth::Mhz80 => u32::from(chan.txsc(Bandwidth::Mhz20)) | u32::from(chan.txsc(Bandwidth::Mhz40)) << 4,
        };
        chip.write32(0xc088, sub_carrier)?;
        if chan.is_5g {
            chip.clear8(0xc628, 0x10)?;
            chip.set8(0xc628, 0x3)?;
        } else {
            chip.set8(0xc628, 0x10)?;
            chip.clear8(0xc628, 0x3)?;
        }

        // BB: CCK sampling thresholds (2.4 GHz), band, sampling-clock compensation, CCK TX filter.
        if !chan.is_5g {
            let index = usize::from(channel - 1);
            chip.phy_write32_mask(0x23b0, 0x7ffff, SCO_BARKER[index])?;
            chip.phy_write32_mask(0x23b4, 0x7ffff, SCO_CCK[index])?;
        }
        chip.phy_write32_mask(0x4738, 0x20000, u32::from(!chan.is_5g))?;
        chip.phy_write32_mask(0x49c0, 0x7f, sco_mapping(chan.center()))?;
        let fir: [u32; 8] = if channel == 14 {
            [0x3b13ff, 0x1c42de, 0xfdb0ad, 0xf60f6e, 0xfd8f92, 0x2d011, 0x1c02c, 0xfff00a]
        } else {
            [0x3d23ff, 0x29b354, 0xfc1c8, 0xfdb053, 0xf86f9a, 0xfaef92, 0xfe5fcc, 0xffdff5]
        };
        for (i, value) in fir.into_iter().enumerate() {
            chip.phy_write32_mask(0x2300 + 4 * i as u32, 0xffffff, value)?;
        }
        // Gain error of the LNA and TIA steps of the band.
        let g = &self.gain[chan.gain_band()];
        let lna_regs: [(u32, u32); 7] = if chan.is_5g {
            [
                (0x45dc, 0x00ff_0000),
                (0x45dc, 0xff00_0000),
                (0x4660, 0xff),
                (0x4660, 0xff00),
                (0x4660, 0x00ff_0000),
                (0x4660, 0xff00_0000),
                (0x4664, 0xff),
            ]
        } else {
            [
                (0x4678, 0x00ff_0000),
                (0x4678, 0xff00_0000),
                (0x467c, 0xff),
                (0x467c, 0xff00),
                (0x467c, 0x00ff_0000),
                (0x467c, 0xff00_0000),
                (0x4680, 0xff),
            ]
        };
        for ((reg, mask), value) in lna_regs.into_iter().zip(g.lna) {
            chip.phy_write32_mask(reg, mask, value as u8 as u32)?;
        }
        let tia_reg = if chan.is_5g { 0x4664 } else { 0x4680 };
        for (mask, value) in [0x00ff_0000, 0xff00_0000].into_iter().zip(g.tia) {
            chip.phy_write32_mask(tia_reg, mask, value as u8 as u32)?;
        }
        self.set_gain_offset(chip, chan.subband())?;
        // RSSI compensation per sub-channel.
        let b = |v: i8| u32::from(v as u8);
        let rpl1 = (b(g.rpl_20) << 8 | b(g.rpl_40[0]) << 16 | b(g.rpl_40[1]) << 24) >> 8;
        chip.phy_write32_mask(P0_RPL1, 0xffff_ff00, rpl1)?;
        chip.phy_write32_mask(P1_RPL1, 0xffff_ff00, rpl1)?;
        let rpl2 = b(g.rpl_40[2]) | b(g.rpl_80[0]) << 8 | b(g.rpl_80[1]) << 16 | b(g.rpl_80[10]) << 24;
        chip.phy_write32(0x49b4, rpl2)?;
        chip.phy_write32(0x4a04, rpl2)?;
        let rpl3 = b(g.rpl_80[2]) | b(g.rpl_80[3]) << 8 | b(g.rpl_80[4]) << 16 | b(g.rpl_80[9]) << 24;
        chip.phy_write32(0x49b8, rpl3)?;
        chip.phy_write32(0x4a08, rpl3)?;
        // Bandwidth and primary channel (`rtw8851b_ctrl_bw`), ADC settings (`rtw8851b_bw_setting`).
        chip.phy_write32_mask(0x49c0, 0xc000_0000, u32::from(rf_mode))?;
        chip.phy_write32_mask(0x49c4, 0x3000, 0)?;
        chip.phy_write32_mask(0x49c4, 0xf00, u32::from(chan.primary_index()))?;
        let adc_bw = match self.board.adc_td {
            0x11 => 0x5,
            0x9 => 0x3,
            _ => 0x4,
        };
        chip.phy_write32_mask(0xc0d8, 0x1e0, adc_bw)?;
        chip.phy_write32_mask(0xc0c4, 0x3e0000, 0xf)?;
        chip.phy_write32_mask(0xc0e8, 0xffff_0000, 0xa)?;
        chip.phy_write32_mask(0xc0ec, 0xff0000, 0x3)?;
        chip.phy_write32_mask(0xc0d4, 0x780, 0x8)?;
        chip.phy_write32_mask(0xc0d4, 0x7800, 0x2)?;
        chip.phy_write32_mask(0xc0d4, 0xc000000, 0x2)?;
        chip.phy_write32_mask(0xc0ec, 0x6000, if chan.bw == Bandwidth::Mhz80 { 0x0 } else { 0x2 })?;
        chip.phy_write32_mask(0xc0e4, 0x30, 0x2)?;
        chip.phy_write32_mask(0xc0f0, 0x10000, 0x0)?;
        chip.phy_write32_mask(0x12a0, 0xff80_0000, 0x92)?;
        // CCK on at 2.4 GHz, off at 5 GHz.
        let cck = u32::from(!chan.is_5g);
        chip.phy_write32_mask(RXCCA, 1 << 31, 1 - cck)?;
        chip.phy_write32_mask(0xc80, 1 << 31, 1 - cck)?;
        chip.phy_write32_mask(0x700, 1 << 5, cck)?;
        // Spur: the notch filter and the CSI tone mask on the spur's tone, or both off.
        self.set_spur(chip, chan)?;
        if chan.is_5g {
            // No Bluetooth sharing at 5 GHz.
            chip.phy_write32_mask(0x4738, 1 << 19, 0)?;
            chip.phy_write32_mask(0x4738, 1 << 22, 0)?;
            chip.phy_write32_mask(0x49c4, 1 << 14, 0)?;
            chip.phy_write32_mask(0x49c0, 0x03c0_0000, 0)?;
            chip.phy_write32_mask(0x4420, 1 << 31, 0)?;
            chip.phy_write32_mask(0xc6c, 1 << 21, 0)?;
        }
        // Channel index, no 5 MHz mask at 20 MHz, TX CFR settings.
        chip.phy_write32_mask(0x734, 0xff0000, encode_chan_idx(chan))?;
        // The 5 MHz mask at the edge next to the primary (`rtw8851b_5m_mask`).
        let (mask_5m, mask_low) = match (chan.bw, chan.primary_index()) {
            (Bandwidth::Mhz40, p) => (true, p == 2),
            (Bandwidth::Mhz80, p) => (p == 3 || p == 4, p == 4),
            _ => (false, false),
        };
        if mask_5m {
            chip.phy_write32_mask(0x46f8, 0x3f, 0x5)?;
            chip.phy_write32_mask(0x46f8, 0x1000, 1)?;
            chip.phy_write32_mask(0x46f8, 0x100, u32::from(!mask_low))?;
            chip.phy_write32_mask(0x46f8, 0x40, u32::from(mask_low))?;
            chip.phy_write32_mask(0x4440, 1 << 31, 1)?;
        } else {
            chip.phy_write32_mask(0x46f8, 0x1000, 0)?;
            chip.phy_write32_mask(0x4440, 1 << 31, 0)?;
        }
        let edge = !chan.is_5g && (channel == 1 || channel == 13);
        let (cfr0, cfr1, clip0, clip1) = if edge { (0xf8, 0x120, 0x0, 0x3) } else { (0x120, 0x3ff, 0x3, 0x7) };
        chip.phy_write32_mask(0x4b30, 0x3ff, cfr0)?;
        chip.phy_write32_mask(0x4b30, 0xffc00, cfr1)?;
        chip.phy_write32_mask(0x4b3c, 0xf000, clip0)?;
        chip.phy_write32_mask(0x4b3c, 0xf0000, clip1)?;
        chip.bb_reset_all()?;

        // RF: channel (with the synthesizer lock check), bandwidth, RX baseband filter.
        let rf18 = chip.rf_read(0x18, RF_MASK)?;
        if !chip.set_rf18_locked(rf18_for_channel(rf18, chan))? {
            eprintln!("  warning: the synthesizer did not report its lock");
        }
        chip.rf_write(0xcf, 0x1, 0)?;
        chip.rf_write(0xcf, 0x1, 1)?;
        let rf18_v1 = chip.rf_read(0x10018, RF_MASK)?;
        chip.rf_write(0x10018, RF_MASK, rf18_for_channel(rf18_v1, chan))?;
        chip.rf_write(0xcf, 0x1, 0)?;
        chip.rf_write(0xcf, 0x1, 1)?;
        // RF bandwidth (RF 0x18 bits 11:10: 3 for 20 MHz, 2 for 40, 1 for 80) and the RX baseband filter.
        let (rf_bw, rxbb) = match chan.bw {
            Bandwidth::Mhz20 => (0x3, 0x1b),
            Bandwidth::Mhz40 => (0x2, 0x13),
            Bandwidth::Mhz80 => (0x1, 0xb),
        };
        for address in [0x18u32, 0x10018] {
            let current = chip.rf_read(address, RF_MASK)?;
            let value = ((current & !0xc00) | rf_bw << 10) & !(0x8000 | 0x4000 | 0x2000 | 0x1000);
            chip.rf_write(address, RF_MASK, value | 0x1000)?;
        }
        chip.rf_write(0xee, 0x4, 1)?;
        chip.rf_write(0x33, 0x1f, 0x12)?;
        chip.rf_write(0x3f, 0x3f, rxbb)?;
        chip.rf_write(0xee, 0x4, 0)?;

        // After: PPDU reports, ADC FIFO out of reset, TSSI tracking, BB out of reset with CCA (2.4 GHz) and packet
        // detection.
        chip.ppdu_status(true)?;
        chip.phy_write32_mask(ADC_FIFO, 0xff00_0000, 0x0)?;
        chip.phy_write32_mask(P0_TXPW_RSTB, 0x4000_0000, 0)?;
        chip.phy_write32_mask(P0_TSSI_TRK, 1 << 30, 0)?;
        chip.phy_write32_mask(S0_HW_SI_DIS, 0x7000_0000, 0)?;
        chip.phy_write32_mask(RSTB_ASYNC, 0x2, 1)?;
        if !chan.is_5g {
            chip.phy_write32_mask(RXCCA, 1 << 31, 0)?;
        }
        chip.phy_write32_mask(PD_CTRL, 1 << 9, 0)?;
        Ok(())
    }

    /// The narrow-band interference notch and the CSI tone mask for the channel's spur, or both off
    /// (`rtw8851b_set_nbi_tone_idx`, `rtw8851b_set_csi_tone_idx`, 20 MHz).
    fn set_spur(&self, chip: &Chip, chan: Chan) -> Result<(), String> {
        let Some(spur) = spur_freq(chan) else {
            chip.phy_write32_mask(0x46e4, 0x1000, 0)?;
            chip.phy_write32_mask(0x47a4, 0x1000, 0)?;
            return chip.phy_write32_mask(0x42c8, 0x80_0000, 0);
        };
        let diff = (spur - chan.freq() as i32) * 1_000_000;
        // Notch: the tone in steps of 312.5 kHz (centred at 20 MHz, modulo 128 or 256 tones at 40 or 80 MHz), and
        // its fraction in 78.125 kHz steps.
        let (nbi, frac) = div_floor(diff, 312_500);
        let (_, nbi_tone) = match chan.bw {
            Bandwidth::Mhz20 => div_floor(nbi + 32, 64),
            Bandwidth::Mhz40 => div_floor(nbi, 128),
            Bandwidth::Mhz80 => div_floor(nbi, 256),
        };
        let (frac_tone, _) = div_floor(frac + 78_125 / 2, 78_125);
        chip.phy_write32_mask(0x46e4, 0xff, nbi_tone as u32)?;
        chip.phy_write32_mask(0x46e4, 0xc00, frac_tone as u32)?;
        chip.phy_write32_mask(0x46e4, 0x1000, 0)?;
        chip.phy_write32_mask(0x46e4, 0x1000, 1)?;
        chip.phy_write32_mask(0x47a4, 0x1000, 0)?;
        // CSI tone mask: the tone in 78.125 kHz steps modulo 2048.
        let (csi, _) = div_floor(diff + 78_125 / 2, 78_125);
        let (_, csi_tone) = div_floor(csi, 2048);
        chip.phy_write32_mask(0x42b0, 0x7ff, csi_tone as u32)?;
        chip.phy_write32_mask(0x42c8, 0x80_0000, 1)
    }
}

impl Chip {
    /// Writes RF 0x18 (the channel) and waits for the synthesizer; when it does not lock, resets it as Linux's
    /// `_lck_check` does. Returns whether it locked.
    fn set_rf18_locked(&self, value: u32) -> Result<bool, String> {
        let set = |value: u32| -> Result<bool, String> {
            let ldo = self.rf_read(0xb1, RF_MASK)?;
            self.rf_write(0xb1, 0x1c0, 1)?;
            self.rf_write(0x18, RF_MASK, value)?;
            let deadline = Instant::now() + Duration::from_millis(10);
            let mut done = false;
            while Instant::now() < deadline {
                if self.rf_read(0xb7, 0x100)? == 0 {
                    done = true;
                    break;
                }
            }
            self.rf_write(0xb1, RF_MASK, ldo)?;
            Ok(done)
        };
        if !set(value)? {
            return Ok(false);
        }
        let locked = |chip: &Chip| -> Result<bool, String> { Ok(chip.rf_read(0xc5, 0x8000)? != 0) };
        if !locked(self)? {
            self.rf_write(0xd5, 0x100, 1)?;
            self.rf_write(0xd5, 0x40, 0)?;
            self.rf_write(0xd5, 0x40, 1)?;
            self.rf_write(0xd5, 0x100, 0)?;
        }
        std::thread::sleep(Duration::from_micros(10));
        if !locked(self)? {
            self.rf_write(0xd3, 0x100, 1)?;
            let current = self.rf_read(0x18, RF_MASK)?;
            set(current)?;
            self.rf_write(0xd3, 0x100, 0)?;
        }
        if !locked(self)? {
            let pow = self.rf_read(0xa0, RF_MASK)?;
            self.rf_write(0xa0, RF_MASK, pow)?;
            let sx = self.rf_read(0xaf, RF_MASK)?;
            self.rf_write(0xaf, RF_MASK, sx)?;
            self.rf_write(0xdd, 0x10, 1)?;
            self.rf_write(0xa0, 0xc, 0)?;
            self.rf_write(0xa0, 0xc, 3)?;
            self.rf_write(0xdd, 0x10, 0)?;
            self.rf_write(0xd3, 0x100, 1)?;
            let current = self.rf_read(0x18, RF_MASK)?;
            set(current)?;
            self.rf_write(0xd3, 0x100, 0)?;
        }
        locked(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_take_the_radio_s_width_at_5_ghz() {
        assert_eq!(Chan::at_most(44, Bandwidth::Mhz80).unwrap().center(), 42);
        assert_eq!(Chan::at_most(149, Bandwidth::Mhz80).unwrap().center(), 155);
        assert_eq!(Chan::at_most(6, Bandwidth::Mhz80).unwrap().bw, Bandwidth::Mhz20);
        assert_eq!(Chan::at_most(165, Bandwidth::Mhz80).unwrap().bw, Bandwidth::Mhz20, "no 80 MHz block");
    }

    #[test]
    fn wide_channels_know_their_centre_and_primary() {
        let c = |p, bw| Chan::with_width(p, bw).unwrap();
        // 44 at 40 MHz: the pair 44/48, centre 46, primary the lower one.
        assert_eq!((c(44, Bandwidth::Mhz40).center(), c(44, Bandwidth::Mhz40).primary_index()), (46, 2));
        assert_eq!((c(48, Bandwidth::Mhz40).center(), c(48, Bandwidth::Mhz40).primary_index()), (46, 1));
        // 44 at 80 MHz: the block 36-48, centre 42; 44 is the inner channel above the centre.
        let w = c(44, Bandwidth::Mhz80);
        assert_eq!((w.center(), w.primary_index(), w.freq()), (42, 1, 5210));
        assert_eq!(c(36, Bandwidth::Mhz80).primary_index(), 4);
        assert_eq!(c(48, Bandwidth::Mhz80).primary_index(), 3);
        assert_eq!(c(40, Bandwidth::Mhz80).primary_index(), 2);
        assert_eq!((c(149, Bandwidth::Mhz80).center(), c(149, Bandwidth::Mhz40).center()), (155, 151));
        // TX sub-channels as rtw89_phy_get_txsc: 80 MHz, primary 44 above centre 42: 20 MHz index 1, 40 MHz 9.
        assert_eq!((w.txsc(Bandwidth::Mhz20), w.txsc(Bandwidth::Mhz40), w.txsc(Bandwidth::Mhz80)), (1, 9, 0));
        assert_eq!(c(36, Bandwidth::Mhz80).txsc(Bandwidth::Mhz20), 4);
        assert_eq!(c(44, Bandwidth::Mhz40).txsc(Bandwidth::Mhz20), 2);
        assert!(Chan::with_width(6, Bandwidth::Mhz40).is_err());
        assert!(Chan::with_width(165, Bandwidth::Mhz80).is_err());
        assert_eq!(Chan::new(44).unwrap().center(), 44);
    }

    #[test]
    fn the_factory_trims_are_read_and_left_out_when_not_programmed() {
        let map = [0xff; 0x300];
        let mut phycap = [0xff; 0x80];
        let blank = Board::from_efuse(&map, &phycap);
        assert_eq!((blank.thermal_trim, blank.pa_bias), (None, None));
        phycap[0x5e] = 0x03;
        phycap[0x5f] = 0x23;
        let board = Board::from_efuse(&map, &phycap);
        // 0x23: size 1 in bits 1-4, sign in bit 0. 0x03: 3 at 2.4 GHz, 0 at 5 GHz.
        assert_eq!((board.thermal_trim, board.pa_bias), (Some(0b1001), Some((3, 0))));
        // Each byte is programmed by itself.
        phycap[0x5e] = 0xff;
        let board = Board::from_efuse(&map, &phycap);
        assert_eq!((board.thermal_trim, board.pa_bias), (Some(0b1001), None));
    }

    #[test]
    fn the_channel_register_keeps_other_bits_and_sets_the_channel() {
        // 5 GHz channel 36 at 40 MHz with the power/LCK bits on, moved to channel 6.
        let current = 0x10000 | 0x100 | 0x8000 | 0x2000 | 0x400 | 36;
        let value = rf18_for_channel(current, Chan::new(6).unwrap());
        assert_eq!(value & 0xff, 6);
        assert_eq!(value & (0x30000 | 0x300 | 0x8000 | 0x4000 | 0x2000), 0);
        assert_eq!(value & 0x1000, 0x1000);
        assert_eq!(value & 0xc00, 0x400);
    }

    #[test]
    fn the_gain_table_of_the_firmware_gives_2g_values() {
        let file = std::fs::read("../../third_party/realtek-firmware/rtw89/rtw8851b_fw-1.bin").unwrap();
        let elements = crate::fwelem::parse(&file, 0).unwrap();
        let lines = crate::fwelem::select(&elements.bb_gain, 4, 1).unwrap();
        let gain = parse_gain(&lines);
        for band in &gain {
            assert!(band.lna.iter().any(|v| *v != 0));
            assert!(band.rpl_20 != 0 || band.rpl_40.iter().any(|v| *v != 0));
        }
    }

    #[test]
    fn five_ghz_channels_get_their_band_bits_and_index() {
        let chan = Chan::new(44).unwrap();
        assert_eq!(rf18_for_channel(0x400 | 6, chan), 0x10000 | 0x100 | 0x1000 | 0x400 | 44);
        assert_eq!(encode_chan_idx(chan), 2 << 4 | 4);
        assert_eq!(encode_chan_idx(Chan::new(149).unwrap()), 5 << 4);
        assert_eq!(encode_chan_idx(Chan::new(6).unwrap()), 6);
        assert_eq!((chan.subband(), chan.gain_band(), chan.freq()), (1, 1, 5220));
        assert!(Chan::new(37).is_err() && Chan::new(150).is_err() && Chan::new(165).is_ok());
    }

    #[test]
    fn floor_division_keeps_the_remainder_positive() {
        assert_eq!(div_floor(-7, 4), (-2, 1));
        assert_eq!(div_floor(7, 4), (1, 3));
    }

    #[test]
    fn efuse_nibbles_are_signed() {
        assert_eq!(sign4(0xf), -1);
        assert_eq!(sign4(0x7), 7);
        assert_eq!(sign4(0x8), -8);
    }
}
