// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The RTL8851B's TX calibrations that run on every channel after the IQ calibration: TSSI (TX power tracking
//! by the power detector) and DPK (digital predistortion). Both also set the AFE (the ADC/DAC block) the receiver
//! shares: TSSI writes its normal-work settings, DPK's set-up powers it through the sequence that applies them.
//! 2.4 GHz, 20 MHz, path A.
//!
//! The sequences follow Realtek's rtw89 driver for Linux (rtw8851b_rfk.c, rtw8851b_rfk_table.c, rtw8851b.c;
//! Copyright (c) Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use std::time::Duration;

use crate::fwelem::{SwingRow, ThermalRows, SWING_STEPS};
use crate::phy::Chan;
use crate::phy::{
    ADC_FIFO, KIP_SYSCFG, NCTL_CFG, NCTL_N1, NCTL_RPT, P0_TSSI_TRK, RF_MASK, RF_MOD, RF_MODE_DPK, RF_MODE_RX, RF_RSV1,
    RXIQC, UPD_CLK,
};
use crate::rfk_table;
use crate::wifi::Chip;

// ---- TSSI ----

/// What TSSI needs from the efuse and the firmware file.
#[derive(Debug, Clone)]
pub struct TssiData {
    /// Thermal meter reading at calibration time (0xff: none).
    pub thermal: u8,
    /// Power detector offsets for CCK, six channel groups.
    pub cck: [i8; 6],
    /// Power detector offsets for OFDM: five 2.4 GHz channel groups, then fourteen 5 GHz ones.
    pub mcs: [i8; 19],
    /// Trim per channel group (two at 2.4 GHz, six at 5 GHz).
    pub trim: [i8; 8],
    /// TX power tracking rows from the firmware file.
    pub thermal_rows: Option<ThermalRows>,
}

impl TssiData {
    /// From the logical efuse map, the PHY-cap area (from 0x580) and the firmware's tracking rows.
    pub fn from_efuse(map: &[u8], phycap: &[u8], rows: Option<ThermalRows>) -> Self {
        let signed = |b: &u8| *b as i8;
        let mut trim = [0i8; 8];
        // The trim bytes are at 0x5D6 and below, one per group; all 0xff means not programmed.
        let raw: Vec<u8> = (0..8).map(|j| phycap[0x5d6 - 0x580 - j]).collect();
        if raw.iter().any(|b| *b != 0xff) {
            for (t, b) in trim.iter_mut().zip(&raw) {
                *t = *b as i8;
            }
        }
        // The efuse's TSSI block at 0x210: CCK (6), 2.4 GHz OFDM (5), 7 reserved, 5 GHz OFDM (14).
        let mcs: Vec<i8> = map[0x216..0x21b].iter().chain(&map[0x222..0x230]).map(signed).collect();
        TssiData {
            thermal: map[0x2d0],
            cck: map[0x210..0x216].iter().map(signed).collect::<Vec<_>>().try_into().unwrap(),
            mcs: mcs.try_into().unwrap(),
            trim,
            thermal_rows: rows,
        }
    }
}

const TSSI_DE_MASK: u32 = 0x003f_f000;
const P0_TMETER: u32 = 0x5810;
const P0_RFCTM: u32 = 0x5864;
const P0_TSSI_BASE: u32 = 0x5c00;
const P0_TSSI_MV_AVG: u32 = 0x58e4;
const P0_TSSI_AVG: u32 = 0x5820;
const P0_TSSI_SLOPE_CAL: u32 = 0x581c;

/// The CCK channel group of a channel (5 GHz channels fall in group 0, as in Linux).
fn tssi_cck_group(channel: u8) -> usize {
    match channel {
        3..=5 => 1,
        6..=8 => 2,
        9..=11 => 3,
        12..=13 => 4,
        14 => 5,
        _ => 0,
    }
}

/// An OFDM or trim channel group: one group, or two whose values are averaged for channels between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    One(usize),
    Between(usize),
}

fn tssi_ofdm_group(channel: u8) -> Group {
    use Group::{Between, One};
    match channel {
        1..=2 => One(0),
        3..=5 => One(1),
        6..=8 => One(2),
        9..=11 => One(3),
        12..=14 => One(4),
        36..=40 => One(5),
        41..=43 => Between(5),
        44..=48 => One(6),
        49..=51 => Between(6),
        52..=56 => One(7),
        57..=59 => Between(7),
        60..=64 => One(8),
        100..=104 => One(9),
        105..=107 => Between(9),
        108..=112 => One(10),
        113..=115 => Between(10),
        116..=120 => One(11),
        121..=123 => Between(11),
        124..=128 => One(12),
        129..=131 => Between(12),
        132..=136 => One(13),
        137..=139 => Between(13),
        140..=144 => One(14),
        149..=153 => One(15),
        154..=156 => Between(15),
        157..=161 => One(16),
        162..=164 => Between(16),
        165..=169 => One(17),
        170..=172 => Between(17),
        173..=177 => One(18),
        _ => One(0),
    }
}

fn tssi_trim_group(channel: u8) -> usize {
    match channel {
        1..=8 => 0,
        9..=14 => 1,
        36..=48 => 2,
        52..=64 => 3,
        100..=112 => 4,
        116..=128 => 5,
        132..=144 => 6,
        149..=177 => 7,
        _ => 0,
    }
}

fn group_value(values: &[i8], group: Group) -> i32 {
    match group {
        Group::One(i) => i32::from(values[i]),
        Group::Between(i) => (i32::from(values[i]) + i32::from(values[i + 1])) / 2,
    }
}

/// The 64 thermal offsets of the TSSI table: 32 for a falling temperature, then 32 for a rising one counted
/// down from the top (`_tssi_set_tmeter_tbl`).
pub fn thermal_offsets(down: &SwingRow, up: &SwingRow) -> [i8; 64] {
    let mut out = [0i8; 64];
    for (j, value) in out.iter_mut().take(32).enumerate() {
        *value = -down[j.min(SWING_STEPS - 1)];
    }
    for (i, j) in (32..64).rev().enumerate() {
        out[j] = up[(i + 1).min(SWING_STEPS - 1)];
    }
    out
}

impl Chip {
    fn tssi_disable(&self) -> Result<(), String> {
        self.phy_write32_mask(P0_TSSI_AVG, 1 << 31, 0)?;
        self.phy_write32_mask(P0_TSSI_TRK, 1 << 28, 0)?;
        self.phy_write32_mask(P0_TSSI_TRK, 1 << 28, 1)?;
        self.phy_write32_mask(P0_TSSI_TRK, 1 << 28, 0)?;
        self.phy_write32_mask(P0_TSSI_MV_AVG, 1 << 14, 1)
    }

    fn tssi_enable(&self) -> Result<(), String> {
        self.rfk(rfk_table::TSSI_TRACK_A)?;
        self.rfk(rfk_table::TSSI_MV_AVG_A)?;
        self.phy_write32_mask(P0_TSSI_MV_AVG, 1 << 14, 0)?;
        self.phy_write32_mask(P0_TSSI_AVG, 1 << 31, 0)?;
        self.phy_write32_mask(P0_TSSI_AVG, 1 << 31, 1)?;
        self.rf_write(0x10055, 0x80, 1)?;
        self.phy_write32_mask(P0_TSSI_TRK, 1 << 28, 0)?;
        self.phy_write32_mask(P0_TSSI_TRK, 0x1800_0000, 0x3)?;
        self.phy_write32_mask(P0_TSSI_TRK, 0xff, 0xc0)?;
        self.phy_write32_mask(P0_TSSI_TRK, 1 << 28, 0)?;
        self.phy_write32_mask(P0_TSSI_TRK, 1 << 28, 1)
    }

    fn tssi_thermal_table(&self, data: &TssiData, chan: Chan) -> Result<(), String> {
        let band = match chan.subband() {
            0 => 0,
            1 => 1,
            3 => 2,
            _ => 3,
        };
        self.phy_write32_mask(P0_TMETER, 1 << 16, 0)?;
        self.phy_write32_mask(P0_TMETER, 1 << 24, 1)?;
        match (data.thermal, &data.thermal_rows) {
            (0xff, _) | (_, None) => {
                self.phy_write32_mask(P0_TMETER, 0xfc00, 32)?;
                self.phy_write32_mask(P0_RFCTM, 0x03f0_0000, 32)?;
                for i in (0..64).step_by(4) {
                    self.phy_write32(P0_TSSI_BASE + i, 0)?;
                }
            }
            (thermal, Some(rows)) => {
                self.phy_write32_mask(P0_TMETER, 0xfc00, u32::from(thermal))?;
                self.phy_write32_mask(P0_RFCTM, 0x03f0_0000, u32::from(thermal))?;
                let offsets = thermal_offsets(&rows.down[band], &rows.up[band]);
                for (i, chunk) in offsets.chunks(4).enumerate() {
                    let word = u32::from_le_bytes([chunk[0] as u8, chunk[1] as u8, chunk[2] as u8, chunk[3] as u8]);
                    self.phy_write32(P0_TSSI_BASE + 4 * i as u32, word)?;
                }
            }
        }
        self.phy_write32_mask(P0_RFCTM, 1 << 26, 1)?;
        self.phy_write32_mask(P0_RFCTM, 1 << 26, 0)
    }

    /// Writes the TSSI power-detector offsets (DE) of the channel's group; returns the CCK and OFDM values.
    fn tssi_efuse_to_de(&self, data: &TssiData, chan: Chan) -> Result<(i32, i32), String> {
        let channel = chan.center();
        let trim = i32::from(data.trim[tssi_trim_group(channel)]);
        let cck = i32::from(data.cck[tssi_cck_group(channel)]) + trim;
        for reg in [0x5858, 0x5860] {
            self.phy_write32_mask(reg, TSSI_DE_MASK, cck as u32)?;
        }
        let ofdm = group_value(&data.mcs, tssi_ofdm_group(channel)) + trim;
        for reg in [0x5838, 0x5840, 0x5848, 0x5850, 0x5828, 0x5830] {
            self.phy_write32_mask(reg, TSSI_DE_MASK, ofdm as u32)?;
        }
        Ok((cck, ofdm))
    }

    /// TSSI set up for `chan` (`rtw8851b_tssi`); returns the CCK and OFDM power-detector offsets written.
    pub fn tssi(&self, data: &TssiData, chan: Chan) -> Result<(i32, i32), String> {
        let band = |two: &'static [crate::rfk_table::Op], five: &'static [crate::rfk_table::Op]| {
            if chan.is_5g {
                five
            } else {
                two
            }
        };
        self.tssi_disable()?;
        self.rfk(rfk_table::TSSI_SYS)?;
        self.rfk(band(rfk_table::TSSI_SYS_A_2G, rfk_table::TSSI_SYS_A_5G))?;
        self.rfk(rfk_table::TSSI_INIT_TXPWR_A)?;
        self.rfk(rfk_table::TSSI_INIT_TXPWR_HE_TB_A)?;
        self.rfk(rfk_table::TSSI_DCK_A)?;
        self.tssi_thermal_table(data, chan)?;
        self.rfk(rfk_table::TSSI_DAC_GAIN_A)?;
        self.rfk(band(rfk_table::TSSI_SLOPE_A_2G, rfk_table::TSSI_SLOPE_A_5G))?;
        self.rfk(band(rfk_table::TSSI_ALIGN_A_2G, rfk_table::TSSI_ALIGN_A_5G))?;
        self.rfk(rfk_table::TSSI_SLOPE_A)?;
        self.tssi_enable()?;
        self.tssi_efuse_to_de(data, chan)
    }
}

// ---- DPK ----

const DPK_KIP_REGS: [u32; 8] = [0x813c, 0x8124, 0xc0ec, 0xc0e8, 0xc0c4, 0xc0d4, 0xc0d8, 0x12a0];
const DPK_RF_REGS: [u32; 4] = [0xde, 0x8f, 0x5, 0x10005];

const KIP_MOD: u32 = 0x8078;
const DPD_CH0A: u32 = 0x81bc;
const KIP_RPT: u32 = 0x81d4;
const RPT_PER: u32 = 0x81fc;
const KIP_RPT1: u32 = 0x80d4;
const RPT_COM: u32 = 0x80fc;
const DPK_CFG2: u32 = 0x80bc;
const DPK_CFG3: u32 = 0x80c0;
const DPK_GL: u32 = 0x81f0;
const DPD_V1: u32 = 0x81a0;
const LDL_NORM: u32 = 0x80a0;
const DPK_IDL: u32 = 0x809c;
const MDPK_SYNC: u32 = 0x8070;
const IDL_MPA: u32 = 0x80dc;
const LOAD_COEF: u32 = 0x81dc;
const TXPWRB: u32 = 0x56cc;
const TXPWRB_H: u32 = 0x580c;
const TPG_MOD: u32 = 0x806c;
const TPG_SEL: u32 = 0x8068;
const DPK_WR: u32 = 0x80f4;
const P0_AGC_CTL: u32 = 0x4730;
/// The power-gain registers per TX AGC set (first back-up slot).
const DPK_KSET_REGS: [u32; 4] = [0x8190, 0x8194, 0x8198, 0x81a4];

const D_KIP_PRESET: u32 = 0x28;
const D_TXAGC: u32 = 0x29;
const D_RXAGC: u32 = 0x2a;
const D_SYNC: u32 = 0x2b;
const D_GAIN_LOSS: u32 = 0x2c;
const D_MDPK_IDL: u32 = 0x2d;
const D_KIP_RESTORE: u32 = 0x31;

/// The result of a DPK run.
#[derive(Debug, Clone, Copy)]
pub struct DpkResult {
    pub failed: bool,
    pub k_set: u32,
    pub path_ok: u32,
}

fn sign12_abs(value: u32) -> u32 {
    (((value << 20) as i32) >> 20).unsigned_abs()
}

impl Chip {
    fn dpk_one_shot(&self, id: u32) -> Result<(), String> {
        self.phy_write32(NCTL_CFG, id << 8 | 0x19)?;
        if self.phy_poll(0xbff8, 0xff, Duration::from_millis(25), |v| v == 0x55).is_err() {
            eprintln!("  warning: DPK step {id:#x} did not finish");
        }
        std::thread::sleep(Duration::from_micros(1));
        let _ = self.phy_poll(RPT_COM, 0xffff, Duration::from_millis(5), |v| v == 0x8000);
        self.phy_write32_mask(NCTL_N1, 0xff, 0)
    }

    fn dpk_kip_rfc(&self, by_kip: bool) -> Result<(), String> {
        self.phy_write32_mask(UPD_CLK, 1 << 1, u32::from(by_kip))
    }

    fn dpk_txpwr_bb_force(&self, force: bool) -> Result<(), String> {
        self.phy_write32_mask(TXPWRB, 1 << 28, u32::from(force))?;
        self.phy_write32_mask(TXPWRB_H, 1 << 15, u32::from(force))
    }

    /// Sets the TX AGC (from the BB when `dbm` is given) and returns the TX AGC set the engine chose.
    fn dpk_set_txagc(&self, dbm: Option<u32>) -> Result<u32, String> {
        if let Some(dbm) = dbm {
            self.phy_write32_mask(TXPWRB, 0x0ff8_0000, dbm.clamp(7, 24) << 2)?;
        }
        self.dpk_one_shot(D_TXAGC)?;
        self.phy_write32_mask(KIP_RPT, 0x3f_0000, 0x10)?;
        Ok(self.phy_read32_mask(RPT_PER, 0xe000_0000)?.wrapping_sub(1))
    }

    /// RX AGC of the loop-back and the sync check; returns whether the sync failed.
    fn dpk_set_rxagc(&self) -> Result<bool, String> {
        self.dpk_kip_rfc(false)?;
        self.phy_write32_mask(KIP_MOD, 0xfffff, self.rf_read(RF_MOD, RF_MASK)?)?;
        self.dpk_kip_rfc(true)?;
        self.dpk_one_shot(D_RXAGC)?;
        self.phy_write32_mask(KIP_RPT1, 0x3f_0000, 0x0)?;
        let corr_val = self.phy_read32_mask(RPT_COM, 0xff00)?;
        self.phy_write32_mask(KIP_RPT1, 0x3f_0000, 0x9)?;
        let dc_i = sign12_abs(self.phy_read32_mask(RPT_COM, 0x0fff_0000)?);
        let dc_q = sign12_abs(self.phy_read32_mask(RPT_COM, 0xfff)?);
        Ok(dc_i > 200 || dc_q > 200 || corr_val < 170)
    }

    fn dpk_dgain(&self) -> Result<u32, String> {
        self.phy_write32_mask(KIP_RPT1, 0x3f_0000, 0x0)?;
        self.phy_read32_mask(RPT_COM, 0x0fff_0000)
    }

    fn dpk_gainloss(&self) -> Result<(u32, u32), String> {
        self.dpk_one_shot(D_GAIN_LOSS)?;
        let k_set = self.dpk_set_txagc(None)?;
        self.phy_write32_mask(DPK_GL, 0x3ffff, 0xf078)?;
        self.phy_write32_mask(DPK_GL, 0xf000_0000, 0x0)?;
        self.phy_write32_mask(KIP_RPT1, 0x3f_0000, 0x6)?;
        self.phy_write32_mask(DPK_CFG2, 1 << 14, 1)?;
        Ok((self.phy_read32_mask(RPT_COM, 0xf0)?, k_set))
    }

    /// Compares the first and last samples of the PA curve: 2 = compressed less than expected, 1 = more.
    fn dpk_pas_read(&self) -> Result<u32, String> {
        self.phy_write32_mask(KIP_RPT1, 0xff_0000, 0x06)?;
        self.phy_write32_mask(DPK_CFG2, 1 << 14, 0)?;
        self.phy_write32_mask(DPK_CFG3, 0xff_0000, 0x08)?;
        self.phy_write32_mask(DPK_CFG3, 0xff00_0000, 0x00)?;
        let i1 = sign12_abs(self.phy_read32_mask(RPT_COM, 0xffff_0000)?);
        let q1 = sign12_abs(self.phy_read32_mask(RPT_COM, 0xffff)?);
        self.phy_write32_mask(DPK_CFG3, 0xff00_0000, 0x1f)?;
        let i2 = sign12_abs(self.phy_read32_mask(RPT_COM, 0xffff_0000)?);
        let q2 = sign12_abs(self.phy_read32_mask(RPT_COM, 0xffff)?);
        let (first, last) = (i1 * i1 + q1 * q1, i2 * i2 + q2 * q2);
        Ok(if first < last {
            2
        } else if first >= last * 8 / 5 {
            1
        } else {
            0
        })
    }

    /// The gain search of DPK (`_dpk_agc`, 2.4 GHz); returns (failed, TX AGC set).
    /// The RX IQ calibration of the DPK loop-back (`_dpk_lbk_rxiqk`, used at 5 GHz).
    fn dpk_lbk_rxiqk(&self) -> Result<(), String> {
        self.phy_write32_mask(DPD_V1, 0x80, 1)?;
        self.phy_write32_mask(0x8074, 1 << 31, 1)?;
        self.dpk_kip_rfc(false)?;
        let rxbb = self.rf_read(RF_MOD, 0x3e0)?;
        let rf11 = self.rf_read(0x11, RF_MASK)?;
        let iqp_sw = self.phy_read32_mask(0x81cc, 0x3000)?;
        self.rf_write(0x11, 0x3, 0x0)?;
        self.rf_write(0x11, 0x70, 0x3)?;
        self.rf_write(0x11, 0x1f000, 0xd)?;
        self.rf_write(RF_MOD, 0x3e0, 0x1f)?;
        self.phy_write32_mask(0x81cc, 0x3f, 0x12)?;
        self.phy_write32_mask(0x81cc, 0x3000, 0x3)?;
        self.dpk_kip_rfc(true)?;
        self.phy_write32(0x802c, 0x0025_0025)?;
        self.dpk_one_shot(0x06)?;
        self.dpk_kip_rfc(false)?;
        self.rf_write(0x11, RF_MASK, rf11)?;
        self.rf_write(RF_MOD, 0x3e0, rxbb)?;
        self.phy_write32_mask(0x81cc, 0x3000, iqp_sw)?;
        self.phy_write32_mask(0x8074, 1 << 31, 0)?;
        self.phy_write32_mask(0x80d0, 0x30_0000, 0)?;
        self.phy_write32_mask(LOAD_COEF, 0x2, 1)?;
        self.dpk_kip_rfc(true)
    }

    fn dpk_agc(&self, init_dbm: u32, mut k_set: u32, is_5g: bool) -> Result<(bool, u32), String> {
        #[derive(Clone, Copy)]
        enum Step {
            SyncDgain,
            GainLossIndex,
            Greater,
            Less,
            SetTxGain,
        }
        let mut step = Step::SyncDgain;
        let mut dbm = init_dbm;
        let mut gl_index = 0;
        let mut agc_count = 0;
        let mut failed = false;
        for _ in 0..200 {
            let mut done = false;
            match step {
                Step::SyncDgain => {
                    failed = self.dpk_set_rxagc()?;
                    if failed {
                        break;
                    }
                    let dgain = self.dpk_dgain()?;
                    if !(0x556..=0x5fc).contains(&dgain) {
                        self.dpk_one_shot(D_SYNC)?;
                        self.dpk_dgain()?;
                    }
                    if agc_count == 0 {
                        if is_5g {
                            self.dpk_lbk_rxiqk()?;
                        } else {
                            // At 2.4 GHz the RX IQ compensation is bypassed for the loop-back.
                            self.phy_write32_mask(DPD_V1, 0x80, 1)?;
                            self.phy_write32(RXIQC, 0x4000_0002)?;
                        }
                    }
                    step = Step::GainLossIndex;
                }
                Step::GainLossIndex => {
                    let (gl, set) = self.dpk_gainloss()?;
                    gl_index = gl;
                    k_set = set;
                    step = if self.dpk_pas_read()? == 2 && gl_index > 0 {
                        Step::Less
                    } else if (gl_index == 0 && self.dpk_pas_read()? == 1) || gl_index >= 7 {
                        Step::Greater
                    } else if gl_index == 0 {
                        Step::Less
                    } else {
                        Step::SetTxGain
                    };
                }
                Step::Greater => {
                    if dbm <= 7 {
                        done = true;
                    } else {
                        dbm = dbm.saturating_sub(3).max(7);
                        k_set = self.dpk_set_txagc(Some(dbm))?;
                    }
                    step = Step::SyncDgain;
                    agc_count += 1;
                }
                Step::Less => {
                    if dbm >= 24 {
                        done = true;
                    } else {
                        dbm = (dbm + 2).min(24);
                        k_set = self.dpk_set_txagc(Some(dbm))?;
                    }
                    step = Step::SyncDgain;
                    agc_count += 1;
                }
                Step::SetTxGain => {
                    self.dpk_kip_rfc(false)?;
                    let rxbb = (self.rf_read(RF_MOD, 0x3e0)? + gl_index).min(0x1f);
                    self.rf_write(RF_MOD, 0x3e0, rxbb)?;
                    self.dpk_kip_rfc(true)?;
                    done = true;
                }
            }
            if done || agc_count >= 6 {
                break;
            }
        }
        Ok((failed, k_set))
    }

    fn dpk_set_mdpd(&self, order: u32) -> Result<(), String> {
        let (op, idl, pn, dman) = match order {
            0 => (0x0, 0x2, 0x3, 0x1),
            1 => (0x1, 0x1, 0x0, 0x0),
            _ => (0x2, 0x0, 0x0, 0x0),
        };
        self.phy_write32_mask(LDL_NORM, 0x3, op)?;
        self.phy_write32_mask(DPK_IDL, 0x600, idl)?;
        self.phy_write32_mask(LDL_NORM, 0x1f00, pn)?;
        self.phy_write32_mask(MDPK_SYNC, 0x7000_0000, dman)
    }

    /// The BB and AFE set for DPK: ADC FIFO in reset, clocks forced (DAC 960 MHz, ADC 1920 MHz), the AFE power
    /// sequence (`_dpk_bb_afe_setting`).
    pub fn dpk_bb_afe_setting(&self) -> Result<(), String> {
        self.phy_write32_mask(ADC_FIFO, 1 << 16, 1)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 20, 0)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 24, 1)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 28, 0)?;
        self.phy_write32(UPD_CLK, 0xd801_dffd)?;
        self.txck_force(Some(7))?;
        self.rxck_force(true)?;
        self.phy_write32_mask(0xc0ec, 0x6000, 0)?;
        self.phy_write32_mask(0xc0e8, 0x40, 1)?;
        self.phy_write32_mask(0x12b8, 1 << 30, 1)?;
        std::thread::sleep(Duration::from_micros(1));
        self.phy_write32_mask(0x030c, 0xff00_0000, 0x1f)?;
        std::thread::sleep(Duration::from_micros(10));
        self.phy_write32_mask(0x030c, 0xff00_0000, 0x13)?;
        std::thread::sleep(Duration::from_micros(2));
        self.phy_write32_mask(0x032c, 0xffff_0000, 0x0001)?;
        std::thread::sleep(Duration::from_micros(2));
        self.phy_write32_mask(0x032c, 0xffff_0000, 0x0041)?;
        std::thread::sleep(Duration::from_micros(10));
        self.phy_write32_mask(ADC_FIFO, 1 << 20, 1)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 28, 1)
    }

    /// The BB and AFE put back after DPK (`_dpk_bb_afe_restore`).
    pub fn dpk_bb_afe_restore(&self) -> Result<(), String> {
        self.phy_write32_mask(0x12b8, 1 << 30, 0)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 16, 1)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 20, 0)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 24, 1)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 28, 0)?;
        self.phy_write32(UPD_CLK, 0)?;
        self.phy_write32_mask(0x12a0, 0xff000, 0)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 16, 0)?;
        self.phy_write32_mask(ADC_FIFO, 1 << 24, 0)
    }

    /// The calibration itself (`_dpk_main`, 20 MHz); returns (failed, TX AGC set, path_ok bits).
    fn dpk_main(&self, is_5g: bool, bw: u32) -> Result<(bool, u32, u32), String> {
        self.dpk_kip_rfc(false)?;
        self.rf_write(RF_RSV1, 0x1, 0)?;
        self.rf_write(0x10005, RF_MASK, 0x03ffd)?;
        // RF set for DPK.
        self.rf_write(RF_MOD, RF_MASK, 0x50521)?;
        self.rf_write(0x10000, 0xf0000, RF_MODE_DPK)?;
        if is_5g {
            self.rf_write(0x8c, 0xe000, 0x3)?;
        } else {
            self.rf_write(0x83, 0x7, 0x0)?;
            self.rf_write(0x83, 0xf0, 0x7)?;
        }
        self.rf_write(0xde, 0x4, 0x1)?;
        self.rf_write(0x1a, 0x7000, bw + 1)?;
        self.rf_write(0x1a, 0xc00, 0)?;
        self.rf_write(0x8f, 0x60, 0)?;
        self.set_rx_dck(RF_MODE_DPK)?;
        // Calibration engine on and preset.
        self.phy_write32(NCTL_RPT, 0x80)?;
        self.phy_write32(KIP_SYSCFG, 0x807f_030a)?;
        self.phy_write32_mask(KIP_MOD, 0xfffff, self.rf_read(RF_MOD, RF_MASK)?)?;
        self.phy_write32_mask(DPD_CH0A, 0x3f00, 0x01)?;
        self.dpk_kip_rfc(true)?;
        self.dpk_one_shot(D_KIP_PRESET)?;
        self.dpk_txpwr_bb_force(true)?;
        let init_dbm = 17;
        let k_set = self.dpk_set_txagc(Some(init_dbm))?;
        // The test pattern of the bandwidth (`_dpk_tpg_sel`).
        let (tpg_mod, tpg_sel) = match bw {
            2 => (0x0, 0xffe0_fa00),
            1 => (0x2, 0xff40_09e0),
            _ => (0x1, 0xf9f0_07d0),
        };
        self.phy_write32_mask(TPG_MOD, 0x6, tpg_mod)?;
        self.phy_write32(TPG_SEL, tpg_sel)?;
        let (failed, mut k_set) = self.dpk_agc(init_dbm, k_set, is_5g)?;
        let mut path_ok = 0;
        if !failed {
            // The predistortion model order, then its coefficients and the gain normalisation.
            let order = if self.phy_read32_mask(IDL_MPA, 0x1)? == 1 {
                2
            } else if self.phy_read32_mask(IDL_MPA, 0x2)? == 1 {
                1
            } else {
                0
            };
            self.dpk_set_mdpd(order)?;
            self.phy_write32_mask(DPK_IDL, 0x100, 0)?;
            std::thread::sleep(Duration::from_millis(1));
            self.dpk_one_shot(D_MDPK_IDL)?;
            if k_set >= 4 {
                eprintln!("  warning: DPK chose TX AGC set {k_set}, using 2");
                k_set = 2;
            }
            self.phy_write32_mask(LOAD_COEF, 1 << 16, 1)?;
            self.phy_write32_mask(LOAD_COEF, 1 << 16, 0)?;
            let order_code = match self.phy_read32_mask(LDL_NORM, 0x3)? {
                0 => 0x6,
                1 => 0x2,
                2 => 0x0,
                _ => 0xff,
            };
            self.phy_write32_mask(DPD_CH0A, 0x0700_0000, order_code)?;
            path_ok = 1 << k_set;
            self.phy_write32_mask(DPD_CH0A, 0xf000_0000, path_ok)?;
            self.phy_write32_mask(DPK_KSET_REGS[k_set as usize], 0x7f, 0x5b)?;
        }
        self.dpk_kip_rfc(false)?;
        self.rf_write(RF_MOD, 0xf0000, RF_MODE_RX)?;
        Ok((failed, k_set, path_ok))
    }

    /// Digital predistortion calibration of path A on the current channel (`rtw8851b_dpk`), with the
    /// registers it changes put back.
    pub fn dpk(&self, tssi_mode: bool, is_5g: bool, bw: u32) -> Result<DpkResult, String> {
        self.wait_rx_mode()?;
        let kip: Vec<u32> = DPK_KIP_REGS.iter().map(|&a| self.phy_read32(a)).collect::<Result<_, _>>()?;
        let rf: Vec<u32> = DPK_RF_REGS.iter().map(|&a| self.rf_read(a, RF_MASK)).collect::<Result<_, _>>()?;
        if tssi_mode {
            self.phy_write32_mask(P0_TSSI_TRK, 1 << 30, 1)?;
        }
        self.phy_write32_mask(P0_TSSI_SLOPE_CAL, 1 << 20, 0)?;
        self.phy_write32_mask(P0_AGC_CTL, 1 << 31, 0)?;
        self.rf_write(0x10005, 0x1, 0)?;
        self.dpk_bb_afe_setting()?;
        let result = self.dpk_main(is_5g, bw);
        let (failed, k_set, path_ok) = result.as_ref().map(|r| *r).unwrap_or((true, 0, 0));
        self.phy_write32_mask(DPD_CH0A, 0xf000_0000, if failed { 0 } else { path_ok })?;
        // Put back.
        self.dpk_one_shot(D_KIP_RESTORE)?;
        self.dpk_kip_rfc(false)?;
        self.dpk_txpwr_bb_force(false)?;
        for (&address, &value) in DPK_KIP_REGS.iter().zip(&kip) {
            self.phy_write32(address, value)?;
        }
        for (&address, &value) in DPK_RF_REGS.iter().zip(&rf) {
            self.rf_write(address, RF_MASK, value)?;
        }
        self.dpk_bb_afe_restore()?;
        self.phy_write32_mask(P0_AGC_CTL, 1 << 31, 1)?;
        self.phy_write32_mask(P0_TSSI_SLOPE_CAL, 1 << 20, 1)?;
        if tssi_mode {
            self.phy_write32_mask(P0_TSSI_TRK, 1 << 30, 0)?;
        }
        self.phy_write32(NCTL_RPT, 0)?;
        self.phy_write32(KIP_SYSCFG, 0x8000_0000)?;
        self.phy_write32_mask(DPK_WR, 1 << 18, 1)?;
        result?;
        Ok(DpkResult { failed, k_set, path_ok })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_groups_follow_the_tables() {
        let groups = |ch| (tssi_cck_group(ch), tssi_ofdm_group(ch), tssi_trim_group(ch));
        assert_eq!(groups(1), (0, Group::One(0), 0));
        assert_eq!(groups(6), (2, Group::One(2), 0));
        assert_eq!(groups(11), (3, Group::One(3), 1));
        assert_eq!(groups(14), (5, Group::One(4), 1));
        assert_eq!(groups(44), (0, Group::One(6), 2));
        assert_eq!(groups(42), (0, Group::Between(5), 2));
        assert_eq!(groups(149), (0, Group::One(15), 7));
        assert_eq!(group_value(&[2, 6, 0], Group::Between(0)), 4);
        assert_eq!(group_value(&[-3, -6, 0], Group::Between(0)), -4);
    }

    #[test]
    fn thermal_offsets_mirror_the_rows() {
        let mut down = [0i8; SWING_STEPS];
        let mut up = [0i8; SWING_STEPS];
        for i in 0..SWING_STEPS {
            down[i] = i as i8;
            up[i] = (i as i8) * 2;
        }
        let t = thermal_offsets(&down, &up);
        assert_eq!(t[0], 0);
        assert_eq!(t[1], -1);
        assert_eq!(t[29], -29);
        assert_eq!(t[31], -29);
        assert_eq!(t[63], 2);
        assert_eq!(t[62], 4);
        assert_eq!(t[32], 58);
    }

    #[test]
    fn twelve_bit_values_are_signed() {
        assert_eq!(sign12_abs(0xfff), 1);
        assert_eq!(sign12_abs(0x7ff), 0x7ff);
        assert_eq!(sign12_abs(0x800), 0x800);
    }
}
