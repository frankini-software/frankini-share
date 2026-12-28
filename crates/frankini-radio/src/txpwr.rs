// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Transmit power: the by-rate powers, the regulatory limits and the TX shape of the firmware file's power
//! elements, written to the MAC's power tables for a channel.
//!
//! The element formats, the table selection and the register layout follow Realtek's rtw89 driver for Linux
//! (fw.c, phy.c, rtw8851b.c; Copyright (c) Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under
//! BSD-3-Clause).
//!
//! The elements hold powers in quarter dB (the RF unit); the MAC tables take half dB. Every power element comes
//! in variants per board type (RFE): the board's own is taken, else the default (type 0). The limits are per
//! regulation (ETSI, FCC, ...), and the regulatory element maps a country to the regulation of each band. One
//! TX path, 20 MHz only: the tables for the other widths and the second path stay zero, as Linux leaves them.

use std::collections::HashMap;

use crate::fwelem::{self, Element};
use crate::phy::{Bandwidth, Chan};
use crate::wifi::Chip;

const ID_BYRATE: u32 = 9;
const ID_LMT_2G: u32 = 10;
const ID_LMT_5G: u32 = 11;
const ID_LMT_RU_2G: u32 = 13;
const ID_LMT_RU_5G: u32 = 14;
const ID_TX_SHAPE: u32 = 16;
const ID_REGD: u32 = 20;

const DEFAULT_RFE: u8 = 0;

/// Rate sections.
const RS_CCK: u8 = 0;
const RS_OFDM: u8 = 1;
const RS_MCS: u8 = 2;
const RS_HEDCM: u8 = 3;
const RS_OFFSET: u8 = 4;

/// The world-wide regulation, the fallback of a limit missing for a country's own.
const REGD_WW: u8 = 0;
const REGD_NUM: u8 = 19;
const BW_20: u8 = 0;
const BW_40: u8 = 1;
const BW_80: u8 = 2;
const RU_26: u8 = 0;
const RU_52: u8 = 1;
const RU_106: u8 = 2;

const PWR_RATE_CTRL: u32 = 0xd200;
const PWR_REF: u32 = 0x0fff_fc00;
const PWR_RATE_OFST_CTRL: u32 = 0xd204;
const PWR_BY_RATE: u32 = 0xd2c0;
const PWR_LMT: u32 = 0xd2ec;
const PWR_RU_LMT: u32 = 0xd33c;
/// The reference power words of path A: OFDM at +4, CCK at +8.
const DPD_REF_A: u32 = 0x5800;
const DPD_REF_MASK: u32 = 0x07ff_ffff;
const TXFIR0: u32 = 0x2300;
const DCFO_OPT: u32 = 0x4494;
const TXSHAPE_TRIANGULAR: u32 = 0x0300_0000;

/// The largest power the MAC tables take, in half dB.
const MAC_MAX: i8 = 63;

/// The by-rate powers of one band at 20 MHz, one spatial stream, in quarter dB.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct ByRate {
    pub cck: [i8; 4],
    pub ofdm: [i8; 8],
    pub mcs: [i8; 12],
    pub hedcm: [i8; 4],
    /// HE, VHT, HT, OFDM, CCK.
    pub offset: [i8; 5],
}

/// A limit's place in the file: band, bandwidth, TX paths, rate section, beamforming, regulation, channel index.
type LimitKey = (u8, u8, u8, u8, u8, u8, u8);
/// An RU limit's place in the file: band, RU size, TX paths, regulation, channel index.
type RuLimitKey = (u8, u8, u8, u8, u8);

/// The power tables of the firmware file for one board and one country.
#[derive(Debug, Clone)]
pub struct TxPower {
    /// By band: 0 2.4 GHz, 1 5 GHz.
    byrate: [ByRate; 2],
    /// Each limit, in quarter dB.
    limits: HashMap<LimitKey, i8>,
    /// Each RU limit, in quarter dB.
    ru_limits: HashMap<RuLimitKey, i8>,
    /// (band, rate section, regulation) to the TX shape index.
    shapes: HashMap<(u8, u8, u8), u8>,
    /// The regulation of each band for the country.
    pub regulation: [u8; 2],
    pub country: [u8; 2],
}

/// What was written for a channel, in dBm.
#[derive(Debug, Clone, Copy)]
pub struct Applied {
    pub ofdm_6m: f32,
    pub ofdm_54m: f32,
    pub mcs0: f32,
    pub cck_1m: Option<f32>,
    pub limit_ofdm: f32,
    pub limit_mcs: f32,
    pub limit_cck: Option<f32>,
    pub shape_ofdm: u8,
}

/// The elements of `id` for this board: the board's own (the last one) if any, else the default ones.
fn for_board<'a>(elements: &[Element<'a>], id: u32, rfe: u8) -> Option<Element<'a>> {
    let mut candidates = elements.iter().filter(|e| e.id == id && e.aid == 0);
    let own = candidates.clone().rfind(|e| e.private_and_body.get(2) == Some(&rfe));
    own.or_else(|| candidates.rfind(|e| e.private_and_body.get(2) == Some(&DEFAULT_RFE))).copied()
}

/// The entries of a power element: its entry size and count are in the private bytes.
fn entries<'a>(element: &Element<'a>) -> impl Iterator<Item = &'a [u8]> {
    let size = usize::from(element.private_and_body.get(3).copied().unwrap_or(0)).max(1);
    let count = element.private_and_body.get(4..8).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let body: &'a [u8] = element.body;
    body.chunks_exact(size).take(count)
}

/// The quarter-dB power of the RF tables in the MAC's half dB (rounded down, as the hardware's shift does).
fn rf_to_mac(rf: i8) -> i8 {
    rf >> 1
}

/// The index of a channel in the limit tables.
fn channel_index(channel: u8) -> u8 {
    match channel {
        1..=14 => channel - 1,
        36..=64 => (channel - 36) / 2,
        100..=144 => (channel - 100) / 2 + 15,
        149..=177 => (channel - 149) / 2 + 38,
        _ => 0,
    }
}

impl TxPower {
    /// Reads the power elements of `file` for a board of type `rfe` used in `country` (two letters).
    pub fn from_firmware(file: &[u8], rfe: u8, country: [u8; 2]) -> Result<TxPower, String> {
        let elements = fwelem::elements(file)?;
        let mut power = TxPower {
            byrate: [ByRate::default(); 2],
            limits: HashMap::new(),
            ru_limits: HashMap::new(),
            shapes: HashMap::new(),
            regulation: [REGD_WW; 2],
            country,
        };
        let byrate = for_board(&elements, ID_BYRATE, rfe).ok_or("the firmware file has no by-rate power table")?;
        for e in entries(&byrate) {
            // band, streams, rate section, first index, count, 4 values; bandwidth and OFDMA when present.
            let [band, nss, rs, shift, len] = [e[0], e[1], e[2], e[3], e[4]];
            let (bw, ofdma) = (e.get(9).copied().unwrap_or(0), e.get(10).copied().unwrap_or(0));
            if band > 1 || nss != 0 || bw != BW_20 || ofdma != 0 {
                continue;
            }
            let table = &mut power.byrate[usize::from(band)];
            let row: &mut [i8] = match rs {
                RS_CCK => &mut table.cck,
                RS_OFDM => &mut table.ofdm,
                RS_MCS => &mut table.mcs,
                RS_HEDCM => &mut table.hedcm,
                RS_OFFSET => &mut table.offset,
                _ => continue,
            };
            for i in 0..usize::from(len) {
                if let Some(slot) = row.get_mut(usize::from(shift) + i) {
                    *slot = e[5 + i] as i8;
                }
            }
        }
        for (band, id) in [(0u8, ID_LMT_2G), (1, ID_LMT_5G)] {
            let element = for_board(&elements, id, rfe).ok_or("the firmware file has no power limit table")?;
            for e in entries(&element) {
                // bandwidth, TX paths, rate section, beamforming, regulation, channel index, value
                power.limits.insert((band, e[0], e[1], e[2], e[3], e[4], e[5]), e[6] as i8);
            }
        }
        for (band, id) in [(0u8, ID_LMT_RU_2G), (1, ID_LMT_RU_5G)] {
            if let Some(element) = for_board(&elements, id, rfe) {
                for e in entries(&element) {
                    // RU size, TX paths, regulation, channel index, value
                    power.ru_limits.insert((band, e[0], e[1], e[2], e[3]), e[4] as i8);
                }
            }
        }
        if let Some(element) = for_board(&elements, ID_TX_SHAPE, rfe) {
            for e in entries(&element) {
                // band, rate section, regulation, shape (and a 6 GHz power class, not used here)
                power.shapes.insert((e[0], e[1], e[2]), e[3]);
            }
        }
        let regd = elements.iter().rfind(|e| e.id == ID_REGD).ok_or("the firmware file has no regulatory table")?;
        let known = entries(regd).find(|e| e[0..2] == country).ok_or_else(|| {
            format!("the regulatory table does not know the country {}", String::from_utf8_lossy(&country))
        })?;
        for band in 0..2 {
            power.regulation[band] = if known[2 + band] < REGD_NUM { known[2 + band] } else { REGD_WW };
        }
        Ok(power)
    }

    pub fn byrate(&self, chan: Chan) -> ByRate {
        self.byrate[usize::from(chan.is_5g)]
    }

    /// The limit of a rate section at a bandwidth for one TX path, in half dB: the country's regulation, or the
    /// world-wide one when it has none.
    fn limit(&self, chan: Chan, channel: u8, bw: u8, rs: u8, bf: u8) -> i8 {
        let band = u8::from(chan.is_5g);
        let regd = self.regulation[usize::from(band)];
        let index = channel_index(channel);
        let get = |regd: u8| self.limits.get(&(band, bw, 0, rs, bf, regd, index)).copied().unwrap_or(0);
        let rf = match get(regd) {
            0 => get(REGD_WW),
            v => v,
        };
        rf_to_mac(rf).min(MAC_MAX)
    }

    fn ru_limit(&self, chan: Chan, channel: u8, ru: u8) -> i8 {
        let band = u8::from(chan.is_5g);
        let regd = self.regulation[usize::from(band)];
        let index = channel_index(channel);
        let get = |regd: u8| self.ru_limits.get(&(band, ru, 0, regd, index)).copied().unwrap_or(0);
        let rf = match get(regd) {
            0 => get(REGD_WW),
            v => v,
        };
        rf_to_mac(rf).min(MAC_MAX)
    }

    fn shape(&self, chan: Chan, rs: u8) -> u8 {
        let band = u8::from(chan.is_5g);
        self.shapes.get(&(band, rs, self.regulation[usize::from(band)])).copied().unwrap_or(0)
    }

    /// The 28 by-rate bytes of the MAC table, in half dB: CCK (always the 2.4 GHz values), OFDM, MCS 0-11, HE DCM.
    pub fn byrate_page(&self, chan: Chan) -> [i8; 28] {
        let own = self.byrate(chan);
        let cck = self.byrate[0].cck;
        let mut page = [0i8; 28];
        let all = cck.iter().chain(&own.ofdm).chain(&own.mcs).chain(&own.hedcm);
        for (slot, rf) in page.iter_mut().zip(all) {
            *slot = rf_to_mac(*rf);
        }
        page
    }

    /// The offsets word: HE, VHT, HT, OFDM and CCK in 4-bit fields, half dB.
    pub fn offset_word(&self, chan: Chan) -> u32 {
        let own = self.byrate(chan);
        own.offset.iter().enumerate().fold(0, |word, (i, rf)| word | ((rf_to_mac(*rf) as u8 as u32) & 0xf) << (4 * i))
    }

    /// The 40 bytes of the limit table at 20 MHz for one TX path: CCK 20 and 40 MHz, OFDM, MCS of the 20 MHz
    /// sub-channel (each without and with beamforming); the wider sections stay 0.
    pub fn limit_page(&self, chan: Chan) -> [i8; 40] {
        // Sections, two bytes each (without and with beamforming): CCK 20 and 40 MHz (0, 2), OFDM (4), MCS of the
        // eight 20 MHz sub-channels (6-20), of the four 40 MHz ones (22-28), of the two 80 MHz ones (30, 32), 160 MHz
        // (34), and the 40 MHz pair around the centre of an 80 MHz channel (36), as `rtw89_phy_fill_txpwr_limit_*`.
        let mut page = [0i8; 40];
        let (ch, primary) = (chan.center(), chan.channel);
        for bf in 0..2u8 {
            let i = usize::from(bf);
            let mut put = |at: usize, channel: u8, bw: u8, rs: u8| page[at + i] = self.limit(chan, channel, bw, rs, bf);
            match chan.bw {
                Bandwidth::Mhz20 => {
                    put(0, ch, BW_20, RS_CCK);
                    put(2, ch, BW_40, RS_CCK);
                    put(4, ch, BW_20, RS_OFDM);
                    put(6, ch, BW_20, RS_MCS);
                }
                Bandwidth::Mhz40 => {
                    put(0, ch - 2, BW_20, RS_CCK);
                    put(2, ch, BW_40, RS_CCK);
                    put(4, primary, BW_20, RS_OFDM);
                    put(6, ch - 2, BW_20, RS_MCS);
                    put(8, ch + 2, BW_20, RS_MCS);
                    put(22, ch, BW_40, RS_MCS);
                }
                Bandwidth::Mhz80 => {
                    put(4, primary, BW_20, RS_OFDM);
                    for (k, offset) in [-6i16, -2, 2, 6].into_iter().enumerate() {
                        put(6 + 2 * k, (i16::from(ch) + offset) as u8, BW_20, RS_MCS);
                    }
                    put(22, ch - 4, BW_40, RS_MCS);
                    put(24, ch + 4, BW_40, RS_MCS);
                    put(30, ch, BW_80, RS_MCS);
                    let low = self.limit(chan, ch - 4, BW_40, RS_MCS, bf);
                    let high = self.limit(chan, ch + 4, BW_40, RS_MCS, bf);
                    page[36 + i] = low.min(high);
                }
            }
        }
        page
    }

    /// The 24 bytes of the RU limit table at 20 MHz for one TX path: RU 26, 52 and 106, first section of each.
    pub fn ru_limit_page(&self, chan: Chan) -> [i8; 24] {
        // RU 26, 52 and 106 at 0, 8 and 16, one byte per 20 MHz sub-channel (`rtw89_phy_fill_txpwr_limit_ru_*`).
        let mut page = [0i8; 24];
        let ch = i16::from(chan.center());
        let offsets: &[i16] = match chan.bw {
            Bandwidth::Mhz20 => &[0],
            Bandwidth::Mhz40 => &[-2, 2],
            Bandwidth::Mhz80 => &[-6, -2, 2, 6],
        };
        for (k, offset) in offsets.iter().enumerate() {
            let channel = (ch + offset) as u8;
            page[k] = self.ru_limit(chan, channel, RU_26);
            page[8 + k] = self.ru_limit(chan, channel, RU_52);
            page[16 + k] = self.ru_limit(chan, channel, RU_106);
        }
        page
    }
}

/// Four signed bytes as the little-endian word the MAC tables take.
fn word(bytes: &[i8]) -> u32 {
    u32::from_le_bytes([bytes[0] as u8, bytes[1] as u8, bytes[2] as u8, bytes[3] as u8])
}

/// The reference word of `rtw8851b_bb_cal_txpwr_ref` for a reference power `reference` (quarter dB above 0 dBm):
/// the TSSI code of 16 dBm moved by the reference, the RF/BB power code, the reference itself.
fn reference_word(reference: i16) -> u32 {
    const TSSI_16DBM: i16 = 0x12c;
    const BASE_0DB: i16 = 0x27;
    let power = (reference << 1) + (BASE_0DB << 3);
    let bb = (power & 0x7) as u32;
    let rf = ((power >> 3) & 0x3f).clamp(15, 63) as u32;
    let tssi = (TSSI_16DBM + (reference << 1) - (16 << 3)) as u32 & 0x1ff;
    tssi << 18 | (rf << 3 | bb) << 9 | (reference as u32 & 0x1ff)
}

/// The DFIR filter of the 2.4 GHz CCK shape: flat (0), sharp, or sharp for channel 14.
const DFIR_FLAT: [u32; 8] =
    [0x023D23FF, 0x0029B354, 0x000FC1C8, 0x00FDB053, 0x00F86F9A, 0x06FAEF92, 0x00FE5FCC, 0x00FFDFF5];
const DFIR_SHARP: [u32; 8] =
    [0x023D83FF, 0x002C636A, 0x0013F204, 0x00008090, 0x00F87FB0, 0x06F99F83, 0x00FDBFBA, 0x00003FF5];
const DFIR_SHARP_14: [u32; 8] =
    [0x023B13FF, 0x001C42DE, 0x00FDB0AD, 0x00F60F6E, 0x00FD8F92, 0x0602D011, 0x0001C02C, 0x00FFF00A];

impl Chip {
    /// The reference powers of OFDM and CCK (0 dBm, as Linux sets them once at start).
    pub fn set_txpwr_ref(&self) -> Result<(), String> {
        self.write32_mask(PWR_RATE_CTRL, PWR_REF, 0)?;
        let value = reference_word(0);
        self.phy_write32_mask(DPD_REF_A + 4, DPD_REF_MASK, value)?;
        self.phy_write32_mask(DPD_REF_A + 8, DPD_REF_MASK, value)
    }

    /// The by-rate powers, offsets, TX shape and limits of `power` for `chan`.
    pub fn set_txpwr(&self, power: &TxPower, chan: Chan) -> Result<Applied, String> {
        let byrate = power.byrate_page(chan);
        for (i, four) in byrate.as_chunks::<4>().0.iter().enumerate() {
            self.write32(PWR_BY_RATE + 4 * i as u32, word(four))?;
        }
        self.write32_mask(PWR_RATE_OFST_CTRL, 0x000f_ffff, power.offset_word(chan))?;
        let shape_cck = power.shape(chan, RS_CCK);
        let shape_ofdm = power.shape(chan, RS_OFDM);
        if !chan.is_5g {
            let dfir = match (chan.channel, shape_cck) {
                (14, _) => &DFIR_SHARP_14,
                (_, 0) => &DFIR_FLAT,
                _ => &DFIR_SHARP,
            };
            for (i, value) in dfir.iter().enumerate() {
                self.phy_write32_mask(TXFIR0 + 4 * i as u32, 0xffff_ffff, *value)?;
            }
        }
        self.phy_write32_mask(DCFO_OPT, TXSHAPE_TRIANGULAR, u32::from(shape_ofdm))?;
        let limits = power.limit_page(chan);
        for (i, four) in limits.as_chunks::<4>().0.iter().enumerate() {
            self.write32(PWR_LMT + 4 * i as u32, word(four))?;
        }
        let ru = power.ru_limit_page(chan);
        for (i, four) in ru.as_chunks::<4>().0.iter().enumerate() {
            self.write32(PWR_RU_LMT + 4 * i as u32, word(four))?;
        }
        let dbm = |half: i8| f32::from(half) / 2.0;
        Ok(Applied {
            ofdm_6m: dbm(byrate[4]),
            ofdm_54m: dbm(byrate[11]),
            mcs0: dbm(byrate[12]),
            cck_1m: (!chan.is_5g).then(|| dbm(byrate[0])),
            limit_ofdm: dbm(limits[4]),
            limit_mcs: dbm(limits[6]),
            limit_cck: (!chan.is_5g).then(|| dbm(limits[0])),
            shape_ofdm,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRMWARE: &str = "../../third_party/realtek-firmware/rtw89/rtw8851b_fw-1.bin";

    #[test]
    fn the_reference_word_matches_the_linux_arithmetic() {
        // 0 dBm: TSSI code 0x12c - 128 = 172, RF code 39 (0x27), BB code 0.
        assert_eq!(reference_word(0), 172 << 18 | (39 << 3) << 9);
    }

    #[test]
    fn wide_channels_fill_their_sections() {
        let Ok(file) = std::fs::read(FIRMWARE) else { return };
        let power = TxPower::from_firmware(&file, 4, *b"IT").unwrap();
        let p80 = power.limit_page(Chan::with_width(44, Bandwidth::Mhz80).unwrap());
        // OFDM of the primary, the four 20 MHz MCS sections, two 40 MHz ones and the 80 MHz one are set.
        for at in [4, 6, 8, 10, 12, 22, 24, 30, 36] {
            assert!(p80[at] > 0, "byte {at}: {}", p80[at]);
        }
        assert_eq!(p80[4], power.limit_page(Chan::new(44).unwrap())[4]);
        let p40 = power.limit_page(Chan::with_width(44, Bandwidth::Mhz40).unwrap());
        assert!(p40[6] > 0 && p40[8] > 0 && p40[22] > 0 && p40[30] == 0);
    }

    #[test]
    fn channels_index_the_limit_tables() {
        let index = channel_index;
        assert_eq!(
            (index(1), index(13), index(36), index(64), index(100), index(149), index(165)),
            (0, 12, 0, 14, 15, 38, 46)
        );
    }

    #[test]
    fn italy_follows_etsi_and_the_tables_give_real_powers() {
        let Ok(file) = std::fs::read(FIRMWARE) else { return };
        let power = TxPower::from_firmware(&file, 4, *b"IT").unwrap();
        assert_eq!(power.regulation, [1, 1]);
        for channel in [1, 6, 11, 36, 44, 149] {
            let chan = Chan::new(channel).unwrap();
            let limits = power.limit_page(chan);
            // OFDM and HT limits are set (between 0 and 31.5 dBm) on every channel used here.
            assert!((1..=MAC_MAX).contains(&limits[4]), "channel {channel}: OFDM limit {}", limits[4]);
            assert!((1..=MAC_MAX).contains(&limits[6]), "channel {channel}: MCS limit {}", limits[6]);
            let byrate = power.byrate_page(chan);
            assert!(byrate[4] > 0, "channel {channel}: OFDM 6M by-rate {}", byrate[4]);
        }
        let us = TxPower::from_firmware(&file, 4, *b"US").unwrap();
        assert_eq!(us.regulation, [2, 2]);
    }
}
