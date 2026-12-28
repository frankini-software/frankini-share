// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The efuse of the RTL8822B: the physical map read byte by byte, the logical map rebuilt from its blocks, and
//! what the driver takes from it (the USB stick's MAC address, the board type, the crystal, the TX power
//! indexes); and the hardware feature report the firmware leaves after its download.
//!
//! The formats follow Realtek's rtw88 driver for Linux (efuse.c, efuse.h, rtw8822b.h `struct rtw8822b_efuse`,
//! main.h `struct rtw_txpwr_idx`, main.c `rtw_chip_efuse_info_setup`, `rtw_dump_hw_feature`; Copyright (c)
//! 2018-2019 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use super::reg::*;
use super::Chip;

pub const PHYSICAL_SIZE: usize = 1024;
pub const PROTECT_SIZE: usize = 96;
pub const LOGICAL_SIZE: usize = 768;

const USB_MODE: usize = 0x06;
const TXPWR_IDX: usize = 0x10;
const TXPWR_IDX_SIZE: usize = 42;
const CHANNEL_PLAN: usize = 0xb8;
const XTAL_K: usize = 0xb9;
const THERMAL_METER: usize = 0xba;
const PA_TYPE: usize = 0xbc;
const LNA_TYPE_2G: usize = 0xbd;
const LNA_TYPE_5G: usize = 0xbf;
const RF_BOARD_OPTION: usize = 0xc1;
const RF_BT_SETTING: usize = 0xc3;
const RFE_OPTION: usize = 0xca;
const COUNTRY_CODE: usize = 0xcb;
const USB_MAC_ADDR: usize = 0x107;

/// A signed 4-bit field.
fn nibble(value: u8) -> i8 {
    ((value << 4) as i8) >> 4
}

/// The TX power indexes of one RF path at 2.4 GHz: bases per channel group, and differences.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Power2g {
    pub cck_base: [u8; 6],
    pub bw40_base: [u8; 5],
    /// One stream: OFDM against HT40, HT20 against HT40.
    pub ht_1s_ofdm: i8,
    pub ht_1s_bw20: i8,
}

/// The TX power indexes of one RF path at 5 GHz.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Power5g {
    pub bw40_base: [u8; 14],
    pub ht_1s_ofdm: i8,
    pub ht_1s_bw20: i8,
    pub vht_1s_bw80: i8,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PathPower {
    pub g2: Power2g,
    pub g5: Power5g,
}

impl PathPower {
    fn parse(b: &[u8]) -> PathPower {
        let mut g2 = Power2g::default();
        g2.cck_base.copy_from_slice(&b[0..6]);
        g2.bw40_base.copy_from_slice(&b[6..11]);
        g2.ht_1s_ofdm = nibble(b[11]);
        g2.ht_1s_bw20 = nibble(b[11] >> 4);
        let mut g5 = Power5g::default();
        g5.bw40_base.copy_from_slice(&b[18..32]);
        g5.ht_1s_ofdm = nibble(b[32]);
        g5.ht_1s_bw20 = nibble(b[32] >> 4);
        g5.vht_1s_bw80 = nibble(b[38] >> 4);
        PathPower { g2, g5 }
    }
}

/// What the driver takes from the logical map, with rtw88's defaults for unprogrammed (0xff) fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Efuse {
    pub mac: [u8; 6],
    /// The board type: 2, 3 or 5 for the boards rtw88 supports.
    pub rfe_option: u8,
    pub crystal_cap: u8,
    pub thermal_meter: u8,
    pub pa_type: u8,
    pub lna_type_2g: u8,
    pub lna_type_5g: u8,
    pub rf_board_option: u8,
    pub channel_plan: u8,
    pub country_code: [u8; 2],
    /// The efuse allows switching the bus to USB 3 (rtw88 switches when it does; this driver does not).
    pub usb_mode_switch: bool,
    /// The board has Bluetooth coexistence (`(rf_board_option & 0xe0) == 0x20`).
    pub btcoex: bool,
    pub share_ant: bool,
    pub power: [PathPower; 2],
}

impl Efuse {
    /// Reads the fields from a logical map.
    pub fn from_logical(map: &[u8]) -> Result<Efuse, String> {
        if map.len() < LOGICAL_SIZE {
            return Err(format!("the logical efuse map has {} bytes instead of {LOGICAL_SIZE}", map.len()));
        }
        let or = |value: u8, default: u8| if value == 0xff { default } else { value };
        let mac: [u8; 6] = map[USB_MAC_ADDR..USB_MAC_ADDR + 6].try_into().unwrap();
        let rf_board_option = or(map[RF_BOARD_OPTION], 0);
        let power = [
            PathPower::parse(&map[TXPWR_IDX..TXPWR_IDX + TXPWR_IDX_SIZE]),
            PathPower::parse(&map[TXPWR_IDX + TXPWR_IDX_SIZE..TXPWR_IDX + 2 * TXPWR_IDX_SIZE]),
        ];
        Ok(Efuse {
            mac,
            rfe_option: map[RFE_OPTION],
            crystal_cap: or(map[XTAL_K], 0),
            thermal_meter: map[THERMAL_METER],
            pa_type: or(map[PA_TYPE], 0),
            lna_type_2g: or(map[LNA_TYPE_2G], 0),
            lna_type_5g: or(map[LNA_TYPE_5G], 0),
            rf_board_option,
            channel_plan: or(map[CHANNEL_PLAN], 0x7f),
            country_code: [map[COUNTRY_CODE], map[COUNTRY_CODE + 1]],
            usb_mode_switch: map[USB_MODE] & 0x80 != 0,
            btcoex: rf_board_option & 0xe0 == 0x20,
            share_ant: map[RF_BT_SETTING] & 1 != 0 && map[RF_BT_SETTING] != 0xff,
            power,
        })
    }

    /// Whether the MAC address is a usable unicast one.
    pub fn mac_is_valid(&self) -> bool {
        self.mac[0] & 1 == 0 && self.mac != [0; 6]
    }
}

/// Rebuilds the logical map from the physical one (rtw88's `rtw_dump_logical_efuse_map`). Unwritten bytes stay
/// 0xff.
pub fn logical_map(physical: &[u8]) -> Result<Vec<u8>, String> {
    let end = physical.len().min(PHYSICAL_SIZE);
    logical_map_from(end, |i| physical.get(i).copied().ok_or_else(|| "the efuse map is short".to_string()))
}

/// As [`logical_map`], reading the physical bytes from `byte` in order and only as far as the blocks go: the
/// bytes after the end mark are never read. `size` is the physical size.
pub fn logical_map_from(size: usize, mut byte: impl FnMut(usize) -> Result<u8, String>) -> Result<Vec<u8>, String> {
    let mut map = vec![0xffu8; LOGICAL_SIZE];
    let end = size - PROTECT_SIZE;
    let mut i = 0;
    while i + 1 < end {
        let (hdr1, hdr2) = (byte(i)?, byte(i + 1)?);
        if hdr1 == 0xff || (hdr1 & 0x1f == 0x0f && hdr2 == 0xff) {
            break;
        }
        let (block, word_en) = if hdr1 & 0x1f == 0x0f {
            i += 2;
            (((hdr2 & 0xf0) >> 1) | ((hdr1 >> 5) & 0x07), hdr2 & 0x0f)
        } else {
            i += 1;
            ((hdr1 & 0xf0) >> 4, hdr1 & 0x0f)
        };
        for word in 0..4 {
            if word_en & (1 << word) != 0 {
                continue;
            }
            let at = (usize::from(block) << 3) + (word << 1);
            if i + 1 >= end || at + 1 >= LOGICAL_SIZE {
                return Err("the efuse map runs past its end".into());
            }
            map[at] = byte(i)?;
            map[at + 1] = byte(i + 1)?;
            i += 2;
        }
    }
    Ok(map)
}

/// The hardware feature report (13 bytes after the C2H id at REG_C2HEVT), as rtw88's `rtw_dump_hw_feature`
/// reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwFeature {
    pub bandwidth: u8,
    pub nss: u8,
    pub antennas: u8,
    pub protocol: u8,
}

impl HwFeature {
    pub fn parse(report: &[u8; 13]) -> HwFeature {
        let w1 = u32::from_le_bytes([report[4], report[5], report[6], report[7]]);
        HwFeature {
            bandwidth: ((w1 >> 16) & 0x7) as u8,
            nss: ((w1 >> 19) & 0x3) as u8,
            antennas: ((w1 >> 21) & 0x7) as u8,
            protocol: ((w1 >> 26) & 0x3) as u8,
        }
    }
}

/// The C2H id the firmware gives the feature report, and the one the driver writes to ask for it.
pub const C2H_HW_FEATURE_REPORT: u8 = 0x19;
pub const C2H_HW_FEATURE_DUMP: u8 = 0xfd;

impl Chip {
    /// Reads one byte of the physical efuse at `address`; `control` is the control register as last read.
    fn efuse_byte(&self, control: &mut u32, address: u32) -> Result<u8, String> {
        *control &= !(BIT_MASK_EF_DATA | (BIT_MASK_EF_ADDR << BIT_SHIFT_EF_ADDR));
        *control |= (address & BIT_MASK_EF_ADDR) << BIT_SHIFT_EF_ADDR;
        self.write32(REG_EFUSE_CTRL, *control & !BIT_EF_FLAG)?;
        for _ in 0..1000 {
            *control = self.read32(REG_EFUSE_CTRL)?;
            if *control & BIT_EF_FLAG != 0 {
                return Ok((*control & BIT_MASK_EF_DATA) as u8);
            }
        }
        Err(format!("the efuse byte {address:#x} was never read"))
    }

    /// The efuse fields: the physical map read byte by byte as rtw88's `rtw_dump_physical_efuse_map` reads it (Wi-Fi
    /// bank, 2.5 V LDO off), but only as far as its blocks go (each byte costs several USB requests, and the rest of
    /// the map is unwritten).
    pub fn efuse(&self) -> Result<Efuse, String> {
        self.write32_mask(REG_LDO_EFUSE_CTRL, BIT_MASK_EFUSE_BANK_SEL, 0)?;
        self.clear8(REG_LDO_EFUSE_CTRL + 3, BIT_LDO25_EN)?;
        let mut control = self.read32(REG_EFUSE_CTRL)?;
        let mut read: Vec<u8> = Vec::new();
        let map = logical_map_from(PHYSICAL_SIZE, |i| {
            while read.len() <= i {
                let next = read.len() as u32;
                read.push(self.efuse_byte(&mut control, next)?);
            }
            Ok(read[i])
        })?;
        Efuse::from_logical(&map)
    }

    /// The hardware feature report, once the firmware runs after [`C2H_HW_FEATURE_DUMP`] was written.
    pub fn hw_feature(&self) -> Result<HwFeature, String> {
        let id = self.read8(REG_C2HEVT)?;
        if id != C2H_HW_FEATURE_REPORT {
            return Err(format!("no hardware feature report (C2H id {id:#04x})"));
        }
        let mut report = [0u8; 13];
        for (i, b) in report.iter_mut().enumerate() {
            *b = self.read8(REG_C2HEVT + 2 + i as u32)?;
        }
        self.write8(REG_C2HEVT, 0)?;
        Ok(HwFeature::parse(&report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_land_in_the_logical_map() {
        let mut physical = vec![0xffu8; PHYSICAL_SIZE];
        // A 1-byte header: block 1, words 0 and 2 written (word_en 1010b): logical 0x08-0x09 and 0x0c-0x0d.
        physical[0] = 0x1a;
        physical[1..5].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        // A 2-byte header for block 0x20 (logical 0x100): hdr1 low five bits 0x0f, block bits 2-0 in hdr1 7-5
        // (0), bits 6-3 in hdr2 7-4 (4); all four words written.
        physical[5] = 0x0f;
        physical[6] = 0x40;
        physical[7..15].copy_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7]);
        let map = logical_map(&physical).unwrap();
        assert_eq!(&map[0x08..0x0a], &[0x11, 0x22]);
        assert_eq!(&map[0x0a..0x0c], &[0xff, 0xff]);
        assert_eq!(&map[0x0c..0x0e], &[0x33, 0x44]);
        assert_eq!(&map[0x100..0x108], &[0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn the_fields_of_the_logical_map() {
        let mut map = vec![0xffu8; LOGICAL_SIZE];
        map[USB_MAC_ADDR..USB_MAC_ADDR + 6].copy_from_slice(&[0x50, 0xc7, 0xbf, 1, 2, 3]);
        map[RFE_OPTION] = 3;
        map[XTAL_K] = 0x2c;
        map[RF_BOARD_OPTION] = 0x20;
        map[USB_MODE] = 0x80;
        // Path A: CCK base 0x2a for group 0, HT40 0x2c, OFDM +2 and HT20 -1 (0xf2), 5 GHz group 1 0x28.
        map[TXPWR_IDX] = 0x2a;
        map[TXPWR_IDX + 6] = 0x2c;
        map[TXPWR_IDX + 11] = 0xf2;
        map[TXPWR_IDX + 19] = 0x28;
        let efuse = Efuse::from_logical(&map).unwrap();
        assert_eq!(efuse.mac, [0x50, 0xc7, 0xbf, 1, 2, 3]);
        assert!(efuse.mac_is_valid());
        assert_eq!(efuse.rfe_option, 3);
        assert_eq!(efuse.crystal_cap, 0x2c);
        assert!(efuse.btcoex && efuse.usb_mode_switch);
        assert_eq!(efuse.channel_plan, 0x7f, "an unwritten plan is rtw88's default");
        let a = efuse.power[0];
        assert_eq!((a.g2.cck_base[0], a.g2.bw40_base[0], a.g2.ht_1s_ofdm, a.g2.ht_1s_bw20), (0x2a, 0x2c, 2, -1));
        assert_eq!(a.g5.bw40_base[1], 0x28);
    }

    #[test]
    fn the_feature_report() {
        let mut report = [0u8; 13];
        // bw 7 (80 MHz), nss 1, one antenna, VHT (3).
        let w1: u32 = (7 << 16) | (1 << 19) | (1 << 21) | (3 << 26);
        report[4..8].copy_from_slice(&w1.to_le_bytes());
        assert_eq!(HwFeature::parse(&report), HwFeature { bandwidth: 7, nss: 1, antennas: 1, protocol: 3 });
    }
}
