// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Power of the RTL8822B: the chip's version and RF paths, the card-enable and card-disable sequences run as
//! rtw88's power sequence parser runs them for USB, and the system settings around them.
//!
//! The sequences and their order follow Realtek's rtw88 driver for Linux (mac.c `rtw_mac_power_on`,
//! `rtw_pwr_seq_parser`, main.c `rtw_chip_parameter_setup`, rtw8822b.c `card_enable_flow_8822b`; Copyright (c)
//! 2018-2019 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use std::time::Duration;

use super::reg::*;
use super::usb::delay;
use super::Chip;

/// One command of a power sequence: offset, cut mask, interface mask, address base, command, mask, value.
type PwrCmd = (u16, u8, u8, u8, u8, u8, u8);

const CMD_WRITE: u8 = 1;
const CMD_POLLING: u8 = 2;
const CMD_DELAY: u8 = 3;
const DELAY_US: u8 = 0;
const ADDR_MAC: u8 = 0;
const ADDR_SDIO: u8 = 3;
const SDIO: u8 = 1 << 0;
const USB: u8 = 1 << 1;
const PCI: u8 = 1 << 2;
const ALL_INTF: u8 = 0x0f;
const ALL_CUT: u8 = 0xff;
const CUT_C: u8 = 1 << 3;
/// Polls of one power-sequence command at most (rtw88's `RTW_PWR_POLLING_CNT`, every 50 us).
const POLLING_COUNT: u32 = 20000;

const CARDDIS_TO_CARDEMU: &[PwrCmd] = &[
    (0x0086, ALL_CUT, SDIO, ADDR_SDIO, CMD_WRITE, 1 << 0, 0),
    (0x0086, ALL_CUT, SDIO, ADDR_SDIO, CMD_POLLING, 1 << 1, 1 << 1),
    (0x004a, ALL_CUT, USB, ADDR_MAC, CMD_WRITE, 1 << 0, 0),
    (0x0005, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, (1 << 3) | (1 << 4) | (1 << 7), 0),
    (0x0300, ALL_CUT, PCI, ADDR_MAC, CMD_WRITE, 0xff, 0),
    (0x0301, ALL_CUT, PCI, ADDR_MAC, CMD_WRITE, 0xff, 0),
];

const CARDEMU_TO_ACT: &[PwrCmd] = &[
    (0x0012, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 1, 0),
    (0x0012, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 0, 1 << 0),
    (0x0020, ALL_CUT, USB | SDIO, ADDR_MAC, CMD_WRITE, 1 << 0, 1 << 0),
    // A delay of 1 ms (the offset is the time, the value the unit).
    (0x0001, ALL_CUT, USB | SDIO, ADDR_MAC, CMD_DELAY, 1, 1),
    (0x0000, ALL_CUT, USB | SDIO, ADDR_MAC, CMD_WRITE, 1 << 5, 0),
    (0x0005, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, (1 << 4) | (1 << 3) | (1 << 2), 0),
    (0x0075, ALL_CUT, PCI, ADDR_MAC, CMD_WRITE, 1 << 0, 1 << 0),
    (0x0006, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_POLLING, 1 << 1, 1 << 1),
    (0x0075, ALL_CUT, PCI, ADDR_MAC, CMD_WRITE, 1 << 0, 0),
    (0xff1a, ALL_CUT, USB, ADDR_MAC, CMD_WRITE, 0xff, 0),
    (0x0006, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 0, 1 << 0),
    (0x0005, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 7, 0),
    (0x0005, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, (1 << 4) | (1 << 3), 0),
    (0x10c3, ALL_CUT, USB, ADDR_MAC, CMD_WRITE, 1 << 0, 1 << 0),
    (0x0005, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 0, 1 << 0),
    (0x0005, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_POLLING, 1 << 0, 0),
    (0x0020, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 3, 1 << 3),
    (0x10a8, CUT_C, ALL_INTF, ADDR_MAC, CMD_WRITE, 0xff, 0),
    (0x10a9, CUT_C, ALL_INTF, ADDR_MAC, CMD_WRITE, 0xff, 0xef),
    (0x10aa, CUT_C, ALL_INTF, ADDR_MAC, CMD_WRITE, 0xff, 0x0c),
    (0x0068, CUT_C, SDIO, ADDR_MAC, CMD_WRITE, 1 << 4, 1 << 4),
    (0x0029, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 0xff, 0xf9),
    (0x0024, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 2, 0),
    (0x0074, ALL_CUT, PCI, ADDR_MAC, CMD_WRITE, 1 << 5, 1 << 5),
    (0x00af, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 5, 1 << 5),
];

const ACT_TO_CARDEMU: &[PwrCmd] = &[
    (0x0003, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 2, 0),
    (0x0093, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 3, 0),
    (0x001f, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 0xff, 0),
    (0x00ef, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 0xff, 0),
    (0xff1a, ALL_CUT, USB, ADDR_MAC, CMD_WRITE, 0xff, 0x30),
    (0x0049, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 1, 0),
    (0x0006, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 0, 1 << 0),
    (0x0002, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 1, 0),
    (0x10c3, ALL_CUT, USB, ADDR_MAC, CMD_WRITE, 1 << 0, 0),
    (0x0005, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 1, 1 << 1),
    (0x0005, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_POLLING, 1 << 1, 0),
    (0x0020, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 3, 0),
    (0x0000, ALL_CUT, USB | SDIO, ADDR_MAC, CMD_WRITE, 1 << 5, 1 << 5),
];

const CARDEMU_TO_CARDDIS: &[PwrCmd] = &[
    (0x0005, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 7, 1 << 7),
    (0x0007, ALL_CUT, USB | SDIO, ADDR_MAC, CMD_WRITE, 0xff, 0x20),
    (0x0067, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, 1 << 5, 0),
    (0x0005, ALL_CUT, PCI, ADDR_MAC, CMD_WRITE, 1 << 2, 1 << 2),
    (0x004a, ALL_CUT, USB, ADDR_MAC, CMD_WRITE, 1 << 0, 0),
    (0x0067, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 5, 0),
    (0x0067, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 4, 0),
    (0x004f, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 0, 0),
    (0x0067, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 1, 0),
    (0x0046, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 6, 1 << 6),
    (0x0067, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 2, 0),
    (0x0046, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 7, 1 << 7),
    (0x0062, ALL_CUT, SDIO, ADDR_MAC, CMD_WRITE, 1 << 4, 1 << 4),
    (0x0081, ALL_CUT, ALL_INTF, ADDR_MAC, CMD_WRITE, (1 << 7) | (1 << 6), 0),
    (0x0005, ALL_CUT, USB | SDIO, ADDR_MAC, CMD_WRITE, (1 << 3) | (1 << 4), 1 << 3),
    (0x0086, ALL_CUT, SDIO, ADDR_SDIO, CMD_WRITE, 1 << 0, 1 << 0),
    (0x0086, ALL_CUT, SDIO, ADDR_SDIO, CMD_POLLING, 1 << 1, 0),
    (0x0090, ALL_CUT, USB | PCI, ADDR_MAC, CMD_WRITE, 1 << 1, 0),
    (0x0044, ALL_CUT, SDIO, ADDR_SDIO, CMD_WRITE, 0xff, 0),
    (0x0040, ALL_CUT, SDIO, ADDR_SDIO, CMD_WRITE, 0xff, 0x90),
    (0x0041, ALL_CUT, SDIO, ADDR_SDIO, CMD_WRITE, 0xff, 0x00),
    (0x0042, ALL_CUT, SDIO, ADDR_SDIO, CMD_WRITE, 0xff, 0x04),
];

/// What the chip says of itself (rtw88's `rtw_chip_parameter_setup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// The cut: A = 0, B = 1, C = 2, D = 3 ...
    pub cut: u8,
    /// Two RF paths (2T2R), else one (1T1R).
    pub two_paths: bool,
    /// A mass-production chip, not a test one.
    pub mp_chip: bool,
}

impl Version {
    pub fn from_sys_cfg1(value: u32) -> Version {
        Version {
            cut: ((value >> BIT_SHIFT_CHIP_VER) & BIT_MASK_CHIP_VER) as u8,
            two_paths: value & BIT_RF_TYPE_ID != 0,
            mp_chip: value & BIT_RTL_ID == 0,
        }
    }

    pub fn cut_letter(self) -> char {
        (b'A' + self.cut.min(25)) as char
    }

    /// The power sequences' cut mask (mac.h `cut_version_to_mask`).
    fn cut_mask(self) -> u8 {
        1u8.checked_shl(u32::from(self.cut) + 1).unwrap_or(0)
    }
}

/// The commands of `seq` a USB chip of cut `cut_mask` runs.
fn usb_commands(seq: &'static [PwrCmd], cut_mask: u8) -> impl Iterator<Item = &'static PwrCmd> {
    seq.iter().filter(move |c| c.2 & USB != 0 && c.1 & cut_mask != 0)
}

impl Chip {
    pub fn version(&self) -> Result<Version, String> {
        Ok(Version::from_sys_cfg1(self.read32(REG_SYS_CFG1)?))
    }

    fn run_sequence(&self, version: Version, seqs: &[&'static [PwrCmd]]) -> Result<(), String> {
        for seq in seqs {
            for &(offset, _, _, base, cmd, mask, value) in usb_commands(seq, version.cut_mask()) {
                debug_assert_eq!(base, ADDR_MAC);
                let offset = u32::from(offset);
                match cmd {
                    CMD_WRITE => {
                        let old = self.read8(offset)?;
                        self.write8(offset, (old & !mask) | (value & mask))?;
                    }
                    CMD_POLLING => {
                        let mut tries = 0;
                        while self.read8(offset)? & mask != value & mask {
                            tries += 1;
                            if tries >= POLLING_COUNT {
                                return Err(format!(
                                    "power sequence: {offset:04x} & {mask:02x} never became {:02x}",
                                    value & mask
                                ));
                            }
                            delay(Duration::from_micros(50));
                        }
                    }
                    CMD_DELAY if value == DELAY_US => delay(Duration::from_micros(u64::from(offset))),
                    CMD_DELAY => delay(Duration::from_millis(u64::from(offset))),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Whether the MAC is powered: REG_CR reads 0xea when it is not, and on USB bit 0 of SYS_STATUS1 + 1 is set.
    fn mac_powered(&self) -> Result<bool, String> {
        if self.read8(REG_CR)? == 0xea {
            return Ok(false);
        }
        Ok(self.read8(REG_SYS_STATUS1 + 1)? & 1 == 0)
    }

    /// The settings before the power switch (rtw88's `rtw_mac_pre_system_cfg` for USB): pin mux for Wi-Fi, BB
    /// and RF off.
    fn pre_system_cfg(&self) -> Result<(), String> {
        self.write8(REG_RSV_CTRL, 0)?;
        self.set32(REG_PAD_CTRL1, BIT_PAPE_WLBT_SEL | BIT_LNAON_WLBT_SEL)?;
        self.clear32(REG_LED_CFG, BIT_PAPE_SEL_EN | BIT_LNAON_SEL_EN)?;
        self.set32(REG_GPIO_MUXCFG, BIT_WLRFE_4_5_EN)?;
        self.clear8(REG_SYS_FUNC_EN, BIT_FEN_BB_RSTB | BIT_FEN_BB_GLB_RST)?;
        self.clear8(REG_RF_CTRL, BIT_RF_SDM_RSTB | BIT_RF_RSTB | BIT_RF_EN)?;
        self.clear32(REG_WLRF1, BIT_WLRF1_BBRF_EN)
    }

    /// Runs the card-enable or card-disable flow; `Ok(false)` when the MAC already was in that state.
    fn power_switch(&self, version: Version, on: bool) -> Result<bool, String> {
        if self.mac_powered()? == on {
            return Ok(false);
        }
        if on {
            self.run_sequence(version, &[CARDDIS_TO_CARDEMU, CARDEMU_TO_ACT])?;
            self.clear8(REG_SYS_STATUS1 + 1, 1 << 0)?;
        } else {
            self.run_sequence(version, &[ACT_TO_CARDEMU, CARDEMU_TO_CARDDIS])?;
        }
        Ok(true)
    }

    /// Powers the MAC on (rtw88's `rtw_mac_power_on`): a MAC found on is powered off and on again. Returns the
    /// chip's version.
    pub fn power_on(&self) -> Result<Version, String> {
        let version = self.version()?;
        self.pre_system_cfg()?;
        if !self.power_switch(version, true)? {
            self.power_switch(version, false)?;
            self.pre_system_cfg()?;
            if !self.power_switch(version, true)? {
                return Err("the MAC stayed on after it was powered off".into());
            }
        }
        // __rtw_mac_init_system_cfg: the platform and the DDMA on, the functions of the chip, no boot from flash.
        self.set32(REG_CPU_DMEM_CON, BIT_WL_PLATFORM_RST | BIT_DDMA_EN)?;
        self.set8(REG_SYS_FUNC_EN + 1, 0xdc)?;
        let ext = (self.read8(REG_CR_EXT + 3)? & 0xf0) | 0x0c;
        self.write8(REG_CR_EXT + 3, ext)?;
        let fw_ctrl = self.read32(REG_MCUFW_CTRL)?;
        if fw_ctrl & BIT_BOOT_FSPI_EN != 0 {
            self.write32(REG_MCUFW_CTRL, fw_ctrl & !BIT_BOOT_FSPI_EN)?;
            self.clear32(REG_GPIO_MUXCFG, BIT_FSPI_EN)?;
        }
        Ok(version)
    }

    /// Powers the MAC off (rtw88's `rtw_power_off` for USB: the scoreboard's interrupt bit left set for
    /// Bluetooth, then the card-disable flow).
    pub fn power_off(&self) -> Result<(), String> {
        let version = self.version()?;
        self.write16(REG_WIFI_BT_INFO, BIT_BT_INT_EN)?;
        self.power_switch(version, false).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_register() {
        // Cut D (3), 2T2R, mass production.
        let v = Version::from_sys_cfg1((3 << 12) | BIT_RF_TYPE_ID);
        assert_eq!(v, Version { cut: 3, two_paths: true, mp_chip: true });
        assert_eq!(v.cut_letter(), 'D');
        assert_eq!(v.cut_mask(), 1 << 4);
        assert!(!Version::from_sys_cfg1(BIT_RTL_ID).mp_chip);
    }

    #[test]
    fn a_usb_chip_runs_only_its_commands() {
        // Cut C runs the three cut-C writes of the enable flow; cut D does not. No SDIO or PCI command runs.
        let c = Version { cut: 2, two_paths: false, mp_chip: true }.cut_mask();
        let d = Version { cut: 3, two_paths: false, mp_chip: true }.cut_mask();
        let count = |mask| usb_commands(CARDEMU_TO_ACT, mask).count();
        assert_eq!(count(c), count(d) + 3);
        for seq in [CARDDIS_TO_CARDEMU, CARDEMU_TO_ACT, ACT_TO_CARDEMU, CARDEMU_TO_CARDDIS] {
            assert!(usb_commands(seq, c).all(|cmd| cmd.3 == ADDR_MAC));
        }
        // 0x10c3 bit 0 (USB only) is set on enable and cleared on disable.
        assert!(usb_commands(CARDEMU_TO_ACT, d).any(|cmd| cmd.0 == 0x10c3 && cmd.6 == 1));
        assert!(usb_commands(ACT_TO_CARDEMU, d).any(|cmd| cmd.0 == 0x10c3 && cmd.6 == 0));
    }
}
