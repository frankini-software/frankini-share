// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Wi-Fi part of the stick: register access through Realtek's vendor request (`0x05`: the low 16 bits of the
//! address in `wValue`, the next 8 in `wIndex`, the value little-endian).

use std::time::Duration;

use nusb::transfer::{ControlIn, ControlOut, ControlType, Recipient};
use nusb::{Device, Interface, MaybeFuture};

/// The interface of the Wi-Fi part; 0 and 1 are Bluetooth.
pub const WIFI_INTERFACE: u8 = 2;

const REGISTER_REQUEST: u8 = 0x05;
const TIMEOUT: Duration = Duration::from_millis(500);

pub struct Chip {
    pub(crate) interface: Interface,
}

impl Chip {
    pub fn claim(device: &Device) -> Result<Self, String> {
        let interface = device
            .claim_interface(WIFI_INTERFACE)
            .wait()
            .map_err(|e| format!("cannot claim the Wi-Fi interface {WIFI_INTERFACE} (is it on WinUSB?): {e}"))?;
        Ok(Chip { interface })
    }

    pub fn read(&self, address: u32, length: u16) -> Result<Vec<u8>, String> {
        let request = ControlIn {
            control_type: ControlType::Vendor,
            recipient: Recipient::Device,
            request: REGISTER_REQUEST,
            value: (address & 0xffff) as u16,
            index: ((address >> 16) & 0xff) as u16,
            length,
        };
        let bytes =
            self.interface.control_in(request, TIMEOUT).wait().map_err(|e| format!("read {address:08x}: {e}"))?;
        if bytes.len() != usize::from(length) {
            return Err(format!("read {address:08x}: {} bytes instead of {length}", bytes.len()));
        }
        Ok(bytes)
    }

    pub fn write(&self, address: u32, data: &[u8]) -> Result<(), String> {
        let request = ControlOut {
            control_type: ControlType::Vendor,
            recipient: Recipient::Device,
            request: REGISTER_REQUEST,
            value: (address & 0xffff) as u16,
            index: ((address >> 16) & 0xff) as u16,
            data,
        };
        self.interface.control_out(request, TIMEOUT).wait().map_err(|e| format!("write {address:08x}: {e}"))
    }

    pub fn read8(&self, address: u32) -> Result<u8, String> {
        Ok(self.read(address, 1)?[0])
    }

    pub fn read32(&self, address: u32) -> Result<u32, String> {
        let b = self.read(address, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn write8(&self, address: u32, value: u8) -> Result<(), String> {
        self.write(address, &[value])
    }

    pub fn write32(&self, address: u32, value: u32) -> Result<(), String> {
        self.write(address, &value.to_le_bytes())
    }
}

// ---- Power and efuse of the RTL8851B ----
//
// The sequences follow Realtek's rtw89 driver for Linux (Copyright (c) Realtek Corporation, under GPL-2.0 OR
// BSD-3-Clause; used here under BSD-3-Clause).

const SYS_ISO_CTRL: u32 = 0x0000;
const SYS_FUNC_EN: u32 = 0x0002;
const SYS_PW_CTRL: u32 = 0x0004;
const SYS_WL_EFUSE_CTRL: u32 = 0x000a;
const RSV_CTRL: u32 = 0x001c;
const EFUSE_CTRL: u32 = 0x0030;
const GPIO_MUXCFG: u32 = 0x0040;
const PLATFORM_ENABLE: u32 = 0x0088;
const WLLPS_CTRL: u32 = 0x0090;
const SCOREBOARD_WL: u32 = 0x00af;
const PMC_DBG_CTRL2: u32 = 0x00cc;
const SYS_CFG1: u32 = 0x00f0;
const SYS_STATUS1: u32 = 0x00f4;
const SPSLDO_ON_CTRL1: u32 = 0x0204;
const SPSANA_ON_CTRL1: u32 = 0x0224;
const XTAL_SI_CTRL: u32 = 0x0270;
const XTAL_SI_CONFIG: u32 = 0x0274;
const EECS_EESK_FUNC_SEL: u32 = 0x02d8;
const WLRF_CTRL: u32 = 0x02f0;
const IC_PWR_STATE: u32 = 0x03f0;
const DMAC_FUNC_EN: u32 = 0x8400;
const CMAC_FUNC_EN: u32 = 0xc000;
const CK_EN: u32 = 0xc004;

const DEAD: u32 = 0xdead_beef;

/// The physical efuse of the RTL8851B, and where its logical map puts the USB stick's MAC address.
const EFUSE_BYTES: u16 = 1216;
const LOGICAL_BYTES: usize = 2048;
const MAC_OFFSET_USB: usize = 0x488;
/// How long one efuse byte may take to read: rtw89's limit (`rtw89_dump_physical_efuse_map_ddv`, 1 s).
const EFUSE_BYTE_LIMIT: Duration = Duration::from_secs(1);

/// The chip cut, A = 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut(pub u8);

impl Chip {
    pub(crate) fn set32(&self, address: u32, bits: u32) -> Result<(), String> {
        let value = self.read32_mac(address)?;
        self.write32(address, value | bits)
    }

    pub(crate) fn clear32(&self, address: u32, bits: u32) -> Result<(), String> {
        let value = self.read32_mac(address)?;
        self.write32(address, value & !bits)
    }

    pub(crate) fn set8(&self, address: u32, bits: u8) -> Result<(), String> {
        let value = self.read8(address)?;
        self.write8(address, value | bits)
    }

    pub(crate) fn clear8(&self, address: u32, bits: u8) -> Result<(), String> {
        let value = self.read8(address)?;
        self.write8(address, value & !bits)
    }

    pub(crate) fn read16(&self, address: u32) -> Result<u16, String> {
        let b = self.read(address, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub(crate) fn write16(&self, address: u32, value: u16) -> Result<(), String> {
        self.write(address, &value.to_le_bytes())
    }

    pub(crate) fn set16(&self, address: u32, bits: u16) -> Result<(), String> {
        let value = self.read16(address)?;
        self.write16(address, value | bits)
    }

    pub(crate) fn clear16(&self, address: u32, bits: u16) -> Result<(), String> {
        let value = self.read16(address)?;
        self.write16(address, value & !bits)
    }

    /// A 32-bit read; the CMAC part (0xC000 and up) answers `deadbeef` while its clocks are off, so they are
    /// turned on and the read tried again.
    pub(crate) fn read32_mac(&self, address: u32) -> Result<u32, String> {
        let mut value = self.read32(address)?;
        if address >= 0xc000 {
            for _ in 0..10 {
                if value != DEAD {
                    break;
                }
                self.write32(CK_EN, 0xffff_ffff)?;
                value = self.read32(address)?;
            }
        }
        Ok(value)
    }

    /// Waits until `(read32(address) & mask) == want`; returns the last value read.
    pub(crate) fn poll32(&self, address: u32, mask: u32, want: u32, limit: Duration) -> Result<u32, String> {
        let deadline = std::time::Instant::now() + limit;
        loop {
            let value = self.read32(address)?;
            if value & mask == want {
                return Ok(value);
            }
            if std::time::Instant::now() >= deadline {
                return Err(format!("register {address:04x} = {value:08x}: bits {mask:08x} never became {want:08x}"));
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    /// Writes `value` under `mask` into the crystal block's register `offset` (an indirect access through 0x270).
    pub(crate) fn xtal_si_write(&self, offset: u8, value: u8, mask: u8) -> Result<(), String> {
        let command = u32::from(offset) | u32::from(value) << 8 | u32::from(mask) << 16 | 1 << 31;
        self.write32(XTAL_SI_CTRL, command)?;
        self.poll32(XTAL_SI_CTRL, 1 << 31, 0, Duration::from_millis(50))?;
        Ok(())
    }

    /// The cut the chip reports (A = 0); an A may be corrected by the efuse after power-on.
    pub fn register_cut(&self) -> Result<Cut, String> {
        Ok(Cut(((self.read32(SYS_CFG1)? >> 12) & 0xf) as u8))
    }

    /// Whether the MAC is already on (an earlier start left it so).
    pub fn mac_on(&self) -> Result<bool, String> {
        Ok((self.read32(IC_PWR_STATE)? >> 8) & 0x3 == 1)
    }

    /// Powers the chip on; returns its cut (from the efuse when the register says A).
    pub fn power_on(&self) -> Result<Cut, String> {
        // The ROM may leave USB boot mode on: it is cleared first.
        if self.read32(GPIO_MUXCFG)? & (1 << 19) != 0 {
            self.clear32(SYS_PW_CTRL, 1 << 8)?;
            self.clear32(SYS_STATUS1, 1 << 10)?;
            self.clear32(GPIO_MUXCFG, 1 << 19)?;
            self.clear32(RSV_CTRL, 1 << 6)?;
        }
        if self.mac_on()? {
            self.power_off()?;
        }
        let mut cut = self.register_cut()?;
        self.clear32(SYS_PW_CTRL, 1 << 11 | 1 << 12)?;
        self.set32(SYS_PW_CTRL, 1 << 18)?;
        self.set32(WLLPS_CTRL, 1 << 1)?;
        self.clear32(SYS_PW_CTRL, 1 << 15)?;
        self.clear32(SYS_PW_CTRL, 1 << 10)?;
        self.poll32(SYS_PW_CTRL, 1 << 17, 1 << 17, Duration::from_millis(50))?;
        self.set32(SYS_PW_CTRL, 1 << 16)?;
        self.set32(SYS_PW_CTRL, 1 << 8)?;
        self.poll32(SYS_PW_CTRL, 1 << 8, 0, Duration::from_millis(50))?;
        for on in [true, false, true, false, true] {
            if on {
                self.set8(PLATFORM_ENABLE, 1)?;
            } else {
                self.clear8(PLATFORM_ENABLE, 1)?;
            }
        }
        for (offset, value, mask) in [
            (0x90, 0x04, 0x04),
            (0x90, 0x08, 0x08),
            (0x90, 0x00, 0x10),
            (0x90, 0x01, 0x01),
            (0x90, 0x02, 0x02),
            (0x90, 0x00, 0x80),
            (0xa1, 0x00, 0x02),
            (0x24, 0x00, 0x70),
            (0x26, 0x00, 0x0f),
            (0x15, 0x00, 0x10),
        ] {
            self.xtal_si_write(offset, value, mask)?;
        }
        self.set8(PMC_DBG_CTRL2, 1 << 2)?;
        self.set32(SYS_ISO_CTRL, 1 << 8)?;
        self.clear32(SYS_ISO_CTRL, 1 << 15)?;
        std::thread::sleep(Duration::from_millis(1));
        self.clear32(SYS_ISO_CTRL, 1 << 14)?;
        self.clear8(PMC_DBG_CTRL2, 1 << 2)?;
        if cut == Cut(0) {
            let version = self.efuse_bytes(0x5ea, 1)?[0] >> 4;
            if version != 0xf {
                cut = Cut(version);
            }
        }
        self.clear32(XTAL_SI_CONFIG, 1 << 0)?;
        if cut != Cut(0) {
            self.set32(SPSLDO_ON_CTRL1, 1 << 3)?;
            self.set32(SPSANA_ON_CTRL1, 1 << 3)?;
        }
        self.set32(DMAC_FUNC_EN, 0x7fff_8000)?;
        self.set32(CMAC_FUNC_EN, 0x7000_803f)?;
        let pins = self.read32(EECS_EESK_FUNC_SEL)?;
        self.write32(EECS_EESK_FUNC_SEL, (pins & !0xf0) | 1 << 4)?;
        // Bluetooth coexistence: Wi-Fi is on.
        self.write8(SCOREBOARD_WL, 0x81)?;
        Ok(cut)
    }

    /// Powers the chip off, as a start found it.
    pub fn power_off(&self) -> Result<(), String> {
        let cut = self.register_cut()?;
        for (offset, value, mask) in [
            (0x90, 0x10, 0x10),
            (0x90, 0x00, 0x08),
            (0x90, 0x00, 0x04),
            (0x80, 0x00, 0x01),
            (0x90, 0x80, 0x80),
            (0x90, 0x00, 0x02),
            (0x90, 0x00, 0x01),
        ] {
            self.xtal_si_write(offset, value, mask)?;
        }
        self.set32(XTAL_SI_CONFIG, 1 << 0)?;
        self.set32(SYS_PW_CTRL, 1 << 16)?;
        self.clear32(WLRF_CTRL, 1 << 17)?;
        self.clear8(SYS_FUNC_EN, 0x03)?;
        self.set32(SYS_PW_CTRL, 1 << 9)?;
        self.poll32(SYS_PW_CTRL, 1 << 9, 0, Duration::from_millis(50))?;
        self.clear32(SYS_PW_CTRL, 1 << 28)?;
        if cut == Cut(0) {
            self.set32(SYS_PW_CTRL, 1 << 29 | 1 << 31)?;
            self.set32(WLLPS_CTRL, 1 << 9 | 1 << 17)?;
        } else {
            self.set32(SPSLDO_ON_CTRL1, 1 << 3)?;
            self.set32(SPSANA_ON_CTRL1, 1 << 3)?;
        }
        let value = self.read32(SYS_PW_CTRL)?;
        self.write32(SYS_PW_CTRL, (value & !(1 << 12)) | 1 << 11)?;
        self.write8(SCOREBOARD_WL, 0x80)?;
        Ok(())
    }

    /// Whether the efuse was loaded at power-up.
    pub fn efuse_autoloaded(&self) -> Result<bool, String> {
        Ok(self.read16(SYS_WL_EFUSE_CTRL)? & (1 << 5) != 0)
    }

    /// `count` bytes of the physical efuse from `start`. The chip must be on.
    pub fn efuse_bytes(&self, start: u16, count: u16) -> Result<Vec<u8>, String> {
        self.set8(PMC_DBG_CTRL2, 1 << 2)?;
        self.set16(SYS_ISO_CTRL, 1 << 14)?;
        std::thread::sleep(Duration::from_millis(1));
        self.set16(SYS_ISO_CTRL, 1 << 15)?;
        self.clear16(SYS_ISO_CTRL, 1 << 8)?;
        let mut bytes = Vec::with_capacity(usize::from(count));
        let mut read_all = || -> Result<(), String> {
            for address in start..start + count {
                self.write32(EFUSE_CTRL, u32::from(address) << 16)?;
                let value = self.poll32(EFUSE_CTRL, 1 << 29, 1 << 29, EFUSE_BYTE_LIMIT)?;
                bytes.push(value as u8);
            }
            Ok(())
        };
        let result = read_all();
        self.set16(SYS_ISO_CTRL, 1 << 8)?;
        self.clear16(SYS_ISO_CTRL, 1 << 15)?;
        std::thread::sleep(Duration::from_millis(1));
        self.clear16(SYS_ISO_CTRL, 1 << 14)?;
        self.clear8(PMC_DBG_CTRL2, 1 << 2)?;
        result.map(|()| bytes)
    }

    /// The whole physical efuse.
    pub fn efuse_physical(&self) -> Result<Vec<u8>, String> {
        self.efuse_bytes(0, EFUSE_BYTES)
    }
}

/// The logical efuse map built from the physical one: blocks of up to four 2-byte words, each with a header naming
/// its block and which words follow; later blocks win.
pub fn logical_map(physical: &[u8]) -> Result<Vec<u8>, String> {
    let mut map = vec![0xffu8; LOGICAL_BYTES];
    let end = physical.len() - 4;
    let mut i = 4;
    while i < end {
        let (h1, h2) = (physical[i], physical[i + 1]);
        if h1 == 0xff || h2 == 0xff {
            break;
        }
        let block = usize::from((h2 >> 4) | ((h1 & 0x0f) << 4));
        let words = h2 & 0x0f;
        i += 2;
        for w in 0..4 {
            if words & (1 << w) != 0 {
                continue;
            }
            let at = block * 8 + w * 2;
            if i + 1 > end - 1 || at + 1 >= LOGICAL_BYTES {
                return Err(format!("efuse map broken at {i:#x}"));
            }
            map[at] = physical[i];
            map[at + 1] = physical[i + 1];
            i += 2;
        }
    }
    Ok(map)
}

/// The stick's MAC address in the logical map.
pub fn mac_address(map: &[u8]) -> String {
    map[MAC_OFFSET_USB..MAC_OFFSET_USB + 6].iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// The stick's MAC address in the logical map, as bytes; none when the map is too short or the address is blank
/// (all zero or all 0xff, an efuse never written).
pub fn mac_bytes(map: &[u8]) -> Option<[u8; 6]> {
    let mac: [u8; 6] = map.get(MAC_OFFSET_USB..MAC_OFFSET_USB + 6)?.try_into().ok()?;
    (mac != [0; 6] && mac != [0xff; 6]).then_some(mac)
}

/// Reads the Wi-Fi MAC address of the stick `device` from its efuse: the chip is powered on for the read and off
/// again, with no firmware. For a stick that is not running (its Wi-Fi idle).
pub fn read_mac(device: &Device) -> Result<[u8; 6], String> {
    let chip = Chip::claim(device)?;
    chip.power_on()?;
    let read = chip.efuse_physical().and_then(|physical| logical_map(&physical));
    let _ = chip.power_off();
    mac_bytes(&read?).ok_or_else(|| "the stick's efuse has no MAC address".to_string())
}

// ---- Firmware download ----

const SYS_CLK_CTRL: u32 = 0x0008;
const DBG_CTRL: u32 = 0x0058;
const DBG_PORT_SEL: u32 = 0x00c0;
const HALT_H2C_CTRL: u32 = 0x0160;
const HALT_C2H_CTRL: u32 = 0x0164;
const HALT_H2C: u32 = 0x0168;
const HALT_C2H: u32 = 0x016c;
const WCPU_FW_CTRL: u32 = 0x01e0;
const BOOT_REASON: u32 = 0x01e6;
const UDM0: u32 = 0x01f0;
const UDM1: u32 = 0x01f4;
const UDM2: u32 = 0x01f8;
const SEC_CTRL: u32 = 0x0c00;
const USB_HOST_REQUEST_2: u32 = 0x1078;
const USB_WLAN0_1: u32 = 0x1174;
const H2CREG_DATA0: u32 = 0x8140;
const C2HREG_DATA0: u32 = 0x8150;
const H2CREG_CTRL: u32 = 0x8160;
const C2HREG_CTRL: u32 = 0x8164;
const HCI_FUNC_EN: u32 = 0x8380;
const BOOT_DBG: u32 = 0x83f0;
const DMAC_CLK_EN: u32 = 0x8404;
const HCI_FC_CTRL: u32 = 0x8a00;
const CH_PAGE_CTRL: u32 = 0x8a04;
const WDE_PKTBUF_CFG: u32 = 0x8c08;
const WDE_QTA0_CFG: u32 = 0x8c40;
const WDE_INI_STATUS: u32 = 0x8d00;
const PLE_PKTBUF_CFG: u32 = 0x9008;
const PLE_QTA0_CFG: u32 = 0x9040;
const PLE_INI_STATUS: u32 = 0x9100;

/// The bulk OUT endpoint of firmware commands and downloads (the third OUT endpoint).
const H2C_ENDPOINT: u8 = 0x07;
/// Firmware downloads tried before giving up (rtw89's `rtw89_fw_download`).
const DOWNLOAD_TRIES: usize = 5;

/// What the chip says of a download, from 0x1E0 bits 7:5.
fn download_status(code: u8) -> &'static str {
    match code {
        0 => "not started",
        1 => "downloading",
        2 => "checksum failed",
        3 => "security check failed",
        4 => "firmware for another cut",
        6 => "received, processor starting",
        7 => "running",
        _ => "unknown",
    }
}

impl Chip {
    /// Gets the chip ready to take its firmware: DMA on, the packet memories split for the download, flow
    /// control on the firmware channel, and the USB transfer paths reset.
    pub fn prepare_download(&self) -> Result<(), String> {
        self.set32(HCI_FUNC_EN, 0b11)?;
        self.write32(DMAC_FUNC_EN, 0x6044_0000)?;
        self.write32(DMAC_CLK_EN, 0x0004_0200)?;
        // Packet memories: WDE pages of 64 bytes, none linked; PLE pages of 128 bytes from 8 KiB * 8, 64 free.
        let dmac = self.read32(DMAC_FUNC_EN)?;
        if dmac & (1 << 30 | 1 << 29) != (1 << 30 | 1 << 29) || dmac == DEAD {
            return Err(format!("DMAC not on: {dmac:08x}"));
        }
        self.clear32(DMAC_FUNC_EN, 1 << 26 | 1 << 23)?;
        self.set32(DMAC_CLK_EN, 1 << 26 | 1 << 23 | 1 << 9)?;
        let wde = self.read32(WDE_PKTBUF_CFG)?;
        self.write32(WDE_PKTBUF_CFG, wde & !(0x3 | 0x3f << 8 | 0x1fff << 16))?;
        let ple = self.read32(PLE_PKTBUF_CFG)?;
        self.write32(PLE_PKTBUF_CFG, (ple & !(0x3 | 0x3f << 8 | 0x1fff << 16)) | 1 | 8 << 8 | 64 << 16)?;
        for (i, value) in [(0u32, 0u32), (1, 0x0000_0002), (3, 0), (4, 0)] {
            self.write32(WDE_QTA0_CFG + 4 * i, value)?;
        }
        for i in 0..11u32 {
            let value = match i {
                2 => 0x0010_0010,
                3 => 0x0030_0030,
                _ => 0,
            };
            self.write32(PLE_QTA0_CFG + 4 * i, value)?;
        }
        self.set32(DMAC_FUNC_EN, 1 << 26 | 1 << 23)?;
        self.poll32(WDE_INI_STATUS, 0b11, 0b11, Duration::from_millis(50))?;
        self.poll32(PLE_INI_STATUS, 0b11, 0b11, Duration::from_millis(50))?;
        // Flow control on the firmware channel only: 32 pages, "full" at 1.
        self.clear32(HCI_FC_CTRL, 1 << 0 | 1 << 3)?;
        self.write32(CH_PAGE_CTRL, 32 << 16)?;
        let fc = self.read32(HCI_FC_CTRL)?;
        self.write32(HCI_FC_CTRL, (fc & !(0x3 << 10)) | 1 << 10)?;
        let fc = self.read32(HCI_FC_CTRL)?;
        self.write32(HCI_FC_CTRL, (fc & !1) | 1 << 3)?;
        // USB: I/O mode, transfer paths out of reset, DMA off and on again.
        self.set32(USB_HOST_REQUEST_2, 1 << 4)?;
        self.clear32(USB_WLAN0_1, 1 << 9 | 1 << 8)?;
        let hci = self.read32(HCI_FUNC_EN)?;
        self.write32(HCI_FUNC_EN, hci & !0b11)?;
        self.write32(HCI_FUNC_EN, hci | 0b11)?;
        Ok(())
    }

    /// Stops the chip's processor and starts it again waiting for a firmware.
    fn restart_processor(&self) -> Result<(), String> {
        self.clear8(PLATFORM_ENABLE, 1 << 1)?;
        self.clear32(WCPU_FW_CTRL, 0b111)?;
        self.clear32(SYS_CLK_CTRL, 1 << 14)?;
        self.clear8(PLATFORM_ENABLE, 1 << 2)?;
        self.set8(PLATFORM_ENABLE, 1 << 2)?;
        self.clear8(PLATFORM_ENABLE, 1 << 0)?;
        self.set8(PLATFORM_ENABLE, 1 << 0)?;
        if self.read8(PLATFORM_ENABLE)? & (1 << 1) != 0 {
            return Err("the processor did not stop".into());
        }
        for address in [UDM1, UDM2, HALT_H2C_CTRL, HALT_C2H_CTRL, HALT_H2C, HALT_C2H] {
            self.write32(address, 0)?;
        }
        self.set32(SYS_CLK_CTRL, 1 << 14)?;
        let ctrl = self.read32(WCPU_FW_CTRL)?;
        self.write32(WCPU_FW_CTRL, (ctrl & !(0b111 | 0b111 << 5)) | 1)?;
        let sec = self.read32(SEC_CTRL)?;
        self.write32(SEC_CTRL, (sec & !(0x3 << 16)) | 2 << 16)?;
        let reason = self.read16(BOOT_REASON)?;
        self.write16(BOOT_REASON, reason & !0x7)?;
        self.set8(PLATFORM_ENABLE, 1 << 1)?;
        Ok(())
    }

    pub(crate) fn poll8(&self, address: u32, mask: u8, want: u8, limit: Duration) -> Result<u8, String> {
        let deadline = std::time::Instant::now() + limit;
        loop {
            let value = self.read8(address)?;
            if value & mask == want {
                return Ok(value);
            }
            if std::time::Instant::now() >= deadline {
                return Err(format!("register {address:04x} = {value:02x}: bits {mask:02x} never became {want:02x}"));
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    /// Why a download failed, as the chip can tell.
    fn download_failure(&self) -> String {
        let ctrl = self.read32(WCPU_FW_CTRL).unwrap_or(DEAD);
        let boot = self.read32(BOOT_DBG).unwrap_or(DEAD);
        let _ = self.write32(DBG_CTRL, 0x00f2_00f2);
        let _ = self.read32(SYS_STATUS1).and_then(|v| self.write32(SYS_STATUS1, (v & !(0x3 << 16)) | 1 << 16));
        let pcs: Vec<String> =
            (0..4).filter_map(|_| self.read32(DBG_PORT_SEL).ok()).map(|v| format!("{v:08x}")).collect();
        format!(
            "0x1E0 = {ctrl:08x} ({}), boot debug {boot:08x}, processor at {}",
            download_status(((ctrl >> 5) & 0x7) as u8),
            pcs.join(" ")
        )
    }

    /// Sends the firmware image and waits until it runs, trying up to [`DOWNLOAD_TRIES`] times with the processor
    /// restarted each time, as rtw89 does (fw.c `rtw89_fw_download`). The chip must be on and prepared.
    pub fn download(&self, image: &crate::fwdl::Image) -> Result<(), String> {
        let mut failures = Vec::new();
        for _ in 0..DOWNLOAD_TRIES {
            match self.download_once(image) {
                Ok(()) => return Ok(()),
                Err(e) => failures.push(e),
            }
        }
        Err(format!("the firmware download failed {DOWNLOAD_TRIES} times: {}", failures.join("; ")))
    }

    /// One firmware download (rtw89's `__rtw89_fw_download`): the processor stopped and started waiting for a
    /// firmware, the image sent, the firmware's ready mark awaited.
    fn download_once(&self, image: &crate::fwdl::Image) -> Result<(), String> {
        use nusb::transfer::{Bulk, Out};
        self.restart_processor()?;
        self.poll8(WCPU_FW_CTRL, 1 << 1, 1 << 1, Duration::from_secs(1))
            .map_err(|e| format!("command path not ready: {e}; {}", self.download_failure()))?;
        let mut endpoint = self
            .interface
            .endpoint::<Bulk, Out>(H2C_ENDPOINT)
            .map_err(|e| format!("cannot open endpoint {H2C_ENDPOINT:02x}: {e}"))?;
        let mut send = |packet: Vec<u8>| -> Result<(), String> {
            endpoint.submit(packet.into());
            let done = endpoint.wait_next_complete(Duration::from_secs(2)).ok_or("a packet was not taken in 2 s")?;
            done.status.map_err(|e| format!("a packet failed: {e}"))
        };
        send(crate::fwdl::packet(&crate::fwdl::header_payload(image), false))?;
        self.poll8(WCPU_FW_CTRL, 1 << 2, 1 << 2, Duration::from_secs(1))
            .map_err(|e| format!("download path not ready: {e}; {}", self.download_failure()))?;
        self.write32(HALT_H2C_CTRL, 0)?;
        self.write32(HALT_C2H_CTRL, 0)?;
        for section in &image.sections {
            for chunk in section.chunks(crate::fwdl::CHUNK_BYTES) {
                send(crate::fwdl::packet(chunk, true))?;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
        self.poll8(WCPU_FW_CTRL, 0b111 << 5, 7 << 5, Duration::from_secs(2))
            .map_err(|e| format!("the firmware did not start: {e}; {}", self.download_failure()))?;
        Ok(())
    }

    /// Asks the running firmware for its PHY capabilities through the register mailbox: an answer proves it runs.
    pub fn firmware_phy_capabilities(&self) -> Result<[u32; 4], String> {
        self.poll8(H2CREG_CTRL, 0xff, 0, Duration::from_millis(5))?;
        self.write32(H2CREG_DATA0, 0x0000_0103)?;
        for i in 1..4 {
            self.write32(H2CREG_DATA0 + 4 * i, 0)?;
        }
        let counters = self.read8(UDM1 + 1)?;
        self.write8(UDM1 + 1, (counters & 0xf0) | ((counters + 1) & 0x0f))?;
        self.write8(H2CREG_CTRL, 1)?;
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while self.read8(C2HREG_CTRL)? == 0 {
            if std::time::Instant::now() >= deadline {
                return Err("the firmware did not answer the mailbox".into());
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        let mut reply = [0u32; 4];
        for (i, word) in reply.iter_mut().enumerate() {
            *word = self.read32(C2HREG_DATA0 + 4 * i as u32)?;
        }
        self.write8(C2HREG_CTRL, 0)?;
        let counters = self.read8(UDM1 + 1)?;
        self.write8(UDM1 + 1, (counters & 0x0f) | (((counters >> 4) + 1) << 4))?;
        if reply[0] & 0x7f != 3 {
            return Err(format!("the mailbox answered function {}, not 3: {reply:08x?}", reply[0] & 0x7f));
        }
        Ok(reply)
    }

    /// The firmware's own status words.
    pub fn firmware_state(&self) -> Result<[u32; 2], String> {
        Ok([self.read32(UDM0)?, self.read32(WCPU_FW_CTRL)?])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mac_is_read_from_its_place_in_the_map_and_a_blank_one_is_none() {
        let mut map = vec![0xff; 0x800];
        assert_eq!(mac_bytes(&map), None);
        map[MAC_OFFSET_USB..MAC_OFFSET_USB + 6].copy_from_slice(&[0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x78]);
        assert_eq!(mac_bytes(&map), Some([0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x78]));
        assert_eq!(mac_address(&map), "0A:1B:2C:3D:4E:78");
        map[MAC_OFFSET_USB..MAC_OFFSET_USB + 6].copy_from_slice(&[0; 6]);
        assert_eq!(mac_bytes(&map), None);
        assert_eq!(mac_bytes(&[0; 4]), None);
    }
}
