// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The MAC of the RTL8851B after its firmware runs: packet memories and flow control for normal work, the
//! DMAC and CMAC blocks, the USB receive aggregation, the Bluetooth coexistence settings that give the shared
//! antenna to Wi-Fi, the receive filter, and the firmware commands ("H2C") sent on the command endpoint.
//!
//! The sequences follow Realtek's rtw89 driver for Linux (mac.c, usb.c, rtw8851b.c, fw.c; Copyright (c) Realtek
//! Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause), for a USB 2 stick in the
//! single-channel ("SCC") quota mode.

use std::time::Duration;

use nusb::transfer::{Bulk, Out};
use nusb::Endpoint;

use crate::wifi::Chip;

const DEAD: u32 = 0xdead_beef;

fn shift_of(mask: u32) -> u32 {
    mask.trailing_zeros()
}

/// How the stick's Wi-Fi and Bluetooth share the antenna.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntennaSharing {
    /// Wi-Fi alone: its grant forced on, Bluetooth's forced off (Linux's `BTC_ANT_WONLY`). Bluetooth neither
    /// sends nor hears.
    WifiOnly,
    /// Wi-Fi on 5 GHz, Bluetooth on 2.4 GHz at the same time (Linux's `BTC_ANT_FDD` for Wi-Fi on 5 GHz): Wi-Fi's
    /// grant forced on, Bluetooth's left to the hardware arbiter, which gives it the 2.4 GHz side. Not for Wi-Fi
    /// on 2.4 GHz: both would use the same band through the same antenna.
    Fdd,
}

impl AntennaSharing {
    /// The software grant bits (`R_AX_LTE_SW_CFG_1`): for each of Wi-Fi and Bluetooth, on RF and BB, a value bit
    /// and a "by software" bit.
    pub fn grants(self) -> u32 {
        const WL_VALUE: u32 = 1 << 13 | 1 << 9;
        const WL_BY_SOFTWARE: u32 = 1 << 12 | 1 << 8;
        const BT_BY_SOFTWARE: u32 = 1 << 14 | 1 << 10;
        match self {
            AntennaSharing::WifiOnly => WL_VALUE | WL_BY_SOFTWARE | BT_BY_SOFTWARE,
            AntennaSharing::Fdd => WL_VALUE | WL_BY_SOFTWARE,
        }
    }
}

impl Chip {
    /// Writes `value` into the bits of `mask` (a read-modify-write unless the mask is the whole word).
    pub(crate) fn write32_mask(&self, address: u32, mask: u32, value: u32) -> Result<(), String> {
        let bits = (value << shift_of(mask)) & mask;
        if mask == u32::MAX {
            return self.write32(address, bits);
        }
        let old = self.read32_mac(address)?;
        self.write32(address, (old & !mask) | bits)
    }

    pub(crate) fn read32_mask(&self, address: u32, mask: u32) -> Result<u32, String> {
        Ok((self.read32_mac(address)? & mask) >> shift_of(mask))
    }

    pub(crate) fn write8_mask(&self, address: u32, mask: u8, value: u8) -> Result<(), String> {
        let bits = (value << mask.trailing_zeros()) & mask;
        let old = self.read8(address)?;
        self.write8(address, (old & !mask) | bits)
    }

    /// Reads a register of the crystal block (an indirect access through 0x270).
    pub(crate) fn xtal_si_read(&self, offset: u8) -> Result<u8, String> {
        self.write32(XTAL_SI_CTRL, u32::from(offset) | 1 << 24 | 1 << 31)?;
        let value = self.poll32(XTAL_SI_CTRL, 1 << 31, 0, Duration::from_millis(50))?;
        Ok((value >> 8) as u8)
    }

    fn check_dmac(&self) -> Result<(), String> {
        let value = self.read32(DMAC_FUNC_EN)?;
        let want = MAC_FUNC_EN | DMAC_FUNC_EN_BIT;
        if value == DEAD || value == 0xeaea_eaea || value & want != want {
            return Err(format!("DMAC not on: 0x8400 = {value:08x}"));
        }
        Ok(())
    }

    fn check_cmac(&self) -> Result<(), String> {
        let value = self.read32_mac(CMAC_FUNC_EN)?;
        if value == DEAD || value == 0xeaea_eaea || value & CMAC_EN == 0 {
            return Err(format!("CMAC not on: 0xC000 = {value:08x}"));
        }
        Ok(())
    }
}

// ---- Registers ----

const XTAL_SI_CTRL: u32 = 0x0270;
const SYS_FUNC_EN: u32 = 0x0002;
const SPS_DIG_ON_CTRL0: u32 = 0x0200;
const WLRF_CTRL: u32 = 0x02f0;
const AFC_AFEDIG: u32 = 1 << 17;
const GPIO_MUXCFG: u32 = 0x0040;
const SYS_SDIO_CTRL: u32 = 0x0070;
const USB3_MAC_NPI_CONFIG_INTF_0: u32 = 0x1114;
const USB_ENDPOINT_0: u32 = 0x1060;
const USB_ENDPOINT_2: u32 = 0x1068;
const PHYREG_SET: u32 = 0x8040;
const DMAC_FUNC_EN: u32 = 0x8400;
const DMAC_CLK_EN: u32 = 0x8404;
const DMAC_ERR_IMR: u32 = 0x8520;
const RXAGG_0: u32 = 0x8900;
const RXDMA_SETTING: u32 = 0x8908;
const HCI_FC_CTRL: u32 = 0x8a00;
const CH_PAGE_CTRL: u32 = 0x8a04;
const ACH0_PAGE_CTRL: u32 = 0x8a10;
const ACH0_PAGE_INFO: u32 = 0x8a50;
const PUB_PAGE_INFO3: u32 = 0x8a8c;
const PUB_PAGE_CTRL1: u32 = 0x8a90;
const PUB_PAGE_CTRL2: u32 = 0x8a94;
const PUB_PAGE_INFO1: u32 = 0x8a98;
const PUB_PAGE_INFO2: u32 = 0x8a9c;
const WP_PAGE_CTRL1: u32 = 0x8aa0;
const WP_PAGE_CTRL2: u32 = 0x8aa4;
const WDE_PKTBUF_CFG: u32 = 0x8c08;
const WDE_QTA0_CFG: u32 = 0x8c40;
const WDE_INI_STATUS: u32 = 0x8d00;
const PLE_PKTBUF_CFG: u32 = 0x9008;
const PLE_QTA0_CFG: u32 = 0x9040;
const PLE_INI_STATUS: u32 = 0x9100;
const WDRLS_CFG: u32 = 0x9408;
const RLSRPT0_CFG0: u32 = 0x9410;
const RLSRPT0_CFG1: u32 = 0x9414;
const MPDU_PROC: u32 = 0x9c00;
const ACTION_FWD0: u32 = 0x9c04;
const TF_FWD: u32 = 0x9c14;
const HW_RPT_FWD: u32 = 0x9c18;
const CUT_AMSDU_CTRL: u32 = 0x9c40;
const SEC_ENG_CTRL: u32 = 0x9d00;
const SEC_MPDU_PROC: u32 = 0x9d04;
const SS_CTRL: u32 = 0x9e10;
const CMAC_FUNC_EN: u32 = 0xc000;
const CK_EN: u32 = 0xc004;
const TX_SUB_CARRIER_VALUE: u32 = 0xc088;
const PTCL_RRSR1: u32 = 0xc090;
const CMAC_ERR_IMR: u32 = 0xc160;
const PREBKF_CFG_0: u32 = 0xc338;
const PREBKF_CFG_1: u32 = 0xc33c;
const CCA_CFG_0: u32 = 0xc340;
const CCA_CONTROL: u32 = 0xc390;
const SCH_EXT_CTRL: u32 = 0xc3fc;
const PTCL_COMMON_SETTING_0: u32 = 0xc600;
const AGG_LEN_VHT_0: u32 = 0xc618;
const PTCLRPT_FULL_HDL: u32 = 0xc660;
const RXDMA_CTRL_0: u32 = 0xc804;
const TCR0: u32 = 0xca00;
const TXD_FIFO_CTRL: u32 = 0xca1c;
const RSP_CHK_SIG: u32 = 0xcc00;
const TRXPTCL_RESP_0: u32 = 0xcc04;
const TRXPTCL_RRSR_CTL_0: u32 = 0xcc08;
const MAC_LOOPBACK: u32 = 0xcc20;
const WMAC_NAV_CTL: u32 = 0xcc80;
const RXTRIG_TEST_USER_2: u32 = 0xccb0;
const RCR: u32 = 0xce00;
const DLK_PROTECT_CTL: u32 = 0xce02;
const PLCP_HDR_FLTR: u32 = 0xce04;
pub const RX_FLTR_OPT: u32 = 0xce20;
const CTRL_FLTR: u32 = 0xce24;
const MGNT_FLTR: u32 = 0xce28;
const DATA_FLTR: u32 = 0xce2c;
const ADDR_CAM_CTRL: u32 = 0xce34;
const RESPBA_CAM_CTRL: u32 = 0xce3c;
const PPDU_STAT: u32 = 0xce40;
const RX_SR_CTRL: u32 = 0xce4a;
const BSSID_SRC_CTRL: u32 = 0xce4b;
const WL_PRI_MSK: u32 = 0xda10;
const BTC_BREAK_TABLE: u32 = 0xda2c;
const BTC_BT_COEX_MSK_TABLE: u32 = 0xda30;
const BT_COEX_CFG_2: u32 = 0xda34;
const CSR_MODE: u32 = 0xda40;
const TDMA_MODE: u32 = 0xda4c;
const BT_COEX_CFG_5: u32 = 0xda6c;
const LTE_CTRL: u32 = 0xdaf0;
const LTE_WDATA: u32 = 0xdaf4;
const LTE_RDATA: u32 = 0xdaf8;
const LTE_SW_CFG_1: u32 = 0x38;
const LTE_SW_CFG_2: u32 = 0x3c;

const MAC_FUNC_EN: u32 = 1 << 30;
const DMAC_FUNC_EN_BIT: u32 = 1 << 29;
const DLE_WDE_EN: u32 = 1 << 26;
const DLE_PLE_EN: u32 = 1 << 23;
const CMAC_EN: u32 = 1 << 30;

/// The receive filter Linux starts from (`DEFAULT_AX_RX_FLTR`): own address, broadcast and multicast, address
/// CAM matches, power management and FTM requests, user-ID filter 3, beacon check.
pub const DEFAULT_RX_FLTR: u32 = 0x0300_44be;
const RX_FLTR_SNIFFER: u32 = 1 << 0;
const RX_FLTR_A1_MATCH: u32 = 1 << 1;
const RX_FLTR_BC: u32 = 1 << 2;
const RX_FLTR_MC: u32 = 1 << 3;
const RX_FLTR_UC_CAM: u32 = 1 << 4;
const RX_FLTR_BC_CAM: u32 = 1 << 5;
const RX_FLTR_BCN_CHK: u32 = 1 << 7;
/// The bits of the filter register that are filter options (the others hold the MPDU length limit).
const RX_FLTR_CFG_MASK: u32 = !0x003f_0000;

// ---- Packet memories ("DLE") and host flow control ("HFC") for normal work, USB 2 ----

/// The WDE memory: 64-byte pages, linked and unlinked page counts.
const WDE_PAGES: (u32, u32) = (220, 36);
/// The PLE memory: 128-byte pages, linked and unlinked page counts.
const PLE_PAGES: (u32, u32) = (1396, 12);
/// WDE quotas, min = max: host interface, Wi-Fi CPU, packet input, CPU I/O.
const WDE_QUOTA: [(u32, u32); 4] = [(210, 210), (2, 2), (0, 0), (8, 8)];
/// PLE quotas (min, max): CMAC0 TX, CMAC1 TX, C2H, H2C, Wi-Fi CPU, MPDU processing, CMAC0 DMA (the receive
/// buffer), CMAC1 DMA, BB reports, WD release, CPU I/O.
const PLE_QUOTA: [(u32, u32); 11] =
    [(858, 858), (0, 0), (16, 32), (48, 48), (4, 37), (13, 13), (370, 403), (0, 0), (32, 65), (14, 14), (8, 24)];
/// The DMA channels in use (ACH0-3, band-0 management and high queues) with their page limits.
const HFC_CHANNELS: [u32; 6] = [0, 1, 2, 3, 8, 9];
const HFC_CH_MIN: u32 = 18;
const HFC_CH_MAX: u32 = 210;
const HFC_PUB: u32 = 210;

impl Chip {
    fn dle_init_scc(&self) -> Result<(), String> {
        self.check_dmac()?;
        self.clear32(DMAC_FUNC_EN, DLE_WDE_EN | DLE_PLE_EN)?;
        // The 8851B needs its AXI DMA clock with the packet memories.
        self.set32(DMAC_CLK_EN, 1 << 26 | 1 << 23 | 1 << 9)?;
        let wde = self.read32(WDE_PKTBUF_CFG)?;
        self.write32(WDE_PKTBUF_CFG, (wde & !(0x3 | 0x3f << 8 | 0x1fff << 16)) | WDE_PAGES.0 << 16)?;
        // PLE starts after the WDE pages, in units of 8 KiB.
        let bound = (WDE_PAGES.0 + WDE_PAGES.1) * 64 / 8192;
        let ple = self.read32(PLE_PKTBUF_CFG)?;
        self.write32(PLE_PKTBUF_CFG, (ple & !(0x3 | 0x3f << 8 | 0x1fff << 16)) | 1 | bound << 8 | PLE_PAGES.0 << 16)?;
        for (i, (min, max)) in [0u32, 1, 3, 4].into_iter().zip(WDE_QUOTA) {
            self.write32(WDE_QTA0_CFG + 4 * i, min | max << 16)?;
        }
        for (i, (min, max)) in PLE_QUOTA.into_iter().enumerate() {
            self.write32(PLE_QTA0_CFG + 4 * i as u32, min | max << 16)?;
        }
        self.set32(DMAC_FUNC_EN, DLE_WDE_EN | DLE_PLE_EN)?;
        self.poll32(WDE_INI_STATUS, 0b11, 0b11, Duration::from_millis(100))?;
        self.poll32(PLE_INI_STATUS, 0b11, 0b11, Duration::from_millis(100))?;
        Ok(())
    }

    fn hfc_init_scc(&self) -> Result<(), String> {
        self.check_dmac()?;
        self.clear32(HCI_FC_CTRL, 1 << 0 | 1 << 3)?;
        for ch in HFC_CHANNELS {
            self.write32(ACH0_PAGE_CTRL + 4 * ch, HFC_CH_MIN | HFC_CH_MAX << 16)?;
        }
        self.write32(PUB_PAGE_CTRL1, HFC_PUB)?;
        self.write32(WP_PAGE_CTRL2, 0)?;
        // Pre-costs: 9 pages per data packet, 32 per command, 64 and 24 per WD page; "full" at 1 everywhere.
        self.write32(CH_PAGE_CTRL, 9 | 32 << 16)?;
        self.write32(PUB_PAGE_CTRL2, HFC_PUB)?;
        self.write32(WP_PAGE_CTRL1, 64 | 24 << 16)?;
        let fc = self.read32(HCI_FC_CTRL)?;
        let mode_stf = 1u32;
        let fc = (fc & !(0x6 | 0x30 | 0xc0 | 0x300 | 0xc00)) | mode_stf << 1 | 1 << 4 | 1 << 6 | 1 << 8 | 1 << 10;
        self.write32(HCI_FC_CTRL, fc)?;
        self.set32(HCI_FC_CTRL, 1 << 0 | 1 << 3)?;
        std::thread::sleep(Duration::from_micros(10));
        for ch in HFC_CHANNELS {
            self.read32(ACH0_PAGE_INFO + 4 * ch)?;
        }
        let g0_used = self.read32(PUB_PAGE_INFO1)? & 0x1fff;
        let g1_used = (self.read32(PUB_PAGE_INFO1)? >> 16) & 0x1fff;
        let pub_aval = self.read32(PUB_PAGE_INFO2)? & 0x1fff;
        self.read32(PUB_PAGE_INFO3)?;
        if g0_used + g1_used + pub_aval != HFC_PUB {
            return Err(format!("flow control pages do not add up: used {g0_used}+{g1_used}, free {pub_aval}"));
        }
        Ok(())
    }

    fn dmac_init(&self) -> Result<(), String> {
        self.dle_init_scc().map_err(|e| format!("packet memories: {e}"))?;
        self.hfc_init_scc().map_err(|e| format!("flow control: {e}"))?;
        // Station scheduler.
        self.check_dmac()?;
        self.set8(SS_CTRL, 1)?;
        self.poll32(SS_CTRL, 1 << 31, 1 << 31, Duration::from_millis(100))
            .map_err(|e| format!("station scheduler: {e}"))?;
        self.set32(SS_CTRL, 1 << 29)?;
        self.clear32(SS_CTRL, 1 << 28)?;
        // MPDU processing: action and trigger frames forwarded as Linux sets them, FCS appended.
        self.write32(ACTION_FWD0, 0x02a9_5a95)?;
        self.write32(TF_FWD, 0x0000_aa55)?;
        self.set32(MPDU_PROC, 1 << 0 | 1 << 1)?;
        self.write32(CUT_AMSDU_CTRL, 0x010e_05f0)?;
        // Security engine: clocks and hardware encryption/decryption on, no partial TX mode.
        let sec = self.read32(SEC_ENG_CTRL)?;
        self.write32(SEC_ENG_CTRL, (sec | 0x400 | 0x200 | 0x100 | 0x1 | 0x2 | 0x8 | 0x4) & !0x800)?;
        self.set32(SEC_MPDU_PROC, 0x2 | 0x1)?;
        Ok(())
    }

    fn cmac_init(&self) -> Result<(), String> {
        self.check_cmac()?;
        // Scheduler.
        self.write32_mask(PREBKF_CFG_1, 0x7f, 0x47)?;
        self.set32(SCH_EXT_CTRL, 1 << 1)?;
        self.clear32(CCA_CFG_0, 1 << 5)?;
        self.write32_mask(PREBKF_CFG_0, 0x1f, 0x18)?;
        // Address CAM cleared.
        self.set32(ADDR_CAM_CTRL, 0x7f << 16 | 1 << 8 | 1)?;
        let deadline = std::time::Instant::now() + Duration::from_millis(100);
        while self.read16(ADDR_CAM_CTRL)? & (1 << 8) != 0 {
            if std::time::Instant::now() >= deadline {
                return Err("the address CAM did not clear".into());
            }
        }
        // Receive filters: every frame type to the host; the default options; PLCP header checks.
        for reg in [MGNT_FLTR, CTRL_FLTR, DATA_FLTR] {
            self.write32(reg, 0x5555_5555)?;
        }
        self.write32(RX_FLTR_OPT, DEFAULT_RX_FLTR)?;
        self.write16(PLCP_HDR_FLTR, 0x7f)?;
        // CCA control.
        let cca = self.read32_mac(CCA_CONTROL)?;
        let set = 0x4000_0000 | 0x2000_0000 | 0x1000_0000 | 0x0100_0000 | 0x0020_0000 | 0x0001_0000 | 0xff;
        let clear = 0x8000_0000
            | 0x0800_0000
            | 0x0400_0000
            | 0x0200_0000
            | 0x0008_0000
            | 0x0004_0000
            | 0x0002_0000
            | 0x100
            | 0x0010_0000;
        self.write32(CCA_CONTROL, (cca | set) & !clear)?;
        self.set32(RSP_CHK_SIG, 0x0008_0000 | 0x0010_0000 | 0x0020_0000)?;
        self.set32(TRXPTCL_RESP_0, 0x1000_0000 | 0x0800_0000 | 0x0400_0000 | 0x0200_0000 | 0x0100_0000 | 0x0080_0000)?;
        // NAV.
        self.set32(WMAC_NAV_CTL, 0x0002_0000 | 0x0001_0000 | 0x0400_0000)?;
        self.write32_mask(WMAC_NAV_CTL, 0xff00, 0xc4)?;
        // Spatial reuse off, BSS colour from the PLCP.
        self.clear8(RX_SR_CTRL, 1)?;
        self.set8(BSSID_SRC_CTRL, 1)?;
        // TMAC.
        self.clear32(MAC_LOOPBACK, 1)?;
        self.write32_mask(TCR0, 0x007f_0000, 6)?;
        self.write32_mask(TXD_FIFO_CTRL, 0xf000, 7)?;
        self.write32_mask(TXD_FIFO_CTRL, 0x0f00, 7)?;
        // TRX protocol: SIFS for CCK and OFDM, trigger FCS check, response rate settings.
        let resp = self.read32_mac(TRXPTCL_RESP_0)?;
        self.write32(TRXPTCL_RESP_0, (resp & !0xffff) | 0x0a | 0x11 << 8)?;
        self.set32(RXTRIG_TEST_USER_2, 1 << 20)?;
        self.write32_mask(TRXPTCL_RRSR_CTL_0, 0x200, 0)?;
        self.write32_mask(TRXPTCL_RRSR_CTL_0, 0xc00, 2)?;
        // RMAC: BA CAM reset, deadlock protection, one channel, the longest MPDU the receive quota holds.
        self.write32_mask(RESPBA_CAM_CTRL, 0x3, 2)?;
        let deadline = std::time::Instant::now() + Duration::from_millis(100);
        while self.read32_mask(RESPBA_CAM_CTRL, 0x3)? != 0 {
            if std::time::Instant::now() >= deadline {
                eprintln!("  warning: the BA CAM did not reset");
                break;
            }
        }
        self.set8(RESPBA_CAM_CTRL, 1 << 2)?;
        let dlk = self.read16(DLK_PROTECT_CTL)?;
        self.write16(DLK_PROTECT_CTL, (dlk & !0xfff0) | 15 << 4 | 32 << 8)?;
        self.write8_mask(RCR, 0xf, 1)?;
        let rx_quota = PLE_QUOTA[6].0.min(127);
        let max_len = (rx_quota * 128).min(11454 + 512) / 512;
        self.write32_mask(RX_FLTR_OPT, 0x003f_0000, max_len)?;
        self.clear8(PLCP_HDR_FLTR, 1 << 4)?;
        // Common: no TX sub-carrier, response rates OFDM and CCK.
        self.clear32(TX_SUB_CARRIER_VALUE, 0xfff)?;
        self.write32_mask(PTCL_RRSR1, 0xf00, 3)?;
        // PTCL.
        self.set8(PTCL_COMMON_SETTING_0, 0x3)?;
        self.clear8(PTCL_COMMON_SETTING_0, 0x1c)?;
        self.write8_mask(PTCLRPT_FULL_HDL, 0x30, 1)?;
        self.write32_mask(AGG_LEN_VHT_0, 0xfffff, 0x3ff80)?;
        // CMAC DMA: no "full mode" for the receive pointers.
        self.clear8(RXDMA_CTRL_0, 0x3f)?;
        Ok(())
    }

    /// Turns the baseband and the RF front end on (the 8851B way).
    pub fn enable_bb_rf(&self) -> Result<(), String> {
        self.set8(SYS_FUNC_EN, 0x3)?;
        self.set32(WLRF_CTRL, AFC_AFEDIG)?;
        self.clear32(WLRF_CTRL, AFC_AFEDIG)?;
        self.set32(WLRF_CTRL, AFC_AFEDIG)?;
        self.xtal_si_write(0x80, 0xc7, 0xff)?;
        self.xtal_si_write(0x81, 0xc7, 0xff)?;
        self.write8(PHYREG_SET, 0xe)?;
        Ok(())
    }

    pub fn disable_bb_rf(&self) -> Result<(), String> {
        self.clear32(WLRF_CTRL, AFC_AFEDIG)?;
        self.clear8(SYS_FUNC_EN, 0x3)?;
        let s0 = self.xtal_si_read(0x80)?;
        self.xtal_si_write(0x80, s0 & !0x7, 0xff)?;
        let s1 = self.xtal_si_read(0x81)?;
        self.xtal_si_write(0x81, s1 & !0x7, 0xff)?;
        Ok(())
    }

    /// The MAC set up for normal work, as Linux does after the firmware download (`rtw89_mac_init` from
    /// `enable_bb_rf` on). Sends no firmware command.
    pub fn mac_init(&self) -> Result<(), String> {
        self.enable_bb_rf()?;
        // System: DMAC and CMAC functions and clocks.
        self.write32(
            DMAC_FUNC_EN,
            MAC_FUNC_EN
                | DMAC_FUNC_EN_BIT
                | 1 << 16
                | 1 << 18
                | 1 << 19
                | 1 << 20
                | 1 << 21
                | 1 << 22
                | 1 << 24
                | 1 << 25
                | 1 << 27
                | 1 << 28
                | 1 << 31,
        )?;
        self.write32(DMAC_CLK_EN, 1 << 16 | 1 << 18 | 1 << 19 | 1 << 20 | 1 << 24 | 1 << 25 | 1 << 27 | 1 << 17)?;
        self.set32(CK_EN, 1 << 30 | 0x3f)?;
        self.set32(CMAC_FUNC_EN, 1 << 31 | 1 << 30 | 1 << 29 | 1 << 28 | 0x3f)?;
        self.set32(SPS_DIG_ON_CTRL0, 0xe000)?;
        // Data path.
        self.dmac_init()?;
        self.cmac_init()?;
        self.write32(DMAC_ERR_IMR, 0xffff_ffff)?;
        self.write32(CMAC_ERR_IMR, 0xffff_ffff)?;
        // Release reports: store-and-forward mode, no filter, 30 per report, 255 timeout.
        self.write32_mask(WDRLS_CFG, 0x3, 1)?;
        self.clear32(RLSRPT0_CFG0, 0x0f00_0000)?;
        self.write32_mask(RLSRPT0_CFG1, 0xff, 30)?;
        self.write32_mask(RLSRPT0_CFG1, 0x00ff_0000, 255)?;
        // USB: high-speed bulk size, one packet per OUT endpoint, receive aggregation (up to 20 KiB, 1 ms).
        self.clear32(USB3_MAC_NPI_CONFIG_INTF_0, 1 << 31)?;
        self.write8(RXDMA_SETTING, 1)?;
        for ep in [5u8, 6, 7, 9, 10, 11, 12] {
            self.write8_mask(USB_ENDPOINT_0, 0xf, ep)?;
            self.write8(USB_ENDPOINT_2 + 1, 1)?;
        }
        self.write32(RXAGG_0, 0x8000_2005)?;
        Ok(())
    }

    /// Writes a register of the coexistence ("LTE") block.
    fn lte_write(&self, offset: u32, value: u32) -> Result<(), String> {
        self.poll8(LTE_CTRL + 3, 1 << 5, 1 << 5, Duration::from_millis(50))?;
        self.write32(LTE_WDATA, value)?;
        self.write32(LTE_CTRL, 0xc00f_0000 | offset)
    }

    pub(crate) fn lte_read(&self, offset: u32) -> Result<u32, String> {
        self.poll8(LTE_CTRL + 3, 1 << 5, 1 << 5, Duration::from_millis(50))?;
        self.write32(LTE_CTRL, 0x800f_0000 | offset)?;
        self.read32(LTE_RDATA)
    }

    /// The packet-traffic arbitration between Wi-Fi and Bluetooth set up as Linux does (`rtw89_mac_coex_init`,
    /// Realtek mode, inner direction; the 8851B's TX/RX masks for a shared antenna), then the antenna given to
    /// Wi-Fi by software: grant for Wi-Fi forced on, for Bluetooth forced off, control path to Wi-Fi.
    pub fn coex_wifi_only(&self) -> Result<(), String> {
        self.set8(GPIO_MUXCFG, 1 << 5)?;
        self.set8(BT_COEX_CFG_2 + 1, 1)?;
        self.set8(CSR_MODE, 0x4 | 0x8)?;
        self.set8(CSR_MODE + 2, 1)?;
        let cca = self.read16(CCA_CFG_0)?;
        self.write16(CCA_CFG_0, (cca | 1 << 5) & !(1 << 9))?;
        let cfg2 = self.lte_read(LTE_SW_CFG_2)?;
        self.lte_write(LTE_SW_CFG_2, cfg2 & (1 << 8))?;
        let mux = self.read8(GPIO_MUXCFG)?;
        self.write8(GPIO_MUXCFG, mux & !0xc0)?;
        self.set8(TDMA_MODE, 1)?;
        let rate = self.read8(BT_COEX_CFG_5)?;
        self.write8(BT_COEX_CFG_5, (rate & !0x3f) | 5)?;
        let mux1 = self.read8(GPIO_MUXCFG + 1)?;
        self.write8(GPIO_MUXCFG + 1, (mux1 & !(1 << 2)) | 1 << 1)?;
        // Wi-Fi TX responses and beacons at high priority.
        self.set32(BTC_BT_COEX_MSK_TABLE, 1 << 3)?;
        self.set32(WL_PRI_MSK, 1 << 8)?;
        // RF path A: no grant debug; the TX/RX masks while Bluetooth holds the grant (shared antenna: groups 3-5).
        self.rf_write(0x02, 0xfffff, 0)?;
        self.rf_write(0xef, 0xfffff, 1 << 17)?;
        for (group, value) in [(3u32, 0x5ff), (5, 0x5df), (4, 0x55f)] {
            self.rf_write(0x33, 0xfffff, group)?;
            self.rf_write(0x3f, 0xfffff, value)?;
        }
        self.rf_write(0xef, 0xfffff, 0)?;
        self.write32(BTC_BREAK_TABLE, 0xf0ff_ffff)?;
        self.set32(CSR_MODE, 1 << 16 | 1 << 2)?;
        self.share_antenna(AntennaSharing::WifiOnly)?;
        let ctrl = self.read8(SYS_SDIO_CTRL + 3)?;
        self.write8(SYS_SDIO_CTRL + 3, ctrl | 1 << 2)?;
        Ok(())
    }

    /// Who may use the shared antenna (path S0), through the grants of the coexistence block
    /// (`rtw89_mac_cfg_gnt`, as Linux's `_set_ant` sets them).
    pub fn share_antenna(&self, sharing: AntennaSharing) -> Result<(), String> {
        self.lte_write(LTE_SW_CFG_1, sharing.grants())
    }

    /// Opens the receive filter to everything, as a monitor interface with all `FIF_*` flags gets it: no address,
    /// broadcast/multicast or CAM matching, no beacon check, sniffer mode on. Frames with a bad FCS are dropped.
    pub fn rx_filter_monitor(&self) -> Result<u32, String> {
        let filter = (DEFAULT_RX_FLTR
            & !(RX_FLTR_A1_MATCH | RX_FLTR_BC | RX_FLTR_MC | RX_FLTR_UC_CAM | RX_FLTR_BC_CAM | RX_FLTR_BCN_CHK))
            | RX_FLTR_SNIFFER;
        let old = self.read32_mac(RX_FLTR_OPT)?;
        self.write32(RX_FLTR_OPT, (old & !RX_FLTR_CFG_MASK) | (filter & RX_FLTR_CFG_MASK))?;
        self.read32_mac(RX_FLTR_OPT)
    }

    /// PPDU status reports (with MAC info, PLCP header and the PHY status with the RSSI) sent to the host.
    pub fn ppdu_status(&self, on: bool) -> Result<(), String> {
        self.check_cmac()?;
        if !on {
            return self.clear32(PPDU_STAT, 1);
        }
        self.write32(PPDU_STAT, 0x1 | 0x2 | 0x8 | 0x20)?;
        self.write32_mask(HW_RPT_FWD, 0x3, 1)
    }
}

// ---- Firmware commands ----

/// The bulk OUT endpoint of firmware commands.
const H2C_ENDPOINT: u8 = 0x07;

pub const CAT_MAC: u8 = 1;
pub const CAT_OUTSRC: u8 = 2;
pub const CLASS_FW_OFLD: u8 = 9;
pub const FUNC_OFLD_CFG: u8 = 0x14;
pub const CLASS_RF_REG_A: u8 = 8;

/// Sends firmware commands: an 8-byte command header (category, class, function, sequence; length, ack
/// requests) after the 24-byte descriptor of the command channel.
pub struct H2c {
    endpoint: Endpoint<Bulk, Out>,
    sequence: u8,
}

/// The 8-byte header of a firmware command. The firmware acknowledges receipt of every fourth command and of
/// those with `rec_ack`.
pub fn h2c_header_acks(
    category: u8,
    class: u8,
    function: u8,
    sequence: u8,
    rec_ack: bool,
    done_ack: bool,
    length: usize,
) -> [u8; 8] {
    let rec_ack = rec_ack || sequence.is_multiple_of(4);
    let h0 =
        u32::from(category & 0x3) | u32::from(class & 0x3f) << 2 | u32::from(function) << 8 | u32::from(sequence) << 24;
    let h1 = ((length + 8) as u32 & 0x3fff) | if rec_ack { 1 << 14 } else { 0 } | if done_ack { 1 << 15 } else { 0 };
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&h0.to_le_bytes());
    out[4..].copy_from_slice(&h1.to_le_bytes());
    out
}

impl H2c {
    pub fn open(chip: &Chip) -> Result<Self, String> {
        let endpoint = chip
            .interface
            .endpoint::<Bulk, Out>(H2C_ENDPOINT)
            .map_err(|e| format!("cannot open endpoint {H2C_ENDPOINT:02x}: {e}"))?;
        Ok(H2c { endpoint, sequence: 0 })
    }

    pub fn send(&mut self, category: u8, class: u8, function: u8, done_ack: bool, body: &[u8]) -> Result<(), String> {
        self.send_acks(category, class, function, false, done_ack, body)
    }

    /// Sends a command asking for a receipt acknowledgement (`rec_ack`) and/or a done acknowledgement.
    pub fn send_acks(
        &mut self,
        category: u8,
        class: u8,
        function: u8,
        rec_ack: bool,
        done_ack: bool,
        body: &[u8],
    ) -> Result<(), String> {
        let mut payload =
            h2c_header_acks(category, class, function, self.sequence, rec_ack, done_ack, body.len()).to_vec();
        payload.extend_from_slice(body);
        self.sequence = self.sequence.wrapping_add(1);
        self.endpoint.submit(crate::fwdl::packet(&payload, false).into());
        let done = self.endpoint.wait_next_complete(Duration::from_secs(2)).ok_or("a command was not taken in 2 s")?;
        done.status.map_err(|e| format!("a command failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn antenna_grants_as_linux_writes_them() {
        // Wi-Fi only: Wi-Fi on by software, Bluetooth off by software (the value written since the bring-up).
        assert_eq!(AntennaSharing::WifiOnly.grants(), 0x2000 | 0x200 | 0x1000 | 0x100 | 0x4000 | 0x400);
        // Wi-Fi on 5 GHz with Bluetooth: Bluetooth's grant to the hardware.
        assert_eq!(AntennaSharing::Fdd.grants(), 0x3300);
    }

    #[test]
    fn the_offload_config_command_has_the_header_linux_builds() {
        let h = h2c_header_acks(CAT_MAC, CLASS_FW_OFLD, FUNC_OFLD_CFG, 0, false, true, 8);
        assert_eq!(h, [0x25, 0x14, 0x00, 0x00, 0x10, 0xc0, 0x00, 0x00]);
        let h = h2c_header_acks(CAT_OUTSRC, CLASS_RF_REG_A, 1, 5, false, false, 2000);
        assert_eq!(u32::from_le_bytes(h[..4].try_into().unwrap()), 0x0500_0122);
        assert_eq!(u32::from_le_bytes(h[4..].try_into().unwrap()), 2008);
    }

    #[test]
    fn the_monitor_filter_clears_the_matching_bits_and_sets_sniffer() {
        let filter = (DEFAULT_RX_FLTR
            & !(RX_FLTR_A1_MATCH | RX_FLTR_BC | RX_FLTR_MC | RX_FLTR_UC_CAM | RX_FLTR_BC_CAM | RX_FLTR_BCN_CHK))
            | RX_FLTR_SNIFFER;
        assert_eq!(filter, 0x0300_4401);
    }
}
