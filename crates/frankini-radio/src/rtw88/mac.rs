// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The MAC of the RTL8822B once its firmware runs: which bulk endpoint each queue uses, the TX FIFO's pages and
//! the H2C queue, the protocol and EDCA settings, the receive filter of a monitor, port 0's address, the MAC side
//! of a channel, and the antenna given to Wi-Fi on a board without Bluetooth.
//!
//! The values and the order follow Realtek's rtw88 driver for Linux (mac.c `rtw_mac_init`,
//! `rtw_set_trx_fifo_info`, `__priority_queue_cfg`, `init_h2c`, `rtw_drv_info_cfg`, `rtw_set_channel_mac`, usb.c
//! `rtw_usb_parse`, `rtw_usb_init_burst_pkt_len`, `rtw_usb_dynamic_rx_agg_v1`, `rtw_usb_phy_cfg`, rtw8822b.c
//! `rtw8822b_mac_init`, `page_table_8822b`, `rqpn_table_8822b`, the coexistence settings for Wi-Fi alone in
//! coex.c and rtw8822b.c, mac80211.c `rtw_ops_configure_filter`, main.c `rtw_vif_port_config`; Copyright (c)
//! 2018-2019 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use super::desc::{QSEL_BEACON, QSEL_H2C, QSEL_HIGH, QSEL_MGMT};
use super::reg::*;
use super::usb::UsbSpeed;
use super::Chip;

/// rtw88's DMA mappings.
const EXTRA: u8 = 0;
const LOW: u8 = 1;
const NORMAL: u8 = 2;
const HIGH: u8 = 3;

/// The queues' DMA mappings by the number of bulk OUT endpoints: VO, VI, BE, BK, MG, HI (`rqpn_table_8822b`).
const RQPN: [[u8; 6]; 5] = [
    [NORMAL, NORMAL, LOW, LOW, EXTRA, HIGH],
    [NORMAL, NORMAL, LOW, LOW, EXTRA, HIGH],
    [NORMAL, NORMAL, NORMAL, HIGH, HIGH, HIGH],
    [NORMAL, NORMAL, LOW, LOW, HIGH, HIGH],
    [NORMAL, NORMAL, LOW, LOW, EXTRA, HIGH],
];

/// The pages of each queue by the number of bulk OUT endpoints: high, normal, low, extra, gap
/// (`page_table_8822b`).
const PAGES: [[u16; 5]; 5] =
    [[64, 64, 64, 64, 1], [64, 64, 64, 64, 1], [64, 64, 0, 0, 1], [64, 64, 64, 0, 1], [64, 64, 64, 64, 1]];

const TXFF_SIZE: u32 = 262_144;
const RXFF_SIZE: u32 = 24_576;
const PAGE_SIZE: u32 = 128;
const PAGE_SHIFT: u32 = 7;
const C2H_PKT_BUF: u32 = 256;
const RSVD_PG_DRV_NUM: u16 = 8;
const RSVD_PG_H2C_EXTRAINFO_NUM: u16 = 24;
const RSVD_PG_H2C_STATICINFO_NUM: u16 = 8;
const RSVD_PG_H2CQ_NUM: u16 = 8;
const RSVD_PG_CPU_INSTRUCTION_NUM: u16 = 0;
const RSVD_PG_FW_TXBUF_NUM: u16 = 4;
const USB_TX_AGG_DESC_NUM: u8 = 3;

/// Which bulk OUT endpoint a TX descriptor's queue goes to (rtw88's `qsel_to_ep`), from the endpoints the
/// descriptors listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMap {
    pub out: Vec<u8>,
}

impl QueueMap {
    pub fn new(out: &[u8]) -> Result<QueueMap, String> {
        if out.is_empty() || out.len() > 4 {
            return Err(format!("{} bulk OUT endpoints, rtw88 drives 1 to 4", out.len()));
        }
        Ok(QueueMap { out: out.to_vec() })
    }

    fn rqpn(&self) -> [u8; 6] {
        RQPN[self.out.len()]
    }

    /// The DMA mapping of a queue select.
    fn mapping(&self, qsel: u8) -> Option<u8> {
        let [vo, vi, be, bk, mg, hi] = self.rqpn();
        Some(match qsel {
            0 | 3 => be,
            1 | 2 => bk,
            4 | 5 => vi,
            6 | 7 => vo,
            QSEL_BEACON | QSEL_HIGH | QSEL_H2C => hi,
            QSEL_MGMT => mg,
            _ => return None,
        })
    }

    /// The endpoint address of a queue select.
    pub fn endpoint(&self, qsel: u8) -> Result<u8, String> {
        let index = match self.mapping(qsel) {
            Some(HIGH) => 0,
            Some(NORMAL) => 1,
            Some(LOW) => 2,
            Some(EXTRA) => 3,
            _ => return Err(format!("no endpoint for queue {qsel}")),
        };
        self.out.get(index).copied().ok_or_else(|| format!("queue {qsel} maps to a missing endpoint {index}"))
    }

    /// REG_TXDMA_PQ_MAP's queue fields.
    pub fn pq_map(&self) -> u16 {
        let [vo, vi, be, bk, mg, hi] = self.rqpn().map(u16::from);
        hi << 14 | mg << 12 | bk << 10 | be << 8 | vi << 6 | vo << 4
    }
}

/// The TX FIFO's layout (rtw88's `rtw_set_trx_fifo_info` for a chip with the 3081 CPU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fifo {
    pub rsvd_boundary: u16,
    pub acq_pages: u16,
    pub fw_txbuf_addr: u16,
    pub h2cq_addr: u16,
}

impl Fifo {
    pub fn layout() -> Fifo {
        let txff_pages = (TXFF_SIZE / PAGE_SIZE) as u16;
        let rsvd_pages = RSVD_PG_DRV_NUM
            + RSVD_PG_H2C_EXTRAINFO_NUM
            + RSVD_PG_H2C_STATICINFO_NUM
            + RSVD_PG_H2CQ_NUM
            + RSVD_PG_CPU_INSTRUCTION_NUM
            + RSVD_PG_FW_TXBUF_NUM;
        let fw_txbuf_addr = txff_pages - RSVD_PG_FW_TXBUF_NUM;
        let h2cq_addr = fw_txbuf_addr - RSVD_PG_CPU_INSTRUCTION_NUM - RSVD_PG_H2CQ_NUM;
        Fifo { rsvd_boundary: txff_pages - rsvd_pages, acq_pages: txff_pages - rsvd_pages, fw_txbuf_addr, h2cq_addr }
    }

    /// The public queue's pages with `endpoints` bulk OUT endpoints.
    pub fn public_pages(&self, endpoints: usize) -> u16 {
        let [hq, nq, lq, exq, gap] = PAGES[endpoints];
        self.acq_pages - hq - nq - lq - exq - gap
    }

    /// The general information's firmware TX boundary.
    pub fn fw_tx_boundary(&self) -> u8 {
        (self.fw_txbuf_addr - self.rsvd_boundary) as u8
    }
}

/// The receive configuration of a monitor: rtw88's default (FCS, MIC, ICV and PHY status appended, broadcast,
/// multicast, physical match, VHT ACKs), with the filter opened as for FIF_OTHER_BSS, FIF_ALLMULTI and
/// FIF_BCN_PRBRESP_PROMISC (no BSSID check).
pub const MONITOR_RCR: u32 = BIT_APP_FCS
    | BIT_APP_MIC
    | BIT_APP_ICV
    | BIT_PKTCTL_DLEN
    | BIT_HTC_LOC_CTRL
    | BIT_APP_PHYSTS
    | BIT_AB
    | BIT_AM
    | BIT_APM
    | BIT_VHT_DACK
    | BIT_AAP;

impl Chip {
    /// The queues, the pages and the H2C queue (rtw88's `rtw_init_trx_cfg`).
    pub fn init_trx(&self, queues: &QueueMap, fifo: &Fifo) -> Result<(), String> {
        let endpoints = queues.out.len();
        // txdma_queue_mapping
        self.write16(REG_TXDMA_PQ_MAP, queues.pq_map())?;
        self.write8(REG_CR, 0)?;
        self.write8(REG_CR, MAC_TRX_ENABLE)?;
        self.write32(REG_H2CQ_CSR, BIT_H2CQ_FULL)?;
        self.set8(REG_TXDMA_PQ_MAP, BIT_RXDMA_ARBBW_EN)?;
        // __priority_queue_cfg
        let [hq, nq, lq, exq, _] = PAGES[endpoints];
        self.write16(REG_FIFOPAGE_INFO_1, hq)?;
        self.write16(REG_FIFOPAGE_INFO_2, lq)?;
        self.write16(REG_FIFOPAGE_INFO_3, nq)?;
        self.write16(REG_FIFOPAGE_INFO_4, exq)?;
        self.write16(REG_FIFOPAGE_INFO_5, fifo.public_pages(endpoints))?;
        self.set32(REG_RQPN_CTRL_2, BIT_LD_RQPN)?;
        self.write16(REG_FIFOPAGE_CTRL_2, fifo.rsvd_boundary)?;
        self.set8(REG_FWHW_TXQ_CTRL + 2, (BIT_EN_WR_FREE_TAIL >> 16) as u8)?;
        self.write16(REG_BCNQ_BDNY_V1, fifo.rsvd_boundary)?;
        self.write16(REG_FIFOPAGE_CTRL_2 + 2, fifo.rsvd_boundary)?;
        self.write16(REG_BCNQ1_BDNY_V1, fifo.rsvd_boundary)?;
        self.write32(REG_RXFF_BNDY, RXFF_SIZE - C2H_PKT_BUF - 1)?;
        self.write8_mask(REG_AUTO_LLT_V1, BIT_MASK_BLK_DESC_NUM as u8, USB_TX_AGG_DESC_NUM)?;
        self.write8(REG_AUTO_LLT_V1 + 3, USB_TX_AGG_DESC_NUM)?;
        self.set8(REG_TXDMA_OFFSET_CHK + 1, 1 << 1)?;
        self.set8(REG_AUTO_LLT_V1, BIT_AUTO_INIT_LLT_V1)?;
        if !self.poll(REG_AUTO_LLT_V1, u32::from(BIT_AUTO_INIT_LLT_V1), 0)? {
            return Err("the TX FIFO's link list did not initialise".into());
        }
        self.write8(REG_CR + 3, 0)?;
        // init_h2c
        let h2cq_addr = u32::from(fifo.h2cq_addr) << PAGE_SHIFT;
        let h2cq_size = u32::from(RSVD_PG_H2CQ_NUM) << PAGE_SHIFT;
        let head = (self.read32(REG_H2C_HEAD)? & 0xfffc_0000) | h2cq_addr;
        self.write32(REG_H2C_HEAD, head)?;
        let read = (self.read32(REG_H2C_READ_ADDR)? & 0xfffc_0000) | h2cq_addr;
        self.write32(REG_H2C_READ_ADDR, read)?;
        let tail = (self.read32(REG_H2C_TAIL)? & 0xfffc_0000) | (h2cq_addr + h2cq_size);
        self.write32(REG_H2C_TAIL, tail)?;
        let info = (self.read8(REG_H2C_INFO)? & 0xfc) | 0x01;
        self.write8(REG_H2C_INFO, info)?;
        let info = (self.read8(REG_H2C_INFO)? & 0xfb) | 0x04;
        self.write8(REG_H2C_INFO, info)?;
        let chk = (self.read8(REG_TXDMA_OFFSET_CHK + 1)? & 0x7f) | 0x80;
        self.write8(REG_TXDMA_OFFSET_CHK + 1, chk)?;
        let wp = self.read32(REG_H2C_PKT_WRITEADDR)? & 0x3ffff;
        let rp = self.read32(REG_H2C_PKT_READADDR)? & 0x3ffff;
        let free = if wp >= rp { h2cq_size - (wp - rp) } else { rp - wp };
        if free != h2cq_size {
            return Err(format!("the H2C queue is not empty ({free} of {h2cq_size} bytes free)"));
        }
        Ok(())
    }

    /// The protocol, EDCA and receive settings of the 8822B (`rtw8822b_mac_init`), the PHY status in the RX
    /// descriptor (`rtw_drv_info_cfg`) and the USB burst (`rtw_usb_interface_cfg`).
    pub fn mac_init(&self, speed: UsbSpeed) -> Result<(), String> {
        self.clear8(REG_SW_AMPDU_BURST_MODE_CTRL, BIT_PRE_TX_CMD)?;
        self.write8(REG_AMPDU_MAX_TIME_V1, 0x70)?;
        self.set8(REG_TX_HANG_CTRL, BIT_EN_EOF_V1)?;
        self.write32(REG_PROT_MODE_CTRL, 0xff | 0x08 << 8 | 0x20 << 16 | 0x20 << 24)?;
        self.write16(REG_BAR_MODE_CTRL + 2, 0x01 | 0x08 << 8)?;
        self.write8(REG_FAST_EDCA_VOVI_SETTING, 0x06)?;
        self.write8(REG_FAST_EDCA_VOVI_SETTING + 2, 0x06)?;
        self.write8(REG_FAST_EDCA_BEBK_SETTING, 0x06)?;
        self.write8(REG_FAST_EDCA_BEBK_SETTING + 2, 0x06)?;
        self.clear8(REG_TIMER0_SRC_SEL, BIT_TSFT_SEL_TIMER0)?;
        self.write16(REG_TXPAUSE, 0)?;
        self.write8(REG_SLOT, 0x09)?;
        self.write8(REG_PIFS, 0x19)?;
        self.write32(
            REG_SIFS,
            0x0a | 0x0e << BIT_SHIFT_SIFS_OFDM_CTX | 0x10 << BIT_SHIFT_SIFS_CCK_TRX | 0x10 << BIT_SHIFT_SIFS_OFDM_TRX,
        )?;
        self.write16(REG_EDCA_VO_PARAM + 2, 0x186)?;
        self.write16(REG_EDCA_VI_PARAM + 2, 0x3bc)?;
        self.write32(REG_RD_NAV_NXT, 0x05 | 0x1b << 16)?;
        self.write16(REG_RXTSF_OFFSET_CCK, 0x30 | 0x30 << 8)?;
        self.set8(REG_BCN_CTRL, BIT_EN_BCN_FUNCTION)?;
        self.write32(REG_TBTT_PROHIBIT, 0x04 | 0x064 << BIT_SHIFT_TBTT_HOLD_TIME_AP)?;
        self.write8(REG_DRVERLYINT, 0x04)?;
        self.write8(REG_BCNDMATIM, 0x02)?;
        self.clear8(REG_TX_PTCL_CTRL + 1, (BIT_SIFS_BK_EN >> 8) as u8)?;
        self.write16(REG_RXFLTMAP0, 0xffff)?;
        self.write16(REG_RXFLTMAP1, 0x0fff)?;
        self.write16(REG_RXFLTMAP2, 0xffff)?;
        self.write32(REG_RCR, 0xe400_220e)?;
        self.write8(REG_RX_PKT_LIMIT, (12288 >> 9) as u8)?;
        self.write8(REG_TCR + 2, 0x30)?;
        self.write8(REG_TCR + 1, 0x30)?;
        self.write32(REG_WMAC_OPTION_FUNCTION + 8, 0xb081_0041)?;
        self.write8(REG_WMAC_OPTION_FUNCTION + 4, 0x98)?;
        self.set8(REG_SND_PTCL_CTRL, BIT_DIS_CHK_VHTSIGB_CRC)?;
        // rtw_drv_info_cfg
        self.write8(REG_RX_DRVINFO_SZ, super::desc::PHY_STATUS_SIZE as u8)?;
        let bndy = (self.read8(REG_TRXFF_BNDY + 1)? & 0xf0) | 0x0f;
        self.write8(REG_TRXFF_BNDY + 1, bndy)?;
        self.set32(REG_RCR, BIT_APP_PHYSTS)?;
        self.clear32(REG_WMAC_OPTION_FUNCTION + 4, (1 << 8) | (1 << 9))?;
        // rtw_usb_init_burst_pkt_len
        let burst = match speed {
            UsbSpeed::Super => BIT_DMA_BURST_SIZE_1024,
            UsbSpeed::High => BIT_DMA_BURST_SIZE_512,
            UsbSpeed::Other => BIT_DMA_BURST_SIZE_64,
        };
        self.write8(REG_RXDMA_MODE, BIT_DMA_BURST_CNT | BIT_DMA_MODE | burst << BIT_DMA_BURST_SIZE_SHIFT)?;
        self.set16(REG_TXDMA_OFFSET_CHK, BIT_DROP_DATA_EN)
    }

    /// The USB 3 PHY parameter of cut D (rtw88's `rtw_usb_phy_cfg`; the USB 2 table of the 8822B is empty).
    pub fn usb_phy_cfg(&self, speed: UsbSpeed, cut: u8) -> Result<(), String> {
        if speed == UsbSpeed::Super && cut == 3 {
            self.usb3_phy_write(0x01, 0xa841)?;
        }
        Ok(())
    }

    /// RX aggregation in the USB transfers (rtw88's `rtw_usb_dynamic_rx_agg_v1`): off gives each frame its own
    /// transfer at once, as rtw88 runs without traffic; on batches them (up to 5 pages, timeout 0x20).
    pub fn set_rx_aggregation(&self, on: bool) -> Result<(), String> {
        self.set8(REG_TXDMA_PQ_MAP, BIT_RXDMA_AGG_EN)?;
        self.clear8(REG_RXDMA_AGG_PG_TH + 3, 1 << 7)?;
        let (size, timeout) = if on { (0x5u16, 0x20u16) } else { (0, 1) };
        self.write16(REG_RXDMA_AGG_PG_TH, size | timeout << 8)
    }

    /// Port 0's address and BSSID, and its beacon functions on (the TSF counts), as for a station not linked:
    /// the chip then acknowledges unicast frames to `mac`.
    pub fn set_port(&self, mac: [u8; 6], bssid: [u8; 6]) -> Result<(), String> {
        self.write(REG_MACID, &mac)?;
        self.write(REG_BSSID, &bssid)?;
        // net_type 0 (no link) in REG_CR bits 17-16.
        self.write32_mask(REG_CR, 0x30000, 0)?;
        self.write8(REG_BCN_CTRL, BIT_EN_BCN_FUNCTION)
    }

    /// Opens the receive filter as a monitor: every frame, control frames included.
    pub fn monitor_filter(&self) -> Result<(), String> {
        self.write16(REG_RXFLTMAP0, 0xffff)?;
        self.write16(REG_RXFLTMAP1, 0xffff)?;
        self.write16(REG_RXFLTMAP2, 0xffff)?;
        self.write32(REG_RCR, MONITOR_RCR)
    }

    /// The MAC side of a channel (rtw88's `rtw_set_channel_mac`): the sub-channel of 20 and 40 MHz frames inside
    /// the width (`primary`: 0 at 20 MHz, 1 upper, 2 lower, 3 upmost, 4 lowest), the MAC's RF mode.
    pub fn set_channel_mac(&self, channel: u8, bw: crate::phy::Bandwidth, primary: u8) -> Result<(), String> {
        self.write8(REG_DATA_SC, data_sc(bw, primary))?;
        let mode = match bw {
            crate::phy::Bandwidth::Mhz20 => 0,
            crate::phy::Bandwidth::Mhz40 => BIT_RFMOD_40M,
            crate::phy::Bandwidth::Mhz80 => BIT_RFMOD_80M,
        };
        let trxptcl = (self.read32(REG_WMAC_TRXPTCL_CTL)? & !BIT_RFMOD) | mode;
        self.write32(REG_WMAC_TRXPTCL_CTL, trxptcl)?;
        let afe = (self.read32(REG_AFE_CTRL1)? & !BIT_MAC_CLK_SEL) | MAC_CLK_HW_DEF_80M << BIT_SHIFT_MAC_CLK_SEL;
        self.write32(REG_AFE_CTRL1, afe)?;
        self.write8(REG_USTIME_TSF, MAC_CLK_SPEED)?;
        self.write8(REG_USTIME_EDCA, MAC_CLK_SPEED)?;
        let mut cck = self.read8(REG_CCK_CHECK)? & !BIT_CHECK_CCK_EN;
        if channel > 14 {
            cck |= BIT_CHECK_CCK_EN;
        }
        self.write8(REG_CCK_CHECK, cck)
    }

    /// The port-0 TSF in microseconds, its two words read so that a carry between them is not lost.
    pub fn tsf(&self) -> Result<u64, String> {
        let high = self.read32(REG_TSFTR + 4)?;
        let low = self.read32(REG_TSFTR)?;
        let high_again = self.read32(REG_TSFTR + 4)?;
        let low = if high_again != high { self.read32(REG_TSFTR)? } else { low };
        Ok(u64::from(high_again) << 32 | u64::from(low))
    }
}

/// REG_DATA_SC: the 20 MHz sub-channel in bits 3-0, at 80 MHz the 40 MHz one (9 upper, 10 lower) in bits 7-4.
pub fn data_sc(bw: crate::phy::Bandwidth, primary: u8) -> u8 {
    let sc40 = match (bw, primary) {
        (crate::phy::Bandwidth::Mhz80, 1 | 3) => 9,
        (crate::phy::Bandwidth::Mhz80, _) => 10,
        _ => 0,
    };
    (primary & 0xf) | sc40 << 4
}

/// The coexistence settings of a board without Bluetooth: the power-on part and the Wi-Fi-only part of rtw88's
/// `rtw_coex_power_on_setting` and `rtw_coex_init_hw_config(wifi_only)` for the 8822B, without the firmware
/// commands that only matter with a Bluetooth peer.
pub struct Coex {
    score_board: u16,
}

impl Coex {
    pub fn new() -> Coex {
        Coex { score_board: 0 }
    }

    fn write_scbd(&mut self, chip: &Chip, bits: u16, set: bool) -> Result<(), String> {
        let mut value = 0x2 | self.score_board;
        if set {
            value |= bits;
        } else {
            value &= !bits;
        }
        if value != self.score_board {
            self.score_board = value;
            chip.write16(REG_WIFI_BT_INFO, value | BIT_BT_INT_EN)?;
        }
        Ok(())
    }

    /// `rtw8822b_coex_cfg_rfe_type`.
    fn rfe_type(&mut self, chip: &Chip, rfe_option: u8) -> Result<(), String> {
        self.write_scbd(chip, 1 << 8, rfe_option == 2 || rfe_option == 4)?;
        chip.write8(REG_RFE_CTRL_E, 0xff)?;
        chip.write8_mask(REG_RFESEL_CTRL + 1, 0x3, 0)?;
        chip.write8_mask(REG_RFE_INV16, BIT_RFE_BUF_EN as u8, 0)?;
        chip.ltecoex_write_mask(LTE_COEX_CTRL, BIT_LTE_COEX_EN, 0)?;
        chip.ltecoex_write_mask(LTE_WL_TRX_CTRL, 0xffff, 0xffff)?;
        chip.ltecoex_write_mask(LTE_BT_TRX_CTRL, 0xffff, 0xffff)
    }

    /// `rtw8822b_coex_cfg_ant_switch` under BB software control: `to_wifi` sets the DPDT to Wi-Fi's 2.4 GHz side,
    /// else to Bluetooth's.
    fn antenna_switch(chip: &Chip, to_wifi: bool) -> Result<(), String> {
        chip.write8_mask(REG_LED_CFG + 2, (BIT_DPDT_SEL_EN >> 16) as u8, 0)?;
        chip.write8_mask(REG_LED_CFG + 3, (BIT_DPDT_WL_SEL >> 24) as u8, 1)?;
        chip.write8_mask(REG_RFE_CTRL8, 0xff, 0x77)?;
        chip.write8_mask(REG_RFE_INV8, 0x3, if to_wifi { 0x2 } else { 0x1 })
    }

    fn table(chip: &Chip) -> Result<(), String> {
        // Table case 1 (shared and non-shared antenna alike on this chip).
        chip.write32(REG_BT_COEX_TABLE0, 0x5555_5555)?;
        chip.write32(REG_BT_COEX_TABLE1, 0x5555_5555)?;
        chip.write32(REG_BT_COEX_BRK_TABLE, 0xf0ff_ffff)
    }

    /// The power-on part (after the MAC init, before the H2C information).
    pub fn power_on(&mut self, chip: &Chip, rfe_option: u8) -> Result<(), String> {
        chip.set8(REG_SYS_FUNC_EN, BIT_FEN_BB_GLB_RST | BIT_FEN_BB_RSTB)?;
        self.rfe_type(chip, rfe_option)?;
        // The path control owner: Wi-Fi when the scoreboard says Bluetooth is off, as on a board without it.
        let bt_on = chip.read16(REG_WIFI_BT_INFO)? & !BIT_BT_INT_EN & 0x2 != 0;
        let owner = (BIT_LTE_MUX_CTRL_PATH >> 24) as u8;
        if bt_on {
            chip.clear8(REG_SYS_SDIO_CTRL + 3, owner)?;
        } else {
            chip.set8(REG_SYS_SDIO_CTRL + 3, owner)?;
        }
        Self::antenna_switch(chip, false)?;
        Self::table(chip)?;
        chip.write8(0xff1a, 0)?;
        // rtw8822b_coex_cfg_gnt_debug
        chip.write8_mask(REG_PAD_CTRL1 + 2, (BIT_BTGP_SPI_EN >> 16) as u8, 0)?;
        chip.write8_mask(REG_PAD_CTRL1 + 3, (BIT_BTGP_JTAG_EN >> 24) as u8, 0)?;
        chip.write8_mask(REG_GPIO_MUXCFG + 2, (BIT_FSPI_EN >> 16) as u8, 0)?;
        chip.write8_mask(REG_PAD_CTRL1 + 1, (BIT_LED1DIS >> 8) as u8, 0)?;
        chip.write8_mask(REG_SYS_SDIO_CTRL + 3, (BIT_DBG_GNT_WL_BT >> 24) as u8, 0)
    }

    /// The Wi-Fi-only part: PTA set up, Wi-Fi's grant forced high, Bluetooth's low, the antenna to Wi-Fi.
    pub fn wifi_only(&mut self, chip: &Chip, rfe_option: u8) -> Result<(), String> {
        chip.set8(REG_BCN_CTRL, BIT_EN_BCN_FUNCTION)?;
        self.rfe_type(chip, rfe_option)?;
        // rtw8822b_coex_cfg_init
        chip.set8(REG_BCN_CTRL, BIT_EN_BCN_FUNCTION)?;
        chip.write8_mask(REG_BT_TDMA_TIME, 0x3f, 0x5)?;
        chip.write8(REG_BT_STAT_CTRL, 0x1)?;
        chip.set32(REG_GPIO_MUXCFG, BIT_BT_PTA_EN)?;
        chip.set32(REG_GPIO_MUXCFG, BIT_PO_BT_PTA_PINS)?;
        chip.set8(REG_QUEUE_CTRL, BIT_PTA_WL_TX_EN)?;
        chip.clear8(REG_QUEUE_CTRL, BIT_PTA_EDCCA_EN)?;
        chip.set16(REG_BT_COEX_V2, BIT_GNT_BT_POLARITY)?;
        // TX responses, beacons and the beacon queue at high priority.
        for bit in [3u32, 4, 27] {
            chip.write8_mask(REG_BT_COEX_TABLE_H + bit / 8, 1 << (bit % 8), 1)?;
        }
        // GNT_BT software low (1), GNT_WL software high (3).
        chip.ltecoex_write_mask(LTE_COEX_CTRL, 0xc000, 1)?;
        chip.ltecoex_write_mask(LTE_COEX_CTRL, 0x0c00, 1)?;
        chip.ltecoex_write_mask(LTE_COEX_CTRL, 0x3000, 3)?;
        chip.ltecoex_write_mask(LTE_COEX_CTRL, 0x0300, 3)?;
        chip.set8(REG_SYS_SDIO_CTRL + 3, (BIT_LTE_MUX_CTRL_PATH >> 24) as u8)?;
        Self::antenna_switch(chip, true)?;
        self.write_scbd(chip, 0x3, true)?;
        Self::table(chip)
    }
}

impl Default for Coex {
    fn default() -> Self {
        Coex::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queues_to_endpoints_as_rtw88_maps_them() {
        let four = QueueMap::new(&[0x05, 0x06, 0x07, 0x09]).unwrap();
        assert_eq!(four.endpoint(QSEL_H2C).unwrap(), 0x05, "high");
        assert_eq!(four.endpoint(QSEL_MGMT).unwrap(), 0x09, "extra");
        assert_eq!(four.endpoint(0).unwrap(), 0x07, "BE: low");
        assert_eq!(four.endpoint(6).unwrap(), 0x06, "VO: normal");
        let two = QueueMap::new(&[0x02, 0x03]).unwrap();
        assert_eq!(two.endpoint(QSEL_MGMT).unwrap(), 0x02, "with two, management goes high");
        assert_eq!(two.endpoint(0).unwrap(), 0x03);
        assert!(QueueMap::new(&[]).is_err());
        // VO normal (2), VI normal, BE low (1), BK low, MG extra (0), HI high (3).
        assert_eq!(four.pq_map(), 3 << 14 | 1 << 10 | 1 << 8 | 2 << 6 | 2 << 4);
    }

    #[test]
    fn the_fifo_layout() {
        let fifo = Fifo::layout();
        assert_eq!(fifo.rsvd_boundary, 2048 - 52);
        assert_eq!(fifo.fw_txbuf_addr, 2044);
        assert_eq!(fifo.h2cq_addr, 2036);
        assert_eq!(fifo.fw_tx_boundary(), 48);
        assert_eq!(fifo.public_pages(4), 1996 - 257);
        assert_eq!(fifo.public_pages(2), 1996 - 129);
    }

    #[test]
    fn sub_channels_of_the_awdl_channels() {
        use crate::phy::{Bandwidth, Chan};
        // 44 in 36-48: upper of the inner pair, the upper 40 MHz; 149 in 149-161: the lowest, the lower 40 MHz.
        let c44 = Chan::with_width(44, Bandwidth::Mhz80).unwrap();
        assert_eq!((c44.center(), c44.primary_index()), (42, 1));
        assert_eq!(data_sc(Bandwidth::Mhz80, c44.primary_index()), 0x91);
        let c149 = Chan::with_width(149, Bandwidth::Mhz80).unwrap();
        assert_eq!((c149.center(), c149.primary_index()), (155, 4));
        assert_eq!(data_sc(Bandwidth::Mhz80, c149.primary_index()), 0xa4);
        assert_eq!(data_sc(Bandwidth::Mhz20, 0), 0);
    }
}
