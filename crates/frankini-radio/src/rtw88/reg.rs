// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The registers and bits of the RTL8822B this driver uses, by rtw88's names (reg.h, rtw8822b.h, bf.h, fw.h,
//! mac.h; Copyright (c) 2018-2019 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under
//! BSD-3-Clause).

#![allow(dead_code)]

// ---- System ----
pub const REG_SYS_FUNC_EN: u32 = 0x0002;
pub const BIT_FEN_CPUEN: u8 = 1 << 2;
pub const BIT_FEN_BB_GLB_RST: u8 = 1 << 1;
pub const BIT_FEN_BB_RSTB: u8 = 1 << 0;
pub const REG_SYS_PW_CTRL: u32 = 0x0004;
pub const REG_SYS_CLK_CTRL: u32 = 0x0008;
pub const BIT_CPU_CLK_EN: u32 = 1 << 14;
pub const REG_RSV_CTRL: u32 = 0x001c;
pub const BIT_WLMCU_IOIF: u8 = 1 << 0;
pub const REG_RF_CTRL: u32 = 0x001f;
pub const BIT_RF_SDM_RSTB: u8 = 1 << 2;
pub const BIT_RF_RSTB: u8 = 1 << 1;
pub const BIT_RF_EN: u8 = 1 << 0;
pub const REG_AFE_CTRL1: u32 = 0x0024;
pub const BIT_MAC_CLK_SEL: u32 = (1 << 20) | (1 << 21);
pub const BIT_SHIFT_MAC_CLK_SEL: u32 = 20;
pub const MAC_CLK_HW_DEF_80M: u32 = 0;
pub const MAC_CLK_SPEED: u8 = 80;
pub const REG_EFUSE_CTRL: u32 = 0x0030;
pub const BIT_EF_FLAG: u32 = 1 << 31;
pub const BIT_SHIFT_EF_ADDR: u32 = 8;
pub const BIT_MASK_EF_ADDR: u32 = 0x3ff;
pub const BIT_MASK_EF_DATA: u32 = 0xff;
pub const REG_LDO_EFUSE_CTRL: u32 = 0x0034;
pub const BIT_MASK_EFUSE_BANK_SEL: u32 = (1 << 8) | (1 << 9);
pub const BIT_LDO25_EN: u8 = 1 << 7;
pub const REG_GPIO_MUXCFG: u32 = 0x0040;
pub const BIT_FSPI_EN: u32 = 1 << 19;
pub const BIT_PO_BT_PTA_PINS: u32 = 1 << 9;
pub const BIT_BT_PTA_EN: u32 = 1 << 5;
pub const BIT_WLRFE_4_5_EN: u32 = 1 << 2;
pub const REG_LED_CFG: u32 = 0x004c;
pub const BIT_LNAON_SEL_EN: u32 = 1 << 26;
pub const BIT_PAPE_SEL_EN: u32 = 1 << 25;
pub const BIT_DPDT_WL_SEL: u32 = 1 << 24;
pub const BIT_DPDT_SEL_EN: u32 = 1 << 23;
pub const REG_PAD_CTRL1: u32 = 0x0064;
pub const BIT_PAPE_WLBT_SEL: u32 = 1 << 29;
pub const BIT_LNAON_WLBT_SEL: u32 = 1 << 28;
pub const BIT_BTGP_JTAG_EN: u32 = 1 << 24;
pub const BIT_BTGP_SPI_EN: u32 = 1 << 20;
pub const BIT_LED1DIS: u32 = 1 << 15;
pub const REG_SYS_SDIO_CTRL: u32 = 0x0070;
pub const BIT_DBG_GNT_WL_BT: u32 = 1 << 27;
pub const BIT_LTE_MUX_CTRL_PATH: u32 = 1 << 26;
pub const REG_HCI_OPT_CTRL: u32 = 0x0074;
pub const REG_MCUFW_CTRL: u32 = 0x0080;
pub const BIT_BOOT_FSPI_EN: u32 = 1 << 20;
pub const BIT_FW_INIT_RDY: u32 = 1 << 15;
pub const BIT_FW_DW_RDY: u32 = 1 << 14;
pub const BIT_CPU_CLK_SEL: u32 = (1 << 12) | (1 << 13);
pub const BIT_DMEM_CHKSUM_OK: u32 = 1 << 6;
pub const BIT_DMEM_DW_OK: u32 = 1 << 5;
pub const BIT_IMEM_CHKSUM_OK: u32 = 1 << 4;
pub const BIT_IMEM_DW_OK: u32 = 1 << 3;
pub const BIT_MCUFWDL_EN: u32 = 1 << 0;
pub const BIT_CHECK_SUM_OK: u32 = (1 << 4) | (1 << 6);
pub const FW_READY: u32 = BIT_FW_INIT_RDY | BIT_FW_DW_RDY | BIT_IMEM_DW_OK | BIT_DMEM_DW_OK | BIT_CHECK_SUM_OK;
pub const FW_READY_MASK: u32 = 0xffff & !BIT_CPU_CLK_SEL;
pub const REG_WIFI_BT_INFO: u32 = 0x00aa;
pub const BIT_BT_INT_EN: u16 = 1 << 15;
pub const REG_PAD_CTRL2: u32 = 0x00c4;
pub const REG_WLRF1: u32 = 0x00ec;
pub const BIT_WLRF1_BBRF_EN: u32 = (1 << 24) | (1 << 25) | (1 << 26);
pub const REG_SYS_CFG1: u32 = 0x00f0;
pub const BIT_RTL_ID: u32 = 1 << 23;
pub const BIT_RF_TYPE_ID: u32 = 1 << 27;
pub const BIT_SHIFT_CHIP_VER: u32 = 12;
pub const BIT_MASK_CHIP_VER: u32 = 0xf;
pub const REG_SYS_STATUS1: u32 = 0x00f4;
pub const REG_SYS_CFG2: u32 = 0x00fc;

// ---- MAC and DMA ----
pub const REG_CR: u32 = 0x0100;
pub const BIT_ENSWBCN: u32 = 1 << 8;
pub const BIT_MACRXEN: u8 = 1 << 7;
pub const BIT_MACTXEN: u8 = 1 << 6;
pub const BIT_SCHEDULE_EN: u8 = 1 << 5;
pub const BIT_PROTOCOL_EN: u8 = 1 << 4;
pub const BIT_RXDMA_EN: u8 = 1 << 3;
pub const BIT_TXDMA_EN: u8 = 1 << 2;
pub const BIT_HCI_RXDMA_EN: u8 = 1 << 1;
pub const BIT_HCI_TXDMA_EN: u8 = 1 << 0;
pub const MAC_TRX_ENABLE: u8 = BIT_HCI_TXDMA_EN
    | BIT_HCI_RXDMA_EN
    | BIT_TXDMA_EN
    | BIT_RXDMA_EN
    | BIT_PROTOCOL_EN
    | BIT_SCHEDULE_EN
    | BIT_MACTXEN
    | BIT_MACRXEN;
pub const REG_TXDMA_PQ_MAP: u32 = 0x010c;
pub const BIT_RXDMA_ARBBW_EN: u8 = 1 << 0;
pub const BIT_RXDMA_AGG_EN: u8 = 1 << 2;
pub const REG_TRXFF_BNDY: u32 = 0x0114;
pub const REG_RXFF_BNDY: u32 = 0x011c;
pub const REG_C2HEVT: u32 = 0x01a0;
pub const REG_HMETFR: u32 = 0x01cc;
pub const REG_HMEBOX: [u32; 4] = [0x01d0, 0x01d4, 0x01d8, 0x01dc];
pub const REG_HMEBOX_EX: [u32; 4] = [0x01f0, 0x01f4, 0x01f8, 0x01fc];
pub const REG_FIFOPAGE_CTRL_2: u32 = 0x0204;
pub const BIT_BCN_VALID_V1: u16 = 1 << 15;
pub const BIT_MASK_BCN_HEAD_1_V1: u16 = 0xfff;
pub const REG_AUTO_LLT_V1: u32 = 0x0208;
pub const BIT_AUTO_INIT_LLT_V1: u8 = 1 << 0;
pub const BIT_MASK_BLK_DESC_NUM: u32 = 0xf0;
pub const REG_TXDMA_OFFSET_CHK: u32 = 0x020c;
pub const BIT_DROP_DATA_EN: u16 = 1 << 9;
pub const REG_TXDMA_STATUS: u32 = 0x0210;
pub const BTI_PAGE_OVF: u32 = 1 << 2;
pub const REG_RQPN_CTRL_2: u32 = 0x022c;
pub const BIT_LD_RQPN: u32 = 1 << 31;
pub const REG_FIFOPAGE_INFO_1: u32 = 0x0230;
pub const REG_FIFOPAGE_INFO_2: u32 = 0x0234;
pub const REG_FIFOPAGE_INFO_3: u32 = 0x0238;
pub const REG_FIFOPAGE_INFO_4: u32 = 0x023c;
pub const REG_FIFOPAGE_INFO_5: u32 = 0x0240;
pub const REG_H2C_HEAD: u32 = 0x0244;
pub const REG_H2C_TAIL: u32 = 0x0248;
pub const REG_H2C_READ_ADDR: u32 = 0x024c;
pub const REG_H2C_INFO: u32 = 0x0254;
pub const REG_RXDMA_AGG_PG_TH: u32 = 0x0280;
pub const REG_RXDMA_MODE: u32 = 0x0290;
pub const BIT_DMA_MODE: u8 = 1 << 1;
pub const BIT_DMA_BURST_CNT: u8 = 0b11 << 2;
pub const BIT_DMA_BURST_SIZE_SHIFT: u8 = 4;
pub const BIT_DMA_BURST_SIZE_64: u8 = 2;
pub const BIT_DMA_BURST_SIZE_512: u8 = 1;
pub const BIT_DMA_BURST_SIZE_1024: u8 = 0;
pub const REG_FWHW_TXQ_CTRL: u32 = 0x0420;
pub const BIT_EN_WR_FREE_TAIL: u32 = 1 << 20;
pub const REG_BCNQ_BDNY_V1: u32 = 0x0424;
pub const REG_CCK_CHECK: u32 = 0x0454;
pub const BIT_CHECK_CCK_EN: u8 = 1 << 7;
pub const REG_AMPDU_MAX_TIME_V1: u32 = 0x0455;
pub const REG_BCNQ1_BDNY_V1: u32 = 0x0456;
pub const REG_TX_HANG_CTRL: u32 = 0x045e;
pub const BIT_EN_EOF_V1: u8 = 1 << 2;
pub const REG_DATA_SC: u32 = 0x0483;
pub const REG_SW_AMPDU_BURST_MODE_CTRL: u32 = 0x04bc;
pub const BIT_PRE_TX_CMD: u8 = 1 << 6;
pub const REG_QUEUE_CTRL: u32 = 0x04c6;
pub const BIT_PTA_WL_TX_EN: u8 = 1 << 4;
pub const BIT_PTA_EDCCA_EN: u8 = 1 << 5;
pub const REG_PROT_MODE_CTRL: u32 = 0x04c8;
pub const REG_BAR_MODE_CTRL: u32 = 0x04cc;
pub const REG_EDCA_VO_PARAM: u32 = 0x0500;
pub const REG_EDCA_VI_PARAM: u32 = 0x0504;
pub const REG_PIFS: u32 = 0x0512;
pub const REG_SIFS: u32 = 0x0514;
pub const BIT_SHIFT_SIFS_OFDM_CTX: u32 = 8;
pub const BIT_SHIFT_SIFS_CCK_TRX: u32 = 16;
pub const BIT_SHIFT_SIFS_OFDM_TRX: u32 = 24;
pub const REG_SLOT: u32 = 0x051b;
pub const REG_TX_PTCL_CTRL: u32 = 0x0520;
pub const BIT_SIFS_BK_EN: u32 = 1 << 12;
pub const REG_TXPAUSE: u32 = 0x0522;
pub const REG_TBTT_PROHIBIT: u32 = 0x0540;
pub const BIT_SHIFT_TBTT_HOLD_TIME_AP: u32 = 8;
pub const REG_RD_NAV_NXT: u32 = 0x0544;
pub const REG_BCN_CTRL: u32 = 0x0550;
pub const BIT_DIS_TSF_UDT: u8 = 1 << 4;
pub const BIT_EN_BCN_FUNCTION: u8 = 1 << 3;
pub const REG_DRVERLYINT: u32 = 0x0558;
pub const REG_BCNDMATIM: u32 = 0x0559;
pub const REG_USTIME_TSF: u32 = 0x055c;
pub const REG_RXTSF_OFFSET_CCK: u32 = 0x055e;
/// The port-0 TSF, 64 bits (low word, then high word).
pub const REG_TSFTR: u32 = 0x0560;
pub const REG_TIMER0_SRC_SEL: u32 = 0x05b4;
pub const BIT_TSFT_SEL_TIMER0: u8 = (1 << 4) | (1 << 5) | (1 << 6);
pub const REG_TCR: u32 = 0x0604;
pub const REG_RCR: u32 = 0x0608;
pub const BIT_APP_FCS: u32 = 1 << 31;
pub const BIT_APP_MIC: u32 = 1 << 30;
pub const BIT_APP_ICV: u32 = 1 << 29;
pub const BIT_APP_PHYSTS: u32 = 1 << 28;
pub const BIT_VHT_DACK: u32 = 1 << 26;
pub const BIT_PKTCTL_DLEN: u32 = 1 << 20;
pub const BIT_HTC_LOC_CTRL: u32 = 1 << 14;
pub const BIT_ACRC32: u32 = 1 << 8;
pub const BIT_CBSSID_BCN: u32 = 1 << 7;
pub const BIT_CBSSID_DATA: u32 = 1 << 6;
pub const BIT_AB: u32 = 1 << 3;
pub const BIT_AM: u32 = 1 << 2;
pub const BIT_APM: u32 = 1 << 1;
pub const BIT_AAP: u32 = 1 << 0;
pub const REG_RX_PKT_LIMIT: u32 = 0x060c;
pub const REG_RX_DRVINFO_SZ: u32 = 0x060f;
/// Port 0's MAC address and BSSID.
pub const REG_MACID: u32 = 0x0610;
pub const REG_BSSID: u32 = 0x0618;
pub const REG_USTIME_EDCA: u32 = 0x0638;
pub const REG_WMAC_TRXPTCL_CTL: u32 = 0x0668;
pub const BIT_RFMOD: u32 = (1 << 7) | (1 << 8);
pub const BIT_RFMOD_80M: u32 = 1 << 8;
pub const BIT_RFMOD_40M: u32 = 1 << 7;
pub const REG_RXFLTMAP0: u32 = 0x06a0;
pub const REG_RXFLTMAP1: u32 = 0x06a2;
pub const REG_RXFLTMAP2: u32 = 0x06a4;
pub const REG_BT_COEX_TABLE0: u32 = 0x06c0;
pub const REG_BT_COEX_TABLE1: u32 = 0x06c4;
pub const REG_BT_COEX_BRK_TABLE: u32 = 0x06c8;
pub const REG_BT_COEX_TABLE_H: u32 = 0x06cc;
pub const REG_SND_PTCL_CTRL: u32 = 0x0718;
pub const BIT_DIS_CHK_VHTSIGB_CRC: u8 = 1 << 6;
pub const REG_BT_COEX_V2: u32 = 0x0762;
pub const BIT_GNT_BT_POLARITY: u16 = 1 << 12;
pub const REG_BT_STAT_CTRL: u32 = 0x0778;
pub const REG_BT_TDMA_TIME: u32 = 0x0790;
pub const REG_WMAC_OPTION_FUNCTION: u32 = 0x07d0;

// ---- The CPU, the DDMA and the H2C queue ----
pub const REG_CPU_DMEM_CON: u32 = 0x1080;
pub const BIT_WL_PLATFORM_RST: u32 = 1 << 16;
pub const BIT_DDMA_EN: u32 = 1 << 8;
pub const REG_H2C_PKT_READADDR: u32 = 0x10d0;
pub const REG_H2C_PKT_WRITEADDR: u32 = 0x10d4;
pub const REG_FW_DBG7: u32 = 0x10fc;
pub const FW_KEY_MASK: u32 = 0xffff_ff00;
pub const ILLEGAL_KEY_GROUP: u32 = 0xfaaa_aa00;
pub const REG_CR_EXT: u32 = 0x1100;
pub const REG_DDMA_CH0SA: u32 = 0x1200;
pub const REG_DDMA_CH0DA: u32 = 0x1204;
pub const REG_DDMA_CH0CTRL: u32 = 0x1208;
pub const BIT_DDMACH0_OWN: u32 = 1 << 31;
pub const BIT_DDMACH0_CHKSUM_EN: u32 = 1 << 29;
pub const BIT_DDMACH0_CHKSUM_STS: u32 = 1 << 27;
pub const BIT_DDMACH0_RESET_CHKSUM_STS: u32 = 1 << 25;
pub const BIT_DDMACH0_CHKSUM_CONT: u32 = 1 << 24;
pub const BIT_MASK_DDMACH0_DLEN: u32 = 0x3ffff;
pub const REG_H2CQ_CSR: u32 = 0x1330;
pub const BIT_H2CQ_FULL: u32 = 1 << 31;
pub const REG_FAST_EDCA_VOVI_SETTING: u32 = 0x1448;
pub const REG_FAST_EDCA_BEBK_SETTING: u32 = 0x144c;
pub const LTECOEX_ACCESS_CTRL: u32 = 0x1700;
pub const LTECOEX_WRITE_DATA: u32 = 0x1704;
pub const LTECOEX_READ_DATA: u32 = 0x1708;
pub const LTECOEX_READY: u32 = 1 << 29;
/// The LTE coexistence block's indirect registers.
pub const LTE_COEX_CTRL: u16 = 0x38;
pub const LTE_WL_TRX_CTRL: u16 = 0xa0;
pub const LTE_BT_TRX_CTRL: u16 = 0xa4;
pub const BIT_LTE_COEX_EN: u32 = 1 << 7;

/// The firmware's address windows of the TX buffer, the firmware RX buffer and the data memory.
pub const OCPBASE_TXBUF_88XX: u32 = 0x1878_0000;
pub const OCPBASE_DMEM_88XX: u32 = 0x0020_0000;

// ---- USB ----
pub const REG_USB3_PHY_ADR: u32 = 0xff0c;
pub const REG_USB3_PHY_DAT_L: u32 = 0xff0d;
pub const REG_USB3_PHY_DAT_H: u32 = 0xff0e;
pub const BIT_USB3_PHY_ADR_WR: u8 = 1 << 7;
/// The register rtw88 writes after each access to the always-on section (0x00-0xff, 0x1000-0x10ff).
pub const REG_ON_SECTION_SYNC: u32 = 0x04e0;

// ---- BB ----
pub const REG_FPGA0_RFMOD: u32 = 0x0800;
pub const REG_HTSTFWT: u32 = 0x0800;
pub const REG_RXPSEL: u32 = 0x0808;
pub const BIT_RX_PSEL_RST: u32 = (1 << 28) | (1 << 29);
pub const REG_TXPSEL: u32 = 0x080c;
pub const REG_RXCCAMSK: u32 = 0x0814;
pub const REG_CCASEL: u32 = 0x082c;
pub const REG_PDMFTH: u32 = 0x0830;
pub const REG_CCA2ND: u32 = 0x0838;
pub const REG_L1WT: u32 = 0x083c;
pub const REG_L1PKWT: u32 = 0x0840;
pub const REG_MRC: u32 = 0x0850;
pub const REG_CLKTRK: u32 = 0x0860;
pub const REG_ADCCLK: u32 = 0x08ac;
pub const REG_ADC160: u32 = 0x08c4;
pub const REG_ADC40: u32 = 0x08c8;
pub const REG_CDDTXP: u32 = 0x093c;
pub const REG_TXPSEL1: u32 = 0x0940;
pub const REG_ACBB0: u32 = 0x0948;
pub const REG_ACBBRXFIR: u32 = 0x094c;
pub const REG_ACGG2TBL: u32 = 0x0958;
pub const REG_RFE_CTRL_E: u32 = 0x0974;
pub const REG_RXSB: u32 = 0x0a00;
pub const REG_ADCINI: u32 = 0x0a04;
pub const REG_TXSF2: u32 = 0x0a24;
pub const REG_TXSF6: u32 = 0x0a28;
pub const REG_RXDESC: u32 = 0x0a2c;
pub const REG_ENTXCCK: u32 = 0x0a80;
pub const REG_AGCTR_A: u32 = 0x0c08;
pub const REG_TXDFIR: u32 = 0x0c20;
pub const REG_RXIGI_A: u32 = 0x0c50;
pub const REG_TRSW: u32 = 0x0ca0;
pub const REG_RFESEL0: u32 = 0x0cb0;
pub const REG_RFESEL8: u32 = 0x0cb4;
pub const REG_RFE_CTRL8: u32 = 0x0cb4;
pub const REG_RFECTL: u32 = 0x0cb8;
pub const REG_RFEINV: u32 = 0x0cbc;
pub const REG_RFE_INV8: u32 = 0x0cbd;
pub const REG_RFE_INV16: u32 = 0x0cbe;
pub const BIT_RFE_BUF_EN: u32 = 1 << 3;
pub const REG_AGCTR_B: u32 = 0x0e08;
pub const REG_RXIGI_B: u32 = 0x0e50;
pub const REG_ANTWT: u32 = 0x1904;
pub const REG_RFESEL_CTRL: u32 = 0x1990;
pub const REG_IQKFAILMSK: u32 = 0x1bf0;
/// The TX power index tables of paths A and B, four rates per register.
pub const REG_TXAGC: [u32; 2] = [0x1d00, 0x1d80];

// ---- RF (20-bit registers per path) ----
pub const RFREG_MASK: u32 = 0xfffff;
pub const RF_DTXLOK: u32 = 0x08;
pub const RF_LUTWA: u32 = 0x33;
pub const RF_LUTWD1: u32 = 0x3e;
pub const RF_LUTWD0: u32 = 0x3f;
pub const RF_XTALX2: u32 = 0xb8;
pub const RF_MALSEL: u32 = 0xbe;
pub const RF_LUTDBG: u32 = 0xdf;
pub const RF_LUTWE: u32 = 0xef;
/// Where the RF registers of each path are mirrored for reading, and where each path's SIPI writes go.
pub const RF_BASE_ADDR: [u32; 2] = [0x2800, 0x2c00];
pub const RF_SIPI_ADDR: [u32; 2] = [0x0c90, 0x0e90];
