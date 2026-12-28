// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The RTL8822B's firmware: the image's header, its download into the chip's memories (each part sent as a
//! reserved page through the high queue's bulk endpoint, then copied by the DDMA with a checksum), the check that
//! the firmware runs, and the H2C packets the driver sends it.
//!
//! The format and the sequence follow Realtek's rtw88 driver for Linux (fw.h `struct rtw_fw_hdr`, mac.c
//! `__rtw_download_firmware`, fw.c `rtw_fw_write_data_rsvd_page`, `rtw_fw_send_general_info`,
//! `rtw_fw_send_phydm_info`, `rtw_fw_do_iqk`, usb.c `rtw_usb_write_data_rsvd_page`; Copyright (c) 2018-2019
//! Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use std::time::Duration;

use super::desc::{self, TxInfo, QSEL_BEACON, QSEL_H2C, TX_DESC_SIZE};
use super::mac::QueueMap;
use super::reg::*;
use super::Chip;

pub const HEADER_SIZE: usize = 64;
const CHECKSUM_SIZE: u32 = 8;
/// The most bytes one reserved page carries during the download.
const CHUNK: usize = 0x1000;
pub const H2C_PKT_SIZE: usize = 32;
const H2C_PKT_HDR_SIZE: u16 = 8;
const H2C_PKT_GENERAL_INFO: u16 = 0x0d;
const H2C_PKT_IQK: u16 = 0x0e;
const H2C_PKT_PHYDM_INFO: u16 = 0x11;

/// The image's header (rtw88's `struct rtw_fw_hdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub signature: u16,
    pub version: u16,
    pub subversion: u8,
    pub subindex: u8,
    pub feature: u32,
    /// Build date: year, month, day, hour, minute.
    pub date: (u16, u8, u8, u8, u8),
    pub mem_usage: u8,
    pub h2c_format: u16,
    pub dmem_addr: u32,
    pub dmem_size: u32,
    pub imem_size: u32,
    pub emem_size: u32,
    pub emem_addr: u32,
    pub imem_addr: u32,
}

impl Header {
    /// Reads the header of `image` and checks that the parts fill the image exactly (rtw88's
    /// `check_firmware_size`).
    pub fn parse(image: &[u8]) -> Result<Header, String> {
        if image.len() < HEADER_SIZE {
            return Err(format!("the firmware image has {} bytes, less than its header", image.len()));
        }
        let u16_at = |i: usize| u16::from_le_bytes([image[i], image[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes(image[i..i + 4].try_into().unwrap());
        let header = Header {
            signature: u16_at(0x00),
            version: u16_at(0x04),
            subversion: image[0x06],
            subindex: image[0x07],
            feature: u32_at(0x0c),
            date: (u16_at(0x14), image[0x10], image[0x11], image[0x12], image[0x13]),
            mem_usage: image[0x18],
            h2c_format: u16_at(0x1c),
            dmem_addr: u32_at(0x20),
            dmem_size: u32_at(0x24),
            imem_size: u32_at(0x30),
            emem_size: u32_at(0x34),
            emem_addr: u32_at(0x38),
            imem_addr: u32_at(0x3c),
        };
        let parts = header.parts();
        let total = HEADER_SIZE as u64 + parts.iter().map(|p| u64::from(p.1)).sum::<u64>();
        if total != image.len() as u64 {
            return Err(format!("the firmware image has {} bytes, its header describes {total}", image.len()));
        }
        Ok(header)
    }

    /// The parts in download order, each with its checksum: (destination address, size).
    pub fn parts(&self) -> Vec<(u32, u32)> {
        let mut parts = vec![
            (self.dmem_addr & !(1 << 31), self.dmem_size + CHECKSUM_SIZE),
            (self.imem_addr & !(1 << 31), self.imem_size + CHECKSUM_SIZE),
        ];
        if self.mem_usage & (1 << 4) != 0 && self.emem_size != 0 {
            parts.push((self.emem_addr & !(1 << 31), self.emem_size + CHECKSUM_SIZE));
        }
        parts
    }

    pub fn version_text(&self) -> String {
        let (y, mo, d, h, mi) = self.date;
        format!("{}.{}.{} ({y:04}-{mo:02}-{d:02} {h:02}:{mi:02})", self.version, self.subversion, self.subindex)
    }
}

/// A reserved-page packet: its TX descriptor (high queue, last segment) and `data`.
pub fn rsvd_page_packet(data: &[u8]) -> Vec<u8> {
    let info = TxInfo {
        size: data.len() as u16,
        offset: TX_DESC_SIZE as u8,
        ls: true,
        qsel: QSEL_BEACON,
        ..Default::default()
    };
    let mut packet = desc::tx_desc(&info).to_vec();
    packet.extend_from_slice(data);
    packet
}

/// An H2C packet's 32 bytes as rtw88 builds them: category 1, command 0xff, the sub-command, the total length
/// and the sequence number, then the body.
pub fn h2c_packet(sub_id: u16, body: &[u8], seq: u16) -> [u8; H2C_PKT_SIZE] {
    let mut p = [0u8; H2C_PKT_SIZE];
    let w0: u32 = 0x01 | 0xff << 8 | u32::from(sub_id) << 16;
    let w1: u32 = u32::from(H2C_PKT_HDR_SIZE + body.len() as u16) | u32::from(seq) << 16;
    p[0..4].copy_from_slice(&w0.to_le_bytes());
    p[4..8].copy_from_slice(&w1.to_le_bytes());
    p[8..8 + body.len()].copy_from_slice(body);
    p
}

/// The general information: the firmware TX buffer's place against the reserved boundary.
pub fn general_info(fw_tx_boundary: u8) -> [u8; 4] {
    [0, 0, fw_tx_boundary, 0]
}

/// The PHY information: board type, RF type (4 = 1T1R, 2 = 2T2R), cut, RX and TX antennas (both A, or A and B).
pub fn phydm_info(rfe_option: u8, two_paths: bool, cut: u8) -> [u8; 8] {
    let (rf_type, antennas) = if two_paths { (2, 0x3) } else { (4, 0x1) };
    // rtw88 writes the TX antennas in the RX field and the RX antennas in the TX field; both are the same here.
    [rfe_option, rf_type, cut, antennas | antennas << 4, 0, 0, 0, 0]
}

/// The firmware's IQ calibration, not cleared, whole.
pub fn iqk() -> [u8; 1] {
    [0]
}

impl Chip {
    /// Writes `data` to the reserved pages from page `page` (rtw88's `rtw_fw_write_data_rsvd_page`); `boundary` is
    /// the reserved boundary the page head returns to.
    pub fn write_rsvd_page(&self, queues: &QueueMap, page: u16, boundary: u16, data: &[u8]) -> Result<(), String> {
        let bcn_ctrl = self.read8(REG_BCN_CTRL)?;
        self.write16(REG_FIFOPAGE_CTRL_2, (page & BIT_MASK_BCN_HEAD_1_V1) | BIT_BCN_VALID_V1)?;
        let cr1 = self.read8(REG_CR + 1)?;
        self.write8(REG_CR + 1, cr1 | (BIT_ENSWBCN >> 8) as u8)?;
        self.write8(REG_BCN_CTRL, (bcn_ctrl & !BIT_EN_BCN_FUNCTION) | BIT_DIS_TSF_UDT)?;
        let sent = self.send_bulk(queues.endpoint(QSEL_BEACON)?, rsvd_page_packet(data)).and_then(|()| {
            match self.poll(REG_FIFOPAGE_CTRL_2, u32::from(BIT_BCN_VALID_V1), 1)? {
                true => Ok(()),
                false => Err("the reserved page was not taken (beacon valid never set)".into()),
            }
        });
        self.write16(REG_FIFOPAGE_CTRL_2, boundary | BIT_BCN_VALID_V1)?;
        self.write8(REG_BCN_CTRL, bcn_ctrl)?;
        self.write8(REG_CR + 1, cr1)?;
        sent
    }

    /// Sends an H2C packet on the high queue.
    pub fn send_h2c_packet(&self, queues: &QueueMap, packet: &[u8; H2C_PKT_SIZE]) -> Result<(), String> {
        let info = TxInfo { size: H2C_PKT_SIZE as u16, qsel: QSEL_H2C, ..Default::default() };
        let mut bytes = desc::tx_desc(&info).to_vec();
        bytes.extend_from_slice(packet);
        self.send_bulk(queues.endpoint(QSEL_H2C)?, bytes)
    }

    fn wlan_cpu(&self, on: bool) -> Result<(), String> {
        if on {
            self.set8(REG_RSV_CTRL + 1, BIT_WLMCU_IOIF)?;
            self.set8(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN)
        } else {
            self.clear8(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN)?;
            self.clear8(REG_RSV_CTRL + 1, BIT_WLMCU_IOIF)
        }
    }

    /// One DDMA copy from the TX buffer to the chip's memory, continuing the checksum after the first.
    fn ddma(&self, source: u32, destination: u32, length: u32, first: bool) -> Result<(), String> {
        if !self.poll(REG_DDMA_CH0CTRL, BIT_DDMACH0_OWN, 0)? {
            return Err("the DDMA stayed busy".into());
        }
        let mut control = BIT_DDMACH0_CHKSUM_EN | BIT_DDMACH0_OWN | (length & BIT_MASK_DDMACH0_DLEN);
        if !first {
            control |= BIT_DDMACH0_CHKSUM_CONT;
        }
        self.write32(REG_DDMA_CH0SA, source)?;
        self.write32(REG_DDMA_CH0DA, destination)?;
        self.write32(REG_DDMA_CH0CTRL, control)?;
        if !self.poll(REG_DDMA_CH0CTRL, BIT_DDMACH0_OWN, 0)? {
            return Err("a DDMA copy did not end".into());
        }
        Ok(())
    }

    /// One part of the image to the memory at `destination` (rtw88's `download_firmware_to_mem`).
    fn download_part(&self, queues: &QueueMap, part: &[u8], destination: u32) -> Result<(), String> {
        self.set32(REG_DDMA_CH0CTRL, BIT_DDMACH0_RESET_CHKSUM_STS)?;
        let mut first = true;
        for (i, chunk) in part.chunks(CHUNK).enumerate() {
            let mut bytes = chunk.to_vec();
            // A packet of whole 512-byte USB packets gets one byte more, as rtw88 sends it.
            if (bytes.len() + TX_DESC_SIZE).is_multiple_of(512) {
                bytes.push(part.get(i * CHUNK + chunk.len()).copied().unwrap_or(0));
            }
            self.write_rsvd_page(queues, 0, 0, &bytes)?;
            let source = OCPBASE_TXBUF_88XX + TX_DESC_SIZE as u32;
            self.ddma(source, destination + (i * CHUNK) as u32, chunk.len() as u32, first)?;
            first = false;
        }
        let mut fw_ctrl = self.read8(REG_MCUFW_CTRL)?;
        let imem = destination < OCPBASE_DMEM_88XX;
        let (done, ok) = if imem {
            (BIT_IMEM_DW_OK as u8, BIT_IMEM_CHKSUM_OK as u8)
        } else {
            (BIT_DMEM_DW_OK as u8, BIT_DMEM_CHKSUM_OK as u8)
        };
        if self.read32(REG_DDMA_CH0CTRL)? & BIT_DDMACH0_CHKSUM_STS != 0 {
            fw_ctrl = (fw_ctrl | done) & !ok;
            self.write8(REG_MCUFW_CTRL, fw_ctrl)?;
            return Err(format!("the firmware part for {destination:#x} has a bad checksum"));
        }
        self.write8(REG_MCUFW_CTRL, fw_ctrl | done | ok)
    }

    /// Downloads `image` and waits for the firmware to run (rtw88's `__rtw_download_firmware`).
    pub fn download_firmware(&self, queues: &QueueMap, image: &[u8]) -> Result<Header, String> {
        let header = Header::parse(image)?;
        let ltecoex = self.ltecoex_read(0x38)?;
        self.wlan_cpu(false)?;
        // Registers changed for the download and restored after it.
        let pq_map = self.read8(REG_TXDMA_PQ_MAP + 1)?;
        self.write8(REG_TXDMA_PQ_MAP + 1, 3 << 6)?;
        let cr = self.read8(REG_CR)?;
        self.write8(REG_CR, BIT_HCI_TXDMA_EN | BIT_TXDMA_EN)?;
        self.write32(REG_H2CQ_CSR, BIT_H2CQ_FULL)?;
        let page_info = self.read16(REG_FIFOPAGE_INFO_1)?;
        let rqpn = self.read32(REG_RQPN_CTRL_2)? | BIT_LD_RQPN;
        self.write16(REG_FIFOPAGE_INFO_1, 0x200)?;
        self.write32(REG_RQPN_CTRL_2, rqpn)?;
        let bcn_ctrl = self.read8(REG_BCN_CTRL)?;
        self.write8(REG_BCN_CTRL, (bcn_ctrl & !BIT_EN_BCN_FUNCTION) | BIT_DIS_TSF_UDT)?;
        // Reset the platform.
        self.clear8(REG_CPU_DMEM_CON + 2, (BIT_WL_PLATFORM_RST >> 16) as u8)?;
        self.clear8(REG_SYS_CLK_CTRL + 1, (BIT_CPU_CLK_EN >> 8) as u8)?;
        self.set8(REG_CPU_DMEM_CON + 2, (BIT_WL_PLATFORM_RST >> 16) as u8)?;
        self.set8(REG_SYS_CLK_CTRL + 1, (BIT_CPU_CLK_EN >> 8) as u8)?;

        let downloaded = (|| {
            let fw_ctrl = (self.read16(REG_MCUFW_CTRL)? & 0x3800) | BIT_MCUFWDL_EN as u16;
            self.write16(REG_MCUFW_CTRL, fw_ctrl)?;
            let mut at = HEADER_SIZE;
            for (destination, size) in header.parts() {
                let part = &image[at..at + size as usize];
                self.download_part(queues, part, destination)?;
                at += size as usize;
            }
            Ok::<(), String>(())
        })();
        if let Err(e) = downloaded {
            self.clear8(REG_MCUFW_CTRL, BIT_MCUFWDL_EN as u8)?;
            self.set8(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN)?;
            return Err(e);
        }
        self.write8(REG_TXDMA_PQ_MAP + 1, pq_map)?;
        self.write8(REG_CR, cr)?;
        self.write32(REG_H2CQ_CSR, BIT_H2CQ_FULL)?;
        self.write16(REG_FIFOPAGE_INFO_1, page_info)?;
        self.write32(REG_RQPN_CTRL_2, rqpn)?;
        self.write8(REG_BCN_CTRL, bcn_ctrl)?;

        self.write32(REG_TXDMA_STATUS, BTI_PAGE_OVF)?;
        let fw_ctrl = u32::from(self.read16(REG_MCUFW_CTRL)?);
        if fw_ctrl & BIT_CHECK_SUM_OK == BIT_CHECK_SUM_OK {
            self.write16(REG_MCUFW_CTRL, ((fw_ctrl | BIT_FW_DW_RDY) & !BIT_MCUFWDL_EN) as u16)?;
        }
        self.wlan_cpu(true)?;
        self.ltecoex_write(0x38, ltecoex)?;
        if !self.poll(REG_MCUFW_CTRL, FW_READY_MASK, FW_READY)? {
            let key = self.read32(REG_FW_DBG7)? & FW_KEY_MASK;
            self.clear8(REG_MCUFW_CTRL, BIT_MCUFWDL_EN as u8)?;
            self.set8(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN)?;
            let why = if key == ILLEGAL_KEY_GROUP { " (invalid firmware key)" } else { "" };
            return Err(format!(
                "the firmware did not start: MCUFW_CTRL {:#06x}{why}",
                self.read16(REG_MCUFW_CTRL).unwrap_or(0)
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
        Ok(header)
    }
}

/// Sends the general and PHY information after the MAC is set up (rtw88's `rtw_power_on`), counting `seq`.
pub fn send_info(
    chip: &Chip,
    queues: &QueueMap,
    seq: &mut u16,
    fw_tx_boundary: u8,
    rfe_option: u8,
    two_paths: bool,
    cut: u8,
) -> Result<(), String> {
    chip.send_h2c_packet(queues, &h2c_packet(H2C_PKT_GENERAL_INFO, &general_info(fw_tx_boundary), *seq))?;
    *seq = seq.wrapping_add(1);
    chip.send_h2c_packet(queues, &h2c_packet(H2C_PKT_PHYDM_INFO, &phydm_info(rfe_option, two_paths, cut), *seq))?;
    *seq = seq.wrapping_add(1);
    Ok(())
}

/// Asks the firmware for its IQ calibration.
pub fn send_iqk(chip: &Chip, queues: &QueueMap, seq: &mut u16) -> Result<(), String> {
    chip.send_h2c_packet(queues, &h2c_packet(H2C_PKT_IQK, &iqk(), *seq))?;
    *seq = seq.wrapping_add(1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic image: the header with these sizes, then the parts filled with their index.
    fn image(dmem: u32, imem: u32, emem: Option<u32>) -> Vec<u8> {
        let mut h = vec![0u8; HEADER_SIZE];
        h[0..2].copy_from_slice(&0x8822u16.to_le_bytes());
        h[4..6].copy_from_slice(&30u16.to_le_bytes());
        h[6] = 20;
        h[0x18] = if emem.is_some() { 1 << 4 } else { 0 };
        h[0x20..0x24].copy_from_slice(&0x8020_0000u32.to_le_bytes());
        h[0x24..0x28].copy_from_slice(&dmem.to_le_bytes());
        h[0x30..0x34].copy_from_slice(&imem.to_le_bytes());
        h[0x34..0x38].copy_from_slice(&emem.unwrap_or(0).to_le_bytes());
        h[0x38..0x3c].copy_from_slice(&0x8010_0000u32.to_le_bytes());
        h[0x3c..0x40].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        let body = (dmem + 8 + imem + 8 + emem.map_or(0, |e| e + 8)) as usize;
        h.extend(std::iter::repeat_n(0xa5, body));
        h
    }

    #[test]
    fn a_synthetic_header() {
        let header = Header::parse(&image(0x100, 0x2000, None)).unwrap();
        assert_eq!(header.signature, 0x8822);
        assert_eq!(header.parts(), vec![(0x0020_0000, 0x108), (0, 0x2008)]);
        let with_emem = Header::parse(&image(0x100, 0x2000, Some(0x40))).unwrap();
        assert_eq!(with_emem.parts()[2], (0x0010_0000, 0x48));
    }

    #[test]
    fn a_header_that_does_not_fill_the_image_is_refused() {
        let mut bytes = image(0x100, 0x2000, None);
        bytes.push(0);
        assert!(Header::parse(&bytes).unwrap_err().contains("describes"));
        assert!(Header::parse(&bytes[..10]).is_err());
    }

    #[test]
    fn the_repository_s_firmware() {
        let file = crate::firmware::read(&crate::firmware::repository(), crate::firmware::WIFI_RTW8822B).unwrap();
        let header = Header::parse(&file).unwrap();
        assert_eq!(header.signature, 0x8822);
        assert_eq!(header.version, 30);
        // The data memory at 0x200000 (bit 31 dropped), the instruction memory at 0, no extended memory.
        assert_eq!(header.parts(), vec![(0x0020_0000, 0x2bc8 + 8), (0, 0x249c0 + 8)]);
    }

    #[test]
    fn h2c_packets_as_rtw88_builds_them() {
        let p = h2c_packet(H2C_PKT_PHYDM_INFO, &phydm_info(3, false, 2), 7);
        assert_eq!(&p[0..4], &[0x01, 0xff, 0x11, 0x00]);
        assert_eq!(&p[4..8], &[16, 0, 7, 0]);
        assert_eq!(&p[8..12], &[3, 4, 2, 0x11]);
        let g = h2c_packet(H2C_PKT_GENERAL_INFO, &general_info(0x20), 0);
        assert_eq!(&g[4..6], &[12, 0]);
        assert_eq!(g[10], 0x20);
    }

    #[test]
    fn a_reserved_page_carries_its_descriptor() {
        let p = rsvd_page_packet(&[1, 2, 3]);
        assert_eq!(p.len(), TX_DESC_SIZE + 3);
        assert_eq!(u32::from_le_bytes(p[0..4].try_into().unwrap()), 3 | 48 << 16 | 1 << 26);
        assert_eq!(p[5] & 0x1f, QSEL_BEACON);
    }
}
