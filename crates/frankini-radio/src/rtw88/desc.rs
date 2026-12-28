// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The RTL8822B's descriptors: the 24-byte RX descriptor with the PHY status after it and the firmware's C2H
//! messages (TX reports among them), and the 48-byte TX descriptor with its checksum.
//!
//! The layouts follow Realtek's rtw88 driver for Linux (rx.h, rx.c `rtw_rx_query_rx_desc`, usb.c
//! `rtw_usb_rx_handler`, rtw8822b.c `query_phy_status`, rtw8822b.h, tx.h, tx.c `rtw_tx_fill_tx_desc`,
//! `rtw_tx_report_handle`, fw.h; Copyright (c) 2018-2019 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause;
//! used here under BSD-3-Clause).

pub const RX_DESC_SIZE: usize = 24;
pub const TX_DESC_SIZE: usize = 48;
/// The PHY status's size in the RX descriptor's unit (8 bytes), the only one the chip gives.
pub const PHY_STATUS_SIZE: u32 = 4;
const MAX_MPDU_LEN: usize = 11454;
const FCS_LEN: usize = 4;
/// rtw88's `DESC_RATE_MAX`: the RX descriptor's rate codes end there.
const DESC_RATE_MAX: u8 = 0x54;

/// The queue a TX descriptor names.
pub const QSEL_BEACON: u8 = 16;
pub const QSEL_HIGH: u8 = 17;
pub const QSEL_MGMT: u8 = 18;
pub const QSEL_H2C: u8 = 19;

/// The firmware message of a TX report in its first format (`C2H_CCX_TX_RPT`).
pub const C2H_CCX_TX_RPT: u8 = 0x03;
/// The firmware's extended messages (`C2H_HALMAC`): the payload's first byte names the message.
pub const C2H_HALMAC: u8 = 0xff;
/// The extended message of a TX report (`C2H_CCX_RPT`), the format this chip's firmware sends.
pub const C2H_CCX_RPT: u8 = 0x0f;

fn bits(word: u32, high: u32, low: u32) -> u32 {
    (word >> low) & ((1u32 << (high - low + 1)) - 1)
}

fn word(bytes: &[u8], index: usize) -> u32 {
    u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())
}

/// The RX descriptor's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxDesc {
    pub pkt_len: usize,
    pub crc_err: bool,
    pub icv_err: bool,
    /// The driver information (PHY status) in bytes.
    pub drv_info_size: usize,
    pub shift: usize,
    pub phy_status: bool,
    pub is_c2h: bool,
    pub rate: u8,
    pub bw: u8,
    /// The port's TSF, low 32 bits, when the frame was received.
    pub tsf_low: u32,
}

impl RxDesc {
    /// The descriptor at the start of `bytes`, checked as rtw88 checks it.
    pub fn parse(bytes: &[u8]) -> Result<RxDesc, String> {
        if bytes.len() < RX_DESC_SIZE {
            return Err("a short RX descriptor".into());
        }
        let (w0, w2, w3, w4, w5) = (word(bytes, 0), word(bytes, 2), word(bytes, 3), word(bytes, 4), word(bytes, 5));
        let drv_info = bits(w0, 19, 16);
        let desc = RxDesc {
            pkt_len: bits(w0, 13, 0) as usize,
            crc_err: w0 & (1 << 14) != 0,
            icv_err: w0 & (1 << 15) != 0,
            drv_info_size: drv_info as usize * 8,
            shift: bits(w0, 25, 24) as usize,
            phy_status: w0 & (1 << 26) != 0,
            is_c2h: w2 & (1 << 28) != 0,
            rate: bits(w3, 6, 0) as u8,
            bw: bits(w4, 5, 4) as u8,
            tsf_low: w5,
        };
        if desc.rate >= DESC_RATE_MAX {
            return Err(format!("an RX descriptor with rate {:#x}", desc.rate));
        }
        if drv_info != 0 && drv_info != PHY_STATUS_SIZE {
            return Err(format!("an RX descriptor with {drv_info} units of driver information"));
        }
        if desc.phy_status && drv_info == 0 {
            return Err("an RX descriptor with a PHY status but no room for it".into());
        }
        if desc.pkt_len > MAX_MPDU_LEN {
            return Err(format!("an RX descriptor of {} bytes", desc.pkt_len));
        }
        if !desc.is_c2h && desc.pkt_len <= FCS_LEN {
            return Err("an RX descriptor of a frame without a body".into());
        }
        Ok(desc)
    }

    /// Where the packet starts after the descriptor.
    pub fn offset(&self) -> usize {
        RX_DESC_SIZE + self.drv_info_size + self.shift
    }
}

/// One packet of a bulk IN transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RxPacket<'a> {
    /// A frame with its FCS, and the PHY status bytes when it has them.
    Frame { desc: RxDesc, phy_status: Option<&'a [u8]>, bytes: &'a [u8] },
    /// A firmware message: id, sequence and payload.
    C2h { id: u8, seq: u8, payload: &'a [u8] },
}

/// The packets of a bulk IN transfer (rtw88's `rtw_usb_rx_handler`: each at an 8-byte boundary). A descriptor
/// rtw88 would refuse ends the walk; a packet longer than the transfer too.
pub fn walk(transfer: &[u8]) -> Vec<RxPacket<'_>> {
    let mut packets = Vec::new();
    let mut at = 0;
    while at + RX_DESC_SIZE < transfer.len() {
        let Ok(desc) = RxDesc::parse(&transfer[at..]) else { break };
        let start = at + desc.offset();
        let end = start + desc.pkt_len;
        if end > transfer.len() {
            break;
        }
        if desc.is_c2h {
            let body = &transfer[start..end];
            if body.len() >= 2 {
                packets.push(RxPacket::C2h { id: body[0], seq: body[1], payload: &body[2..] });
            }
        } else {
            let phy = at + RX_DESC_SIZE + desc.shift;
            let phy_status = desc.phy_status.then(|| &transfer[phy..phy + desc.drv_info_size]);
            packets.push(RxPacket::Frame { desc, phy_status, bytes: &transfer[start..end] });
        }
        at += (end - at).div_ceil(8) * 8;
    }
    packets
}

/// What the PHY status says of a frame: the signal of each path in dBm and, for OFDM, the CFO tails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhyStatus {
    /// Page 0 (CCK) measures path A only; path B then reads `i8::MIN`.
    pub rx_power: [i8; 2],
    /// Page 1 (OFDM) only: the carrier frequency offsets of paths A and B as the chip reports them.
    pub cfo_tail: Option<[i8; 2]>,
}

impl PhyStatus {
    /// Reads the PHY status (rtw88's `query_phy_status` for the 8822B): page 0 for CCK, page 1 for OFDM.
    pub fn parse(phy: &[u8]) -> Option<PhyStatus> {
        if phy.len() < 28 {
            return None;
        }
        let w0 = word(phy, 0);
        match phy[0] & 0xf {
            0 => Some(PhyStatus { rx_power: [(bits(w0, 15, 8) as i32 - 110) as i8, i8::MIN], cfo_tail: None }),
            1 => {
                let w5 = word(phy, 5);
                Some(PhyStatus {
                    rx_power: [(bits(w0, 15, 8) as i32 - 110) as i8, (bits(w0, 23, 16) as i32 - 110) as i8],
                    cfo_tail: Some([bits(w5, 7, 0) as u8 as i8, bits(w5, 15, 8) as u8 as i8]),
                })
            }
            _ => None,
        }
    }

    /// The strongest path's signal, at least -120 dBm (rtw88's `signal_power`), from `paths` paths.
    pub fn signal(&self, paths: usize) -> i8 {
        self.rx_power[..paths.clamp(1, 2)].iter().copied().max().unwrap_or(-120).max(-120)
    }
}

/// A TX report: the report number the frame's descriptor carried and whether it went out acknowledged (rtw88's
/// `rtw_tx_report_handle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcxReport {
    /// The descriptor's SW_DEFINE bits 7-2.
    pub sn: u8,
    pub ok: bool,
}

impl CcxReport {
    /// The first format (`C2H_CCX_TX_RPT`): the number in payload byte 6, the status in byte 0.
    pub fn parse(payload: &[u8]) -> Option<CcxReport> {
        if payload.len() < 7 {
            return None;
        }
        Some(CcxReport { sn: (payload[6] & 0xfc) >> 2, ok: payload[0] & 0xc0 == 0 })
    }

    /// The extended format (`C2H_HALMAC` with sub-id `C2H_CCX_RPT`): the number in payload byte 8, the status in
    /// byte 9.
    pub fn parse_extended(payload: &[u8]) -> Option<CcxReport> {
        if payload.len() < 10 || payload[0] != C2H_CCX_RPT {
            return None;
        }
        Some(CcxReport { sn: (payload[8] & 0xfc) >> 2, ok: payload[9] & 0xc0 == 0 })
    }

    /// The report a firmware message `id` with `payload` carries, in either format.
    pub fn of_message(id: u8, payload: &[u8]) -> Option<CcxReport> {
        match id {
            C2H_CCX_TX_RPT => CcxReport::parse(payload),
            C2H_HALMAC => CcxReport::parse_extended(payload),
            _ => None,
        }
    }
}

/// The rate code [`crate::stick::Incoming::rate`] gives (the RTL8851B's), from the RTL8822B's descriptor rate:
/// CCK and OFDM 0-11, HT 0x80 + MCS, VHT 0x100 + (streams - 1) << 4 + MCS.
pub fn common_rate(rate: u8) -> u16 {
    match rate {
        0..=0x0b => u16::from(rate),
        0x0c..=0x2b => 0x80 + u16::from(rate - 0x0c),
        _ => {
            let index = u16::from(rate - 0x2c);
            0x100 | ((index / 10) << 4) | (index % 10)
        }
    }
}

/// The fields of a TX descriptor this driver sets (rtw88's `rtw_tx_pkt_info`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxInfo {
    pub size: u16,
    pub offset: u8,
    pub bmc: bool,
    pub ls: bool,
    pub dis_qselseq: bool,
    pub mac_id: u8,
    pub qsel: u8,
    pub rate_id: u8,
    pub ampdu: bool,
    pub report: bool,
    pub ampdu_density: u8,
    pub use_rate: bool,
    pub dis_rate_fallback: bool,
    /// The most frames of an A-MPDU over two, less one (rtw88's `get_tx_ampdu_factor`).
    pub ampdu_factor: u8,
    pub rate: u8,
    pub short_gi: bool,
    pub bw: u8,
    /// SW_DEFINE: the TX report number in bits 7-2.
    pub sn: u16,
    pub en_hwseq: bool,
    pub seq: u16,
}

/// The descriptor of `info`, its checksum filled (the XOR of the first 16 half-words).
pub fn tx_desc(info: &TxInfo) -> [u8; TX_DESC_SIZE] {
    let b = |v: bool| u32::from(v);
    let mut w = [0u32; 10];
    w[0] = u32::from(info.size)
        | u32::from(info.offset) << 16
        | b(info.bmc) << 24
        | b(info.ls) << 26
        | b(info.dis_qselseq) << 31;
    w[1] = u32::from(info.mac_id)
        | (u32::from(info.qsel) & 0x1f) << 8
        | (u32::from(info.rate_id) & 0x1f) << 16
        | b(info.qsel == QSEL_HIGH) << 29;
    w[2] = b(info.ampdu) << 12 | b(info.report) << 19 | (u32::from(info.ampdu_density) & 7) << 20;
    w[3] = b(info.use_rate) << 8 | b(info.dis_rate_fallback) << 10 | (u32::from(info.ampdu_factor) & 0x1f) << 17;
    w[4] = u32::from(info.rate) & 0x7f;
    w[5] = b(info.short_gi) << 4 | (u32::from(info.bw) & 3) << 5;
    w[6] = u32::from(info.sn) & 0xfff;
    w[8] = b(info.en_hwseq) << 15;
    w[9] = (u32::from(info.seq) & 0xfff) << 12;
    let mut desc = [0u8; TX_DESC_SIZE];
    for (i, v) in w.iter().enumerate() {
        desc[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    let checksum = desc[..32].chunks(2).fold(0u16, |x, c| x ^ u16::from_le_bytes([c[0], c[1]]));
    desc[28..30].copy_from_slice(&checksum.to_le_bytes());
    desc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rx_desc(len: u32, drv_info: u32, phy: bool, c2h: bool, rate: u32) -> Vec<u8> {
        let w0 = len | drv_info << 16 | u32::from(phy) << 26;
        let w2 = u32::from(c2h) << 28;
        let mut d = Vec::new();
        for w in [w0, 0, w2, rate, 0, 0x1234_5678] {
            d.extend_from_slice(&u32::to_le_bytes(w));
        }
        d
    }

    #[test]
    fn a_transfer_with_a_frame_and_a_report() {
        // A 30-byte frame with a 32-byte PHY status (page 1: -40 and -50 dBm), padded to 8 bytes, then a C2H TX
        // report for number 5, acknowledged.
        let mut t = rx_desc(30, 4, true, false, 0x04);
        let mut phy = vec![0u8; 32];
        phy[0] = 1;
        phy[1] = 70;
        phy[2] = 60;
        t.extend_from_slice(&phy);
        t.extend((0..30).map(|i| i as u8));
        while !t.len().is_multiple_of(8) {
            t.push(0);
        }
        let mut report = vec![C2H_CCX_TX_RPT, 9, 0, 0, 0, 0, 0, 0, 5 << 2];
        t.extend_from_slice(&rx_desc(report.len() as u32, 0, false, true, 0));
        t.append(&mut report);
        let packets = walk(&t);
        assert_eq!(packets.len(), 2);
        let RxPacket::Frame { desc, phy_status, bytes } = &packets[0] else { panic!() };
        assert_eq!((desc.pkt_len, desc.rate, desc.tsf_low), (30, 4, 0x1234_5678));
        assert_eq!(bytes[0..3], [0, 1, 2]);
        let phy = PhyStatus::parse(phy_status.unwrap()).unwrap();
        assert_eq!(phy.rx_power, [-40, -50]);
        assert_eq!(phy.signal(2), -40);
        let RxPacket::C2h { id, payload, .. } = packets[1] else { panic!() };
        assert_eq!(id, C2H_CCX_TX_RPT);
        assert_eq!(CcxReport::parse(payload), Some(CcxReport { sn: 5, ok: true }));
    }

    #[test]
    fn the_extended_reports_the_stick_sends() {
        // As the RTL8812BU sent them: number 1 acknowledged, number 63 acknowledged.
        let one = [0x0f, 0x10, 0x40, 0x12, 0, 0, 0x03, 0, 0x04, 0x20, 0, 0, 0x06, 0, 0, 0];
        assert_eq!(CcxReport::of_message(C2H_HALMAC, &one), Some(CcxReport { sn: 1, ok: true }));
        let last = [0x0f, 0x10, 0x40, 0x12, 0, 0, 0x03, 0, 0xfc, 0x20, 0, 0, 0x06, 0, 0, 0];
        assert_eq!(CcxReport::of_message(C2H_HALMAC, &last), Some(CcxReport { sn: 63, ok: true }));
        let failed = [0x0f, 0x10, 0x40, 0x12, 0, 0, 0x0e, 0, 0x08, 0x60, 0, 0, 0x06, 0, 0, 0];
        assert_eq!(CcxReport::of_message(C2H_HALMAC, &failed), Some(CcxReport { sn: 2, ok: false }));
        assert_eq!(CcxReport::of_message(C2H_HALMAC, &[0x22, 0, 0, 0, 0, 0, 0, 0, 0, 0]), None, "another sub-id");
    }

    #[test]
    fn descriptors_rtw88_refuses_end_the_walk() {
        assert!(RxDesc::parse(&rx_desc(30, 3, true, false, 0)).is_err(), "a driver-information size other than 4");
        assert!(RxDesc::parse(&rx_desc(30, 0, true, false, 0)).is_err(), "a PHY status without room");
        assert!(RxDesc::parse(&rx_desc(4, 0, false, false, 0)).is_err(), "nothing past the FCS");
        assert!(RxDesc::parse(&rx_desc(30, 0, false, false, 0x54)).is_err(), "an unknown rate");
        assert!(walk(&rx_desc(3000, 0, false, false, 0)).is_empty(), "longer than the transfer");
    }

    #[test]
    fn rates_in_the_common_code() {
        assert_eq!(common_rate(0x04), 4);
        assert_eq!(common_rate(0x0c + 7), 0x87);
        assert_eq!(common_rate(0x2c + 9), 0x109);
        assert_eq!(common_rate(0x36), 0x110, "VHT 2SS MCS0");
    }

    #[test]
    fn the_tx_descriptor_and_its_checksum() {
        let info = TxInfo {
            size: 100,
            offset: TX_DESC_SIZE as u8,
            ls: true,
            qsel: QSEL_MGMT,
            rate_id: 6,
            report: true,
            use_rate: true,
            dis_rate_fallback: true,
            rate: 0x04,
            sn: 3 << 2,
            seq: 0x123,
            ..Default::default()
        };
        let d = tx_desc(&info);
        assert_eq!(word(&d, 0), 100 | 48 << 16 | 1 << 26);
        assert_eq!(word(&d, 1), 18 << 8 | 6 << 16);
        assert_eq!(word(&d, 2), 1 << 19);
        assert_eq!(word(&d, 3), 1 << 8 | 1 << 10);
        assert_eq!(word(&d, 4), 4);
        assert_eq!(word(&d, 6), 12);
        assert_eq!(word(&d, 9), 0x123 << 12);
        // The XOR of the first 16 half-words, the checksum's own place included, is zero.
        assert_eq!(d[..32].chunks(2).fold(0u16, |x, c| x ^ u16::from_le_bytes([c[0], c[1]])), 0);
    }
}
