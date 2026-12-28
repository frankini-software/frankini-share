// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What the RTL8851B sends on its bulk IN endpoint: transfers holding one or more packets, each with an RX
//! descriptor (16 bytes, 32 when "long"), optional driver info, and the packet; the next packet starts at the
//! next multiple of 8 bytes. Packets are 802.11 frames (with their FCS), PPDU status reports (with the RSSI),
//! firmware messages (C2H) and other reports.
//!
//! The layout follows Realtek's rtw89 driver for Linux (core.c, usb.c, txrx.h; Copyright (c) Realtek
//! Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use std::collections::BTreeMap;

pub const TYPE_WIFI: u8 = 0;
pub const TYPE_PPDU_STATUS: u8 = 1;
pub const TYPE_C2H: u8 = 10;

const SHORT_DESC: usize = 16;
const LONG_DESC: usize = 32;
const ALIGN: usize = 8;

/// The fields of an RX descriptor this tool uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Desc {
    pub kind: u8,
    pub mac_info_valid: bool,
    pub ppdu_count: u8,
    pub rate: u16,
    pub bandwidth: u8,
    pub crc_error: bool,
    pub icv_error: bool,
    /// The frame came in an A-MPDU, and is its last subframe.
    pub ampdu: bool,
    pub ampdu_end: bool,
    /// The MAC's free-running counter when the packet was received (microseconds).
    pub free_run: u32,
}

#[derive(Debug)]
pub struct Packet<'a> {
    pub desc: Desc,
    pub payload: &'a [u8],
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The packets of one transfer; the error says where the walk stopped early.
pub fn walk(transfer: &[u8]) -> (Vec<Packet<'_>>, Option<String>) {
    let mut out = Vec::new();
    let mut at = 0;
    while at < transfer.len() {
        let left = transfer.len() - at;
        if left < SHORT_DESC {
            return (out, Some(format!("{left} bytes left at {at}, less than a descriptor")));
        }
        let d0 = le32(transfer, at);
        let d1 = le32(transfer, at + 4);
        let d3 = le32(transfer, at + 12);
        let size = (d0 & 0x3fff) as usize;
        let shift = ((d0 >> 14) & 0x3) as usize * 2;
        let drv_info = ((d0 >> 28) & 0x7) as usize * 8;
        let desc_len = if d0 & (1 << 31) != 0 { LONG_DESC } else { SHORT_DESC };
        let start = at + desc_len + drv_info + shift;
        let end = start + size;
        if end > transfer.len() {
            return (
                out,
                Some(format!("a packet of {size} bytes at {at} runs past the transfer of {}", transfer.len())),
            );
        }
        out.push(Packet {
            desc: Desc {
                kind: ((d0 >> 24) & 0xf) as u8,
                mac_info_valid: d0 & (1 << 23) != 0,
                ppdu_count: ((d1 >> 4) & 0x7) as u8,
                rate: ((d1 >> 16) & 0x1ff) as u16,
                bandwidth: (d1 >> 30) as u8,
                crc_error: d3 & (1 << 9) != 0,
                icv_error: d3 & (1 << 10) != 0,
                ampdu: d3 & (1 << 3) != 0,
                ampdu_end: d3 & (1 << 4) != 0,
                free_run: le32(transfer, at + 8),
            },
            payload: &transfer[start..end],
        });
        at += (end - at).next_multiple_of(ALIGN);
    }
    (out, None)
}

/// The average RSSI in dBm of a PPDU status report, from the PHY status header after the MAC info.
pub fn ppdu_rssi(payload: &[u8], mac_info_valid: bool) -> Option<i32> {
    let mut at = 0;
    if mac_info_valid {
        let w0 = le32(payload.get(..8)?, 0);
        let w1 = le32(payload, 4);
        let users = (w0 & 0xf) as usize;
        at = 8 + users * 4;
        if users & 1 != 0 {
            at += 4;
        }
        if w0 & (1 << 29) != 0 {
            at += 96;
        }
        at += ((w1 >> 16) & 0xff) as usize * 8;
    }
    let header = payload.get(at..at + 8)?;
    let w0 = le32(header, 0);
    if w0 & (1 << 7) == 0 {
        return None;
    }
    let length = ((w0 >> 8) & 0xff) as usize * 8;
    if length != payload.len() - at {
        return None;
    }
    Some(((w0 >> 24) as i32 >> 1) - 110)
}

/// The lengths of the PHY status elements ("IEs") by type; 0xff means the IE carries its length.
const IE_LENGTHS: [u8; 32] = [
    16, 32, 24, 24, 8, 8, 8, 8, 0xff, 8, 0xff, 176, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 16, 24, 0xff, 0xff, 0xff, 0,
    24, 24, 24, 24, 32, 32, 32, 32,
];

/// What the PHY status of a PPDU says beyond the RSSI: the kind of PPDU ("IE map": 0 search failed, 3 OFDM
/// break, 4 CCK break, 11 CCK, 12 legacy OFDM, 13 HT, 14 VHT, 15 HE) and, for OFDM, the frequency offsets the
/// preamble and the data showed, in kHz.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PhyStatus {
    pub rssi: i32,
    pub ie_map: u8,
    pub cfo_khz: Option<(f32, f32)>,
}

pub fn phy_status(payload: &[u8], mac_info_valid: bool) -> Option<PhyStatus> {
    let rssi = ppdu_rssi(payload, mac_info_valid)?;
    let mut at = 0;
    if mac_info_valid {
        let w0 = le32(payload, 0);
        let w1 = le32(payload, 4);
        let users = (w0 & 0xf) as usize;
        at = 8 + users * 4 + if users & 1 != 0 { 4 } else { 0 };
        if w0 & (1 << 29) != 0 {
            at += 96;
        }
        at += ((w1 >> 16) & 0xff) as usize * 8;
    }
    let w0 = le32(payload, at);
    let ie_map = (w0 & 0x1f) as u8;
    let mut pos = at + 8 + if w0 & (1 << 5) != 0 { 8 } else { 0 };
    let mut cfo_khz = None;
    while pos + 4 <= payload.len() {
        let h = le32(payload, pos);
        let kind = (h & 0x1f) as usize;
        let length = match IE_LENGTHS[kind] {
            0xff => ((h >> 5) & 0x7f) as usize * 8,
            n => usize::from(n),
        };
        if length == 0 || pos + length > payload.len() {
            break;
        }
        if kind == 1 {
            let w1 = le32(payload, pos + 4);
            let signed = |v: u32| ((v << 20) as i32 >> 20) as f32 / 4.0;
            cfo_khz = Some((signed((w1 >> 20) & 0xfff), signed((w1 >> 8) & 0xfff)));
        }
        pos += length;
    }
    Some(PhyStatus { rssi, ie_map, cfo_khz })
}

/// How long a frame of `length` bytes (FCS included) is on the air at a legacy rate code, preamble included, in
/// microseconds (long preamble for DSSS/CCK); `None` for HT and later rates.
pub fn airtime_us(rate: u16, length: usize) -> Option<u32> {
    let bits = 8 * length as u32;
    match rate {
        // 1, 2, 5.5 and 11 Mb/s, in bits per 2 µs: 192 µs of preamble and header.
        0..=3 => Some(192 + (2 * bits).div_ceil([2, 4, 11, 22][usize::from(rate)])),
        // 6 to 54 Mb/s: 20 µs of preamble and SIGNAL, then 4 µs symbols of service, data and tail bits.
        4..=11 => {
            let per_symbol = [24, 36, 48, 72, 96, 144, 192, 216][usize::from(rate - 4)];
            Some(20 + 4 * (16 + bits + 6).div_ceil(per_symbol))
        }
        _ => None,
    }
}

/// The rate code of a descriptor as text: legacy rates in Mb/s, else the MCS family and index.
pub fn rate_name(rate: u16) -> String {
    const LEGACY: [&str; 12] = ["1M", "2M", "5.5M", "11M", "6M", "9M", "12M", "18M", "24M", "36M", "48M", "54M"];
    match rate {
        0..=11 => LEGACY[usize::from(rate)].to_string(),
        0x80..=0xff => format!("HT MCS{}", rate - 0x80),
        0x100..=0x17f => format!("VHT {}SS MCS{}", ((rate >> 4) & 0x7) + 1, rate & 0xf),
        0x180..=0x1ff => format!("HE {}SS MCS{}", ((rate >> 4) & 0x7) + 1, rate & 0xf),
        _ => format!("rate {rate:#x}"),
    }
}

/// The name of an 802.11 frame type/subtype.
pub fn frame_name(kind: u8, subtype: u8) -> String {
    let name = match (kind, subtype) {
        (0, 0) => "assoc request",
        (0, 1) => "assoc response",
        (0, 2) => "reassoc request",
        (0, 3) => "reassoc response",
        (0, 4) => "probe request",
        (0, 5) => "probe response",
        (0, 6) => "timing advertisement",
        (0, 8) => "beacon",
        (0, 9) => "ATIM",
        (0, 10) => "disassoc",
        (0, 11) => "auth",
        (0, 12) => "deauth",
        (0, 13) => "action",
        (0, 14) => "action no-ack",
        (1, 4) => "beamforming report poll",
        (1, 5) => "VHT/HE NDP announcement",
        (1, 8) => "block ack request",
        (1, 9) => "block ack",
        (1, 10) => "PS-poll",
        (1, 11) => "RTS",
        (1, 12) => "CTS",
        (1, 13) => "ACK",
        (1, 14) => "CF-end",
        (1, 2) => "trigger",
        (2, 0) => "data",
        (2, 4) => "null",
        (2, 8) => "QoS data",
        (2, 12) => "QoS null",
        _ => "",
    };
    if name.is_empty() {
        let family = ["mgmt", "ctrl", "data", "ext"][usize::from(kind & 3)];
        format!("{family} subtype {subtype}")
    } else {
        name.to_string()
    }
}

pub fn mac(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// A beacon or probe response heard.
#[derive(Debug, Default, Clone)]
pub struct Bss {
    pub ssid: String,
    pub channel: Option<u8>,
    pub frames: u32,
    pub rssi: Vec<i32>,
}

/// The AWDL BSSID.
pub const AWDL_BSSID: [u8; 6] = [0x00, 0x25, 0x00, 0xff, 0x94, 0x73];

/// An AWDL frame heard: the 802.11 frame without its FCS and what came with it.
#[derive(Debug, Clone)]
pub struct AwdlFrame {
    pub bytes: Vec<u8>,
    pub host_us: u64,
    pub free_run: u32,
    pub rssi: Option<i32>,
    pub rate: u16,
}

impl AwdlFrame {
    /// The sender (address 2).
    pub fn sender(&self) -> String {
        self.bytes.get(10..16).map(mac).unwrap_or_default()
    }

    /// "PSF", "MIF" or another AWDL action subtype, or "data" for frames on the AWDL BSSID.
    pub fn kind(&self) -> String {
        match awdl_action_subtype(&self.bytes) {
            Some(0) => "PSF".into(),
            Some(3) => "MIF".into(),
            Some(n) => format!("action subtype {n}"),
            None => "data".into(),
        }
    }
}

/// The AWDL subtype of an action frame (category 127, OUI 00:17:F2, type 8): 0 PSF, 3 MIF.
pub fn awdl_action_subtype(frame: &[u8]) -> Option<u8> {
    let body = frame.get(24..)?;
    (frame[0] == 0xd0 && body.len() >= 7 && body[0] == 127 && body[1..4] == [0x00, 0x17, 0xf2] && body[4] == 8)
        .then(|| body[6])
}

/// Whether a frame belongs to AWDL: an AWDL action frame, or a data frame on the AWDL BSSID (address 3). Any bytes:
/// a frame too short for either is not AWDL's.
pub fn is_awdl(frame: &[u8]) -> bool {
    awdl_action_subtype(frame).is_some()
        || frame.first().is_some_and(|control| (control >> 2) & 0x3 == 2) && frame.get(16..22) == Some(&AWDL_BSSID[..])
}

/// A frame waiting for its PPDU's status report: the BSSID to credit the RSSI to, and its index among the AWDL
/// frames.
type AwaitingRssi = (Option<String>, Option<usize>);

/// What a run heard.
#[derive(Debug, Default)]
pub struct Summary {
    pub transfers: u32,
    pub bytes: u64,
    pub packets_by_type: BTreeMap<u8, u32>,
    pub frames_by_kind: BTreeMap<(u8, u8), u32>,
    pub rates: BTreeMap<u16, u32>,
    pub bss: BTreeMap<String, Bss>,
    pub crc_errors: u32,
    pub rssi: Vec<i32>,
    /// PPDU status reports by IE map.
    pub ie_maps: BTreeMap<u8, u32>,
    /// Preamble and data frequency offsets of OFDM PPDUs, in kHz.
    pub cfo: Vec<(f32, f32)>,
    pub c2h: Vec<String>,
    pub walk_errors: Vec<String>,
    /// Our address: frames sent to it are listed in `to_us`.
    pub own_address: Option<[u8; 6]>,
    /// Frames addressed to us: kind, sender, SSID for probe responses, RSSI when known.
    pub to_us: Vec<String>,
    /// An address no role of ours answers to (for comparing how its frames are retried); frames sent to it are
    /// listed in `to_control`.
    pub control_address: Option<[u8; 6]>,
    pub to_control: Vec<String>,
    /// TX reports of the firmware: report number, result (0 done, 1 retry limit, 2 lifetime, 3 MAC ID drop),
    /// number of attempts.
    pub tx_reports: Vec<(u8, u8, u8)>,
    /// Frames sent by us that came back through the receiver (our own transmissions are not received; any here
    /// would be another station using our address).
    pub from_us: u32,
    /// AWDL frames heard (action frames of Apple's OUI with type 8, or frames on the AWDL BSSID), for a capture.
    pub awdl: Vec<AwdlFrame>,
    /// The host time of the transfer being walked, in microseconds since the summary started.
    host_us: u64,
    /// Frames of the current PPDU waiting for its status report (by PPDU counter): BSSIDs and AWDL frames to credit
    /// the RSSI to.
    pending: BTreeMap<u8, Vec<AwaitingRssi>>,
}

/// The SSID and the DS channel of a beacon or probe response body (after the 12 fixed bytes).
fn beacon_ies(body: &[u8]) -> (String, Option<u8>) {
    let mut ssid = String::new();
    let mut channel = None;
    let mut at = 12;
    while at + 2 <= body.len() {
        let (id, length) = (body[at], usize::from(body[at + 1]));
        let Some(value) = body.get(at + 2..at + 2 + length) else { break };
        match id {
            0 => {
                ssid = if value.iter().all(|b| *b == 0) {
                    format!("<hidden, {length} bytes>")
                } else {
                    String::from_utf8_lossy(value).into_owned()
                }
            }
            3 if length == 1 => channel = Some(value[0]),
            _ => {}
        }
        at += 2 + length;
    }
    (ssid, channel)
}

/// A TX report (C2H class 9, function 1): report number, result (0 sent, 1 retry limit, 2 lifetime, 3 MAC ID
/// drop) and the number of attempts.
pub fn tx_report(p: &[u8]) -> Option<(u8, u8, u8)> {
    if p.len() < 12 || (p[0] >> 2) & 0x3f != 9 || p[1] != 1 {
        return None;
    }
    let w2 = le32(p, 8);
    let attempts = if p.len() >= 24 { ((le32(p, 20) >> 8) & 0x3f) as u8 } else { 0 };
    Some((((w2 >> 8) & 0xf) as u8, ((w2 >> 6) & 0x3) as u8, attempts))
}

/// A C2H message as text: category, class, function and length from its 8-byte header, then the first bytes.
pub fn c2h_text(payload: &[u8]) -> String {
    if payload.len() < 8 {
        return format!("short C2H {payload:02x?}");
    }
    let h0 = le32(payload, 0);
    let h1 = le32(payload, 4);
    let body = &payload[8..];
    // The firmware's receive and done acknowledgements of a command (class 0, functions 0 and 1).
    if h0 & 0x3 == 1 && (h0 >> 2) & 0x3f == 0 && (h0 >> 8) & 0xff <= 1 && body.len() >= 4 {
        let w = le32(body, 0);
        let what = if (h0 >> 8) & 0xff == 0 { "received" } else { "done" };
        let ret = if (h0 >> 8) & 0xff == 1 { format!(", return {}", (w >> 16) & 0xff) } else { String::new() };
        return format!(
            "command cat {} class {:#x} func {:#x} {what}{ret} (sequence {})",
            w & 0x3,
            (w >> 2) & 0x3f,
            (w >> 8) & 0xff,
            if what == "done" { (w >> 24) & 0xff } else { (w >> 16) & 0xff }
        );
    }
    let shown: Vec<String> = body.iter().take(24).map(|b| format!("{b:02x}")).collect();
    format!(
        "C2H cat {} class {:#x} func {:#x} len {}: {}{}",
        h0 & 0x3,
        (h0 >> 2) & 0x3f,
        (h0 >> 8) & 0xff,
        h1 & 0x3fff,
        shown.join(" "),
        if body.len() > 24 { " ..." } else { "" }
    )
}

impl Summary {
    /// Adds a transfer that arrived `host_us` microseconds after the start.
    pub fn add_transfer_at(&mut self, transfer: &[u8], host_us: u64) {
        self.host_us = host_us;
        self.add_transfer(transfer);
    }

    pub fn add_transfer(&mut self, transfer: &[u8]) {
        self.transfers += 1;
        self.bytes += transfer.len() as u64;
        let (packets, error) = walk(transfer);
        if let Some(error) = error {
            if self.walk_errors.len() < 20 {
                self.walk_errors.push(error);
            }
        }
        for packet in packets {
            self.add_packet(&packet);
        }
    }

    fn add_packet(&mut self, packet: &Packet) {
        *self.packets_by_type.entry(packet.desc.kind).or_default() += 1;
        match packet.desc.kind {
            TYPE_WIFI => self.add_frame(packet),
            TYPE_PPDU_STATUS => {
                if let Some(status) = phy_status(packet.payload, packet.desc.mac_info_valid) {
                    *self.ie_maps.entry(status.ie_map).or_default() += 1;
                    if let Some(cfo) = status.cfo_khz {
                        self.cfo.push(cfo);
                    }
                }
                if let Some(rssi) = ppdu_rssi(packet.payload, packet.desc.mac_info_valid) {
                    self.rssi.push(rssi);
                    if let Some(frames) = self.pending.remove(&packet.desc.ppdu_count) {
                        for (bssid, awdl) in frames {
                            if let Some(bss) = bssid.and_then(|b| self.bss.get_mut(&b)) {
                                bss.rssi.push(rssi);
                            }
                            if let Some(frame) = awdl.and_then(|i| self.awdl.get_mut(i)) {
                                frame.rssi = Some(rssi);
                            }
                        }
                    }
                }
            }
            TYPE_C2H => {
                let p = packet.payload;
                if let Some(report) = tx_report(p) {
                    self.tx_reports.push(report);
                } else if self.c2h.len() < 40 {
                    self.c2h.push(c2h_text(p));
                }
            }
            _ => {}
        }
    }

    fn add_frame(&mut self, packet: &Packet) {
        let frame = packet.payload;
        if packet.desc.crc_error {
            self.crc_errors += 1;
            return;
        }
        if frame.len() < 10 {
            return;
        }
        let kind = (frame[0] >> 2) & 0x3;
        let subtype = frame[0] >> 4;
        *self.frames_by_kind.entry((kind, subtype)).or_default() += 1;
        *self.rates.entry(packet.desc.rate).or_default() += 1;
        // Frames of an earlier PPDU never got a status report.
        self.pending.retain(|count, _| *count == packet.desc.ppdu_count);
        if let (Some(own), Some(a1), Some(a2)) = (self.own_address, frame.get(4..10), frame.get(10..16)) {
            if a2 == own {
                self.from_us += 1;
            }
            let to_control = self.control_address.is_some_and(|c| a1 == c);
            if a1 == own || to_control {
                let what = addressed_frame(frame, kind, subtype, packet.desc.rate);
                let list = if to_control { &mut self.to_control } else { &mut self.to_us };
                if list.len() < 40 {
                    list.push(what);
                }
            }
        }
        let mut bssid_seen = None;
        if kind == 0 && (subtype == 8 || subtype == 5) && frame.len() >= 24 + 12 + 4 {
            let bssid = mac(&frame[16..22]);
            let (ssid, channel) = beacon_ies(&frame[24..frame.len() - 4]);
            let bss = self.bss.entry(bssid.clone()).or_default();
            bss.frames += 1;
            if !ssid.is_empty() {
                bss.ssid = ssid;
            }
            bss.channel = channel.or(bss.channel);
            bssid_seen = Some(bssid);
        }
        let without_fcs = &frame[..frame.len().saturating_sub(4)];
        let awdl = (without_fcs.len() >= 24 && is_awdl(without_fcs)).then(|| {
            self.awdl.push(AwdlFrame {
                bytes: without_fcs.to_vec(),
                host_us: self.host_us,
                free_run: packet.desc.free_run,
                rssi: None,
                rate: packet.desc.rate,
            });
            self.awdl.len() - 1
        });
        self.pending.entry(packet.desc.ppdu_count).or_default().push((bssid_seen, awdl));
    }
}

/// A frame addressed to one of our addresses, described: kind, sender, the SSID of a probe response, rate,
/// sequence number and whether it is a retransmission (the sender repeats an unacknowledged frame with the
/// same sequence number and Retry set).
fn addressed_frame(frame: &[u8], kind: u8, subtype: u8, rate: u16) -> String {
    let mut what = format!("{} from {}", frame_name(kind, subtype), mac(&frame[10..16]));
    if kind == 0 && subtype == 5 && frame.len() >= 24 + 12 + 4 {
        what.push_str(&format!(" {:?}", beacon_ies(&frame[24..frame.len() - 4]).0));
    }
    what.push_str(&format!(" at {}", rate_name(rate)));
    if let Some(sc) = frame.get(22..24) {
        let retry = if frame[1] & 0x08 != 0 { ", retry" } else { "" };
        what.push_str(&format!(", seq {}{retry}", u16::from_le_bytes([sc[0], sc[1]]) >> 4));
    }
    what
}

#[cfg(test)]
mod tests {
    #[test]
    fn frames_too_short_to_say_are_not_awdl() {
        // Found by the `rx` fuzz target: an empty frame panicked.
        assert!(!is_awdl(&[]));
        assert!(!is_awdl(&[0x08]));
        assert_eq!(awdl_action_subtype(&[]), None);
        let mut data = vec![0x08; 22];
        data[16..22].copy_from_slice(&AWDL_BSSID);
        assert!(is_awdl(&data));
    }

    use super::*;

    #[test]
    fn command_acknowledgements_are_named() {
        // Done: MAC category, class 8 (media report) function 4, return 0, sequence 3.
        let mut done = vec![0x01, 0x01, 0, 0, 12, 0, 0, 0];
        done.extend_from_slice(&[0x21, 0x04, 0x00, 0x03]);
        assert_eq!(c2h_text(&done), "command cat 1 class 0x8 func 0x4 done, return 0 (sequence 3)");
        // Received: class 9 (offload) function 0x14, sequence 0.
        let mut received = vec![0x01, 0x00, 0, 0, 12, 0, 0, 0];
        received.extend_from_slice(&[0x25, 0x14, 0x00, 0x00]);
        assert_eq!(c2h_text(&received), "command cat 1 class 0x9 func 0x14 received (sequence 0)");
    }

    #[test]
    fn airtimes_of_legacy_rates() {
        // A 14-byte ACK: 304 µs at 1 Mb/s, 44 µs at 6 Mb/s, 28 µs at 24 Mb/s.
        assert_eq!(airtime_us(0, 14), Some(304));
        assert_eq!(airtime_us(4, 14), Some(44));
        assert_eq!(airtime_us(8, 14), Some(28));
        assert_eq!(airtime_us(3, 100), Some(192 + 73));
        assert_eq!(airtime_us(0x87, 100), None);
    }

    fn descriptor(kind: u8, size: usize, drv_info_units: u32, long: bool, d1: u32, d3: u32) -> Vec<u8> {
        let d0 = size as u32 | u32::from(kind) << 24 | drv_info_units << 28 | if long { 1 << 31 } else { 0 };
        let mut out = Vec::new();
        for word in [d0, d1, 0, d3] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        if long {
            out.extend_from_slice(&[0u8; 16]);
        }
        out
    }

    fn beacon(bssid: [u8; 6], ssid: &str, channel: u8) -> Vec<u8> {
        let mut f = vec![0x80, 0x00, 0, 0];
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&[0x10, 0x00]);
        f.extend_from_slice(&[0u8; 8]);
        f.extend_from_slice(&[0x64, 0x00, 0x11, 0x04]);
        f.push(0);
        f.push(ssid.len() as u8);
        f.extend_from_slice(ssid.as_bytes());
        f.extend_from_slice(&[3, 1, channel]);
        f.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        f
    }

    fn pad8(buffer: &mut Vec<u8>) {
        while !buffer.len().is_multiple_of(8) {
            buffer.push(0xee);
        }
    }

    #[test]
    fn a_transfer_with_a_beacon_a_status_and_a_c2h_is_walked() {
        let frame = beacon([2, 0x11, 0x22, 0x33, 0x44, 0x55], "home", 6);
        let mut transfer = descriptor(TYPE_WIFI, frame.len(), 1, true, 4 << 16 | 2 << 4, 0);
        transfer.extend_from_slice(&[0xaa; 8]);
        transfer.extend_from_slice(&frame);
        pad8(&mut transfer);
        // PPDU status of the same PPDU: MAC info with one user (padded to 8 bytes), no PLCP, then the PHY header.
        let mut status = Vec::new();
        status.extend_from_slice(&1u32.to_le_bytes());
        status.extend_from_slice(&0u32.to_le_bytes());
        status.extend_from_slice(&[0u8; 8]);
        let rssi_raw = 2 * (110 - 40);
        let phy_w0 = 1u32 << 7 | 1 << 8 | (rssi_raw as u32) << 24;
        status.extend_from_slice(&phy_w0.to_le_bytes());
        status.extend_from_slice(&0u32.to_le_bytes());
        let mut d = descriptor(TYPE_PPDU_STATUS, status.len(), 0, false, 2 << 4, 0);
        d[2] |= 0x80; // MAC info valid (bit 23)
        transfer.extend_from_slice(&d);
        transfer.extend_from_slice(&status);
        pad8(&mut transfer);
        let c2h = [0x01, 0x02, 0x03, 0x00, 0x0c, 0x00, 0x00, 0x00, 0xab, 0xcd, 0xef, 0x01];
        transfer.extend_from_slice(&descriptor(TYPE_C2H, c2h.len(), 0, false, 0, 0));
        transfer.extend_from_slice(&c2h);

        let (packets, error) = walk(&transfer);
        assert_eq!(error, None);
        assert_eq!(packets.len(), 3);
        assert_eq!(packets[0].payload, &frame[..]);
        assert_eq!(packets[0].desc.rate, 4);
        assert_eq!(packets[0].desc.ppdu_count, 2);
        assert_eq!(ppdu_rssi(packets[1].payload, packets[1].desc.mac_info_valid), Some(-40));

        let mut summary = Summary::default();
        summary.add_transfer(&transfer);
        assert_eq!(summary.frames_by_kind.get(&(0, 8)), Some(&1));
        let bss = &summary.bss["02:11:22:33:44:55"];
        assert_eq!(bss.ssid, "home");
        assert_eq!(bss.channel, Some(6));
        assert_eq!(bss.rssi, [-40]);
        assert_eq!(summary.c2h.len(), 1);
        assert!(summary.c2h[0].starts_with("C2H cat 1 class 0x0 func 0x2 len 12"));
    }

    #[test]
    fn a_packet_running_past_the_transfer_stops_the_walk() {
        let mut transfer = descriptor(TYPE_WIFI, 100, 0, false, 0, 0);
        transfer.extend_from_slice(&[0u8; 40]);
        let (packets, error) = walk(&transfer);
        assert!(packets.is_empty());
        assert!(error.unwrap().contains("runs past"));
    }

    #[test]
    fn frames_with_a_bad_fcs_are_only_counted() {
        let frame = beacon([2, 0, 0, 0, 0, 1], "x", 1);
        let mut transfer = descriptor(TYPE_WIFI, frame.len(), 0, false, 0, 1 << 9);
        transfer.extend_from_slice(&frame);
        let mut summary = Summary::default();
        summary.add_transfer(&transfer);
        assert_eq!(summary.crc_errors, 1);
        assert!(summary.bss.is_empty());
    }

    #[test]
    fn rates_and_frame_kinds_have_names() {
        assert_eq!(rate_name(0), "1M");
        assert_eq!(rate_name(11), "54M");
        assert_eq!(rate_name(0x87), "HT MCS7");
        assert_eq!(rate_name(0x199), "HE 2SS MCS9");
        assert_eq!(frame_name(0, 8), "beacon");
        assert_eq!(frame_name(1, 13), "ACK");
        assert_eq!(frame_name(0, 15), "mgmt subtype 15");
    }
}
