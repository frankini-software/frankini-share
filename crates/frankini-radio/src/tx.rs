// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Sending a raw 802.11 frame: the frame behind a 24-byte WD body and a 24-byte WD info, on the band-0
//! management queue (DMA channel 8, the first bulk OUT endpoint) or on a data queue (DMA channels 0-3 by access
//! category, bulk OUT endpoints 0x09-0x0c), at a fixed rate without fallback, with a TX report requested (the
//! firmware answers with a C2H naming the report number, the result and the number of attempts). The hardware
//! appends the FCS. On a data queue the hardware may aggregate QoS data frames of one TID into A-MPDUs
//! (`Queue::Data` with `ampdu`), as Linux asks it to (`rtw89_core_tx_update_ampdu_info`).
//!
//! The descriptor layout follows Realtek's rtw89 driver for Linux (core.c, txrx.h, usb.c, mac.h; Copyright (c)
//! Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use std::time::Duration;

use nusb::transfer::{Bulk, Out};
use nusb::Endpoint;

use crate::wifi::Chip;

/// The bulk OUT endpoint of DMA channel 8 (band-0 management queue).
const MGMT_ENDPOINT: u8 = 0x05;
const CHANNEL_B0MG: u32 = 8;
const QSEL_B0_MGMT: u32 = 0x12;

/// Rate codes of the WD (`RTW89_HW_RATE_*`): CCK 1 Mb/s and OFDM 6 Mb/s.
pub const RATE_1M: u32 = 0x0;
pub const RATE_6M: u32 = 0x4;

/// The WD body and WD info for a management frame of `length` bytes (`rtw89_core_fill_txdesc` with
/// `rtw89_core_tx_update_mgmt_info` and a TX report, as the USB path sends it).
pub fn mgmt_descriptor(length: usize, mac_id: u8, rate: u32, report_sn: u8, broadcast: bool) -> [u8; 48] {
    let mut w = [0u32; 12];
    // Body: WD info follows, DMA channel, STF mode (USB), WD page, hardware sequence numbers.
    w[0] = 1 << 22 | CHANNEL_B0MG << 16 | 1 << 10 | 1 << 7 | 1 << 2 | 1;
    w[2] = QSEL_B0_MGMT << 17 | (length as u32 & 0x3fff) | u32::from(mac_id & 0x7f) << 24;
    // Info: fixed rate without fallback; at most 8 attempts; a TX report; RTS only for unicast, by hardware.
    w[6] = 1 << 30 | (rate & 0x1ff) << 16 | 1 << 10;
    w[7] = 1 << 31 | 8 << 25;
    w[9] = 1 << 10;
    w[10] = if broadcast { 0 } else { 1 << 27 } | 1 << 31 | u32::from(report_sn & 0xf);
    let mut out = [0u8; 48];
    for (i, word) in w.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// How a raw frame goes out: the WD's rate code, guard interval, data bandwidth (0 for 20 MHz, 1 for 40, 2 for 80)
/// and whether the hardware may fall back to lower rates on retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRateFields {
    pub rate: u32,
    pub gi: u32,
    pub bw: u32,
    pub fallback: bool,
}

/// Which hardware queue a frame goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Queue {
    /// The band-0 management queue: management and action frames, broadcast, and any frame sent on its own.
    #[default]
    Management,
    /// The data queue of `tid`'s access category, for a QoS data frame of that TID. With `ampdu`, the hardware
    /// may send it in an A-MPDU with the frames of the same TID and receiver after it; the receiver must have
    /// agreed to a block-ack session for the TID.
    Data { tid: u8, ampdu: Option<Ampdu> },
}

/// A-MPDU limits of a block-ack session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ampdu {
    /// The most MPDUs in one A-MPDU (1-64; the receiver's window).
    pub max_frames: u8,
    /// The receiver's minimum MPDU start spacing, as its HT capabilities give it (0-7).
    pub density: u8,
}

/// The data queues by access category (`rtw89_core_get_qsel`, `rtw89_core_get_ch_dma`,
/// `rtw89_core_get_tid_indicate`): queue select, DMA channel and TID indication of `tid`.
fn data_queue(tid: u8) -> (u32, u32, u32) {
    let tid = tid & 7;
    let (qsel, channel) = match tid {
        1 | 2 => (1, 1),
        4 | 5 => (2, 2),
        6 | 7 => (3, 3),
        _ => (0, 0),
    };
    (qsel, channel, u32::from(matches!(tid, 2 | 3 | 5 | 7)))
}

/// The bulk OUT endpoint of a queue: 0x05 for management, 0x09-0x0c for the data DMA channels 0-3 (Linux's
/// `bulkout_id` for this chip over the interface's OUT endpoints 05, 06, 07, 09, 0a, 0b, 0c).
pub fn endpoint_of(queue: Queue) -> u8 {
    match queue {
        Queue::Management => MGMT_ENDPOINT,
        Queue::Data { tid, .. } => [0x09, 0x0a, 0x0b, 0x0c][data_queue(tid).1 as usize],
    }
}

/// The bulk endpoints' packet size (USB 2.0 high speed): a transfer that is a whole number of packets needs a
/// zero-length packet after it, or the chip waits for more.
pub const USB_PACKET: usize = 512;

/// How many times a raw frame is sent at most: once without ACK, otherwise until acknowledged.
pub fn attempt_limit(no_ack: bool) -> u8 {
    if no_ack {
        1
    } else {
        8
    }
}

/// The WD body and WD info for a raw frame of `length` bytes whose sequence number `seq` is kept (no hardware
/// sequence numbers), sent up to [`attempt_limit`] times through `queue`.
#[allow(clippy::too_many_arguments)]
pub fn raw_descriptor(
    length: usize,
    mac_id: u8,
    f: TxRateFields,
    no_ack: bool,
    seq: u16,
    report_sn: u8,
    broadcast: bool,
    queue: Queue,
) -> [u8; 48] {
    let (qsel, channel, tid_indicate, ampdu) = match queue {
        Queue::Management => (QSEL_B0_MGMT, CHANNEL_B0MG, 0, None),
        Queue::Data { tid, ampdu } => {
            let (qsel, channel, indicate) = data_queue(tid);
            (qsel, channel, indicate, ampdu)
        }
    };
    let mut w = [0u32; 12];
    w[0] = 1 << 22 | channel << 16 | 1 << 10 | 1 << 7;
    w[2] = qsel << 17 | tid_indicate << 23 | (length as u32 & 0x3fff) | u32::from(mac_id & 0x7f) << 24;
    // Our sequence number (11:0); A-MPDU allowed (bit 12).
    w[3] = u32::from(seq & 0xfff) | if ampdu.is_some() { 1 << 12 } else { 0 };
    // Fixed rate (bit 30), data bandwidth (29:28), GI/LTF (27:25), rate (24:16); bit 10 forbids rate fallback.
    w[6] = 1 << 30
        | (f.bw & 0x3) << 28
        | (f.gi & 0x7) << 25
        | (f.rate & 0x1ff) << 16
        | if f.fallback { 0 } else { 1 << 10 };
    // Attempt limit; the most MPDUs per A-MPDU less one (7:0); the receiver's MPDU spacing (info 2, 20:18).
    w[7] = 1 << 31 | u32::from(attempt_limit(no_ack)) << 25;
    if let Some(a) = ampdu {
        w[7] |= u32::from(a.max_frames.clamp(1, 64) - 1);
        w[8] = u32::from(a.density & 0x7) << 18;
    }
    // A TX report (info 3, bit 10) under number `report_sn`, unless it is 0.
    w[9] = if report_sn & 0xf != 0 { 1 << 10 } else { 0 };
    w[10] = if broadcast { 0 } else { 1 << 27 } | 1 << 31 | u32::from(report_sn & 0xf);
    let mut out = [0u8; 48];
    for (i, word) in w.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// A raw frame with its descriptor, ready for the endpoint of `queue` ([`endpoint_of`]).
pub fn raw_packet(frame: &[u8], mac_id: u8, f: TxRateFields, no_ack: bool, report_sn: u8, queue: Queue) -> Vec<u8> {
    let seq = frame.get(22..24).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) >> 4);
    let broadcast = frame.get(4).is_some_and(|b| b & 1 != 0);
    let mut packet = raw_descriptor(frame.len(), mac_id, f, no_ack, seq, report_sn, broadcast, queue).to_vec();
    packet.extend_from_slice(frame);
    packet
}

/// A probe request from `source` to everyone, for SSID `ssid` (empty for any), offering the 2.4 GHz rates
/// (or only the OFDM ones at 5 GHz) and naming `channel`.
pub fn probe_request(source: [u8; 6], ssid: &[u8], channel: u8) -> Vec<u8> {
    let mut f = vec![0x40, 0x00, 0x00, 0x00];
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&source);
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&[0, 0]);
    f.push(0);
    f.push(ssid.len() as u8);
    f.extend_from_slice(ssid);
    if channel <= 14 {
        f.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
        f.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6c]);
    } else {
        f.extend_from_slice(&[1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]);
    }
    f.extend_from_slice(&[3, 1, channel]);
    f
}

/// Sends management frames on the management endpoint.
pub struct Injector {
    endpoint: Endpoint<Bulk, Out>,
    report_sn: u8,
}

impl Injector {
    pub fn open(chip: &Chip) -> Result<Self, String> {
        let endpoint = chip
            .interface
            .endpoint::<Bulk, Out>(MGMT_ENDPOINT)
            .map_err(|e| format!("cannot open endpoint {MGMT_ENDPOINT:02x}: {e}"))?;
        Ok(Injector { endpoint, report_sn: 0 })
    }

    /// The endpoint, for a caller that manages its transfers itself.
    pub fn into_endpoint(self) -> Endpoint<Bulk, Out> {
        self.endpoint
    }

    /// Sends `frame` (without FCS) at `rate`; returns the TX report number asked for.
    pub fn send(&mut self, frame: &[u8], rate: u32) -> Result<u8, String> {
        self.report_sn = (self.report_sn + 1) & 0xf;
        if self.report_sn == 0 {
            self.report_sn = 1;
        }
        let broadcast = frame.get(4..10).is_some_and(|a| a.iter().all(|b| *b == 0xff));
        let mut packet = mgmt_descriptor(frame.len(), crate::vif::MAC_ID, rate, self.report_sn, broadcast).to_vec();
        packet.extend_from_slice(frame);
        let whole_packets = packet.len().is_multiple_of(USB_PACKET);
        self.endpoint.submit(packet.into());
        let done = self.endpoint.wait_next_complete(Duration::from_secs(2)).ok_or("the frame was not taken in 2 s")?;
        done.status.map_err(|e| format!("the frame failed: {e}"))?;
        if whole_packets {
            // A transfer of whole USB packets ends with a zero-length packet.
            self.endpoint.submit(Vec::<u8>::new().into());
            let done = self
                .endpoint
                .wait_next_complete(Duration::from_secs(2))
                .ok_or("the end of the frame was not taken in 2 s")?;
            done.status.map_err(|e| format!("the end of the frame failed: {e}"))?;
        }
        Ok(self.report_sn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_descriptor_of_a_broadcast_probe_at_1m() {
        let d = mgmt_descriptor(60, 0, RATE_1M, 3, true);
        let word = |i: usize| u32::from_le_bytes(d[4 * i..4 * i + 4].try_into().unwrap());
        assert_eq!(word(0), 0x0048_0485);
        assert_eq!(word(2), 0x0024_003c);
        assert_eq!(word(6), 0x4000_0400);
        assert_eq!(word(9), 0x400);
        assert_eq!(word(10), 0x8000_0003);
    }

    #[test]
    fn a_raw_frame_keeps_its_sequence_number_and_is_sent_once() {
        let mut frame = probe_request([2, 0, 0, 0, 0, 1], b"", 6);
        frame[22..24].copy_from_slice(&(0x123u16 << 4).to_le_bytes());
        let p =
            raw_packet(&frame, 0, TxRateFields { rate: 6, gi: 0, bw: 0, fallback: false }, true, 5, Queue::Management);
        let word = |i: usize| u32::from_le_bytes(p[4 * i..4 * i + 4].try_into().unwrap());
        assert_eq!(word(0) & 0xf, 0);
        assert_eq!(word(3), 0x123);
        assert_eq!(word(6), 0x4006_0400);
        assert_eq!(word(7), 0x8200_0000);
        assert_eq!(&p[48..], &frame[..]);
    }

    #[test]
    fn a_data_frame_of_tid_0_goes_to_the_first_data_queue_aggregated() {
        let mut frame = vec![0x88, 0, 0, 0];
        frame.extend_from_slice(&[0x06, 0x2d, 0xb8, 0x90, 0xc0, 0x37]);
        frame.extend_from_slice(&[0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x78]);
        frame.extend_from_slice(&crate::rx::AWDL_BSSID);
        frame.extend_from_slice(&(0x45u16 << 4).to_le_bytes());
        frame.extend_from_slice(&[0, 0]);
        let queue = Queue::Data { tid: 0, ampdu: Some(Ampdu { max_frames: 64, density: 5 }) };
        let p = raw_packet(&frame, 1, TxRateFields { rate: 0x109, gi: 0, bw: 2, fallback: false }, false, 7, queue);
        let word = |i: usize| u32::from_le_bytes(p[4 * i..4 * i + 4].try_into().unwrap());
        // DMA channel 0, WD info, STF mode, WD page.
        assert_eq!(word(0), 0x0040_0480);
        // MAC ID 1, queue select 0 (BE), no TID indication, 26 bytes.
        assert_eq!(word(2), 0x0100_001a);
        assert_eq!(word(3), 0x1045);
        assert_eq!(word(7), 0x9000_003f);
        assert_eq!(word(8), 5 << 18);
        assert_eq!(endpoint_of(queue), 0x09);
        // TID 5: video, DMA channel 2, TID indicated.
        let video = Queue::Data { tid: 5, ampdu: None };
        let p = raw_packet(&frame, 1, TxRateFields { rate: 4, gi: 0, bw: 0, fallback: false }, false, 7, video);
        let word = |i: usize| u32::from_le_bytes(p[4 * i..4 * i + 4].try_into().unwrap());
        assert_eq!((word(0) >> 16) & 0xf, 2);
        assert_eq!((word(2) >> 17) & 0x3f, 2);
        assert_eq!((word(2) >> 23) & 1, 1);
        assert_eq!(word(3) & (1 << 12), 0);
        assert_eq!(endpoint_of(video), 0x0b);
        assert_eq!(endpoint_of(Queue::Management), 0x05);
    }

    #[test]
    fn a_probe_request_names_its_ssid_and_channel() {
        let f = probe_request([2, 0, 0, 0, 0, 1], b"net", 1);
        assert_eq!(&f[..2], &[0x40, 0]);
        assert_eq!(&f[10..16], &[2, 0, 0, 0, 0, 1]);
        assert_eq!(&f[24..29], &[0, 3, b'n', b'e', b't']);
        assert_eq!(&f[f.len() - 3..], &[3, 1, 1]);
    }
}
