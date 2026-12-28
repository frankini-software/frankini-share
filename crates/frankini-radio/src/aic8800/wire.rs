// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What travels on the AIC8800D80's bulk endpoints: messages to the chip's tasks, their answers, and received
//! frames, several to a transfer. All little endian.
//!
//! A message to the chip is a 4-byte transport header (length and kind), 4 bytes left at 0, then the message: its
//! number, the task it is for, the sender (the host is task 100), the length of its parameters, the parameters.
//! The number holds the task in its high 6 bits.
//!
//! From the chip, each item starts with its length and its kind. A message's answer has 4 more bytes (a pattern)
//! before its parameters. A received frame follows a 60-byte header: when it arrived, how (rate, signal), on which
//! channel, and which interface it is for.

use crate::esp32::link::crc32;
use crate::phy::Bandwidth;
use crate::stick::Rate;

/// The host's task number.
const HOST: u16 = 100;
/// The transport kinds.
const KIND_SENT: u8 = 0x01;
const KIND_CONFIG: u8 = 0x10;
const KIND_MESSAGE: u8 = 0x11;
/// What the firmware says of a frame it sent, and a line of its log.
pub const KIND_CONFIRMATION: u8 = 0x12;
pub const KIND_LOG: u8 = 0x13;
/// Bytes of a received frame's header.
pub const FRAME_HEADER: usize = 60;
/// The longest parameters a 12-bit transport length takes.
const MAX_PARAMS: usize = 0xfff - 12;

pub fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

pub fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Message parameters that are 32-bit values.
pub fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// The transfer that carries message `id` with `params`.
pub fn message(id: u16, params: &[u8]) -> Result<Vec<u8>, String> {
    if params.len() > MAX_PARAMS {
        return Err(format!("message {id:#06x}: {} bytes of parameters are too many", params.len()));
    }
    let length = params.len() as u16;
    let mut out = Vec::with_capacity(16 + params.len());
    out.extend_from_slice(&(length + 12).to_le_bytes());
    out.extend_from_slice(&[KIND_MESSAGE, 0, 0, 0, 0, 0]);
    for field in [id, id >> 10, HOST, length] {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out.extend_from_slice(params);
    Ok(out)
}

/// Where a frame's number starts in the word that has its rate below it.
const NUMBER_AT: u32 = 14;

/// The rate as the firmware is told it, or `None` for one the chip does not send: the MCS or the legacy rate's number
/// (4 is 6 Mb/s, 11 is 54), the width from bit 7, the format from bit 11 (2 is HT, 4 is VHT). The guard interval is
/// always the long one.
fn rate_field(rate: Rate) -> Option<u32> {
    let (format, width, index) = match rate {
        Rate::Legacy(_) => (0, 0, rate.code()?.0),
        Rate::Ht { mcs, .. } if mcs < 8 => (2, 0, mcs.into()),
        Rate::Vht { mcs, bw, .. } if mcs < 10 => {
            let width = match bw {
                Bandwidth::Mhz20 => 0,
                Bandwidth::Mhz40 => 1,
                Bandwidth::Mhz80 => 2,
            };
            (4, width, mcs.into())
        }
        _ => return None,
    };
    Some(format << 11 | width << 7 | index)
}

/// The transfer that sends `frame`, a whole 802.11 frame without its FCS, from interface `interface` at `rate`; the
/// firmware says how it went under `number`.
///
/// After the 4-byte transport header, 28 bytes for the firmware: the frame's length, its rate and number, the
/// addresses and the type of an Ethernet frame (none here), the queue (voice), the TID and the station (none), the
/// interface, and the mark of a frame that is sent as it is.
pub fn outgoing(frame: &[u8], interface: u8, rate: Rate, number: u16) -> Result<Vec<u8>, String> {
    const AS_IT_IS: u16 = 1 << 3;
    /// Its outcome is asked for; its rate is the one given.
    const ASKED: u32 = 1 << 31 | 1 << 30;
    let rate = rate_field(rate).ok_or_else(|| format!("{rate:?} is not a rate the chip sends"))?;
    let whole = (4 + 28 + frame.len()).next_multiple_of(4);
    if whole > 0xfff {
        return Err(format!("a frame of {} bytes is too long to send", frame.len()));
    }
    let mut out = Vec::with_capacity(whole);
    out.extend_from_slice(&(whole as u16).to_le_bytes());
    out.extend_from_slice(&[KIND_SENT, 0]);
    out.extend_from_slice(&(frame.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0; 2]);
    out.extend_from_slice(&(ASKED | u32::from(number) << NUMBER_AT | rate).to_le_bytes());
    out.extend_from_slice(&[0; 14]);
    out.extend_from_slice(&[3, 0xff, interface, 0xff]);
    out.extend_from_slice(&AS_IT_IS.to_le_bytes());
    out.extend_from_slice(frame);
    out.resize(whole, 0);
    Ok(out)
}

/// What the firmware says of a frame it sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confirmation {
    pub number: u16,
    /// Bit 0: done with; 1: sent and not acknowledged; 2: not sent; 3: acknowledged.
    pub status: u32,
}

impl Confirmation {
    pub const NOT_SENT: u32 = 1 << 2;
    pub const ACKNOWLEDGED: u32 = 1 << 3;
}

pub fn confirmation(bytes: &[u8]) -> Option<Confirmation> {
    // The frame's whole word comes back, the rate with the number.
    Some(Confirmation { status: le32(bytes, 0)?, number: (le32(bytes, 4)? >> NUMBER_AT) as u16 })
}

/// One item of a received transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item<'a> {
    /// A message of the chip: an answer or an indication.
    Message { id: u16, params: &'a [u8] },
    /// A received frame, header and frame.
    Frame { header: &'a [u8], frame: &'a [u8] },
    /// Something else, by its kind: [`KIND_CONFIRMATION`], [`KIND_LOG`].
    Other { kind: u8, bytes: &'a [u8] },
}

/// The items of a transfer, and what is wrong with it where the walk had to stop.
pub fn items(transfer: &[u8]) -> (Vec<Item<'_>>, Option<String>) {
    let mut out = Vec::new();
    let mut at = 0;
    while let (Some(length), Some(&kind)) = (le16(transfer, at), transfer.get(at + 2)) {
        let length = usize::from(length);
        if length == 0 {
            break;
        }
        let head = if kind & KIND_CONFIG != 0 { 4 } else { FRAME_HEADER };
        let Some(body) = transfer.get(at + head..at + head + length) else {
            let left = transfer.len() - at;
            return (out, Some(format!("an item of kind {kind:#04x} and {length} bytes at {at}, with {left} left")));
        };
        if kind & KIND_CONFIG == 0 {
            out.push(Item::Frame { header: &transfer[at..at + head], frame: body });
            at += head + length;
            continue;
        }
        let kind = kind & 0x7f;
        if kind == KIND_MESSAGE {
            let (id, params) = (le16(body, 0), le16(body, 6).and_then(|n| body.get(12..12 + usize::from(n))));
            let (Some(id), Some(params)) = (id, params) else {
                return (out, Some(format!("a message of {length} bytes at {at} is shorter than it says")));
            };
            out.push(Item::Message { id, params });
        } else {
            out.push(Item::Other { kind, bytes: body });
        }
        at += head + length.next_multiple_of(4);
    }
    (out, None)
}

/// How a frame was modulated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Format {
    /// 802.11a/b/g, in units of 100 kb/s.
    Legacy(u16),
    Ht(u8),
    Vht {
        mcs: u8,
        streams: u8,
    },
    He {
        mcs: u8,
        streams: u8,
    },
    Unknown(u8),
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Format::Legacy(r) => write!(f, "{}.{} Mb/s", r / 10, r % 10),
            Format::Ht(mcs) => write!(f, "HT MCS {mcs}"),
            Format::Vht { mcs, streams } => write!(f, "VHT MCS {mcs} x{streams}"),
            Format::He { mcs, streams } => write!(f, "HE MCS {mcs} x{streams}"),
            Format::Unknown(code) => write!(f, "format {code}"),
        }
    }
}

impl Format {
    /// The rate in [`crate::rx::rate_name`]'s code; 0xffff for one it does not have.
    pub fn rate_code(self) -> u16 {
        const RATES: [u16; 12] = [10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540];
        let streams = |s: u8| u16::from(s.saturating_sub(1) & 7) << 4;
        match self {
            Format::Legacy(rate) => RATES.iter().position(|r| *r == rate).map_or(0xffff, |code| code as u16),
            Format::Ht(mcs) => 0x80 | u16::from(mcs & 0x7f),
            Format::Vht { mcs, streams: s } => 0x100 | streams(s) | u16::from(mcs & 0xf),
            Format::He { mcs, streams: s } => 0x180 | streams(s) | u16::from(mcs & 0xf),
            Format::Unknown(_) => 0xffff,
        }
    }
}

/// What a received frame's header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    pub tsf: u64,
    pub format: Format,
    /// The width it was received at, in MHz.
    pub width: u16,
    pub rssi: i8,
    pub fcs_error: bool,
    /// The primary channel's frequency in MHz.
    pub frequency: u16,
    /// For the monitor interface, not another one of the chip's.
    pub monitor: bool,
}

/// The rates of the legacy rate codes: 802.11b in order, then the OFDM signal field's codes.
const LEGACY: [u16; 16] = [10, 20, 55, 110, 0, 0, 0, 0, 480, 240, 120, 60, 540, 360, 180, 90];

pub fn received(header: &[u8]) -> Option<Received> {
    if header.len() < FRAME_HEADER {
        return None;
    }
    let tsf = u64::from(le32(header, 4)?) | u64::from(le32(header, 8)?) << 32;
    // The receive vector: format and width, antennas, signal, legacy length and rate, signal of the wider formats;
    // then what the format has of its own.
    let v = &header[12..28];
    let width = [20, 40, 80, 160].get(usize::from(v[0] >> 4 & 0x7)).copied().unwrap_or(0);
    let format = match v[0] & 0xf {
        0 | 1 => Format::Legacy(LEGACY[usize::from(v[4] >> 4)]),
        2 | 3 => Format::Ht(v[7] & 0x7f),
        4 => Format::Vht { mcs: v[9] & 0xf, streams: (v[9] >> 4 & 0x7) + 1 },
        5..=8 => Format::He { mcs: v[12] & 0xf, streams: (v[12] >> 4 & 0x7) + 1 },
        code => Format::Unknown(code),
    };
    Some(Received {
        tsf,
        format,
        width,
        rssi: v[2] as i8,
        fcs_error: le32(header, 36)? & 1 << 8 != 0,
        frequency: le16(header, 42)?,
        monitor: header[48] & 0x80 != 0,
    })
}

/// Whether `frame` ends with its own FCS (the CRC-32 of 802.11, little endian).
pub fn ends_with_fcs(frame: &[u8]) -> bool {
    let Some((body, fcs)) = frame.split_last_chunk::<4>() else { return false };
    crc32(body) == u32::from_le_bytes(*fcs)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A message of the chip as it travels, padded to 4 bytes.
    pub fn answer(id: u16, params: &[u8]) -> Vec<u8> {
        let mut out = ((12 + params.len()) as u16).to_le_bytes().to_vec();
        out.extend_from_slice(&[KIND_MESSAGE, 0]);
        for field in [id, HOST, id >> 10, params.len() as u16] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(params);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// A received frame as it travels: VHT MCS 3, one stream, 80 MHz, -51 dBm, primary 5220 MHz.
    pub fn heard(frame: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; FRAME_HEADER];
        h[..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
        h[4..12].copy_from_slice(&0x1_0000_0002u64.to_le_bytes());
        h[12] = 4 | 2 << 4;
        h[14] = -51i8 as u8;
        h[21] = 3;
        h[42..44].copy_from_slice(&5220u16.to_le_bytes());
        h[48] = 0x80;
        h.extend_from_slice(frame);
        h
    }

    #[test]
    fn a_message_has_its_transport_header_and_its_task() {
        // The debug task's (1) memory read of 0x40500000.
        let m = message(0x400, &0x4050_0000u32.to_le_bytes()).unwrap();
        assert_eq!(m, [16, 0, 0x11, 0, 0, 0, 0, 0, 0x00, 0x04, 1, 0, 100, 0, 4, 0, 0, 0, 0x50, 0x40]);
        // The longest one the bring-up sends: a memory block.
        let m = message(0x40b, &[0; 1032]).unwrap();
        assert_eq!((m.len(), &m[..2]), (1048, &1044u16.to_le_bytes()[..]));
        assert!(message(0x40b, &[0; 5000]).is_err());
    }

    #[test]
    fn a_frame_to_send_has_its_descriptor() {
        let t = outgoing(&[0xd0; 26], 2, Rate::Legacy(12), 5).unwrap();
        // 4 + 28 + 26 bytes, to a multiple of 4.
        assert_eq!((t.len(), &t[..8]), (60, &[60, 0, 1, 0, 26, 0, 0, 0][..]));
        assert_eq!(le32(&t, 8), Some(0xc000_0000 | 5 << 14 | 4));
        assert_eq!(&t[26..32], &[3, 0xff, 2, 0xff, 8, 0]);
        assert_eq!((&t[32..58], &t[58..]), (&[0xd0; 26][..], &[0, 0][..]));
        assert!(outgoing(&[0; 4096], 0, Rate::Legacy(12), 0).is_err());
        assert!(outgoing(&[0; 26], 0, Rate::Ht { mcs: 8, sgi: false }, 0).is_err());
    }

    #[test]
    fn a_rate_is_told_by_format_width_and_index() {
        let vht = |mcs, bw| rate_field(Rate::Vht { mcs, sgi: false, bw });
        assert_eq!((rate_field(Rate::Legacy(48)), rate_field(Rate::Legacy(108))), (Some(8), Some(11)));
        assert_eq!(rate_field(Rate::Ht { mcs: 7, sgi: false }), Some(0x1007));
        assert_eq!((vht(8, Bandwidth::Mhz20), vht(9, Bandwidth::Mhz80)), (Some(0x2008), Some(0x2109)));
        assert_eq!((vht(10, Bandwidth::Mhz20), rate_field(Rate::Legacy(13))), (None, None));
    }

    #[test]
    fn a_confirmation_is_read() {
        let word = outgoing(&[0xd0; 26], 2, Rate::Ht { mcs: 7, sgi: false }, 63).unwrap()[8..12].to_vec();
        let bytes = [&[9, 0, 0, 0][..], &word].concat();
        assert_eq!(confirmation(&bytes).map(|c| (c.status, c.number & 63)), Some((9, 63)));
        assert_eq!(confirmation(&bytes[..7]), None);
    }

    #[test]
    fn a_transfer_is_walked_item_by_item() {
        let mut transfer = answer(0x401, &[1, 2, 3, 4, 5]);
        transfer.extend(heard(&[0xd0; 31]));
        transfer.extend([6, 0, 0x13, 0, b'h', b'e', b'l', b'l', b'o', b'\n', 0, 0]);
        let (found, error) = items(&transfer);
        assert_eq!(error, None);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0], Item::Message { id: 0x401, params: &[1, 2, 3, 4, 5] });
        assert!(matches!(found[1], Item::Frame { header, frame } if header.len() == 60 && frame == [0xd0; 31]));
        assert_eq!(found[2], Item::Other { kind: 0x13, bytes: b"hello\n" });
        // Zeros after the last item end it, and so does the last item's missing padding.
        let padded = [&transfer[..], &[0; 16]].concat();
        assert_eq!(items(&padded), (found, None));
        assert_eq!(items(&answer(0x401, &[1, 2, 3, 4, 5])[..21]).0.len(), 1);
    }

    #[test]
    fn a_broken_transfer_keeps_what_came_before() {
        let whole = answer(0x401, &[1, 2, 3, 4]);
        for cut in 1..whole.len() {
            let mut transfer = whole.clone();
            transfer.extend_from_slice(&whole[..cut]);
            assert_eq!(items(&transfer).0.len(), 1, "cut at {cut}");
        }
        // A message whose parameters are longer than the message.
        let mut lying = whole;
        lying[10] = 200;
        assert!(items(&lying).1.is_some());
        // Any bytes.
        for seed in 0..=255u8 {
            let noise: Vec<u8> = (0..200u8).map(|i| i.wrapping_mul(31) ^ seed).collect();
            items(&noise);
        }
    }

    #[test]
    fn a_received_header_is_read() {
        let r = received(&heard(&[])).unwrap();
        assert_eq!(r.tsf, 0x1_0000_0002);
        assert_eq!(r.format, Format::Vht { mcs: 3, streams: 1 });
        assert_eq!((r.width, r.rssi, r.frequency, r.monitor, r.fcs_error), (80, -51, 5220, true, false));
        let mut legacy = heard(&[]);
        legacy[12] = 0;
        legacy[16] = 0xb0;
        assert_eq!(received(&legacy).unwrap().format, Format::Legacy(60));
        assert_eq!(received(&legacy[..59]), None);
    }

    #[test]
    fn the_rates_have_the_codes_of_the_other_sticks() {
        let name = |format: Format| crate::rx::rate_name(format.rate_code());
        assert_eq!([Format::Legacy(55), Format::Legacy(60), Format::Legacy(540)].map(name), ["5.5M", "6M", "54M"]);
        assert_eq!(name(Format::Ht(7)), "HT MCS7");
        assert_eq!(name(Format::Vht { mcs: 9, streams: 1 }), "VHT 1SS MCS9");
        assert_eq!(name(Format::He { mcs: 11, streams: 2 }), "HE 2SS MCS11");
        assert_eq!((Format::Legacy(0).rate_code(), Format::Unknown(9).rate_code()), (0xffff, 0xffff));
    }

    #[test]
    fn an_fcs_is_recognised() {
        // The CRC-32 check value of "123456789".
        let mut frame = b"123456789".to_vec();
        frame.extend_from_slice(&0xcbf4_3926u32.to_le_bytes());
        assert!(ends_with_fcs(&frame));
        frame[0] ^= 1;
        assert!(!ends_with_fcs(&frame));
        assert!(!ends_with_fcs(&[1, 2]));
    }
}
