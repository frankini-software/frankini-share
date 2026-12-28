// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The framed protocol between the PC and Fraŋkini's ESP32 radio firmware (`firmware/esp32`, its `main/link.h` is
//! the reference): every message, both ways, `C5 5C type seq(u16) length(u16) payload crc(u32)`, little-endian, at
//! most 2048 bytes of payload. `seq` numbers the PC's commands; the board's reply, or its EVENT_ERROR, carries the
//! command's number back, and the board's own events carry 0. `crc` is the CRC-32 (IEEE 802.3, as zlib's `crc32`)
//! of everything after the sync pair. Encoding, a stream parser that finds the messages again after stray or
//! damaged bytes, and the payloads the driver reads.

/// The firmware's protocol version this driver speaks (`LINK_VERSION`).
pub const VERSION: u8 = 3;
pub const MAX_PAYLOAD: usize = 2048;
const SYNC: [u8; 2] = [0xc5, 0x5c];
const HEADER: usize = 7;
const CRC: usize = 4;
/// Bytes that are not a sync byte, as many as the longest message: sent first, they complete any message a crashed
/// session left half-written, which then fails its CRC, and the reader is in step again.
pub const RESYNC_FILLER: usize = HEADER + MAX_PAYLOAD + CRC;
pub const FILLER_BYTE: u8 = 0x00;

pub const CMD_PING: u8 = 0x01;
pub const CMD_INFO: u8 = 0x02;
pub const CMD_CHANNEL: u8 = 0x03;
pub const CMD_RX: u8 = 0x04;
pub const CMD_TX: u8 = 0x05;
pub const CMD_TX_RATE: u8 = 0x06;
pub const CMD_STATS: u8 = 0x07;
/// The link tests, in a firmware built with them only ([`Info::link_tests`]).
pub const CMD_SINK: u8 = 0x08;
pub const CMD_SOURCE: u8 = 0x09;
pub const CMD_BURST: u8 = 0x0b;

/// CMD_TX's flags: the board's Wi-Fi driver writes the sequence number (else the frame's own is kept), and no
/// REPLY_TX comes back (the board's counters only).
pub const TX_FLAG_SYS_SEQ: u8 = 0x01;
pub const TX_FLAG_QUIET: u8 = 0x02;

pub const REPLY_PING: u8 = 0x81;
pub const REPLY_INFO: u8 = 0x82;
pub const REPLY_CHANNEL: u8 = 0x83;
pub const REPLY_RX: u8 = 0x84;
pub const REPLY_TX: u8 = 0x85;
pub const REPLY_TX_RATE: u8 = 0x86;
pub const REPLY_STATS: u8 = 0x87;
pub const REPLY_SOURCE: u8 = 0x89;
pub const REPLY_SOURCE_END: u8 = 0x8a;
pub const REPLY_BURST: u8 = 0x8b;
pub const EVENT_RX: u8 = 0x90;
pub const EVENT_ERROR: u8 = 0x9f;

/// What EVENT_ERROR refused of a command: the command itself, or (CMD_TX) the rate it asked for, so that the frame
/// was not sent.
pub const REFUSED_COMMAND: u8 = 0;
pub const REFUSED_RATE: u8 = 1;

/// INFO's feature bits: the link test commands are built in.
pub const FEATURE_LINK_TESTS: u8 = 0x01;

/// The receiver's filter: management, control and data frames (`WIFI_PROMIS_FILTER_MASK_*`).
pub const FILTER_MGMT: u32 = 1;
pub const FILTER_CTRL: u32 = 1 << 1;
pub const FILTER_DATA: u32 = 1 << 2;

/// The frames the board's raw sender takes: 24 to 1500 bytes (`esp_wifi_80211_tx`).
pub const MIN_FRAME: usize = 24;
pub const MAX_FRAME: usize = 1500;

/// An ESP-IDF error code by name.
pub fn esp_error(code: i32) -> String {
    let name = match code {
        0 => "ESP_OK",
        -1 => "ESP_FAIL",
        0x101 => "ESP_ERR_NO_MEM",
        0x102 => "ESP_ERR_INVALID_ARG",
        0x103 => "ESP_ERR_INVALID_STATE",
        0x104 => "ESP_ERR_INVALID_SIZE",
        0x106 => "ESP_ERR_NOT_SUPPORTED",
        0x3001 => "ESP_ERR_WIFI_NOT_INIT",
        0x3002 => "ESP_ERR_WIFI_NOT_STARTED",
        0x3004 => "ESP_ERR_WIFI_IF",
        0x3005 => "ESP_ERR_WIFI_MODE",
        _ => return format!("error {code:#x}"),
    };
    name.to_string()
}

/// The chip of an INFO reply's model number (`esp_chip_model_t`).
pub fn chip_name(model: u16) -> &'static str {
    match model {
        1 => "ESP32",
        2 => "ESP32-S2",
        5 => "ESP32-C3",
        9 => "ESP32-S3",
        12 => "ESP32-C2",
        13 => "ESP32-C6",
        16 => "ESP32-H2",
        18 => "ESP32-P4",
        20 => "ESP32-C61",
        23 => "ESP32-C5",
        _ => "an unknown ESP32 chip",
    }
}

/// The reply a command is answered with.
pub fn reply_of(command: u8) -> Option<u8> {
    match command {
        CMD_PING => Some(REPLY_PING),
        CMD_INFO => Some(REPLY_INFO),
        CMD_CHANNEL => Some(REPLY_CHANNEL),
        CMD_RX => Some(REPLY_RX),
        CMD_TX => Some(REPLY_TX),
        CMD_TX_RATE => Some(REPLY_TX_RATE),
        CMD_STATS => Some(REPLY_STATS),
        CMD_BURST => Some(REPLY_BURST),
        _ => None,
    }
}

/// The CRC-32 of IEEE 802.3 (reflected, polynomial 0xEDB88320, initial and final XOR all ones).
pub fn crc32(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
                k += 1;
            }
            table[i] = c;
            i += 1;
        }
        table
    };
    !bytes.iter().fold(!0u32, |c, b| TABLE[((c ^ u32::from(*b)) & 0xff) as usize] ^ (c >> 8))
}

/// A message as it goes on the link; `payload` at most [`MAX_PAYLOAD`] bytes.
pub fn encode(kind: u8, seq: u16, payload: &[u8]) -> Vec<u8> {
    debug_assert!(payload.len() <= MAX_PAYLOAD);
    let mut out = Vec::with_capacity(HEADER + payload.len() + CRC);
    out.extend_from_slice(&SYNC);
    out.push(kind);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    let crc = crc32(&out[2..]);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// CMD_TX's payload: the tag, the flags, the rate to send at (`wifi_phy_mode_t`, `wifi_phy_rate_t`: the board sets
/// it first when it is not its current one, and refuses the frame when the rate is refused), then the frame.
pub fn tx_payload(tag: u16, flags: u8, rate: (u8, u8), frame: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(5 + frame.len());
    p.extend_from_slice(&tag.to_le_bytes());
    p.push(flags);
    p.push(rate.0);
    p.push(rate.1);
    p.extend_from_slice(frame);
    p
}

/// A message read from the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: u8,
    /// The number of the command this answers (0 for the board's own events).
    pub seq: u16,
    pub payload: Vec<u8>,
}

/// EVENT_ERROR's payload: the type of the message refused, ESP-IDF's error, and what was refused
/// ([`REFUSED_COMMAND`] or [`REFUSED_RATE`]).
pub fn refusal(p: &[u8]) -> Option<(u8, i32, u8)> {
    (p.len() >= 6).then(|| (p[0], u32_at(p, 1) as i32, p[5]))
}

pub(crate) fn u16_at(p: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([p[at], p[at + 1]])
}

pub(crate) fn u32_at(p: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(p[at..at + 4].try_into().unwrap())
}

/// Finds whole messages in the bytes read: bytes before a sync pair are skipped (the ROM's boot text after a
/// reset); a length over the limit or a CRC that does not match is taken as a false sync, and the search goes on
/// from the byte after it, so that a message among damaged bytes is still found.
#[derive(Debug, Default)]
pub struct Framer {
    buf: Vec<u8>,
    /// Bytes skipped looking for a sync pair.
    pub skipped: u64,
    /// Sync pairs that began no whole message: a length over the limit, or a CRC that did not match.
    pub damaged: u64,
}

impl Framer {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole message, if the bytes pushed hold one.
    pub fn message(&mut self) -> Option<Message> {
        loop {
            match self.buf.windows(2).position(|w| w == SYNC) {
                Some(start) => {
                    self.skipped += start as u64;
                    self.buf.drain(..start);
                }
                None => {
                    let keep = usize::from(self.buf.last() == Some(&SYNC[0]));
                    let drop = self.buf.len() - keep;
                    self.skipped += drop as u64;
                    self.buf.drain(..drop);
                    return None;
                }
            }
            if self.buf.len() < HEADER {
                return None;
            }
            let length = usize::from(u16_at(&self.buf, 5));
            if length > MAX_PAYLOAD {
                self.false_sync();
                continue;
            }
            if self.buf.len() < HEADER + length + CRC {
                return None;
            }
            if crc32(&self.buf[2..HEADER + length]) != u32_at(&self.buf, HEADER + length) {
                self.false_sync();
                continue;
            }
            let message = Message {
                kind: self.buf[2],
                seq: u16_at(&self.buf, 3),
                payload: self.buf[HEADER..HEADER + length].to_vec(),
            };
            self.buf.drain(..HEADER + length + CRC);
            return Some(message);
        }
    }

    fn false_sync(&mut self) {
        self.damaged += 1;
        self.skipped += 2;
        self.buf.drain(..2);
    }
}

/// REPLY_INFO: the protocol version, the board's address (its station address, which its hardware acknowledges),
/// the chip, and how the firmware's Wi-Fi start went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub version: u8,
    pub mac: [u8; 6],
    pub chip_model: u16,
    pub revision: u16,
    pub cores: u8,
    pub free_heap: u32,
    /// ESP-IDF's error of the Wi-Fi start-up (0 when it started), and the step it failed at (0 none).
    pub wifi_error: i32,
    pub wifi_step: u8,
    /// [`FEATURE_LINK_TESTS`] and the like.
    pub features: u8,
    pub idf: String,
}

impl Info {
    pub fn parse(p: &[u8]) -> Result<Info, String> {
        if p.len() < 22 {
            return Err(format!("an INFO reply of {} bytes", p.len()));
        }
        Ok(Info {
            version: p[0],
            mac: p[1..7].try_into().unwrap(),
            chip_model: u16_at(p, 7),
            revision: u16_at(p, 9),
            cores: p[11],
            free_heap: u32_at(p, 12),
            wifi_error: u32_at(p, 16) as i32,
            wifi_step: p[20],
            features: p[21],
            idf: String::from_utf8_lossy(&p[22..]).into_owned(),
        })
    }

    /// Whether the firmware was built with the link test commands.
    pub fn link_tests(&self) -> bool {
        self.features & FEATURE_LINK_TESTS != 0
    }

    /// Whether this is the firmware this driver speaks to, with its Wi-Fi running.
    pub fn check(&self) -> Result<(), String> {
        if self.version != VERSION {
            return Err(format!("the board's firmware speaks protocol {}, this driver {VERSION}", self.version));
        }
        if self.wifi_error != 0 {
            return Err(format!(
                "the board's Wi-Fi did not start ({} at step {})",
                esp_error(self.wifi_error),
                self.wifi_step
            ));
        }
        Ok(())
    }
}

/// EVENT_RX's header (`rx_header`) before the frame.
pub const HEARD_HEADER: usize = 26;

/// EVENT_RX: a frame heard, with the radio's view of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heard {
    /// Counts every frame the firmware's callback was given: a gap is frames dropped on the board.
    pub seq: u32,
    /// The radio's receive time, microseconds.
    pub timestamp_us: u32,
    pub rssi: i8,
    pub channel: u8,
    /// `wifi_rx_bb_format_t`: 0 11b, 1 11a/g, 2 HT, 3 VHT, 4 HE SU, 5 HE MU, 6 HE ER SU, 7 HE TB.
    pub format: u8,
    /// The 11b rate code or the L-SIG rate field.
    pub rate: u8,
    /// 0 for a frame received without error.
    pub rx_state: u8,
    pub siga1: u32,
    pub siga2: u16,
    /// The frame's length on air, FCS included (`sig_len`); 0 when the board does not say.
    pub air_length: u16,
    /// The frame without its FCS.
    pub bytes: Vec<u8>,
}

impl Heard {
    pub fn parse(p: &[u8]) -> Option<Heard> {
        if p.len() < HEARD_HEADER {
            return None;
        }
        let length = usize::from(u16_at(p, 22));
        Some(Heard {
            seq: u32_at(p, 0),
            timestamp_us: u32_at(p, 4),
            rssi: p[8] as i8,
            channel: p[10],
            format: p[12],
            rate: p[13],
            rx_state: p[14],
            siga1: u32_at(p, 16),
            siga2: u16_at(p, 20),
            air_length: u16_at(p, 24),
            bytes: p.get(HEARD_HEADER..HEARD_HEADER + length)?.to_vec(),
        })
    }

    /// The radio passed up only part of the frame: fewer bytes than its length on air without the FCS.
    pub fn cut_short(&self) -> bool {
        usize::from(self.air_length).saturating_sub(4) > self.bytes.len()
    }

    /// The rate in [`crate::rx::rate_name`]'s code (the one [`crate::stick::Incoming::rate`] gives): CCK and
    /// OFDM 0-11, HT 0x80 + MCS, VHT 0x100 + (streams - 1) << 4 + MCS, HE 0x180 + (streams - 1) << 4 + MCS.
    pub fn rate_code(&self) -> u16 {
        // The L-SIG rate field of 6, 9, 12, 18, 24, 36, 48 and 54 Mb/s.
        const OFDM: [(u8, u16); 8] = [(0xb, 4), (0xf, 5), (0xa, 6), (0xe, 7), (0x9, 8), (0xd, 9), (0x8, 10), (0xc, 11)];
        match self.format {
            0 => u16::from(self.rate & 3),
            1 => OFDM.iter().find(|(c, _)| *c == self.rate & 0xf).map_or(0xffff, |(_, r)| *r),
            2 => 0x80 | (self.siga1 & 0x7f) as u16,
            3 => 0x100 | ((((self.siga1 >> 10) & 7) as u16) << 4) | ((self.siga2 >> 4) & 0xf),
            4 | 6 => 0x180 | ((((self.siga1 >> 23) & 7) as u16) << 4) | ((self.siga1 >> 3) & 0xf) as u16,
            _ => 0xffff,
        }
    }
}

/// REPLY_STATS: the board's counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub uptime_us: u32,
    pub rx_seen: u32,
    pub rx_queued: u32,
    pub rx_dropped: u32,
    pub usb_in_bytes: u32,
    pub usb_out_bytes: u32,
    pub tx_ok: u32,
    pub tx_err: u32,
    pub tx_done_ok: u32,
    pub tx_done_fail: u32,
    pub tx_done_min_us: u32,
    pub tx_done_max_us: u32,
    pub tx_done_sum_us: u32,
    pub tx_done_count: u32,
    pub bad_messages: u32,
    pub free_heap: u32,
    pub queue_free: u32,
}

impl Stats {
    pub fn parse(p: &[u8]) -> Result<Stats, String> {
        if p.len() < 72 {
            return Err(format!("a STATS reply of {} bytes", p.len()));
        }
        let v = |i: usize| u32_at(p, i * 4);
        Ok(Stats {
            uptime_us: v(0),
            rx_seen: v(1),
            rx_queued: v(2),
            rx_dropped: v(3),
            usb_in_bytes: v(4),
            usb_out_bytes: v(5),
            tx_ok: v(7),
            tx_err: v(8),
            tx_done_ok: v(9),
            tx_done_fail: v(10),
            tx_done_min_us: v(11),
            tx_done_max_us: v(12),
            tx_done_sum_us: v(13),
            tx_done_count: v(14),
            bad_messages: v(15),
            free_heap: v(16),
            queue_free: v(17),
        })
    }
}

/// ESP-IDF's `wifi_phy_mode_t` and `wifi_phy_rate_t` of a rate to send at, for CMD_TX_RATE; `None` for one the
/// firmware's sender does not take (VHT: the ESP32's 802.11ac is 20 MHz only, and its raw sender has no VHT).
pub fn phy_rate(rate: crate::stick::Rate, five_ghz: bool) -> Option<(u8, u8)> {
    use crate::stick::Rate;
    const MODE_11B: u8 = 1;
    const MODE_11G: u8 = 2;
    const MODE_11A: u8 = 3;
    const MODE_HT20: u8 = 4;
    match rate {
        Rate::Legacy(r) => {
            // CCK long preamble, then OFDM in wifi_phy_rate_t's order.
            let cck = [(2u8, 0x00u8), (4, 0x01), (11, 0x02), (22, 0x03)];
            let ofdm =
                [(12u8, 0x0bu8), (18, 0x0f), (24, 0x0a), (36, 0x0e), (48, 0x09), (72, 0x0d), (96, 0x08), (108, 0x0c)];
            if let Some((_, code)) = cck.iter().find(|(x, _)| *x == r) {
                return (!five_ghz).then_some((MODE_11B, *code));
            }
            let (_, code) = ofdm.iter().find(|(x, _)| *x == r)?;
            Some((if five_ghz { MODE_11A } else { MODE_11G }, *code))
        }
        // MCS0-7, long guard interval from 0x10, short from 0x1a (MCS8 and 9 of HE take 0x18 and 0x19).
        Rate::Ht { mcs, sgi } if mcs < 8 => Some((MODE_HT20, if sgi { 0x1a } else { 0x10 } + mcs)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(framer: &mut Framer) -> Vec<(u8, u16, Vec<u8>)> {
        std::iter::from_fn(|| framer.message()).map(|m| (m.kind, m.seq, m.payload)).collect()
    }

    #[test]
    fn the_crc_is_zlib_s() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn messages_are_found_after_stray_bytes_and_false_syncs() {
        let mut framer = Framer::default();
        let mut stream = b"ESP-ROM:esp32c5\r\n".to_vec();
        // A false sync with a length over the limit, then two messages split across pushes.
        stream.extend_from_slice(&[0xc5, 0x5c, 0x90, 0, 0, 0xff, 0xff]);
        stream.extend_from_slice(&encode(REPLY_PING, 7, b"hello"));
        stream.extend_from_slice(&encode(REPLY_RX, 8, &0u32.to_le_bytes()));
        let (a, b) = stream.split_at(30);
        framer.push(a);
        let mut got = all(&mut framer);
        framer.push(b);
        got.extend(all(&mut framer));
        assert_eq!(got, vec![(REPLY_PING, 7, b"hello".to_vec()), (REPLY_RX, 8, vec![0, 0, 0, 0])]);
        assert!(framer.skipped >= 17);
    }

    #[test]
    fn the_filler_ends_a_message_a_crashed_session_left_half_written() {
        // The longest message, cut after its header and a few bytes, as a session that died mid-write leaves it: the
        // reader waits for the rest. The firmware's parse works as this one does.
        let stale = encode(CMD_TX, 9, &[0x5a; MAX_PAYLOAD]);
        let mut framer = Framer::default();
        framer.push(&stale[..40]);
        assert!(framer.message().is_none());
        assert_ne!(FILLER_BYTE, SYNC[0]);
        framer.push(&[FILLER_BYTE; RESYNC_FILLER]);
        framer.push(&encode(CMD_PING, 1, b"nonce"));
        assert_eq!(all(&mut framer), vec![(CMD_PING, 1, b"nonce".to_vec())]);
        // Without the filler the ping would only complete the stale message's length and be lost with it.
        let mut framer = Framer::default();
        framer.push(&stale[..40]);
        framer.push(&encode(CMD_PING, 1, b"nonce"));
        assert!(all(&mut framer).is_empty());
    }

    #[test]
    fn a_damaged_message_is_dropped_and_one_inside_it_is_still_found() {
        let inner = encode(REPLY_PING, 3, b"inside");
        // A frame heard whose payload happens to hold a whole message, damaged on the way.
        let mut outer = encode(EVENT_RX, 0, &[vec![0u8; 26], inner].concat());
        outer[HEADER + 2] ^= 0x40;
        let mut framer = Framer::default();
        framer.push(&outer);
        framer.push(&encode(REPLY_RX, 4, &[0; 4]));
        assert_eq!(all(&mut framer), vec![(REPLY_PING, 3, b"inside".to_vec()), (REPLY_RX, 4, vec![0; 4])]);
        assert!(framer.damaged >= 1);
        // A damaged length that asks for more than came waits; then the CRC tells it apart.
        let mut long = encode(REPLY_PING, 5, b"x");
        long[5] = 40;
        let mut framer = Framer::default();
        framer.push(&long);
        assert!(framer.message().is_none());
        framer.push(&[0u8; 48]);
        framer.push(&encode(REPLY_PING, 6, b"y"));
        assert_eq!(all(&mut framer), vec![(REPLY_PING, 6, b"y".to_vec())]);
    }

    #[test]
    fn info_and_the_firmware_check() {
        let mut p = vec![VERSION];
        p.extend_from_slice(&[0x02, 0x00, 0x00, 0xe5, 0x32, 0x01]);
        p.extend_from_slice(&23u16.to_le_bytes());
        p.extend_from_slice(&100u16.to_le_bytes());
        p.push(1);
        p.extend_from_slice(&300_000u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.push(0);
        p.push(FEATURE_LINK_TESTS);
        p.extend_from_slice(b"v5.5.6");
        let info = Info::parse(&p).unwrap();
        assert!(info.link_tests());
        assert_eq!(info.mac, [0x02, 0x00, 0x00, 0xe5, 0x32, 0x01]);
        assert_eq!(info.idf, "v5.5.6");
        assert!(info.check().is_ok());
        assert!(Info { version: 1, ..info.clone() }.check().is_err(), "an earlier protocol");
        assert!(Info { wifi_error: 0x3001, wifi_step: 7, ..info }.check().is_err(), "Wi-Fi not started");
        assert!(Info::parse(&[1, 2, 3]).is_err());
    }

    #[test]
    fn a_frame_heard() {
        let mut p = Vec::new();
        p.extend_from_slice(&7u32.to_le_bytes());
        p.extend_from_slice(&123_456u32.to_le_bytes());
        p.extend_from_slice(&[(-61i8) as u8, (-95i8) as u8, 44, 0, 1, 0xb, 0, 0]);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&3u16.to_le_bytes());
        p.extend_from_slice(&7u16.to_le_bytes());
        p.extend_from_slice(&[0xd0, 0, 0]);
        let h = Heard::parse(&p).unwrap();
        assert!(!h.cut_short());
        assert_eq!((h.seq, h.timestamp_us, h.rssi, h.channel), (7, 123_456, -61, 44));
        assert_eq!(h.rate_code(), 4, "6 Mb/s OFDM");
        assert_eq!(h.bytes, vec![0xd0, 0, 0]);
        assert!(Heard::parse(&p[..p.len() - 1]).is_none(), "shorter than its length");
    }

    /// A made-up AWDL master indication frame (72 bytes): the 802.11 action header from a locally administered address,
    /// AWDL's fixed header (MIF), then a Version TLV, an HT Capabilities TLV and a 13-byte host name TLV.
    const MADE_UP_MIF: [u8; 72] = [
        0xd0, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x25,
        0x00, 0xff, 0x94, 0x73, 0x00, 0x00, // 802.11: action, to broadcast, from 02:00:00:00:00:01, AWDL's BSSID
        127, 0x00, 0x17, 0xf2, 8, 0x10, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, // vendor action, AWDL, version 1.0, MIF
        21, 2, 0, 0x34, 1, // Version
        7, 8, 0, 0, 0, 0xce, 0x11, 0x1b, 0xff, 0, 0, // HT Capabilities
        16, 13, 0, 3, 11, b'E', b'x', b'a', b'm', b'p', b'l', b'e', b'-', b'M', b'a', b'c', // host name
    ];

    /// The first AWDL action frame an iPhone sent in the capture the build names (`FRANKINI_BENCH_AWDL_CAPTURE`, pcap
    /// with radiotap, 651 bytes), for the check on a real frame too; `None` without one.
    fn captured_mif() -> Option<Vec<u8>> {
        let pcap = std::fs::read(option_env!("FRANKINI_BENCH_AWDL_CAPTURE")?).ok()?;
        let mut at = 24;
        let frame = loop {
            let captured = u32_at(&pcap, at + 8) as usize;
            let packet = &pcap[at + 16..at + 16 + captured];
            at += 16 + captured;
            let frame = &packet[usize::from(u16_at(packet, 2))..];
            if frame.first() == Some(&0xd0) && frame.get(24..29) == Some(&[127, 0x00, 0x17, 0xf2, 8][..]) {
                break frame.to_vec();
            }
        };
        assert_eq!(frame.len(), 651);
        Some(frame)
    }

    /// An AWDL MIF as EVENT_RX carries it whole and cut short.
    #[test]
    fn a_full_length_frame_and_one_cut_short() {
        for frame in [Some(MADE_UP_MIF.to_vec()), captured_mif()].into_iter().flatten() {
            let event = |passed_up: &[u8]| {
                let mut p = vec![0u8; 22];
                p.extend_from_slice(&(passed_up.len() as u16).to_le_bytes());
                p.extend_from_slice(&(frame.len() as u16 + 4).to_le_bytes());
                p.extend_from_slice(passed_up);
                p
            };
            let whole = Heard::parse(&event(&frame)).unwrap();
            assert_eq!(whole.bytes, frame);
            assert!(!whole.cut_short());
            let half = frame.len() / 2;
            let cut = Heard::parse(&event(&frame[..half])).unwrap();
            assert_eq!(cut.bytes.len(), half);
            assert!(cut.cut_short());
        }
    }

    #[test]
    fn rates_to_send_at() {
        use crate::stick::Rate;
        assert_eq!(phy_rate(Rate::Legacy(12), true), Some((3, 0x0b)));
        assert_eq!(phy_rate(Rate::Legacy(12), false), Some((2, 0x0b)));
        assert_eq!(phy_rate(Rate::Legacy(2), false), Some((1, 0x00)));
        assert_eq!(phy_rate(Rate::Legacy(2), true), None, "no CCK at 5 GHz");
        assert_eq!(phy_rate(Rate::Ht { mcs: 7, sgi: true }, true), Some((4, 0x21)));
        assert_eq!(phy_rate(Rate::Vht { mcs: 0, sgi: false, bw: crate::phy::Bandwidth::Mhz20 }, true), None);
    }
}
