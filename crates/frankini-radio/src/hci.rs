// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Bluetooth Low Energy side of HCI, as bytes: the commands a host sends for advertising, scanning and
//! connections, the events that come back, advertising data, ACL data packets and the L2CAP basic frames they
//! carry (Bluetooth Core 5.3, Vol 4 Part E for HCI, Vol 3 Part C 11 for advertising data, Vol 3 Part A for
//! L2CAP). Nothing here talks to the stick: see [`crate::ble`].

/// HCI command opcodes (OGF << 10 | OCF).
pub mod op {
    pub const SET_EVENT_MASK: u16 = 0x0c01;
    pub const RESET: u16 = 0x0c03;
    pub const READ_LOCAL_VERSION: u16 = 0x1001;
    pub const READ_LOCAL_COMMANDS: u16 = 0x1002;
    pub const READ_BUFFER_SIZE: u16 = 0x1005;
    pub const READ_BD_ADDR: u16 = 0x1009;
    pub const DISCONNECT: u16 = 0x0406;
    pub const LE_SET_EVENT_MASK: u16 = 0x2001;
    pub const LE_READ_BUFFER_SIZE: u16 = 0x2002;
    pub const LE_READ_LOCAL_FEATURES: u16 = 0x2003;
    pub const LE_SET_RANDOM_ADDRESS: u16 = 0x2005;
    pub const LE_SET_ADV_PARAMETERS: u16 = 0x2006;
    pub const LE_SET_ADV_DATA: u16 = 0x2008;
    pub const LE_SET_SCAN_RESPONSE_DATA: u16 = 0x2009;
    pub const LE_SET_ADV_ENABLE: u16 = 0x200a;
    pub const LE_SET_SCAN_PARAMETERS: u16 = 0x200b;
    pub const LE_SET_SCAN_ENABLE: u16 = 0x200c;
    pub const LE_CREATE_CONNECTION: u16 = 0x200d;
    pub const LE_CREATE_CONNECTION_CANCEL: u16 = 0x200e;
    pub const LE_SET_DATA_LENGTH: u16 = 0x2022;
    pub const LE_SET_ADV_SET_RANDOM_ADDRESS: u16 = 0x2035;
    pub const LE_SET_EXT_ADV_PARAMETERS: u16 = 0x2036;
    pub const LE_SET_EXT_ADV_DATA: u16 = 0x2037;
    pub const LE_SET_EXT_SCAN_RESPONSE_DATA: u16 = 0x2038;
    pub const LE_SET_EXT_ADV_ENABLE: u16 = 0x2039;
    pub const LE_READ_MAX_ADV_DATA: u16 = 0x203a;
    pub const LE_READ_ADV_SETS: u16 = 0x203b;
    pub const LE_REMOVE_ADV_SET: u16 = 0x203c;
    pub const LE_CLEAR_ADV_SETS: u16 = 0x203d;
    pub const LE_EXTENDED_CREATE_CONNECTION: u16 = 0x2043;
    pub const LE_SET_EXT_SCAN_PARAMETERS: u16 = 0x2041;
    pub const LE_SET_EXT_SCAN_ENABLE: u16 = 0x2042;
}

/// HCI event codes, and the LE meta subevents.
pub mod ev {
    pub const DISCONNECTION_COMPLETE: u8 = 0x05;
    pub const COMMAND_COMPLETE: u8 = 0x0e;
    pub const COMMAND_STATUS: u8 = 0x0f;
    pub const NUMBER_OF_COMPLETED_PACKETS: u8 = 0x13;
    pub const LE_META: u8 = 0x3e;
    pub const LE_CONNECTION_COMPLETE: u8 = 0x01;
    pub const LE_ADVERTISING_REPORT: u8 = 0x02;
    pub const LE_DATA_LENGTH_CHANGE: u8 = 0x07;
    pub const LE_ENHANCED_CONNECTION_COMPLETE: u8 = 0x0a;
    pub const LE_EXTENDED_ADVERTISING_REPORT: u8 = 0x0d;
    pub const LE_ADVERTISING_SET_TERMINATED: u8 = 0x12;
}

/// The L2CAP channel of the Attribute Protocol on an LE link.
pub const CID_ATT: u16 = 0x0004;
/// The L2CAP LE signalling channel, and the Security Manager's.
pub const CID_LE_SIGNALLING: u16 = 0x0005;
pub const CID_SMP: u16 = 0x0006;

/// An address as Bluetooth writes it (most significant byte first) from its over-the-air order.
pub fn address_text(address: &[u8; 6]) -> String {
    address.iter().rev().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// An address in over-the-air order from "AA:BB:CC:DD:EE:FF".
pub fn parse_address(text: &str) -> Option<[u8; 6]> {
    let bytes: Vec<u8> = text.split(':').map(|h| u8::from_str_radix(h, 16)).collect::<Result<_, _>>().ok()?;
    let mut out: [u8; 6] = bytes.try_into().ok()?;
    out.reverse();
    Some(out)
}

// ---- Advertising data ----

/// AD types used here.
pub const AD_FLAGS: u8 = 0x01;
pub const AD_COMPLETE_UUID16: u8 = 0x03;
pub const AD_SHORT_NAME: u8 = 0x08;
pub const AD_COMPLETE_NAME: u8 = 0x09;
pub const AD_SERVICE_DATA16: u8 = 0x16;
pub const AD_MANUFACTURER: u8 = 0xff;
/// LE General Discoverable, BR/EDR not supported.
pub const FLAGS_GENERAL_LE_ONLY: u8 = 0x06;
/// The most bytes of legacy advertising or scan response data.
pub const LEGACY_DATA_MAX: usize = 31;

/// One AD structure: length, type, value.
pub fn ad(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + value.len());
    out.push((value.len() + 1) as u8);
    out.push(kind);
    out.extend_from_slice(value);
    out
}

/// Service data under a 16-bit UUID.
pub fn ad_service_data16(uuid: u16, data: &[u8]) -> Vec<u8> {
    let mut value = uuid.to_le_bytes().to_vec();
    value.extend_from_slice(data);
    ad(AD_SERVICE_DATA16, &value)
}

/// The AD structures of advertising data: (type, value).
pub fn ad_fields(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let length = usize::from(data[at]);
        if length == 0 || at + 1 + length > data.len() {
            break;
        }
        out.push((data[at + 1], &data[at + 2..at + 1 + length]));
        at += 1 + length;
    }
    out
}

/// The service data under `uuid` in advertising data.
pub fn service_data16(data: &[u8], uuid: u16) -> Option<&[u8]> {
    ad_fields(data)
        .into_iter()
        .find(|(kind, value)| *kind == AD_SERVICE_DATA16 && value.len() >= 2 && value[..2] == uuid.to_le_bytes())
        .map(|(_, value)| &value[2..])
}

// ---- Command parameters ----

/// Legacy advertising types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvType {
    /// Connectable and scannable (ADV_IND).
    Connectable = 0,
    /// Scannable, not connectable (ADV_SCAN_IND).
    Scannable = 2,
    /// Neither (ADV_NONCONN_IND).
    NonConnectable = 3,
}

/// Own address types.
pub const OWN_PUBLIC: u8 = 0;
pub const OWN_RANDOM: u8 = 1;

/// LE Set Advertising Parameters: an interval of `min_ms`-`max_ms` (0.625 ms units), `kind`, our address type,
/// all three advertising channels, no filter.
pub fn adv_parameters(min_ms: f32, max_ms: f32, kind: AdvType, own: u8) -> Vec<u8> {
    let units = |ms: f32| ((ms / 0.625).round() as u16).clamp(0x20, 0x4000);
    let mut p = Vec::with_capacity(15);
    p.extend_from_slice(&units(min_ms).to_le_bytes());
    p.extend_from_slice(&units(max_ms).to_le_bytes());
    p.push(kind as u8);
    p.push(own);
    p.push(0);
    p.extend_from_slice(&[0; 6]);
    p.push(0x07);
    p.push(0);
    p
}

/// LE Set Advertising Data / Scan Response Data: the length, then the data padded to 31 bytes.
pub fn legacy_data(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > LEGACY_DATA_MAX {
        return None;
    }
    let mut p = vec![data.len() as u8];
    p.extend_from_slice(data);
    p.resize(1 + LEGACY_DATA_MAX, 0);
    Some(p)
}

/// LE Set Scan Parameters: `active` (scan requests) or passive, interval and window in ms, our address type,
/// everything accepted.
pub fn scan_parameters(active: bool, interval_ms: f32, window_ms: f32, own: u8) -> Vec<u8> {
    let units = |ms: f32| ((ms / 0.625).round() as u16).clamp(4, 0x4000);
    let mut p = vec![u8::from(active)];
    p.extend_from_slice(&units(interval_ms).to_le_bytes());
    p.extend_from_slice(&units(window_ms).to_le_bytes());
    p.push(own);
    p.push(0);
    p
}

/// LE Create Connection to `peer` (`peer_random`: a random address), scanning every 60 ms for 30 ms, our
/// address type `own`, a connection interval of 30-50 ms, latency 0, supervision timeout 4 s.
pub fn create_connection(peer: [u8; 6], peer_random: bool, own: u8) -> Vec<u8> {
    let mut p = Vec::with_capacity(25);
    p.extend_from_slice(&0x0060u16.to_le_bytes());
    p.extend_from_slice(&0x0030u16.to_le_bytes());
    p.push(0);
    p.push(u8::from(peer_random));
    p.extend_from_slice(&peer);
    p.push(own);
    // Interval 24-40 x 1.25 ms, latency 0, timeout 400 x 10 ms, connection event length 0.
    for value in [24u16, 40, 0, 400, 0, 0] {
        p.extend_from_slice(&value.to_le_bytes());
    }
    p
}

/// The event mask with LE meta events (bit 61) on top of the default; and the LE mask: connection complete,
/// advertising report, connection update, data length change, enhanced connection complete.
pub const EVENT_MASK: u64 = 0x2000_1fff_ffff_ffff;
/// With extended advertising: extended advertising reports and advertising set terminated too.
pub const LE_EVENT_MASK: u64 = 1 << 0 | 1 << 1 | 1 << 2 | 1 << 6 | 1 << 9 | 1 << 12 | 1 << 17;

// ---- Extended advertising, scanning and connecting (Core 5.3 Vol 4 Part E 7.8.53-66) ----

/// Advertising event properties of an advertising set.
pub mod props {
    pub const CONNECTABLE: u16 = 1 << 0;
    pub const SCANNABLE: u16 = 1 << 1;
    pub const DIRECTED: u16 = 1 << 2;
    pub const SCAN_RESPONSE: u16 = 1 << 3;
    pub const LEGACY: u16 = 1 << 4;
    /// Legacy PDUs: ADV_IND, ADV_SCAN_IND, ADV_NONCONN_IND.
    pub const LEGACY_CONNECTABLE: u16 = LEGACY | CONNECTABLE | SCANNABLE;
    pub const LEGACY_SCANNABLE: u16 = LEGACY | SCANNABLE;
    pub const LEGACY_NONCONNECTABLE: u16 = LEGACY;
}

/// The longest piece of advertising data one Set Extended Advertising Data command carries.
pub const EXT_DATA_PIECE: usize = 251;

/// LE Set Extended Advertising Parameters for set `set`: `properties`, an interval of `interval_ms` to 10 ms more,
/// all three primary channels, our address type `own`, no filter, no TX power preference, 1M primary and
/// secondary PHY, advertising SID `sid`, no scan request notification.
pub fn ext_adv_parameters(set: u8, properties: u16, interval_ms: f32, own: u8, sid: u8) -> Vec<u8> {
    let units = |ms: f32| ((ms / 0.625).round() as u32).clamp(0x20, 0xff_ffff);
    let mut p = vec![set];
    p.extend_from_slice(&properties.to_le_bytes());
    p.extend_from_slice(&units(interval_ms).to_le_bytes()[..3]);
    p.extend_from_slice(&units(interval_ms + 10.0).to_le_bytes()[..3]);
    p.push(0x07);
    p.push(own);
    p.push(0);
    p.extend_from_slice(&[0; 6]);
    p.push(0);
    p.push(0x7f);
    p.push(0x01);
    p.push(0);
    p.push(0x01);
    p.push(sid & 0x0f);
    p.push(0);
    p
}

/// LE Set Extended Advertising Data (or Scan Response Data) commands for set `set`: `data` in pieces of at most
/// 251 bytes (operation: complete 3, first 1, intermediate 0, last 2), fragmentation by the controller not wanted.
pub fn ext_adv_data(set: u8, data: &[u8]) -> Vec<Vec<u8>> {
    let pieces: Vec<&[u8]> = if data.is_empty() { vec![&[]] } else { data.chunks(EXT_DATA_PIECE).collect() };
    let count = pieces.len();
    pieces
        .into_iter()
        .enumerate()
        .map(|(i, piece)| {
            let operation = match (i, count) {
                (_, 1) => 3,
                (0, _) => 1,
                (i, n) if i + 1 == n => 2,
                _ => 0,
            };
            let mut p = vec![set, operation, 1, piece.len() as u8];
            p.extend_from_slice(piece);
            p
        })
        .collect()
}

/// LE Set Extended Advertising Enable for `sets` (no duration, no event limit).
pub fn ext_adv_enable(enable: bool, sets: &[u8]) -> Vec<u8> {
    let mut p = vec![u8::from(enable), sets.len() as u8];
    for set in sets {
        p.push(*set);
        p.extend_from_slice(&[0, 0, 0]);
    }
    p
}

/// LE Set Extended Scan Parameters: our address type, no filter, the 1M PHY, `active` or passive, interval and
/// window in ms.
pub fn ext_scan_parameters(active: bool, interval_ms: f32, window_ms: f32, own: u8) -> Vec<u8> {
    let units = |ms: f32| ((ms / 0.625).round() as u16).clamp(4, 0xffff);
    let mut p = vec![own, 0, 0x01, u8::from(active)];
    p.extend_from_slice(&units(interval_ms).to_le_bytes());
    p.extend_from_slice(&units(window_ms).to_le_bytes());
    p
}

/// LE Set Extended Scan Enable: duplicates not filtered, until disabled.
pub fn ext_scan_enable(enable: bool) -> Vec<u8> {
    vec![u8::from(enable), 0, 0, 0, 0, 0]
}

/// LE Extended Create Connection to `peer` on the 1M PHY, with the timing of [`create_connection`].
pub fn ext_create_connection(peer: [u8; 6], peer_random: bool, own: u8) -> Vec<u8> {
    let mut p = vec![0, own, u8::from(peer_random)];
    p.extend_from_slice(&peer);
    p.push(0x01);
    for value in [0x0060u16, 0x0030, 24, 40, 0, 400, 0, 0] {
        p.extend_from_slice(&value.to_le_bytes());
    }
    p
}

/// The extended event type of a legacy advertising report's kind (Core Vol 4 Part E 7.7.65.13, table of legacy
/// PDUs): ADV_IND, ADV_DIRECT_IND, ADV_SCAN_IND, ADV_NONCONN_IND, SCAN_RSP.
pub fn legacy_properties(kind: u8) -> u16 {
    match kind {
        0 => 0x13,
        1 => 0x15,
        2 => 0x12,
        3 => 0x10,
        _ => 0x1b,
    }
}

// ---- Events ----

/// One advertising report, legacy or extended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The extended event type ([`props`] bits; legacy reports mapped by [`legacy_properties`]); bits 6:5 the
    /// data status of an extended report (0 complete, 1 more to come, 2 truncated).
    pub properties: u16,
    /// 0 public, 1 random.
    pub address_type: u8,
    /// Over-the-air order.
    pub address: [u8; 6],
    pub data: Vec<u8>,
    pub rssi: i8,
    /// The advertising set's SID of an extended report.
    pub sid: Option<u8>,
}

impl Report {
    pub fn connectable(&self) -> bool {
        self.properties & props::CONNECTABLE != 0
    }

    pub fn legacy(&self) -> bool {
        self.properties & props::LEGACY != 0
    }

    pub fn scan_response(&self) -> bool {
        self.properties & props::SCAN_RESPONSE != 0
    }

    /// 0 complete, 1 incomplete with more to come, 2 truncated.
    pub fn data_status(&self) -> u8 {
        ((self.properties >> 5) & 0x3) as u8
    }
}

/// A connection made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub status: u8,
    pub handle: u16,
    /// 0 central (we connected), 1 peripheral (the peer did).
    pub role: u8,
    pub peer_type: u8,
    pub peer: [u8; 6],
    /// In 1.25 ms units.
    pub interval: u16,
    pub latency: u16,
    /// In 10 ms units.
    pub timeout: u16,
}

/// An HCI event as the host uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    CommandComplete {
        opcode: u16,
        ret: Vec<u8>,
    },
    CommandStatus {
        status: u8,
        opcode: u16,
    },
    Disconnected {
        handle: u16,
        reason: u8,
    },
    /// Packets the controller has sent, per connection handle: its buffers free again.
    Completed(Vec<(u16, u16)>),
    Connected(Connection),
    Reports(Vec<Report>),
    DataLength {
        handle: u16,
        max_tx: u16,
        max_rx: u16,
    },
    /// An advertising set stopped; with a connection when a client connected to it.
    AdvertisingEnded {
        status: u8,
        set: u8,
        conn: Option<u16>,
    },
    Other {
        code: u8,
        parameters: Vec<u8>,
    },
}

fn le16(p: &[u8], at: usize) -> Option<u16> {
    p.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// An event from its code and parameters.
pub fn parse_event(code: u8, p: &[u8]) -> Event {
    let other = || Event::Other { code, parameters: p.to_vec() };
    match code {
        ev::COMMAND_COMPLETE if p.len() >= 3 => {
            Event::CommandComplete { opcode: le16(p, 1).unwrap_or(0), ret: p[3..].to_vec() }
        }
        ev::COMMAND_STATUS if p.len() >= 4 => Event::CommandStatus { status: p[0], opcode: le16(p, 2).unwrap_or(0) },
        ev::DISCONNECTION_COMPLETE if p.len() >= 4 => {
            Event::Disconnected { handle: le16(p, 1).unwrap_or(0) & 0xfff, reason: p[3] }
        }
        ev::NUMBER_OF_COMPLETED_PACKETS if !p.is_empty() => {
            let n = usize::from(p[0]);
            let pairs = (0..n).filter_map(|i| Some((le16(p, 1 + 4 * i)? & 0xfff, le16(p, 3 + 4 * i)?))).collect();
            Event::Completed(pairs)
        }
        ev::LE_META if !p.is_empty() => match p[0] {
            ev::LE_CONNECTION_COMPLETE | ev::LE_ENHANCED_CONNECTION_COMPLETE => {
                // The enhanced event has two more addresses (local and peer resolvable private) before the timing.
                let timing = if p[0] == ev::LE_ENHANCED_CONNECTION_COMPLETE { 24 } else { 12 };
                match (p.get(1..12), le16(p, timing), le16(p, timing + 2), le16(p, timing + 4)) {
                    (Some(c), Some(interval), Some(latency), Some(timeout)) => Event::Connected(Connection {
                        status: c[0],
                        handle: u16::from_le_bytes([c[1], c[2]]) & 0xfff,
                        role: c[3],
                        peer_type: c[4],
                        peer: c[5..11].try_into().unwrap_or([0; 6]),
                        interval,
                        latency,
                        timeout,
                    }),
                    _ => other(),
                }
            }
            ev::LE_ADVERTISING_REPORT => {
                let mut reports = Vec::new();
                let mut at = 2;
                for _ in 0..p.get(1).copied().unwrap_or(0) {
                    let Some(h) = p.get(at..at + 9) else { break };
                    let length = usize::from(h[8]);
                    let (Some(data), Some(rssi)) = (p.get(at + 9..at + 9 + length), p.get(at + 9 + length)) else {
                        break;
                    };
                    reports.push(Report {
                        properties: legacy_properties(h[0]),
                        address_type: h[1],
                        address: h[2..8].try_into().unwrap_or([0; 6]),
                        data: data.to_vec(),
                        rssi: *rssi as i8,
                        sid: None,
                    });
                    at += 10 + length;
                }
                Event::Reports(reports)
            }
            ev::LE_EXTENDED_ADVERTISING_REPORT => {
                let mut reports = Vec::new();
                let mut at = 2;
                for _ in 0..p.get(1).copied().unwrap_or(0) {
                    let Some(h) = p.get(at..at + 24) else { break };
                    let length = usize::from(h[23]);
                    let Some(data) = p.get(at + 24..at + 24 + length) else { break };
                    let address_type = h[2] & 0x01;
                    reports.push(Report {
                        properties: u16::from_le_bytes([h[0], h[1]]),
                        address_type,
                        address: h[3..9].try_into().unwrap_or([0; 6]),
                        data: data.to_vec(),
                        rssi: h[13] as i8,
                        sid: Some(h[11]),
                    });
                    at += 24 + length;
                }
                Event::Reports(reports)
            }
            ev::LE_ADVERTISING_SET_TERMINATED if p.len() >= 6 => Event::AdvertisingEnded {
                status: p[1],
                set: p[2],
                conn: (p[1] == 0).then(|| le16(p, 3).unwrap_or(0) & 0xfff),
            },
            ev::LE_DATA_LENGTH_CHANGE if p.len() >= 11 => Event::DataLength {
                handle: le16(p, 1).unwrap_or(0) & 0xfff,
                max_tx: le16(p, 3).unwrap_or(0),
                max_rx: le16(p, 7).unwrap_or(0),
            },
            _ => other(),
        },
        _ => other(),
    }
}

// ---- ACL data and L2CAP ----

/// Packet boundary flags of an ACL packet: the first fragment of an L2CAP frame (non-flushable, host to
/// controller), and a continuation.
pub const PB_FIRST: u8 = 0b00;
pub const PB_CONTINUATION: u8 = 0b01;
/// The first fragment of a flushable frame, as controllers send them to the host.
pub const PB_FIRST_FLUSHABLE: u8 = 0b10;

/// ACL packets for one L2CAP basic frame (length, channel, payload) on `handle`, cut to `max` bytes each.
pub fn acl_packets(handle: u16, cid: u16, payload: &[u8], max: usize) -> Vec<Vec<u8>> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(&cid.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
        .chunks(max.max(1))
        .enumerate()
        .map(|(i, chunk)| {
            let pb = if i == 0 { PB_FIRST } else { PB_CONTINUATION };
            let mut p = Vec::with_capacity(4 + chunk.len());
            p.extend_from_slice(&((handle & 0xfff) | u16::from(pb) << 12).to_le_bytes());
            p.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            p.extend_from_slice(chunk);
            p
        })
        .collect()
}

/// Puts the L2CAP frames of each connection back together from ACL packets.
#[derive(Debug, Default)]
pub struct Reassembler {
    partial: std::collections::HashMap<u16, Vec<u8>>,
}

impl Reassembler {
    /// One ACL packet; returns (handle, channel, payload) when it completes a frame. A packet that does not fit
    /// (a continuation without a start, a length that does not add up) is dropped with what was gathered.
    pub fn packet(&mut self, packet: &[u8]) -> Option<(u16, u16, Vec<u8>)> {
        let header = le16(packet, 0)?;
        let length = usize::from(le16(packet, 2)?);
        let data = packet.get(4..4 + length)?;
        let (handle, pb) = (header & 0xfff, ((header >> 12) & 0x3) as u8);
        let buffer = if pb == PB_CONTINUATION {
            self.partial.get_mut(&handle)?
        } else {
            self.partial.insert(handle, Vec::new());
            self.partial.get_mut(&handle)?
        };
        buffer.extend_from_slice(data);
        let frame_length = usize::from(le16(buffer, 0)?);
        if buffer.len() < 4 + frame_length {
            return None;
        }
        let buffer = self.partial.remove(&handle)?;
        if buffer.len() != 4 + frame_length {
            return None;
        }
        let cid = le16(&buffer, 2)?;
        Some((handle, cid, buffer[4..].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_read_and_write_most_significant_first() {
        let a = parse_address("0E:1F:2A:3B:4C:5D").unwrap();
        assert_eq!(a, [0x5d, 0x4c, 0x3b, 0x2a, 0x1f, 0x0e]);
        assert_eq!(address_text(&a), "0E:1F:2A:3B:4C:5D");
        assert!(parse_address("BC:A0").is_none());
    }

    #[test]
    fn advertising_data_is_built_and_read_back() {
        let mut data = ad(AD_FLAGS, &[FLAGS_GENERAL_LE_ONLY]);
        data.extend(ad_service_data16(0xfef3, &[0x23, b'O', b'A', b'G', b'S']));
        assert_eq!(data, [2, 1, 6, 8, 0x16, 0xf3, 0xfe, 0x23, b'O', b'A', b'G', b'S']);
        assert_eq!(service_data16(&data, 0xfef3), Some(&[0x23, b'O', b'A', b'G', b'S'][..]));
        assert_eq!(service_data16(&data, 0xfe2c), None);
        let p = legacy_data(&data).unwrap();
        assert_eq!((p.len(), p[0]), (32, 12));
        assert!(legacy_data(&[0; 32]).is_none());
        // A broken length ends the parse.
        assert_eq!(ad_fields(&[2, 1, 6, 9, 9]).len(), 1);
    }

    #[test]
    fn command_parameters_have_the_spec_layout() {
        let p = adv_parameters(100.0, 150.0, AdvType::NonConnectable, OWN_RANDOM);
        assert_eq!(p, [0xa0, 0x00, 0xf0, 0x00, 3, 1, 0, 0, 0, 0, 0, 0, 0, 7, 0]);
        assert_eq!(scan_parameters(false, 60.0, 30.0, OWN_PUBLIC), [0, 0x60, 0, 0x30, 0, 0, 0]);
        let c = create_connection([1, 2, 3, 4, 5, 6], true, OWN_PUBLIC);
        assert_eq!(c.len(), 25);
        assert_eq!(&c[4..12], &[0, 1, 1, 2, 3, 4, 5, 6]);
        assert_eq!(&c[13..15], &[24, 0]);
    }

    #[test]
    fn events_are_parsed() {
        // Command Complete for LE Read Buffer Size: status 0, 251 bytes, 8 packets.
        assert_eq!(
            parse_event(0x0e, &[1, 0x02, 0x20, 0, 0xfb, 0, 8]),
            Event::CommandComplete { opcode: 0x2002, ret: vec![0, 0xfb, 0, 8] }
        );
        assert_eq!(parse_event(0x0f, &[0, 1, 0x0d, 0x20]), Event::CommandStatus { status: 0, opcode: 0x200d });
        assert_eq!(parse_event(0x05, &[0, 0x40, 0x00, 0x13]), Event::Disconnected { handle: 0x40, reason: 0x13 });
        assert_eq!(parse_event(0x13, &[1, 0x40, 0x00, 2, 0]), Event::Completed(vec![(0x40, 2)]));
        // One ADV_NONCONN_IND report, random address, 3 bytes of data, -60 dBm.
        let mut r = vec![0x02, 1, 3, 1, 1, 2, 3, 4, 5, 6, 3, 2, 1, 6];
        r.push((-60i8) as u8);
        assert_eq!(
            parse_event(0x3e, &r),
            Event::Reports(vec![Report {
                properties: 0x10,
                address_type: 1,
                address: [1, 2, 3, 4, 5, 6],
                data: vec![2, 1, 6],
                rssi: -60,
                sid: None
            }])
        );
        // LE Connection Complete: handle 0x0040, peripheral, random peer, interval 36, latency 0, timeout 500.
        let c = [0x01, 0, 0x40, 0, 1, 1, 9, 8, 7, 6, 5, 4, 36, 0, 0, 0, 0xf4, 1, 0];
        let Event::Connected(c) = parse_event(0x3e, &c) else { panic!("not a connection") };
        assert_eq!((c.handle, c.role, c.peer, c.interval, c.timeout), (0x40, 1, [9, 8, 7, 6, 5, 4], 36, 500));
        // Enhanced: the timing after two more addresses.
        let mut e = vec![0x0a, 0, 0x41, 0, 0, 0, 1, 2, 3, 4, 5, 6];
        e.extend_from_slice(&[0; 12]);
        e.extend_from_slice(&[24, 0, 0, 0, 0x90, 1, 0]);
        let Event::Connected(c) = parse_event(0x3e, &e) else { panic!("not a connection") };
        assert_eq!((c.handle, c.role, c.interval, c.timeout), (0x41, 0, 24, 400));
    }

    #[test]
    fn extended_advertising_commands_and_reports() {
        let p = ext_adv_parameters(1, props::CONNECTABLE, 100.0, OWN_RANDOM, 3);
        assert_eq!(p.len(), 25);
        assert_eq!(&p[..9], &[1, 0x01, 0x00, 0xa0, 0, 0, 0xb0, 0, 0]);
        assert_eq!(&p[9..11], &[7, 1]);
        assert_eq!(&p[19..25], &[0x7f, 1, 0, 1, 3, 0]);
        // 300 bytes: a first piece of 251, the last of 49.
        let pieces = ext_adv_data(2, &[0xaa; 300]);
        assert_eq!(pieces.len(), 2);
        assert_eq!(&pieces[0][..4], &[2, 1, 1, 251]);
        assert_eq!(&pieces[1][..4], &[2, 2, 1, 49]);
        assert_eq!(ext_adv_data(0, &[1, 2])[0], [0, 3, 1, 2, 1, 2]);
        assert_eq!(ext_adv_enable(true, &[0, 1]), [1, 2, 0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(ext_scan_parameters(true, 60.0, 30.0, OWN_PUBLIC), [0, 0, 1, 1, 0x60, 0, 0x30, 0]);
        assert_eq!(ext_create_connection([1, 2, 3, 4, 5, 6], true, OWN_RANDOM).len(), 26);
        // One extended report: connectable, not legacy, complete, random, SID 2, -50 dBm, 3 bytes.
        let mut r = vec![0x0d, 1, 0x01, 0x00, 1, 1, 2, 3, 4, 5, 6, 1, 1, 2, 0x7f, (-50i8) as u8, 0, 0, 0];
        r.extend_from_slice(&[0; 6]);
        r.extend_from_slice(&[3, 2, 1, 6]);
        let Event::Reports(reports) = parse_event(0x3e, &r) else { panic!("no reports") };
        let report = &reports[0];
        assert!(report.connectable() && !report.legacy() && report.data_status() == 0);
        assert_eq!(
            (report.address, report.sid, report.rssi, report.data.as_slice()),
            ([1, 2, 3, 4, 5, 6], Some(2), -50, &[2, 1, 6][..])
        );
        // Advertising set 1 ended by a connection on handle 0x0040.
        assert_eq!(
            parse_event(0x3e, &[0x12, 0, 1, 0x40, 0, 0]),
            Event::AdvertisingEnded { status: 0, set: 1, conn: Some(0x40) }
        );
    }

    #[test]
    fn l2cap_frames_are_cut_into_acl_packets_and_put_back() {
        let payload: Vec<u8> = (0..60).collect();
        let packets = acl_packets(0x40, CID_ATT, &payload, 27);
        assert_eq!(packets.len(), 3);
        assert_eq!(&packets[0][..8], &[0x40, 0x00, 27, 0, 60, 0, 4, 0]);
        assert_eq!(&packets[1][..4], &[0x40, 0x10, 27, 0]);
        let mut r = Reassembler::default();
        assert!(r.packet(&packets[0]).is_none());
        assert!(r.packet(&packets[1]).is_none());
        assert_eq!(r.packet(&packets[2]), Some((0x40, CID_ATT, payload.clone())));
        // From the controller the first fragment is flushable (0b10).
        let mut flushable = acl_packets(0x41, CID_ATT, &[1, 2, 3], 27).remove(0);
        flushable[1] |= 0x20;
        assert_eq!(r.packet(&flushable), Some((0x41, CID_ATT, vec![1, 2, 3])));
        // A continuation without a start is dropped.
        assert!(r.packet(&packets[1]).is_none());
    }
}
