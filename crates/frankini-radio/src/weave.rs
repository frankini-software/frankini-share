// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Weave, the packet layer of Quick Share's BLE socket (Google's `GNSWeavePacket.m`, as the core's
//! `helper-rust/src/quickshare/weave.rs` reads it), and the socket's messages: bytes only.
//!
//! A packet starts with one byte: `1 CCC NNNN` for a control packet (counter, command: 0 connection request,
//! 1 confirm, 2 error) and `0 CCC F L 00` for a data packet (counter, first and last packet of a message). Each
//! side counts its packets from 0 to 7. A connection request carries the versions (1 to 1) and the largest packet
//! the client takes; the confirm, the version and the packet size both use. A message is either a socket control
//! frame (three zero bytes, then `SocketControlFrame`) or `[service id hash fc9f5e][length u32 BE][Nearby frame]`.

/// Quick Share's service id hash ("NearbySharing").
pub const SERVICE_ID_HASH: [u8; 3] = [0xfc, 0x9f, 0x5e];
/// Weave's version, the smallest packet, and the largest packet we take.
pub const VERSION: u16 = 1;
pub const MIN_PACKET: usize = 20;
pub const OUR_MAX_PACKET: u16 = 509;

const CONTROL_BIT: u8 = 0x80;
const FIRST_BIT: u8 = 0x08;
const LAST_BIT: u8 = 0x04;
const CONTROL_PREFIX: [u8; 3] = [0, 0, 0];
const SOCKET_VERSION: u8 = 2;

/// A Weave packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    ConnectionRequest { min_version: u16, max_version: u16, max_packet: u16 },
    ConnectionConfirm { version: Option<u16>, packet_size: Option<u16> },
    Error,
    Data { counter: u8, first: bool, last: bool, payload: Vec<u8> },
}

/// Reads one packet, or nothing if it is malformed.
pub fn parse(bytes: &[u8]) -> Option<Packet> {
    let (&header, rest) = bytes.split_first()?;
    if header & CONTROL_BIT == 0 {
        return Some(Packet::Data {
            counter: (header >> 4) & 0x07,
            first: header & FIRST_BIT != 0,
            last: header & LAST_BIT != 0,
            payload: rest.to_vec(),
        });
    }
    let word = |at: usize| Some(u16::from_be_bytes([*rest.get(at)?, *rest.get(at + 1)?]));
    match header & 0x0f {
        0 => Some(Packet::ConnectionRequest { min_version: word(0)?, max_version: word(2)?, max_packet: word(4)? }),
        1 => Some(Packet::ConnectionConfirm { version: word(0), packet_size: word(2) }),
        2 => Some(Packet::Error),
        _ => None,
    }
}

/// The client's connection request (counter 0).
pub fn connection_request(max_packet: u16) -> Vec<u8> {
    let mut p = vec![CONTROL_BIT];
    p.extend_from_slice(&VERSION.to_be_bytes());
    p.extend_from_slice(&VERSION.to_be_bytes());
    p.extend_from_slice(&max_packet.to_be_bytes());
    p
}

/// The server's confirm (counter 0): version and the packet size both use from now on.
pub fn connection_confirm(packet_size: u16) -> Vec<u8> {
    let mut p = vec![CONTROL_BIT | 1];
    p.extend_from_slice(&VERSION.to_be_bytes());
    p.extend_from_slice(&packet_size.to_be_bytes());
    p
}

/// The error packet that ends the socket.
pub fn error_packet(counter: u8) -> Vec<u8> {
    vec![CONTROL_BIT | (counter & 0x07) << 4 | 2]
}

/// `message` cut into data packets of at most `packet_size` bytes, numbered from `counter` (left at the next).
pub fn data_packets(message: &[u8], packet_size: usize, counter: &mut u8) -> Vec<Vec<u8>> {
    let room = packet_size.max(MIN_PACKET) - 1;
    let pieces: Vec<&[u8]> = if message.is_empty() { vec![&[]] } else { message.chunks(room).collect() };
    let count = pieces.len();
    pieces
        .into_iter()
        .enumerate()
        .map(|(i, piece)| {
            let mut header = (*counter & 0x07) << 4;
            if i == 0 {
                header |= FIRST_BIT;
            }
            if i + 1 == count {
                header |= LAST_BIT;
            }
            *counter = (*counter + 1) & 0x07;
            [vec![header], piece.to_vec()].concat()
        })
        .collect()
}

/// Puts a message back together from its data packets.
#[derive(Debug, Default)]
pub struct Reassembler {
    message: Vec<u8>,
    open: bool,
}

impl Reassembler {
    /// One data packet; the message when this was its last packet.
    pub fn push(&mut self, first: bool, last: bool, payload: &[u8]) -> Option<Vec<u8>> {
        if first {
            self.message.clear();
            self.open = true;
        }
        if !self.open || self.message.len() + payload.len() > 1 << 20 {
            self.open = false;
            return None;
        }
        self.message.extend_from_slice(payload);
        if last {
            self.open = false;
            return Some(std::mem::take(&mut self.message));
        }
        None
    }
}

fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// The socket control frame introducing a client's socket (`INTRODUCTION`, service id hash, socket version 2).
pub fn introduction() -> Vec<u8> {
    let mut inner = vec![0x0a, 3];
    inner.extend_from_slice(&SERVICE_ID_HASH);
    inner.extend_from_slice(&[0x10, SOCKET_VERSION]);
    [CONTROL_PREFIX.to_vec(), vec![0x08, 1, 0x12, inner.len() as u8], inner].concat()
}

/// The socket control frame closing the socket (`DISCONNECTION`).
pub fn disconnection() -> Vec<u8> {
    let mut inner = vec![0x0a, 3];
    inner.extend_from_slice(&SERVICE_ID_HASH);
    [CONTROL_PREFIX.to_vec(), vec![0x08, 2, 0x1a, inner.len() as u8], inner].concat()
}

/// The socket control frame acknowledging `received_size` bytes (`PACKET_ACKNOWLEDGEMENT`).
pub fn acknowledgement(received_size: u32) -> Vec<u8> {
    let mut inner = vec![0x0a, 3];
    inner.extend_from_slice(&SERVICE_ID_HASH);
    inner.push(0x10);
    varint(&mut inner, u64::from(received_size));
    [CONTROL_PREFIX.to_vec(), vec![0x08, 3, 0x22, inner.len() as u8], inner].concat()
}

/// A Nearby frame as one socket message: the service id hash, its length, the frame.
pub fn nearby_message(frame: &[u8]) -> Vec<u8> {
    [SERVICE_ID_HASH.to_vec(), (frame.len() as u32).to_be_bytes().to_vec(), frame.to_vec()].concat()
}

/// What a socket message is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A socket control frame: its type (1 introduction, 2 disconnection, 3 acknowledgement) and bytes.
    Control {
        kind: u8,
        frame: Vec<u8>,
    },
    /// A piece of the Nearby byte stream (frames with their lengths).
    Stream(Vec<u8>),
    Other(Vec<u8>),
}

pub fn read_message(message: &[u8]) -> Message {
    if let Some(frame) = message.strip_prefix(&CONTROL_PREFIX) {
        if let [0x08, kind, ..] = frame {
            return Message::Control { kind: *kind, frame: frame.to_vec() };
        }
    }
    match message.strip_prefix(&SERVICE_ID_HASH) {
        Some(stream) => Message::Stream(stream.to_vec()),
        None => Message::Other(message.to_vec()),
    }
}

/// The packet size a server confirms: the client's largest, within what the ATT MTU carries (3 bytes of ATT
/// header) and our own largest.
pub fn agreed_packet_size(client_max: u16, att_mtu: u16) -> u16 {
    client_max.min(att_mtu.saturating_sub(3)).min(OUR_MAX_PACKET).max(MIN_PACKET as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_phone_s_packets_read_as_the_decisions_log_has_them() {
        // A phone's connection request and error, as the phone sent them.
        assert_eq!(
            parse(&[0x80, 0x00, 0x01, 0x00, 0x01, 0x01, 0xfd]),
            Some(Packet::ConnectionRequest { min_version: 1, max_version: 1, max_packet: 509 })
        );
        assert_eq!(parse(&[0x92]), Some(Packet::Error));
        assert_eq!(connection_request(509), [0x80, 0x00, 0x01, 0x00, 0x01, 0x01, 0xfd]);
        // Our confirm: "81 0001 01fd".
        assert_eq!(connection_confirm(509), [0x81, 0x00, 0x01, 0x01, 0xfd]);
        assert_eq!(
            parse(&connection_confirm(509)),
            Some(Packet::ConnectionConfirm { version: Some(1), packet_size: Some(509) })
        );
        assert_eq!(error_packet(1), [0x92]);
        assert_eq!(agreed_packet_size(509, 517), 509);
        assert_eq!(agreed_packet_size(509, 185), 182);
        assert_eq!(agreed_packet_size(509, 23), 20);
    }

    #[test]
    fn messages_are_cut_into_packets_and_put_back() {
        let message: Vec<u8> = (0..50).collect();
        let mut counter = 6;
        let packets = data_packets(&message, 20, &mut counter);
        assert_eq!(packets.len(), 3);
        assert_eq!((packets[0][0], packets[1][0], packets[2][0]), (0x68, 0x70, 0x04));
        assert_eq!(counter, 1);
        let mut r = Reassembler::default();
        let mut whole = None;
        for p in &packets {
            if let Some(Packet::Data { first, last, payload, .. }) = parse(p) {
                whole = r.push(first, last, &payload);
            }
        }
        assert_eq!(whole, Some(message));
        // A packet before any first one is dropped.
        assert_eq!(Reassembler::default().push(false, true, &[1]), None);
    }

    #[test]
    fn socket_messages_are_told_apart() {
        let intro = introduction();
        assert_eq!(&intro[..7], &[0, 0, 0, 0x08, 1, 0x12, 7]);
        assert_eq!(&intro[7..], &[0x0a, 3, 0xfc, 0x9f, 0x5e, 0x10, 2]);
        assert!(matches!(read_message(&intro), Message::Control { kind: 1, .. }));
        assert!(matches!(read_message(&disconnection()), Message::Control { kind: 2, .. }));
        assert_eq!(&acknowledgement(300)[7..], &[0x0a, 3, 0xfc, 0x9f, 0x5e, 0x10, 0xac, 0x02]);
        let m = nearby_message(&[9, 9]);
        assert_eq!(m, [0xfc, 0x9f, 0x5e, 0, 0, 0, 2, 9, 9]);
        assert_eq!(read_message(&m), Message::Stream(vec![0, 0, 0, 2, 9, 9]));
        assert_eq!(read_message(&[1, 2]), Message::Other(vec![1, 2]));
    }
}
