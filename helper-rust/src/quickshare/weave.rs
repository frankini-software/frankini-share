// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The BLE socket a phone opens to a receiver it reached without a Bluetooth address: Weave packets over two GATT
//! characteristics, and inside them the frames of the Nearby connection, as on Bluetooth classic.
//!
//! Weave (`GNSWeavePacket.m` in Google's code) cuts messages into packets of at most the size both sides agreed.
//! Each packet starts with one byte: `1 CCC NNNN` for a control packet (counter, command: 0 connection request,
//! 1 confirm, 2 error) and `0 CCC F L 00` for a data packet (counter, first and last packet of a message). The
//! counter of each side runs from 0 to 7 and wraps.
//!
//! Each Weave message then starts with three bytes (`BlePacket`): zeros for a socket control frame (introduction,
//! disconnection, acknowledgement), otherwise the service id hash, followed by a piece of the byte stream that
//! carries the length-prefixed Nearby frames. The reader of a frame length answers with an acknowledgement of
//! it (`BleSocket::ReadPayloadLength`).
//!
//! Both roles are here. As the server ([`serve`]) this computer answers a phone's connection request; as the client
//! ([`connect_client`]) it sends one to a phone's GATT server, introduces its socket (`SocketControlFrame`
//! `INTRODUCTION` with the service id hash and socket version 2, as `BlePacket::CreateControlIntroductionPacket`
//! builds it), and then writes each Nearby frame as one Weave message `[service id hash][length][frame]`, the way the
//! phone wrote them to us. How the packets reach the air is behind [`PacketSink`], so that both roles can be run
//! against each other in memory.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};

use super::ble::{Central, GattEvent, Notifier, SERVICE_ID_HASH};
use super::framing::MAX_FRAME_BYTES;

use crate::BoxError;

/// Puts one Weave packet on the link: a notification from the server, a write from the client. It returns once the
/// packet was delivered as far as the link says, and blocks meanwhile, so it is called from a thread of its own.
pub trait PacketSink: Send + 'static {
    fn send(&self, packet: &[u8]) -> Result<(), BoxError>;
}

/// Puts one Weave packet on the link of one device, as the server notifies it: the device the socket belongs to. Blocks
/// like [`PacketSink::send`].
pub trait CentralSink: Send + 'static {
    fn send_to(&self, central: &Central, packet: &[u8]) -> Result<(), BoxError>;
}

impl CentralSink for Notifier {
    fn send_to(&self, central: &Central, packet: &[u8]) -> Result<(), BoxError> {
        Notifier::send_to(self, central, packet)
    }
}

/// How much of a phone's bytes a log line shows.
const LOGGED_BYTES: usize = 64;

/// `bytes` in hex for a log line, cut to [`LOGGED_BYTES`]: a phone chooses what it sends, and a line may not grow with
/// it.
fn logged(bytes: &[u8]) -> String {
    if bytes.len() <= LOGGED_BYTES {
        return crate::hex::encode_lower(bytes);
    }
    format!("{}... ({} bytes)", crate::hex::encode_lower(&bytes[..LOGGED_BYTES]), bytes.len())
}

/// A log line receiver shared by the tasks of one socket.
type Log = Arc<dyn Fn(String) + Send + Sync>;

/// The only Weave version there is.
const VERSION: u16 = 1;
/// The smallest packet Weave allows, and the most a control packet may be.
const MIN_PACKET: usize = 20;
/// The three bytes that start a socket control frame instead of a service id hash.
const CONTROL_PREFIX: [u8; 3] = [0, 0, 0];
/// How much of the outgoing byte stream goes into one Weave message.
const MESSAGE_CHUNK: usize = 4096;
/// How many bytes the byte stream between the BLE socket and the conversation holds.
const STREAM_BUFFER: usize = 64 * 1024;
/// The same for the client's socket, whose conversation sends files: what it holds waits on this computer before the
/// link, so it is kept to a couple of seconds of the slowest link (a few KB/s), as [`DATA_IN_FLIGHT`] is. A write of
/// the conversation then waits for the link, never for tens of seconds of its own data before it.
const CLIENT_STREAM_BUFFER: usize = 8 * 1024;
/// The longest Weave message put back together: one frame of the connection with its length and the service id
/// hash in front, and a little room. A phone that sends more without ending the message has its message dropped.
const MAX_MESSAGE_BYTES: usize = MAX_FRAME_BYTES + 16;
/// How many messages may wait for the thread that sends them. The phone's writes cause acknowledgements, so the
/// queue is bounded: an acknowledgement that finds it full is dropped, and the conversation waits for room.
const OUTGOING_BACKLOG: usize = 64;
/// How many bytes of the conversation may wait between it and the link, beyond the message going out. The queue counts
/// messages, and a message is a whole frame, a chunk of a file of up to [`MAX_FRAME_BYTES`]: without a bound in bytes a
/// sender's writes would end seconds or minutes before the bytes reached the phone over BLE, its progress would run
/// ahead and its wait for the phone to hang up would start too early. With it, a write ends once the bytes before it
/// went out on the link, as over Bluetooth classic.
const DATA_IN_FLIGHT: usize = 8 * 1024;

const CONTROL_BIT: u8 = 0x80;
const FIRST_BIT: u8 = 0x08;
const LAST_BIT: u8 = 0x04;

/// How long a phone has to confirm our connection request.
const CONFIRM_TIME: Duration = Duration::from_secs(5);

/// The socket version this computer speaks (`SocketVersion::V2` of `ble_frames.proto`).
const SOCKET_VERSION: u8 = 2;

/// The types of a socket control frame (`SocketControlFrame.ControlFrameType`).
const INTRODUCTION: u8 = 1;
const DISCONNECTION: u8 = 2;

/// A Weave packet as it arrived.
#[derive(Debug, PartialEq, Eq)]
pub enum Packet {
    /// The client opens the socket; `max_packet` is the largest packet it takes.
    ConnectionRequest {
        min_version: u16,
        max_version: u16,
        max_packet: u16,
    },
    /// The server opens the socket; `packet_size` is the size both sides use from now on. Either may be missing from
    /// a short confirm.
    ConnectionConfirm {
        version: Option<u16>,
        packet_size: Option<u16>,
    },
    Error,
    Data {
        first: bool,
        last: bool,
        payload: Vec<u8>,
    },
}

/// Reads one Weave packet, or nothing if it is malformed.
pub fn parse(bytes: &[u8]) -> Option<Packet> {
    let (&header, rest) = bytes.split_first()?;
    if header & CONTROL_BIT == 0 {
        return Some(Packet::Data {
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

/// The connection request with which a client opens the socket: versions 1 to 1 and the largest packet it takes. Its
/// counter is always 0.
pub fn connection_request(max_packet: u16) -> Vec<u8> {
    let mut packet = vec![CONTROL_BIT];
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.extend_from_slice(&max_packet.to_be_bytes());
    packet
}

/// The control packet that ends the socket with an error, numbered `counter`.
pub fn error_packet(counter: u8) -> Vec<u8> {
    vec![CONTROL_BIT | (counter & 0x07) << 4 | 2]
}

/// The confirm that opens the socket: version and packet size. Its counter is always 0.
pub fn connection_confirm(packet_size: u16) -> Vec<u8> {
    let mut packet = vec![CONTROL_BIT | 1];
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.extend_from_slice(&packet_size.to_be_bytes());
    packet
}

/// Cuts `message` into data packets of at most `packet_size` bytes, numbering them from `counter`, which is
/// left at the number of the next packet.
pub fn data_packets(message: &[u8], packet_size: usize, counter: &mut u8) -> Vec<Vec<u8>> {
    let room = packet_size.max(MIN_PACKET) - 1;
    let pieces: Vec<&[u8]> = if message.is_empty() { vec![&[]] } else { message.chunks(room).collect() };
    let count = pieces.len();
    pieces
        .into_iter()
        .enumerate()
        .map(|(index, piece)| {
            let mut header = (*counter & 0x07) << 4;
            if index == 0 {
                header |= FIRST_BIT;
            }
            if index + 1 == count {
                header |= LAST_BIT;
            }
            *counter = (*counter + 1) & 0x07;
            let mut packet = vec![header];
            packet.extend_from_slice(piece);
            packet
        })
        .collect()
}

/// Puts the data packets of a message back together.
#[derive(Default)]
pub struct Reassembler {
    message: Vec<u8>,
    open: bool,
}

impl Reassembler {
    /// Takes one data packet; returns the message when its last packet arrived. A message that grows past
    /// [`MAX_MESSAGE_BYTES`] is dropped, and so are its packets until the next first one.
    pub fn push(&mut self, first: bool, last: bool, payload: &[u8]) -> Option<Vec<u8>> {
        if first {
            self.message.clear();
            self.open = true;
        }
        if !self.open {
            return None;
        }
        if self.message.len() + payload.len() > MAX_MESSAGE_BYTES {
            self.message = Vec::new();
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

/// Appends `value` as a protobuf varint.
fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// The socket control frame that acknowledges a frame length read from the phone
/// (`SocketControlFrame { type: PACKET_ACKNOWLEDGEMENT, packet_acknowledgement { service_id_hash, received_size } }`),
/// with the three zero bytes in front.
pub fn acknowledgement(received_size: u32) -> Vec<u8> {
    let mut inner = vec![0x0a, SERVICE_ID_HASH.len() as u8];
    inner.extend_from_slice(&SERVICE_ID_HASH);
    inner.push(0x10);
    varint(&mut inner, u64::from(received_size));
    let mut message = CONTROL_PREFIX.to_vec();
    message.extend_from_slice(&[0x08, 0x03, 0x22, inner.len() as u8]);
    message.extend_from_slice(&inner);
    message
}

/// The socket control frame with which the client introduces its socket
/// (`SocketControlFrame { type: INTRODUCTION, introduction { service_id_hash, socket_version: V2 } }`), with the three
/// zero bytes in front.
pub fn introduction() -> Vec<u8> {
    let mut inner = vec![0x0a, SERVICE_ID_HASH.len() as u8];
    inner.extend_from_slice(&SERVICE_ID_HASH);
    inner.extend_from_slice(&[0x10, SOCKET_VERSION]);
    let mut message = CONTROL_PREFIX.to_vec();
    message.extend_from_slice(&[0x08, INTRODUCTION, 0x12, inner.len() as u8]);
    message.extend_from_slice(&inner);
    message
}

/// The socket control frame that says the socket is closing
/// (`SocketControlFrame { type: DISCONNECTION, disconnection { service_id_hash } }`), with the three zero bytes in front.
pub fn disconnection() -> Vec<u8> {
    let mut inner = vec![0x0a, SERVICE_ID_HASH.len() as u8];
    inner.extend_from_slice(&SERVICE_ID_HASH);
    let mut message = CONTROL_PREFIX.to_vec();
    message.extend_from_slice(&[0x08, DISCONNECTION, 0x1a, inner.len() as u8]);
    message.extend_from_slice(&inner);
    message
}

/// The type of a socket control frame (what follows the three zero bytes), if it starts with one. Every encoder puts
/// field 1 first, and the types are below 128, so they take one byte.
fn control_type(frame: &[u8]) -> Option<u8> {
    match frame {
        [0x08, kind, ..] if kind & 0x80 == 0 => Some(*kind),
        _ => None,
    }
}

/// Cuts the outgoing byte stream of the conversation into its frames, each with its four-byte length, so that every
/// frame travels as a Weave message of its own.
#[derive(Default)]
pub struct FrameSplitter {
    pending: Vec<u8>,
}

impl FrameSplitter {
    /// Takes the next bytes of the stream; returns the frames (with their lengths) completed in them, or an error for
    /// a length above [`MAX_FRAME_BYTES`], which no conversation writes.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, BoxError> {
        self.pending.extend_from_slice(bytes);
        let mut frames = Vec::new();
        while let Some(length) = self.pending.first_chunk::<4>().map(|length| u32::from_be_bytes(*length) as usize) {
            if length > MAX_FRAME_BYTES {
                return Err(format!("a frame of {length} bytes is too long for the BLE socket").into());
            }
            if self.pending.len() < 4 + length {
                break;
            }
            let rest = self.pending.split_off(4 + length);
            frames.push(std::mem::replace(&mut self.pending, rest));
        }
        Ok(frames)
    }
}

/// Follows the incoming byte stream frame by frame, to find each frame length the moment it is complete.
#[derive(Default)]
pub struct FrameLengths {
    length: Vec<u8>,
    skipping: usize,
}

impl FrameLengths {
    /// Takes the next bytes of the stream; returns the frame lengths that were completed in them.
    pub fn push(&mut self, mut bytes: &[u8]) -> Vec<u32> {
        let mut found = Vec::new();
        while !bytes.is_empty() {
            if self.skipping > 0 {
                let skip = self.skipping.min(bytes.len());
                self.skipping -= skip;
                bytes = &bytes[skip..];
                continue;
            }
            let take = (4 - self.length.len()).min(bytes.len());
            self.length.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.length.len() == 4 {
                let length = u32::from_be_bytes([self.length[0], self.length[1], self.length[2], self.length[3]]);
                self.length.clear();
                self.skipping = length as usize;
                found.push(length);
            }
        }
        found
    }
}

/// What the sending thread does.
enum Outgoing<P> {
    /// The server's confirm to `to`, which also sets the packet size. It opens a new socket: from now on the packets
    /// of earlier sockets are dropped.
    Confirm {
        packet_size: u16,
        to: P,
    },
    /// The client's connection request.
    Request {
        max_packet: u16,
        to: P,
    },
    /// The client learned the packet size from the server's confirm.
    Agreed {
        packet_size: u16,
    },
    Message(Vec<u8>),
    /// A message of the conversation, holding its room in the bytes in flight ([`DATA_IN_FLIGHT`]) until its packets
    /// are on the link.
    Data(Vec<u8>, OwnedSemaphorePermit),
    /// The error packet that ends the socket.
    Close,
}

/// An [`Outgoing`] with the number of the socket it belongs to: what a socket that was replaced still sends is dropped,
/// so it never reaches the device of the socket that replaced it.
struct Tagged<P> {
    socket: u64,
    item: Outgoing<P>,
}

/// How the sending thread puts a packet on the air: to the one device of the client's link, or to the device a server
/// socket belongs to.
trait Wire: Send + 'static {
    type Peer: Send + 'static;
    fn put(&self, peer: &Self::Peer, packet: &[u8]) -> Result<(), BoxError>;
}

/// The client's link, which leads to one device.
struct ClientWire<L>(L);

impl<L: PacketSink> Wire for ClientWire<L> {
    type Peer = ();
    fn put(&self, _: &(), packet: &[u8]) -> Result<(), BoxError> {
        self.0.send(packet)
    }
}

/// The server's notifications, each to the device of its socket.
struct ServerWire<N>(N);

impl<N: CentralSink> Wire for ServerWire<N> {
    type Peer = Central;
    fn put(&self, peer: &Central, packet: &[u8]) -> Result<(), BoxError> {
        self.0.send_to(peer, packet)
    }
}

/// Starts the thread that sends every packet of one side: they wait for the link and must go out in order, so one
/// thread sends them all, and owns the packet counter, the agreed size and the socket they belong to. With `fatal` a
/// packet that is not delivered ends the thread (a client's link is gone then); otherwise the rest of that message is
/// dropped and the thread goes on.
fn spawn_writer<W: Wire>(wire: W, mut queue: mpsc::Receiver<Tagged<W::Peer>>, log: Log, fatal: bool) {
    std::thread::spawn(move || {
        let mut counter = 0u8;
        let mut packet_size = MIN_PACKET;
        // The socket being served and its device; nothing goes out before one is opened.
        let mut current: Option<(u64, W::Peer)> = None;
        while let Some(Tagged { socket, item }) = queue.blocking_recv() {
            // A message's room is given back when its packets are out, at the end of this round.
            let mut _room = None;
            let packets = match item {
                Outgoing::Confirm { packet_size: size, to } => {
                    current = Some((socket, to));
                    packet_size = usize::from(size);
                    counter = 1;
                    vec![connection_confirm(size)]
                }
                Outgoing::Request { max_packet, to } => {
                    current = Some((socket, to));
                    counter = 1;
                    vec![connection_request(max_packet)]
                }
                _ if current.as_ref().is_none_or(|(open, _)| *open != socket) => continue,
                Outgoing::Agreed { packet_size: size } => {
                    packet_size = usize::from(size);
                    continue;
                }
                Outgoing::Message(message) => data_packets(&message, packet_size, &mut counter),
                Outgoing::Data(message, room) => {
                    _room = Some(room);
                    data_packets(&message, packet_size, &mut counter)
                }
                Outgoing::Close => {
                    let packet = error_packet(counter);
                    counter = (counter + 1) & 0x07;
                    vec![packet]
                }
            };
            let Some((_, peer)) = current.as_ref() else { continue };
            for packet in packets {
                if let Err(error) = wire.put(peer, &packet) {
                    log(format!("a Weave packet was not delivered: {error}"));
                    if fatal {
                        return;
                    }
                    break;
                }
            }
        }
    });
}

/// The server's socket: the device it belongs to and the byte stream to its conversation.
struct Socket {
    central: Central,
    number: u64,
    writer: tokio::io::WriteHalf<DuplexStream>,
    reassembler: Reassembler,
    lengths: FrameLengths,
    /// The device was subscribed while the socket was open (or when it opened); it is gone when it is no longer.
    subscribed: bool,
}

impl Socket {
    /// Ends the socket's side of the byte stream, so that its conversation reads the end of it. Dropping the write half
    /// alone would not: the read half keeps the stream alive.
    async fn close(mut self) {
        let _ = self.writer.shutdown().await;
    }
}

/// Serves BLE sockets from the events of the Weave characteristics: answers a connection request, then hands the
/// byte stream to `connections`, where the receiver serves it as it serves an RFCOMM connection. One socket at a
/// time, bound to the device that opened it: while it is open, what other devices write is ignored, and what the
/// socket sends goes to its device alone. A new connection request from the same device replaces the socket; the
/// socket ends when its device ends it or unsubscribes, or when its conversation hangs up. `log` receives a line for
/// each step.
pub async fn serve(
    mut events: mpsc::Receiver<GattEvent>,
    notifier: impl CentralSink,
    connections: mpsc::Sender<DuplexStream>,
    log: impl Fn(String) + Send + Sync + 'static,
) {
    let log: Log = Arc::new(log);
    let (outgoing, queue) = mpsc::channel::<Tagged<Central>>(OUTGOING_BACKLOG);
    spawn_writer(ServerWire(notifier), queue, Arc::clone(&log), false);
    // The conversations that hung up, by socket number.
    let (hung_up, mut hang_ups) = mpsc::unbounded_channel::<u64>();

    let mut socket: Option<Socket> = None;
    let mut opened = 0u64;
    // The devices subscribed now, from the last event that said so: a phone subscribes before it asks for a socket.
    let mut subscribers: Vec<Central> = Vec::new();
    loop {
        let event = tokio::select! {
            event = events.recv() => match event {
                Some(event) => event,
                None => break,
            },
            Some(number) = hang_ups.recv() => {
                if socket.as_ref().is_some_and(|open| open.number == number) {
                    log("the conversation hung up; the BLE socket is free".to_string());
                    if let Some(open) = socket.take() {
                        open.close().await;
                    }
                }
                continue;
            }
        };
        let (central, bytes, max_value) = match event {
            GattEvent::Subscribers(centrals) => {
                log(format!("{} device(s) subscribed to the Weave indications", centrals.len()));
                subscribers = centrals;
                let centrals = &subscribers;
                if let Some(open) = socket.as_mut() {
                    let present = centrals.contains(&open.central);
                    if open.subscribed && !present {
                        log("the device of the BLE socket unsubscribed; the socket is closed".to_string());
                        if let Some(open) = socket.take() {
                            open.close().await;
                        }
                    } else {
                        open.subscribed |= present;
                    }
                }
                continue;
            }
            GattEvent::Write { central, bytes, max_value } => (central, bytes, max_value),
        };
        if socket.as_ref().is_some_and(|open| open.central != central) {
            // Another device while the socket is open: neither a new socket nor data for this one.
            continue;
        }
        match parse(&bytes) {
            Some(Packet::ConnectionRequest { min_version, max_version, max_packet }) => {
                if !(min_version..=max_version).contains(&VERSION) {
                    log(format!("Weave versions {min_version} to {max_version} asked; only {VERSION} is known"));
                    continue;
                }
                let size = usize::from(max_packet).min(max_value).max(MIN_PACKET);
                let size = u16::try_from(size).unwrap_or(u16::MAX);
                log(format!(
                    "Weave connection request (packets up to {max_packet}, link {max_value}): confirmed with {size}"
                ));
                if let Some(replaced) = socket.take() {
                    replaced.close().await;
                }
                let subscribed = subscribers.contains(&central);
                opened += 1;
                let number = opened;
                let (local, remote) = tokio::io::duplex(STREAM_BUFFER);
                let (mut reader, writer) = tokio::io::split(local);
                socket = Some(Socket {
                    central: central.clone(),
                    number,
                    writer,
                    reassembler: Reassembler::default(),
                    lengths: FrameLengths::default(),
                    subscribed,
                });
                let confirm = Tagged { socket: number, item: Outgoing::Confirm { packet_size: size, to: central } };
                if outgoing.send(confirm).await.is_err() {
                    log("the Weave sender has stopped".to_string());
                    return;
                }
                if connections.send(remote).await.is_err() {
                    log("the receiver no longer takes connections".to_string());
                    return;
                }
                // What the conversation writes goes back to the phone, each piece behind the service id hash.
                let back = outgoing.clone();
                let hung_up = hung_up.clone();
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; MESSAGE_CHUNK];
                    while let Ok(read) = reader.read(&mut buffer).await {
                        if read == 0 {
                            // The conversation hung up: the phone is told, as a sender waits for that to finish.
                            let _ =
                                back.send(Tagged { socket: number, item: Outgoing::Message(disconnection()) }).await;
                            break;
                        }
                        let mut message = SERVICE_ID_HASH.to_vec();
                        message.extend_from_slice(&buffer[..read]);
                        if back.send(Tagged { socket: number, item: Outgoing::Message(message) }).await.is_err() {
                            break;
                        }
                    }
                    let _ = hung_up.send(number);
                });
            }
            Some(Packet::Error) => {
                if let Some(open) = socket.take() {
                    log("the phone ended the Weave socket with an error".to_string());
                    open.close().await;
                }
            }
            Some(Packet::ConnectionConfirm { .. }) => log("unexpected Weave confirm from the phone".to_string()),
            Some(Packet::Data { first, last, payload }) => {
                let Some(open) = socket.as_mut() else { continue };
                let Some(message) = open.reassembler.push(first, last, &payload) else { continue };
                if message.len() < CONTROL_PREFIX.len() {
                    continue;
                }
                let (prefix, rest) = message.split_at(CONTROL_PREFIX.len());
                if prefix == CONTROL_PREFIX {
                    log(format!("socket control frame from the phone: {}", logged(rest)));
                    continue;
                }
                if prefix != SERVICE_ID_HASH {
                    log(format!("a message for another service ({}) was dropped", logged(prefix)));
                    continue;
                }
                for length in open.lengths.push(rest) {
                    let acknowledge = Tagged { socket: open.number, item: Outgoing::Message(acknowledgement(length)) };
                    if outgoing.try_send(acknowledge).is_err() {
                        log("an acknowledgement was dropped: the phone sends faster than it is answered".to_string());
                    }
                }
                if open.writer.write_all(rest).await.is_err() {
                    log("the conversation is over; the rest is dropped".to_string());
                    if let Some(open) = socket.take() {
                        open.close().await;
                    }
                }
            }
            None => log(format!("an unreadable Weave packet: {}", logged(&bytes))),
        }
    }
    if let Some(open) = socket.take() {
        open.close().await;
    }
}

/// Opens a BLE socket to a phone's GATT server, as a sender does: `link` writes to its Weave write characteristic,
/// `incoming` brings what it notifies or indicates on the other one, and `max_packet` is the most one write can carry
/// on this link. Sends the connection request, waits for the confirm, introduces the socket, and returns the byte
/// stream of the Nearby conversation. The socket closes (a disconnection frame, then a Weave error packet) when the
/// conversation drops the stream; the stream ends when the phone closes the socket or the link is gone.
pub async fn connect_client(
    link: impl PacketSink,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    max_packet: usize,
    log: impl Fn(String) + Send + Sync + 'static,
) -> Result<DuplexStream, BoxError> {
    let log: Log = Arc::new(log);
    let max_packet = u16::try_from(max_packet.max(MIN_PACKET)).unwrap_or(u16::MAX);
    let (outgoing, queue) = mpsc::channel::<Tagged<()>>(OUTGOING_BACKLOG);
    spawn_writer(ClientWire(link), queue, Arc::clone(&log), true);
    // The client's link carries one socket.
    let tagged = |item| Tagged { socket: 0, item };
    let gone = || -> BoxError { "the BLE link closed".into() };
    outgoing.send(tagged(Outgoing::Request { max_packet, to: () })).await.map_err(|_| gone())?;

    let confirmed = tokio::time::timeout(CONFIRM_TIME, async {
        while let Some(bytes) = incoming.recv().await {
            match parse(&bytes) {
                Some(Packet::ConnectionConfirm { version, packet_size }) => {
                    if version.is_some_and(|version| version != VERSION) {
                        return Err(format!("the phone confirmed Weave version {version:?}, not {VERSION}").into());
                    }
                    return Ok(packet_size);
                }
                Some(Packet::Error) => return Err("the phone refused the BLE socket".into()),
                _ => log(format!("before the confirm, a Weave packet was ignored: {}", logged(&bytes))),
            }
        }
        Err(gone())
    })
    .await;
    let packet_size = match confirmed {
        Ok(Ok(size)) => size,
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err("the phone did not confirm the BLE socket in time".into()),
    };
    // The size the server picked, never more than this link carries, never less than Weave allows.
    let packet_size = packet_size.unwrap_or(max_packet).clamp(MIN_PACKET as u16, max_packet);
    log(format!("Weave socket confirmed with packets of {packet_size} bytes"));
    outgoing.send(tagged(Outgoing::Agreed { packet_size })).await.map_err(|_| gone())?;
    outgoing.send(tagged(Outgoing::Message(introduction()))).await.map_err(|_| gone())?;

    let (local, remote) = tokio::io::duplex(CLIENT_STREAM_BUFFER);
    let (mut reader, mut writer) = tokio::io::split(local);
    // Set when the conversation's side is over, so that the reading side lets the link go too.
    let (finished, mut over) = watch::channel(false);

    // What the conversation writes goes to the phone, one frame per message behind the service id hash, with no more
    // than DATA_IN_FLIGHT bytes waiting for the link.
    let out = outgoing.clone();
    let out_log = Arc::clone(&log);
    let in_flight = Arc::new(Semaphore::new(DATA_IN_FLIGHT));
    tokio::spawn(async move {
        let mut splitter = FrameSplitter::default();
        let mut buffer = vec![0u8; MESSAGE_CHUNK];
        'stream: loop {
            let read = match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            let frames = match splitter.push(&buffer[..read]) {
                Ok(frames) => frames,
                Err(error) => {
                    out_log(error.to_string());
                    break;
                }
            };
            for frame in frames {
                let mut message = SERVICE_ID_HASH.to_vec();
                message.extend_from_slice(&frame);
                // A message larger than the bound takes all of it: it goes out alone.
                let room = u32::try_from(message.len().min(DATA_IN_FLIGHT)).unwrap_or(u32::MAX);
                let Ok(room) = Arc::clone(&in_flight).acquire_many_owned(room).await else { break 'stream };
                if out.send(tagged(Outgoing::Data(message, room))).await.is_err() {
                    break 'stream;
                }
            }
        }
        let _ = out.send(tagged(Outgoing::Message(disconnection()))).await;
        let _ = out.send(tagged(Outgoing::Close)).await;
        let _ = finished.send(true);
    });

    // What the phone sends goes to the conversation; each frame length read is acknowledged.
    tokio::spawn(async move {
        let mut reassembler = Reassembler::default();
        let mut lengths = FrameLengths::default();
        loop {
            let bytes = tokio::select! {
                bytes = incoming.recv() => match bytes {
                    Some(bytes) => bytes,
                    None => {
                        log("the BLE link closed".to_string());
                        break;
                    }
                },
                _ = over.wait_for(|over| *over) => break,
            };
            match parse(&bytes) {
                Some(Packet::Data { first, last, payload }) => {
                    let Some(message) = reassembler.push(first, last, &payload) else { continue };
                    if message.len() < CONTROL_PREFIX.len() {
                        continue;
                    }
                    let (prefix, rest) = message.split_at(CONTROL_PREFIX.len());
                    if prefix == CONTROL_PREFIX {
                        if control_type(rest) == Some(DISCONNECTION) {
                            log("the phone closed the BLE socket".to_string());
                            break;
                        }
                        log(format!("socket control frame from the phone: {}", logged(rest)));
                        continue;
                    }
                    if prefix != SERVICE_ID_HASH {
                        log(format!("a message for another service ({}) was dropped", logged(prefix)));
                        continue;
                    }
                    for length in lengths.push(rest) {
                        if outgoing.try_send(tagged(Outgoing::Message(acknowledgement(length)))).is_err() {
                            log("an acknowledgement was dropped: the phone sends faster than it is answered"
                                .to_string());
                        }
                    }
                    if writer.write_all(rest).await.is_err() {
                        break;
                    }
                }
                Some(Packet::Error) => {
                    log("the phone ended the BLE socket with an error".to_string());
                    break;
                }
                Some(other) => log(format!("unexpected Weave packet from the phone: {other:?}")),
                None => log(format!("an unreadable Weave packet: {}", logged(&bytes))),
            }
        }
        // The conversation reads the end of the stream.
        let _ = writer.shutdown().await;
    });
    Ok(remote)
}

#[cfg(test)]
mod tests {
    use super::super::ble::GATT_EVENT_BACKLOG;
    use super::*;

    #[test]
    fn the_phones_connection_request_is_read() {
        // A Galaxy phone's request.
        assert_eq!(
            parse(&[0x80, 0x00, 0x01, 0x00, 0x01, 0x01, 0xfd]),
            Some(Packet::ConnectionRequest { min_version: 1, max_version: 1, max_packet: 509 })
        );
        // And its error after no answer: control, counter 1, command 2.
        assert_eq!(parse(&[0x92]), Some(Packet::Error));
    }

    #[test]
    fn the_confirm_has_the_documented_layout() {
        assert_eq!(connection_confirm(244), [0x81, 0x00, 0x01, 0x00, 0xf4]);
    }

    #[test]
    fn a_message_is_cut_numbered_and_put_back_together() {
        let message: Vec<u8> = (0..50).collect();
        let mut counter = 6;
        let packets = data_packets(&message, 20, &mut counter);
        assert_eq!(packets.len(), 3);
        // Counter 6, first; 7; 0, last.
        assert_eq!(packets[0][0], 0x60 | FIRST_BIT);
        assert_eq!(packets[1][0], 0x70);
        assert_eq!(packets[2][0], LAST_BIT);
        assert_eq!(counter, 1);
        let mut reassembler = Reassembler::default();
        let mut whole = None;
        for packet in &packets {
            let Some(Packet::Data { first, last, payload }) = parse(packet) else { panic!("not data") };
            whole = reassembler.push(first, last, &payload);
        }
        assert_eq!(whole, Some(message));
    }

    #[test]
    fn a_message_that_never_ends_cannot_grow_without_limit() {
        let mut reassembler = Reassembler::default();
        let piece = vec![7u8; 1 << 20];
        let mut first = true;
        for _ in 0..8 {
            assert_eq!(reassembler.push(first, false, &piece), None);
            first = false;
        }
        assert!(reassembler.message.len() <= MAX_MESSAGE_BYTES);
        // Its last packet does not bring it back, and the next message is read as usual.
        assert_eq!(reassembler.push(false, true, &[1]), None);
        assert_eq!(reassembler.push(true, true, &[1, 2]), Some(vec![1, 2]));
    }

    #[test]
    fn a_short_message_is_one_packet_with_both_flags() {
        let mut counter = 1;
        let packets = data_packets(&[1, 2, 3], 244, &mut counter);
        assert_eq!(packets, vec![vec![0x10 | FIRST_BIT | LAST_BIT, 1, 2, 3]]);
    }

    #[test]
    fn the_acknowledgement_is_a_control_frame_with_the_size() {
        // type 3, packet_acknowledgement { service_id_hash fc9f5e, received_size 300 }
        assert_eq!(
            acknowledgement(300),
            [0, 0, 0, 0x08, 0x03, 0x22, 0x08, 0x0a, 0x03, 0xfc, 0x9f, 0x5e, 0x10, 0xac, 0x02]
        );
    }

    #[test]
    fn our_connection_request_is_the_one_the_phone_sends() {
        // A Galaxy phone writes `80 00 01 00 01 01 fd` to us as a client.
        assert_eq!(connection_request(509), [0x80, 0x00, 0x01, 0x00, 0x01, 0x01, 0xfd]);
        assert_eq!(error_packet(1), [0x92]);
        assert_eq!(error_packet(9), [0x92], "the counter has three bits");
    }

    #[test]
    fn a_confirm_is_read_with_its_version_and_packet_size() {
        assert_eq!(
            parse(&connection_confirm(509)),
            Some(Packet::ConnectionConfirm { version: Some(1), packet_size: Some(509) })
        );
        assert_eq!(parse(&[0x81]), Some(Packet::ConnectionConfirm { version: None, packet_size: None }));
    }

    #[test]
    fn the_introduction_and_the_disconnection_are_control_frames_with_the_service_id_hash() {
        // type INTRODUCTION, introduction { service_id_hash fc9f5e, socket_version V2 }
        assert_eq!(introduction(), [0, 0, 0, 0x08, 0x01, 0x12, 0x07, 0x0a, 0x03, 0xfc, 0x9f, 0x5e, 0x10, 0x02]);
        // type DISCONNECTION, disconnection { service_id_hash fc9f5e }
        assert_eq!(disconnection(), [0, 0, 0, 0x08, 0x02, 0x1a, 0x05, 0x0a, 0x03, 0xfc, 0x9f, 0x5e]);
        assert_eq!(control_type(&disconnection()[3..]), Some(DISCONNECTION));
        assert_eq!(control_type(&acknowledgement(5)[3..]), Some(3));
        assert_eq!(control_type(&[0x10, 0x02]), None);
    }

    #[test]
    fn the_outgoing_stream_is_cut_into_whole_frames() {
        let mut splitter = FrameSplitter::default();
        let stream = [0, 0, 0, 2, 9, 9, 0, 0, 0, 0, 0, 0, 0, 1, 7];
        assert!(splitter.push(&stream[..5]).unwrap().is_empty());
        assert_eq!(splitter.push(&stream[5..12]).unwrap(), vec![vec![0, 0, 0, 2, 9, 9], vec![0, 0, 0, 0]]);
        assert_eq!(splitter.push(&stream[12..]).unwrap(), vec![vec![0, 0, 0, 1, 7]]);
        assert!(FrameSplitter::default().push(&u32::MAX.to_be_bytes()).is_err());
    }

    /// What one end of a GATT link in memory does with each packet sent.
    type Deliver = Box<dyn Fn(&[u8]) -> Result<(), BoxError> + Send>;

    /// One end of a GATT link in memory.
    struct Sink(Deliver);

    impl PacketSink for Sink {
        fn send(&self, packet: &[u8]) -> Result<(), BoxError> {
            (self.0)(packet)
        }
    }

    impl CentralSink for Sink {
        fn send_to(&self, central: &Central, packet: &[u8]) -> Result<(), BoxError> {
            assert_eq!(central, &phone(), "the server notified another device");
            (self.0)(packet)
        }
    }

    /// The device of the in-memory link.
    fn phone() -> Central {
        Central("phone".to_string())
    }

    type Packets = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

    /// A phone's GATT link in memory, carrying packets of at most `mtu` bytes, with our own server on the phone's
    /// side. Returns the client's end, what the server's conversations arrive on, and the packets each side wrote.
    struct Link {
        client: Sink,
        incoming: mpsc::Receiver<Vec<u8>>,
        connections: mpsc::Receiver<DuplexStream>,
        written: Packets,
        notified: Packets,
    }

    fn link(mtu: usize) -> Link {
        let (events, gatt) = super::super::ble::gatt_events();
        let (notify, incoming) = mpsc::channel(GATT_EVENT_BACKLOG);
        let (written, notified) = (Packets::default(), Packets::default());
        let seen = Arc::clone(&notified);
        let server = Sink(Box::new(move |packet| {
            seen.lock().unwrap().push(packet.to_vec());
            notify.blocking_send(packet.to_vec()).map_err(|_| "the client is gone".into())
        }));
        let seen = Arc::clone(&written);
        let client = Sink(Box::new(move |packet| {
            seen.lock().unwrap().push(packet.to_vec());
            events
                .blocking_send(GattEvent::Write { central: phone(), bytes: packet.to_vec(), max_value: mtu })
                .map_err(|_| "the server is gone".into())
        }));
        let (opened, connections) = mpsc::channel(1);
        tokio::spawn(serve(gatt, server, opened, |_| {}));
        Link { client, incoming, connections, written, notified }
    }

    /// Opens the socket over `link`: the client's stream and the server's.
    async fn open(link: Link, mtu: usize) -> (DuplexStream, DuplexStream, Packets, Packets) {
        let Link { client, incoming, mut connections, written, notified } = link;
        let client = tokio::spawn(connect_client(client, incoming, mtu, |_| {}));
        let served = connections.recv().await.expect("the server opened a connection");
        (client.await.unwrap().expect("the socket opened"), served, written, notified)
    }

    use crate::inbox::Inbox;
    use crate::quickshare::sender::{self, Config, Content, Event, LocalFile, Outcome};
    use crate::quickshare::sharing::Options;
    use crate::quickshare::upgrade::Network;
    use crate::transfer::{Coordinator, Decision, Limits, Medium, Outcome as Received, Timeouts, TransferEvent};

    /// Sends `content` from our sender over the BLE socket to our own receiver, which accepts. Returns what the sender
    /// reported, the bytes saved on the other side, and the packets each side wrote.
    async fn send_over_ble(mtu: usize, content: &[u8], upgrade: bool) -> (Vec<Event>, Vec<u8>, Packets, Packets) {
        let (ours, theirs, written, notified) = open(link(mtu), mtu).await;
        let downloads = tempfile::TempDir::new().unwrap();
        let (coordinator, mut offers, mut received) =
            Coordinator::new(Inbox::new(downloads.path().to_path_buf()), Limits::default(), Timeouts::default());
        tokio::spawn(async move {
            while let Some(request) = offers.recv().await {
                let _ = request.respond.send(Decision::Accept);
            }
        });
        let addresses = if upgrade { vec![std::net::Ipv4Addr::LOCALHOST] } else { Vec::new() };
        let options = Options {
            upgrade_addresses: Some(addresses),
            medium: Medium::Ble,
            local: None,
            bluetooth: None,
            hotspot_host: None,
        };
        let conversation = tokio::spawn(super::super::receiver::converse(theirs, None, options, coordinator, |_| {}));

        let source = tempfile::TempDir::new().unwrap();
        let path = source.path().join("photo.jpg");
        std::fs::write(&path, content).unwrap();
        let networks = if upgrade { vec![Network::new(std::net::Ipv4Addr::LOCALHOST, 8)] } else { Vec::new() };
        let config = Config {
            endpoint_id: "Wxyz".to_string(),
            device_name: "Test computer".to_string(),
            medium: Medium::Ble,
            upgrade_networks: Some(networks),
            local: None,
            hotspots: false,
            stick_wifi: None,
            hotspot_host: None,
            leaves_ble: false,
        };
        let content = Content { files: vec![LocalFile::open(&path).await.unwrap()], texts: Vec::new() };
        let (events, mut reported) = mpsc::unbounded_channel();
        let (_confirm, confirmed) = watch::channel(true);
        let (_cancel, cancelled) = watch::channel(false);
        let outcome = tokio::time::timeout(
            Duration::from_secs(60),
            sender::send_content(ours, config, content, events, confirmed, cancelled),
        )
        .await
        .expect("the send ended");
        assert_eq!(outcome.unwrap(), Outcome::Completed);
        let saved = loop {
            match received.recv().await.unwrap() {
                TransferEvent::Done { outcome: Received::Completed { saved }, .. } => break saved,
                TransferEvent::Done { outcome, .. } => panic!("not completed: {outcome:?}"),
                _ => {}
            }
        };
        assert!(conversation.await.unwrap().is_ok());
        let bytes = std::fs::read(&saved[0].path).unwrap();
        (std::iter::from_fn(|| reported.try_recv().ok()).collect(), bytes, written, notified)
    }

    fn mediums(events: &[Event]) -> Vec<Medium> {
        events
            .iter()
            .filter_map(|event| if let Event::Medium(medium, _) = event { Some(*medium) } else { None })
            .collect()
    }

    #[tokio::test]
    async fn a_file_sent_over_the_ble_socket_reaches_our_own_receiver_whole() {
        let content: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        let (events, saved, written, _) = send_over_ble(509, &content, false).await;
        assert!(saved == content, "the file arrived damaged");
        assert!(matches!(&events[0], Event::Pin(pin) if pin.len() == 4), "{events:?}");
        assert_eq!(mediums(&events), vec![Medium::Ble]);
        // The client's first write is the connection request, and the introduction follows it.
        let written = written.lock().unwrap();
        assert_eq!(written[0], connection_request(509));
        assert_eq!(written[1][1..], introduction()[..]);
        assert!(written.iter().all(|packet| packet.len() <= 509));
    }

    #[tokio::test]
    async fn the_smallest_packets_carry_a_send_and_their_counters_wrap() {
        let content: Vec<u8> = (0..3_000u32).map(|n| (n % 7) as u8).collect();
        let (_, saved, written, notified) = send_over_ble(MIN_PACKET, &content, false).await;
        assert!(saved == content, "the file arrived damaged");
        for (side, packets) in [("client", written), ("server", notified)] {
            let packets = packets.lock().unwrap();
            assert!(packets.len() > 16, "{side}: {} packets", packets.len());
            assert!(packets.iter().all(|packet| packet.len() <= MIN_PACKET), "{side}: a packet is too long");
            // The opening control packet has counter 0, every packet after it the next one, wrapping after 7.
            assert_eq!(packets[0][0] & 0xf0, CONTROL_BIT, "{side}");
            for (index, packet) in packets.iter().enumerate().skip(1) {
                assert_eq!(usize::from(packet[0] >> 4 & 0x07), index % 8, "{side}: packet {index}");
            }
        }
    }

    #[tokio::test]
    async fn a_send_over_the_ble_socket_moves_to_wifi_and_arrives_whole() {
        let content: Vec<u8> = (0..2_000_000u32).map(|n| (n % 253) as u8).collect();
        let (events, saved, _, _) = send_over_ble(509, &content, true).await;
        assert!(saved == content, "the file arrived damaged");
        assert_eq!(mediums(&events), vec![Medium::Ble, Medium::WifiLan], "{events:?}");
    }

    /// A client whose phone is played by the test: what the client writes, and the way to answer it.
    async fn client_with_scripted_phone() -> (
        tokio::task::JoinHandle<Result<DuplexStream, BoxError>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
        mpsc::Sender<Vec<u8>>,
    ) {
        let (writes, written) = mpsc::unbounded_channel();
        let (phone, incoming) = mpsc::channel(GATT_EVENT_BACKLOG);
        let link = Sink(Box::new(move |packet| writes.send(packet.to_vec()).map_err(|_| "gone".into())));
        (tokio::spawn(connect_client(link, incoming, 244, |_| {})), written, phone)
    }

    #[tokio::test]
    async fn a_write_ends_only_once_the_bytes_before_it_went_out_on_the_link() {
        // A link that takes the request and the introduction, then holds every packet until it is let go: a radio
        // much slower than the conversation.
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        let put = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (phone, incoming) = mpsc::channel(GATT_EVENT_BACKLOG);
        let counted = Arc::clone(&put);
        let link = Sink(Box::new(move |packet| {
            if counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2 {
                // Once let go (the sender dropped), every packet passes.
                let _ = held.lock().unwrap().recv();
            }
            let _ = packet;
            Ok(())
        }));
        let client = tokio::spawn(connect_client(link, incoming, 244, |_| {}));
        phone.try_send(connection_confirm(244)).unwrap();
        let mut stream = client.await.unwrap().unwrap();

        // A megabyte in frames of a file's chunk size: far more than may wait for the link.
        let frame = vec![7u8; 64 * 1024];
        let writing = tokio::spawn(async move {
            for _ in 0..16 {
                stream.write_all(&(frame.len() as u32).to_be_bytes()).await?;
                stream.write_all(&frame).await?;
            }
            Ok::<_, std::io::Error>(stream)
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!writing.is_finished(), "the writes ended while the link held the bytes");

        drop(release);
        let stream = tokio::time::timeout(Duration::from_secs(10), writing).await.unwrap().unwrap().unwrap();
        drop(stream);
    }

    #[tokio::test]
    async fn a_phone_that_answers_the_request_with_an_error_refuses_the_socket() {
        let (client, mut written, phone) = client_with_scripted_phone().await;
        assert_eq!(written.recv().await.unwrap(), connection_request(244));
        phone.try_send(error_packet(0)).unwrap();
        let error = client.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("refused"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_phone_that_never_confirms_is_given_up() {
        let (client, mut written, _phone) = client_with_scripted_phone().await;
        assert_eq!(written.recv().await.unwrap(), connection_request(244));
        let error = client.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("in time"), "{error}");
    }

    #[tokio::test]
    async fn an_error_from_the_phone_ends_the_stream_and_closing_it_tells_the_phone() {
        let (client, mut written, phone) = client_with_scripted_phone().await;
        written.recv().await.unwrap();
        // A confirm that asks for smaller packets than the client offered.
        phone.try_send(connection_confirm(100)).unwrap();
        let mut stream = client.await.unwrap().unwrap();
        let introduced = written.recv().await.unwrap();
        assert_eq!(introduced[0], 0x10 | FIRST_BIT | LAST_BIT);
        assert_eq!(introduced[1..], introduction()[..]);

        // One frame of the conversation goes out cut to the agreed size.
        let frame: Vec<u8> = (0..150u8).collect();
        stream.write_all(&(frame.len() as u32).to_be_bytes()).await.unwrap();
        stream.write_all(&frame).await.unwrap();
        let mut reassembler = Reassembler::default();
        let message = loop {
            let packet = written.recv().await.unwrap();
            assert!(packet.len() <= 100);
            let Some(Packet::Data { first, last, payload }) = parse(&packet) else { panic!("not data") };
            if let Some(message) = reassembler.push(first, last, &payload) {
                break message;
            }
        };
        assert_eq!(message[..3], SERVICE_ID_HASH);
        assert_eq!(message[3..7], 150u32.to_be_bytes());
        assert_eq!(message[7..], frame[..]);

        // The phone's own frame comes through and its length is acknowledged.
        let mut counter = 1;
        let mut from_phone = SERVICE_ID_HASH.to_vec();
        from_phone.extend_from_slice(&[0, 0, 0, 1, 42]);
        for packet in data_packets(&from_phone, 100, &mut counter) {
            phone.try_send(packet).unwrap();
        }
        let mut read = [0u8; 5];
        stream.read_exact(&mut read).await.unwrap();
        assert_eq!(read, [0, 0, 0, 1, 42]);
        let acknowledged = written.recv().await.unwrap();
        assert_eq!(acknowledged[1..], acknowledgement(1)[..]);

        // Then the phone's error: the conversation reads the end of the stream.
        phone.try_send(error_packet(counter)).unwrap();
        assert_eq!(stream.read(&mut read).await.unwrap(), 0);
        // And when the conversation lets go, the phone is told.
        drop(stream);
        let closing = written.recv().await.unwrap();
        assert_eq!(closing[1..], disconnection()[..]);
        assert_eq!(parse(&written.recv().await.unwrap()), Some(Packet::Error));
    }

    /// Our server with the phones played by the test: what each GATT write is, and to whom each notification went.
    struct Served {
        events: mpsc::Sender<GattEvent>,
        notified: mpsc::UnboundedReceiver<(Central, Vec<u8>)>,
        connections: mpsc::Receiver<DuplexStream>,
    }

    /// Records every notification with the device it went to.
    struct Recorder(mpsc::UnboundedSender<(Central, Vec<u8>)>);

    impl CentralSink for Recorder {
        fn send_to(&self, central: &Central, packet: &[u8]) -> Result<(), BoxError> {
            self.0.send((central.clone(), packet.to_vec())).map_err(|_| "gone".into())
        }
    }

    fn served() -> Served {
        let (events, gatt) = super::super::ble::gatt_events();
        let (record, notified) = mpsc::unbounded_channel();
        let (opened, connections) = mpsc::channel(4);
        tokio::spawn(serve(gatt, Recorder(record), opened, |_| {}));
        Served { events, notified, connections }
    }

    fn device(name: &str) -> Central {
        Central(name.to_string())
    }

    impl Served {
        async fn write(&self, from: &str, bytes: Vec<u8>) {
            self.events.send(GattEvent::Write { central: device(from), bytes, max_value: 244 }).await.unwrap();
        }

        /// A Nearby frame of `bytes` from `from`, behind the service id hash, numbered from `counter`.
        async fn frame(&self, from: &str, bytes: &[u8], counter: &mut u8) {
            let mut message = SERVICE_ID_HASH.to_vec();
            message.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            message.extend_from_slice(bytes);
            for packet in data_packets(&message, 244, counter) {
                self.write(from, packet).await;
            }
        }

        /// The next notification, which must come soon.
        async fn next(&mut self) -> (Central, Vec<u8>) {
            tokio::time::timeout(Duration::from_secs(5), self.notified.recv()).await.expect("a notification").unwrap()
        }

        /// Opens a socket from `from`: the confirm goes to it, and the conversation's stream comes out.
        async fn open(&mut self, from: &str) -> DuplexStream {
            self.write(from, connection_request(244)).await;
            assert_eq!(self.next().await, (device(from), connection_confirm(244)));
            tokio::time::timeout(Duration::from_secs(5), self.connections.recv()).await.unwrap().unwrap()
        }

        /// Nothing more is notified for a while.
        async fn quiet(&mut self) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(self.notified.try_recv().is_err(), "an unexpected notification");
        }
    }

    /// Reads one length-prefixed frame from the conversation's side.
    async fn read_frame(stream: &mut DuplexStream) -> Vec<u8> {
        let mut length = [0u8; 4];
        stream.read_exact(&mut length).await.unwrap();
        let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut frame).await.unwrap();
        frame
    }

    /// The Weave message in the data packet `packet`, which must be whole.
    fn message_of(packet: &[u8]) -> Vec<u8> {
        let Some(Packet::Data { first: true, last: true, payload }) = parse(packet) else { panic!("not one message") };
        payload
    }

    #[tokio::test]
    async fn a_second_device_can_neither_take_the_socket_nor_write_into_it() {
        let mut served = served();
        let mut stream = served.open("a").await;

        // Another device asks for a socket and writes a frame: nothing answers it, and nothing reaches the conversation.
        served.write("b", connection_request(244)).await;
        let mut theirs = 1;
        served.frame("b", b"spliced", &mut theirs).await;
        served.write("b", error_packet(theirs)).await;

        // The socket's own device goes on: its frame arrives alone and is acknowledged to it alone.
        let mut ours = 1;
        served.frame("a", b"genuine", &mut ours).await;
        assert_eq!(read_frame(&mut stream).await, b"genuine");
        let (to, packet) = served.next().await;
        assert_eq!(to, device("a"));
        assert_eq!(message_of(&packet), acknowledgement(7));
        // What the conversation writes goes to that device alone.
        stream.write_all(&[0, 0, 0, 1, 9]).await.unwrap();
        let (to, packet) = served.next().await;
        assert_eq!(to, device("a"));
        assert_eq!(message_of(&packet)[3..], [0, 0, 0, 1, 9]);
        assert!(served.connections.try_recv().is_err(), "no socket was opened for the other device");
        served.quiet().await;
    }

    #[tokio::test]
    async fn a_replaced_socket_ends_and_what_it_still_sends_never_reaches_the_new_one() {
        let mut served = served();
        let mut old = served.open("a").await;
        let mut new = served.open("a").await;

        // The replaced conversation reads the end of its stream at once.
        let mut byte = [0u8; 1];
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), old.read(&mut byte)).await.unwrap().unwrap(), 0);
        // What it still writes, and its hang-up with the disconnection frame, are dropped.
        old.write_all(&[0, 0, 0, 1, 1]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(old);
        served.quiet().await;

        // The new socket is untouched by that late hang-up: both directions still work.
        let mut counter = 1;
        served.frame("a", b"after", &mut counter).await;
        assert_eq!(read_frame(&mut new).await, b"after");
        let (_, packet) = served.next().await;
        assert_eq!(message_of(&packet), acknowledgement(5));
        new.write_all(&[0, 0, 0, 1, 2]).await.unwrap();
        let (to, packet) = served.next().await;
        assert_eq!(to, device("a"));
        assert_eq!(message_of(&packet)[3..], [0, 0, 0, 1, 2]);
        // The new socket's packets are numbered from its own confirm, as if the old one never existed.
        assert_eq!(packet[0] >> 4 & 0x07, 2);
    }

    #[tokio::test]
    async fn a_socket_ends_when_its_device_unsubscribes_or_errs_and_then_another_may_open_one() {
        let mut served = served();
        let mut stream = served.open("a").await;
        served.events.send(GattEvent::Subscribers(vec![device("a"), device("b")])).await.unwrap();
        served.events.send(GattEvent::Subscribers(vec![device("b")])).await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte)).await.unwrap().unwrap(), 0);

        let mut stream = served.open("b").await;
        // An error from another device does not end it; one from its own device does.
        served.write("a", error_packet(1)).await;
        served.write("b", error_packet(1)).await;
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte)).await.unwrap().unwrap(), 0);
        served.open("a").await;
    }

    #[tokio::test]
    async fn a_phone_that_subscribed_before_its_request_and_then_left_frees_the_socket() {
        let mut served = served();
        // As a phone does: it subscribes, then asks for the socket.
        served.events.send(GattEvent::Subscribers(vec![device("a")])).await.unwrap();
        let mut stream = served.open("a").await;
        // It leaves without a word: its subscription goes, and with it the socket.
        served.events.send(GattEvent::Subscribers(Vec::new())).await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte)).await.unwrap().unwrap(), 0);
        served.open("b").await;
    }

    #[test]
    fn log_lines_show_a_bounded_part_of_what_a_phone_sends() {
        assert_eq!(logged(&[1, 2]), "0102");
        let long = logged(&vec![0xab; 4 << 20]);
        assert!(long.len() < 200 && long.ends_with(&format!("({} bytes)", 4 << 20)), "{long}");
    }

    #[test]
    fn frame_lengths_are_found_across_pieces() {
        let mut lengths = FrameLengths::default();
        let mut stream = vec![0, 0, 0, 2, 9, 9, 0, 0, 0, 1, 7];
        stream.extend_from_slice(&[0, 0]);
        assert_eq!(lengths.push(&stream[..3]), Vec::<u32>::new());
        assert_eq!(lengths.push(&stream[3..8]), vec![2]);
        assert_eq!(lengths.push(&stream[8..]), vec![1]);
        assert_eq!(lengths.push(&[1, 0]), vec![256]);
    }
}
