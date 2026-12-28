// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The sharing layer of Quick Share, receiving side: what happens on the encrypted channel once the
//! key exchange is done.
//!
//! Everything travels as offline frames in the secure channel. Small messages (the sharing frames) are
//! "bytes" payloads, files are "file" payloads, and both are cut into chunks by the payload layer.
//! The conversation, as seen from the receiver:
//!
//! 1. both sides send a paired-key frame and a paired-key result (we have no account certificates, so the
//!    contents are random and the result says "unable", which the phones accept);
//! 2. the sender sends the introduction: the files it wants to send;
//! 3. we ask the user; the answer goes back as a response frame (accept or reject);
//! 4. the file chunks arrive, and the sender ends with a disconnection.
//!
//! Throughout, both sides send a keep-alive every ten seconds. Keep-alives prove that the phone is there, not that
//! the conversation goes anywhere, so each step that waits on the phone has a deadline of its own: the
//! introduction must come within [`INTRODUCTION_DEADLINE`] of the start, and once files are being received, data
//! must keep coming (the transfer's chunk timeout). A conversation whose offer was refused ends there: it cannot
//! offer again.
//!
//! The module keeps the user's decision and the storage of files in the protocol-neutral
//! [`crate::transfer`] core and only translates between it and the frames.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::bytes::Bytes;
use prost::Message;
use tokio::io::{split, AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio::time::{interval, sleep_until, timeout, Instant, MissedTickBehavior};

use super::crypto;
use super::discovery::Kind;
use super::framing::{read_frame, read_frame_within, write_frame, MAX_FRAME_BYTES};
use super::payload::{Assembler, MAX_PAYLOAD_BYTES};
use super::proto::location::nearby::connections as nc;
use super::proto::location::nearby::connections::payload_transfer_frame as ptf;
use super::proto::location::nearby::proto::sharing::OsType;
use super::proto::nearby::sharing::service::proto as ns;
use super::secure::{SecureChannel, SecureError};
use super::upgrade::{self, EventType as UpgradeEvent};
use crate::netlink::{self, Link};
use crate::transfer::{Coordinator, FileSink, FileSpec, Medium, Sender, TextKind, TextSpec, Transfer, TransferError};

/// How often keep-alive frames are sent; the phones send theirs at the same rate.
pub(super) const KEEP_ALIVE_EVERY: Duration = Duration::from_secs(10);

/// How long the other side may be completely silent. Its keep-alives arrive every ten seconds, so
/// this is three missed ones and a little more.
pub(super) const SILENCE_LIMIT: Duration = Duration::from_secs(35);

/// The largest frame taken while no file is coming: before the user accepts, and at any time from a phone that receives.
/// What is said then travels as "bytes" payloads of at most [`MAX_PAYLOAD_BYTES`] (the introduction of thousands of files
/// comes near it), each in one frame or more; the rest is for the headers and the encryption around them.
const MAX_TALK_FRAME_BYTES: usize = MAX_PAYLOAD_BYTES as usize + 16 * 1024;

/// The largest sharing frame taken once the files are coming. What the phone still has to say then (a cancel, say)
/// is a few bytes; only the announced texts are bigger, and each of those is held to its announced size.
const MAX_LATE_SHARING_FRAME: i64 = 64 * 1024;

/// How long the phone has, from the start of the encrypted conversation, to say what it wants to send. The
/// phones introduce their files within a second or two of the key exchange.
pub(super) const INTRODUCTION_DEADLINE: Duration = Duration::from_secs(30);

/// How long a conversation whose offer was refused stays open before we hang up, so that the answer reaches the
/// phone before the connection closes (Google's receiver waits as long, `kIncomingRejectionDelay`).
const REFUSAL_LINGER: Duration = Duration::from_secs(2);

/// The bit of a chunk's flags that marks the last chunk of a payload.
pub(super) const LAST_CHUNK: i32 = 1;

/// Sizes of the random fields of the paired-key frame; the values the phones accept.
const SIGNED_DATA_BYTES: usize = 72;
const SECRET_ID_HASH_BYTES: usize = 6;

/// How many incoming frames may wait for the main loop, each as large as the conversation's [`FrameLimit`] lets it be.
pub(super) const INBOX_FRAMES: usize = 16;

/// Transfers smaller than this stay on the first medium. Google's limit is 1 MB, but with a phone the whole
/// switch took about 0.2 s while Bluetooth carries about 80 KB/s, so it pays off from a few tens of KB.
pub(super) const UPGRADE_THRESHOLD_BYTES: u64 = 100_000;

/// The value of the Wi-Fi hotspot among the mediums the phone lists.
const WIFI_HOTSPOT_MEDIUM: i32 = 3;

/// The value of Wi-Fi LAN among the mediums the phone lists.
const WIFI_LAN_MEDIUM: i32 = 5;

/// How long the phone has to connect to the port we offer before we give up on the upgrade.
pub(super) const UPGRADE_OFFER_TIME: Duration = Duration::from_secs(25);

/// How long a phone that connected to the new port has to introduce itself.
const UPGRADE_INTRODUCTION_TIMEOUT: Duration = Duration::from_secs(5);

/// How many connections to the offered port may be introducing themselves at once; more are turned away. The
/// phone connects once; anything beyond that is a stranger.
const MAX_UPGRADE_VISITORS: usize = 4;

/// How long an offered port pauses after it failed to take a connection (too many open files, say), so that a failure
/// that repeats does not turn into a busy loop.
const ACCEPT_RETRY: Duration = Duration::from_millis(200);

/// The largest introduction read from a connection to the offered port: it is a few bytes, and nobody has proved
/// who they are yet.
const MAX_UPGRADE_INTRODUCTION_BYTES: usize = 4096;

/// The longest folder kept from a payload header, as for the one an introduction names: it is held for each file
/// until the file is in, and a frame could carry megabytes of it.
const MAX_HEADER_FOLDER_CHARS: usize = 1024;

/// Who is on the other end, as far as the first messages say. Informational and unauthenticated.
#[derive(Debug, Clone)]
pub struct Peer {
    pub endpoint_id: String,
    pub name: String,
    /// The kind of device its endpoint info says it is (`discovery::kind_of`).
    pub kind: Kind,
    /// Whether the connection request lists Wi-Fi LAN among the mediums the phone can upgrade to.
    pub wifi_lan: bool,
    /// Whether the connection request lists the Wi-Fi hotspot: the phone can join one of this computer's.
    pub wifi_hotspot: bool,
    /// Where the phone connected from, when it did so over the network; none over Bluetooth.
    pub address: Option<IpAddr>,
}

/// How a kind of device is named in an offer: none when the device does not say.
fn kind_name(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Phone => Some("phone"),
        Kind::Tablet => Some("tablet"),
        Kind::Computer => Some("computer"),
        Kind::Unknown => None,
    }
}

/// Knobs that tests and applications may turn; the defaults are right for normal use.
#[derive(Debug, Clone)]
pub struct Options {
    /// The addresses offered for the Wi-Fi upgrade instead of those of the network interfaces.
    /// Tests offer the loopback address; an empty list switches the upgrade off.
    pub upgrade_addresses: Option<Vec<Ipv4Addr>>,
    /// What the first connection runs over. One that is already on the local network has nothing to upgrade to.
    pub medium: Medium,
    /// This computer's address on the first connection, when it runs over the network: it tells which adapter
    /// carries it. None over Bluetooth.
    pub local: Option<IpAddr>,
    /// The phone's Bluetooth address, when the first connection is over Bluetooth classic.
    pub bluetooth: Option<u64>,
    /// What hosts a hotspot for a phone with which this computer shares no network (`softap.rs`); none hosts nothing.
    /// Tests leave the Wi-Fi alone, or give a stand-in.
    pub hotspot_host: Option<super::softap::Host>,
}

impl Default for Options {
    fn default() -> Self {
        Self { upgrade_addresses: None, medium: Medium::Bluetooth, local: None, bluetooth: None, hotspot_host: None }
    }
}

/// A frame from the phone, with the number of the channel it came on (0 is the first one). Frames of a
/// channel that has been replaced are dropped.
pub(super) type Incoming = (u32, io::Result<Vec<u8>>);

pub(super) type BoxedWriter = Box<dyn AsyncWrite + Unpin + Send>;

/// Why the conversation ended badly.
#[derive(Debug)]
pub enum SharingError {
    Io(io::Error),
    Secure(SecureError),
    /// A frame that is not a valid offline frame, or one that breaks the protocol.
    Protocol(String),
    /// The other side said nothing for too long.
    Silent,
    /// The transfer core refused what was asked of it.
    Transfer(TransferError),
}

impl fmt::Display for SharingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "connection error: {error}"),
            Self::Secure(error) => write!(f, "secure channel error: {error}"),
            Self::Protocol(reason) => write!(f, "protocol error: {reason}"),
            Self::Silent => f.write_str("the phone went silent"),
            Self::Transfer(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SharingError {}

impl From<io::Error> for SharingError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<SecureError> for SharingError {
    fn from(error: SecureError) -> Self {
        Self::Secure(error)
    }
}
impl From<TransferError> for SharingError {
    fn from(error: TransferError) -> Self {
        Self::Transfer(error)
    }
}

pub(super) fn protocol(reason: impl Into<String>) -> SharingError {
    SharingError::Protocol(reason.into())
}

// ---- Building frames ----

pub(super) fn offline(kind: nc::v1_frame::FrameType, edit: impl FnOnce(&mut nc::V1Frame)) -> nc::OfflineFrame {
    let mut v1 = nc::V1Frame { r#type: Some(kind as i32), ..Default::default() };
    edit(&mut v1);
    nc::OfflineFrame { version: Some(nc::offline_frame::Version::V1 as i32), v1: Some(v1) }
}

pub(super) fn keep_alive() -> nc::OfflineFrame {
    offline(nc::v1_frame::FrameType::KeepAlive, |v1| v1.keep_alive = Some(nc::KeepAliveFrame::default()))
}

pub(super) fn payload_frame(
    id: i64,
    kind: ptf::payload_header::PayloadType,
    total_size: i64,
    offset: i64,
    flags: i32,
    body: impl Into<Bytes>,
) -> nc::OfflineFrame {
    offline(nc::v1_frame::FrameType::PayloadTransfer, |v1| {
        v1.payload_transfer = Some(nc::PayloadTransferFrame {
            packet_type: Some(ptf::PacketType::Data as i32),
            payload_header: Some(ptf::PayloadHeader {
                id: Some(id),
                r#type: Some(kind as i32),
                total_size: Some(total_size),
                ..Default::default()
            }),
            payload_chunk: Some(ptf::PayloadChunk {
                flags: Some(flags),
                offset: Some(offset),
                body: Some(body.into()),
                ..Default::default()
            }),
            control_message: None,
        });
    })
}

pub(super) fn sharing_frame(kind: ns::v1_frame::FrameType, edit: impl FnOnce(&mut ns::V1Frame)) -> ns::Frame {
    let mut v1 = ns::V1Frame { r#type: Some(kind as i32), ..Default::default() };
    edit(&mut v1);
    ns::Frame { version: Some(ns::frame::Version::V1 as i32), v1: Some(v1) }
}

pub(super) fn paired_key_encryption() -> Result<ns::Frame, SharingError> {
    let signed_data = random_bytes(SIGNED_DATA_BYTES)?;
    let secret_id_hash = random_bytes(SECRET_ID_HASH_BYTES)?;
    Ok(sharing_frame(ns::v1_frame::FrameType::PairedKeyEncryption, |v1| {
        v1.paired_key_encryption = Some(ns::PairedKeyEncryptionFrame {
            signed_data: Some(signed_data),
            secret_id_hash: Some(secret_id_hash),
            ..Default::default()
        });
    }))
}

pub(super) fn paired_key_result() -> ns::Frame {
    sharing_frame(ns::v1_frame::FrameType::PairedKeyResult, |v1| {
        v1.paired_key_result = Some(ns::PairedKeyResultFrame {
            status: Some(ns::paired_key_result_frame::Status::Unable as i32),
            os_type: Some(OsType::Windows as i32),
        });
    })
}

pub(super) fn response(status: ns::connection_response_frame::Status) -> ns::Frame {
    sharing_frame(ns::v1_frame::FrameType::Response, |v1| {
        v1.connection_response =
            Some(ns::ConnectionResponseFrame { status: Some(status as i32), ..Default::default() });
    })
}

fn random_bytes(length: usize) -> Result<Vec<u8>, SharingError> {
    let mut bytes = Vec::with_capacity(length);
    while bytes.len() < length {
        bytes.extend_from_slice(&crypto::random::<16>().map_err(|_| protocol("no secure randomness available"))?);
    }
    bytes.truncate(length);
    Ok(bytes)
}

pub(super) fn random_payload_id() -> Result<i64, SharingError> {
    Ok(i64::from_be_bytes(crypto::random::<8>().map_err(|_| protocol("no secure randomness available"))?))
}

// ---- The sending half ----

/// What we send: the writer and the channel that encrypts for it. The writer is replaced when the
/// conversation moves to another medium; the encryption context stays the same, so the sequence numbers
/// go on across the move. `plain` is set when the move dropped the encryption (see `sender.rs`): frames then go
/// out as they are.
pub(super) struct Outgoing {
    pub(super) writer: BoxedWriter,
    pub(super) channel: SecureChannel,
    pub(super) plain: bool,
}

impl Outgoing {
    /// Writes one frame. A phone that stops reading cannot hold the conversation: a write that takes longer than
    /// [`SILENCE_LIMIT`] ends it as silent.
    pub(super) async fn send(&mut self, frame: &nc::OfflineFrame) -> Result<(), SharingError> {
        let sealed = if self.plain { frame.encode_to_vec() } else { self.channel.encrypt(&frame.encode_to_vec())? };
        let writer = &mut self.writer;
        let written = timeout(SILENCE_LIMIT, async move {
            write_frame(&mut *writer, &sealed).await?;
            writer.flush().await
        })
        .await;
        match written {
            Ok(result) => Ok(result?),
            Err(_) => Err(SharingError::Silent),
        }
    }

    /// A sharing frame goes out as one bytes payload: the whole message in one chunk, then an empty chunk
    /// that ends the payload, which is what the phones do themselves.
    pub(super) async fn send_sharing(&mut self, frame: &ns::Frame) -> Result<(), SharingError> {
        let body = frame.encode_to_vec();
        let id = random_payload_id()?;
        let size = body.len() as i64;
        let kind = ptf::payload_header::PayloadType::Bytes;
        self.send(&payload_frame(id, kind, size, 0, 0, body)).await?;
        self.send(&payload_frame(id, kind, size, size, LAST_CHUNK, Vec::new())).await
    }
}

/// What this computer offers a phone to move a conversation to: a port on its local network, and its own hotspot.
/// Each is offered once per conversation at most, on either side of a transfer, so that a phone that asks again and
/// again (one `BandwidthUpgradeRetry` after another) cannot make this computer start a hotspot or open a port each
/// time.
#[derive(Debug, Default)]
pub(super) struct OurPaths {
    lan: bool,
    hotspot: bool,
}

impl OurPaths {
    /// Takes the one offer of our network: true the first time only.
    pub(super) fn claim_lan(&mut self) -> bool {
        !std::mem::replace(&mut self.lan, true)
    }

    /// Takes the one offer of our hotspot: true the first time only.
    pub(super) fn claim_hotspot(&mut self) -> bool {
        !std::mem::replace(&mut self.hotspot, true)
    }

    pub(super) fn hotspot_offered(&self) -> bool {
        self.hotspot
    }
}

/// Starts a hotspot of this computer's with a fresh name and password, on a blocking thread (it takes a second or
/// two, up to [`super::softap::START_TIME`]), and has the firewall let the phone in on it. A hotspot the firewall does
/// not open is stopped again: the phone could not reach us there.
pub(super) async fn start_hotspot(host: super::softap::Host) -> Result<super::softap::Hosted, String> {
    let (ssid, password) = super::softap::credentials().ok_or_else(|| "no random name and password".to_string())?;
    let starter = host.clone();
    let mut hosted = tokio::task::spawn_blocking(move || starter.start(&ssid, &password))
        .await
        .map_err(|_| "the start was stopped".to_string())??;
    host.open(&mut hosted).await?;
    Ok(hosted)
}

/// Opens a port on our running hotspot (`ssid`, `password`, our `address` on it) and offers the hotspot to the phone
/// with it. The listener, with the line for the log; or why no port could be opened, in which case nothing was sent.
pub(super) async fn offer_hosted(
    out: &mut Outgoing,
    ssid: &str,
    password: &str,
    address: Ipv4Addr,
    started: Instant,
) -> Result<Result<(TcpListener, String), String>, SharingError> {
    let listener = match TcpListener::bind((address, 0)).await {
        Ok(listener) => listener,
        Err(error) => return Ok(Err(format!("cannot open a port on our hotspot: {error}"))),
    };
    let port = listener.local_addr()?.port();
    out.send(&upgrade::hotspot_available(ssid, password, address, port)).await?;
    let line =
        format!("offered our hotspot {ssid} ({address} port {port}), started in {} ms", started.elapsed().as_millis());
    Ok(Ok((listener, line)))
}

// ---- The receiving half ----

/// A file the sender announced and the progress of receiving it.
struct IncomingFile {
    file_id: String,
    expected: u64,
    written: u64,
    sink: Option<FileSink>,
    /// The introduction named the file's folder; otherwise the one in its payload header counts.
    folder_announced: bool,
    /// The folder the payload header names, when the introduction did not.
    folder: Option<String>,
    /// The modification time the payload header gives.
    modified: Option<SystemTime>,
}

/// A file as the introduction announces it: the id the transfer knows it by, its size, and whether a folder
/// was named for it.
struct AnnouncedFile {
    file_id: String,
    size: u64,
    folder_announced: bool,
}

/// What is being received after the user accepted.
struct Receiving {
    transfer: Arc<Transfer>,
    files: HashMap<i64, IncomingFile>,
    /// The announced texts by the payload id they travel under: the id the transfer knows them by, and the
    /// announced size.
    texts: HashMap<i64, (String, u64)>,
    /// Files and texts that have not arrived whole yet.
    unfinished: usize,
    total_bytes: u64,
    /// How many of the files came with a modification time, told in the log once they are all in.
    dated: usize,
}

/// Where the move to Wi-Fi stands.
enum Upgrade {
    /// Nothing offered, or given up: the conversation stays on its first medium.
    Idle,
    /// We told the phone where to connect and wait for it. `addresses` are the ones offered: a connection that
    /// arrives on another interface was not sent by the offer. `visitors` are the connections reading their
    /// introduction; the first one from the phone takes the conversation, strangers are dropped and the offer
    /// stands.
    Offered { ports: Ports, deadline: Instant, addresses: Vec<Ipv4Addr>, visitors: JoinSet<Visitor> },
    /// The phone connected; the old channel is being wound down. Nothing may be written on the new one
    /// until our "safe to close" has gone out on the old one, or the sequence numbers would arrive in the
    /// wrong order at the phone.
    /// `local` is this computer's address on the new connection.
    Switching { new_reader: Option<ReadHalf<TcpStream>>, safe_to_close_sent: bool, local: Option<IpAddr> },
    /// The conversation runs on the new channel.
    Done,
}

/// The offered port, listened to on each offered address alone: what connects to this computer on another address
/// (a VPN's, say) never reaches it. Each address has a task that passes its connections on; they stop with the offer.
struct Ports {
    arrivals: mpsc::Receiver<io::Result<(TcpStream, SocketAddr)>>,
    _acceptors: JoinSet<()>,
}

impl Ports {
    /// Listens on the same port on each of `addresses`: the port the first one is given, which the others take too. An
    /// address where that port is not to be had is left out of the offer. The port and the addresses listened on.
    async fn open(addresses: &[Ipv4Addr]) -> io::Result<(u16, Vec<Ipv4Addr>, Self)> {
        let mut listeners = Vec::new();
        let mut port = 0;
        let mut first_error = None;
        for &address in addresses {
            match TcpListener::bind((address, port)).await {
                Ok(listener) => {
                    port = listener.local_addr()?.port();
                    listeners.push((address, listener));
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if listeners.is_empty() {
            return Err(first_error.unwrap_or_else(|| io::Error::other("no address to listen on")));
        }
        let bound = listeners.iter().map(|(address, _)| *address).collect();
        Ok((port, bound, Self::serve(listeners.into_iter().map(|(_, listener)| listener).collect())))
    }

    /// Takes the connections of `listeners`.
    fn serve(listeners: Vec<TcpListener>) -> Self {
        let (arrived, arrivals) = mpsc::channel(MAX_UPGRADE_VISITORS);
        let mut acceptors = JoinSet::new();
        for listener in listeners {
            let arrived = arrived.clone();
            acceptors.spawn(async move {
                loop {
                    let accepted = listener.accept().await;
                    let failed = accepted.is_err();
                    if arrived.send(accepted).await.is_err() {
                        return;
                    }
                    if failed {
                        tokio::time::sleep(ACCEPT_RETRY).await;
                    }
                }
            });
        }
        Self { arrivals, _acceptors: acceptors }
    }
}

/// A connection to the offered port, and the endpoint id its introduction gave, if it gave one in time.
pub(super) struct Visitor {
    pub(super) stream: TcpStream,
    pub(super) endpoint_id: Option<String>,
}

/// Something that happened on the offered port.
enum Arrival {
    Connected(io::Result<(TcpStream, SocketAddr)>),
    Introduced(Result<Visitor, JoinError>),
}

/// The state of the conversation.
struct Conversation {
    out: Outgoing,
    coordinator: Arc<Coordinator>,
    sender: Sender,
    wifi_lan: bool,
    /// See [`Peer::wifi_hotspot`].
    wifi_hotspot: bool,
    /// The hotspot this computer hosts for the phone, while it is offered or carries the conversation.
    hosted: Option<super::softap::Hosted>,
    /// Our network and our hotspot, each offered once at most.
    paths: OurPaths,
    /// The mediums the phone says it can upgrade to, once it has said so. It says so after connecting, and
    /// it can differ from the list in its connection request (that one leaves out Wi-Fi LAN while the phone
    /// has no Wi-Fi connection, yet the phone still reaches a computer on its own hotspot).
    retry_mediums: Option<Vec<i32>>,
    options: Options,
    code: String,
    /// "Bytes" payloads being assembled.
    assembler: Assembler,
    /// When the introduction is due; none once it has arrived.
    introduction_due: Option<Instant>,
    /// When the last file or text data arrived, once the user accepted.
    last_data: Instant,
    /// The offer was refused: the conversation only waits, until then, for the answer to reach the phone.
    closing_at: Option<Instant>,
    /// The offer waiting for the user, if the introduction has arrived.
    offering: Option<JoinHandle<Result<Arc<Transfer>, TransferError>>>,
    /// Withdraws the offer waiting for the user, when the phone cancels it.
    withdraw: Option<oneshot::Sender<()>>,
    /// The announced files by payload id, between the introduction and the user's answer.
    announced: HashMap<i64, AnnouncedFile>,
    /// The announced texts by payload id, with their size, likewise.
    announced_texts: HashMap<i64, (String, u64)>,
    receiving: Option<Receiving>,
    /// Set when the last file has arrived.
    finished: bool,
    upgrade: Upgrade,
    /// The writer of the new channel, kept aside until the old one has been wound down.
    pending_writer: Option<BoxedWriter>,
    /// The writer of the old channel, until the phone has confirmed that it may be closed.
    old_writer: Option<BoxedWriter>,
    /// The number of the channel being read, and the way to start reading a new one.
    generation: u32,
    frames: mpsc::Sender<Incoming>,
    /// How large its frames may be now.
    frame_limit: FrameLimit,
    reader: AbortOnDrop,
    /// What carries the conversation now.
    medium: Medium,
    /// This computer's address on the connection that carries the conversation now, when it is a network one.
    local: Option<IpAddr>,
    log: Box<dyn FnMut(String) + Send>,
}

/// Runs the conversation until the phone disconnects, the connection fails or it goes silent.
/// `code` is the PIN the user compares with the phone. Files go through `coordinator`.
pub async fn receive<S>(
    stream: S,
    channel: SecureChannel,
    peer: Peer,
    code: String,
    coordinator: Arc<Coordinator>,
    options: Options,
    log: impl FnMut(String) + Send + 'static,
) -> Result<(), SharingError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = split(stream);

    // Reading runs in its own task: a frame that is half read must never be abandoned, and the main loop
    // has to be free to send keep-alives while a frame is on its way.
    let (frames, mut incoming) = mpsc::channel::<Incoming>(INBOX_FRAMES);
    let frame_limit = FrameLimit::talk();
    let reader = spawn_reader(reader, 0, frames.clone(), frame_limit.clone());

    let mut conversation = Conversation {
        out: Outgoing { writer: Box::new(writer), channel, plain: false },
        coordinator,
        sender: Sender {
            name: peer.name,
            model: None,
            kind: kind_name(peer.kind),
            id: peer.endpoint_id,
            address: peer.address,
            bluetooth: options.bluetooth,
            key: None,
        },
        wifi_lan: peer.wifi_lan,
        wifi_hotspot: peer.wifi_hotspot,
        hosted: None,
        paths: OurPaths::default(),
        retry_mediums: None,
        medium: options.medium,
        local: options.local,
        options,
        code,
        assembler: Assembler::default(),
        introduction_due: Some(Instant::now() + INTRODUCTION_DEADLINE),
        last_data: Instant::now(),
        closing_at: None,
        offering: None,
        withdraw: None,
        announced: HashMap::new(),
        announced_texts: HashMap::new(),
        receiving: None,
        finished: false,
        upgrade: Upgrade::Idle,
        pending_writer: None,
        old_writer: None,
        generation: 0,
        frames,
        frame_limit,
        reader,
        log: Box::new(log),
    };
    let mut result = conversation.run(&mut incoming).await;
    if conversation.cancelled_here(&result) {
        conversation.tell_cancelled().await;
        result = Ok(());
    }
    conversation.abandon(&result).await;
    result
}

/// The largest frame a conversation takes now, shared with the task that reads them: [`MAX_TALK_FRAME_BYTES`] until
/// files are expected, so that a phone nobody has accepted cannot fill the queue with larger ones.
#[derive(Clone)]
pub(super) struct FrameLimit(Arc<AtomicUsize>);

impl FrameLimit {
    pub(super) fn talk() -> Self {
        Self(Arc::new(AtomicUsize::new(MAX_TALK_FRAME_BYTES)))
    }

    /// Files are coming: from here on the frames may be as large as their chunks.
    fn files(&self) {
        self.0.store(MAX_FRAME_BYTES, Ordering::Release);
    }

    fn get(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

/// How long the goodbye on the old channel may take once a conversation has moved: the phone has said it is done with
/// that channel and may not read it any more, and the transfer waits meanwhile.
const FAREWELL_TIME: Duration = Duration::from_secs(3);

/// The old channel of a conversation that moved is done. A last plain "disconnection" tells the phone's end that the
/// closing is deliberate; then it is dropped. Best effort: the phone may already have closed its end, or stopped
/// reading.
pub(super) async fn close_old_channel(mut old: BoxedWriter) {
    let farewell = disconnection().encode_to_vec();
    let _ = timeout(FAREWELL_TIME, write_frame(&mut old, &farewell)).await;
}

/// The frame that says the connection ends here, on purpose.
pub(super) fn disconnection() -> nc::OfflineFrame {
    offline(nc::v1_frame::FrameType::Disconnection, |v1| v1.disconnection = Some(nc::DisconnectionFrame::default()))
}

/// Reads frames from `reader`, each within `limit`, and passes them on, tagged with the number of their channel, until
/// the connection ends or fails.
pub(super) fn spawn_reader<R>(
    reader: R,
    generation: u32,
    frames: mpsc::Sender<Incoming>,
    limit: FrameLimit,
) -> AbortOnDrop
where
    R: AsyncRead + Unpin + Send + 'static,
{
    AbortOnDrop(tokio::spawn(async move {
        let mut reader = reader;
        loop {
            let frame = read_frame_within(&mut reader, || limit.get()).await;
            let failed = frame.is_err();
            if frames.send((generation, frame)).await.is_err() || failed {
                return;
            }
        }
    }))
}

pub(super) struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Conversation {
    fn note(&mut self, line: impl Into<String>) {
        (self.log)(line.into());
    }

    async fn run(&mut self, incoming: &mut mpsc::Receiver<Incoming>) -> Result<(), SharingError> {
        self.out.send_sharing(&paired_key_encryption()?).await?;

        let mut ticker = interval(KEEP_ALIVE_EVERY);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut last_heard = Instant::now();

        loop {
            tokio::select! {
                frame = incoming.recv() => {
                    let (generation, frame) = match frame {
                        Some(received) => received,
                        None => return Ok(()),
                    };
                    // What a replaced channel still delivers (its farewell, for one) is not for us.
                    if generation != self.generation {
                        continue;
                    }
                    let sealed = match frame {
                        Ok(sealed) => sealed,
                        // The connection ended: cleanly for the phone's own end, otherwise an error.
                        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                        Err(error) => return Err(error.into()),
                    };
                    last_heard = Instant::now();
                    let plain = self.out.channel.open(Bytes::from(sealed))?;
                    let frame = nc::OfflineFrame::decode(plain)
                        .map_err(|_| protocol("a frame that is not an offline frame"))?;
                    if self.on_offline(frame).await? == Next::Stop {
                        return Ok(());
                    }
                    if self.finished {
                        self.say_goodbye().await;
                        return Ok(());
                    }
                }
                decision = wait_for(&mut self.offering), if self.offering.is_some() => {
                    self.offering = None;
                    self.on_decision(decision).await?;
                }
                arrival = upgrade_arrival(&mut self.upgrade), if matches!(self.upgrade, Upgrade::Offered { .. }) => {
                    match arrival {
                        Arrival::Connected(accepted) => self.on_upgrade_connection(accepted),
                        Arrival::Introduced(visitor) => self.on_upgrade_visitor(visitor).await?,
                    }
                }
                _ = sleep_until(self.closing_at.unwrap_or_else(Instant::now)), if self.closing_at.is_some() => {
                    self.say_goodbye().await;
                    return Ok(());
                }
                _ = sleep_until(self.introduction_due.unwrap_or_else(Instant::now)), if self.introduction_due.is_some() => {
                    return Err(protocol("the phone did not say what it wants to send in time"));
                }
                _ = ticker.tick() => {
                    if last_heard.elapsed() > SILENCE_LIMIT {
                        return Err(SharingError::Silent);
                    }
                    // Keep-alives alone do not keep an accepted transfer going: the data must flow.
                    if let Some(receiving) = &self.receiving {
                        if receiving.unfinished > 0 && self.last_data.elapsed() > receiving.transfer.chunk_timeout() {
                            return Err(SharingError::Transfer(TransferError::Timeout));
                        }
                    }
                    self.expire_upgrade_offer().await?;
                    // Writing now would put a frame on the new channel before the old one is closed.
                    if !self.writes_are_held() {
                        self.out.send(&keep_alive()).await?;
                    }
                }
            }
        }
    }

    async fn on_offline(&mut self, frame: nc::OfflineFrame) -> Result<Next, SharingError> {
        use nc::v1_frame::FrameType;
        let negotiation = upgrade::negotiation_of(&frame).map(|(event, _)| event);
        let Some(v1) = frame.v1 else { return Ok(Next::Continue) };
        let kind = v1.r#type.and_then(|kind| FrameType::try_from(kind).ok());
        // After a refusal nothing the phone sends matters but its goodbye.
        if self.closing_at.is_some() {
            return Ok(if kind == Some(FrameType::Disconnection) { Next::Stop } else { Next::Continue });
        }
        match kind {
            Some(FrameType::KeepAlive) => {}
            Some(FrameType::Disconnection) => return Ok(Next::Stop),
            Some(FrameType::PayloadTransfer) => {
                if let Some(transfer) = v1.payload_transfer {
                    self.on_payload(transfer).await?;
                }
            }
            Some(FrameType::BandwidthUpgradeNegotiation) => {
                if let Some(event) = negotiation {
                    self.on_upgrade_event(event).await?;
                }
            }
            // The phone says which mediums it can move to; that may make an upgrade possible that was not
            // when it connected.
            Some(FrameType::BandwidthUpgradeRetry) => {
                if let Some(retry) = v1.bandwidth_upgrade_retry {
                    self.retry_mediums = Some(retry.supported_medium);
                    if let Some(total) = self.receiving.as_ref().map(|receiving| receiving.total_bytes) {
                        self.offer_upgrade(total).await?;
                    }
                }
            }
            Some(other) => self.note(format!("ignored frame: {other:?}")),
            None => self.note("ignored frame of an unknown type"),
        }
        Ok(Next::Continue)
    }

    /// Tells the phone that we are done, so that it can show the transfer as finished at once.
    async fn say_goodbye(&mut self) {
        // The phone may already be gone, and there is nothing more to do for it if so.
        let _ = self.out.send(&disconnection()).await;
    }

    // ---- The move to Wi-Fi ----

    /// True between our "last write" and our "safe to close": no frame may be written in that window.
    fn writes_are_held(&self) -> bool {
        matches!(self.upgrade, Upgrade::Switching { safe_to_close_sent: false, .. })
    }

    /// Offers the phone a TCP port on the local network, if the transfer is big enough to be worth it, the
    /// phone said it can use Wi-Fi LAN, and this computer has an address to offer. Failing to offer is not an
    /// error: the transfer simply goes on over the first medium.
    async fn offer_upgrade(&mut self, total_bytes: u64) -> Result<(), SharingError> {
        let phone_can =
            self.wifi_lan || self.retry_mediums.as_ref().is_some_and(|mediums| mediums.contains(&WIFI_LAN_MEDIUM));
        let phone_joins = self.phone_joins_hotspots();
        if total_bytes < UPGRADE_THRESHOLD_BYTES
            || self.medium == Medium::WifiLan
            || !matches!(self.upgrade, Upgrade::Idle)
        {
            return Ok(());
        }
        // A phone that is not on our network but can join a hotspot (a phone on mobile data) is offered one of ours,
        // as Google's app does.
        if !phone_can {
            if phone_joins && self.options.hotspot_host.is_some() {
                return self.offer_hotspot().await;
            }
            return Ok(());
        }
        // Our network was offered already in this conversation: the phone could not use it.
        if !self.paths.claim_lan() {
            if !self.paths.hotspot_offered() {
                return self.fall_back_to_hotspot("our network was offered already").await;
            }
            return Ok(());
        }
        let addresses = match &self.options.upgrade_addresses {
            Some(addresses) => addresses.clone(),
            None => upgrade::offer_candidates(),
        };
        if addresses.is_empty() {
            return self.fall_back_to_hotspot("no network address to offer for a Wi-Fi upgrade").await;
        }
        let (port, addresses, ports) = match Ports::open(&addresses).await {
            Ok(opened) => opened,
            Err(error) => {
                self.note(format!("cannot open a port for a Wi-Fi upgrade: {error}"));
                return Ok(());
            }
        };
        // The offer leaves `supports_disabling_encryption` unset: the conversation stays encrypted on the new
        // channel whatever the phone can do.
        self.out.send(&upgrade::path_available(&addresses, port)).await?;
        self.note(format!("offered a Wi-Fi upgrade on {addresses:?} port {port}"));
        self.upgrade = Upgrade::Offered {
            ports,
            deadline: Instant::now() + UPGRADE_OFFER_TIME,
            addresses,
            visitors: JoinSet::new(),
        };
        Ok(())
    }

    /// Whether the phone says it can join a hotspot of this computer's.
    fn phone_joins_hotspots(&self) -> bool {
        self.wifi_hotspot || self.retry_mediums.as_ref().is_some_and(|mediums| mediums.contains(&WIFI_HOTSPOT_MEDIUM))
    }

    /// After our network was offered and the phone could not use it (it is not on that network, or the network keeps
    /// devices apart), our hotspot is offered instead when the phone can join one, as Google's app does; else the
    /// transfer stays on the first medium.
    async fn fall_back_to_hotspot(&mut self, why: &str) -> Result<(), SharingError> {
        if !self.paths.hotspot_offered()
            && self.options.hotspot_host.is_some()
            && self.phone_joins_hotspots()
            && self.medium != Medium::WifiLan
        {
            self.note(format!("{why}; offering our hotspot instead"));
            return self.offer_hotspot().await;
        }
        let medium = if self.medium == Medium::Ble { "Bluetooth LE" } else { "Bluetooth" };
        self.note(format!("{why}; staying on {medium}"));
        Ok(())
    }

    /// Starts a hotspot of this computer's and offers it to the phone, with a port on it, once per conversation.
    /// Failing to is not an error: the transfer goes on over the first medium.
    async fn offer_hotspot(&mut self) -> Result<(), SharingError> {
        if !self.paths.claim_hotspot() {
            return Ok(());
        }
        let Some(host) = self.options.hotspot_host.clone() else { return Ok(()) };
        let started = Instant::now();
        let hosted = match start_hotspot(host).await {
            Ok(hosted) => hosted,
            Err(reason) => {
                self.note(format!("could not host a hotspot for the phone ({reason}); staying on Bluetooth"));
                return Ok(());
            }
        };
        let listener =
            match offer_hosted(&mut self.out, &hosted.ssid, &hosted.password, hosted.address, started).await? {
                Ok((listener, line)) => {
                    self.note(line);
                    listener
                }
                Err(why) => {
                    self.note(why);
                    return Ok(());
                }
            };
        self.upgrade = Upgrade::Offered {
            ports: Ports::serve(vec![listener]),
            deadline: Instant::now() + UPGRADE_OFFER_TIME,
            addresses: vec![hosted.address],
            visitors: JoinSet::new(),
        };
        self.hosted = Some(hosted);
        Ok(())
    }

    /// Gives up an offer the phone did not take up in time (a network that keeps devices apart, say), and offers our
    /// hotspot instead if that was not it.
    async fn expire_upgrade_offer(&mut self) -> Result<(), SharingError> {
        if matches!(&self.upgrade, Upgrade::Offered { deadline, .. } if Instant::now() > *deadline) {
            self.upgrade = Upgrade::Idle;
            // A hotspot nobody joined is stopped.
            self.hosted = None;
            return self.fall_back_to_hotspot("the phone did not connect for the Wi-Fi upgrade").await;
        }
        Ok(())
    }

    /// Something connected to the offered port. Only the offered addresses are listened on, and a connection is still
    /// checked to have arrived on one of them; each reads its introduction in a task of its own, so that a visitor that
    /// says nothing holds nothing up.
    fn on_upgrade_connection(&mut self, accepted: io::Result<(TcpStream, SocketAddr)>) {
        let stream = match accepted {
            Ok((stream, _)) => {
                // Frames are written whole (see receiver.rs): no waiting for the phone's delayed acknowledgement.
                let _ = stream.set_nodelay(true);
                stream
            }
            Err(error) => {
                self.note(format!("the Wi-Fi upgrade failed to accept: {error}"));
                return;
            }
        };
        let Upgrade::Offered { addresses, visitors, .. } = &mut self.upgrade else { return };
        let offered =
            matches!(stream.local_addr().map(|local| local.ip()), Ok(IpAddr::V4(ip)) if addresses.contains(&ip));
        if !offered {
            self.note("a connection to the Wi-Fi upgrade port on an address that was not offered; ignored");
        } else if visitors.len() >= MAX_UPGRADE_VISITORS {
            self.note("too many connections to the Wi-Fi upgrade port at once; one was turned away");
        } else {
            visitors.spawn(introduce(stream));
        }
    }

    /// A connection to the offered port introduced itself, or failed to. The phone we are talking to takes the
    /// conversation over: its introduction is answered and the old channel starts winding down. Anyone else is
    /// dropped, and the offer stands for the phone.
    async fn on_upgrade_visitor(&mut self, visitor: Result<Visitor, JoinError>) -> Result<(), SharingError> {
        let Ok(Visitor { mut stream, endpoint_id }) = visitor else { return Ok(()) };
        match endpoint_id {
            Some(id) if id == self.sender.id => {}
            Some(_) => {
                self.note("a connection to the Wi-Fi upgrade port is not from this phone; ignored");
                return Ok(());
            }
            None => {
                self.note("a connection to the Wi-Fi upgrade port did not introduce itself; ignored");
                return Ok(());
            }
        }
        let ack = upgrade::introduction_ack().encode_to_vec();
        if write_frame(&mut stream, &ack).await.is_err() || stream.flush().await.is_err() {
            self.note("the Wi-Fi upgrade connection broke while being introduced; ignored");
            return Ok(());
        }

        let local = stream.local_addr().ok().map(|address| address.ip());
        let (read_half, write_half) = split(stream);
        // Our last word on the old channel. From now on writes belong to the new one, but only after
        // "safe to close" has gone out. Replacing the offer closes the port and drops the other visitors.
        self.out.send(&upgrade::last_write()).await?;
        self.upgrade = Upgrade::Switching { new_reader: Some(read_half), safe_to_close_sent: false, local };
        self.pending_writer = Some(Box::new(write_half));
        self.note("the phone connected over Wi-Fi; moving the conversation");
        Ok(())
    }

    async fn on_upgrade_event(&mut self, event: UpgradeEvent) -> Result<(), SharingError> {
        match event {
            UpgradeEvent::UpgradeFailure => {
                if matches!(self.upgrade, Upgrade::Offered { .. }) {
                    self.upgrade = Upgrade::Idle;
                    // A hotspot of ours the phone did not join is stopped.
                    self.hosted = None;
                    self.fall_back_to_hotspot("the phone could not use the Wi-Fi upgrade").await?;
                }
            }
            // The phone will not write on the old channel any more: say that we will not read it either, and
            // start writing on the new one.
            UpgradeEvent::LastWriteToPriorChannel => {
                if matches!(self.upgrade, Upgrade::Switching { safe_to_close_sent: false, .. }) {
                    self.out.send(&upgrade::safe_to_close()).await?;
                    if let Some(new_writer) = self.pending_writer.take() {
                        self.old_writer = Some(std::mem::replace(&mut self.out.writer, new_writer));
                    }
                    if let Upgrade::Switching { safe_to_close_sent, .. } = &mut self.upgrade {
                        *safe_to_close_sent = true;
                    }
                }
            }
            // The old channel is finished on both sides: close it, and read the new one from here on.
            UpgradeEvent::SafeToClosePriorChannel => {
                let state = std::mem::replace(&mut self.upgrade, Upgrade::Idle);
                match state {
                    Upgrade::Switching { new_reader: Some(new_reader), safe_to_close_sent: true, local } => {
                        self.finish_switch(new_reader, local).await;
                    }
                    other => {
                        self.upgrade = other;
                        return Err(protocol("the phone closed the old channel before the upgrade was ready"));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The old channel is done and closed, and reading continues on the new one.
    async fn finish_switch(&mut self, new_reader: ReadHalf<TcpStream>, local: Option<IpAddr>) {
        if let Some(old) = self.old_writer.take() {
            close_old_channel(old).await;
        }
        self.generation += 1;
        // Replacing the reader drops the old one, which stops it.
        self.reader = spawn_reader(new_reader, self.generation, self.frames.clone(), self.frame_limit.clone());
        self.upgrade = Upgrade::Done;
        self.medium = Medium::WifiLan;
        self.local = local;
        self.note("the conversation now runs over Wi-Fi");
        if let Some(receiving) = &self.receiving {
            receiving.transfer.report_medium(self.medium, self.link()).await;
        }
    }

    /// The kind of adapter that carries the conversation, when it runs over the local network and that is known.
    fn link(&self) -> Option<Link> {
        if self.medium == Medium::WifiLan {
            self.local.and_then(netlink::link_of)
        } else {
            None
        }
    }

    // ---- The payload layer ----

    async fn on_payload(&mut self, frame: nc::PayloadTransferFrame) -> Result<(), SharingError> {
        use ptf::payload_header::PayloadType;
        match frame.packet_type.and_then(|kind| ptf::PacketType::try_from(kind).ok()) {
            Some(ptf::PacketType::Control) => {
                if let Some(control) = frame.control_message {
                    self.on_control(control).await;
                }
                return Ok(());
            }
            Some(ptf::PacketType::Data) => {}
            // Acknowledgements and anything else carry nothing we need.
            _ => return Ok(()),
        }
        let (Some(header), Some(chunk)) = (frame.payload_header, frame.payload_chunk) else {
            return Err(protocol("a data packet without a header or a chunk"));
        };
        let id = header.id.ok_or_else(|| protocol("a payload without an id"))?;
        let last = chunk.flags.unwrap_or(0) & LAST_CHUNK != 0;
        let body = chunk.body.unwrap_or_default();
        let offset = chunk.offset.unwrap_or(0);

        match header.r#type.and_then(|kind| PayloadType::try_from(kind).ok()) {
            Some(PayloadType::Bytes) => self.on_bytes(id, header.total_size.unwrap_or(0), offset, last, body).await,
            Some(PayloadType::File) => self.on_file(id, &header, offset, last, body).await,
            _ => Ok(()),
        }
    }

    async fn on_control(&mut self, control: ptf::ControlMessage) {
        use ptf::control_message::EventType;
        // The phone gave up on a payload: nothing useful can come of the transfer.
        if matches!(
            control.event.and_then(|event| EventType::try_from(event).ok()),
            Some(EventType::PayloadCanceled | EventType::PayloadError)
        ) {
            if let Some(receiving) = &self.receiving {
                receiving.transfer.fail("the phone cancelled the transfer").await;
            }
        }
    }

    async fn on_bytes(
        &mut self,
        id: i64,
        total: i64,
        offset: i64,
        last: bool,
        body: Bytes,
    ) -> Result<(), SharingError> {
        // Once the files are coming, only the announced texts may be big, and each only as big as announced;
        // anything else is a short sharing frame.
        let text = self.receiving.as_ref().and_then(|receiving| receiving.texts.get(&id));
        let limit = match (text, &self.receiving) {
            (Some((_, size)), _) => i64::try_from(*size).unwrap_or(i64::MAX),
            (None, Some(_)) => MAX_LATE_SHARING_FRAME,
            (None, None) => MAX_PAYLOAD_BYTES,
        };
        if text.is_some() {
            self.last_data = Instant::now();
        }
        let Some(complete) = self.assembler.push(id, total, limit, offset, last, body)? else { return Ok(()) };
        // A bytes payload the user accepted as a text is the text, not a sharing frame.
        if let Some(receiving) = &mut self.receiving {
            if let Some((text_id, _)) = receiving.texts.remove(&id) {
                receiving.transfer.text_received(&text_id, complete.to_vec()).await?;
                receiving.unfinished = receiving.unfinished.saturating_sub(1);
                if receiving.unfinished == 0 {
                    self.all_in();
                }
                return Ok(());
            }
        }
        if complete.is_empty() {
            return Ok(());
        }
        let frame = ns::Frame::decode(complete).map_err(|_| protocol("a sharing frame that does not parse"))?;
        self.on_sharing(frame).await
    }

    async fn on_file(
        &mut self,
        id: i64,
        header: &ptf::PayloadHeader,
        offset: i64,
        last: bool,
        body: Bytes,
    ) -> Result<(), SharingError> {
        // Only files the user accepted are written; a payload nobody announced is ignored.
        let Some(receiving) = &mut self.receiving else { return Ok(()) };
        let Some(file) = receiving.files.get_mut(&id) else { return Ok(()) };
        if offset < 0 || offset as u64 != file.written {
            return Err(protocol("a file chunk out of order"));
        }
        self.last_data = Instant::now();
        // The header may come with every chunk; the first chunk that says something counts.
        if file.folder.is_none() && !file.folder_announced {
            let folder: String =
                header.parent_folder.as_deref().unwrap_or_default().chars().take(MAX_HEADER_FOLDER_CHARS).collect();
            file.folder = (!folder.is_empty()).then_some(folder);
        }
        if file.modified.is_none() {
            file.modified = header.last_modified_timestamp_millis.and_then(time_of_millis);
        }
        if file.sink.is_none() {
            file.sink = Some(receiving.transfer.file_sink(&file.file_id).await?);
        }
        if let Some(sink) = file.sink.as_mut() {
            if !body.is_empty() {
                let length = body.len() as u64;
                sink.write_owned(body).await?;
                file.written += length;
            }
        }
        if last {
            if file.written != file.expected {
                return Err(protocol("a file that ends before its announced size"));
            }
            if let Some(mut sink) = file.sink.take() {
                if let Some(folder) = &file.folder {
                    sink.set_folder(folder);
                }
                if let Some(modified) = file.modified {
                    sink.set_modified(modified);
                    receiving.dated += 1;
                }
                sink.finish().await?;
            }
            receiving.unfinished = receiving.unfinished.saturating_sub(1);
            // The last file is in. The phone does not end the conversation itself: it waits for us to
            // disconnect, and gives up after a minute (seen in its log) while showing a finished transfer.
            if receiving.unfinished == 0 {
                self.all_in();
            }
        }
        Ok(())
    }

    /// Everything accepted has arrived: the conversation can end. Whether the phone dated its files is worth a
    /// line, since the dates the stored files carry depend on it.
    fn all_in(&mut self) {
        self.finished = true;
        let Some(receiving) = &self.receiving else { return };
        let (dated, files) = (receiving.dated, receiving.files.len());
        if files > 0 {
            self.note(format!("the phone sent modification dates for {dated} of {files} files"));
        }
    }

    // ---- The sharing layer ----

    async fn on_sharing(&mut self, frame: ns::Frame) -> Result<(), SharingError> {
        use ns::v1_frame::FrameType;
        let Some(v1) = frame.v1 else { return Ok(()) };
        match v1.r#type.and_then(|kind| FrameType::try_from(kind).ok()) {
            Some(FrameType::PairedKeyEncryption) => self.out.send_sharing(&paired_key_result()).await,
            Some(FrameType::PairedKeyResult) => Ok(()),
            Some(FrameType::Introduction) => match v1.introduction {
                Some(introduction) => self.on_introduction(introduction).await,
                None => Err(protocol("an introduction frame without its content")),
            },
            Some(FrameType::Cancel) => {
                if let Some(receiving) = &self.receiving {
                    receiving.transfer.cancel().await;
                }
                // While the user decides: the offer is withdrawn (it ends as cancelled, its slot is freed and the
                // application told), and the conversation, with nothing left to do, ends shortly after, as after a
                // refusal.
                if let Some(offer) = self.offering.take() {
                    if let Some(withdraw) = self.withdraw.take() {
                        let _ = withdraw.send(());
                    }
                    // The offer task ends at once now. Should the user's answer have made a transfer all the same
                    // (it came first), that transfer is cancelled, so that it does not wait for files that never come.
                    if let Ok(Ok(transfer)) = offer.await {
                        transfer.cancel().await;
                    }
                    self.closing_at = Some(Instant::now() + REFUSAL_LINGER);
                }
                self.note("the phone cancelled");
                Ok(())
            }
            other => {
                self.note(format!("ignored sharing frame: {other:?}"));
                Ok(())
            }
        }
    }

    async fn on_introduction(&mut self, introduction: ns::IntroductionFrame) -> Result<(), SharingError> {
        if self.offering.is_some() || self.receiving.is_some() {
            return Err(protocol("a second introduction"));
        }
        self.introduction_due = None;
        let mut specs = Vec::new();
        self.announced.clear();
        for file in &introduction.file_metadata {
            let payload_id = file.payload_id.ok_or_else(|| protocol("a file without a payload id"))?;
            let size = u64::try_from(file.size.unwrap_or(-1)).map_err(|_| protocol("a file with a negative size"))?;
            let file_id = payload_id.to_string();
            let folder = file.parent_folder.clone().filter(|folder| !folder.is_empty());
            let announced = AnnouncedFile { file_id: file_id.clone(), size, folder_announced: folder.is_some() };
            if self.announced.insert(payload_id, announced).is_some() {
                return Err(protocol("two files with the same payload id"));
            }
            specs.push(FileSpec {
                id: file_id,
                name: file.name.clone().unwrap_or_default(),
                size,
                mime: file.mime_type.clone().unwrap_or_else(|| "application/octet-stream".to_string()),
                sha256: None,
                folder,
            });
        }
        let mut texts = Vec::new();
        self.announced_texts.clear();
        for text in &introduction.text_metadata {
            let payload_id = text.payload_id.ok_or_else(|| protocol("a text without a payload id"))?;
            let size = u64::try_from(text.size.unwrap_or(-1)).map_err(|_| protocol("a text with a negative size"))?;
            let text_id = payload_id.to_string();
            if self.announced_texts.insert(payload_id, (text_id.clone(), size)).is_some()
                || self.announced.contains_key(&payload_id)
            {
                return Err(protocol("two attachments with the same payload id"));
            }
            texts.push(TextSpec {
                id: text_id,
                kind: text_kind(text.r#type),
                title: text.text_title.clone().unwrap_or_default(),
                size,
                sensitive: text.is_sensitive_text.unwrap_or(false),
            });
        }
        let kinds = format!(
            "{} file(s), {} text(s), {} other",
            introduction.file_metadata.len(),
            introduction.text_metadata.len(),
            introduction.wifi_credentials_metadata.len() + introduction.app_metadata.len()
        );
        self.note(format!("introduction: {kinds}"));

        if specs.is_empty() && texts.is_empty() {
            // Wi-Fi credentials and apps are not handled.
            return self.refuse(ns::connection_response_frame::Status::UnsupportedAttachmentType).await;
        }

        // The user may take a while; the offer waits in its own task so that keep-alives go on.
        let coordinator = Arc::clone(&self.coordinator);
        let sender = self.sender.clone();
        let code = Some(self.code.clone());
        let (withdraw, withdrawn) = oneshot::channel();
        self.withdraw = Some(withdraw);
        self.offering =
            Some(tokio::spawn(
                async move { coordinator.offer_withdrawable(sender, specs, texts, code, withdrawn).await },
            ));
        Ok(())
    }

    async fn on_decision(
        &mut self,
        decision: Result<Result<Arc<Transfer>, TransferError>, tokio::task::JoinError>,
    ) -> Result<(), SharingError> {
        use ns::connection_response_frame::Status;
        match decision {
            Ok(Ok(transfer)) => {
                let files: HashMap<i64, IncomingFile> = self
                    .announced
                    .drain()
                    .map(|(payload_id, AnnouncedFile { file_id, size, folder_announced })| {
                        let file = IncomingFile {
                            file_id,
                            expected: size,
                            written: 0,
                            sink: None,
                            folder_announced,
                            folder: None,
                            modified: None,
                        };
                        (payload_id, file)
                    })
                    .collect();
                let texts = std::mem::take(&mut self.announced_texts);
                let unfinished = files.len() + texts.len();
                let total_bytes: u64 = files.values().map(|file| file.expected).sum();
                transfer.report_medium(self.medium, self.link()).await;
                self.receiving = Some(Receiving { transfer, files, texts, unfinished, total_bytes, dated: 0 });
                self.last_data = Instant::now();
                self.frame_limit.files();
                self.out.send_sharing(&response(Status::Accept)).await?;
                // A big transfer is better off on Wi-Fi than on Bluetooth.
                self.offer_upgrade(total_bytes).await
            }
            Ok(Err(error)) => {
                let status = match error {
                    TransferError::TooLarge(_) | TransferError::NotEnoughSpace => Status::NotEnoughSpace,
                    _ => Status::Reject,
                };
                self.note(format!("not accepted: {error}"));
                self.refuse(status).await
            }
            Err(_) => self.refuse(Status::Reject).await,
        }
    }

    /// Answers the introduction with a refusal and ends the conversation shortly after: the phone gets the
    /// answer, and the connection cannot be used to offer again.
    async fn refuse(&mut self, status: ns::connection_response_frame::Status) -> Result<(), SharingError> {
        self.announced.clear();
        self.announced_texts.clear();
        self.assembler.clear();
        self.closing_at = Some(Instant::now() + REFUSAL_LINGER);
        self.out.send_sharing(&response(status)).await
    }

    /// Cleans up when the conversation is over: a transfer that did not finish must not stay open.
    /// Whether the conversation broke because the user cancelled the transfer on this computer: the next piece of a
    /// file then finds the transfer closed. That is no failure.
    fn cancelled_here(&self, result: &Result<(), SharingError>) -> bool {
        matches!(result, Err(SharingError::Transfer(TransferError::Conflict)))
            && self.receiving.as_ref().is_some_and(|receiving| !receiving.transfer.is_open())
    }

    /// Tells the phone that the transfer was cancelled here, so that it stops sending and says so, then hangs up.
    async fn tell_cancelled(&mut self) {
        self.note("the transfer was cancelled on this computer; telling the phone");
        if self.writes_are_held() {
            return;
        }
        let cancel = sharing_frame(ns::v1_frame::FrameType::Cancel, |_| {});
        let _ = self.out.send_sharing(&cancel).await;
        self.say_goodbye().await;
    }

    async fn abandon(&mut self, result: &Result<(), SharingError>) {
        if let Some(offer) = self.offering.take() {
            offer.abort();
        }
        if let Some(receiving) = self.receiving.take() {
            if receiving.unfinished > 0 {
                // A failure of ours (the disk, a broken frame) is told to the phone, which then says that the files
                // did not arrive and that the sender was told, as it does when it fails itself; when the connection
                // is what failed, there is nobody to tell.
                if matches!(result, Err(SharingError::Transfer(_) | SharingError::Protocol(_)))
                    && !self.writes_are_held()
                {
                    let cancel = sharing_frame(ns::v1_frame::FrameType::Cancel, |_| {});
                    let _ = self.out.send_sharing(&cancel).await;
                }
                let reason = match result {
                    Ok(()) => "the phone disconnected before the end".to_string(),
                    Err(error) => error.to_string(),
                };
                receiving.transfer.fail(reason).await;
            }
        }
    }
}

/// The time `millis` milliseconds after the Unix epoch, as a payload header gives it. Zero or less means the
/// sender did not know, and a time too far ahead to be represented is no time either.
fn time_of_millis(millis: i64) -> Option<SystemTime> {
    let millis = u64::try_from(millis).ok().filter(|millis| *millis > 0)?;
    UNIX_EPOCH.checked_add(Duration::from_millis(millis))
}

/// What kind of text the sender says it is; a kind we do not know is plain text.
fn text_kind(kind: Option<i32>) -> TextKind {
    use ns::text_metadata::Type;
    match kind.and_then(|kind| Type::try_from(kind).ok()) {
        Some(Type::Url) => TextKind::Url,
        Some(Type::Address) => TextKind::Address,
        Some(Type::PhoneNumber) => TextKind::Phone,
        _ => TextKind::Text,
    }
}

#[derive(PartialEq, Eq)]
enum Next {
    Continue,
    Stop,
}

/// Waits for a connection to the port we offered, or for one that connected to have introduced itself; it only
/// runs while an offer stands.
async fn upgrade_arrival(upgrade: &mut Upgrade) -> Arrival {
    match upgrade {
        Upgrade::Offered { ports, visitors, .. } => tokio::select! {
            Some(accepted) = ports.arrivals.recv() => Arrival::Connected(accepted),
            Some(visitor) = visitors.join_next() => Arrival::Introduced(visitor),
        },
        // The caller only polls this while there is an offer.
        _ => std::future::pending().await,
    }
}

/// Reads the introduction of a connection to the offered port, the one frame on it that is not encrypted.
pub(super) async fn introduce(mut stream: TcpStream) -> Visitor {
    let read = timeout(UPGRADE_INTRODUCTION_TIMEOUT, read_frame(&mut stream, MAX_UPGRADE_INTRODUCTION_BYTES)).await;
    // Whether the phone could do without encryption does not matter: we never agree to it.
    let endpoint_id = match read {
        Ok(Ok(bytes)) => nc::OfflineFrame::decode(bytes.as_slice())
            .ok()
            .and_then(|frame| upgrade::read_introduction(&frame))
            .map(|(endpoint_id, _)| endpoint_id),
        _ => None,
    };
    Visitor { stream, endpoint_id }
}

/// Waits for the offer task, which only exists while the user is being asked.
async fn wait_for(
    offering: &mut Option<JoinHandle<Result<Arc<Transfer>, TransferError>>>,
) -> Result<Result<Arc<Transfer>, TransferError>, tokio::task::JoinError> {
    match offering {
        Some(handle) => handle.await,
        // The caller only polls this while there is an offer.
        None => std::future::pending().await,
    }
}

/// A simulated phone, shared by the tests of this module and of the layers above it.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use super::*;

    /// The phone's side of the encrypted channel.
    pub struct Phone<S> {
        pub stream: S,
        pub channel: SecureChannel,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> Phone<S> {
        /// The frame encrypted, ready to be written on whichever channel is in use.
        pub fn seal(&mut self, frame: &nc::OfflineFrame) -> Vec<u8> {
            self.channel.encrypt(&frame.encode_to_vec()).unwrap()
        }

        pub async fn send(&mut self, frame: &nc::OfflineFrame) {
            let sealed = self.seal(frame);
            write_frame(&mut self.stream, &sealed).await.unwrap();
        }

        /// Reads offline frames until one satisfies `wanted`, and returns it.
        pub async fn read_until(&mut self, wanted: impl Fn(&nc::OfflineFrame) -> bool) -> nc::OfflineFrame {
            loop {
                let frame = self.read_offline().await;
                if wanted(&frame) {
                    return frame;
                }
            }
        }

        pub async fn send_sharing(&mut self, frame: &ns::Frame) {
            let body = frame.encode_to_vec();
            let size = body.len() as i64;
            let kind = ptf::payload_header::PayloadType::Bytes;
            self.send(&payload_frame(7, kind, size, 0, 0, body)).await;
            self.send(&payload_frame(7, kind, size, size, LAST_CHUNK, Vec::new())).await;
        }

        pub async fn send_file(&mut self, id: i64, data: &[u8], chunk: usize) {
            let kind = ptf::payload_header::PayloadType::File;
            let size = data.len() as i64;
            let mut offset = 0;
            for piece in data.chunks(chunk) {
                self.send(&payload_frame(id, kind, size, offset, 0, piece.to_vec())).await;
                offset += piece.len() as i64;
            }
            self.send(&payload_frame(id, kind, size, offset, LAST_CHUNK, Vec::new())).await;
        }

        pub async fn read_offline(&mut self) -> nc::OfflineFrame {
            let sealed = read_frame(&mut self.stream, MAX_FRAME_BYTES).await.unwrap();
            nc::OfflineFrame::decode(self.channel.decrypt(&sealed).unwrap().as_slice()).unwrap()
        }

        /// The next sharing frame the computer sends; keep-alives and the empty closing chunks are skipped.
        pub async fn read_sharing(&mut self) -> ns::Frame {
            loop {
                let frame = self.read_offline().await;
                let Some(transfer) = frame.v1.and_then(|v1| v1.payload_transfer) else { continue };
                let body = transfer.payload_chunk.and_then(|chunk| chunk.body).unwrap_or_default();
                if !body.is_empty() {
                    return ns::Frame::decode(body).unwrap();
                }
            }
        }

        pub async fn disconnect(&mut self) {
            let sealed = self.seal(&offline(nc::v1_frame::FrameType::Disconnection, |v1| {
                v1.disconnection = Some(nc::DisconnectionFrame::default());
            }));
            // The computer hangs up first when the last file is in, so this may find the line closed.
            let _ = write_frame(&mut self.stream, &sealed).await;
        }

        /// Reads until the computer's goodbye arrives.
        pub async fn read_goodbye(&mut self) {
            self.read_until(|frame| {
                frame.v1.as_ref().and_then(|v1| v1.r#type) == Some(nc::v1_frame::FrameType::Disconnection as i32)
            })
            .await;
        }
        /// Plays a phone that has finished the handshake and sends `files`, each a payload id, a name and
        /// the content. Returns whether the computer accepted; if it did not, nothing is sent.
        pub async fn send_files(&mut self, files: &[(i64, &str, &[u8])]) -> bool {
            self.send_sharing(&paired_key_encryption().unwrap()).await;
            assert_eq!(kind_of(&self.read_sharing().await), ns::v1_frame::FrameType::PairedKeyEncryption);
            assert_eq!(kind_of(&self.read_sharing().await), ns::v1_frame::FrameType::PairedKeyResult);
            self.send_sharing(&paired_key_result()).await;

            let announced: Vec<(i64, &str, i64)> =
                files.iter().map(|(id, name, content)| (*id, *name, content.len() as i64)).collect();
            self.send_sharing(&introduction(&announced)).await;
            let answer = self.read_sharing().await;
            if status_of(&answer) != ns::connection_response_frame::Status::Accept {
                return false;
            }
            for (id, _, content) in files {
                self.send_file(*id, content, 30_000).await;
            }
            // The computer hangs up when the last file is in; the phone waits for that.
            self.read_goodbye().await;
            true
        }
    }

    pub fn kind_of(frame: &ns::Frame) -> ns::v1_frame::FrameType {
        ns::v1_frame::FrameType::try_from(frame.v1.as_ref().unwrap().r#type.unwrap()).unwrap()
    }

    pub fn status_of(frame: &ns::Frame) -> ns::connection_response_frame::Status {
        let status = frame.v1.as_ref().unwrap().connection_response.as_ref().unwrap().status.unwrap();
        ns::connection_response_frame::Status::try_from(status).unwrap()
    }

    pub fn introduction(files: &[(i64, &str, i64)]) -> ns::Frame {
        sharing_frame(ns::v1_frame::FrameType::Introduction, |v1| {
            v1.introduction = Some(ns::IntroductionFrame {
                file_metadata: files
                    .iter()
                    .map(|(id, name, size)| ns::FileMetadata {
                        name: Some((*name).to_string()),
                        payload_id: Some(*id),
                        size: Some(*size),
                        mime_type: Some("text/plain".to_string()),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tempfile::TempDir;
    use tokio::io::{duplex, DuplexStream};
    use tokio::net::TcpStream;

    use super::super::ukey2::{Client, Server};
    use super::testing::{introduction, kind_of, status_of, Phone};
    use super::*;
    use crate::inbox::Inbox;
    use crate::transfer::{Decision, Limits, Outcome, Timeouts, TransferEvent};

    struct Rig {
        phone: Phone<DuplexStream>,
        computer: JoinHandle<Result<(), SharingError>>,
        events: mpsc::Receiver<TransferEvent>,
        downloads: TempDir,
        log: Arc<Mutex<Vec<String>>>,
        pin: String,
        coordinator: Arc<Coordinator>,
        /// The id of each transfer offered to the user, as it is offered.
        offered: mpsc::UnboundedReceiver<String>,
    }

    /// A computer waiting for a phone, with the user answering every offer with `decision`.
    async fn rig(decision: Decision) -> Rig {
        rig_with(decision, false, Options::default()).await
    }

    async fn rig_with(decision: Decision, wifi_lan: bool, options: Options) -> Rig {
        rig_custom(Some(decision), wifi_lan, options, crate::inbox::available_space).await
    }

    /// The most general rig: `answer` none plays a user who never answers, and `free_space` says how much room the
    /// download folder has.
    async fn rig_custom(
        answer: Option<Decision>,
        wifi_lan: bool,
        options: Options,
        free_space: fn(&std::path::Path) -> Option<u64>,
    ) -> Rig {
        let (client, client_init) = Client::start().unwrap();
        let (server, server_init) = Server::accept(&client_init).unwrap();
        let (client_finish, phone_session) = client.finish(&server_init).unwrap();
        let computer_session = server.finish(&client_finish).unwrap();
        let pin = computer_session.pin();
        assert_eq!(pin, phone_session.pin());

        let (ours, theirs) = duplex(4 << 20);
        let downloads = TempDir::new().unwrap();
        let (coordinator, mut offers, events) = Coordinator::with_free_space(
            Inbox::new(downloads.path().to_path_buf()),
            Limits::default(),
            Timeouts::default(),
            free_space,
        );
        let (offered_id, offered) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            // Offers that are never answered are kept, so that they stay open.
            let mut unanswered = Vec::new();
            while let Some(request) = offers.recv().await {
                let _ = offered_id.send(request.offer.transfer_id.clone());
                match answer {
                    Some(decision) => {
                        let _ = request.respond.send(decision);
                    }
                    None => unanswered.push(request),
                }
            }
        });

        let log = Arc::new(Mutex::new(Vec::new()));
        let lines = Arc::clone(&log);
        let computer = tokio::spawn(receive(
            ours,
            computer_session.channel,
            Peer {
                endpoint_id: "AbCd".to_string(),
                name: "Test phone".to_string(),
                kind: Kind::Phone,
                wifi_lan,
                wifi_hotspot: false,
                address: None,
            },
            pin.clone(),
            Arc::clone(&coordinator),
            options,
            move |line| lines.lock().unwrap().push(line),
        ));
        Rig {
            phone: Phone { stream: theirs, channel: phone_session.channel },
            computer,
            events,
            downloads,
            log,
            pin,
            coordinator,
            offered,
        }
    }

    async fn done(events: &mut mpsc::Receiver<TransferEvent>) -> Outcome {
        loop {
            if let TransferEvent::Done { outcome, .. } = events.recv().await.unwrap() {
                return outcome;
            }
        }
    }

    /// Plays the paired-key exchange the way a phone does, and returns when both sides are done with it.
    async fn paired_keys(phone: &mut Phone<DuplexStream>) {
        phone.send_sharing(&paired_key_encryption().unwrap()).await;
        assert_eq!(kind_of(&phone.read_sharing().await), ns::v1_frame::FrameType::PairedKeyEncryption);
        assert_eq!(kind_of(&phone.read_sharing().await), ns::v1_frame::FrameType::PairedKeyResult);
        phone.send_sharing(&paired_key_result()).await;
    }

    #[tokio::test]
    async fn a_file_is_received_end_to_end_in_several_chunks() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;

        let content: Vec<u8> = (0..100_000u32).map(|n| (n % 251) as u8).collect();
        rig.phone.send_sharing(&introduction(&[(42, "photo.bin", content.len() as i64)])).await;
        let answer = rig.phone.read_sharing().await;
        assert_eq!(kind_of(&answer), ns::v1_frame::FrameType::Response);
        assert_eq!(status_of(&answer), ns::connection_response_frame::Status::Accept);

        rig.phone.send_file(42, &content, 30_000).await;
        // The phone waits for the computer to hang up and gives up after a minute if it does not.
        rig.phone.read_goodbye().await;

        let Outcome::Completed { saved } = done(&mut rig.events).await else { panic!("not completed") };
        assert_eq!(saved.len(), 1);
        assert_eq!(std::fs::read(&saved[0].path).unwrap(), content);
        assert!(rig.computer.await.unwrap().is_ok());
        assert!(rig.log.lock().unwrap().iter().any(|line| line.contains("introduction: 1 file(s)")));
        assert_eq!(rig.pin.len(), 4);
    }

    /// A file sent in one chunk and the closing one, with a header that names `folder` and gives `modified`.
    async fn send_file_with_header(
        phone: &mut Phone<DuplexStream>,
        id: i64,
        data: &[u8],
        folder: Option<&str>,
        modified: Option<i64>,
    ) {
        for (offset, flags, body) in [(0, 0, data.to_vec()), (data.len() as i64, LAST_CHUNK, Vec::new())] {
            let mut frame =
                payload_frame(id, ptf::payload_header::PayloadType::File, data.len() as i64, offset, flags, body);
            let header = frame
                .v1
                .as_mut()
                .and_then(|v1| v1.payload_transfer.as_mut())
                .and_then(|t| t.payload_header.as_mut())
                .unwrap();
            header.parent_folder = folder.map(str::to_string);
            header.last_modified_timestamp_millis = modified;
            phone.send(&frame).await;
        }
    }

    #[tokio::test]
    async fn the_folder_and_the_date_of_the_payload_header_are_kept_and_the_introduction_names_the_folder_first() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        let mut announced = introduction(&[(1, "a.jpg", 3), (2, "b.txt", 2)]);
        let metadata = &mut announced.v1.as_mut().unwrap().introduction.as_mut().unwrap().file_metadata;
        metadata[1].parent_folder = Some("Docs".to_string());
        rig.phone.send_sharing(&announced).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);

        send_file_with_header(&mut rig.phone, 1, b"abc", Some("../Camera"), Some(1_600_000_000_000)).await;
        send_file_with_header(&mut rig.phone, 2, b"de", Some("Other"), None).await;
        rig.phone.read_goodbye().await;

        let Outcome::Completed { mut saved } = done(&mut rig.events).await else { panic!("not completed") };
        saved.sort_by(|a, b| a.path.cmp(&b.path));
        let date = UNIX_EPOCH + Duration::from_millis(1_600_000_000_000);
        let downloads = rig.downloads.path();
        assert_eq!(
            saved[0],
            crate::transfer::SavedFile { path: downloads.join("Camera").join("a.jpg"), modified: Some(date) }
        );
        assert_eq!(saved[1], crate::transfer::SavedFile { path: downloads.join("Docs").join("b.txt"), modified: None });
        assert_eq!(std::fs::metadata(&saved[0].path).unwrap().modified().unwrap(), date);
        let log = rig.log.lock().unwrap().join("\n");
        assert!(log.contains("the phone sent modification dates for 1 of 2 files"), "{log}");
    }

    #[tokio::test]
    async fn the_medium_is_reported_when_the_accepted_transfer_starts() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "a.txt", 3)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        rig.phone.send_file(1, b"abc", 3).await;
        rig.phone.read_goodbye().await;
        let mut mediums = Vec::new();
        loop {
            match rig.events.recv().await.unwrap() {
                TransferEvent::Medium { medium, .. } => mediums.push(medium),
                TransferEvent::Done { .. } => break,
                _ => {}
            }
        }
        // The rig's connection stands for Bluetooth, the default.
        assert_eq!(mediums, vec![Medium::Bluetooth]);
    }

    #[test]
    fn a_date_of_zero_before_the_epoch_or_beyond_any_clock_is_no_date() {
        assert_eq!(time_of_millis(0), None);
        assert_eq!(time_of_millis(-5), None);
        assert_eq!(time_of_millis(1), Some(UNIX_EPOCH + Duration::from_millis(1)));
        assert!(time_of_millis(i64::MAX).is_none_or(|time| time > UNIX_EPOCH));
    }

    #[tokio::test]
    async fn several_files_are_kept_apart_by_their_payload_ids() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "a.txt", 3), (2, "b.txt", 4)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);

        // The chunks of the two files are interleaved.
        rig.phone.send_file(2, b"BBBB", 2).await;
        rig.phone.send_file(1, b"AAA", 2).await;
        rig.phone.disconnect().await;

        let Outcome::Completed { saved } = done(&mut rig.events).await else { panic!("not completed") };
        let mut contents: Vec<Vec<u8>> = saved.iter().map(|file| std::fs::read(&file.path).unwrap()).collect();
        contents.sort();
        assert_eq!(contents, vec![b"AAA".to_vec(), b"BBBB".to_vec()]);
    }

    #[tokio::test]
    async fn a_rejected_offer_is_answered_and_nothing_is_stored() {
        let mut rig = rig(Decision::Reject).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "a.txt", 3)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Reject);
        // A phone that sends anyway is ignored: nobody accepted the file.
        rig.phone.send_file(1, b"AAA", 3).await;
        rig.phone.disconnect().await;

        assert_eq!(done(&mut rig.events).await, Outcome::Rejected);
        assert!(rig.computer.await.unwrap().is_ok());
        let stored: Vec<_> = walk(rig.downloads.path());
        assert!(stored.is_empty(), "{stored:?}");
    }

    fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(walk(&path));
            } else {
                files.push(path);
            }
        }
        files
    }

    #[tokio::test]
    async fn an_introduction_with_neither_files_nor_texts_is_refused_as_unsupported() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        let wifi_only = sharing_frame(ns::v1_frame::FrameType::Introduction, |v1| {
            v1.introduction = Some(ns::IntroductionFrame {
                wifi_credentials_metadata: vec![ns::WifiCredentialsMetadata::default()],
                ..Default::default()
            });
        });
        rig.phone.send_sharing(&wifi_only).await;
        assert_eq!(
            status_of(&rig.phone.read_sharing().await),
            ns::connection_response_frame::Status::UnsupportedAttachmentType
        );
    }

    fn text_introduction(texts: &[(i64, &str, i64, ns::text_metadata::Type, bool)]) -> ns::Frame {
        sharing_frame(ns::v1_frame::FrameType::Introduction, |v1| {
            v1.introduction = Some(ns::IntroductionFrame {
                text_metadata: texts
                    .iter()
                    .map(|(payload_id, title, size, kind, sensitive)| ns::TextMetadata {
                        text_title: Some(title.to_string()),
                        r#type: Some(*kind as i32),
                        payload_id: Some(*payload_id),
                        size: Some(*size),
                        is_sensitive_text: Some(*sensitive),
                        ..Default::default()
                    })
                    .collect(),
                start_transfer: Some(true),
                ..Default::default()
            });
        })
    }

    /// A text goes out as a bytes payload: the body, then an empty chunk that ends it.
    async fn send_text_payload(phone: &mut Phone<DuplexStream>, id: i64, body: &[u8], announced: i64) {
        let kind = ptf::payload_header::PayloadType::Bytes;
        phone.send(&payload_frame(id, kind, announced, 0, 0, body.to_vec())).await;
        phone.send(&payload_frame(id, kind, announced, body.len() as i64, LAST_CHUNK, Vec::new())).await;
    }

    async fn next_text(events: &mut mpsc::Receiver<TransferEvent>) -> crate::transfer::ReceivedText {
        loop {
            match events.recv().await.unwrap() {
                TransferEvent::Text { text, .. } => return text,
                TransferEvent::Done { outcome, .. } => panic!("ended before a text: {outcome:?}"),
                TransferEvent::Progress { .. }
                | TransferEvent::AwaitingDestination { .. }
                | TransferEvent::Notice { .. }
                | TransferEvent::Medium { .. } => {}
            }
        }
    }

    #[tokio::test]
    async fn a_link_is_received_as_text_and_nothing_is_written_to_disk() {
        use ns::text_metadata::Type;
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&text_introduction(&[(7, "example.org", 19, Type::Url, false)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);

        send_text_payload(&mut rig.phone, 7, b"https://example.org", 19).await;
        rig.phone.read_goodbye().await;

        let received = next_text(&mut rig.events).await;
        assert_eq!(received.text, "https://example.org");
        assert_eq!(received.spec.kind, crate::transfer::TextKind::Url);
        assert_eq!(received.spec.title, "example.org");
        assert!(!received.spec.sensitive);
        assert_eq!(done(&mut rig.events).await, Outcome::Completed { saved: Vec::new() });
        assert!(rig.computer.await.unwrap().is_ok());
        assert!(walk(rig.downloads.path()).is_empty());
        assert!(rig.log.lock().unwrap().iter().any(|line| line.contains("introduction: 0 file(s), 1 text(s)")));
    }

    #[tokio::test]
    async fn a_secret_keeps_its_mark_and_several_texts_all_arrive() {
        use ns::text_metadata::Type;
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone
            .send_sharing(&text_introduction(&[
                (1, "password", 7, Type::Text, true),
                (2, "number", 4, Type::PhoneNumber, false),
            ]))
            .await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        send_text_payload(&mut rig.phone, 2, b"1234", 4).await;
        send_text_payload(&mut rig.phone, 1, b"hunter2", 7).await;
        rig.phone.read_goodbye().await;

        let first = next_text(&mut rig.events).await;
        let second = next_text(&mut rig.events).await;
        assert_eq!((first.text.as_str(), first.spec.kind), ("1234", crate::transfer::TextKind::Phone));
        assert_eq!((second.text.as_str(), second.spec.sensitive), ("hunter2", true));
        assert!(matches!(done(&mut rig.events).await, Outcome::Completed { .. }));
    }

    #[tokio::test]
    async fn a_text_shorter_than_announced_fails_the_transfer() {
        use ns::text_metadata::Type;
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&text_introduction(&[(7, "note", 10, Type::Text, false)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        send_text_payload(&mut rig.phone, 7, b"short", 10).await;
        assert!(matches!(done(&mut rig.events).await, Outcome::Failed(_)));
        let _ = rig.computer.await;
    }

    #[tokio::test]
    async fn a_rejected_text_is_never_delivered() {
        use ns::text_metadata::Type;
        let mut rig = rig(Decision::Reject).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&text_introduction(&[(7, "note", 5, Type::Text, false)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Reject);
        assert_eq!(done(&mut rig.events).await, Outcome::Rejected);
    }

    #[tokio::test]
    async fn a_phone_that_disconnects_midway_leaves_a_failed_transfer_and_no_file() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "big.bin", 1000)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        // Half the file, then the line goes dead.
        rig.phone.send(&payload_frame(1, ptf::payload_header::PayloadType::File, 1000, 0, 0, vec![1; 500])).await;
        drop(rig.phone);

        assert!(matches!(done(&mut rig.events).await, Outcome::Failed(_)));
        assert!(walk(rig.downloads.path()).is_empty());
        let _ = rig.computer.await;
    }

    #[tokio::test]
    async fn a_phone_that_cancels_a_payload_fails_the_transfer() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "x.bin", 10)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        rig.phone
            .send(&offline(nc::v1_frame::FrameType::PayloadTransfer, |v1| {
                v1.payload_transfer = Some(nc::PayloadTransferFrame {
                    packet_type: Some(ptf::PacketType::Control as i32),
                    payload_header: None,
                    payload_chunk: None,
                    control_message: Some(ptf::ControlMessage {
                        event: Some(ptf::control_message::EventType::PayloadCanceled as i32),
                        offset: Some(0),
                    }),
                });
            }))
            .await;
        rig.phone.disconnect().await;
        assert!(matches!(done(&mut rig.events).await, Outcome::Failed(_)));
    }

    #[tokio::test]
    async fn a_file_that_is_shorter_than_announced_is_an_error_and_is_not_stored() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "x.bin", 10)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        rig.phone.send_file(1, b"short", 5).await;

        let result = rig.computer.await.unwrap();
        assert!(matches!(result, Err(SharingError::Protocol(_))), "{result:?}");
        assert!(matches!(done(&mut rig.events).await, Outcome::Failed(_)));
        assert!(walk(rig.downloads.path()).is_empty());
    }

    #[tokio::test]
    async fn chunks_out_of_order_are_a_protocol_error() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "x.bin", 10)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        rig.phone.send(&payload_frame(1, ptf::payload_header::PayloadType::File, 10, 5, 0, vec![0; 5])).await;
        assert!(matches!(rig.computer.await.unwrap(), Err(SharingError::Protocol(_))));
    }

    #[tokio::test]
    async fn an_enormous_bytes_payload_is_refused_before_it_is_assembled() {
        let mut rig = rig(Decision::Accept).await;
        let kind = ptf::payload_header::PayloadType::Bytes;
        rig.phone.send(&payload_frame(9, kind, i64::MAX, 0, 0, vec![0; 10])).await;
        assert!(matches!(rig.computer.await.unwrap(), Err(SharingError::Protocol(_))));
    }

    #[tokio::test]
    async fn bytes_that_do_not_decrypt_end_the_conversation_with_an_error() {
        let mut rig = rig(Decision::Accept).await;
        write_frame(&mut rig.phone.stream, &[0xaa; 64]).await.unwrap();
        assert!(matches!(rig.computer.await.unwrap(), Err(SharingError::Secure(_))));
    }

    #[tokio::test]
    async fn a_frame_that_is_not_an_offline_frame_is_a_protocol_error() {
        let mut rig = rig(Decision::Accept).await;
        let sealed = rig.phone.channel.encrypt(&[0xff, 0xff, 0xff]).unwrap();
        write_frame(&mut rig.phone.stream, &sealed).await.unwrap();
        assert!(matches!(rig.computer.await.unwrap(), Err(SharingError::Protocol(_))));
    }

    /// Plays a phone that only keeps the connection alive from now on, and reads nothing.
    fn keep_alive_only(mut phone: Phone<DuplexStream>) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(KEEP_ALIVE_EVERY).await;
                let sealed = phone.seal(&keep_alive());
                if write_frame(&mut phone.stream, &sealed).await.is_err() {
                    return;
                }
            }
        })
    }

    /// Reads what the computer writes, counting its keep-alives, until it ends the conversation; returns its result
    /// and the count.
    async fn keep_alives_until_the_end(rig: &mut Rig) -> (Result<(), SharingError>, usize) {
        let mut keep_alives = 0;
        let result = loop {
            let sealed = tokio::select! {
                sealed = read_frame(&mut rig.phone.stream, MAX_FRAME_BYTES) => sealed,
                result = &mut rig.computer => break result.unwrap(),
            };
            let Ok(sealed) = sealed else { break (&mut rig.computer).await.unwrap() };
            let frame = nc::OfflineFrame::decode(rig.phone.channel.decrypt(&sealed).unwrap().as_slice()).unwrap();
            if frame.v1.unwrap().r#type == Some(nc::v1_frame::FrameType::KeepAlive as i32) {
                keep_alives += 1;
            }
        };
        (result, keep_alives)
    }

    #[tokio::test(start_paused = true)]
    async fn a_phone_that_never_says_what_it_sends_is_given_up_on_even_though_it_keeps_the_line_alive() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        let started = Instant::now();
        // The phone sends keep-alives, as it is meant to, and nothing else.
        let Rig { phone, computer, .. } = rig;
        let phone = keep_alive_only(phone);
        let result = computer.await.unwrap();
        phone.abort();
        assert!(matches!(&result, Err(SharingError::Protocol(reason)) if reason.contains("in time")), "{result:?}");
        assert!(started.elapsed() <= INTRODUCTION_DEADLINE + KEEP_ALIVE_EVERY);
    }

    #[tokio::test(start_paused = true)]
    async fn a_phone_that_goes_silent_while_the_user_decides_is_given_up_on_and_the_offer_ends() {
        let mut rig = rig_custom(None, false, Options::default(), crate::inbox::available_space).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "a.txt", 3)])).await;
        // The phone never says anything again. Reading shows that we keep sending keep-alives.
        let (result, keep_alives) = keep_alives_until_the_end(&mut rig).await;
        assert!(matches!(result, Err(SharingError::Silent)), "{result:?}");
        assert!(keep_alives >= 3, "{keep_alives}");
        // The user was being asked: the offer ends for them too.
        assert!(matches!(done(&mut rig.events).await, Outcome::Failed(_)));
        assert!(!rig.coordinator.is_busy());
    }

    #[tokio::test]
    async fn a_phone_that_hangs_up_while_the_user_decides_ends_the_offer_and_frees_the_slot() {
        let mut rig = rig_custom(None, false, Options::default(), crate::inbox::available_space).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "a.txt", 3)])).await;
        // The offer reaches the user before the phone goes.
        while !rig.coordinator.is_busy() {
            tokio::task::yield_now().await;
        }
        drop(rig.phone);

        let Outcome::Failed(reason) = done(&mut rig.events).await else { panic!("not failed") };
        assert!(reason.contains("went away"), "{reason}");
        // Whether the computer saw the end of the stream or a failed write first does not matter here.
        let _ = rig.computer.await;
        assert!(!rig.coordinator.is_busy());
    }

    #[tokio::test(start_paused = true)]
    async fn an_accepted_transfer_that_gets_only_keep_alives_fails_when_the_data_stops() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "big.bin", 1000)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        rig.phone.send(&payload_frame(1, ptf::payload_header::PayloadType::File, 1000, 0, 0, vec![1; 100])).await;
        let Rig { phone, computer, mut events, downloads, coordinator, .. } = rig;
        let phone = keep_alive_only(phone);
        let result = computer.await.unwrap();
        phone.abort();
        assert!(matches!(result, Err(SharingError::Transfer(TransferError::Timeout))), "{result:?}");
        assert!(matches!(done(&mut events).await, Outcome::Failed(_)));
        assert!(!coordinator.is_busy());
        assert!(walk(downloads.path()).is_empty());
    }

    #[tokio::test]
    async fn a_refused_offer_ends_the_conversation_and_a_second_introduction_is_not_heard() {
        let mut rig = rig(Decision::Reject).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "a.txt", 3)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Reject);
        // The phone tries again on the same connection.
        rig.phone.send_sharing(&introduction(&[(2, "b.txt", 3)])).await;
        rig.phone.read_goodbye().await;

        assert_eq!(done(&mut rig.events).await, Outcome::Rejected);
        assert!(rig.computer.await.unwrap().is_ok());
        assert!(rig.events.try_recv().is_err(), "no second offer was made");
    }

    #[tokio::test]
    async fn an_offer_with_no_room_on_the_disk_is_refused_as_google_does_and_the_user_is_told() {
        let mut rig = rig_custom(Some(Decision::Accept), false, Options::default(), |_| Some(1000)).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "a.txt", 3)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::NotEnoughSpace);
        assert_eq!(done(&mut rig.events).await, Outcome::NotEnoughSpace);
        rig.phone.read_goodbye().await;
        assert!(walk(rig.downloads.path()).is_empty());
    }

    #[tokio::test]
    async fn bytes_payloads_that_never_end_cannot_pile_up() {
        let mut rig = rig(Decision::Accept).await;
        let kind = ptf::payload_header::PayloadType::Bytes;
        // One more than may be in the making at once; the computer may hang up before it has read them all.
        for id in 0..5 {
            let sealed = rig.phone.seal(&payload_frame(100 + id, kind, 1 << 20, 0, 0, vec![0; 1000]));
            let _ = write_frame(&mut rig.phone.stream, &sealed).await;
        }
        let result = rig.computer.await.unwrap();
        assert!(matches!(&result, Err(SharingError::Protocol(reason)) if reason.contains("too many")), "{result:?}");
    }

    #[tokio::test]
    async fn once_the_files_are_coming_only_the_announced_texts_may_be_big() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "x.bin", 10)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        let kind = ptf::payload_header::PayloadType::Bytes;
        rig.phone.send(&payload_frame(55, kind, 200_000, 0, 0, vec![0; 1000])).await;
        let result = rig.computer.await.unwrap();
        assert!(
            matches!(&result, Err(SharingError::Protocol(reason)) if reason.contains("unreasonable")),
            "{result:?}"
        );
        assert!(matches!(done(&mut rig.events).await, Outcome::Failed(_)));
    }

    #[tokio::test]
    async fn a_text_cannot_be_bigger_than_announced_even_before_it_ends() {
        use ns::text_metadata::Type;
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&text_introduction(&[(7, "note", 5, Type::Text, false)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        let kind = ptf::payload_header::PayloadType::Bytes;
        rig.phone.send(&payload_frame(7, kind, 900_000, 0, 0, vec![b'a'; 1000])).await;
        assert!(matches!(rig.computer.await.unwrap(), Err(SharingError::Protocol(_))));
        assert!(matches!(done(&mut rig.events).await, Outcome::Failed(_)));
    }

    // ---- The move to Wi-Fi ----

    const BIG_FILE: usize = 1_500_000;

    fn loopback() -> Options {
        Options { upgrade_addresses: Some(vec![Ipv4Addr::LOCALHOST]), ..Default::default() }
    }

    fn event_of(frame: &nc::OfflineFrame) -> Option<UpgradeEvent> {
        upgrade::negotiation_of(frame).map(|(event, _)| event)
    }

    /// Runs the first half of a big transfer up to the computer's offer, and returns where to connect.
    async fn up_to_the_offer(rig: &mut Rig, size: usize) -> (Ipv4Addr, u16) {
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(42, "big.bin", size as i64)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);

        let offer = rig.phone.read_until(|frame| event_of(frame) == Some(UpgradeEvent::UpgradePathAvailable)).await;
        let (_, negotiation) = upgrade::negotiation_of(&offer).unwrap();
        let socket = negotiation.upgrade_path_info.as_ref().unwrap().wifi_lan_socket.as_ref().unwrap();
        let first = &socket.address_candidates[0];
        let octets: [u8; 4] = first.ip_address.clone().unwrap().try_into().unwrap();
        (Ipv4Addr::from(octets), u16::try_from(first.port.unwrap()).unwrap())
    }

    /// The phone's side of winding the old channel down, after its introduction was acknowledged.
    async fn close_old_channel(phone: &mut Phone<DuplexStream>) {
        phone.send(&upgrade::last_write()).await;
        phone.read_until(|frame| event_of(frame) == Some(UpgradeEvent::LastWriteToPriorChannel)).await;
        phone.send(&upgrade::safe_to_close()).await;
        phone.read_until(|frame| event_of(frame) == Some(UpgradeEvent::SafeToClosePriorChannel)).await;
    }

    async fn connect_and_introduce(
        address: Ipv4Addr,
        port: u16,
        endpoint_id: &str,
        disables_encryption: bool,
    ) -> TcpStream {
        let mut tcp = TcpStream::connect((address, port)).await.unwrap();
        let introduction = upgrade::client_introduction(endpoint_id, disables_encryption);
        write_frame(&mut tcp, &introduction.encode_to_vec()).await.unwrap();
        tcp
    }

    /// Takes the offer to move to Wi-Fi the way a phone does, up to the paired keys answered on the new channel, and
    /// returns that channel.
    async fn moved_to_wifi(rig: &mut Rig, size: usize) -> TcpStream {
        let (address, port) = up_to_the_offer(rig, size).await;
        let mut tcp = connect_and_introduce(address, port, "AbCd", false).await;
        let ack = read_frame(&mut tcp, MAX_FRAME_BYTES).await.unwrap();
        assert_eq!(
            event_of(&nc::OfflineFrame::decode(ack.as_slice()).unwrap()),
            Some(UpgradeEvent::ClientIntroductionAck)
        );
        close_old_channel(&mut rig.phone).await;

        // The computer answers on the new channel too: its sequence numbers go on where the old channel left off.
        let keys = sharing_frame_bytes(&paired_key_encryption().unwrap());
        for frame in keys {
            let sealed = rig.phone.seal(&frame);
            write_frame(&mut tcp, &sealed).await.unwrap();
        }
        let reply = loop {
            let sealed = read_frame(&mut tcp, MAX_FRAME_BYTES).await.unwrap();
            let frame = nc::OfflineFrame::decode(rig.phone.channel.decrypt(&sealed).unwrap().as_slice()).unwrap();
            let body = frame.v1.and_then(|v1| v1.payload_transfer).and_then(|t| t.payload_chunk).and_then(|c| c.body);
            if let Some(body) = body.filter(|body| !body.is_empty()) {
                break ns::Frame::decode(body).unwrap();
            }
        };
        assert_eq!(kind_of(&reply), ns::v1_frame::FrameType::PairedKeyResult);
        tcp
    }

    #[tokio::test]
    async fn a_big_transfer_moves_to_wifi_and_finishes_there() {
        let mut rig = rig_with(Decision::Accept, true, loopback()).await;
        let mut tcp = moved_to_wifi(&mut rig, BIG_FILE).await;

        // The file arrives on the new channel.
        let content: Vec<u8> = (0..BIG_FILE as u32).map(|n| (n % 241) as u8).collect();
        let kind = ptf::payload_header::PayloadType::File;
        let mut offset = 0;
        for piece in content.chunks(400_000) {
            let sealed = rig.phone.seal(&payload_frame(42, kind, BIG_FILE as i64, offset, 0, piece.to_vec()));
            write_frame(&mut tcp, &sealed).await.unwrap();
            offset += piece.len() as i64;
        }
        let sealed = rig.phone.seal(&payload_frame(42, kind, BIG_FILE as i64, offset, LAST_CHUNK, Vec::new()));
        write_frame(&mut tcp, &sealed).await.unwrap();

        // The computer says goodbye on the new channel once the last file is in.
        loop {
            let sealed = read_frame(&mut tcp, MAX_FRAME_BYTES).await.unwrap();
            let frame = nc::OfflineFrame::decode(rig.phone.channel.decrypt(&sealed).unwrap().as_slice()).unwrap();
            if frame.v1.and_then(|v1| v1.r#type) == Some(nc::v1_frame::FrameType::Disconnection as i32) {
                break;
            }
        }

        let Outcome::Completed { saved } = done(&mut rig.events).await else { panic!("not completed") };
        assert_eq!(std::fs::read(&saved[0].path).unwrap(), content);
        assert!(rig.computer.await.unwrap().is_ok());
        let log = rig.log.lock().unwrap().join("\n");
        assert!(log.contains("now runs over Wi-Fi"), "{log}");
    }

    #[tokio::test]
    async fn a_phone_that_can_only_join_a_hotspot_is_offered_ours_and_finishes_there() {
        let (host, stopped) = super::super::softap::testing::loopback();
        let options = Options { hotspot_host: Some(host), ..Default::default() };
        let mut rig = rig_with(Decision::Accept, false, options).await;
        paired_keys(&mut rig.phone).await;
        // A phone on mobile data: no Wi-Fi LAN, but it can join a hotspot.
        rig.phone
            .send(&offline(nc::v1_frame::FrameType::BandwidthUpgradeRetry, |v1| {
                v1.bandwidth_upgrade_retry = Some(nc::BandwidthUpgradeRetryFrame {
                    supported_medium: vec![WIFI_HOTSPOT_MEDIUM],
                    ..Default::default()
                });
            }))
            .await;
        rig.phone.send_sharing(&introduction(&[(42, "big.bin", BIG_FILE as i64)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);

        let offer = rig.phone.read_until(|frame| event_of(frame) == Some(UpgradeEvent::UpgradePathAvailable)).await;
        let info = upgrade::negotiation_of(&offer).unwrap().1.upgrade_path_info.clone().unwrap();
        let hotspot = upgrade::hotspot_of(&info).unwrap();
        let target = hotspot.targets[0];
        let mut tcp = connect_and_introduce(*target.ip(), target.port(), "AbCd", false).await;
        let ack = read_frame(&mut tcp, MAX_FRAME_BYTES).await.unwrap();
        assert_eq!(
            event_of(&nc::OfflineFrame::decode(ack.as_slice()).unwrap()),
            Some(UpgradeEvent::ClientIntroductionAck)
        );
        close_old_channel(&mut rig.phone).await;

        let content: Vec<u8> = (0..BIG_FILE as u32).map(|n| (n % 239) as u8).collect();
        let kind = ptf::payload_header::PayloadType::File;
        let mut offset = 0;
        for piece in content.chunks(400_000) {
            let sealed = rig.phone.seal(&payload_frame(42, kind, BIG_FILE as i64, offset, 0, piece.to_vec()));
            write_frame(&mut tcp, &sealed).await.unwrap();
            offset += piece.len() as i64;
        }
        let sealed = rig.phone.seal(&payload_frame(42, kind, BIG_FILE as i64, offset, LAST_CHUNK, Vec::new()));
        write_frame(&mut tcp, &sealed).await.unwrap();

        let Outcome::Completed { saved } = done(&mut rig.events).await else { panic!("not completed") };
        assert_eq!(std::fs::read(&saved[0].path).unwrap(), content);
        let _ = rig.computer.await;
        let log = rig.log.lock().unwrap().join("\n");
        assert!(log.contains("offered our hotspot") && log.contains("now runs over Wi-Fi"), "{log}");
        assert!(stopped.load(std::sync::atomic::Ordering::SeqCst), "the hotspot stops with the conversation");
    }

    #[tokio::test]
    async fn a_wifi_link_that_drops_midway_fails_the_transfer_and_leaves_no_file() {
        let mut rig = rig_with(Decision::Accept, true, loopback()).await;
        let mut tcp = moved_to_wifi(&mut rig, BIG_FILE).await;
        // Half the file on the new channel, then the Wi-Fi goes.
        let kind = ptf::payload_header::PayloadType::File;
        let sealed = rig.phone.seal(&payload_frame(42, kind, BIG_FILE as i64, 0, 0, vec![5; BIG_FILE / 2]));
        write_frame(&mut tcp, &sealed).await.unwrap();
        drop(tcp);

        let Outcome::Failed(reason) = done(&mut rig.events).await else { panic!("not failed") };
        assert!(!reason.is_empty());
        assert!(walk(rig.downloads.path()).is_empty(), "the part that arrived is removed");
        assert!(rig.computer.await.unwrap().is_err());
    }

    /// The frames of a sharing message as a phone sends them: the payload and its closing chunk.
    fn sharing_frame_bytes(frame: &ns::Frame) -> Vec<nc::OfflineFrame> {
        let body = frame.encode_to_vec();
        let size = body.len() as i64;
        let kind = ptf::payload_header::PayloadType::Bytes;
        vec![payload_frame(77, kind, size, 0, 0, body), payload_frame(77, kind, size, size, LAST_CHUNK, Vec::new())]
    }

    /// Finishes a big transfer over the first channel and returns what the computer wrote meanwhile.
    async fn finish_on_the_first_channel(mut rig: Rig, content: Vec<u8>) {
        rig.phone.send_file(42, &content, 300_000).await;
        rig.phone.disconnect().await;
        let Outcome::Completed { saved } = done(&mut rig.events).await else { panic!("not completed") };
        assert_eq!(std::fs::read(&saved[0].path).unwrap(), content);
        assert!(rig.computer.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn a_phone_that_cannot_reach_the_offer_finishes_over_the_first_channel() {
        let mut rig = rig_with(Decision::Accept, true, loopback()).await;
        let _ = up_to_the_offer(&mut rig, BIG_FILE).await;
        // It sends its failure and carries on where it was.
        rig.phone
            .send(&offline(nc::v1_frame::FrameType::BandwidthUpgradeNegotiation, |v1| {
                v1.bandwidth_upgrade_negotiation = Some(nc::BandwidthUpgradeNegotiationFrame {
                    event_type: Some(UpgradeEvent::UpgradeFailure as i32),
                    ..Default::default()
                });
            }))
            .await;
        finish_on_the_first_channel(rig, vec![9; BIG_FILE]).await;
    }

    #[tokio::test]
    async fn a_visitor_that_is_not_the_phone_is_turned_away_and_the_transfer_goes_on() {
        let mut rig = rig_with(Decision::Accept, true, loopback()).await;
        let (address, port) = up_to_the_offer(&mut rig, BIG_FILE).await;
        let mut stranger = connect_and_introduce(address, port, "Zzzz", false).await;
        // Turned away: the connection ends without an acknowledgement.
        assert!(read_frame(&mut stranger, MAX_FRAME_BYTES).await.is_err());
        finish_on_the_first_channel(rig, vec![3; BIG_FILE]).await;
    }

    #[tokio::test]
    async fn a_stranger_on_the_offered_port_does_not_end_the_offer_for_the_phone() {
        let mut rig = rig_with(Decision::Accept, true, loopback()).await;
        let (address, port) = up_to_the_offer(&mut rig, BIG_FILE).await;
        // One that says nothing, and one that claims another endpoint, come first.
        let _silent = TcpStream::connect((address, port)).await.unwrap();
        let mut stranger = connect_and_introduce(address, port, "Zzzz", false).await;
        assert!(read_frame(&mut stranger, MAX_FRAME_BYTES).await.is_err());
        // The phone still gets its acknowledgement.
        let mut tcp = connect_and_introduce(address, port, "AbCd", false).await;
        let ack = read_frame(&mut tcp, MAX_FRAME_BYTES).await.unwrap();
        assert_eq!(
            event_of(&nc::OfflineFrame::decode(ack.as_slice()).unwrap()),
            Some(UpgradeEvent::ClientIntroductionAck)
        );
    }

    #[tokio::test]
    async fn a_phone_that_could_do_without_encryption_is_still_served_encrypted() {
        let mut rig = rig_with(Decision::Accept, true, loopback()).await;
        let (address, port) = up_to_the_offer(&mut rig, BIG_FILE).await;
        // It says it supports dropping encryption; we never offered to, so the conversation moves encrypted.
        let mut tcp = connect_and_introduce(address, port, "AbCd", true).await;
        let ack = read_frame(&mut tcp, MAX_FRAME_BYTES).await.unwrap();
        assert_eq!(
            event_of(&nc::OfflineFrame::decode(ack.as_slice()).unwrap()),
            Some(UpgradeEvent::ClientIntroductionAck)
        );
        close_old_channel(&mut rig.phone).await;
        for frame in sharing_frame_bytes(&paired_key_encryption().unwrap()) {
            let sealed = rig.phone.seal(&frame);
            write_frame(&mut tcp, &sealed).await.unwrap();
        }
        // What comes back on the new channel opens with the session's keys: it is encrypted.
        let sealed = read_frame(&mut tcp, MAX_FRAME_BYTES).await.unwrap();
        assert!(rig.phone.channel.decrypt(&sealed).is_ok());
    }

    #[test]
    fn the_offer_never_says_the_computer_could_drop_encryption() {
        let frame = upgrade::path_available(&[Ipv4Addr::LOCALHOST], 1);
        let info = upgrade::negotiation_of(&frame).unwrap().1.upgrade_path_info.clone().unwrap();
        assert_ne!(info.supports_disabling_encryption, Some(true));
    }

    #[tokio::test]
    async fn a_visitor_that_sends_garbage_is_turned_away() {
        let mut rig = rig_with(Decision::Accept, true, loopback()).await;
        let (address, port) = up_to_the_offer(&mut rig, BIG_FILE).await;
        let mut visitor = TcpStream::connect((address, port)).await.unwrap();
        write_frame(&mut visitor, b"not a frame at all").await.unwrap();
        assert!(read_frame(&mut visitor, MAX_FRAME_BYTES).await.is_err());
        finish_on_the_first_channel(rig, vec![6; BIG_FILE]).await;
    }

    /// What the computer wrote to the phone over a whole transfer that was not upgraded.
    async fn written_frames(mut rig: Rig, size: usize) -> Vec<nc::OfflineFrame> {
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(42, "f.bin", size as i64)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        rig.phone.send_file(42, &vec![1; size], 300_000).await;
        rig.phone.disconnect().await;
        done(&mut rig.events).await;
        let _ = rig.computer.await;
        let mut frames = Vec::new();
        while let Ok(sealed) = read_frame(&mut rig.phone.stream, MAX_FRAME_BYTES).await {
            frames.push(nc::OfflineFrame::decode(rig.phone.channel.decrypt(&sealed).unwrap().as_slice()).unwrap());
        }
        frames
    }

    fn offered(frames: &[nc::OfflineFrame]) -> bool {
        frames.iter().any(|frame| event_of(frame) == Some(UpgradeEvent::UpgradePathAvailable))
    }

    #[tokio::test]
    async fn no_offer_is_made_when_it_is_not_worth_it_or_not_possible() {
        // A small transfer.
        assert!(!offered(&written_frames(rig_with(Decision::Accept, true, loopback()).await, 50_000).await));
        // A phone that did not say it can use Wi-Fi.
        assert!(!offered(&written_frames(rig_with(Decision::Accept, false, loopback()).await, BIG_FILE).await));
        // A computer with nothing to offer.
        let none = Options { upgrade_addresses: Some(Vec::new()), ..Default::default() };
        assert!(!offered(&written_frames(rig_with(Decision::Accept, true, none).await, BIG_FILE).await));
        // A first connection that already is on the local network: nothing to upgrade to.
        let on_lan = Options { medium: Medium::WifiLan, ..loopback() };
        assert!(!offered(&written_frames(rig_with(Decision::Accept, true, on_lan).await, BIG_FILE).await));
    }

    fn retry(mediums: Vec<i32>) -> nc::OfflineFrame {
        offline(nc::v1_frame::FrameType::BandwidthUpgradeRetry, |v1| {
            v1.bandwidth_upgrade_retry =
                Some(nc::BandwidthUpgradeRetryFrame { supported_medium: mediums, ..Default::default() });
        })
    }

    /// The rest of a transfer of `size` bytes, then every frame the computer wrote after what was read so far.
    async fn finish_and_collect(mut rig: Rig, size: usize) -> (Vec<nc::OfflineFrame>, Rig) {
        rig.phone.send_file(42, &vec![3; size], 300_000).await;
        rig.phone.disconnect().await;
        assert!(matches!(done(&mut rig.events).await, Outcome::Completed { .. }));
        let mut frames = Vec::new();
        while let Ok(sealed) = read_frame(&mut rig.phone.stream, MAX_FRAME_BYTES).await {
            frames.push(nc::OfflineFrame::decode(rig.phone.channel.decrypt(&sealed).unwrap().as_slice()).unwrap());
        }
        (frames, rig)
    }

    #[tokio::test]
    async fn a_phone_that_asks_again_and_again_gets_our_network_offered_once() {
        let mut rig = rig_with(Decision::Accept, true, loopback()).await;
        up_to_the_offer(&mut rig, BIG_FILE).await;
        // The phone cannot use it, and then says again and again that it can move to Wi-Fi LAN.
        rig.phone.send(&upgrade::failure(WIFI_LAN_MEDIUM)).await;
        for _ in 0..5 {
            rig.phone.send(&retry(vec![WIFI_LAN_MEDIUM])).await;
        }
        let (frames, _) = finish_and_collect(rig, BIG_FILE).await;
        assert!(!offered(&frames), "our network was offered a second time");
    }

    #[tokio::test]
    async fn a_phone_that_asks_again_and_again_cannot_make_us_start_a_hotspot_again() {
        let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&starts);
        let host = super::super::softap::Host::new(move |_, _| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err("no Wi-Fi Direct here".to_string())
        });
        let options = Options { hotspot_host: Some(host), ..Default::default() };
        let mut rig = rig_with(Decision::Accept, false, options).await;
        paired_keys(&mut rig.phone).await;
        // A phone on mobile data: it can only join a hotspot, and keeps saying so.
        rig.phone.send(&retry(vec![WIFI_HOTSPOT_MEDIUM])).await;
        rig.phone.send_sharing(&introduction(&[(42, "big.bin", BIG_FILE as i64)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        for _ in 0..5 {
            rig.phone.send(&retry(vec![WIFI_HOTSPOT_MEDIUM])).await;
        }
        let (frames, rig) = finish_and_collect(rig, BIG_FILE).await;
        assert!(!offered(&frames));
        assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 1, "the hotspot was started more than once");
        let log = rig.log.lock().unwrap().join("\n");
        assert_eq!(log.matches("could not host a hotspot").count(), 1, "{log}");
    }

    #[tokio::test]
    async fn the_phone_cancelling_while_the_user_decides_withdraws_the_offer() {
        let mut rig = rig_custom(None, false, Options::default(), crate::inbox::available_space).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(1, "a.txt", 3)])).await;
        while !rig.coordinator.is_busy() {
            tokio::task::yield_now().await;
        }
        rig.phone.send_sharing(&sharing_frame(ns::v1_frame::FrameType::Cancel, |_| {})).await;

        assert_eq!(done(&mut rig.events).await, Outcome::Cancelled);
        assert!(!rig.coordinator.is_busy());
        // The conversation, with nothing left to do, ends by itself shortly after and says goodbye.
        let ended = tokio::time::timeout(Duration::from_secs(10), &mut rig.computer).await;
        assert!(ended.expect("the conversation ended").unwrap().is_ok());
        rig.phone.read_until(|frame| kind_of_offline(frame) == Some(nc::v1_frame::FrameType::Disconnection)).await;
    }

    #[tokio::test]
    async fn the_phone_cancelling_just_after_the_user_accepted_cancels_the_transfer() {
        // Once the user's answer has made the transfer, the conversation may see the answer or the phone's Cancel
        // first; done many times, both orders come up, and either way the transfer ends at once.
        for _ in 0..24 {
            let mut rig = rig(Decision::Accept).await;
            paired_keys(&mut rig.phone).await;
            rig.phone.send_sharing(&introduction(&[(1, "a.txt", 3)])).await;
            let id = rig.offered.recv().await.unwrap();
            let folder = rig.downloads.path().to_path_buf();
            while rig.coordinator.set_destination(&id, folder.clone()).is_err() {
                tokio::task::yield_now().await;
            }
            rig.phone.send_sharing(&sharing_frame(ns::v1_frame::FrameType::Cancel, |_| {})).await;
            let ended = tokio::time::timeout(Duration::from_secs(5), done(&mut rig.events)).await;
            assert_eq!(ended.expect("the transfer ended at once"), Outcome::Cancelled);
            assert!(!rig.coordinator.is_busy());
        }
    }

    fn kind_of_offline(frame: &nc::OfflineFrame) -> Option<nc::v1_frame::FrameType> {
        frame.v1.as_ref().and_then(|v1| v1.r#type).and_then(|kind| nc::v1_frame::FrameType::try_from(kind).ok())
    }

    #[tokio::test(start_paused = true)]
    async fn a_phone_that_stops_reading_cannot_hold_a_write_forever() {
        let (client, client_init) = Client::start().unwrap();
        let (server, server_init) = Server::accept(&client_init).unwrap();
        let (client_finish, _phone) = client.finish(&server_init).unwrap();
        let session = server.finish(&client_finish).unwrap();
        // A line that takes a few bytes and is then never read again.
        let (ours, _theirs) = duplex(64);
        let mut out = Outgoing { writer: Box::new(ours), channel: session.channel, plain: false };
        let big = payload_frame(1, ptf::payload_header::PayloadType::File, 4096, 0, 0, vec![0; 4096]);
        let started = Instant::now();
        assert!(matches!(out.send(&big).await, Err(SharingError::Silent)));
        assert!(started.elapsed() >= SILENCE_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_phone_that_left_the_old_channel_unread_does_not_hold_the_goodbye_on_it() {
        // A line with no room for the goodbye that nobody reads any more.
        let (ours, _theirs) = duplex(4);
        let started = Instant::now();
        timeout(SILENCE_LIMIT, super::close_old_channel(Box::new(ours))).await.expect("the old channel is let go");
        assert_eq!(started.elapsed(), FAREWELL_TIME);
    }

    #[tokio::test]
    async fn a_frame_larger_than_anything_said_before_the_files_ends_the_conversation() {
        let mut rig = rig_custom(None, false, Options::default(), crate::inbox::available_space).await;
        paired_keys(&mut rig.phone).await;
        let kind = ptf::payload_header::PayloadType::File;
        let body = vec![0; MAX_TALK_FRAME_BYTES];
        rig.phone.send(&payload_frame(42, kind, body.len() as i64, 0, 0, body)).await;
        let ended = rig.computer.await.unwrap();
        assert!(
            matches!(&ended, Err(error) if error.to_string().contains("larger than")),
            "the frame was taken: {ended:?}"
        );
    }

    #[tokio::test]
    async fn the_longest_introduction_and_after_it_the_largest_chunks_are_taken() {
        let mut rig = rig(Decision::Accept).await;
        paired_keys(&mut rig.phone).await;
        // Empty files with names that fill the introduction up to a little less than a payload may carry.
        let names: Vec<String> = (0..5_000).map(|n| format!("{n:0170}.txt")).collect();
        let mut files: Vec<(i64, &str, i64)> =
            names.iter().enumerate().map(|(n, name)| (100 + n as i64, name.as_str(), 0)).collect();
        let content = vec![7u8; 3 << 20];
        files.push((42, "big.bin", content.len() as i64));
        let introduction = introduction(&files);
        let length = introduction.encoded_len();
        assert!((900_000..MAX_PAYLOAD_BYTES as usize).contains(&length), "{length} bytes");
        rig.phone.send_sharing(&introduction).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        let kind = ptf::payload_header::PayloadType::File;
        rig.phone.send(&payload_frame(42, kind, content.len() as i64, 0, LAST_CHUNK, content.clone())).await;
        loop {
            match rig.events.recv().await.unwrap() {
                TransferEvent::Progress { bytes_done, .. } if bytes_done == content.len() as u64 => break,
                TransferEvent::Done { outcome, .. } => panic!("ended: {outcome:?}"),
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn the_offered_port_listens_on_the_offered_addresses_alone() {
        let (one, two) = (Ipv4Addr::LOCALHOST, Ipv4Addr::new(127, 0, 0, 2));
        let (port, bound, mut ports) = Ports::open(&[one]).await.unwrap();
        assert_eq!(bound, vec![one]);
        assert!(TcpStream::connect((two, port)).await.is_err(), "another address of this computer is not listened on");
        let _phone = TcpStream::connect((one, port)).await.unwrap();
        let (stream, _) = ports.arrivals.recv().await.unwrap().unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), IpAddr::V4(one));

        // Several addresses share one port, as the offer gives one port for all.
        let (port, bound, mut ports) = Ports::open(&[one, two]).await.unwrap();
        assert_eq!(bound, vec![one, two]);
        let _phone = TcpStream::connect((two, port)).await.unwrap();
        let (stream, _) = ports.arrivals.recv().await.unwrap().unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), IpAddr::V4(two));
    }

    #[tokio::test]
    async fn a_phone_that_lists_wifi_lan_only_after_connecting_still_gets_the_offer() {
        // Its connection request did not list Wi-Fi LAN (it had no Wi-Fi then), but it says afterwards that it can.
        let mut rig = rig_with(Decision::Accept, false, loopback()).await;
        paired_keys(&mut rig.phone).await;
        let retry = offline(nc::v1_frame::FrameType::BandwidthUpgradeRetry, |v1| {
            v1.bandwidth_upgrade_retry = Some(nc::BandwidthUpgradeRetryFrame {
                supported_medium: vec![WIFI_LAN_MEDIUM, 2],
                ..Default::default()
            });
        });
        rig.phone.send(&retry).await;
        rig.phone.send_sharing(&introduction(&[(42, "big.bin", BIG_FILE as i64)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        let offer = rig.phone.read_until(|frame| event_of(frame) == Some(UpgradeEvent::UpgradePathAvailable)).await;
        assert!(offer.v1.is_some());
    }

    #[tokio::test]
    async fn a_phone_that_says_it_can_use_wifi_after_accepting_gets_the_offer_then() {
        let mut rig = rig_with(Decision::Accept, false, loopback()).await;
        paired_keys(&mut rig.phone).await;
        rig.phone.send_sharing(&introduction(&[(42, "big.bin", BIG_FILE as i64)])).await;
        assert_eq!(status_of(&rig.phone.read_sharing().await), ns::connection_response_frame::Status::Accept);
        let retry = offline(nc::v1_frame::FrameType::BandwidthUpgradeRetry, |v1| {
            v1.bandwidth_upgrade_retry =
                Some(nc::BandwidthUpgradeRetryFrame { supported_medium: vec![WIFI_LAN_MEDIUM], ..Default::default() });
        });
        rig.phone.send(&retry).await;
        rig.phone.read_until(|frame| event_of(frame) == Some(UpgradeEvent::UpgradePathAvailable)).await;
    }
}
