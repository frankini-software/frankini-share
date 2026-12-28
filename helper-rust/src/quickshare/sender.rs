// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Sending files to a phone: the connecting side of Quick Share.
//!
//! The sender opens a TCP connection to the port the phone announced by mDNS (see [`super::discovery`]), or
//! a Bluetooth classic one, and goes through the same layers as the receiver, from the other end:
//!
//! 1. a connection request in the clear, then the key exchange (we are the UKEY2 client) and the exchange of
//!    connection responses, also in the clear;
//! 2. on the encrypted channel, both sides send a paired-key frame and a paired-key result (see
//!    [`super::sharing`]);
//! 3. we send the introduction with the files and wait for the phone's answer, which waits for its user;
//! 4. once the phone has accepted and the user here has confirmed the PIN, in either order, the file and text payloads
//!    follow in chunks; once the last one is written we wait for the phone to hang up, which it does when it has
//!    everything.
//!
//! The PIN is the only thing that tells the phone from another device that announces itself under its name. The phone
//! shows it together with the introduction, so names and sizes go out before it can be compared, and nothing else does.
//!
//! Either side may cancel at any point; both send keep-alives throughout.
//!
//! Over the local network the connection request lists no mediums to upgrade to: the network is fast enough,
//! and the phone is spared a hand-over. Over Bluetooth it lists Wi-Fi LAN and the Wi-Fi hotspot, and the phone
//! offers one of them (the client's half of the upgrade whose server half is in `sharing.rs`):
//!
//! - a TCP port on a local network of this computer, which is connected to;
//! - its own hotspot, when the two share no network (a phone on mobile data): this computer joins it, as Google's
//!   app does (see [`super::hotspot`]), connects to the phone there, and goes back to its network when the send
//!   ends.
//!
//! Either way we introduce ourselves on the new connection and wind the old channel down as Nearby Connections
//! does. Any other medium is declined, and so is an address that is not on one of this computer's private
//! networks. If the move fails, the transfer goes on where it was.
//!
//! When the phone offers nothing this computer can use (its network is not ours, its own hotspot did not start) or
//! the move it offered failed, this computer offers its own hotspot (`softap.rs`) as the receiver does in
//! `sharing.rs`: the phone joins it, connects to the port we opened there and introduces itself, and the old channel
//! is wound down the same way. One offer per send, and only while enough of the files is left to be worth it.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use prost::bytes::Bytes;
use prost::Message;
use tokio::fs::File;
use tokio::io::{split, AsyncRead, AsyncReadExt, AsyncWrite, ReadHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{interval_at, sleep_until, timeout, Instant, MissedTickBehavior};

use super::crypto;
use super::framing::{read_frame, write_frame, MAX_HANDSHAKE_FRAME_BYTES};
use super::hotspot;
use super::log_budget::LogBudget;
use super::payload::{Assembler, MAX_PAYLOAD_BYTES};
use super::proto::location::nearby::connections as nc;
use super::proto::location::nearby::connections::bandwidth_upgrade_negotiation_frame::upgrade_path_info::Medium as OfferedMedium;
use super::proto::location::nearby::connections::bandwidth_upgrade_negotiation_frame::UpgradePathInfo;
use super::proto::location::nearby::connections::bandwidth_upgrade_retry_frame::Medium as RetryMedium;
use super::proto::location::nearby::connections::connection_request_frame::Medium as RequestMedium;
use super::proto::location::nearby::connections::connection_response_frame::ResponseStatus;
use super::proto::location::nearby::connections::payload_transfer_frame as ptf;
use super::proto::nearby::sharing::service::proto as ns;
use super::receiver::{connection_response_accept, endpoint_info, random_endpoint_id, METADATA_KEY_LEN};
use super::secure::SecureChannel;
use super::sharing::{
    close_old_channel, disconnection, introduce, keep_alive, offer_hosted, offline, paired_key_encryption,
    paired_key_result, payload_frame, protocol, random_payload_id, sharing_frame, spawn_reader, start_hotspot,
    AbortOnDrop, BoxedWriter, FrameLimit, Incoming, OurPaths, Outgoing, SharingError, Visitor, INBOX_FRAMES,
    KEEP_ALIVE_EVERY, LAST_CHUNK, SILENCE_LIMIT, UPGRADE_OFFER_TIME, UPGRADE_THRESHOLD_BYTES,
};
use super::softap;
use super::stick_wifi;
use super::ukey2::Client;
use super::upgrade::{self, EventType as UpgradeEvent, Network};
use crate::netlink::{self, Link};
use crate::transfer::{Medium, TextKind};

/// How long each step of the handshake may take: the phone answers at once, or not at all.
const HANDSHAKE_STEP: Duration = Duration::from_secs(10);

/// How long the phone has to complete the exchange of paired-key frames.
const PAIRING_TIME: Duration = Duration::from_secs(15);

/// How long the phone's user has to answer. The phones ask for a minute at most; keep-alives flow meanwhile.
const ANSWER_TIME: Duration = Duration::from_secs(120);

/// How long the user here has to confirm the PIN once the phone has accepted. Shorter than the time after which this
/// program, receiving, gives up on an accepted transfer that brings nothing ([`Timeouts::session_idle`], two minutes by
/// default): so it hears from us that the send is cancelled, before it ends the transfer by itself.
///
/// [`Timeouts::session_idle`]: crate::transfer::Timeouts::session_idle
const CONFIRM_TIME: Duration = Duration::from_secs(100);

/// How long the phone has, once everything is written, to end the connection, which is how a finished transfer
/// ends: it hangs up when it has read the last byte. A write is done when the bytes are in this computer's buffers,
/// not when they are at the phone (over Bluetooth that can be seconds apart), so hanging up any earlier can cut the
/// transfer short. Generous, for the slowest links.
const FINISH_TIME: Duration = Duration::from_secs(60);

/// How long a write stuck on a phone that does not read may delay a cancellation. A chunk over Bluetooth classic
/// takes more than a second by itself, and the radio may hold a few: cut short, the phone is told nothing and keeps
/// its receiving screen.
const CANCEL_GRACE: Duration = Duration::from_secs(6);

/// How long, after telling the phone that the send is cancelled, we wait for it to hang up. Over Bluetooth the last
/// frames may still be on their way when our end closes, and would be lost with it (as at the end of a transfer).
const CANCEL_LINGER: Duration = Duration::from_secs(3);

/// How long a TCP connection attempt to one address may take.
const CONNECT_TIME: Duration = Duration::from_secs(4);

/// How long connecting to an address the phone offered for the move to Wi-Fi may take, all tries together.
const UPGRADE_CONNECT_TIME: Duration = Duration::from_secs(6);

/// How often a new connection attempt starts while the earlier ones wait. Just after this computer joins a network,
/// the first SYN is often lost and Windows sends it again only after a second or more: a fresh attempt every so often
/// does not wait for that.
const UPGRADE_CONNECT_STAGGER: Duration = Duration::from_millis(400);

/// The most addresses of one offer that are tried.
const MAX_UPGRADE_TARGETS: usize = 4;

/// The mediums of a phone's list written in the log; the rest are counted. Nearby Connections has fewer.
const MAX_MEDIUMS_SHOWN: usize = 16;

/// How long waiting for the phone on our hotspot pauses after the port failed to take a connection.
const ACCEPT_RETRY: Duration = Duration::from_millis(200);

/// How long the phone has to acknowledge our introduction on the new connection.
const UPGRADE_ACK_TIME: Duration = Duration::from_secs(5);

/// The largest acknowledgement read from the new connection: it is a few bytes.
const MAX_UPGRADE_ACK_BYTES: usize = 4096;

/// How long, once the phone has accepted over Bluetooth, the files wait for its offer to move to Wi-Fi. Google's app
/// waits too ("kHighQuality" sends): what is written over Bluetooth meanwhile queues up in front of the frames of the
/// move and delays it, by seconds.
const OFFER_WAIT: Duration = Duration::from_secs(4);

/// How long the files wait for a move that was taken up before they go on over Bluetooth after all.
const MOVE_WAIT: Duration = Duration::from_secs(12);

/// How long the hand-over from the old channel to the new one may take once the new one is open.
const SWITCH_TIME: Duration = Duration::from_secs(15);

/// The size of a file chunk over Bluetooth, as the phones send themselves: a smaller frame keeps a cancel or a
/// keep-alive from waiting behind seconds of data.
const CHUNK_BYTES: usize = 64 * 1024;
/// The size of a file chunk over BLE, whose link carries from a few KB/s to a few tens: a write waits for the frames
/// before it to go out on the link, and 64 KiB frames made one wait longer than the silence limit (about 19 s each at
/// 3.4 KB/s). 8 KiB is a few seconds at the slowest, for about a hundred bytes of header per frame.
const BLE_CHUNK_BYTES: usize = 8 * 1024;
/// The most a send that can go another way leaves to BLE: about a minute at the few KB/s of the slowest links seen.
const BLE_ENOUGH: u64 = 256 * 1024;
/// The size of a file chunk over Wi-Fi, as Google's app uses there: eight times fewer frames for the phone to decrypt,
/// parse and write.
const WIFI_CHUNK_BYTES: usize = 512 * 1024;
/// The size of each file's first chunk over Bluetooth and BLE. The phone shows the transfer as started only when the
/// first payload frame of a file has arrived; until then Samsung's Quick Share shows "Accept" again, though its user
/// has accepted. A whole chunk takes about two seconds over a Bluetooth link of 30 KiB/s; 4 KiB takes about a
/// seventh of a second, and costs one frame more per file (about a hundred bytes of header and encryption).
const FIRST_CHUNK_BYTES: usize = 4 * 1024;

/// The usual chunk and the first chunk of each file over `medium`.
fn chunks_over(medium: Medium) -> (usize, usize) {
    match medium {
        // AWDL, AirDrop's, is a Wi-Fi link too.
        Medium::WifiLan | Medium::Awdl => (WIFI_CHUNK_BYTES, WIFI_CHUNK_BYTES),
        Medium::Ble => (BLE_CHUNK_BYTES, FIRST_CHUNK_BYTES),
        Medium::Bluetooth => (CHUNK_BYTES, FIRST_CHUNK_BYTES),
    }
}

/// How many bytes pass between two progress reports.
const REPORT_EVERY: u64 = 256 * 1024;

/// A year of seconds: a deadline that never comes, for the phase that has none.
const NEVER: Duration = Duration::from_secs(365 * 24 * 3600);

/// Who we say we are, and what the connection runs over.
#[derive(Debug, Clone)]
pub struct Config {
    /// The endpoint id: four letters or digits, as Google's programs use.
    pub endpoint_id: String,
    /// The name the phone shows for us.
    pub device_name: String,
    /// What the connection to the phone runs over. Over anything but the local network the phone is told that
    /// the transfer may move there.
    pub medium: Medium,
    /// The networks the phone may move the transfer into; none means the private and link-local networks of this
    /// computer (see [`upgrade::local_networks`]). Tests give the loopback network.
    pub upgrade_networks: Option<Vec<Network>>,
    /// This computer's address on the connection, when it runs over the network: it tells which adapter carries it.
    /// None over Bluetooth.
    pub local: Option<IpAddr>,
    /// Whether the phone's hotspot may be joined when it offers it: the user's "leave the network for speed" (on by
    /// default), as joining takes the computer's Wi-Fi off its network for the transfer. Off, the hotspot is neither
    /// asked for nor accepted. Tests leave the computer's Wi-Fi alone.
    pub hotspots: bool,
    /// The radio service, when a taken stick's Wi-Fi can join the phone's hotspot for this send: then the hotspot is
    /// asked for and joined with the stick first, and the computer stays on its network.
    pub stick_wifi: Option<stick_wifi::Service>,
    /// What hosts this computer's own hotspot, offered to the phone when it could not move the transfer itself; none
    /// offers none. It leaves this computer's network alone, so "leave the network for speed" does not govern it.
    /// Tests leave the Wi-Fi alone, or give a stand-in.
    pub hotspot_host: Option<softap::Host>,
    /// Whether a send over BLE that found no way to Wi-Fi ends, before any of its content goes, with
    /// [`Outcome::NoFasterPath`]: for a caller that can reach the phone over Bluetooth classic, many times faster.
    pub leaves_ble: bool,
}

impl Config {
    /// A fresh identity for one send over `medium`: a random endpoint id and the given name.
    pub fn new(device_name: &str, medium: Medium) -> Result<Self, SharingError> {
        let id = random_endpoint_id().map_err(|_| protocol("no secure randomness available"))?;
        Ok(Self {
            endpoint_id: String::from_utf8_lossy(&id).into_owned(),
            device_name: device_name.to_string(),
            medium,
            upgrade_networks: None,
            local: None,
            hotspots: true,
            stick_wifi: None,
            hotspot_host: Some(softap::Host::system()),
            leaves_ble: false,
        })
    }
}

/// A file to send, as read from the disk when the send was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalFile {
    pub path: PathBuf,
    /// The name the phone saves it under: the last part of the path.
    pub name: String,
    pub size: u64,
    pub mime: String,
    /// The folder, relative, the phone is told the file is in (`Photos/2024`); none for a file on its own. The
    /// caller checks it (see [`crate::inbox::plain_folder`]).
    pub folder: Option<String>,
    /// When the file was last changed, in milliseconds since the Unix epoch, for the phone to give its copy.
    pub modified: Option<i64>,
}

impl LocalFile {
    /// Looks at `path`, which has to be a regular file.
    pub async fn open(path: &Path) -> io::Result<Self> {
        let metadata = tokio::fs::metadata(path).await?;
        if !metadata.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
        }
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a path without a file name"))?;
        let mime = mime_of(&name).to_string();
        // A file system that keeps no time, or a time before 1970, gives none.
        let modified = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .and_then(|since| i64::try_from(since.as_millis()).ok());
        Ok(Self { path: path.to_path_buf(), name, size: metadata.len(), mime, folder: None, modified })
    }
}

/// A text to send: a note, a link, an address or a phone number. It travels in memory and is never written
/// anywhere on the way.
#[derive(Clone, PartialEq, Eq)]
pub struct OutgoingText {
    pub kind: TextKind,
    /// What the phone shows before its user accepts; the text itself, or a short form of it.
    pub title: String,
    pub text: String,
    /// The user marked it as a secret, such as a password: the phone is told so.
    pub sensitive: bool,
}

// Not derived: a debug line must never show a password.
impl std::fmt::Debug for OutgoingText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutgoingText")
            .field("kind", &self.kind)
            .field("text", &format_args!("<{} bytes>", self.text.len()))
            .finish_non_exhaustive()
    }
}

/// Everything one send carries: files, texts, or both.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Content {
    pub files: Vec<LocalFile>,
    pub texts: Vec<OutgoingText>,
}

/// The media type that the extension of `name` suggests. The phone uses it to pick an icon and an app, and
/// nothing depends on it being right.
fn mime_of(name: &str) -> &'static str {
    let extension = name.rsplit_once('.').map(|(_, extension)| extension.to_ascii_lowercase());
    match extension.as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("heic") => "image/heic",
        Some("bmp") => "image/bmp",
        Some("mp4") => "video/mp4",
        Some("mkv") => "video/x-matroska",
        Some("mov") => "video/quicktime",
        Some("webm") => "video/webm",
        Some("avi") => "video/x-msvideo",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("ogg" | "opus") => "audio/ogg",
        Some("pdf") => "application/pdf",
        Some("txt" | "log") => "text/plain",
        Some("zip") => "application/zip",
        Some("apk") => "application/vnd.android.package-archive",
        _ => "application/octet-stream",
    }
}

fn file_type_of(mime: &str) -> ns::file_metadata::Type {
    use ns::file_metadata::Type;
    match mime.split('/').next() {
        Some("image") => Type::Image,
        Some("video") => Type::Video,
        Some("audio") => Type::Audio,
        _ if mime == "application/pdf" || mime.starts_with("text/") => Type::Document,
        _ => Type::Unknown,
    }
}

/// What the sender reports while it works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The PIN to compare with the one the phone shows.
    Pin(String),
    /// The offer is with the phone's user.
    WaitingForAnswer,
    /// The phone's user accepted, and the PIN is not confirmed here yet: nothing goes out until it is.
    WaitingForConfirmation,
    /// The phone's user accepted and the PIN is confirmed here; the files are going out.
    Accepted,
    /// What carries the data: said right after [`Event::Accepted`], and again when the transfer moves. Over the local
    /// network it comes with the kind of this computer's adapter the connection runs over, when that is known.
    Medium(Medium, Option<Link>),
    /// The phone moved the transfer to a network both are on, and was reached there at this address: it gave the address
    /// itself, over the conversation it already had.
    OnNetwork(Ipv4Addr),
    /// How much of the total has been handed to the connection, and the file it was in.
    Progress { sent: u64, total: u64, file: String },
    /// A line for the log: how the move to another medium went, or how the transfer ended when that is unusual.
    Log(String),
}

/// Why the phone said no.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Declined,
    NotEnoughSpace,
    UnsupportedType,
    TimedOut,
}

/// How a send that did not fail ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Refused(Refusal),
    /// Cancelled here (`by_peer` false) or by the phone.
    Cancelled {
        by_peer: bool,
    },
    /// The phone accepted, but nobody confirmed the PIN here in time. None of the content went out, and the phone was
    /// told that the send is cancelled.
    NotConfirmed,
    /// Over BLE, with [`Config::leaves_ble`]: the phone accepted, and neither side had a way to move to Wi-Fi. None of
    /// the content went out, and the phone was told that the send is cancelled.
    NoFasterPath,
}

/// Opens the connection to a phone, trying its addresses in turn.
pub async fn connect(addresses: &[Ipv4Addr], port: u16) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the phone has no address");
    for address in addresses {
        match timeout(CONNECT_TIME, TcpStream::connect((*address, port))).await {
            Ok(Ok(stream)) => {
                // The frames are small and the conversation is a dialogue.
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(error)) => last = error,
            Err(_) => last = io::Error::new(io::ErrorKind::TimedOut, format!("no answer from {address}")),
        }
    }
    Err(last)
}

fn connection_request(config: &Config) -> Result<Vec<u8>, SharingError> {
    let nonce = i32::from_be_bytes(crypto::random::<4>().map_err(|_| protocol("no secure randomness available"))?);
    let metadata_key = crypto::random::<METADATA_KEY_LEN>().map_err(|_| protocol("no secure randomness available"))?;
    // The phone offers to move the transfer only to a medium listed here.
    let mediums = match config.medium {
        // A Quick Share send never runs over AWDL: nothing to move to.
        Medium::WifiLan | Medium::Awdl => Vec::new(),
        Medium::Bluetooth | Medium::Ble if config.hotspots || config.stick_wifi.is_some() => {
            vec![RequestMedium::WifiLan as i32, RequestMedium::WifiHotspot as i32]
        }
        Medium::Bluetooth | Medium::Ble => vec![RequestMedium::WifiLan as i32],
    };
    Ok(nc::OfflineFrame {
        version: Some(nc::offline_frame::Version::V1 as i32),
        v1: Some(nc::V1Frame {
            r#type: Some(nc::v1_frame::FrameType::ConnectionRequest as i32),
            connection_request: Some(nc::ConnectionRequestFrame {
                endpoint_id: Some(config.endpoint_id.clone()),
                // Newer protocol versions use the endpoint info, but the phone still rejects a request without a name
                // ("CONNECTION_REQUEST missing endpointName field").
                endpoint_name: Some(config.device_name.clone().into_bytes()),
                endpoint_info: Some(endpoint_info(&config.device_name, metadata_key)),
                nonce: Some(nonce),
                mediums,
                keep_alive_interval_millis: Some(KEEP_ALIVE_EVERY.as_millis() as i32),
                keep_alive_timeout_millis: Some(SILENCE_LIMIT.as_millis() as i32),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
    .encode_to_vec())
}

async fn read_plain<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, SharingError> {
    match timeout(HANDSHAKE_STEP, read_frame(stream, MAX_HANDSHAKE_FRAME_BYTES)).await {
        Ok(frame) => Ok(frame?),
        Err(_) => Err(SharingError::Silent),
    }
}

/// The clear part of the connection: request, key exchange, connection responses. Returns the PIN and the
/// channel that encrypts what follows.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    config: &Config,
) -> Result<(String, SecureChannel), SharingError> {
    write_frame(stream, &connection_request(config)?).await?;

    let (client, client_init) = Client::start().map_err(|error| protocol(format!("key exchange: {error}")))?;
    write_frame(stream, &client_init).await?;
    let server_init = read_plain(stream).await?;
    let (client_finish, session) =
        client.finish(&server_init).map_err(|error| protocol(format!("the key exchange failed: {error}")))?;
    write_frame(stream, &client_finish).await?;

    // Both sides send their connection response before anything is encrypted.
    write_frame(stream, &connection_response_accept()).await?;
    let response = read_plain(stream).await?;
    let accepted = nc::OfflineFrame::decode(response.as_slice())
        .ok()
        .and_then(|frame| frame.v1)
        .filter(|v1| v1.r#type == Some(nc::v1_frame::FrameType::ConnectionResponse as i32))
        .and_then(|v1| v1.connection_response)
        .ok_or_else(|| protocol("expected a connection response"))?;
    if accepted.response != Some(ResponseStatus::Accept as i32) {
        return Err(protocol("the phone refused the connection"));
    }
    Ok((session.pin(), session.channel))
}

/// A file with the ids it travels under.
struct Announced {
    file: LocalFile,
    payload_id: i64,
}

/// A text with the id it travels under.
struct AnnouncedText {
    text: OutgoingText,
    payload_id: i64,
}

fn text_type_of(kind: TextKind) -> ns::text_metadata::Type {
    use ns::text_metadata::Type;
    match kind {
        TextKind::Text => Type::Text,
        TextKind::Url => Type::Url,
        TextKind::Address => Type::Address,
        TextKind::Phone => Type::PhoneNumber,
    }
}

fn introduction(announced: &[Announced], texts: &[AnnouncedText]) -> Result<ns::Frame, SharingError> {
    let mut text_metadata = Vec::with_capacity(texts.len());
    for item in texts {
        text_metadata.push(ns::TextMetadata {
            text_title: Some(item.text.title.clone()),
            r#type: Some(text_type_of(item.text.kind) as i32),
            payload_id: Some(item.payload_id),
            size: Some(item.text.text.len() as i64),
            id: Some(random_payload_id()?),
            is_sensitive_text: Some(item.text.sensitive),
            ..Default::default()
        });
    }
    let mut metadata = Vec::with_capacity(announced.len());
    for item in announced {
        metadata.push(ns::FileMetadata {
            name: Some(item.file.name.clone()),
            r#type: Some(file_type_of(&item.file.mime) as i32),
            payload_id: Some(item.payload_id),
            size: Some(item.file.size as i64),
            mime_type: Some(item.file.mime.clone()),
            id: Some(random_payload_id()?),
            parent_folder: item.file.folder.clone(),
            ..Default::default()
        });
    }
    Ok(sharing_frame(ns::v1_frame::FrameType::Introduction, |v1| {
        v1.introduction = Some(ns::IntroductionFrame {
            file_metadata: metadata,
            text_metadata,
            start_transfer: Some(true),
            use_case: Some(ns::introduction_frame::SharingUseCase::NearbyShare as i32),
            ..Default::default()
        });
    }))
}

/// One chunk of a file. Every chunk carries the whole header, folder and date included, as Nearby Connections
/// writes it.
fn file_chunk(announced: &Announced, offset: u64, flags: i32, body: Bytes) -> nc::OfflineFrame {
    offline(nc::v1_frame::FrameType::PayloadTransfer, |v1| {
        v1.payload_transfer = Some(nc::PayloadTransferFrame {
            packet_type: Some(ptf::PacketType::Data as i32),
            payload_header: Some(ptf::PayloadHeader {
                id: Some(announced.payload_id),
                r#type: Some(ptf::payload_header::PayloadType::File as i32),
                total_size: Some(announced.file.size as i64),
                file_name: Some(announced.file.name.clone()),
                parent_folder: announced.file.folder.clone(),
                last_modified_timestamp_millis: announced.file.modified,
                ..Default::default()
            }),
            payload_chunk: Some(ptf::PayloadChunk {
                flags: Some(flags),
                offset: Some(offset as i64),
                body: Some(body),
                ..Default::default()
            }),
            control_message: None,
        });
    })
}

/// Where the files are in being sent: one chunk at a time, read from the disk as it goes out.
struct Streaming {
    files: Vec<Announced>,
    /// The texts, which go out after the files.
    texts: VecDeque<AnnouncedText>,
    /// The frames of a text that are ready to go: its body and the empty chunk that ends it.
    queued: VecDeque<nc::OfflineFrame>,
    index: usize,
    open: Option<File>,
    offset: u64,
    sent: u64,
    total: u64,
    reported: u64,
    events: mpsc::UnboundedSender<Event>,
    /// The size of the chunks read now: larger once the conversation runs over Wi-Fi.
    chunk: usize,
    /// The size of each file's first chunk: small over Bluetooth and BLE, so that the phone sees the file start at
    /// once ([`FIRST_CHUNK_BYTES`]); the usual chunk over Wi-Fi.
    first_chunk: usize,
}

impl Streaming {
    /// Whether every frame of every file and text has been handed out.
    fn is_done(&self) -> bool {
        self.queued.is_empty() && self.index == self.files.len() && self.texts.is_empty()
    }

    /// The next frame to send, or none when every file has gone out.
    async fn next_frame(&mut self) -> Result<Option<nc::OfflineFrame>, SharingError> {
        if let Some(frame) = self.queued.pop_front() {
            return Ok(Some(frame));
        }
        let Some(current) = self.files.get(self.index) else {
            // The files are out. A text goes as a bytes payload, as the sharing frames do: the whole body in one
            // chunk, then an empty chunk that ends it.
            let Some(item) = self.texts.pop_front() else { return Ok(None) };
            let kind = ptf::payload_header::PayloadType::Bytes;
            let body = item.text.text.into_bytes();
            let size = body.len() as i64;
            self.queued.push_back(payload_frame(item.payload_id, kind, size, size, LAST_CHUNK, Vec::new()));
            return Ok(Some(payload_frame(item.payload_id, kind, size, 0, 0, body)));
        };
        let size = current.file.size;
        let name = current.file.name.clone();
        let remaining = size - self.offset;
        let (body, flags) = if remaining == 0 {
            // Every file ends with an empty chunk that carries the last-chunk flag, as the phones do.
            (Vec::new(), LAST_CHUNK)
        } else {
            let file = match self.open.take() {
                Some(file) => file,
                None => File::open(&current.file.path).await?,
            };
            let file = self.open.insert(file);
            let chunk = if self.offset == 0 { self.first_chunk.min(self.chunk) } else { self.chunk };
            let mut body = vec![0u8; remaining.min(chunk as u64) as usize];
            // A file that shrank since it was offered cannot be completed: the phone was promised its size.
            file.read_exact(&mut body).await.map_err(|error| match error.kind() {
                io::ErrorKind::UnexpectedEof => {
                    protocol(format!("{} changed while it was being sent", current.file.name))
                }
                _ => error.into(),
            })?;
            (body, 0)
        };
        let length = body.len() as u64;
        let frame = file_chunk(current, self.offset, flags, body.into());
        self.offset += length;
        self.sent += length;
        if flags & LAST_CHUNK != 0 {
            self.index += 1;
            self.offset = 0;
            self.open = None;
        }
        if self.sent - self.reported >= REPORT_EVERY || (self.index == self.files.len() && self.sent != self.reported) {
            self.reported = self.sent;
            let _ = self.events.send(Event::Progress { sent: self.sent, total: self.total, file: name });
        }
        Ok(Some(frame))
    }
}

/// Where the conversation stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The paired-key frames are being exchanged.
    Pairing,
    /// The introduction is with the phone's user.
    Answering,
    /// The phone accepted, at `accepted`, and the PIN is not confirmed here yet: the content is held.
    Confirming { accepted: Instant },
    /// The files are going out.
    Sending,
    /// Everything is written; the phone hangs up once it has read it all.
    Finishing,
}

/// Connecting to the port the phone offered and introducing ourselves there; it yields the new connection, and the
/// phone's hotspot when it was joined for it.
type Attempt = Pin<Box<dyn Future<Output = Result<Moved, String>> + Send>>;

/// Starting this computer's hotspot, which takes a second or two off the async threads.
type Starting = Pin<Box<dyn Future<Output = Result<softap::Hosted, String>> + Send>>;

/// A connection opened for the move to Wi-Fi: the stream, the phone's hotspot when it was joined for it, ours when the
/// phone joined it, and how long each step took, for the log.
struct Moved {
    stream: TcpStream,
    joined: Option<hotspot::Held>,
    hosted: Option<softap::Hosted>,
    steps: String,
}

/// Where a move to Wi-Fi that the phone offered stands.
enum Upgrade {
    /// Nothing under way: the conversation runs where it started, or a move was given up.
    Idle,
    /// This computer's hotspot is starting, to be offered to the phone once it runs.
    Hosting { starting: Starting, started: Instant },
    /// The attempt runs beside the transfer, which goes on meanwhile. `medium` is the one offered, to name in a
    /// failure; `phone_done` notes that the phone's last frame on the old channel came already. `ours` says that the
    /// path is our hotspot, offered by us: the attempt waits for the phone there, and its failure is not the phone's
    /// offer to decline.
    Connecting { attempt: Attempt, medium: i32, phone_done: bool, started: Instant, ours: bool },
    /// Introduced, and our last frame on the old channel is out. Nothing may be written until the phone's last
    /// frame on the old channel has come and our "safe to close" has gone out after it, or the sequence numbers
    /// would reach the phone out of order.
    /// `local` is this computer's address on the new connection.
    Switching {
        new_reader: Option<ReadHalf<TcpStream>>,
        new_writer: Option<BoxedWriter>,
        safe_to_close_sent: bool,
        deadline: Instant,
        local: Option<IpAddr>,
    },
    /// The conversation runs over Wi-Fi.
    Done,
}

enum Written {
    Done,
    /// A cancellation arrived; `clean` says whether the frame in flight went out whole.
    Cancelled {
        clean: bool,
    },
}

/// Resolves when the send is cancelled. A sender that is dropped without cancelling cancels nothing.
async fn cancelled(cancel: &mut watch::Receiver<bool>) {
    said(cancel).await;
}

/// Resolves when the user has said it, by setting `signal` to true. One that is dropped without being set says nothing.
async fn said(signal: &mut watch::Receiver<bool>) {
    loop {
        if *signal.borrow_and_update() {
            return;
        }
        if signal.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Writes a frame, but lets a cancellation through when the phone does not read: it waits a little for the
/// frame to finish, since a half-written frame would make the connection unreadable for the phone.
async fn write_unless_cancelled(
    out: &mut Outgoing,
    frame: &nc::OfflineFrame,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Written, SharingError> {
    let write = out.send(frame);
    tokio::pin!(write);
    tokio::select! {
        biased;
        result = &mut write => result.map(|()| Written::Done),
        _ = cancelled(cancel) => match timeout(CANCEL_GRACE, &mut write).await {
            Ok(result) => result.map(|()| Written::Cancelled { clean: true }),
            Err(_) => Ok(Written::Cancelled { clean: false }),
        },
    }
}

/// Sends `files` to the phone at the other end of `stream` and reports on `events`. Setting `confirmed` to true says
/// that the PIN of [`Event::Pin`] is the one the phone shows: the files go only after that. Setting `cancel` to true
/// cancels the transfer.
pub async fn send<S>(
    stream: S,
    config: Config,
    files: Vec<LocalFile>,
    events: mpsc::UnboundedSender<Event>,
    confirmed: watch::Receiver<bool>,
    cancel: watch::Receiver<bool>,
) -> Result<Outcome, SharingError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    send_content(stream, config, Content { files, texts: Vec::new() }, events, confirmed, cancel).await
}

/// Sends `content`, files and texts, to the phone at the other end of `stream`; see [`send`].
pub async fn send_content<S>(
    mut stream: S,
    config: Config,
    content: Content,
    events: mpsc::UnboundedSender<Event>,
    mut confirmed: watch::Receiver<bool>,
    mut cancel: watch::Receiver<bool>,
) -> Result<Outcome, SharingError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if content.files.is_empty() && content.texts.is_empty() {
        return Err(protocol("nothing to send"));
    }
    // A text is held in memory and arrives whole, so it must fit what a receiver accepts (this program's
    // own limit, and the phones' sharing frames are of the same order).
    if content.texts.iter().any(|item| item.text.is_empty() || item.text.len() as i64 > MAX_PAYLOAD_BYTES) {
        return Err(protocol("a text that is empty or longer than a megabyte"));
    }
    let mut used = Vec::new();
    let mut fresh_id = || -> Result<i64, SharingError> {
        loop {
            let id = random_payload_id()?;
            if !used.contains(&id) {
                used.push(id);
                return Ok(id);
            }
        }
    };
    let mut announced = Vec::with_capacity(content.files.len());
    for file in content.files {
        announced.push(Announced { file, payload_id: fresh_id()? });
    }
    let mut announced_texts = VecDeque::with_capacity(content.texts.len());
    for text in content.texts {
        announced_texts.push_back(AnnouncedText { text, payload_id: fresh_id()? });
    }
    let introduction = introduction(&announced, announced_texts.make_contiguous())?;
    let total = announced.iter().map(|item| item.file.size).sum();

    // A cancel during the handshake ends the send at once: there is no encrypted channel yet to tell the phone over,
    // and closing the connection is what tells it. Without this, a phone that never answers would hold a cancelled
    // send for the whole handshake step and end it as failed.
    let (pin, channel) = tokio::select! {
        biased;
        _ = cancelled(&mut cancel) => return Ok(Outcome::Cancelled { by_peer: false }),
        shaken = handshake(&mut stream, &config) => shaken?,
    };
    let _ = events.send(Event::Pin(pin));

    let (reader, writer) = split(stream);
    let (frames, mut incoming) = mpsc::channel::<Incoming>(INBOX_FRAMES);
    let reader = spawn_reader(reader, 0, frames.clone(), FrameLimit::talk());
    let mut conversation = Conversation {
        out: Outgoing { writer: Box::new(writer), channel, plain: false },
        introduction,
        streaming: Streaming {
            files: announced,
            texts: announced_texts,
            queued: VecDeque::new(),
            index: 0,
            open: None,
            offset: 0,
            sent: 0,
            total,
            reported: 0,
            events: events.clone(),
            chunk: chunks_over(config.medium).0,
            first_chunk: chunks_over(config.medium).1,
        },
        events,
        log_budget: Mutex::new(LogBudget::new()),
        phase: Phase::Pairing,
        confirmed: false,
        deadline: Instant::now() + PAIRING_TIME,
        assembler: Assembler::default(),
        endpoint_id: config.endpoint_id,
        medium: config.medium,
        local: config.local,
        upgrade_networks: config.upgrade_networks,
        upgrade: Upgrade::Idle,
        hotspots: config.hotspots,
        stick_wifi: config.stick_wifi,
        leaves_ble: config.leaves_ble,
        content_began: false,
        joined: None,
        hotspot_tried: false,
        hotspot_host: config.hotspot_host,
        hosted: None,
        paths: OurPaths::default(),
        host_after: None,
        phone_mediums: None,
        plain_after_move: false,
        reads_plain: false,
        offer_awaited_until: None,
        offers: 0,
        old_writer: None,
        generation: 0,
        frames,
        reader,
    };
    conversation.run(&mut incoming, &mut confirmed, &mut cancel).await
}

struct Conversation {
    out: Outgoing,
    introduction: ns::Frame,
    streaming: Streaming,
    events: mpsc::UnboundedSender<Event>,
    log_budget: Mutex<LogBudget>,
    phase: Phase,
    /// Whether the user here has confirmed the PIN.
    confirmed: bool,
    /// When the current phase has gone on too long.
    deadline: Instant,
    /// "Bytes" payloads from the phone being assembled.
    assembler: Assembler,
    /// Ours, which introduces us on the connection the conversation moves to.
    endpoint_id: String,
    /// What carries the conversation now.
    medium: Medium,
    /// This computer's address on the connection that carries the conversation now, when it is a network one.
    local: Option<IpAddr>,
    /// See [`Config::upgrade_networks`].
    upgrade_networks: Option<Vec<Network>>,
    upgrade: Upgrade,
    /// See [`Config::hotspots`].
    hotspots: bool,
    /// See [`Config::stick_wifi`].
    stick_wifi: Option<stick_wifi::Service>,
    /// See [`Config::leaves_ble`].
    leaves_ble: bool,
    /// Whether any of the files and texts went out.
    content_began: bool,
    /// The phone's hotspot, while the conversation runs over it; dropping it leaves it (and brings this computer's
    /// Wi-Fi back when that one had joined).
    joined: Option<hotspot::Held>,
    /// Whether a hotspot of the phone's was tried in this send: one try only, so that a receiver cannot keep this
    /// computer off its own Wi-Fi by offering networks again and again.
    hotspot_tried: bool,
    /// See [`Config::hotspot_host`].
    hotspot_host: Option<softap::Host>,
    /// Our hotspot, while the conversation runs over it; dropping it stops it.
    hosted: Option<softap::Hosted>,
    /// Our hotspot, offered once at most in this send.
    paths: OurPaths,
    /// When our hotspot is offered if the phone offers nothing else meanwhile: set when a path of the phone's was
    /// declined or failed, so that the phone can first offer its next one.
    host_after: Option<Instant>,
    /// The mediums the phone says it can move the transfer to, once it has said so.
    phone_mediums: Option<Vec<i32>>,
    /// Whether the path being taken up drops the encryption: the phone's offer says so, and the phone then sends and
    /// expects plain frames on the new connection (a hotspot channel of type WIFI_HOTSPOT, not
    /// ENCRYPTED_WIFI_HOTSPOT, whatever the introduction said).
    plain_after_move: bool,
    /// Whether the frames read are plain: from the move to an unencrypted connection on.
    reads_plain: bool,
    /// Until when the files wait for the phone's offer to move to Wi-Fi (see [`OFFER_WAIT`]).
    offer_awaited_until: Option<Instant>,
    /// How many times the phone offered to move the conversation.
    offers: u32,
    /// The writer of the old channel, until the phone has confirmed that it may be closed.
    old_writer: Option<BoxedWriter>,
    /// The number of the channel being read, and the way to start reading a new one.
    generation: u32,
    frames: mpsc::Sender<Incoming>,
    reader: AbortOnDrop,
}

impl Conversation {
    async fn run(
        &mut self,
        incoming: &mut mpsc::Receiver<Incoming>,
        confirmed: &mut watch::Receiver<bool>,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Outcome, SharingError> {
        self.out.send_sharing(&paired_key_encryption()?).await?;
        if self.medium != Medium::WifiLan {
            // As a phone that sends does: once connected, say again where the conversation may move. The phone,
            // which receives, offers its path from what the sender says it can use.
            let mediums = if self.hotspots || self.stick_wifi.is_some() {
                vec![RetryMedium::WifiLan as i32, RetryMedium::WifiHotspot as i32]
            } else {
                vec![RetryMedium::WifiLan as i32]
            };
            self.out.send(&upgrade::retry(&mediums)).await?;
            let networks = self.upgrade_networks.clone().unwrap_or_else(upgrade::local_networks);
            let networks: Vec<String> = networks.iter().map(ToString::to_string).collect();
            self.log(format!(
                "sending over {}; the phone may move the transfer to Wi-Fi on a network of this computer ({})",
                self.medium.name(),
                if networks.is_empty() { "none".to_string() } else { networks.join(", ") }
            ));
        }

        let mut ticker = interval_at(Instant::now() + KEEP_ALIVE_EVERY, KEEP_ALIVE_EVERY);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut last_heard = Instant::now();

        loop {
            let switch_deadline = self.switch_deadline();
            let held_until = self.data_held_until();
            tokio::select! {
                biased;
                _ = cancelled(cancel) => return Ok(self.cancel_here(true, incoming).await),
                _ = said(confirmed), if !self.confirmed => {
                    self.confirmed = true;
                    if let Phase::Confirming { accepted } = self.phase {
                        self.start_sending(accepted);
                    }
                }
                frame = incoming.recv() => {
                    // Never none while `frames` is kept; the reader reports the end of the stream as an error.
                    let Some((generation, frame)) = frame else { return self.hung_up() };
                    // What a replaced channel still delivers (its end, for one) is not for us.
                    if generation != self.generation {
                        continue;
                    }
                    let sealed = match frame {
                        Ok(sealed) => sealed,
                        // The phone hung up: that is how a finished transfer ends, and anything else is a failure.
                        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return self.hung_up(),
                        Err(error) => return Err(error.into()),
                    };
                    last_heard = Instant::now();
                    let plain = if self.reads_plain { Bytes::from(sealed) } else { self.out.channel.open(Bytes::from(sealed))? };
                    let frame = nc::OfflineFrame::decode(plain)
                        .map_err(|_| protocol("a frame that is not an offline frame"))?;
                    if let Some(outcome) = self.on_offline(frame).await? {
                        return Ok(outcome);
                    }
                }
                step = upgrade_step(&mut self.upgrade), if matches!(self.upgrade, Upgrade::Connecting { .. } | Upgrade::Hosting { .. }) => {
                    match step {
                        Step::Connected(connected) => self.on_upgrade_attempt(connected).await?,
                        Step::Started(hosted) => self.on_hotspot_started(hosted).await?,
                    }
                }
                _ = sleep_until(self.host_after.unwrap_or_else(Instant::now)), if self.host_after.is_some() && self.phase == Phase::Sending => {
                    self.host_after = None;
                    self.offer_our_hotspot("the phone has no other path to offer");
                }
                _ = sleep_until(switch_deadline), if matches!(self.upgrade, Upgrade::Switching { .. }) => {
                    return Err(protocol("the move to Wi-Fi did not complete"));
                }
                _ = sleep_until(self.deadline) => return self.out_of_time(incoming).await,
                _ = ticker.tick() => {
                    if last_heard.elapsed() > SILENCE_LIMIT {
                        return Err(SharingError::Silent);
                    }
                    // Writing now would put a frame on the new channel before the old one is closed.
                    if !self.writes_are_held() {
                        self.out.send(&keep_alive()).await?;
                    }
                }
                _ = sleep_until(held_until.unwrap_or_else(Instant::now)), if held_until.is_some() => {
                    if self.offer_awaited_until.is_some_and(|until| Instant::now() >= until) {
                        self.no_offer_came();
                    }
                }
                _ = std::future::ready(()), if self.phase == Phase::Sending && !self.writes_are_held() && held_until.is_none() => {
                    if self.better_elsewhere() {
                        self.log("no way to Wi-Fi was found, and this is too much for Bluetooth LE alone; ending here");
                        self.cancel_here(true, incoming).await;
                        return Ok(Outcome::NoFasterPath);
                    }
                    self.content_began = true;
                    match self.streaming.next_frame().await? {
                        Some(frame) => match timeout(SILENCE_LIMIT, write_unless_cancelled(&mut self.out, &frame, cancel)).await {
                            Ok(written) => {
                                if let Written::Cancelled { clean } = written? {
                                    return Ok(self.cancel_here(clean, incoming).await);
                                }
                                // At once, not on the next round: the phone may hang up as soon as it has the last
                                // frame, and frames from the phone are looked at first.
                                if self.streaming.is_done() {
                                    self.finish();
                                }
                            }
                            Err(_) => return Err(SharingError::Silent),
                        },
                        None => self.finish(),
                    }
                }
            }
        }
    }

    /// A line for the log, within the conversation's budget: many of them are the phone's doing.
    fn log(&self, line: impl Into<String>) {
        let admitted = self.log_budget.lock().unwrap_or_else(PoisonError::into_inner).admit(line.into());
        if let Some(line) = admitted {
            let _ = self.events.send(Event::Log(line));
        }
    }

    /// The phone accepted, at `accepted`, and the PIN is confirmed: from now on the files and the texts go out. Nothing
    /// else starts them.
    fn start_sending(&mut self, accepted: Instant) {
        self.phase = Phase::Sending;
        self.deadline = Instant::now() + NEVER;
        let _ = self.events.send(Event::Accepted);
        let _ = self.events.send(Event::Medium(self.medium, self.link()));
        if self.medium != Medium::WifiLan && self.offers == 0 {
            // The phone offers its path from its own accept on, so the time the PIN took counts.
            let until = accepted + OFFER_WAIT;
            if until > Instant::now() {
                self.offer_awaited_until = Some(until);
            } else {
                self.no_offer_came();
            }
        }
    }

    /// The phone has had its time to offer a move to Wi-Fi: the files go where they are, or to our hotspot.
    fn no_offer_came(&mut self) {
        self.offer_awaited_until = None;
        self.log(format!(
            "no offer to move to Wi-Fi within {} s; sending over {}",
            OFFER_WAIT.as_secs(),
            self.medium.name()
        ));
        self.offer_our_hotspot("the phone offered no path");
    }

    /// Whether the send should end here for the caller to start it over Bluetooth classic (see [`Config::leaves_ble`]):
    /// nothing moves it to Wi-Fi, none of it went out yet, and it is more than BLE carries in a short time.
    fn better_elsewhere(&self) -> bool {
        self.leaves_ble
            && !self.content_began
            && self.medium == Medium::Ble
            && matches!(self.upgrade, Upgrade::Idle)
            && self.streaming.total > BLE_ENOUGH
    }

    /// Everything is written: from now on the phone's hanging up ends the transfer well.
    fn finish(&mut self) {
        self.phase = Phase::Finishing;
        self.deadline = Instant::now() + FINISH_TIME;
    }

    /// The connection ended from the phone's side.
    fn hung_up(&self) -> Result<Outcome, SharingError> {
        match self.phase {
            Phase::Finishing => {
                if self.medium != Medium::WifiLan && self.offers == 0 {
                    self.log(
                        "the phone did not offer to move the transfer to Wi-Fi: it offers only when it is on a Wi-Fi                          network from which it can reach this computer",
                    );
                }
                Ok(Outcome::Completed)
            }
            _ => Err(protocol("the phone ended the connection before the transfer was done")),
        }
    }

    async fn out_of_time(&mut self, incoming: &mut mpsc::Receiver<Incoming>) -> Result<Outcome, SharingError> {
        match self.phase {
            // Everything was written long ago, and the phone, which keeps the connection alive, has reported no
            // trouble: by now the data is with it. It just does not hang up, so we do it for both.
            Phase::Finishing => {
                self.log(format!(
                    "the phone did not end the connection within {} s of the last byte; ending it here",
                    FINISH_TIME.as_secs()
                ));
                if !self.writes_are_held() {
                    let _ = self.out.send(&disconnection()).await;
                }
                Ok(Outcome::Completed)
            }
            Phase::Answering => {
                self.say_cancel(true).await;
                Ok(Outcome::Refused(Refusal::TimedOut))
            }
            Phase::Confirming { .. } => {
                self.cancel_here(true, incoming).await;
                Ok(Outcome::NotConfirmed)
            }
            _ => Err(protocol("the phone did not answer in time")),
        }
    }

    /// Tells the phone we are stopping, so that it can show the transfer as cancelled rather than broken.
    async fn say_cancel(&mut self, clean: bool) {
        // In the middle of a move, a frame would reach the phone out of order: it sees the connection close instead.
        if !clean || self.writes_are_held() {
            return;
        }
        // The phone may be gone already, and then there is nobody to tell.
        let cancel = sharing_frame(ns::v1_frame::FrameType::Cancel, |_| {});
        let _ = self.out.send_sharing(&cancel).await;
        let _ = self.out.send(&disconnection()).await;
    }

    /// Our side cancels: the phone is told, and given a moment to hang up, so that what we said reaches it before our
    /// end closes. Whatever it still sends meanwhile is let go.
    async fn cancel_here(&mut self, clean: bool, incoming: &mut mpsc::Receiver<Incoming>) -> Outcome {
        self.say_cancel(clean).await;
        let _ = timeout(CANCEL_LINGER, async {
            while let Some((_, frame)) = incoming.recv().await {
                if frame.is_err() {
                    break;
                }
            }
        })
        .await;
        Outcome::Cancelled { by_peer: false }
    }

    async fn on_offline(&mut self, frame: nc::OfflineFrame) -> Result<Option<Outcome>, SharingError> {
        use nc::v1_frame::FrameType;
        let Some(v1) = frame.v1 else { return Ok(None) };
        match v1.r#type.and_then(|kind| FrameType::try_from(kind).ok()) {
            Some(FrameType::Disconnection) => self.hung_up().map(Some),
            Some(FrameType::PayloadTransfer) => match v1.payload_transfer {
                Some(transfer) => self.on_payload(transfer).await,
                None => Ok(None),
            },
            Some(FrameType::BandwidthUpgradeNegotiation) => {
                if let Some(negotiation) = v1.bandwidth_upgrade_negotiation {
                    self.on_negotiation(negotiation).await?;
                }
                Ok(None)
            }
            Some(FrameType::BandwidthUpgradeRetry) => {
                let supported = v1.bandwidth_upgrade_retry.map(|retry| retry.supported_medium).unwrap_or_default();
                let mut mediums: Vec<String> = supported
                    .iter()
                    .copied()
                    .take(MAX_MEDIUMS_SHOWN)
                    .map(|m| RetryMedium::try_from(m).map_or_else(|_| format!("medium {m}"), |m| format!("{m:?}")))
                    .collect();
                if supported.len() > MAX_MEDIUMS_SHOWN {
                    mediums.push(format!("and {} more", supported.len() - MAX_MEDIUMS_SHOWN));
                }
                self.log(format!("the phone says it can move the transfer to: {}", mediums.join(", ")));
                self.phone_mediums = Some(supported);
                Ok(None)
            }
            // Keep-alives, and the rest of what a phone may say that changes nothing here.
            _ => Ok(None),
        }
    }

    async fn on_payload(&mut self, frame: nc::PayloadTransferFrame) -> Result<Option<Outcome>, SharingError> {
        use ptf::control_message::EventType;
        match frame.packet_type.and_then(|kind| ptf::PacketType::try_from(kind).ok()) {
            Some(ptf::PacketType::Control) => {
                let event = frame
                    .control_message
                    .and_then(|control| control.event)
                    .and_then(|event| EventType::try_from(event).ok());
                if matches!(event, Some(EventType::PayloadCanceled | EventType::PayloadError)) {
                    return Err(protocol("the phone gave up on a payload"));
                }
                return Ok(None);
            }
            Some(ptf::PacketType::Data) => {}
            _ => return Ok(None),
        }
        let (Some(header), Some(chunk)) = (frame.payload_header, frame.payload_chunk) else {
            return Err(protocol("a data packet without a header or a chunk"));
        };
        // Files never come from the phone in this direction; only its sharing frames matter.
        if header.r#type != Some(ptf::payload_header::PayloadType::Bytes as i32) {
            return Ok(None);
        }
        let id = header.id.ok_or_else(|| protocol("a payload without an id"))?;
        let last = chunk.flags.unwrap_or(0) & LAST_CHUNK != 0;
        let body = chunk.body.unwrap_or_default();
        let assembled = self.assembler.push(
            id,
            header.total_size.unwrap_or(0),
            MAX_PAYLOAD_BYTES,
            chunk.offset.unwrap_or(0),
            last,
            body,
        )?;
        let Some(complete) = assembled.filter(|complete| !complete.is_empty()) else { return Ok(None) };
        let frame = ns::Frame::decode(complete).map_err(|_| protocol("a sharing frame that does not parse"))?;
        self.on_sharing(frame).await
    }

    async fn on_sharing(&mut self, frame: ns::Frame) -> Result<Option<Outcome>, SharingError> {
        use ns::connection_response_frame::Status;
        use ns::v1_frame::FrameType;
        let Some(v1) = frame.v1 else { return Ok(None) };
        match v1.r#type.and_then(|kind| FrameType::try_from(kind).ok()) {
            Some(FrameType::PairedKeyEncryption) => self.out.send_sharing(&paired_key_result()).await?,
            // The phone is done pairing: the offer can go out.
            Some(FrameType::PairedKeyResult) if self.phase == Phase::Pairing => {
                self.out.send_sharing(&self.introduction.clone()).await?;
                self.phase = Phase::Answering;
                self.deadline = Instant::now() + ANSWER_TIME;
                let _ = self.events.send(Event::WaitingForAnswer);
            }
            Some(FrameType::Response) if self.phase == Phase::Answering => {
                let status = v1
                    .connection_response
                    .and_then(|response| response.status)
                    .and_then(|status| Status::try_from(status).ok());
                match status {
                    Some(Status::Accept) => {
                        let accepted = Instant::now();
                        if self.confirmed {
                            self.start_sending(accepted);
                        } else {
                            self.phase = Phase::Confirming { accepted };
                            self.deadline = accepted + CONFIRM_TIME;
                            let _ = self.events.send(Event::WaitingForConfirmation);
                        }
                    }
                    Some(Status::NotEnoughSpace) => return self.refused(Refusal::NotEnoughSpace).await,
                    Some(Status::UnsupportedAttachmentType) => return self.refused(Refusal::UnsupportedType).await,
                    Some(Status::TimedOut) => return self.refused(Refusal::TimedOut).await,
                    _ => return self.refused(Refusal::Declined).await,
                }
            }
            Some(FrameType::Cancel) => return Ok(Some(Outcome::Cancelled { by_peer: true })),
            _ => {}
        }
        Ok(None)
    }

    /// The phone said no; it is polite to hang up.
    async fn refused(&mut self, why: Refusal) -> Result<Option<Outcome>, SharingError> {
        if !self.writes_are_held() {
            let _ = self.out.send(&disconnection()).await;
        }
        Ok(Some(Outcome::Refused(why)))
    }

    // ---- The move to Wi-Fi ----

    /// True from our "last write" until the old channel is closed: nothing but the closing frames is written. Between
    /// "last write" and "safe to close" a frame would reach the phone out of order; after, the phone does not read the
    /// new channel until the old one is closed (Google's `RunUpgradeProtocol` pauses it for as long), so data written
    /// there would fill its buffers, block us, and keep us from reading the phone's "safe to close": both sides would
    /// wait for each other.
    fn writes_are_held(&self) -> bool {
        matches!(self.upgrade, Upgrade::Switching { .. })
    }

    /// True between our "last write" and our "safe to close".
    fn safe_to_close_owed(&self) -> bool {
        matches!(self.upgrade, Upgrade::Switching { safe_to_close_sent: false, .. })
    }

    /// Until when the files wait, if they do: for the phone's offer to move, or for a move under way (not past
    /// [`MOVE_WAIT`]), so that the frames of the move are not queued behind them on Bluetooth. A send that may still go
    /// another way waits for the offer of our hotspot too, since it cannot leave once its content went out.
    fn data_held_until(&self) -> Option<Instant> {
        let now = Instant::now();
        let until = match &self.upgrade {
            Upgrade::Hosting { started, .. } | Upgrade::Connecting { started, .. } => Some(*started + MOVE_WAIT),
            Upgrade::Idle if self.leaves_ble && !self.content_began && self.medium == Medium::Ble => {
                self.offer_awaited_until.or(self.host_after)
            }
            Upgrade::Idle => self.offer_awaited_until,
            _ => None,
        };
        until.filter(|until| *until > now)
    }

    fn switch_deadline(&self) -> Instant {
        match &self.upgrade {
            Upgrade::Switching { deadline, .. } => *deadline,
            _ => Instant::now() + NEVER,
        }
    }

    async fn on_negotiation(&mut self, negotiation: nc::BandwidthUpgradeNegotiationFrame) -> Result<(), SharingError> {
        let Some(event) = negotiation.event_type.and_then(|event| UpgradeEvent::try_from(event).ok()) else {
            return Ok(());
        };
        match event {
            UpgradeEvent::UpgradePathAvailable => {
                self.on_path_offered(negotiation.upgrade_path_info.unwrap_or_default()).await
            }
            UpgradeEvent::LastWriteToPriorChannel => self.on_phone_last_write().await,
            UpgradeEvent::SafeToClosePriorChannel => self.on_phone_safe_to_close().await,
            // The phone cannot use our hotspot: it is stopped (dropping the attempt drops it), and the transfer stays.
            UpgradeEvent::UpgradeFailure
                if matches!(self.upgrade, Upgrade::Hosting { .. } | Upgrade::Connecting { ours: true, .. }) =>
            {
                self.upgrade = Upgrade::Idle;
                self.log(format!("the phone could not join our hotspot; staying on {}", self.medium.name()));
                Ok(())
            }
            // What a client sends (its introduction, a failure) has no business coming from the phone here.
            other => {
                self.log(format!("the phone sent {other:?} about moving the transfer; nothing to do"));
                Ok(())
            }
        }
    }

    /// The phone offers to move the conversation. Wi-Fi LAN on a network of this computer and the phone's own hotspot
    /// are taken up, and only between the introduction and the last byte: before, the pairing still has frames of
    /// ours to write, which the hand-over would hold up; after, there is nothing left to move. Anything else is
    /// declined, so that the phone stops waiting for us.
    async fn on_path_offered(&mut self, info: UpgradePathInfo) -> Result<(), SharingError> {
        self.offers += 1;
        self.offer_awaited_until = None;
        self.host_after = None;
        let medium = info.medium.unwrap_or(0);
        let named =
            OfferedMedium::try_from(medium).map_or_else(|_| format!("medium {medium}"), |medium| format!("{medium:?}"));
        // A second offer while one is being taken up, or after the move, is not answered: an answer would be read
        // as being about the first.
        if !matches!(self.upgrade, Upgrade::Idle) {
            self.log(format!("the phone offered {named} again; ignored"));
            return Ok(());
        }
        let hotspot = medium == OfferedMedium::WifiHotspot as i32 && (self.hotspots || self.stick_wifi.is_some());
        let refusal = if medium != OfferedMedium::WifiLan as i32 && !hotspot {
            Some(format!("the phone offered to move the transfer to {named}, which this computer does not join"))
        } else if hotspot && self.hotspot_tried {
            Some("the phone offered its hotspot again; one try per send".to_string())
        } else if self.medium == Medium::WifiLan {
            Some("the phone offered to move the transfer to the network it already runs on".to_string())
        } else if self.phase == Phase::Pairing {
            Some("the phone offered to move the transfer before the files were offered to it".to_string())
        } else if self.phase == Phase::Finishing {
            Some("the phone offered to move the transfer after everything was sent".to_string())
        } else {
            None
        };
        if let Some(refusal) = refusal {
            return self.decline(medium, refusal).await;
        }
        let wants_ack = info.supports_client_introduction_ack.unwrap_or(false);
        // The encryption is dropped only on the phone's hotspot, a WPA2 network of the two devices alone (so one with a
        // password), and only when the phone offered to: our introduction says whether we agree, and the phone keeps it
        // unless both do. On a shared network (Wi-Fi LAN), or an open one, the frames stay encrypted, so nobody else on
        // it reads the files or forges the phone's answers.
        let protected = upgrade::hotspot_of(&info).is_some_and(|offer| !offer.password.is_empty());
        let plain = hotspot && protected && info.supports_disabling_encryption.unwrap_or(false);
        self.plain_after_move = plain;
        if plain {
            self.log("the phone's offer drops the encryption on its hotspot (the network itself is protected)");
        }
        if hotspot {
            let Some(offer) = upgrade::hotspot_of(&info) else {
                return self
                    .decline(medium, "the phone offered a hotspot without a valid network or address".to_string())
                    .await;
            };
            self.hotspot_tried = true;
            let stick = self.stick_wifi.clone().zip(
                stick_wifi::usable_frequency(offer.frequency, self.medium == Medium::Ble)
                    .filter(|_| !offer.password.is_empty()),
            );
            let how = match (&stick, self.hotspots) {
                (Some(_), true) => "the stick's Wi-Fi joins it (this computer's Wi-Fi only if the stick cannot)",
                (Some(_), false) => "the stick's Wi-Fi joins it, this computer's Wi-Fi stays on its network",
                (None, _) => "this computer's Wi-Fi leaves its network for the transfer (back when it ends) to join it",
            };
            if stick.is_none() && !self.hotspots {
                return self.decline(medium, "the stick's Wi-Fi cannot join this hotspot, and this computer's Wi-Fi may not leave its network".into()).await;
            }
            self.log(format!(
                "the phone offered its hotspot {}; {how}, then connects to {:?}",
                crate::peer_text::clean(&offer.ssid, 32),
                offer.targets
            ));
            let route = Route { stick, adapter: self.hotspots };
            let attempt = Box::pin(join_and_introduce(offer, route, self.endpoint_id.clone(), wants_ack, plain));
            self.upgrade =
                Upgrade::Connecting { attempt, medium, phone_done: false, started: Instant::now(), ours: false };
            return Ok(());
        }
        let networks = self.upgrade_networks.clone().unwrap_or_else(upgrade::local_networks);
        let targets: Vec<SocketAddrV4> = upgrade::wifi_lan_targets(&info)
            .into_iter()
            .filter(|target| networks.iter().any(|network| network.contains(*target.ip())))
            .take(MAX_UPGRADE_TARGETS)
            .collect();
        if targets.is_empty() {
            let refusal = format!(
                "the phone offered to move the transfer to {}, not on a local network of this computer",
                upgrade::offered_addresses(&info)
            );
            return self.decline(medium, refusal).await;
        }
        self.log(format!("the phone offered to move the transfer to Wi-Fi; connecting to {targets:?}"));
        let endpoint_id = self.endpoint_id.clone();
        let attempt = Box::pin(async move {
            let (stream, steps) = connect_and_introduce(targets, None, endpoint_id, wants_ack, plain).await?;
            Ok(Moved { stream, joined: None, hosted: None, steps })
        });
        self.upgrade = Upgrade::Connecting { attempt, medium, phone_done: false, started: Instant::now(), ours: false };
        Ok(())
    }

    /// Tells the phone that the path it offered is not taken, and why in the log. Our hotspot is offered after a
    /// while if the phone offers nothing else meanwhile.
    async fn decline(&mut self, medium: i32, why: String) -> Result<(), SharingError> {
        self.log(format!("{why}; staying on {}", self.medium.name()));
        self.out.send(&upgrade::failure(medium)).await?;
        if self.may_host() {
            self.host_after = Some(Instant::now() + OFFER_WAIT);
        }
        Ok(())
    }

    /// Whether our hotspot may still be offered in this send: there is a host, it was not offered yet, the transfer
    /// runs over Bluetooth, and the phone did not say that it cannot use a hotspot.
    fn may_host(&self) -> bool {
        let hotspot = RetryMedium::WifiHotspot as i32;
        let phone_joins = self.phone_mediums.as_ref().is_none_or(|mediums| mediums.contains(&hotspot));
        self.hotspot_host.is_some() && !self.paths.hotspot_offered() && self.medium != Medium::WifiLan && phone_joins
    }

    /// Starts our hotspot, to offer it to the phone once it runs, if nothing is being moved, the files are going out
    /// and enough of them is left to be worth the move. The files wait meanwhile, so that the frames of the move do
    /// not queue up behind them on Bluetooth (up to [`MOVE_WAIT`]).
    fn offer_our_hotspot(&mut self, why: &str) {
        let left = self.streaming.total.saturating_sub(self.streaming.sent);
        if !self.may_host()
            || !matches!(self.upgrade, Upgrade::Idle)
            || self.phase != Phase::Sending
            || left < UPGRADE_THRESHOLD_BYTES
        {
            return;
        }
        let Some(host) = self.hotspot_host.clone() else { return };
        if !self.paths.claim_hotspot() {
            return;
        }
        self.log(format!("{why}; starting this computer's hotspot to offer it to the phone"));
        let starting = Box::pin(start_hotspot(host));
        self.upgrade = Upgrade::Hosting { starting, started: Instant::now() };
    }

    /// Our hotspot runs, or did not start. Running, it is offered with a port on it, and the phone is waited for
    /// there ([`welcome`]); the conversation stays encrypted on the new connection whatever the phone can do.
    async fn on_hotspot_started(&mut self, result: Result<softap::Hosted, String>) -> Result<(), SharingError> {
        let Upgrade::Hosting { started, .. } = std::mem::replace(&mut self.upgrade, Upgrade::Idle) else {
            return Ok(());
        };
        let hosted = match result {
            Ok(hosted) => hosted,
            Err(reason) => {
                self.log(format!(
                    "could not host a hotspot for the phone ({reason}); staying on {}",
                    self.medium.name()
                ));
                return Ok(());
            }
        };
        let listener =
            match offer_hosted(&mut self.out, &hosted.ssid, &hosted.password, hosted.address, started).await? {
                Ok((listener, line)) => {
                    self.log(line);
                    listener
                }
                Err(why) => {
                    self.log(format!("{why}; staying on {}", self.medium.name()));
                    return Ok(());
                }
            };
        self.plain_after_move = false;
        let attempt = Box::pin(welcome(listener, hosted));
        let medium = OfferedMedium::WifiHotspot as i32;
        self.upgrade = Upgrade::Connecting { attempt, medium, phone_done: false, started, ours: true };
        Ok(())
    }

    /// The attempt to connect ended. On success our last frame goes out on the old channel and the hand-over
    /// starts; on failure the phone is told, and the transfer stays where it is.
    async fn on_upgrade_attempt(&mut self, result: Result<Moved, String>) -> Result<(), SharingError> {
        let Upgrade::Connecting { medium, phone_done, started, ours, .. } =
            std::mem::replace(&mut self.upgrade, Upgrade::Idle)
        else {
            return Ok(());
        };
        self.log(format!("the attempt to move took {} ms", started.elapsed().as_millis()));
        let stream = match result {
            Ok(Moved { stream, joined, hosted, steps }) => {
                self.log(format!("the new connection: {steps}"));
                match &joined {
                    Some(hotspot::Held::Adapter(joined)) => self.log(format!(
                        "on the phone's hotspot after {} ms ({} connection request{}); this computer's Wi-Fi goes back to \
                         its own networks when the send ends",
                        joined.took.as_millis(),
                        joined.asked,
                        if joined.asked == 1 { "" } else { "s" }
                    )),
                    Some(hotspot::Held::Stick { .. }) => {
                        self.log("on the phone's hotspot with the stick's Wi-Fi; it leaves the hotspot when the send ends")
                    }
                    None => {}
                }
                if hosted.is_some() {
                    self.log("the phone joined our hotspot; it stops when the send ends");
                }
                self.joined = joined;
                self.hosted = hosted;
                stream
            }
            // Our offer was not taken up: the phone has nothing to be told, and the hotspot is stopped.
            Err(reason) if ours => {
                self.log(format!("{reason}; staying on {}", self.medium.name()));
                return Ok(());
            }
            Err(reason) => return self.decline(medium, format!("the move to Wi-Fi failed ({reason})")).await,
        };
        if let (true, Ok(SocketAddr::V4(phone))) = (medium == OfferedMedium::WifiLan as i32, stream.peer_addr()) {
            let _ = self.events.send(Event::OnNetwork(*phone.ip()));
        }
        let local = stream.local_addr().ok().map(|address| address.ip());
        let (new_reader, new_writer) = split(stream);
        self.out.send(&upgrade::last_write()).await?;
        self.log("our last frame on the old channel is out; waiting for the phone's");
        self.upgrade = Upgrade::Switching {
            new_reader: Some(new_reader),
            new_writer: Some(Box::new(new_writer)),
            safe_to_close_sent: false,
            deadline: Instant::now() + SWITCH_TIME,
            local,
        };
        self.log("connected over Wi-Fi; moving the transfer");
        if phone_done {
            self.on_phone_last_write().await?;
        }
        Ok(())
    }

    /// The phone will not write on the old channel any more: say that we will not read it either, and write on the
    /// new one from now on. It may say so before our attempt to connect has ended; that is remembered.
    async fn on_phone_last_write(&mut self) -> Result<(), SharingError> {
        if let Upgrade::Connecting { phone_done, .. } = &mut self.upgrade {
            *phone_done = true;
            self.log("the phone's last frame on the old channel came before the new connection was ready");
            return Ok(());
        }
        if !self.safe_to_close_owed() {
            return Ok(());
        }
        self.log("the phone's last frame on the old channel came; telling it that the old channel may close");
        self.out.send(&upgrade::safe_to_close()).await?;
        if let Upgrade::Switching { new_writer, safe_to_close_sent, .. } = &mut self.upgrade {
            if let Some(new_writer) = new_writer.take() {
                self.old_writer = Some(std::mem::replace(&mut self.out.writer, new_writer));
                self.out.plain = self.plain_after_move;
            }
            *safe_to_close_sent = true;
        }
        Ok(())
    }

    /// The old channel is finished on both sides: close it, and read the new one from here on.
    async fn on_phone_safe_to_close(&mut self) -> Result<(), SharingError> {
        match std::mem::replace(&mut self.upgrade, Upgrade::Idle) {
            Upgrade::Switching { new_reader: Some(new_reader), safe_to_close_sent: true, local, .. } => {
                self.finish_switch(new_reader, local).await;
                Ok(())
            }
            // Nothing was being moved: there is nothing to close.
            state @ (Upgrade::Idle | Upgrade::Done) => {
                self.upgrade = state;
                Ok(())
            }
            state => {
                self.upgrade = state;
                self.log("the phone said the old channel may close before we had said the same");
                Err(protocol("the phone closed the old channel before the move was ready"))
            }
        }
    }

    /// The old channel is done and closed, and reading goes on on the new one.
    async fn finish_switch(&mut self, new_reader: ReadHalf<TcpStream>, local: Option<IpAddr>) {
        if let Some(old) = self.old_writer.take() {
            close_old_channel(old).await;
        }
        self.generation += 1;
        // Replacing the reader drops the old one, which stops it.
        self.reader = spawn_reader(new_reader, self.generation, self.frames.clone(), FrameLimit::talk());
        self.reads_plain = self.plain_after_move;
        self.upgrade = Upgrade::Done;
        self.medium = Medium::WifiLan;
        self.local = local;
        (self.streaming.chunk, self.streaming.first_chunk) = chunks_over(Medium::WifiLan);
        self.log("the transfer now runs over Wi-Fi");
        // Before the files may go, the medium is told when they start.
        if matches!(self.phase, Phase::Sending | Phase::Finishing) {
            let _ = self.events.send(Event::Medium(self.medium, self.link()));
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
}

/// What ended in a move to Wi-Fi under way.
enum Step {
    /// The attempt to connect, or to be connected to.
    Connected(Result<Moved, String>),
    /// The start of our hotspot.
    Started(Result<softap::Hosted, String>),
}

/// Waits for the attempt to move to Wi-Fi, or for our hotspot to start; it only runs while one of them does.
async fn upgrade_step(upgrade: &mut Upgrade) -> Step {
    match upgrade {
        Upgrade::Connecting { attempt, .. } => Step::Connected(attempt.await),
        Upgrade::Hosting { starting, .. } => Step::Started(starting.await),
        // The caller only polls this while there is one.
        _ => std::future::pending().await,
    }
}

/// Waits on our hotspot for the phone: the first connection to the port that introduces itself is answered with the
/// acknowledgement and carries the conversation from then on. The phone's endpoint id is not known on this side, so
/// any introduction counts: only a device that has the hotspot's password, which went to the phone alone over the
/// encrypted channel, can be on that network, and the conversation stays encrypted with the session's keys there. A
/// connection that says nothing in time is dropped and the next one waited for. The hotspot lives in the result,
/// and stops if the phone does not come within [`UPGRADE_OFFER_TIME`].
async fn welcome(listener: TcpListener, hosted: softap::Hosted) -> Result<Moved, String> {
    let started = Instant::now();
    let arrival = async {
        loop {
            let (stream, from) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(_) => {
                    // Typically too many open files: waiting a little keeps this from becoming a busy loop.
                    tokio::time::sleep(ACCEPT_RETRY).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let Visitor { mut stream, endpoint_id } = introduce(stream).await;
            let Some(endpoint_id) = endpoint_id else { continue };
            let ack = upgrade::introduction_ack().encode_to_vec();
            if write_frame(&mut stream, &ack).await.is_err() {
                continue;
            }
            return (stream, from, endpoint_id);
        }
    };
    match timeout(UPGRADE_OFFER_TIME, arrival).await {
        Ok((stream, from, endpoint_id)) => {
            let steps = format!(
                "the phone ({}) connected from {from} and introduced itself {} ms after the offer",
                crate::peer_text::clean(&endpoint_id, 8),
                started.elapsed().as_millis()
            );
            Ok(Moved { stream, joined: None, hosted: Some(hosted), steps })
        }
        Err(_) => Err(format!("the phone did not come to our hotspot within {} s", UPGRADE_OFFER_TIME.as_secs())),
    }
}

/// Joins the phone's hotspot (which takes seconds, off the async threads) and then connects and introduces us there:
/// from the address the joining Wi-Fi got on the hotspot, to the phone's addresses on that network alone, so that the
/// connection cannot go to a host on another network of this computer's. If anything fails, the [`hotspot::Joined`]
/// is dropped and the computer's Wi-Fi goes back where it was.
///
/// This is where the Wi-Fi that joins is chosen: a taken stick's Wi-Fi first, through the
/// radio service, so that the computer stays on its network; then, only if the user allows it (`Config::hotspots`),
/// the computer's own adapter, which leaves its network for the transfer; otherwise the move is given up and the
/// transfer stays on Bluetooth.
async fn join_and_introduce(
    offer: upgrade::Hotspot,
    route: Route,
    endpoint_id: String,
    wants_ack: bool,
    plain: bool,
) -> Result<Moved, String> {
    let gateway = *offer.targets[0].ip();
    let mut stick_failed = None;
    if let Some((service, frequency)) = &route.stick {
        match stick_wifi::join(&service.0, &offer.ssid, &offer.password, *frequency, gateway).await {
            Ok(join) => {
                // Only the hotspot's own addresses, reached through fsq0 alone.
                let subnet = upgrade::Network::new(join.address, join.prefix);
                let targets: Vec<SocketAddrV4> = offer
                    .targets
                    .iter()
                    .copied()
                    .filter(|t| subnet.contains(*t.ip()))
                    .take(MAX_UPGRADE_TARGETS)
                    .collect();
                match connect_on_stick(&join, &targets, &endpoint_id, wants_ack, plain).await {
                    Ok((stream, steps)) => {
                        return Ok(Moved {
                            stream,
                            joined: Some(hotspot::Held::Stick { _join: join }),
                            hosted: None,
                            steps: format!("over the stick's Wi-Fi, {steps}"),
                        })
                    }
                    Err(why) => stick_failed = Some(why),
                }
            }
            Err(why) => stick_failed = Some(why),
        }
    }
    if !route.adapter {
        return Err(stick_failed.unwrap_or_else(|| "no Wi-Fi may join the phone's hotspot".into()));
    }
    let gateway = *offer.targets[0].ip();
    let (ssid, password) = (offer.ssid.clone(), offer.password.clone());
    let joined = tokio::task::spawn_blocking(move || hotspot::join(&ssid, &password, gateway))
        .await
        .map_err(|_| "the join was stopped".to_string())?
        .map_err(|why| match &stick_failed {
            Some(first) => format!("{first}; then this computer's Wi-Fi: {why}"),
            None => why,
        })?;
    let (address, subnet) = (joined.address, upgrade::Network::new(joined.address, joined.prefix));
    let joined = hotspot::Held::Adapter(joined);
    let targets: Vec<SocketAddrV4> =
        offer.targets.into_iter().filter(|target| subnet.contains(*target.ip())).take(MAX_UPGRADE_TARGETS).collect();
    if targets.is_empty() {
        return Err(format!("joined {}, but the phone's addresses are not on its network {subnet}", offer.ssid));
    }
    let (stream, steps) = connect_and_introduce(targets, Some(address), endpoint_id, wants_ack, plain).await?;
    Ok(Moved { stream, joined: Some(joined), hosted: None, steps })
}

/// Which Wi-Fi may join the phone's hotspot for this attempt: the stick's (through the service, on this frequency),
/// and whether the computer's own adapter may, after it.
struct Route {
    stick: Option<(stick_wifi::Service, u32)>,
    adapter: bool,
}

/// The connection to the phone over the stick's Wi-Fi: the first of `targets` that answers, through fsq0 alone, then
/// the introduction as on any other path.
async fn connect_on_stick(
    join: &stick_wifi::StickJoin,
    targets: &[SocketAddrV4],
    endpoint_id: &str,
    wants_ack: bool,
    plain: bool,
) -> Result<(TcpStream, String), String> {
    let started = Instant::now();
    let mut last = "the hotspot's addresses are not on the stick's network".to_string();
    for target in targets {
        match timeout(UPGRADE_CONNECT_TIME, stick_wifi::connect_on(join, *target)).await {
            Ok(Ok(mut stream)) => {
                let _ = stream.set_nodelay(true);
                let introduction = upgrade::client_introduction(endpoint_id, plain).encode_to_vec();
                write_frame(&mut stream, &introduction).await.map_err(|error| format!("{target}: {error}"))?;
                if wants_ack {
                    let ack = timeout(UPGRADE_ACK_TIME, read_frame(&mut stream, MAX_UPGRADE_ACK_BYTES))
                        .await
                        .map_err(|_| format!("{target}: the introduction was not acknowledged"))?
                        .map_err(|error| format!("{target}: {error}"))?;
                    let event = nc::OfflineFrame::decode(ack.as_slice())
                        .ok()
                        .and_then(|frame| upgrade::negotiation_of(&frame).map(|(event, _)| event));
                    if event != Some(UpgradeEvent::ClientIntroductionAck) {
                        return Err(format!("{target}: the introduction was answered with something else"));
                    }
                }
                return Ok((stream, format!("connected to {target} in {} ms", started.elapsed().as_millis())));
            }
            Ok(Err(error)) => last = format!("{target}: {error}"),
            Err(_) => last = format!("{target}: no answer"),
        }
    }
    Err(last)
}

/// Connects to the first of `targets` that answers, from `from` when given, and introduces us there with our endpoint
/// id: the one frame on the new connection that is not encrypted, which tells the phone which conversation it belongs
/// to. When the phone said it acknowledges an introduction, the acknowledgement is waited for. Also says how long each
/// step took.
async fn connect_and_introduce(
    targets: Vec<SocketAddrV4>,
    from: Option<Ipv4Addr>,
    endpoint_id: String,
    wants_ack: bool,
    plain: bool,
) -> Result<(TcpStream, String), String> {
    let introduction = upgrade::client_introduction(&endpoint_id, plain).encode_to_vec();
    let started = Instant::now();
    let (mut stream, target, tries) = connect_staggered(&targets, from).await?;
    let _ = stream.set_nodelay(true);
    let connected = started.elapsed();
    write_frame(&mut stream, &introduction).await.map_err(|error| format!("{target}: {error}"))?;
    let mut steps = format!(
        "connected to {target} in {} ms ({tries} tr{})",
        connected.as_millis(),
        if tries == 1 { "y" } else { "ies" }
    );
    if wants_ack {
        let ack = match timeout(UPGRADE_ACK_TIME, read_frame(&mut stream, MAX_UPGRADE_ACK_BYTES)).await {
            Ok(Ok(ack)) => ack,
            Ok(Err(error)) => return Err(format!("{target}: {error}")),
            Err(_) => return Err(format!("{target}: the introduction was not acknowledged")),
        };
        let event = nc::OfflineFrame::decode(ack.as_slice())
            .ok()
            .and_then(|frame| upgrade::negotiation_of(&frame).map(|(event, _)| event));
        if event != Some(UpgradeEvent::ClientIntroductionAck) {
            return Err(format!("{target}: the introduction was answered with something else"));
        }
        steps += &format!(", introduction acknowledged {} ms later", (started.elapsed() - connected).as_millis());
    }
    Ok((stream, steps))
}

/// Connects to one of `targets`, from the local address `from` when given: a new attempt starts every
/// [`UPGRADE_CONNECT_STAGGER`], going round the targets, while the earlier ones keep waiting, and the first that
/// connects wins (the others are dropped). Gives up after [`UPGRADE_CONNECT_TIME`]. Returns the stream, its address
/// and how many attempts were started.
async fn connect_staggered(
    targets: &[SocketAddrV4],
    from: Option<Ipv4Addr>,
) -> Result<(TcpStream, SocketAddrV4, usize), String> {
    if targets.is_empty() {
        return Err("no address to connect to".to_string());
    }
    let deadline = Instant::now() + UPGRADE_CONNECT_TIME;
    let mut next = Instant::now();
    let mut running = tokio::task::JoinSet::new();
    let mut started = 0usize;
    let mut last = String::new();
    loop {
        tokio::select! {
            () = sleep_until(next) => {
                let target = targets[started % targets.len()];
                started += 1;
                running.spawn(async move { (target, connect_from(target, from).await) });
                next += UPGRADE_CONNECT_STAGGER;
            }
            Some(done) = running.join_next() => match done {
                Ok((target, Ok(stream))) => return Ok((stream, target, started)),
                Ok((target, Err(error))) => last = format!("{target}: {error}"),
                Err(_) => {}
            },
            () = sleep_until(deadline) => {
                let reason = if last.is_empty() { "no answer".to_string() } else { last };
                return Err(format!("{reason} (after {started} tries in {} s)", UPGRADE_CONNECT_TIME.as_secs()));
            }
        }
    }
}

/// A connection to `target`, from the local address `from` when given: bound to it, it leaves through the adapter that
/// has that address.
async fn connect_from(target: SocketAddrV4, from: Option<Ipv4Addr>) -> std::io::Result<TcpStream> {
    let Some(from) = from else { return TcpStream::connect(target).await };
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind(SocketAddr::from((from, 0)))?;
    socket.connect(SocketAddr::V4(target)).await
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::SystemTime;

    use tempfile::TempDir;
    use tokio::io::{duplex, AsyncWriteExt, DuplexStream};
    use tokio::task::JoinHandle;

    use super::super::framing::MAX_FRAME_BYTES;
    use super::super::receiver::converse;
    use super::super::sharing::testing::{kind_of, Phone};
    use super::super::sharing::{self, response};
    use super::super::ukey2::Server;
    use super::*;
    use crate::inbox::Inbox;
    use crate::transfer::{Coordinator, Decision, Limits, Outcome as ReceivedOutcome, Timeouts, TransferEvent};

    /// A sender on the local network, which has nothing to move to.
    fn config() -> Config {
        Config {
            endpoint_id: "Wxyz".to_string(),
            device_name: "Test computer".to_string(),
            medium: Medium::WifiLan,
            upgrade_networks: Some(Vec::new()),
            local: None,
            hotspots: false,
            stick_wifi: None,
            hotspot_host: None,
            leaves_ble: false,
        }
    }

    /// A sender over Bluetooth that may move to the loopback network.
    fn over_bluetooth() -> Config {
        Config {
            medium: Medium::Bluetooth,
            upgrade_networks: Some(vec![Network::new(Ipv4Addr::LOCALHOST, 8)]),
            ..config()
        }
    }

    /// The body sizes of the chunks `streaming` hands out, in order, until it is done.
    async fn chunk_sizes(mut streaming: Streaming) -> Vec<usize> {
        let mut sizes = Vec::new();
        while let Some(frame) = streaming.next_frame().await.unwrap() {
            let transfer = frame.v1.unwrap().payload_transfer.unwrap();
            sizes.push(transfer.payload_chunk.unwrap().body.unwrap_or_default().len());
        }
        sizes
    }

    fn streaming_of(files: Vec<LocalFile>, medium: Medium) -> Streaming {
        let total = files.iter().map(|f| f.size).sum();
        let files =
            files.into_iter().enumerate().map(|(i, file)| Announced { file, payload_id: i as i64 + 1 }).collect();
        let (chunk, first_chunk) = chunks_over(medium);
        Streaming {
            files,
            texts: VecDeque::new(),
            queued: VecDeque::new(),
            index: 0,
            open: None,
            offset: 0,
            sent: 0,
            total,
            reported: 0,
            events: mpsc::unbounded_channel().0,
            chunk,
            first_chunk,
        }
    }

    #[tokio::test]
    async fn over_bluetooth_each_file_starts_with_a_small_chunk_so_the_phone_sees_it_start_at_once() {
        let dir = TempDir::new().unwrap();
        let big = file_with(&dir, "big.bin", &vec![7u8; 150_000]).await;
        let small = file_with(&dir, "small.txt", &[1u8; 1000]).await;
        // 4 KiB, then the usual 64 KiB, the rest, and the empty chunk that ends the file; the next file starts small
        // again; a file smaller than the first chunk goes whole.
        let sizes = chunk_sizes(streaming_of(vec![big, small], Medium::Bluetooth)).await;
        assert_eq!(sizes, vec![4096, 65536, 65536, 150_000 - 4096 - 2 * 65536, 0, 1000, 0]);
        let again = file_with(&dir, "again.bin", &vec![7u8; 150_000]).await;
        // Over BLE the usual chunk is 8 KiB, a few seconds of the slowest link.
        assert_eq!(chunk_sizes(streaming_of(vec![again], Medium::Ble)).await[..3], [4096, 8192, 8192]);
    }

    #[tokio::test]
    async fn over_wifi_the_chunks_stay_whole() {
        let dir = TempDir::new().unwrap();
        let big = file_with(&dir, "big.bin", &vec![7u8; 600_000]).await;
        assert_eq!(chunk_sizes(streaming_of(vec![big], Medium::WifiLan)).await, vec![524_288, 600_000 - 524_288, 0]);
    }

    async fn file_with(dir: &TempDir, name: &str, content: &[u8]) -> LocalFile {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        LocalFile::open(&path).await.unwrap()
    }

    /// Starts a send over an in-memory connection. Returns the other end and the pieces to follow it.
    struct Run {
        task: JoinHandle<Result<Outcome, SharingError>>,
        events: mpsc::UnboundedReceiver<Event>,
        confirm: watch::Sender<bool>,
        cancel: watch::Sender<bool>,
    }

    fn start(stream: DuplexStream, files: Vec<LocalFile>) -> Run {
        start_with(stream, config(), files)
    }

    /// Our own receiver on the other end, with its user answering every offer with `decision`.
    struct Receiver {
        converse: JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
        events: mpsc::Receiver<TransferEvent>,
        downloads: TempDir,
        log: Arc<Mutex<Vec<String>>>,
    }

    fn receiver(stream: DuplexStream, decision: Decision) -> Receiver {
        receiver_with(stream, decision, sharing::Options::default())
    }

    fn receiver_with(stream: DuplexStream, decision: Decision, options: sharing::Options) -> Receiver {
        receiver_limited(stream, decision, options, Limits::default())
    }

    fn receiver_limited(
        stream: DuplexStream,
        decision: Decision,
        options: sharing::Options,
        limits: Limits,
    ) -> Receiver {
        let downloads = TempDir::new().unwrap();
        let (coordinator, mut offers, events) =
            Coordinator::new(Inbox::new(downloads.path().to_path_buf()), limits, Timeouts::default());
        tokio::spawn(async move {
            while let Some(request) = offers.recv().await {
                let _ = request.respond.send(decision);
            }
        });
        let log = Arc::new(Mutex::new(Vec::new()));
        let lines = Arc::clone(&log);
        let converse = tokio::spawn(converse(stream, None, options, Arc::clone(&coordinator), move |line| {
            lines.lock().unwrap().push(line)
        }));
        Receiver { converse, events, downloads, log }
    }

    /// Everything the sender reported, once it is done.
    fn reported(events: &mut mpsc::UnboundedReceiver<Event>) -> Vec<Event> {
        std::iter::from_fn(|| events.try_recv().ok()).collect()
    }

    fn mediums(events: &[Event]) -> Vec<Medium> {
        events
            .iter()
            .filter_map(|event| if let Event::Medium(medium, _) = event { Some(*medium) } else { None })
            .collect()
    }

    async fn received(events: &mut mpsc::Receiver<TransferEvent>) -> ReceivedOutcome {
        loop {
            if let TransferEvent::Done { outcome, .. } = events.recv().await.unwrap() {
                return outcome;
            }
        }
    }

    #[tokio::test]
    async fn files_reach_our_own_receiver_in_every_size() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let big: Vec<u8> = (0..200_000u32).map(|n| (n % 253) as u8).collect();
        let files = vec![
            file_with(&dir, "big.bin", &big).await,
            file_with(&dir, "empty.txt", b"").await,
            file_with(&dir, "small.txt", b"hello").await,
        ];
        let mut receiver = receiver(theirs, Decision::Accept);
        let mut run = start(ours, files);

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let ReceivedOutcome::Completed { saved } = received(&mut receiver.events).await else {
            panic!("not completed")
        };
        let mut contents: Vec<Vec<u8>> = saved.iter().map(|file| std::fs::read(&file.path).unwrap()).collect();
        contents.sort();
        let mut expected = vec![Vec::new(), b"hello".to_vec(), big];
        expected.sort();
        assert!(contents == expected, "the saved files differ from the sent ones");
        assert!(receiver.converse.await.unwrap().is_ok());

        let mut seen = Vec::new();
        while let Ok(event) = run.events.try_recv() {
            seen.push(event);
        }
        assert!(matches!(&seen[0], Event::Pin(pin) if pin.len() == 4), "{seen:?}");
        assert_eq!(seen[1], Event::WaitingForAnswer);
        assert_eq!(seen[2], Event::Accepted);
        assert_eq!(seen[3], Event::Medium(Medium::WifiLan, None), "the medium is told right after the acceptance");
        assert_eq!(
            seen.last(),
            Some(&Event::Progress { sent: 200_005, total: 200_005, file: "small.txt".to_string() })
        );
    }

    #[tokio::test]
    async fn a_thousand_small_files_reach_our_own_receiver_each_whole_and_apart() {
        const FILES: usize = 1000;
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let mut files = Vec::with_capacity(FILES);
        for n in 0..FILES {
            files.push(
                file_with(&dir, &format!("note {n:04}.txt"), format!("note {n} {}", "x".repeat(n % 97)).as_bytes())
                    .await,
            );
        }
        let mut receiver = receiver(theirs, Decision::Accept);
        let mut run = start(ours, files);

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let ReceivedOutcome::Completed { saved } = received(&mut receiver.events).await else {
            panic!("not completed")
        };
        assert_eq!(saved.len(), FILES);
        for file in &saved {
            let name = file.path.file_name().unwrap().to_string_lossy().into_owned();
            let n: usize = name.trim_start_matches("note ").trim_end_matches(".txt").parse().unwrap();
            assert_eq!(std::fs::read(&file.path).unwrap(), format!("note {n} {}", "x".repeat(n % 97)).into_bytes());
        }
        assert!(receiver.converse.await.unwrap().is_ok());
        let last = reported(&mut run.events).into_iter().rev().find(|e| matches!(e, Event::Progress { .. }));
        assert!(matches!(last, Some(Event::Progress { sent, total, .. }) if sent == total), "{last:?}");
    }

    /// The bytes of the big file at `offset`, so that it is written and checked a block at a time.
    fn pattern(offset: u64, block: &mut [u8]) {
        for (i, byte) in block.iter_mut().enumerate() {
            *byte = ((offset + i as u64) % 251) as u8;
        }
    }

    /// A file past 4 GiB (the 32-bit boundary) through our own sender and receiver in memory, its limits raised: it
    /// arrives whole. Slow and 9 GiB of disk in the temporary folder: run it on its own, in release
    /// (`cargo test -p frankini-share-core --release --lib -- --ignored a_file_past_four_gibibytes`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "9 GiB of disk and minutes of time: run on its own, in release"]
    async fn a_file_past_four_gibibytes_reaches_our_own_receiver_whole() {
        use std::io::{Read, Write};
        const SIZE: u64 = (4 << 30) + (512 << 20);
        const BLOCK: usize = 8 << 20;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("big.bin");
        {
            let mut out = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
            let mut block = vec![0u8; BLOCK];
            let mut at = 0;
            while at < SIZE {
                let length = BLOCK.min((SIZE - at) as usize);
                pattern(at, &mut block[..length]);
                out.write_all(&block[..length]).unwrap();
                at += length as u64;
            }
        }
        let limits = Limits { max_files: 10, max_file_bytes: 8 << 30, max_total_bytes: 8 << 30 };
        let (ours, theirs) = duplex(4 << 20);
        let mut receiver = receiver_limited(theirs, Decision::Accept, sharing::Options::default(), limits);
        let started = std::time::Instant::now();
        let mut run = start(ours, vec![LocalFile::open(&path).await.unwrap()]);
        // The longest pause between two reports of progress, and when it came.
        let gaps = tokio::spawn(async move {
            let (mut last, mut longest) = (std::time::Instant::now(), (std::time::Duration::ZERO, 0u64));
            while let Some(event) = run.events.recv().await {
                if let Event::Progress { sent, .. } = event {
                    let gap = last.elapsed();
                    if gap > longest.0 {
                        longest = (gap, sent);
                    }
                    last = std::time::Instant::now();
                }
            }
            longest
        });
        let sent = run.task.await.unwrap();
        let outcome = received(&mut receiver.events).await;
        let (gap, at) = gaps.await.unwrap();
        eprintln!(
            "sender: {sent:?}; receiver: {}; longest pause {gap:?} at {} MiB",
            match &outcome {
                ReceivedOutcome::Completed { .. } => "completed".to_string(),
                other => format!("{other:?}"),
            },
            at >> 20
        );
        assert_eq!(sent.unwrap(), Outcome::Completed);
        let ReceivedOutcome::Completed { saved } = outcome else { panic!("not completed") };
        let seconds = started.elapsed().as_secs_f64();
        eprintln!("{} MiB in {seconds:.1} s: {:.0} MiB/s", SIZE >> 20, (SIZE >> 20) as f64 / seconds);
        drop(std::fs::remove_file(&path));
        let mut file = std::fs::File::open(&saved[0].path).unwrap();
        assert_eq!(file.metadata().unwrap().len(), SIZE);
        let (mut got, mut want) = (vec![0u8; BLOCK], vec![0u8; BLOCK]);
        let mut at = 0;
        while at < SIZE {
            let length = BLOCK.min((SIZE - at) as usize);
            file.read_exact(&mut got[..length]).unwrap();
            pattern(at, &mut want[..length]);
            assert!(got[..length] == want[..length], "the bytes differ in the block at {at}");
            at += length as u64;
        }
    }

    /// Our own sender and receiver with the chunks of Bluetooth, through a pipe of the size the Bluetooth bridge uses
    /// (`rfcomm.rs`): what the engine itself carries (reading the file, framing, encryption, the receiver's writing),
    /// with no radio. Run on its own, in release (`CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true cargo test -p
    /// frankini-share-core --release --lib -- --ignored bluetooth_chunks --nocapture`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "a measure: run on its own, in release"]
    async fn bluetooth_chunks_through_memory_measure() {
        const SIZE: usize = 256 << 20;
        let dir = TempDir::new().unwrap();
        let content: Vec<u8> = (0..SIZE).map(|n| (n % 251) as u8).collect();
        let file = file_with(&dir, "big.bin", &content).await;
        drop(content);
        let (ours, theirs) = duplex(64 * 1024);
        let options = sharing::Options { upgrade_addresses: Some(Vec::new()), ..Default::default() };
        let mut receiver = receiver_with(theirs, Decision::Accept, options);
        let config = Config { upgrade_networks: Some(Vec::new()), ..over_bluetooth() };
        let mut run = start_with(ours, config, vec![file]);
        // From the first byte out, so that the wait for an offer to move is not counted.
        let mut first = None;
        while let Some(event) = run.events.recv().await {
            if matches!(event, Event::Progress { .. }) && first.is_none() {
                first = Some(std::time::Instant::now());
            }
        }
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        assert!(matches!(received(&mut receiver.events).await, ReceivedOutcome::Completed { .. }));
        let seconds = first.unwrap().elapsed().as_secs_f64();
        let rate = (SIZE >> 20) as f64 / seconds;
        eprintln!("Bluetooth chunks in memory: {} MiB in {seconds:.2} s, {rate:.0} MiB/s", SIZE >> 20);
        // The radio carried about 30 KiB/s: the engine is thousands of times faster.
        assert!(rate > 10.0, "{rate} MiB/s");
    }

    fn note(kind: TextKind, title: &str, text: &str, sensitive: bool) -> OutgoingText {
        OutgoingText { kind, title: title.to_string(), text: text.to_string(), sensitive }
    }

    fn start_content(stream: DuplexStream, content: Content) -> Run {
        let run = start_held(stream, config(), content);
        run.confirm.send(true).unwrap();
        run
    }

    /// A send whose PIN nobody has confirmed yet.
    fn start_held(stream: DuplexStream, config: Config, content: Content) -> Run {
        let (events_tx, events) = mpsc::unbounded_channel();
        let (confirm, confirm_rx) = watch::channel(false);
        let (cancel, cancel_rx) = watch::channel(false);
        let task = tokio::spawn(send_content(stream, config, content, events_tx, confirm_rx, cancel_rx));
        Run { task, events, confirm, cancel }
    }

    #[tokio::test(start_paused = true)]
    async fn a_send_cancelled_while_the_phone_says_nothing_ends_at_once_as_cancelled() {
        // The phone takes the connection and never answers: the send waits in its handshake.
        let (ours, _silent_phone) = duplex(1 << 16);
        let run =
            start_content(ours, Content { files: Vec::new(), texts: vec![note(TextKind::Text, "hi", "hi", false)] });
        // Well inside the handshake step: the send is waiting for the phone's answer.
        tokio::time::sleep(HANDSHAKE_STEP / 2).await;
        run.cancel.send(true).unwrap();
        let started = tokio::time::Instant::now();
        let outcome = run.task.await.unwrap().unwrap();
        assert_eq!(outcome, Outcome::Cancelled { by_peer: false });
        assert!(started.elapsed() < Duration::from_secs(1), "the cancel did not wait for the handshake to time out");
    }

    #[tokio::test]
    async fn texts_reach_our_own_receiver_with_their_kind_and_secret_mark() {
        let (ours, theirs) = duplex(1 << 20);
        let mut receiver = receiver(theirs, Decision::Accept);
        let texts = vec![
            note(TextKind::Url, "example.org", "https://example.org/ü", false),
            note(TextKind::Text, "password", "hunter2", true),
        ];
        let run = start_content(ours, Content { files: Vec::new(), texts });

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let mut arrived = Vec::new();
        while arrived.len() < 2 {
            match receiver.events.recv().await.unwrap() {
                TransferEvent::Text { text, .. } => {
                    arrived.push((text.spec.kind, text.text, text.spec.sensitive, text.spec.title))
                }
                TransferEvent::Done { outcome, .. } => panic!("ended early: {outcome:?}"),
                TransferEvent::Progress { .. }
                | TransferEvent::AwaitingDestination { .. }
                | TransferEvent::Notice { .. }
                | TransferEvent::Medium { .. } => {}
            }
        }
        arrived.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(
            arrived,
            vec![
                (TextKind::Url, "https://example.org/ü".to_string(), false, "example.org".to_string()),
                (TextKind::Text, "hunter2".to_string(), true, "password".to_string()),
            ]
        );
        assert_eq!(received(&mut receiver.events).await, ReceivedOutcome::Completed { saved: Vec::new() });
        assert!(receiver.converse.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn a_file_and_a_text_travel_together() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let mut receiver = receiver(theirs, Decision::Accept);
        let content = Content {
            files: vec![file_with(&dir, "a.txt", b"abc").await],
            texts: vec![note(TextKind::Text, "hi", "hello there", false)],
        };
        let run = start_content(ours, content);

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let ReceivedOutcome::Completed { saved } = received(&mut receiver.events).await else {
            panic!("not completed")
        };
        assert_eq!(saved.len(), 1);
        assert!(receiver.converse.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn the_introduction_lists_the_texts_and_their_payloads_follow_the_acceptance() {
        let (ours, theirs) = duplex(1 << 20);
        let run = start_content(
            ours,
            Content { files: Vec::new(), texts: vec![note(TextKind::Phone, "call", "+39 06 1234", true)] },
        );
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;

        let frame = phone.read_sharing().await;
        let introduction = frame.v1.unwrap().introduction.unwrap();
        assert!(introduction.file_metadata.is_empty());
        let text = &introduction.text_metadata[0];
        assert_eq!(text.r#type, Some(ns::text_metadata::Type::PhoneNumber as i32));
        assert_eq!((text.size, text.is_sensitive_text), (Some(11), Some(true)));
        let payload_id = text.payload_id.unwrap();

        phone.send_sharing(&response(ns::connection_response_frame::Status::Accept)).await;
        // The end of the introduction's own payload may still be on the way; skip to the text.
        let carries_the_text = |frame: &nc::OfflineFrame| {
            let header =
                frame.v1.as_ref().and_then(|v1| v1.payload_transfer.as_ref()).and_then(|p| p.payload_header.as_ref());
            header.is_some_and(|header| header.id == Some(payload_id))
        };
        let first = phone.read_until(carries_the_text).await;
        let chunk = first.v1.unwrap().payload_transfer.unwrap();
        let header = chunk.payload_header.unwrap();
        assert_eq!(header.id, Some(payload_id));
        assert_eq!(header.r#type, Some(ptf::payload_header::PayloadType::Bytes as i32));
        assert_eq!(chunk.payload_chunk.unwrap().body.as_deref(), Some(b"+39 06 1234".as_slice()));
        let last = phone.read_offline().await.v1.unwrap().payload_transfer.unwrap().payload_chunk.unwrap();
        assert_eq!(last.flags.unwrap_or(0) & LAST_CHUNK, LAST_CHUNK);
        phone.disconnect().await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
    }

    #[tokio::test]
    async fn an_empty_or_enormous_text_is_refused_before_anything_is_sent() {
        for text in [String::new(), "x".repeat((MAX_PAYLOAD_BYTES + 1) as usize)] {
            let (ours, _theirs) = duplex(1 << 20);
            let run = start_content(
                ours,
                Content { files: Vec::new(), texts: vec![note(TextKind::Text, "t", &text, false)] },
            );
            assert!(run.task.await.unwrap().is_err());
        }
    }

    #[test]
    fn debug_output_never_shows_a_text() {
        let shown = format!("{:?}", note(TextKind::Text, "title", "hunter2", true));
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    #[tokio::test]
    async fn a_user_who_declines_stops_the_send_and_nothing_is_stored() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let mut receiver = receiver(theirs, Decision::Reject);
        let run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Refused(Refusal::Declined));
        assert_eq!(received(&mut receiver.events).await, ReceivedOutcome::Rejected);
        assert!(std::fs::read_dir(receiver.downloads.path()).unwrap().flatten().all(|entry| entry.path().is_dir()));
    }

    /// The phone's side, played by the test: handshake done, key frames exchanged, introduction read.
    async fn phone(stream: DuplexStream) -> (Phone<DuplexStream>, String, nc::ConnectionRequestFrame) {
        let mut stream = stream;
        let request = read_frame(&mut stream, MAX_FRAME_BYTES).await.unwrap();
        let request = nc::OfflineFrame::decode(request.as_slice()).unwrap().v1.unwrap().connection_request.unwrap();
        let client_init = read_frame(&mut stream, MAX_FRAME_BYTES).await.unwrap();
        let (server, server_init) = Server::accept(&client_init).unwrap();
        write_frame(&mut stream, &server_init).await.unwrap();
        let client_finish = read_frame(&mut stream, MAX_FRAME_BYTES).await.unwrap();
        let session = server.finish(&client_finish).unwrap();
        write_frame(&mut stream, &connection_response_accept()).await.unwrap();
        read_frame(&mut stream, MAX_FRAME_BYTES).await.unwrap();
        let pin = session.pin();
        (Phone { stream, channel: session.channel }, pin, request)
    }

    async fn pair(phone: &mut Phone<DuplexStream>) {
        phone.send_sharing(&paired_key_encryption().unwrap()).await;
        assert_eq!(kind_of(&phone.read_sharing().await), ns::v1_frame::FrameType::PairedKeyEncryption);
        assert_eq!(kind_of(&phone.read_sharing().await), ns::v1_frame::FrameType::PairedKeyResult);
        phone.send_sharing(&paired_key_result()).await;
    }

    fn start_with(stream: DuplexStream, config: Config, files: Vec<LocalFile>) -> Run {
        let (events_tx, events) = mpsc::unbounded_channel();
        // The PIN is confirmed as soon as there is one.
        let (confirm, confirm_rx) = watch::channel(true);
        let (cancel, cancel_rx) = watch::channel(false);
        let task = tokio::spawn(send(stream, config, files, events_tx, confirm_rx, cancel_rx));
        Run { task, events, confirm, cancel }
    }

    /// The phone's side up to the acceptance: pairing done, introduction read, "accept" sent.
    async fn accepting_phone(theirs: DuplexStream) -> Phone<DuplexStream> {
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        phone.read_sharing().await;
        phone.send_sharing(&response(ns::connection_response_frame::Status::Accept)).await;
        phone
    }

    fn is_last_chunk_of_a_file(frame: &nc::OfflineFrame) -> bool {
        let transfer = frame.v1.as_ref().and_then(|v1| v1.payload_transfer.as_ref());
        let header = transfer.and_then(|transfer| transfer.payload_header.as_ref());
        let flags = transfer.and_then(|transfer| transfer.payload_chunk.as_ref()).and_then(|chunk| chunk.flags);
        header.is_some_and(|header| header.r#type == Some(ptf::payload_header::PayloadType::File as i32))
            && flags.unwrap_or(0) & LAST_CHUNK != 0
    }

    fn is_disconnection(frame: &nc::OfflineFrame) -> bool {
        frame.v1.as_ref().and_then(|v1| v1.r#type) == Some(nc::v1_frame::FrameType::Disconnection as i32)
    }

    /// Carries the bytes of `from` to `to` a `step` at a time, one step every 100 ms, as a slow radio link does.
    async fn slowly(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin, step: usize) {
        let mut buffer = vec![0u8; step];
        loop {
            let read = match from.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            if to.write_all(&buffer[..read]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = to.shutdown().await;
    }

    #[tokio::test]
    async fn a_send_ends_only_when_a_slow_phone_has_read_everything_and_hung_up() {
        // The sender's writes land in a big buffer at once, and reach the receiver at 160 KB/s: the last byte is
        // written seconds before it arrives, as over Bluetooth.
        let (ours, near) = duplex(8 << 20);
        let (far, theirs) = duplex(64 * 1024);
        let ((near_read, near_write), (far_read, far_write)) = (split(near), split(far));
        tokio::spawn(slowly(near_read, far_write, 16 * 1024));
        tokio::spawn(async move {
            let (mut far_read, mut near_write) = (far_read, near_write);
            let _ = tokio::io::copy(&mut far_read, &mut near_write).await;
        });
        let dir = TempDir::new().unwrap();
        let content: Vec<u8> = (0..400_000u32).map(|n| (n % 249) as u8).collect();
        let mut receiver = receiver(theirs, Decision::Accept);
        let started = Instant::now();
        let run = start(ours, vec![file_with(&dir, "slow.bin", &content).await]);

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        // Far longer than a fixed linger would have waited: the end came from the receiver, once it had it all.
        assert!(started.elapsed() >= Duration::from_secs(2), "{:?}", started.elapsed());
        let ReceivedOutcome::Completed { saved } = received(&mut receiver.events).await else {
            panic!("not completed")
        };
        assert_eq!(std::fs::read(&saved[0].path).unwrap(), content);
    }

    #[tokio::test(start_paused = true)]
    async fn a_phone_that_never_hangs_up_is_left_once_the_finishing_time_is_up() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let mut run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);
        let mut phone = accepting_phone(theirs).await;
        phone.read_until(is_last_chunk_of_a_file).await;
        let everything_written = Instant::now();

        // It keeps the line alive and says nothing else, until it is told to stop.
        let (stop, mut stopped) = watch::channel(false);
        let keeper = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(KEEP_ALIVE_EVERY) => phone.send(&keep_alive()).await,
                    _ = stopped.changed() => return phone,
                }
            }
        });
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        assert!(everything_written.elapsed() >= FINISH_TIME, "{:?}", everything_written.elapsed());
        stop.send(true).unwrap();
        let mut phone = keeper.await.unwrap();
        phone.read_until(is_disconnection).await;
        assert!(reported(&mut run.events)
            .iter()
            .any(|event| matches!(event, Event::Log(line) if line.contains("did not end the connection"))));
    }

    #[tokio::test]
    async fn a_phone_that_gives_up_after_everything_was_written_fails_the_send() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);
        let mut phone = accepting_phone(theirs).await;
        phone.read_until(is_last_chunk_of_a_file).await;
        phone
            .send(&offline(nc::v1_frame::FrameType::PayloadTransfer, |v1| {
                v1.payload_transfer = Some(nc::PayloadTransferFrame {
                    packet_type: Some(ptf::PacketType::Control as i32),
                    control_message: Some(ptf::ControlMessage {
                        event: Some(ptf::control_message::EventType::PayloadError as i32),
                        offset: Some(0),
                    }),
                    ..Default::default()
                });
            }))
            .await;
        assert!(run.task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn a_phone_that_cancels_after_everything_was_written_cancels_the_send() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);
        let mut phone = accepting_phone(theirs).await;
        phone.read_until(is_last_chunk_of_a_file).await;
        phone.send_sharing(&sharing_frame(ns::v1_frame::FrameType::Cancel, |_| {})).await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Cancelled { by_peer: true });
    }

    #[tokio::test]
    async fn over_bluetooth_the_request_says_the_transfer_may_move_to_the_local_network() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let _run = start_with(ours, over_bluetooth(), vec![file_with(&dir, "a.txt", b"abc").await]);
        let (_, _, request) = phone(theirs).await;
        assert_eq!(request.mediums, vec![RequestMedium::WifiLan as i32]);
    }

    #[tokio::test]
    async fn a_sender_that_may_join_hotspots_lists_the_hotspot_too() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let config = Config { hotspots: true, ..over_bluetooth() };
        let _run = start_with(ours, config, vec![file_with(&dir, "a.txt", b"abc").await]);
        let (mut phone, _, request) = phone(theirs).await;
        assert_eq!(request.mediums, vec![RequestMedium::WifiLan as i32, RequestMedium::WifiHotspot as i32]);
        let retry =
            phone.read_until(|frame| frame.v1.as_ref().is_some_and(|v1| v1.bandwidth_upgrade_retry.is_some())).await;
        let mediums = retry.v1.and_then(|v1| v1.bandwidth_upgrade_retry).map(|retry| retry.supported_medium);
        assert_eq!(mediums, Some(vec![RetryMedium::WifiLan as i32, RetryMedium::WifiHotspot as i32]));
    }

    #[tokio::test]
    async fn a_sender_with_the_stick_s_wifi_lists_the_hotspot_without_leaving_the_network() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let nobody: super::super::stick_ble::Connect = std::sync::Arc::new(|| {
            Box::pin(async { Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no service")) })
        });
        let config = Config { hotspots: false, stick_wifi: Some(stick_wifi::Service(nobody)), ..over_bluetooth() };
        let _run = start_with(ours, config, vec![file_with(&dir, "a.txt", b"abc").await]);
        let (_phone, _, request) = phone(theirs).await;
        assert_eq!(request.mediums, vec![RequestMedium::WifiLan as i32, RequestMedium::WifiHotspot as i32]);
    }

    #[tokio::test]
    async fn over_bluetooth_the_sender_says_again_once_connected_that_it_can_move_to_wifi() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let _run = start_with(ours, over_bluetooth(), vec![file_with(&dir, "a.txt", b"abc").await]);
        let (mut phone, _, _) = phone(theirs).await;
        let retry =
            phone.read_until(|frame| frame.v1.as_ref().is_some_and(|v1| v1.bandwidth_upgrade_retry.is_some())).await;
        let mediums = retry.v1.and_then(|v1| v1.bandwidth_upgrade_retry).map(|retry| retry.supported_medium);
        assert_eq!(mediums, Some(vec![RetryMedium::WifiLan as i32]));
    }

    /// The upgrade offer a phone sends: `medium`, with one address and port for Wi-Fi LAN.
    fn path_offer(medium: OfferedMedium, address: Ipv4Addr, port: u16) -> nc::OfflineFrame {
        let mut frame = upgrade::path_available(&[address], port);
        if let Some(info) = frame
            .v1
            .as_mut()
            .and_then(|v1| v1.bandwidth_upgrade_negotiation.as_mut())
            .and_then(|n| n.upgrade_path_info.as_mut())
        {
            info.medium = Some(medium as i32);
        }
        frame
    }

    fn failure_medium(frame: &nc::OfflineFrame) -> Option<i32> {
        match upgrade::negotiation_of(frame) {
            Some((UpgradeEvent::UpgradeFailure, negotiation)) => {
                negotiation.upgrade_path_info.as_ref().and_then(|info| info.medium)
            }
            _ => None,
        }
    }

    #[tokio::test]
    async fn other_mediums_and_addresses_off_this_computers_networks_are_declined() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        // The networks of the real interfaces: a public address is never on one of them.
        let config = Config { upgrade_networks: None, ..over_bluetooth() };
        let mut run = start_with(ours, config, vec![file_with(&dir, "a.txt", b"abc").await]);
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        phone.read_sharing().await;

        phone.send(&path_offer(OfferedMedium::WifiDirect, Ipv4Addr::new(192, 168, 49, 1), 4000)).await;
        let declined = phone.read_until(|frame| failure_medium(frame).is_some()).await;
        assert_eq!(failure_medium(&declined), Some(OfferedMedium::WifiDirect as i32));
        phone.send(&path_offer(OfferedMedium::WifiLan, Ipv4Addr::new(8, 8, 8, 8), 4000)).await;
        let declined = phone.read_until(|frame| failure_medium(frame).is_some()).await;
        assert_eq!(failure_medium(&declined), Some(OfferedMedium::WifiLan as i32));

        // The transfer goes on where it was.
        phone.send_sharing(&response(ns::connection_response_frame::Status::Accept)).await;
        phone.read_until(is_last_chunk_of_a_file).await;
        phone.disconnect().await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let events = reported(&mut run.events);
        assert_eq!(mediums(&events), vec![Medium::Bluetooth]);
        assert!(
            events.iter().any(|event| matches!(event, Event::Log(line) if line.contains("not on a local network"))),
            "{events:?}"
        );
    }

    /// A phone that says a lot about moving the transfer writes a bounded log here, in lines of a bounded length.
    #[tokio::test]
    async fn a_phone_cannot_flood_the_log_of_a_send() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let mut run = start_with(ours, over_bluetooth(), vec![file_with(&dir, "a.txt", b"abc").await]);
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        phone.read_sharing().await;
        let retry = offline(nc::v1_frame::FrameType::BandwidthUpgradeRetry, |v1| {
            v1.bandwidth_upgrade_retry =
                Some(nc::BandwidthUpgradeRetryFrame { supported_medium: vec![-1; 10_000], ..Default::default() });
        });
        for _ in 0..300 {
            phone.send(&retry).await;
        }
        phone.send_sharing(&response(ns::connection_response_frame::Status::Reject)).await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Refused(Refusal::Declined));
        let lines: Vec<String> = reported(&mut run.events)
            .into_iter()
            .filter_map(|event| match event {
                Event::Log(line) => Some(line),
                _ => None,
            })
            .collect();
        assert!(lines.len() < 100, "{} lines", lines.len());
        assert!(lines.iter().all(|line| line.len() < 1024), "{:?}", lines.iter().map(String::len).max());
        assert!(lines.iter().any(|line| line.ends_with("and 9984 more")), "{lines:?}");
    }

    /// Our own receiver, playing a phone that offers to move a big transfer to the loopback network.
    fn upgrading_receiver(stream: DuplexStream) -> Receiver {
        let options = sharing::Options { upgrade_addresses: Some(vec![Ipv4Addr::LOCALHOST]), ..Default::default() };
        receiver_with(stream, Decision::Accept, options)
    }

    #[tokio::test]
    async fn a_big_send_over_bluetooth_moves_to_wifi_and_arrives_whole() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let content: Vec<u8> = (0..4_000_000u32).map(|n| (n % 251) as u8).collect();
        let mut receiver = upgrading_receiver(theirs);
        let mut run = start_with(ours, over_bluetooth(), vec![file_with(&dir, "big.bin", &content).await]);

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let mut received_over = Vec::new();
        let saved = loop {
            match receiver.events.recv().await.unwrap() {
                TransferEvent::Medium { medium, .. } => received_over.push(medium),
                TransferEvent::Done { outcome: ReceivedOutcome::Completed { saved }, .. } => break saved,
                TransferEvent::Done { outcome, .. } => panic!("not completed: {outcome:?}"),
                _ => {}
            }
        };
        assert!(std::fs::read(&saved[0].path).unwrap() == content, "the file arrived damaged");
        assert_eq!(received_over, vec![Medium::Bluetooth, Medium::WifiLan], "the receiving side tells the move too");
        assert!(receiver.converse.await.unwrap().is_ok());
        let log = receiver.log.lock().unwrap().join("\n");
        assert!(log.contains("now runs over Wi-Fi"), "{log}");
        let events = reported(&mut run.events);
        assert_eq!(mediums(&events), vec![Medium::Bluetooth, Medium::WifiLan], "{events:?}");
        assert!(events.contains(&Event::OnNetwork(Ipv4Addr::LOCALHOST)), "where the phone is on the network");
    }

    /// Over BLE, a caller that can go over Bluetooth classic is given back a send that has no way to Wi-Fi and is too much
    /// for the link: before any of it went, the phone told of the cancel. A small one goes where it is.
    #[tokio::test]
    async fn a_send_over_ble_without_a_way_to_wifi_ends_before_its_content_unless_it_is_small() {
        for (size, leaves_ble, ends) in [
            (BLE_ENOUGH + 1, true, Outcome::NoFasterPath),
            (BLE_ENOUGH + 1, false, Outcome::Completed),
            (BLE_ENOUGH, true, Outcome::Completed),
        ] {
            let (ours, theirs) = duplex(1 << 20);
            let dir = TempDir::new().unwrap();
            let config =
                Config { medium: Medium::Ble, leaves_ble, upgrade_networks: Some(Vec::new()), ..over_bluetooth() };
            let mut receiver = upgrading_receiver(theirs);
            let mut run = start_with(ours, config, vec![file_with(&dir, "a.bin", &vec![1u8; size as usize]).await]);
            assert_eq!(run.task.await.unwrap().unwrap(), ends, "{size} bytes, {leaves_ble}");
            let went = reported(&mut run.events).iter().any(|event| matches!(event, Event::Progress { .. }));
            assert_eq!(went, ends == Outcome::Completed, "{size} bytes, {leaves_ble}");
            let received = received(&mut receiver.events).await;
            assert_eq!(matches!(received, ReceivedOutcome::Completed { .. }), ends == Outcome::Completed);
        }
    }

    #[tokio::test]
    async fn a_move_that_is_not_allowed_is_declined_and_the_send_finishes_where_it_started() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let content = vec![5u8; 1_500_000];
        let mut receiver = upgrading_receiver(theirs);
        let config = Config { upgrade_networks: Some(Vec::new()), ..over_bluetooth() };
        let mut run = start_with(ours, config, vec![file_with(&dir, "big.bin", &content).await]);

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let ReceivedOutcome::Completed { saved } = received(&mut receiver.events).await else {
            panic!("not completed")
        };
        assert!(std::fs::read(&saved[0].path).unwrap() == content);
        assert!(receiver.converse.await.unwrap().is_ok());
        let log = receiver.log.lock().unwrap().join("\n");
        assert!(log.contains("could not use the Wi-Fi upgrade"), "{log}");
        assert_eq!(mediums(&reported(&mut run.events)), vec![Medium::Bluetooth]);
    }

    // ---- Our own hotspot, offered to a phone that receives ----

    fn negotiation_event(frame: &nc::OfflineFrame) -> Option<UpgradeEvent> {
        upgrade::negotiation_of(frame).map(|(event, _)| event)
    }

    /// A sender over Bluetooth whose hotspot is a stand-in on the loopback address, and whether it was stopped.
    fn hosting() -> (Config, Arc<std::sync::atomic::AtomicBool>) {
        let (host, stopped) = softap::testing::loopback();
        (Config { hotspot_host: Some(host), ..over_bluetooth() }, stopped)
    }

    /// The phone's side up to our offer of the hotspot: what it names, read the way a phone reads it.
    async fn up_to_our_hotspot(phone: &mut Phone<DuplexStream>) -> upgrade::Hotspot {
        let offer =
            phone.read_until(|frame| negotiation_event(frame) == Some(UpgradeEvent::UpgradePathAvailable)).await;
        let info = upgrade::negotiation_of(&offer).unwrap().1.upgrade_path_info.clone().unwrap();
        assert_eq!(info.medium, Some(OfferedMedium::WifiHotspot as i32));
        assert_ne!(info.supports_disabling_encryption, Some(true), "the conversation stays encrypted");
        upgrade::hotspot_of(&info).unwrap()
    }

    /// Reads the file's chunks from `phone` until its last one, and returns its content.
    async fn read_file<S: AsyncRead + AsyncWrite + Unpin>(phone: &mut Phone<S>) -> Vec<u8> {
        let mut content = Vec::new();
        loop {
            let frame = phone.read_offline().await;
            let Some(transfer) = frame.v1.as_ref().and_then(|v1| v1.payload_transfer.as_ref()) else { continue };
            let is_file = transfer.payload_header.as_ref().and_then(|header| header.r#type)
                == Some(ptf::payload_header::PayloadType::File as i32);
            if !is_file {
                continue;
            }
            let chunk = transfer.payload_chunk.clone().unwrap_or_default();
            content.extend_from_slice(&chunk.body.unwrap_or_default());
            if chunk.flags.unwrap_or(0) & LAST_CHUNK != 0 {
                return content;
            }
        }
    }

    #[tokio::test]
    async fn a_phone_that_offers_no_path_is_offered_our_hotspot_and_the_send_moves_there() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let content: Vec<u8> = (0..1_500_000u32).map(|n| (n % 253) as u8).collect();
        let (config, stopped) = hosting();
        let mut run = start_with(ours, config, vec![file_with(&dir, "big.bin", &content).await]);
        let mut phone = accepting_phone(theirs).await;

        // No offer of its own: after the wait, ours comes, and the phone joins it and connects there.
        let hotspot = up_to_our_hotspot(&mut phone).await;
        assert!(hotspot.ssid.starts_with("DIRECT-") && hotspot.password.len() == 16, "{hotspot:?}");
        let mut tcp = TcpStream::connect(hotspot.targets[0]).await.unwrap();
        write_frame(&mut tcp, &upgrade::client_introduction("PhOn", true).encode_to_vec()).await.unwrap();
        let ack = read_frame(&mut tcp, MAX_FRAME_BYTES).await.unwrap();
        assert_eq!(
            negotiation_event(&nc::OfflineFrame::decode(ack.as_slice()).unwrap()),
            Some(UpgradeEvent::ClientIntroductionAck)
        );

        // The old channel is wound down as Nearby Connections does.
        phone.send(&upgrade::last_write()).await;
        phone.read_until(|frame| negotiation_event(frame) == Some(UpgradeEvent::LastWriteToPriorChannel)).await;
        phone.send(&upgrade::safe_to_close()).await;
        phone.read_until(|frame| negotiation_event(frame) == Some(UpgradeEvent::SafeToClosePriorChannel)).await;

        // The file comes whole over the new connection, encrypted with the session's keys.
        let Phone { channel, .. } = phone;
        let mut phone = Phone { stream: tcp, channel };
        assert!(read_file(&mut phone).await == content, "the file arrived damaged");
        phone.disconnect().await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let events = reported(&mut run.events);
        assert_eq!(mediums(&events), vec![Medium::Bluetooth, Medium::WifiLan], "{events:?}");
        assert!(
            events.iter().any(|event| matches!(event, Event::Log(line) if line.contains("joined our hotspot"))),
            "{events:?}"
        );
        assert!(stopped.load(std::sync::atomic::Ordering::SeqCst), "the hotspot stops when the send ends");
    }

    #[tokio::test]
    async fn a_phone_whose_own_path_was_declined_is_offered_our_hotspot_after() {
        // A slow link, as Bluetooth is: the files keep going out while the phone may offer its next path.
        let (ours, near) = duplex(64 * 1024);
        let (far, theirs) = duplex(64 * 1024);
        let ((near_read, near_write), (far_read, far_write)) = (split(near), split(far));
        tokio::spawn(slowly(near_read, far_write, 16 * 1024));
        tokio::spawn(async move {
            let (mut far_read, mut near_write) = (far_read, near_write);
            let _ = tokio::io::copy(&mut far_read, &mut near_write).await;
        });
        let dir = TempDir::new().unwrap();
        let (config, _stopped) = hosting();
        let config = Config { upgrade_networks: None, ..config };
        let _run = start_with(ours, config, vec![file_with(&dir, "big.bin", &vec![3u8; 3_000_000]).await]);
        let mut phone = accepting_phone(theirs).await;

        // Its network is not one of ours: an address on a network this computer is not on.
        phone.send(&path_offer(OfferedMedium::WifiLan, Ipv4Addr::new(8, 8, 8, 8), 4000)).await;
        let declined = Instant::now();
        let hotspot = up_to_our_hotspot(&mut phone).await;
        assert!(declined.elapsed() >= OFFER_WAIT, "the phone was given time to offer its next path");
        assert_eq!(*hotspot.targets[0].ip(), Ipv4Addr::LOCALHOST);
    }

    #[tokio::test]
    async fn a_phone_that_cannot_join_our_hotspot_gets_the_files_over_bluetooth_and_the_hotspot_stops() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let content = vec![9u8; 1_500_000];
        let (config, stopped) = hosting();
        let mut run = start_with(ours, config, vec![file_with(&dir, "big.bin", &content).await]);
        let mut phone = accepting_phone(theirs).await;

        up_to_our_hotspot(&mut phone).await;
        phone.send(&upgrade::failure(OfferedMedium::WifiHotspot as i32)).await;
        assert!(read_file(&mut phone).await == content);
        assert!(stopped.load(std::sync::atomic::Ordering::SeqCst), "the hotspot nobody joined is stopped");
        phone.disconnect().await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let events = reported(&mut run.events);
        assert_eq!(mediums(&events), vec![Medium::Bluetooth]);
        assert!(
            events.iter().any(|event| matches!(event, Event::Log(line) if line.contains("could not join our hotspot"))),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn no_hotspot_is_offered_to_a_phone_that_cannot_join_one_nor_for_a_small_send() {
        for (mediums, size) in [(Some(vec![RetryMedium::WifiLan as i32]), 1_500_000), (None, 50_000)] {
            let (ours, theirs) = duplex(1 << 20);
            let dir = TempDir::new().unwrap();
            let (config, _stopped) = hosting();
            let run = start_with(ours, config, vec![file_with(&dir, "f.bin", &vec![1u8; size]).await]);
            let (mut phone, _, _) = phone(theirs).await;
            pair(&mut phone).await;
            if let Some(mediums) = mediums {
                phone
                    .send(&offline(nc::v1_frame::FrameType::BandwidthUpgradeRetry, |v1| {
                        v1.bandwidth_upgrade_retry =
                            Some(nc::BandwidthUpgradeRetryFrame { supported_medium: mediums, ..Default::default() });
                    }))
                    .await;
            }
            phone.read_sharing().await;
            phone.send_sharing(&response(ns::connection_response_frame::Status::Accept)).await;
            let offered = Arc::new(Mutex::new(false));
            let seen = Arc::clone(&offered);
            phone
                .read_until(move |frame| {
                    if negotiation_event(frame) == Some(UpgradeEvent::UpgradePathAvailable) {
                        *seen.lock().unwrap() = true;
                    }
                    is_last_chunk_of_a_file(frame)
                })
                .await;
            assert!(!*offered.lock().unwrap(), "{size} bytes");
            phone.disconnect().await;
            assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        }
    }

    #[tokio::test]
    async fn the_folder_and_the_date_of_a_file_are_announced_and_written_in_every_chunk() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let mut file = file_with(&dir, "a.jpg", b"jpeg").await;
        file.folder = Some("Photos/2024".to_string());
        file.modified = Some(1_600_000_000_123);
        let run = start(ours, vec![file]);
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        let introduction = phone.read_sharing().await.v1.unwrap().introduction.unwrap();
        assert_eq!(introduction.file_metadata[0].parent_folder.as_deref(), Some("Photos/2024"));
        phone.send_sharing(&response(ns::connection_response_frame::Status::Accept)).await;

        let is_file_chunk = |frame: &nc::OfflineFrame| {
            let header =
                frame.v1.as_ref().and_then(|v1| v1.payload_transfer.as_ref()).and_then(|t| t.payload_header.as_ref());
            header.is_some_and(|header| header.r#type == Some(ptf::payload_header::PayloadType::File as i32))
        };
        for _ in 0..2 {
            let chunk = phone.read_until(is_file_chunk).await;
            let header = chunk.v1.unwrap().payload_transfer.unwrap().payload_header.unwrap();
            assert_eq!(header.parent_folder.as_deref(), Some("Photos/2024"));
            assert_eq!(header.last_modified_timestamp_millis, Some(1_600_000_000_123));
        }
        phone.disconnect().await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
    }

    #[tokio::test]
    async fn a_file_in_a_folder_reaches_our_own_receiver_in_that_folder_with_its_date() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let mut file = file_with(&dir, "a.jpg", b"jpeg").await;
        file.folder = Some("Photos/2024".to_string());
        file.modified = Some(1_600_000_000_000);
        let mut receiver = receiver(theirs, Decision::Accept);
        let run = start(ours, vec![file]);

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let ReceivedOutcome::Completed { saved } = received(&mut receiver.events).await else {
            panic!("not completed")
        };
        assert_eq!(saved[0].path, receiver.downloads.path().join("Photos").join("2024").join("a.jpg"));
        let date = UNIX_EPOCH + Duration::from_millis(1_600_000_000_000);
        assert_eq!(saved[0].modified, Some(date));
        assert_eq!(std::fs::metadata(&saved[0].path).unwrap().modified().unwrap(), date);
        assert!(receiver.log.lock().unwrap().iter().any(|line| line.contains("modification dates for 1 of 1 files")));
    }

    #[tokio::test]
    async fn a_file_on_disk_is_sent_with_its_modification_time() {
        let dir = TempDir::new().unwrap();
        let file = file_with(&dir, "a.txt", b"x").await;
        let on_disk = std::fs::metadata(&file.path).unwrap().modified().unwrap();
        let millis = on_disk.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as i64;
        assert_eq!(file.modified, Some(millis));
        assert_eq!(file.folder, None);
    }

    #[tokio::test]
    async fn the_connection_request_says_who_we_are_and_offers_no_upgrade() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);
        let (mut phone, pin, request) = phone(theirs).await;

        assert_eq!(request.endpoint_id.as_deref(), Some("Wxyz"));
        assert_eq!(
            request.endpoint_name.as_deref(),
            Some(b"Test computer".as_slice()),
            "the phone rejects a request without a name"
        );
        assert!(request.mediums.is_empty());
        let info = request.endpoint_info.unwrap();
        assert_eq!(super::super::receiver::endpoint_info_name(&info).as_deref(), Some("Test computer"));
        assert_eq!(request.keep_alive_interval_millis, Some(10_000));

        pair(&mut phone).await;
        let offer = phone.read_sharing().await;
        let introduction = offer.v1.unwrap().introduction.unwrap();
        assert_eq!(introduction.start_transfer, Some(true));
        assert_eq!(introduction.use_case, Some(ns::introduction_frame::SharingUseCase::NearbyShare as i32));
        let file = &introduction.file_metadata[0];
        assert_eq!(
            (file.name.as_deref(), file.size, file.mime_type.as_deref()),
            (Some("a.txt"), Some(3), Some("text/plain"))
        );
        assert_eq!(file.r#type, Some(ns::file_metadata::Type::Document as i32));

        phone.send_sharing(&response(ns::connection_response_frame::Status::NotEnoughSpace)).await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Refused(Refusal::NotEnoughSpace));
        let mut run_events = run.events;
        assert!(matches!(run_events.recv().await, Some(Event::Pin(shown)) if shown == pin));
    }

    #[tokio::test]
    async fn cancelling_while_the_user_decides_tells_the_phone() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        phone.read_sharing().await;

        run.cancel.send(true).unwrap();
        assert_eq!(kind_of(&phone.read_sharing().await), ns::v1_frame::FrameType::Cancel);
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Cancelled { by_peer: false });
    }

    #[tokio::test]
    async fn the_phone_cancelling_ends_the_send() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        phone.read_sharing().await;
        phone.send_sharing(&sharing_frame(ns::v1_frame::FrameType::Cancel, |_| {})).await;

        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Cancelled { by_peer: true });
    }

    #[tokio::test(start_paused = true)]
    async fn a_user_who_never_answers_times_the_offer_out() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        phone.read_sharing().await;

        // The phone keeps sending keep-alives, as it does while its user thinks.
        let keep = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                phone.send(&keep_alive()).await;
            }
        });
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Refused(Refusal::TimedOut));
        keep.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_phone_that_stops_reading_does_not_hold_a_cancellation_for_long() {
        // A small pipe that the phone never empties: the sender blocks in the middle of a chunk.
        let (ours, theirs) = duplex(16 * 1024);
        let dir = TempDir::new().unwrap();
        let run = start(ours, vec![file_with(&dir, "big.bin", &vec![7u8; 4 << 20]).await]);
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        phone.read_sharing().await;
        phone.send_sharing(&response(ns::connection_response_frame::Status::Accept)).await;

        tokio::time::sleep(Duration::from_secs(1)).await;
        run.cancel.send(true).unwrap();
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Cancelled { by_peer: false });
    }

    #[tokio::test]
    async fn a_phone_that_hangs_up_in_the_middle_is_a_failure() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        phone.read_sharing().await;
        phone.disconnect().await;

        assert!(run.task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn the_phone_refusing_the_connection_is_reported() {
        let (ours, mut theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start(ours, vec![file_with(&dir, "a.txt", b"abc").await]);
        read_frame(&mut theirs, MAX_FRAME_BYTES).await.unwrap();
        let client_init = read_frame(&mut theirs, MAX_FRAME_BYTES).await.unwrap();
        let (server, server_init) = Server::accept(&client_init).unwrap();
        write_frame(&mut theirs, &server_init).await.unwrap();
        let client_finish = read_frame(&mut theirs, MAX_FRAME_BYTES).await.unwrap();
        server.finish(&client_finish).unwrap();
        let reject = nc::OfflineFrame {
            version: Some(nc::offline_frame::Version::V1 as i32),
            v1: Some(nc::V1Frame {
                r#type: Some(nc::v1_frame::FrameType::ConnectionResponse as i32),
                connection_response: Some(nc::ConnectionResponseFrame {
                    response: Some(ResponseStatus::Reject as i32),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        write_frame(&mut theirs, &reject.encode_to_vec()).await.unwrap();

        let error = run.task.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("refused"), "{error}");
    }

    // ---- The PIN, confirmed here ----

    /// A file and a text, the content of the held sends.
    async fn a_file_and_a_text(dir: &TempDir) -> Content {
        Content {
            files: vec![file_with(dir, "a.txt", b"abc").await],
            texts: vec![note(TextKind::Text, "hi", "hello there", false)],
        }
    }

    /// The phone's side up to the introduction, and the payload ids it announces.
    async fn offered(theirs: DuplexStream) -> (Phone<DuplexStream>, Vec<i64>) {
        let (mut phone, _, _) = phone(theirs).await;
        pair(&mut phone).await;
        let introduction = phone.read_sharing().await.v1.unwrap().introduction.unwrap();
        let files = introduction.file_metadata.iter().filter_map(|file| file.payload_id);
        let ids: Vec<i64> = files.chain(introduction.text_metadata.iter().filter_map(|text| text.payload_id)).collect();
        assert_eq!(ids.len(), introduction.file_metadata.len() + introduction.text_metadata.len());
        (phone, ids)
    }

    async fn accept(phone: &mut Phone<DuplexStream>) {
        phone.send_sharing(&response(ns::connection_response_frame::Status::Accept)).await;
    }

    fn payload_id(frame: &nc::OfflineFrame) -> Option<i64> {
        frame.v1.as_ref()?.payload_transfer.as_ref()?.payload_header.as_ref()?.id
    }

    fn is_keep_alive(frame: &nc::OfflineFrame) -> bool {
        frame.v1.as_ref().and_then(|v1| v1.r#type) == Some(nc::v1_frame::FrameType::KeepAlive as i32)
    }

    fn is_cancel(frame: &nc::OfflineFrame) -> bool {
        let transfer = frame.v1.as_ref().and_then(|v1| v1.payload_transfer.as_ref());
        let body = transfer.and_then(|transfer| transfer.payload_chunk.as_ref()).and_then(|chunk| chunk.body.clone());
        body.filter(|body| !body.is_empty())
            .and_then(|body| ns::Frame::decode(body).ok())
            .is_some_and(|frame| kind_of(&frame) == ns::v1_frame::FrameType::Cancel)
    }

    /// Reads until `count` frames were `wanted`, keeping the line alive as a phone does. None may be of a payload of `ids`.
    async fn read_held(
        phone: &mut Phone<DuplexStream>,
        ids: &[i64],
        wanted: impl Fn(&nc::OfflineFrame) -> bool,
        count: usize,
    ) {
        let mut seen = 0;
        while seen < count {
            let frame = phone.read_offline().await;
            assert!(!payload_id(&frame).is_some_and(|id| ids.contains(&id)), "content went out: {frame:?}");
            if is_keep_alive(&frame) {
                phone.send(&keep_alive()).await;
            }
            seen += usize::from(wanted(&frame));
        }
    }

    /// Reads until the last chunk of every payload of `ids`.
    async fn read_all(phone: &mut Phone<DuplexStream>, ids: &[i64]) {
        let mut left = ids.to_vec();
        while !left.is_empty() {
            let frame = phone.read_offline().await;
            let Some(id) = payload_id(&frame) else { continue };
            let flags = frame.v1.and_then(|v1| v1.payload_transfer).and_then(|t| t.payload_chunk).and_then(|c| c.flags);
            if flags.unwrap_or(0) & LAST_CHUNK != 0 {
                left.retain(|other| *other != id);
            }
        }
    }

    /// The steps of a send, without its log and its progress.
    fn steps(events: &[Event]) -> Vec<Event> {
        let step = |event: &&Event| !matches!(event, Event::Pin(_) | Event::Log(_) | Event::Progress { .. });
        events.iter().filter(step).cloned().collect()
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_of_the_content_goes_out_until_the_pin_is_confirmed() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let mut run = start_held(ours, config(), a_file_and_a_text(&dir).await);
        let (mut phone, ids) = offered(theirs).await;
        accept(&mut phone).await;

        // Longer than a phone may be silent: the keep-alives go on both ways, and nothing else comes.
        let held = Instant::now();
        read_held(&mut phone, &ids, is_keep_alive, 6).await;
        assert!(held.elapsed() > SILENCE_LIMIT, "{:?}", held.elapsed());
        let events = reported(&mut run.events);
        assert_eq!(steps(&events), vec![Event::WaitingForAnswer, Event::WaitingForConfirmation]);
        assert!(!events.iter().any(|event| matches!(event, Event::Progress { .. })), "{events:?}");

        run.confirm.send(true).unwrap();
        read_all(&mut phone, &ids).await;
        phone.disconnect().await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let events = steps(&reported(&mut run.events));
        assert_eq!(events, vec![Event::Accepted, Event::Medium(Medium::WifiLan, None)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pin_confirmed_first_still_waits_for_the_phone_to_accept() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let mut run = start_held(ours, config(), a_file_and_a_text(&dir).await);
        let (mut phone, ids) = offered(theirs).await;
        run.confirm.send(true).unwrap();
        read_held(&mut phone, &ids, is_keep_alive, 2).await;

        accept(&mut phone).await;
        read_all(&mut phone, &ids).await;
        phone.disconnect().await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        assert_eq!(
            steps(&reported(&mut run.events)),
            vec![Event::WaitingForAnswer, Event::Accepted, Event::Medium(Medium::WifiLan, None)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_pin_nobody_confirms_ends_the_send_and_the_phone_is_told() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start_held(ours, config(), a_file_and_a_text(&dir).await);
        let (mut phone, ids) = offered(theirs).await;
        // The time counts from the phone's accept, whatever its user took.
        read_held(&mut phone, &ids, is_keep_alive, 5).await;
        accept(&mut phone).await;
        let accepted = Instant::now();
        read_held(&mut phone, &ids, is_cancel, 1).await;
        let waited = accepted.elapsed();
        assert!(waited >= CONFIRM_TIME && waited < CONFIRM_TIME + Duration::from_secs(1), "{waited:?}");
        // A receiver that is this program still has the transfer open then.
        assert!(waited + CANCEL_GRACE < Timeouts::default().session_idle);
        drop(phone);
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::NotConfirmed);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_here_while_the_pin_is_not_confirmed_tells_the_phone() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start_held(ours, config(), a_file_and_a_text(&dir).await);
        let (mut phone, ids) = offered(theirs).await;
        accept(&mut phone).await;
        read_held(&mut phone, &ids, is_keep_alive, 1).await;

        run.cancel.send(true).unwrap();
        read_held(&mut phone, &ids, is_cancel, 1).await;
        drop(phone);
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Cancelled { by_peer: false });
    }

    #[tokio::test(start_paused = true)]
    async fn the_phone_cancelling_while_the_pin_is_not_confirmed_ends_the_send() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let run = start_held(ours, config(), a_file_and_a_text(&dir).await);
        let (mut phone, ids) = offered(theirs).await;
        accept(&mut phone).await;
        read_held(&mut phone, &ids, is_keep_alive, 1).await;

        phone.send_sharing(&sharing_frame(ns::v1_frame::FrameType::Cancel, |_| {})).await;
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Cancelled { by_peer: true });
    }

    #[tokio::test]
    async fn the_send_moves_to_wifi_while_the_pin_is_not_confirmed_and_the_files_go_there() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let content: Vec<u8> = (0..4_000_000u32).map(|n| (n % 251) as u8).collect();
        let mut receiver = upgrading_receiver(theirs);
        let content_sent = Content { files: vec![file_with(&dir, "big.bin", &content).await], texts: Vec::new() };
        let mut run = start_held(ours, over_bluetooth(), content_sent);

        let mut held = Vec::new();
        while !matches!(held.last(), Some(Event::Log(line)) if line.contains("now runs over Wi-Fi")) {
            held.push(run.events.recv().await.expect("the move ends before the send"));
        }
        let moved = Event::OnNetwork(Ipv4Addr::LOCALHOST);
        assert_eq!(steps(&held), vec![Event::WaitingForAnswer, Event::WaitingForConfirmation, moved]);
        assert!(!held.iter().any(|event| matches!(event, Event::Progress { .. })), "{held:?}");

        run.confirm.send(true).unwrap();
        assert_eq!(run.task.await.unwrap().unwrap(), Outcome::Completed);
        let ReceivedOutcome::Completed { saved } = received(&mut receiver.events).await else {
            panic!("not completed")
        };
        assert!(std::fs::read(&saved[0].path).unwrap() == content, "the file arrived damaged");
        assert_eq!(mediums(&reported(&mut run.events)), vec![Medium::WifiLan], "told once, when the files start");
    }

    #[tokio::test(start_paused = true)]
    async fn a_pin_confirmed_after_the_time_for_the_phones_offer_still_gets_our_hotspot_offered() {
        let (ours, theirs) = duplex(1 << 20);
        let dir = TempDir::new().unwrap();
        let (config, _stopped) = hosting();
        let files = vec![file_with(&dir, "big.bin", &vec![9u8; 1_500_000]).await];
        let run = start_held(ours, config, Content { files, texts: Vec::new() });
        let (mut phone, ids) = offered(theirs).await;
        accept(&mut phone).await;
        let not_ours = |frame: &nc::OfflineFrame| {
            assert_ne!(negotiation_event(frame), Some(UpgradeEvent::UpgradePathAvailable), "not before the PIN");
            is_keep_alive(frame)
        };
        read_held(&mut phone, &ids, not_ours, 2).await;

        run.confirm.send(true).unwrap();
        up_to_our_hotspot(&mut phone).await;
    }

    #[tokio::test]
    async fn something_that_is_not_a_regular_file_cannot_be_offered() {
        let dir = TempDir::new().unwrap();
        assert!(LocalFile::open(dir.path()).await.is_err());
        assert!(LocalFile::open(&dir.path().join("missing.txt")).await.is_err());
        let file = file_with(&dir, "Photo.JPG", b"x").await;
        assert_eq!((file.name.as_str(), file.mime.as_str(), file.size), ("Photo.JPG", "image/jpeg", 1));
    }

    #[test]
    fn media_types_follow_the_extension_and_unknown_ones_stay_generic() {
        assert_eq!(mime_of("a.mp4"), "video/mp4");
        assert_eq!(mime_of("noextension"), "application/octet-stream");
        assert_eq!(mime_of("archive.tar.gz"), "application/octet-stream");
        assert_eq!(file_type_of("image/png"), ns::file_metadata::Type::Image);
        assert_eq!(file_type_of("application/pdf"), ns::file_metadata::Type::Document);
        assert_eq!(file_type_of("application/zip"), ns::file_metadata::Type::Unknown);
    }

    #[tokio::test]
    async fn connecting_to_a_closed_port_fails_and_an_empty_list_of_addresses_too() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(connect(&[Ipv4Addr::LOCALHOST], port).await.is_err());
        assert!(connect(&[], port).await.is_err());
    }

    #[tokio::test]
    async fn sending_nothing_is_refused_at_once() {
        let (ours, _theirs) = duplex(1024);
        let (events, _) = mpsc::unbounded_channel();
        let (_confirm, confirm_rx) = watch::channel(true);
        let (_cancel, cancel_rx) = watch::channel(false);
        assert!(send(ours, config(), Vec::new(), events, confirm_rx, cancel_rx).await.is_err());
    }

    #[tokio::test]
    async fn a_move_connects_to_the_address_that_answers_with_attempts_going_round() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(address) => address,
            _ => unreachable!(),
        };
        // A port nobody listens on any more: refused at once.
        let closed = {
            let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            match gone.local_addr().unwrap() {
                std::net::SocketAddr::V4(address) => address,
                _ => unreachable!(),
            }
        };
        let (_, target, tries) = connect_staggered(&[closed, open], None).await.unwrap();
        assert_eq!(target, open);
        assert_eq!(tries, 2, "the second attempt goes to the second address");
        assert!(connect_staggered(&[], None).await.is_err());
    }

    #[tokio::test]
    async fn a_connection_from_the_hotspot_address_leaves_from_that_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(target) = listener.local_addr().unwrap() else { unreachable!() };
        let from = Ipv4Addr::new(127, 0, 0, 2);
        let (_, connected, _) = connect_staggered(&[target], Some(from)).await.unwrap();
        assert_eq!(connected, target);
        let (_, peer) = listener.accept().await.unwrap();
        assert_eq!(peer.ip(), IpAddr::V4(from));
    }
}
