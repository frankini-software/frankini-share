// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Quick Share receiver as the application uses it.
//!
//! It makes this computer visible to phones (on the network through mDNS, and over Bluetooth), serves the
//! conversations they start, and reports what happens as [`Update`]s for the application to show. The
//! user stays in charge: every offer waits for [`Receiver::respond`].
//!
//! Nothing in here may print: when the helper serves, its standard output is the IPC channel, and a stray
//! line would corrupt it. Everything worth telling goes out as [`Update::Log`].

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mdns_sd::{ServiceDaemon, ServiceInfo};
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::base64url::encode as base64url;
use super::ble::{self, ENDPOINT_ID_LEN, VERSION_AND_PCP};
use super::crypto;
use super::framing::{read_frame, write_frame, MAX_HANDSHAKE_FRAME_BYTES};
use super::log_budget::{within_budget, LogBudget};
use super::proto::location::nearby::connections::connection_request_frame::Medium as WifiLanMedium;
use super::proto::location::nearby::connections::connection_response_frame::ResponseStatus;
use super::proto::location::nearby::connections::offline_frame::Version;
use super::proto::location::nearby::connections::v1_frame::FrameType;
use super::proto::location::nearby::connections::{ConnectionResponseFrame, OfflineFrame, V1Frame};
use super::rfcomm;
use super::secure::SecureChannel;
use super::sharing::{self, Peer};
use super::stick_ble::{self, StickAdvert, StickBle};
use super::ukey2::{alert_message, Server};
use crate::caps::Transport;
use crate::inbox::{FileDates, Inbox};
use crate::netlink::{self, Link};
use crate::peer_text;
use crate::transfer::{
    Coordinator, Decision, Limits, Medium, Offer, OfferRequest, Outcome, ReceivedText, Timeouts, TransferEvent,
};
use crate::BoxError;

/// The mDNS service type of Quick Share receivers on the local network. Taken from NearDrop's
/// protocol notes; Google's sources do not spell it out, so it is the first suspect if a phone does
/// not list this computer.
pub(super) const SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

const DEVICE_TYPE_LAPTOP: u8 = 3;

/// The bit of the endpoint info header that says the device does not show its name.
const HIDDEN_BIT: u8 = 0b1_0000;

const ENDPOINT_ID_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The salt and the encrypted metadata key that tell a phone which certificate belongs to a device.
/// We have no certificates, so they are random, which phones accept.
pub(super) const METADATA_KEY_LEN: usize = 16;

const MAX_NAME_BYTES: usize = u8::MAX as usize;

/// The longest phone name passed on to the application, as for this computer's own name.
const MAX_PEER_NAME_CHARS: usize = 64;

/// How long the phone may stay silent before we give up on it.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the whole handshake may take, from the connection to the encrypted channel. A phone needs well under a
/// second over the network and a few over Bluetooth; a connection that dawdles only holds a place.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(15);

fn invalid(message: impl Into<String>) -> BoxError {
    io::Error::new(io::ErrorKind::InvalidData, message.into()).into()
}

/// Whether `id` is an endpoint id as the protocol makes them: four ASCII letters or digits.
fn is_endpoint_id(id: &str) -> bool {
    id.len() == ENDPOINT_ID_LEN && id.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Four random alphanumeric characters that identify this device to the phone.
pub fn random_endpoint_id() -> Result<[u8; ENDPOINT_ID_LEN], crypto::CryptoError> {
    let mut id = [0u8; ENDPOINT_ID_LEN];
    let mut filled = 0;
    while filled < ENDPOINT_ID_LEN {
        // Bytes at or above the largest multiple of the alphabet size are dropped, so that every
        // character is equally likely.
        let limit = 256 - 256 % ENDPOINT_ID_ALPHABET.len();
        for byte in crypto::random::<16>()? {
            if usize::from(byte) < limit && filled < ENDPOINT_ID_LEN {
                id[filled] = ENDPOINT_ID_ALPHABET[usize::from(byte) % ENDPOINT_ID_ALPHABET.len()];
                filled += 1;
            }
        }
    }
    Ok(id)
}

/// The name of the mDNS instance: the endpoint id wrapped in the fixed bytes the phones look for.
fn instance_name(endpoint_id: &[u8; ENDPOINT_ID_LEN]) -> String {
    let mut bytes = vec![VERSION_AND_PCP];
    bytes.extend_from_slice(endpoint_id);
    bytes.extend_from_slice(&ble::SERVICE_ID_HASH);
    bytes.extend_from_slice(&[0, 0]);
    base64url(&bytes)
}

/// What a phone shows in its list: the kind of device and its name.
pub fn endpoint_info(device_name: &str, metadata_key: [u8; METADATA_KEY_LEN]) -> Vec<u8> {
    // Cut on a character boundary so the name stays valid UTF-8.
    let mut end = device_name.len().min(MAX_NAME_BYTES);
    while !device_name.is_char_boundary(end) {
        end -= 1;
    }
    let name = &device_name.as_bytes()[..end];

    // Version 0, visible (the bit is clear), then the device type.
    let mut info = vec![DEVICE_TYPE_LAPTOP << 1];
    info.extend_from_slice(&metadata_key);
    info.push(name.len() as u8);
    info.extend_from_slice(name);
    info
}

/// The endpoint info of a device that does not show its name: the same header with the visibility bit
/// set, and the metadata key, without a name. It is short enough for a BLE fast advertisement.
fn hidden_endpoint_info(metadata_key: [u8; METADATA_KEY_LEN]) -> Vec<u8> {
    let mut info = vec![DEVICE_TYPE_LAPTOP << 1 | HIDDEN_BIT];
    info.extend_from_slice(&metadata_key);
    info
}

/// The visible name that an endpoint info carries, if it carries one. It is whatever the sender claims.
pub fn endpoint_info_name(info: &[u8]) -> Option<String> {
    let flags = *info.first()?;
    if flags & HIDDEN_BIT != 0 {
        return None;
    }
    let length = usize::from(*info.get(1 + METADATA_KEY_LEN)?);
    let start = 2 + METADATA_KEY_LEN;
    info.get(start..start + length).map(|bytes| String::from_utf8_lossy(bytes).into_owned())
}

/// Reads the part of an endpoint info that is worth showing in a log.
fn describe_endpoint_info(info: &[u8]) -> String {
    let Some(&flags) = info.first() else { return "empty".to_string() };
    let device_type = flags >> 1 & 0b111;
    format!("version {}, device type {device_type}, name {:?}", flags >> 5, endpoint_info_name(info))
}

#[allow(deprecated)] // the numeric `status` is deprecated, but older phones still read it
pub(super) fn connection_response_accept() -> Vec<u8> {
    OfflineFrame {
        version: Some(Version::V1 as i32),
        v1: Some(V1Frame {
            r#type: Some(FrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
    .encode_to_vec()
}

/// Parses `bytes` as an offline frame with a known type, or says it is something else.
fn offline_frame(bytes: &[u8]) -> Option<V1Frame> {
    let frame = OfflineFrame::decode(bytes).ok()?;
    let v1 = frame.v1?;
    (frame.version == Some(Version::V1 as i32) && v1.r#type.is_some_and(|kind| kind != 0)).then_some(v1)
}

/// The first bytes of a frame we could not make sense of, for the log.
fn preview(bytes: &[u8]) -> String {
    let shown: Vec<String> = bytes.iter().take(24).map(|byte| format!("{byte:02x}")).collect();
    format!("{} bytes: {}{}", bytes.len(), shown.join(" "), if bytes.len() > 24 { " ..." } else { "" })
}

/// The next frame of the handshake, before anything is encrypted: small, and within [`IDLE_TIMEOUT`].
async fn next_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, BoxError> {
    match timeout(IDLE_TIMEOUT, read_frame(reader, MAX_HANDSHAKE_FRAME_BYTES)).await {
        Ok(frame) => Ok(frame?),
        Err(_) => Err(invalid("the phone was silent for too long")),
    }
}

/// What the handshake produced.
struct Handshake {
    pin: String,
    channel: SecureChannel,
    /// What the phone said about itself in the connection request.
    peer: Peer,
}

/// The first messages of a connection, from the connection request to the exchange of connection
/// responses. `log` receives one line for every step.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    log: &mut (dyn FnMut(String) + Send),
) -> Result<Handshake, BoxError> {
    let first = next_frame(stream).await?;
    let request = offline_frame(&first)
        .filter(|frame| frame.r#type == Some(FrameType::ConnectionRequest as i32))
        .and_then(|frame| frame.connection_request)
        .ok_or_else(|| invalid(format!("the first frame is not a connection request ({})", preview(&first))))?;
    // The id is shown to the application and written to the log: it must be what the protocol makes, not
    // whatever a stranger put there.
    let endpoint_id = request.endpoint_id.clone().unwrap_or_default();
    if !is_endpoint_id(&endpoint_id) {
        return Err(invalid("the connection request carries no valid endpoint id"));
    }
    log(format!(
        "connection request from endpoint {endpoint_id:?}, {} mediums {:?}, keep-alive every {:?} ms",
        request.mediums.len(),
        request.mediums.iter().take(16).collect::<Vec<_>>(),
        request.keep_alive_interval_millis,
    ));
    log(format!(
        "  its endpoint info: {}",
        describe_endpoint_info(request.endpoint_info.as_deref().unwrap_or_default())
    ));

    let client_init = next_frame(stream).await?;
    let (server, server_init) = match Server::accept(&client_init) {
        Ok(accepted) => accepted,
        Err(error) => {
            log(format!("the key exchange was refused: {error}"));
            if let Some(alert) = error.alert_type() {
                // The connection is lost anyway; the alert only helps the phone report the cause.
                let _ = write_frame(stream, &alert_message(alert)).await;
            }
            return Err(error.into());
        }
    };
    write_frame(stream, &server_init).await?;
    log("client init accepted, server init sent".to_string());

    let client_finish = next_frame(stream).await?;
    let session = server.finish(&client_finish)?;
    let pin = session.pin();
    log(format!("key exchange done, PIN {pin}"));

    // Both sides now send an unencrypted connection response; everything after it is encrypted.
    write_frame(stream, &connection_response_accept()).await?;
    let response = next_frame(stream).await?;
    match offline_frame(&response) {
        Some(frame) if frame.r#type == Some(FrameType::ConnectionResponse as i32) => {
            let body = frame.connection_response.unwrap_or_default();
            log(format!("connection response from the phone: {:?}", body.response));
            if !phone_accepts(&body) {
                return Err(invalid("the phone refused the connection"));
            }
        }
        _ => return Err(invalid(format!("expected a connection response ({})", preview(&response)))),
    }
    let name = endpoint_info_name(request.endpoint_info.as_deref().unwrap_or_default())
        .map(|name| peer_text::clean(&name, MAX_PEER_NAME_CHARS))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "unknown phone".to_string());
    let peer = Peer {
        endpoint_id,
        name,
        kind: super::discovery::kind_of(request.endpoint_info.as_deref().unwrap_or_default()),
        wifi_lan: request.mediums.contains(&(WifiLanMedium::WifiLan as i32)),
        wifi_hotspot: request.mediums.contains(&(WifiLanMedium::WifiHotspot as i32)),
        address: None,
    };
    Ok(Handshake { pin, channel: session.channel, peer })
}

/// Whether the phone's connection response accepts the connection. Newer phones say so in `response`; older ones
/// only set the numeric `status`, where 0 is "accept".
#[allow(deprecated)] // the numeric `status` is deprecated, but older phones still send only that
fn phone_accepts(response: &ConnectionResponseFrame) -> bool {
    match response.response.and_then(|value| ResponseStatus::try_from(value).ok()) {
        Some(ResponseStatus::Accept) => true,
        Some(ResponseStatus::Reject) => false,
        _ => response.status.is_none_or(|status| status == 0),
    }
}

/// One whole conversation with a phone: the handshake, then the sharing layer until it ends. Files go
/// through `coordinator`. `address` is where the phone connected from, none for Bluetooth; `options` say
/// among other things which medium the connection is (one already on the network has nothing to upgrade to).
pub(super) async fn converse<S>(
    mut stream: S,
    address: Option<IpAddr>,
    options: sharing::Options,
    coordinator: Arc<Coordinator>,
    log: impl Fn(String) + Send + Sync + 'static,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let log = Arc::new(log);
    let handshake_log = Arc::clone(&log);
    // Each step has its own silence limit; this bounds them all together, so that a connection that sends a
    // frame now and then cannot hold its place for long.
    let mut handshake = timeout(HANDSHAKE_DEADLINE, handshake(&mut stream, &mut |line| handshake_log(line)))
        .await
        .map_err(|_| invalid("the handshake took too long"))??;
    handshake.peer.address = address;
    log(format!("compare this PIN with the phone: {}", handshake.pin));

    let sharing_log = Arc::clone(&log);
    sharing::receive(stream, handshake.channel, handshake.peer, handshake.pin, coordinator, options, move |line| {
        sharing_log(line)
    })
    .await?;
    log("the conversation ended".to_string());
    Ok(())
}

/// How the receiver uses Bluetooth once a phone has found it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bluetooth {
    /// The phone connects over Bluetooth classic (RFCOMM), as it does with Google's Windows app.
    Classic,
    /// No RFCOMM service and only a connectable BLE advertisement, with no adapter address. Only one
    /// program on a computer gets the connections to the `NearbySharing` RFCOMM service, and the phone's
    /// connection request does not say which device entry was picked, so with Google's app running the
    /// phone can reach us even when Google's entry was picked. Without an address the
    /// phone has nothing to reach over Bluetooth classic and tries BLE, which Google's
    /// Windows app does not accept data on (its `ble_server_socket.cc` never queues a socket).
    LowEnergyOnly,
}

/// Which Bluetooth LE advertisements go with the classic service. Both by default; the probe can send one
/// alone, to see which of them gets the computer listed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Advertisements {
    /// The long form as an extended advertisement.
    pub extended: bool,
    /// The GATT form: the header, and the long form in a characteristic.
    pub gatt: bool,
}

impl Default for Advertisements {
    fn default() -> Self {
        Self { extended: true, gatt: true }
    }
}

/// How a Bluetooth LE advertisement was sent, for the log.
type Description = &'static str;

/// Starts the Bluetooth LE advertisement in the richest form the adapter allows.
async fn advertise_over_bluetooth(
    identity: &Identity,
    adapter: &ble::AdapterInfo,
) -> Result<(ble::Advertiser, Description), BoxError> {
    let token = crypto::random::<{ ble::DEVICE_TOKEN_LEN }>()?;
    let long = adapter
        .extended_advertising
        .then(|| ble::long_advertisement(&identity.endpoint_id, &identity.info, adapter.address))
        .flatten()
        .and_then(|payload| ble::long_on_air(&payload, token));
    match long {
        Some(data) => {
            let advertiser = ble::advertise(ble::SERVICE_UUID, &data, true).await?;
            Ok((advertiser, "long form, extended, with the name and the adapter address"))
        }
        None => {
            let data = ble::fast_advertisement(&identity.endpoint_id, &hidden_endpoint_info(identity.metadata_key))
                .and_then(|payload| ble::fast_on_air(&payload, token))
                .ok_or_else(|| invalid("the hidden endpoint info is too long for a fast advertisement"))?;
            let advertiser = ble::advertise(ble::SERVICE_UUID, &data, false).await?;
            Ok((advertiser, "short form only (this adapter has no extended advertising)"))
        }
    }
}

/// Starts the GATT form of the long advertisement, the way Google's receivers reach every phone: the phone
/// sees the header, connects, reads the name and the adapter address, and then connects over Bluetooth
/// classic. The long form alone, as an extended advertisement, does not get us listed.
async fn advertise_gatt_form(
    identity: &Identity,
    adapter: &ble::AdapterInfo,
) -> Result<ble::ConnectableAdvertiser, BoxError> {
    let token = crypto::random::<{ ble::DEVICE_TOKEN_LEN }>()?;
    let slot = ble::long_advertisement(&identity.endpoint_id, &identity.info, adapter.address)
        .and_then(|payload| ble::long_on_air(&payload, token))
        .ok_or_else(|| invalid("the endpoint info is too long for a long advertisement"))?;
    let dummy = crypto::random::<{ ble::DUMMY_SERVICE_ID_BYTES }>()?;
    let slots = [slot];
    let header = ble::advertisement_header(&slots, &dummy, false).ok_or_else(|| invalid("no advertisement header"))?;
    ble::advertise_gatt(&header, &slots).await
}

/// Starts the advertisement a phone can connect to over BLE, which carries the short form, with the Weave
/// characteristics a phone opens its BLE socket on: each socket is served by the core's Weave server and handed to
/// `connections`, where it is served as an RFCOMM connection is.
async fn advertise_connectable(
    identity: &Identity,
    connections: mpsc::Sender<DuplexStream>,
    updates: &Updates,
) -> Result<ble::ConnectableAdvertiser, BoxError> {
    let token = crypto::random::<{ ble::DEVICE_TOKEN_LEN }>()?;
    let data = ble::fast_advertisement(&identity.endpoint_id, &hidden_endpoint_info(identity.metadata_key))
        .and_then(|payload| ble::fast_on_air(&payload, token))
        .ok_or_else(|| invalid("the hidden endpoint info is too long for a fast advertisement"))?;
    let (events, incoming) = ble::gatt_events();
    let (advertiser, notifier) = ble::advertise_weave(ble::SERVICE_UUID, &data, false, events).await?;
    // The server ends when the advertiser goes: its handlers, which hold the other end of `events`, go with it.
    tokio::spawn(super::weave::serve(incoming, notifier, connections, weave_log(updates.clone())));
    Ok(advertiser)
}

/// The Weave server's lines, which a phone can cause, within a budget.
fn weave_log(updates: Updates) -> impl Fn(String) + Send + Sync + 'static {
    within_budget(move |line| say(&updates, format!("BLE socket: {line}")))
}

/// What the receiver advertises on the stick's Bluetooth: the long form with the name (extended, connectable, with no
/// adapter address, so that a phone opens a BLE socket) and the short form (legacy, connectable), each on its own slot.
fn stick_adverts(identity: &Identity) -> Result<Vec<StickAdvert>, BoxError> {
    let token = crypto::random::<{ ble::DEVICE_TOKEN_LEN }>()?;
    let long = ble::long_advertisement(&identity.endpoint_id, &identity.info, [0; ble::BLUETOOTH_ADDRESS_LEN])
        .and_then(|payload| ble::long_on_air(&payload, token))
        .ok_or_else(|| invalid("the endpoint info is too long for a long advertisement"))?;
    let fast = ble::fast_advertisement(&identity.endpoint_id, &hidden_endpoint_info(identity.metadata_key))
        .and_then(|payload| ble::fast_on_air(&payload, token))
        .ok_or_else(|| invalid("the hidden endpoint info is too long for a fast advertisement"))?;
    let slot = stick_ble::FIRST_RECEIVER_SLOT;
    Ok(vec![
        StickAdvert { slot, uuid: ble::SERVICE_UUID, data: long, extended: true, connectable: true },
        StickAdvert { slot: slot + 1, uuid: ble::SERVICE_UUID, data: fast, extended: false, connectable: true },
    ])
}

// ---- The identity ----

/// What is kept of the identity between runs. Neither value is secret: both go out over the air.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredIdentity {
    endpoint_id: String,
    /// Lower-case hex.
    metadata_key: String,
}

impl StoredIdentity {
    /// The values, if they are what the protocol expects: four alphanumeric characters and sixteen bytes.
    fn parse(&self) -> Option<([u8; ENDPOINT_ID_LEN], [u8; METADATA_KEY_LEN])> {
        let endpoint_id: [u8; ENDPOINT_ID_LEN] = self.endpoint_id.as_bytes().try_into().ok()?;
        if !endpoint_id.iter().all(u8::is_ascii_alphanumeric) || self.metadata_key.len() != 2 * METADATA_KEY_LEN {
            return None;
        }
        let mut key = [0u8; METADATA_KEY_LEN];
        for (byte, pair) in key.iter_mut().zip(self.metadata_key.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some((endpoint_id, key))
    }
}

/// The endpoint id and metadata key of this computer. A phone tells devices apart by them, so a run that
/// picks new ones is a new device to it: the old entry lingers greyed out and the new one appears next to
/// it. They are therefore kept in `file` and reused. A missing or damaged file is not a reason to fail: a
/// new identity is made, and kept if it can be; if it cannot, it lasts for this run.
fn stored_identity(
    file: Option<&Path>,
    updates: &Updates,
) -> Result<([u8; ENDPOINT_ID_LEN], [u8; METADATA_KEY_LEN]), BoxError> {
    if let Some(known) = file
        .and_then(|file| fs::read_to_string(file).ok())
        .and_then(|text| serde_json::from_str::<StoredIdentity>(&text).ok())
        .and_then(|stored| stored.parse())
    {
        return Ok(known);
    }
    let endpoint_id = random_endpoint_id()?;
    let metadata_key = crypto::random::<METADATA_KEY_LEN>()?;
    if let Some(file) = file {
        let stored = StoredIdentity {
            endpoint_id: String::from_utf8_lossy(&endpoint_id).into_owned(),
            metadata_key: crate::hex::encode_lower(&metadata_key),
        };
        if let Err(error) = keep(file, &stored) {
            say(updates, format!("cannot keep the identity in {}: {error}", file.display()));
        }
    }
    Ok((endpoint_id, metadata_key))
}

/// Writes the identity next to `file` first and then moves it into place, so that a crash in between never
/// leaves half a file.
fn keep(file: &Path, stored: &StoredIdentity) -> io::Result<()> {
    let text = serde_json::to_string(stored).map_err(io::Error::other)?;
    let mut temporary = file.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    fs::write(&temporary, text)?;
    fs::rename(&temporary, file).inspect_err(|_| {
        let _ = fs::remove_file(&temporary);
    })
}
// ---- The receiver ----

/// How often the Bluetooth advertisement is checked to be still on the air, and idle transfers are ended.
const HOUSEKEEPING: Duration = Duration::from_secs(3);

/// How old the staging folder of an interrupted transfer must be to be removed at the start. A day is far longer
/// than any transfer, and keeps the sweep away from one that another process is receiving into the same folder.
const LEFTOVER_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// How long stopping waits for the goodbye to go out.
const GOODBYE_WAIT: Duration = Duration::from_secs(1);

/// The longest [`Receiver::stop`] takes: the announcement's goodbye; the rest waits for nothing.
pub const STOP_WITHIN: Duration = GOODBYE_WAIT;

/// The most conversations served at once over the network. The coordinator lets only one of them transfer files, but
/// each stranger on the network that connects costs a task until its handshake times out.
const MAX_NETWORK_CONNECTIONS: usize = 4;

/// The most conversations served at once over Bluetooth, classic and LE together. These places are Bluetooth's own:
/// hosts on the network that take every place of theirs cannot keep a phone nearby out.
const MAX_BLUETOOTH_CONNECTIONS: usize = 2;

/// The most conversations served at once for one address, and for Bluetooth as a whole: a single device can then
/// never take every place, and a phone that tries again while its last attempt is still being given up on gets in.
const MAX_CONNECTIONS_PER_SOURCE: usize = 2;

/// What a receiver is started with.
pub struct Config {
    /// The name phones list. Cut to fit what the protocol carries.
    pub device_name: String,
    /// The folder received files end up in. It must exist.
    pub download_dir: PathBuf,
    /// Which of the sender's dates the received files are given.
    pub file_dates: FileDates,
    pub bluetooth: Bluetooth,
    pub advertisements: Advertisements,
    pub limits: Limits,
    pub timeouts: Timeouts,
    /// False announces nothing (no mDNS, no Bluetooth): only the TCP port listens. For tests.
    pub announce: bool,
    /// Where the identity (endpoint id and metadata key) is kept, so that phones recognise the computer after
    /// a restart instead of listing it twice. None gives a new identity every time, unless `identity` gives one.
    pub identity_file: Option<PathBuf>,
    /// The identity to use, kept by the caller for as long as it wants phones to see the same computer (the session
    /// keeps one for the run); it takes the place of `identity_file`. See [`Receiver::identity`].
    pub identity: Option<RunIdentity>,
    /// Tells whether another Quick Share service runs on this computer, and which program it is. Asked every
    /// few seconds: Bluetooth is given up while it is there and taken back when it is gone.
    pub other_service: Detector,
    /// How long the computer stays visible. None means until stopped. When the time is up while an offer waits
    /// or a transfer runs, the receiver stays visible until that ends and only then hides: the time never cuts a
    /// transfer.
    pub visible_for: Option<Duration>,
    /// The stick's Bluetooth through the radio service, a second BLE medium for phones ([`StickBle::shared`] for the
    /// installed service, [`StickBle::start`] with [`stick_ble::connect_to`] for one registered under another pipe).
    /// Its service also opens the firewall for a hotspot this computer hosts for a phone; without a stick that is
    /// asked of the installed service. None announces nothing on a stick.
    pub stick: Option<StickBle>,
}

/// See [`Config::other_service`]. Production code passes [`super::coexist::other_service`].
pub type Detector = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// What the receiver offers phones right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The tiers this computer is advertising on. Bluetooth is listed while it is wanted, even if the radio is
    /// switched off at the moment and will be started when it is switched on.
    pub transports: Vec<Transport>,
    /// The kinds of adapter, Wi-Fi first, whose networks the announcement on the local network reaches: those with a
    /// usable private IPv4 address (see [`netlink::local_links`]). Empty while nothing is announced.
    pub lan: Vec<Link>,
    /// The program of another Quick Share service on this computer. While it is there Bluetooth is left to it
    /// (see [`super::coexist`]) and the receiver works on the network only.
    pub other_service: Option<String>,
    /// Whether phones can find this computer. False after the time was up or after a stop.
    pub visible: bool,
    /// When the time is up, in milliseconds since the Unix epoch; none if there is no limit. A transfer that is
    /// still going on at that moment is not cut (see [Config::visible_for]), so the time can be in the past
    /// while the computer is still visible.
    pub visible_until: Option<u64>,
}

/// What a receiver reports. Nothing here is printed: when the helper serves, its standard output is the
/// IPC channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// A phone wants to send files; answer with [`Receiver::respond`].
    Offer {
        offer: Offer,
        transport: Transport,
    },
    Progress {
        transfer_id: String,
        bytes_done: u64,
        bytes_total: u64,
        current_file: String,
    },
    /// The data of an accepted transfer travels over `medium`: said when it starts and when it moves. `link` is the
    /// kind of this computer's adapter it runs over on the local network, when that is known.
    Medium {
        transfer_id: String,
        medium: Medium,
        link: Option<Link>,
    },
    /// A text arrived whole; it comes before the `Done` of its transfer.
    Text {
        transfer_id: String,
        text: ReceivedText,
    },
    /// Everything has arrived; the files wait in the private folder for the user to say where they go.
    AwaitingDestination {
        transfer_id: String,
    },
    /// The last update of every transfer, exactly once.
    Done {
        transfer_id: String,
        outcome: Outcome,
    },
    /// What the receiver offers changed: another Quick Share service came or went, the Bluetooth service
    /// started or stopped being wanted, or the kinds of adapter the announcement reaches changed.
    Status(Status),
    Log(String),
}

pub(crate) type Pending = Arc<Mutex<HashMap<String, (oneshot::Sender<Decision>, Transport)>>>;

/// Where the receiver's updates go, and AirDrop's offers and log ([`crate::airdrop::updates_channel`]). It is bounded:
/// log lines, which a peer can cause, are dropped when the application does not keep up, and progress too; what
/// changes a transfer's state is waited for.
pub type Updates = mpsc::Sender<Update>;

/// How many updates may wait for the application.
pub(crate) const UPDATE_BACKLOG: usize = 1024;

/// The endpoint id and metadata key of a receiver, as given back by [`Receiver::identity`] to start the next one with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunIdentity {
    endpoint_id: [u8; ENDPOINT_ID_LEN],
    metadata_key: [u8; METADATA_KEY_LEN],
}

/// What identifies this computer to a phone.
#[derive(Clone)]
struct Identity {
    endpoint_id: [u8; ENDPOINT_ID_LEN],
    info: Vec<u8>,
    metadata_key: [u8; METADATA_KEY_LEN],
}

/// What makes the computer visible to phones; dropped (or stopped) when it should not be.
struct Visibility {
    tasks: Vec<JoinHandle<()>>,
    daemon: Option<ServiceDaemon>,
    /// The full name of the mDNS service, to say goodbye to it.
    service: Option<String>,
}

/// Something the housekeeping task is asked to do.
enum Command {
    /// Look at once instead of at the next round, and answer with the result.
    Refresh(oneshot::Sender<Status>),
    /// Change the time left to be visible, counted from now; none removes the limit.
    VisibleFor(Option<Duration>, oneshot::Sender<Status>),
}

/// What is visible, shared between the receiver and its housekeeping task: the task hides it when the time is up.
type SharedVisibility = Arc<Mutex<Option<Visibility>>>;

/// How long [`Receiver::refresh`] waits for the answer.
const REFRESH_WAIT: Duration = Duration::from_secs(5);

/// This computer as a Quick Share receiver.
pub struct Receiver {
    coordinator: Arc<Coordinator>,
    pending: Pending,
    #[cfg(any(test, feature = "test-support"))]
    port: u16,
    endpoint_id: String,
    identity: RunIdentity,
    status: Arc<Mutex<Status>>,
    commands: mpsc::Sender<Command>,
    visibility: SharedVisibility,
    /// Reading offers and events; they end by themselves once the coordinator is gone.
    forwarders: Vec<JoinHandle<()>>,
    /// Where a byte stream that arrived over a BLE connection is handed to, to be served like an RFCOMM one.
    ble: mpsc::Sender<DuplexStream>,
}

impl Receiver {
    /// Where a connection that arrives over another Bluetooth channel (a BLE socket) is handed in, to be served as
    /// the RFCOMM ones are.
    pub fn bluetooth_connections(&self) -> mpsc::Sender<DuplexStream> {
        self.ble.clone()
    }

    /// Becomes visible and starts serving phones. Returns the receiver and the stream of what it reports.
    pub async fn start(config: Config) -> Result<(Self, mpsc::Receiver<Update>), BoxError> {
        let (updates, stream) = mpsc::channel(UPDATE_BACKLOG);
        let inbox = Inbox::new(config.download_dir).with_file_dates(config.file_dates);
        // What a crash or a kill left in the staging area is cleared before anything new is received.
        let sweeper = inbox.clone();
        let swept = tokio::task::spawn_blocking(move || sweeper.sweep(LEFTOVER_AGE)).await.unwrap_or_default();
        if swept.folders > 0 || swept.failed > 0 {
            say(
                &updates,
                format!(
                    "removed {} leftover folder(s) of interrupted transfers ({} bytes); {} could not be removed",
                    swept.folders, swept.bytes, swept.failed
                ),
            );
        }
        let (coordinator, offers, events) = Coordinator::new(inbox, config.limits, config.timeouts);
        let pending = Pending::default();

        let listener = TcpListener::bind(("0.0.0.0", 0)).await?;
        let port = listener.local_addr()?.port();

        let (endpoint_id, metadata_key) = match config.identity {
            Some(given) => (given.endpoint_id, given.metadata_key),
            None => stored_identity(config.identity_file.as_deref(), &updates)?,
        };
        let identity = Identity { endpoint_id, info: endpoint_info(&config.device_name, metadata_key), metadata_key };

        let mut visibility = Visibility { tasks: Vec::new(), daemon: None, service: None };
        let (bluetooth_sender, bluetooth_connections) = mpsc::channel(4);
        let (ble_sender, ble_connections) = mpsc::channel(4);
        let mut radio = None;
        if config.announce {
            let id_text = String::from_utf8_lossy(&endpoint_id).into_owned();
            let instance = instance_name(&endpoint_id);
            let daemon = ServiceDaemon::new()?;
            let host = format!("frankini-{}.local.", id_text.to_ascii_lowercase());
            let properties = [("n", base64url(&identity.info))];
            let service =
                ServiceInfo::new(SERVICE_TYPE, &instance, &host, "", port, &properties[..])?.enable_addr_auto();
            visibility.service = Some(service.get_fullname().to_string());
            daemon.register(service)?;
            visibility.daemon = Some(daemon);
            say(&updates, format!("announcing {:?} as endpoint {id_text} on TCP port {port}", config.device_name));
            let stick = config.stick.clone();
            radio = Some(Radio::new(
                config.bluetooth,
                config.advertisements,
                identity,
                bluetooth_sender.clone(),
                ble_sender.clone(),
                stick,
            ));
        }

        // The first look is taken here, so that what `start` returns is true. From then on the housekeeping
        // task keeps it true.
        let detector = config.other_service;
        let other_service = look_for_other_service(&detector).await;
        if let Some(radio) = radio.as_mut() {
            radio.tune(other_service.as_deref(), &updates).await;
        }
        let visible_until = config.visible_for.map(|time| unix_ms(SystemTime::now() + time));
        let status = Status {
            transports: transports(config.announce, radio.as_ref(), other_service.is_some()),
            lan: reached_links(config.announce).await,
            other_service,
            visible: true,
            visible_until,
        };
        if let Some(program) = &status.other_service {
            say(&updates, format!("another Quick Share service is running ({program}): Bluetooth is left to it"));
        }
        let status = Arc::new(Mutex::new(status));

        let (commands, command_stream) = mpsc::channel(4);
        let forwarders =
            vec![tokio::spawn(forward(offers, events, Arc::clone(&pending), updates.clone(), quick_share_transport))];
        let shared: SharedVisibility = Arc::new(Mutex::new(None));
        let hotspot_host = match &config.stick {
            Some(stick) => super::softap::Host::system().with_firewall(stick.service()),
            None => super::softap::Host::system(),
        };
        visibility.tasks.push(tokio::spawn(accept_loop(
            listener,
            Some(bluetooth_connections),
            Some(ble_connections),
            Arc::clone(&coordinator),
            updates.clone(),
            hotspot_host,
        )));
        visibility.tasks.push(tokio::spawn(housekeeping(Housekeeping {
            coordinator: Arc::clone(&coordinator),
            announced: config.announce,
            radio,
            detector,
            status: Arc::clone(&status),
            commands: command_stream,
            updates: updates.clone(),
            visibility: Arc::clone(&shared),
            deadline: config.visible_for.map(|time| tokio::time::Instant::now() + time),
            visible_until,
        })));
        *shared.lock().unwrap_or_else(PoisonError::into_inner) = Some(visibility);

        let run_identity = RunIdentity { endpoint_id, metadata_key };
        let endpoint_id = String::from_utf8_lossy(&endpoint_id).into_owned();
        let receiver = Self {
            coordinator,
            pending,
            #[cfg(any(test, feature = "test-support"))]
            port,
            endpoint_id,
            identity: run_identity,
            status,
            commands,
            visibility: shared,
            forwarders,
            ble: ble_sender,
        };
        Ok((receiver, stream))
    }

    /// The TCP port phones on the network connect to.
    #[cfg(any(test, feature = "test-support"))]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The endpoint id phones know this computer by.
    pub fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    /// The identity this receiver announces, to start a later one with (`Config::identity`): phones then see the
    /// same computer again, not a second one beside the first.
    pub fn identity(&self) -> RunIdentity {
        self.identity
    }

    /// What the receiver offers phones right now.
    pub fn status(&self) -> Status {
        self.status.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Looks for another Quick Share service now instead of at the next round, adapts, and returns the
    /// result. None if the receiver was stopped or did not answer in time.
    pub async fn refresh(&self) -> Option<Status> {
        let (reply, answer) = oneshot::channel();
        self.commands.send(Command::Refresh(reply)).await.ok()?;
        timeout(REFRESH_WAIT, answer).await.ok()?.ok()
    }

    /// Changes how long the computer stays visible, counted from now; none removes the limit. Returns the
    /// status that results. None if the receiver was stopped, hid itself or did not answer in time.
    pub async fn set_visible_for(&self, time: Option<Duration>) -> Option<Status> {
        let (reply, answer) = oneshot::channel();
        self.commands.send(Command::VisibleFor(time, reply)).await.ok()?;
        timeout(REFRESH_WAIT, answer).await.ok()?.ok()
    }

    /// True while phones can find this computer.
    pub fn is_visible(&self) -> bool {
        self.visibility.lock().unwrap_or_else(PoisonError::into_inner).is_some()
    }

    /// True while a transfer is being offered or received.
    pub fn is_busy(&self) -> bool {
        self.coordinator.is_busy()
    }

    /// Answers an offer. False if there is no such offer (any more).
    pub fn respond(&self, transfer_id: &str, decision: Decision) -> bool {
        let entry = self.pending.lock().unwrap_or_else(PoisonError::into_inner).remove(transfer_id);
        entry.is_some_and(|(respond, _)| respond.send(decision).is_ok())
    }

    /// Says where the files of the accepted transfer go. The folder must exist.
    pub fn set_destination(
        &self,
        transfer_id: &str,
        folder: std::path::PathBuf,
    ) -> Result<(), crate::transfer::TransferError> {
        self.coordinator.set_destination(transfer_id, folder)
    }

    /// The user gives the choice up: the files go to the download folder as soon as everything is in.
    pub fn use_default_destination(&self, transfer_id: &str) -> Result<(), crate::transfer::TransferError> {
        self.coordinator.use_default_destination(transfer_id)
    }

    /// The application is going away: a transfer that waits for its destination is let go to the download
    /// folder, and this waits (at most `limit`) until it is in place.
    pub async fn finish_held(&self, limit: std::time::Duration) {
        if self.coordinator.release_held() {
            self.coordinator.wait_until_idle(limit).await;
        }
    }

    /// Cancels an offer that waits for the user (it is rejected) or a transfer in progress. False if there
    /// is neither. The phone learns of it when the connection ends.
    pub async fn cancel(&self, transfer_id: &str) -> bool {
        self.respond(transfer_id, Decision::Reject) || self.coordinator.cancel(transfer_id).await
    }

    /// Stops being visible, within [`STOP_WITHIN`]. Conversations already running continue.
    pub fn stop(&mut self) {
        let visibility = self.visibility.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(visibility) = visibility {
            withdraw(visibility, None);
            let mut status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
            *status = Status {
                transports: Vec::new(),
                lan: Vec::new(),
                visible: false,
                visible_until: None,
                ..status.clone()
            };
        }
    }
}

/// Takes the computer out of sight: ends the tasks that serve new connections, and withdraws the announcement.
/// `own` is the task running this, if one is, which must not cancel itself half way.
fn withdraw(visibility: Visibility, own: Option<tokio::task::Id>) {
    // The housekeeping task owns the Bluetooth service and advertisements; ending it ends them.
    for task in visibility.tasks {
        if Some(task.id()) != own {
            task.abort();
        }
    }
    // Withdraw the announcement. Without the goodbye (records with a lifetime of zero) phones keep listing the
    // computer, greyed out, until the records expire; a restart then shows it twice.
    if let Some(daemon) = visibility.daemon {
        if let Some(service) = &visibility.service {
            if let Ok(done) = daemon.unregister(service) {
                let _ = done.recv_timeout(GOODBYE_WAIT);
            }
        }
        let _ = daemon.shutdown();
    }
}

/// Milliseconds since the Unix epoch.
fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.stop();
        for task in &self.forwarders {
            task.abort();
        }
    }
}

/// Passes a log line on, unless the application is that far behind: then it is dropped rather than held. The line
/// says it is Quick Share's, as AirDrop's say theirs, since both go to the same log.
fn say(updates: &Updates, line: String) {
    // Full means the application does not keep up; closed means it is shutting down.
    let _ = updates.try_send(Update::Log(format!("Quick Share: {line}")));
}

/// The transport of a Quick Share offer: offers from the local network carry the phone's address; from Bluetooth they
/// do not.
fn quick_share_transport(offer: &crate::transfer::Offer) -> Transport {
    if offer.sender.address.is_some() {
        Transport::QuickShareLan
    } else {
        Transport::Bluetooth
    }
}

/// Hands every offer to the application and remembers how to answer it, and passes the progress and the end of
/// every transfer on.
///
/// One task reads both channels, offers first: an offer is queued before anything about it happens, so when its
/// `Done` is read, the offer has been read already. The application thus always sees an offer before its end, and
/// no answer is remembered for an offer that is over.
pub(crate) async fn forward(
    mut offers: mpsc::Receiver<OfferRequest>,
    mut events: mpsc::Receiver<TransferEvent>,
    pending: Pending,
    updates: Updates,
    transport_of: fn(&crate::transfer::Offer) -> Transport,
) {
    let (mut offers_open, mut events_open) = (true, true);
    while offers_open || events_open {
        let update = tokio::select! {
            biased;
            offer = offers.recv(), if offers_open => match offer {
                Some(OfferRequest { offer, respond }) => {
                    let transport = transport_of(&offer);
                    pending
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(offer.transfer_id.clone(), (respond, transport));
                    Update::Offer { offer, transport }
                }
                None => {
                    offers_open = false;
                    continue;
                }
            },
            event = events.recv(), if events_open => match event {
                Some(TransferEvent::Progress { transfer_id, bytes_done, bytes_total, current_file }) => {
                    // Progress may be lost when the application does not keep up; the next one says as much.
                    let _ = updates.try_send(Update::Progress { transfer_id, bytes_done, bytes_total, current_file });
                    continue;
                }
                Some(TransferEvent::Notice { message, .. }) => {
                    say(&updates, message);
                    continue;
                }
                Some(TransferEvent::Medium { transfer_id, medium, link }) => Update::Medium { transfer_id, medium, link },
                Some(TransferEvent::Text { transfer_id, text }) => Update::Text { transfer_id, text },
                Some(TransferEvent::AwaitingDestination { transfer_id }) => Update::AwaitingDestination { transfer_id },
                Some(TransferEvent::Done { transfer_id, outcome }) => {
                    // An offer that was not answered (refused for the user, timed out, or left by its sender) ends here.
                    pending.lock().unwrap_or_else(PoisonError::into_inner).remove(&transfer_id);
                    Update::Done { transfer_id, outcome }
                }
                None => {
                    events_open = false;
                    continue;
                }
            },
        };
        if updates.send(update).await.is_err() {
            return;
        }
    }
}

/// Asks the detector whether another Quick Share service runs here. It looks at every process of the computer, so
/// it runs on a thread for blocking work, not on the runtime that serves the network.
async fn look_for_other_service(detector: &Detector) -> Option<String> {
    let detector = Arc::clone(detector);
    tokio::task::spawn_blocking(move || detector()).await.unwrap_or(None)
}

/// The kinds of adapter the announcement on the local network reaches; none when nothing is announced. Reading the
/// adapters is a call into the system, so it runs on a thread for blocking work, as the detector does.
async fn reached_links(announced: bool) -> Vec<Link> {
    if !announced {
        return Vec::new();
    }
    tokio::task::spawn_blocking(netlink::local_links).await.unwrap_or_default()
}

/// Counts the conversations in progress for each source (an address, or Bluetooth as a whole).
type Sources = Arc<Mutex<HashMap<Option<IpAddr>, usize>>>;

/// One place taken for a source; it is given back when the conversation ends.
struct SourcePlace {
    sources: Sources,
    source: Option<IpAddr>,
}

impl SourcePlace {
    /// Takes a place for `source`, unless it has [`MAX_CONNECTIONS_PER_SOURCE`] already.
    fn take(sources: &Sources, source: Option<IpAddr>) -> Option<Self> {
        let mut counts = sources.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(source).or_insert(0);
        if *count >= MAX_CONNECTIONS_PER_SOURCE {
            return None;
        }
        *count += 1;
        Some(Self { sources: Arc::clone(sources), source })
    }
}

impl Drop for SourcePlace {
    fn drop(&mut self) {
        let mut counts = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.source);
            }
        }
    }
}

/// The places for conversations, one budget per kind of medium.
struct Permits {
    network: Arc<Semaphore>,
    bluetooth: Arc<Semaphore>,
}

impl Permits {
    fn new() -> Self {
        Self {
            network: Arc::new(Semaphore::new(MAX_NETWORK_CONNECTIONS)),
            bluetooth: Arc::new(Semaphore::new(MAX_BLUETOOTH_CONNECTIONS)),
        }
    }

    /// A place for a conversation over `medium`, from that medium's budget; none if it is used up.
    fn take(&self, medium: Medium) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let budget = match medium {
            Medium::Bluetooth | Medium::Ble => &self.bluetooth,
            _ => &self.network,
        };
        Arc::clone(budget).try_acquire_owned().ok()
    }
}

/// Serves the connections that arrive over the network, over Bluetooth classic and over BLE.
async fn accept_loop(
    listener: TcpListener,
    mut bluetooth: Option<mpsc::Receiver<rfcomm::Connection>>,
    mut ble: Option<mpsc::Receiver<DuplexStream>>,
    coordinator: Arc<Coordinator>,
    updates: Updates,
    hotspot_host: super::softap::Host,
) {
    let permits = Permits::new();
    let context = (&coordinator, &updates, &hotspot_host);
    let sources = Sources::default();
    // Connections that are turned away are logged under a budget of their own: a flood of them is one line a second.
    let mut refusals = LogBudget::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    // Frames are written whole: Nagle would hold the second of two small ones for the phone's
                    // delayed acknowledgement.
                    let _ = stream.set_nodelay(true);
                    let opening = format!("connection from {peer}");
                    let places = (&permits, &sources, &mut refusals);
                    let local = stream.local_addr().ok().map(|address| address.ip());
                    let source = Source { address: Some(peer.ip()), local, bluetooth: None, medium: Medium::WifiLan };
                    serve(stream, source, opening, places, context);
                }
                Err(error) => {
                    // Typically too many open files; waiting a little keeps this from becoming a busy loop.
                    say(&updates, format!("cannot accept a connection: {error}"));
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            },
            Some(rfcomm::Connection { stream, address }) = next_over_bluetooth(&mut bluetooth) => {
                let places = (&permits, &sources, &mut refusals);
                let opening = "connection over Bluetooth".to_string();
                let source = Source { address: None, local: None, bluetooth: address, medium: Medium::Bluetooth };
                serve(stream, source, opening, places, context);
            }
            Some(stream) = next_over_bluetooth(&mut ble) => {
                let places = (&permits, &sources, &mut refusals);
                let opening = "connection over Bluetooth LE".to_string();
                let source = Source { address: None, local: None, bluetooth: None, medium: Medium::Ble };
                serve(stream, source, opening, places, context);
            }
        }
    }
}

/// The next connection over a Bluetooth channel, or never if there is no such service.
async fn next_over_bluetooth<C>(connections: &mut Option<mpsc::Receiver<C>>) -> Option<C> {
    match connections {
        Some(connections) => connections.recv().await,
        None => std::future::pending().await,
    }
}

/// Where a connection comes from.
struct Source {
    /// The phone's address on the network; none over Bluetooth.
    address: Option<IpAddr>,
    /// This computer's address on the connection; none over Bluetooth.
    local: Option<IpAddr>,
    /// The phone's Bluetooth address, over Bluetooth classic.
    bluetooth: Option<u64>,
    medium: Medium,
}

/// Starts a conversation in its own task, unless too many are going on, in all or from its source. The conversation offers the phone a hotspot of `hotspot_host` when the phone cannot move the
/// transfer itself.
fn serve<S>(
    stream: S,
    source: Source,
    opening: String,
    (permits, sources, refusals): (&Permits, &Sources, &mut LogBudget),
    (coordinator, updates, hotspot_host): (&Arc<Coordinator>, &Updates, &super::softap::Host),
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Source { address, local, bluetooth, medium } = source;
    let Some(place) = SourcePlace::take(sources, address) else {
        if let Some(line) =
            refusals.admit(format!("turned a connection away, too many are open from there ({opening})"))
        {
            say(updates, line);
        }
        return;
    };
    let Some(permit) = permits.take(medium) else {
        if let Some(line) = refusals.admit(format!("turned a connection away, too many are open ({opening})")) {
            say(updates, line);
        }
        return;
    };
    let coordinator = Arc::clone(coordinator);
    let updates = updates.clone();
    let hotspot_host = hotspot_host.clone();
    tokio::spawn(async move {
        let _places = (place, permit);
        let log = {
            let updates = updates.clone();
            let budget = Arc::new(Mutex::new(LogBudget::new()));
            move |line: String| {
                let admitted = budget.lock().unwrap_or_else(PoisonError::into_inner).admit(line);
                if let Some(line) = admitted {
                    say(&updates, line);
                }
            }
        };
        log(opening);
        let options =
            sharing::Options { medium, local, bluetooth, hotspot_host: Some(hotspot_host), ..Default::default() };
        if let Err(error) = converse(stream, address, options, coordinator, log.clone()).await {
            log(format!("the conversation failed: {error}"));
        }
    });
}

/// What Bluetooth does, given the mode and whether another Quick Share service is on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Plan {
    /// The classic service and the advertisement that carries the adapter address: what a phone needs to
    /// connect over Bluetooth classic.
    classic: bool,
    /// The advertisement a phone can connect to over BLE.
    connectable: bool,
}

fn plan(mode: Bluetooth, other_service: bool) -> Plan {
    match mode {
        // The phone's connection request does not say which program it meant, so with another service present
        // the classic service is left to it, and the advertisement with our address would send phones to it.
        Bluetooth::Classic => Plan { classic: !other_service, connectable: false },
        // This mode exists to coexist, and does not depend on the other service.
        Bluetooth::LowEnergyOnly => Plan { classic: false, connectable: true },
    }
}

/// How long the computer's adapter must stay away, once it was seen in this run, before the stick's Bluetooth takes
/// over: Windows drops the default adapter for a few seconds (about 3) while it resets it, and the
/// stick must not take over and give back for that.
const ADAPTER_GONE_FOR: Duration = Duration::from_secs(10);

/// Whether the computer has a Bluetooth adapter of its own, from the adapter query alone (never from a failed
/// advertisement): absent when Windows answers with none, at once if it was never seen in this run, otherwise once
/// it has stayed away for [`ADAPTER_GONE_FOR`]. A query that fails says nothing and changes nothing.
#[derive(Debug, Default)]
struct AdapterPresence {
    seen: bool,
    away_since: Option<tokio::time::Instant>,
}

impl AdapterPresence {
    /// Takes what the query found; answers whether the computer counts as having no adapter.
    fn observe(&mut self, found: &ble::Adapter, now: tokio::time::Instant) -> bool {
        match found {
            ble::Adapter::Present(_) => {
                self.seen = true;
                self.away_since = None;
            }
            ble::Adapter::Absent => {
                self.away_since.get_or_insert(now);
            }
            ble::Adapter::Unknown(_) => {}
        }
        self.absent(now)
    }

    fn absent(&self, now: tokio::time::Instant) -> bool {
        self.away_since.is_some_and(|since| !self.seen || now.saturating_duration_since(since) >= ADAPTER_GONE_FOR)
    }
}

/// The first and the longest wait before trying again something that did not start.
const RETRY_FIRST: Duration = Duration::from_secs(3);
const RETRY_LONGEST: Duration = Duration::from_secs(60);

/// When to try again something that did not start: the wait doubles at each failure, up to [`RETRY_LONGEST`], and a
/// start puts it back to [`RETRY_FIRST`].
#[derive(Debug, Default)]
struct Retry {
    failures: u32,
    not_before: Option<tokio::time::Instant>,
}

impl Retry {
    fn due(&self, now: tokio::time::Instant) -> bool {
        self.not_before.is_none_or(|at| now >= at)
    }

    /// A failure now; answers whether it is the first of a run (the one to report).
    fn failed(&mut self, now: tokio::time::Instant) -> bool {
        let wait = RETRY_FIRST.saturating_mul(1 << self.failures.min(5)).min(RETRY_LONGEST);
        self.failures += 1;
        self.not_before = Some(now + wait);
        self.failures == 1
    }

    fn started(&mut self) {
        *self = Retry::default();
    }
}

/// How long a started advertisement must stay off the air before it is started again: Windows can report a status
/// other than started for a moment, and starting the GATT form again drops the service a phone may be reading.
const OFF_AIR_FOR: Duration = Duration::from_secs(2);

/// Since when a started advertisement has been seen off the air.
#[derive(Debug, Default)]
struct OffAir {
    since: Option<tokio::time::Instant>,
}

impl OffAir {
    /// Takes one look; answers whether it has been off the air for [`OFF_AIR_FOR`], so that it is to be started again.
    fn observe(&mut self, on_air: bool, now: tokio::time::Instant) -> bool {
        if on_air {
            self.since = None;
            return false;
        }
        let since = *self.since.get_or_insert(now);
        now.saturating_duration_since(since) >= OFF_AIR_FOR
    }
}

/// Lets `advertisement` go once it has stayed off the air for [`OFF_AIR_FOR`], saying once why (`what` names it), so
/// that the round starts it again as one that is not running. A start that fails is then paced by its [`Retry`], and
/// one that keeps going off the air is started again at most once a round.
fn release_off_air<A>(
    advertisement: &mut Option<A>,
    off_air: &mut OffAir,
    on_air: impl Fn(&A) -> ble::OnAir,
    now: tokio::time::Instant,
    updates: &Updates,
    what: &str,
) {
    let Some(current) = advertisement.as_ref() else {
        *off_air = OffAir::default();
        return;
    };
    match on_air(current) {
        ble::OnAir::Yes => {
            off_air.observe(true, now);
        }
        ble::OnAir::No { why, .. } => {
            if off_air.observe(false, now) {
                // The old one is released first, so that it cannot get in the way of the new one.
                *advertisement = None;
                *off_air = OffAir::default();
                say(updates, format!("{what} went off the air ({why}); starting it again"));
            }
        }
    }
}

/// How long the radio must have been back before anything is started on it again: an adapter being reset still counts as
/// present for a moment after what ran on it ended.
const RADIO_SETTLES: Duration = Duration::from_secs(3);

/// Whether the radio can be used, from what each round sees. What ran on a radio that went away does not come back with
/// it, and Windows does not say so for all of it: the classic service has no status at all, and the GATT form can go on
/// being reported as started. So one sign that the radio went away counts for everything on it.
#[derive(Debug, Default)]
struct RadioWatch {
    gone_at: Option<tokio::time::Instant>,
}

impl RadioWatch {
    /// Takes one look (`gone`: a sign that the radio went away, or is away). Answers whether it can be used.
    fn observe(&mut self, gone: bool, now: tokio::time::Instant) -> bool {
        if gone {
            self.gone_at = Some(now);
        } else if self.gone_at.is_some_and(|at| now.saturating_duration_since(at) >= RADIO_SETTLES) {
            self.gone_at = None;
        }
        self.gone_at.is_none()
    }
}

/// The Bluetooth side of the receiver. The housekeeping task owns it.
struct Radio {
    mode: Bluetooth,
    advertisements: Advertisements,
    identity: Identity,
    /// Where connections that arrive over Bluetooth classic go.
    connections: mpsc::Sender<rfcomm::Connection>,
    /// Where BLE sockets go (served as the classic connections are).
    ble_connections: mpsc::Sender<DuplexStream>,
    /// The stick's Bluetooth, which receives when the computer has no adapter of its own.
    stick: Option<StickBle>,
    stick_receiving: Option<stick_ble::Receiving>,
    service: Option<rfcomm::Service>,
    advertiser: Option<ble::Advertiser>,
    connectable: Option<ble::ConnectableAdvertiser>,
    /// The GATT form of the long advertisement, which goes with the classic service.
    gatt: Option<ble::ConnectableAdvertiser>,
    /// When to try again the service or an advertisement that did not start; only the first failure of a run is
    /// reported.
    service_retry: Retry,
    advertiser_retry: Retry,
    connectable_retry: Retry,
    gatt_retry: Retry,
    /// Since when the long form and the GATT form have been seen off the air.
    advertiser_off_air: OffAir,
    gatt_off_air: OffAir,
    adapter: AdapterPresence,
    watch: RadioWatch,
}

impl Radio {
    fn new(
        mode: Bluetooth,
        advertisements: Advertisements,
        identity: Identity,
        connections: mpsc::Sender<rfcomm::Connection>,
        ble_connections: mpsc::Sender<DuplexStream>,
        stick: Option<StickBle>,
    ) -> Self {
        Self {
            mode,
            advertisements,
            identity,
            connections,
            ble_connections,
            stick,
            stick_receiving: None,
            service: None,
            advertiser: None,
            connectable: None,
            gatt: None,
            service_retry: Retry::default(),
            advertiser_retry: Retry::default(),
            connectable_retry: Retry::default(),
            gatt_retry: Retry::default(),
            advertiser_off_air: OffAir::default(),
            gatt_off_air: OffAir::default(),
            adapter: AdapterPresence::default(),
            watch: RadioWatch::default(),
        }
    }

    /// Why the radio is known to have gone away, from its state now and from what Windows said of the advertisements;
    /// none when nothing says so.
    fn gone(&self, found: &ble::Adapter) -> Option<String> {
        if matches!(found, ble::Adapter::Absent) {
            return Some("no adapter".into());
        }
        match ble::radio() {
            ble::Radio::Off => return Some("switched off".into()),
            ble::Radio::Disabled => return Some("held off by the computer".into()),
            ble::Radio::NoAdapter => return Some("no adapter".into()),
            ble::Radio::On | ble::Radio::Unknown(_) => {}
        }
        let said = self.advertiser.iter().map(ble::Advertiser::on_air);
        let said =
            said.chain([&self.gatt, &self.connectable].into_iter().flatten().map(ble::ConnectableAdvertiser::on_air));
        said.into_iter().find_map(|on_air| match on_air {
            ble::OnAir::No { why, radio_gone: true } => Some(why),
            _ => None,
        })
    }

    /// Lets go everything that ran on the computer's own radio; answers whether there was anything. What was waiting to
    /// be tried again is tried at once when the radio is back.
    fn release(&mut self) -> bool {
        let running =
            self.service.is_some() || self.advertiser.is_some() || self.gatt.is_some() || self.connectable.is_some();
        self.service = None;
        self.advertiser = None;
        self.gatt = None;
        self.connectable = None;
        for retry in
            [&mut self.service_retry, &mut self.advertiser_retry, &mut self.gatt_retry, &mut self.connectable_retry]
        {
            retry.started();
        }
        self.advertiser_off_air = OffAir::default();
        self.gatt_off_air = OffAir::default();
        running
    }

    /// Whether Bluetooth is wanted now. It may not be on the air yet: the radio can be switched off, and is
    /// started when it is switched on.
    fn wanted(&self, other_service: bool) -> bool {
        let plan = plan(self.mode, other_service);
        plan.classic || plan.connectable
    }

    /// Brings Bluetooth in line with the plan: starts what is wanted and is not running (also after the system
    /// stopped it, or Bluetooth was switched on later), and stops what is not wanted. Once the radio went away,
    /// everything is started anew when it is back.
    async fn tune(&mut self, other_service: Option<&str>, updates: &Updates) {
        let plan = plan(self.mode, other_service.is_some());
        let now = tokio::time::Instant::now();
        // The computer's own adapter, asked once a round: what needs it is tried only while it is there.
        let found = ble::adapter().await;
        let no_adapter = self.adapter.observe(&found, now);
        let gone = self.gone(&found);
        let usable = self.watch.observe(gone.is_some(), now);
        if let Some(why) = gone {
            if self.release() {
                say(updates, format!("the Bluetooth radio went away ({why}); all of it starts again once it is back"));
            }
        }
        let adapter = match &found {
            ble::Adapter::Present(info) if usable => Some(*info),
            _ => None,
        };

        if plan.classic {
            if self.service.is_none() && adapter.is_some() && self.service_retry.due(now) {
                match rfcomm::listen(self.connections.clone()).await {
                    Ok(service) => {
                        say(
                            updates,
                            format!(
                                "accepting Bluetooth classic connections (RFCOMM service {})",
                                rfcomm::SERVICE_NAME
                            ),
                        );
                        self.service = Some(service);
                        self.service_retry.started();
                    }
                    Err(error) => {
                        if self.service_retry.failed(now) {
                            say(updates, format!("the Bluetooth classic service did not start: {error}"));
                        }
                    }
                }
            }
            release_off_air(
                &mut self.advertiser,
                &mut self.advertiser_off_air,
                ble::Advertiser::on_air,
                now,
                updates,
                "the Bluetooth advertisement",
            );
            if self.advertisements.extended && self.advertiser.is_none() {
                if let (Some(info), true) = (adapter.as_ref(), self.advertiser_retry.due(now)) {
                    match advertise_over_bluetooth(&self.identity, info).await {
                        Ok((advertiser, description)) => {
                            say(updates, format!("advertising over Bluetooth LE: {description}"));
                            self.advertiser = Some(advertiser);
                            self.advertiser_retry.started();
                        }
                        Err(error) => {
                            if self.advertiser_retry.failed(now) {
                                say(
                                    updates,
                                    format!("the Bluetooth advertisement did not start: {error}; trying again"),
                                );
                            }
                        }
                    }
                }
            }
            release_off_air(
                &mut self.gatt,
                &mut self.gatt_off_air,
                ble::ConnectableAdvertiser::on_air,
                now,
                updates,
                "the GATT advertisement",
            );
            if self.advertisements.gatt && self.gatt.is_none() {
                if let (Some(info), true) = (adapter.as_ref(), self.gatt_retry.due(now)) {
                    match advertise_gatt_form(&self.identity, info).await {
                        Ok(advertiser) => {
                            say(updates, "advertising over Bluetooth LE: header, connectable, with the name in a GATT characteristic".to_string());
                            self.gatt = Some(advertiser);
                            self.gatt_retry.started();
                        }
                        Err(error) => {
                            if self.gatt_retry.failed(now) {
                                say(updates, format!("the GATT advertisement did not start: {error}"));
                            }
                        }
                    }
                }
            }
        } else {
            if self.gatt.take().is_some() {
                say(updates, "no longer advertising the GATT header".to_string());
            }
            if self.service.take().is_some() {
                say(updates, "no longer accepting Bluetooth classic connections".to_string());
            }
            if self.advertiser.take().is_some() {
                say(updates, "no longer advertising over Bluetooth LE".to_string());
            }
            self.gatt_retry.started();
            self.service_retry.started();
            self.advertiser_retry.started();
            self.gatt_off_air = OffAir::default();
            self.advertiser_off_air = OffAir::default();
        }

        // Without an adapter of the computer's own, the stick's Bluetooth receives, if there is one to use. Only the
        // adapter query decides that, never a failed advertisement.
        let stick = self.stick.as_ref().filter(|_| (plan.classic || plan.connectable) && no_adapter);
        match (stick, self.stick_receiving.is_some()) {
            (Some(stick), false) => {
                match stick_adverts(&self.identity) {
                    Ok(adverts) => {
                        self.stick_receiving =
                            Some(stick.receive(adverts, self.ble_connections.clone(), weave_log(updates.clone())));
                        say(updates, "this computer has no Bluetooth adapter: receiving over the stick's Bluetooth when it is there".to_string());
                    }
                    Err(error) => say(updates, format!("the stick's advertisements could not be made: {error}")),
                }
            }
            (None, true) => {
                self.stick_receiving = None;
                say(updates, "no longer receiving over the stick's Bluetooth".to_string());
            }
            _ => {}
        }

        if plan.connectable && self.connectable.is_none() && adapter.is_some() && self.connectable_retry.due(now) {
            match advertise_connectable(&self.identity, self.ble_connections.clone(), updates).await {
                Ok(advertiser) => {
                    say(
                        updates,
                        format!(
                            "advertising over Bluetooth LE: short form, connectable (GATT service {:04x})",
                            ble::SERVICE_UUID
                        ),
                    );
                    self.connectable = Some(advertiser);
                    self.connectable_retry.started();
                }
                Err(error) => {
                    if self.connectable_retry.failed(now) {
                        say(updates, format!("the connectable advertisement did not start: {error}"));
                    }
                }
            }
        }
    }
}

/// The tiers in use.
fn transports(announced: bool, radio: Option<&Radio>, other_service: bool) -> Vec<Transport> {
    let mut transports = Vec::new();
    if announced {
        transports.push(Transport::QuickShareLan);
    }
    if radio.is_some_and(|radio| radio.wanted(other_service)) {
        transports.push(Transport::Bluetooth);
    }
    transports
}

/// What the housekeeping task works with.
struct Housekeeping {
    coordinator: Arc<Coordinator>,
    announced: bool,
    radio: Option<Radio>,
    detector: Detector,
    status: Arc<Mutex<Status>>,
    commands: mpsc::Receiver<Command>,
    updates: Updates,
    visibility: SharedVisibility,
    /// When the time to be visible is up; none if there is no limit.
    deadline: Option<tokio::time::Instant>,
    /// The same moment for the application, in milliseconds since the Unix epoch.
    visible_until: Option<u64>,
}

/// Every few seconds, or when asked: looks for another Quick Share service and adapts Bluetooth to it, reads which
/// kinds of adapter the announcement reaches, starts what the system stopped, ends transfers that have shown no
/// activity for too long, and hides the computer when its time to be visible is up and nothing is being received.
async fn housekeeping(mut work: Housekeeping) {
    let mut tick = tokio::time::interval(HOUSEKEEPING);
    loop {
        let request = tokio::select! {
            _ = tick.tick() => None,
            command = work.commands.recv() => match command {
                Some(command) => Some(command),
                // The receiver is gone.
                None => return,
            },
        };
        work.coordinator.expire_idle().await;

        if let Some(Command::VisibleFor(time, _)) = &request {
            work.deadline = time.map(|time| tokio::time::Instant::now() + time);
            work.visible_until = time.map(|time| unix_ms(SystemTime::now() + time));
        }
        // The time being up never cuts a transfer: an offer that waits or a transfer that runs keeps the computer
        // visible, and it hides on the first round after that. A phone that connected a moment ago and has not
        // reached its offer yet is not counted; its offer is still served.
        if work.deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) && !work.coordinator.is_busy()
        {
            hide(&mut work, request).await;
            return;
        }

        let other_service = look_for_other_service(&work.detector).await;
        if let Some(radio) = work.radio.as_mut() {
            radio.tune(other_service.as_deref(), &work.updates).await;
        }
        let now = Status {
            transports: transports(work.announced, work.radio.as_ref(), other_service.is_some()),
            lan: reached_links(work.announced).await,
            other_service,
            visible: true,
            visible_until: work.visible_until,
        };
        let before = {
            let mut known = work.status.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *known, now.clone())
        };
        if before != now {
            if before.other_service != now.other_service {
                match &now.other_service {
                    Some(program) => say(
                        &work.updates,
                        format!("another Quick Share service is running ({program}): Bluetooth is left to it"),
                    ),
                    None => {
                        say(&work.updates, "the other Quick Share service is gone: Bluetooth is taken back".to_string())
                    }
                }
            }
            let _ = work.updates.send(Update::Status(now.clone())).await;
        }
        match request {
            Some(Command::Refresh(reply) | Command::VisibleFor(_, reply)) => {
                let _ = reply.send(now);
            }
            None => {}
        }
    }
}

/// The time to be visible is up and nothing is being received: leaves the computer out of sight, tells the
/// application, and answers a request that was waiting for the result.
async fn hide(work: &mut Housekeeping, request: Option<Command>) {
    let visibility = work.visibility.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(visibility) = visibility {
        let own = tokio::task::id();
        // Waiting for the goodbye blocks, which a thread of its own is for.
        let _ = tokio::task::spawn_blocking(move || withdraw(visibility, Some(own))).await;
    }
    let other_service = work.status.lock().unwrap_or_else(PoisonError::into_inner).other_service.clone();
    let hidden = Status { transports: Vec::new(), lan: Vec::new(), other_service, visible: false, visible_until: None };
    *work.status.lock().unwrap_or_else(PoisonError::into_inner) = hidden.clone();
    say(&work.updates, "the time to be visible is up: the computer is no longer visible".to_string());
    let _ = work.updates.send(Update::Status(hidden.clone())).await;
    if let Some(Command::Refresh(reply) | Command::VisibleFor(_, reply)) = request {
        let _ = reply.send(hidden);
    }
}
/// A simulated phone that connects to a receiver, for the tests of this module and of the IPC layer.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use super::super::framing::MAX_FRAME_BYTES;
    use super::super::proto::location::nearby::connections::connection_request_frame::Medium;
    use super::super::proto::location::nearby::connections::ConnectionRequestFrame;
    use super::super::sharing::testing::Phone;
    use super::super::ukey2::Client;
    use super::*;

    pub fn connection_request() -> Vec<u8> {
        OfflineFrame {
            version: Some(Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(FrameType::ConnectionRequest as i32),
                connection_request: Some(ConnectionRequestFrame {
                    endpoint_id: Some("AbCd".to_string()),
                    endpoint_info: Some(endpoint_info("Phone", [1; METADATA_KEY_LEN])),
                    mediums: vec![Medium::WifiLan as i32],
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
        .encode_to_vec()
    }

    /// Plays a phone named "Phone" that connects over `stream`, shakes hands and sends `files` (a payload
    /// id, a name, the content). Returns the PIN the phone shows and whether the computer accepted.
    pub async fn send_files<S>(mut stream: S, files: &[(i64, &str, &[u8])]) -> (String, bool)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        write_frame(&mut stream, &connection_request()).await.unwrap();
        let (client, client_init) = Client::start().unwrap();
        write_frame(&mut stream, &client_init).await.unwrap();
        let server_init = read_frame(&mut stream, MAX_FRAME_BYTES).await.unwrap();
        let (client_finish, session) = client.finish(&server_init).unwrap();
        write_frame(&mut stream, &client_finish).await.unwrap();
        read_frame(&mut stream, MAX_FRAME_BYTES).await.unwrap();
        write_frame(&mut stream, &connection_response_accept()).await.unwrap();

        let pin = session.pin();
        let mut phone = Phone { stream, channel: session.channel };
        let accepted = phone.send_files(files).await;
        (pin, accepted)
    }
}
#[cfg(test)]
mod tests {
    use tokio::io::{duplex, AsyncWriteExt};

    use super::super::framing::MAX_FRAME_BYTES;
    use super::super::proto::location::nearby::connections::DisconnectionFrame;
    use super::super::ukey2::Client;
    use super::testing::connection_request;
    use super::*;
    use crate::transfer::{FileSpec, Sender};

    #[tokio::test]
    async fn before_the_key_exchange_only_small_frames_are_read() {
        let (mut ours, mut theirs) = duplex(4096);
        write_frame(&mut theirs, &[1; 600]).await.unwrap();
        assert_eq!(next_frame(&mut ours).await.unwrap().len(), 600);
        // A frame of half a megabyte is turned down from its length alone, before anything is held for it.
        theirs.write_all(&(512 * 1024u32).to_be_bytes()).await.unwrap();
        let error = next_frame(&mut ours).await.unwrap_err();
        assert!(error.to_string().contains("larger than"), "{error}");
    }

    #[test]
    fn hosts_on_the_network_that_take_every_place_leave_bluetooths_free() {
        let permits = Permits::new();
        let network: Vec<_> = (0..MAX_NETWORK_CONNECTIONS).map(|_| permits.take(Medium::WifiLan).unwrap()).collect();
        assert!(permits.take(Medium::WifiLan).is_none(), "the network's budget is used up");
        let classic = permits.take(Medium::Bluetooth).expect("a phone over Bluetooth still gets in");
        let le = permits.take(Medium::Ble).expect("and one over BLE");
        assert!(permits.take(Medium::Ble).is_none(), "Bluetooth has a budget of its own too");
        drop((classic, le));
        drop(network);
        assert!(permits.take(Medium::WifiLan).is_some());
    }

    #[test]
    fn the_instance_name_wraps_the_endpoint_id() {
        // Worked out by hand from the ten bytes 23 'A' 'B' 'C' 'D' fc 9f 5e 00 00.
        assert_eq!(instance_name(b"ABCD"), "I0FCQ0T8n14AAA");
    }

    #[test]
    fn the_service_type_carries_the_quick_share_service_id() {
        assert!(SERVICE_TYPE.starts_with("_FC9F5E"));
    }

    #[test]
    fn endpoint_ids_are_four_alphanumeric_characters() {
        for _ in 0..50 {
            let id = random_endpoint_id().unwrap();
            assert!(id.iter().all(u8::is_ascii_alphanumeric), "{id:?}");
        }
    }

    #[test]
    fn the_endpoint_info_has_the_documented_layout() {
        let info = endpoint_info("Desk", [7; METADATA_KEY_LEN]);
        // Version 0, visible, laptop; the metadata key; the length-prefixed name.
        assert_eq!(info[0], 0b0000_0110);
        assert_eq!(&info[1..17], &[7; 16]);
        assert_eq!(info[17], 4);
        assert_eq!(&info[18..], b"Desk");
        assert_eq!(describe_endpoint_info(&info), "version 0, device type 3, name Some(\"Desk\")");
    }

    #[test]
    fn a_hidden_endpoint_info_has_no_name_and_fits_a_fast_advertisement() {
        let info = hidden_endpoint_info([5; METADATA_KEY_LEN]);
        // Version 0, hidden, laptop; then the metadata key and nothing else.
        assert_eq!(info[0], 0b0001_0110);
        assert_eq!(info.len(), 1 + METADATA_KEY_LEN);
        assert!(ble::fast_advertisement(b"AbCd", &info).is_some());
        assert!(describe_endpoint_info(&info).contains("name None"));
    }

    #[test]
    fn a_long_name_is_cut_on_a_character_boundary() {
        let name = "Ã¨".repeat(200);
        let info = endpoint_info(&name, [0; METADATA_KEY_LEN]);
        let length = usize::from(info[17]);
        assert!(length <= MAX_NAME_BYTES);
        assert_eq!(info.len(), 18 + length);
        assert!(std::str::from_utf8(&info[18..]).is_ok());
    }

    #[test]
    fn a_hidden_or_truncated_endpoint_info_does_not_panic() {
        assert_eq!(describe_endpoint_info(&[]), "empty");
        assert!(describe_endpoint_info(&[0b0001_0010]).contains("name None"));
        assert!(describe_endpoint_info(&[0, 1, 2, 3]).contains("name None"));
        let mut lying = endpoint_info("Desk", [0; METADATA_KEY_LEN]);
        lying[17] = 200;
        assert!(describe_endpoint_info(&lying).contains("name None"));
    }

    fn keep_alive() -> Vec<u8> {
        OfflineFrame {
            version: Some(Version::V1 as i32),
            v1: Some(V1Frame { r#type: Some(FrameType::KeepAlive as i32), ..Default::default() }),
        }
        .encode_to_vec()
    }

    /// Plays the phone: sends the first messages, completes the exchange, then sends one encrypted
    /// frame and hangs up. Returns the PIN the phone would show.
    async fn phone<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> String {
        write_frame(stream, &connection_request()).await.unwrap();
        let (client, client_init) = Client::start().unwrap();
        write_frame(stream, &client_init).await.unwrap();
        let server_init = read_frame(stream, MAX_FRAME_BYTES).await.unwrap();
        let (client_finish, mut session) = client.finish(&server_init).unwrap();
        write_frame(stream, &client_finish).await.unwrap();

        let response = read_frame(stream, MAX_FRAME_BYTES).await.unwrap();
        assert_eq!(offline_frame(&response).unwrap().r#type, Some(FrameType::ConnectionResponse as i32));
        write_frame(stream, &connection_response_accept()).await.unwrap();

        // The computer opens the sharing layer with its paired-key payload (two frames) and a keep-alive.
        for _ in 0..3 {
            read_frame(stream, MAX_FRAME_BYTES).await.unwrap();
        }
        let disconnection = OfflineFrame {
            version: Some(Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(FrameType::Disconnection as i32),
                disconnection: Some(DisconnectionFrame::default()),
                ..Default::default()
            }),
        };
        write_frame(stream, &session.channel.encrypt(&disconnection.encode_to_vec()).unwrap()).await.unwrap();
        session.pin()
    }

    fn test_coordinator() -> (Arc<Coordinator>, tempfile::TempDir) {
        let directory = tempfile::TempDir::new().unwrap();
        let (coordinator, _offers, _events) =
            Coordinator::new(Inbox::new(directory.path().to_path_buf()), Limits::default(), Timeouts::default());
        (coordinator, directory)
    }

    #[tokio::test]
    async fn a_whole_conversation_ends_with_matching_pins_and_the_peer_named() {
        let (ours, mut theirs) = duplex(64 * 1024);
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let (coordinator, _directory) = test_coordinator();

        let (result, phone_pin) = tokio::join!(
            converse(ours, None, sharing::Options::default(), coordinator, move |line| sink.lock().unwrap().push(line)),
            phone(&mut theirs)
        );

        result.unwrap();
        let log = lines.lock().unwrap().join("\n");
        assert!(log.contains(&format!("PIN {phone_pin}")), "{log}");
        assert!(log.contains("endpoint \"AbCd\""), "{log}");
        assert!(log.contains("name Some(\"Phone\")"), "{log}");
        assert!(log.contains("the conversation ended"), "{log}");
    }

    #[test]
    fn the_visible_name_is_read_from_an_endpoint_info_and_a_hidden_one_has_none() {
        assert_eq!(endpoint_info_name(&endpoint_info("Desk", [0; METADATA_KEY_LEN])).as_deref(), Some("Desk"));
        assert_eq!(endpoint_info_name(&hidden_endpoint_info([0; METADATA_KEY_LEN])), None);
        assert_eq!(endpoint_info_name(&[]), None);
    }

    #[tokio::test]
    async fn a_first_frame_that_is_not_a_connection_request_is_refused() {
        let (mut ours, mut theirs) = duplex(4096);
        write_frame(&mut theirs, &keep_alive()).await.unwrap();
        let error = handshake(&mut ours, &mut |_| {}).await.err().unwrap();
        assert!(error.to_string().contains("not a connection request"), "{error}");
    }

    #[tokio::test]
    async fn garbage_instead_of_a_key_exchange_is_answered_with_an_alert() {
        let (mut ours, mut theirs) = duplex(4096);
        write_frame(&mut theirs, &connection_request()).await.unwrap();
        write_frame(&mut theirs, b"not a ukey2 message").await.unwrap();
        assert!(handshake(&mut ours, &mut |_| {}).await.is_err());
        // The alert reaches the peer before the connection goes away.
        let alert = read_frame(&mut theirs, MAX_FRAME_BYTES).await.unwrap();
        assert!(!alert.is_empty());
    }

    /// Google's Nearby Connections in C++ (Quick Share on Windows) puts its endpoint info, binary and not UTF-8, in the
    /// request's `endpoint_name`: the frame is read all the same, and the name's bytes come as they were sent.
    #[test]
    fn a_connection_request_whose_name_is_not_utf8_is_read() {
        // 33 bytes as Quick Share for Windows sent them; the first four are a real request's.
        let mut info = vec![0x06, 0xeb, 0xa3, 0x74];
        info.resize(33, 0xa5);
        let mut frame = OfflineFrame::decode(connection_request().as_slice()).unwrap();
        frame.v1.as_mut().unwrap().connection_request.as_mut().unwrap().endpoint_name = Some(info.clone());
        let bytes = frame.encode_to_vec();
        assert!(std::str::from_utf8(&info).is_err());
        let read = offline_frame(&bytes).expect("the frame is read");
        assert_eq!(read.connection_request.unwrap().endpoint_name, Some(info));
    }

    /// A connection request with `endpoint_id` in place of the usual one.
    fn connection_request_from(endpoint_id: &str) -> Vec<u8> {
        let mut frame = OfflineFrame::decode(connection_request().as_slice()).unwrap();
        frame.v1.as_mut().unwrap().connection_request.as_mut().unwrap().endpoint_id = Some(endpoint_id.to_string());
        frame.encode_to_vec()
    }

    #[tokio::test]
    async fn a_connection_request_without_a_proper_endpoint_id_is_refused_before_anything_is_logged() {
        // The longest id fits a handshake frame; a longer one is turned down by its size before it is read.
        for id in ["", "AbC", "AbCdE", "Ab\u{202E}d", "Ab-d", &"x".repeat(10_000)] {
            let (mut ours, mut theirs) = duplex(256 * 1024);
            write_frame(&mut theirs, &connection_request_from(id)).await.unwrap();
            let mut lines = Vec::new();
            let error = handshake(&mut ours, &mut |line| lines.push(line)).await.err().unwrap();
            assert!(error.to_string().contains("endpoint id"), "{error}");
            assert!(lines.is_empty(), "{lines:?}");
        }
    }

    #[tokio::test]
    async fn a_phone_that_refuses_the_connection_ends_the_handshake() {
        let (mut ours, mut theirs) = duplex(64 * 1024);
        let computer = tokio::spawn(async move { handshake(&mut ours, &mut |_| {}).await.map(|_| ()) });
        write_frame(&mut theirs, &connection_request()).await.unwrap();
        let (client, client_init) = Client::start().unwrap();
        write_frame(&mut theirs, &client_init).await.unwrap();
        let server_init = read_frame(&mut theirs, MAX_FRAME_BYTES).await.unwrap();
        let (client_finish, _session) = client.finish(&server_init).unwrap();
        write_frame(&mut theirs, &client_finish).await.unwrap();
        read_frame(&mut theirs, MAX_FRAME_BYTES).await.unwrap();
        let refusal = OfflineFrame {
            version: Some(Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(FrameType::ConnectionResponse as i32),
                connection_response: Some(ConnectionResponseFrame {
                    response: Some(ResponseStatus::Reject as i32),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        write_frame(&mut theirs, &refusal.encode_to_vec()).await.unwrap();
        let error = computer.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("refused"), "{error}");
    }

    #[test]
    #[allow(deprecated)]
    fn an_old_phone_that_only_sets_the_numeric_status_is_understood() {
        let response = |response: Option<ResponseStatus>, status: Option<i32>| ConnectionResponseFrame {
            response: response.map(|value| value as i32),
            status,
            ..Default::default()
        };
        assert!(phone_accepts(&response(Some(ResponseStatus::Accept), None)));
        assert!(!phone_accepts(&response(Some(ResponseStatus::Reject), Some(0))));
        assert!(phone_accepts(&response(None, Some(0))));
        assert!(!phone_accepts(&response(None, Some(1))));
        assert!(phone_accepts(&response(None, None)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_handshake_that_dawdles_is_given_up_on_as_a_whole() {
        let (ours, mut theirs) = duplex(64 * 1024);
        let (coordinator, _directory) = test_coordinator();
        let started = tokio::time::Instant::now();
        let conversation = tokio::spawn(converse(ours, None, sharing::Options::default(), coordinator, |_| {}));
        // Each step comes just inside the silence limit of a step, and the handshake never finishes.
        write_frame(&mut theirs, &connection_request()).await.unwrap();
        tokio::time::sleep(IDLE_TIMEOUT - Duration::from_secs(1)).await;
        let _ = write_frame(&mut theirs, &keep_alive()).await;
        let error = conversation.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("took too long"), "{error}");
        assert!(started.elapsed() < IDLE_TIMEOUT);
    }

    #[test]
    fn one_source_cannot_take_every_place() {
        let sources = Sources::default();
        let phone: Option<IpAddr> = Some("192.168.1.20".parse().unwrap());
        let first = SourcePlace::take(&sources, phone).unwrap();
        let _second = SourcePlace::take(&sources, phone).unwrap();
        assert!(SourcePlace::take(&sources, phone).is_none());
        // Others still get in, Bluetooth counted as one source.
        let _other = SourcePlace::take(&sources, Some("192.168.1.21".parse().unwrap())).unwrap();
        let _bluetooth = SourcePlace::take(&sources, None).unwrap();
        // A place given back can be taken again.
        drop(first);
        assert!(SourcePlace::take(&sources, phone).is_some());
    }

    fn offer_request(transfer_id: &str) -> (OfferRequest, oneshot::Receiver<Decision>) {
        let (respond, answer) = oneshot::channel();
        let offer = Offer {
            transfer_id: transfer_id.to_string(),
            sender: Sender {
                name: "Phone".into(),
                model: None,
                kind: Some("phone"),
                id: "AbCd".into(),
                address: None,
                bluetooth: None,
                key: None,
            },
            files: vec![FileSpec {
                id: "1".into(),
                name: "a.txt".into(),
                size: 3,
                mime: "text/plain".into(),
                sha256: None,
                folder: None,
            }],
            texts: Vec::new(),
            total_bytes: 3,
            verification_code: None,
        };
        (OfferRequest { offer, respond }, answer)
    }

    #[tokio::test]
    async fn an_offer_always_reaches_the_application_before_its_end_and_leaves_no_answer_behind() {
        let (offer_tx, offers) = mpsc::channel(4);
        let (event_tx, events) = mpsc::channel(4);
        let (updates, mut stream) = mpsc::channel(16);
        let pending = Pending::default();
        // The end is queued before the forwarder looks at all, as when the phone hangs up at once.
        let (request, _answer) = offer_request("t-1");
        offer_tx.send(request).await.unwrap();
        event_tx
            .send(TransferEvent::Done { transfer_id: "t-1".into(), outcome: Outcome::Failed("gone".into()) })
            .await
            .unwrap();
        drop((offer_tx, event_tx));
        forward(offers, events, Arc::clone(&pending), updates, quick_share_transport).await;

        assert!(matches!(stream.recv().await, Some(Update::Offer { .. })));
        assert!(matches!(stream.recv().await, Some(Update::Done { .. })));
        assert!(pending.lock().unwrap().is_empty(), "an answer to an offer that is over is not kept");
    }

    // ---- the identity ----

    fn quiet() -> (Updates, mpsc::Receiver<Update>) {
        mpsc::channel(UPDATE_BACKLOG)
    }

    #[test]
    fn a_kept_identity_is_found_again_and_a_new_file_is_made_when_there_is_none() {
        let directory = tempfile::TempDir::new().unwrap();
        let file = directory.path().join("identity.json");
        let (updates, _stream) = quiet();

        let first = stored_identity(Some(&file), &updates).unwrap();
        assert!(file.is_file());
        assert!(!directory.path().join("identity.json.tmp").exists(), "no temporary file is left");
        assert_eq!(stored_identity(Some(&file), &updates).unwrap(), first);
    }

    #[test]
    fn without_a_file_every_call_makes_a_new_identity() {
        let (updates, _stream) = quiet();
        let first = stored_identity(None, &updates).unwrap();
        let second = stored_identity(None, &updates).unwrap();
        // The metadata key alone makes a collision astronomically unlikely.
        assert_ne!(first.1, second.1);
    }

    #[test]
    fn a_damaged_or_wrong_identity_file_is_replaced_by_a_good_one() {
        let directory = tempfile::TempDir::new().unwrap();
        let file = directory.path().join("identity.json");
        let (updates, _stream) = quiet();
        let good = format!("{{\"endpointId\":\"AbCd\",\"metadataKey\":\"{}\"}}", "0a".repeat(16));
        let cases = [
            "not json at all".to_string(),
            String::new(),
            // Too long, not alphanumeric, a key of the wrong length, a key that is not hex.
            good.replace("AbCd", "AbCde"),
            good.replace("AbCd", "Ab C"),
            good.replace(&"0a".repeat(16), &"0a".repeat(15)),
            good.replace(&"0a".repeat(16), &"zz".repeat(16)),
            // Multi-byte characters that happen to make four bytes.
            good.replace("AbCd", "éé"),
        ];
        for broken in cases {
            fs::write(&file, &broken).unwrap();
            let (id, key) = stored_identity(Some(&file), &updates).unwrap();
            assert!(id.iter().all(u8::is_ascii_alphanumeric), "{broken}");
            let rewritten: StoredIdentity = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
            assert_eq!(rewritten.parse(), Some((id, key)), "{broken}");
        }
        // A good file is taken as it is.
        fs::write(&file, &good).unwrap();
        assert_eq!(stored_identity(Some(&file), &updates).unwrap(), (*b"AbCd", [0x0a; METADATA_KEY_LEN]));
    }

    #[test]
    fn an_identity_that_cannot_be_kept_is_still_used_and_the_reason_is_reported() {
        let directory = tempfile::TempDir::new().unwrap();
        // The folder does not exist, so the file cannot be written.
        let file = directory.path().join("missing").join("identity.json");
        let (updates, mut stream) = quiet();

        let (id, _key) = stored_identity(Some(&file), &updates).unwrap();

        assert!(id.iter().all(u8::is_ascii_alphanumeric));
        let Some(Update::Log(line)) = stream.try_recv().ok() else { panic!("nothing was reported") };
        assert!(line.contains("cannot keep the identity"), "{line}");
    }

    // ---- another Quick Share service on the computer ----

    #[test]
    fn bluetooth_is_left_to_another_service_but_the_mode_made_for_coexisting_keeps_going() {
        assert_eq!(plan(Bluetooth::Classic, false), Plan { classic: true, connectable: false });
        assert_eq!(plan(Bluetooth::Classic, true), Plan { classic: false, connectable: false });
        for other_service in [false, true] {
            assert_eq!(plan(Bluetooth::LowEnergyOnly, other_service), Plan { classic: false, connectable: true });
        }
    }

    /// A detector the test can change, standing in for the other program coming and going.
    fn detector() -> (Detector, Arc<Mutex<Option<String>>>) {
        let present = Arc::new(Mutex::new(None));
        let seen = Arc::clone(&present);
        (Arc::new(move || seen.lock().unwrap().clone()), present)
    }

    fn quiet_config(directory: &tempfile::TempDir, other_service: Detector) -> Config {
        Config {
            device_name: "Test PC".to_string(),
            download_dir: directory.path().to_path_buf(),
            file_dates: Default::default(),
            bluetooth: Bluetooth::Classic,
            advertisements: Advertisements::default(),
            limits: Limits::default(),
            // Long, so that a test that lets time run does not see an offer expire.
            timeouts: Timeouts { offer: Duration::from_secs(86_400), ..Timeouts::default() },
            announce: false,
            identity_file: None,
            identity: None,
            other_service,
            visible_for: None,
            stick: None,
        }
    }

    async fn quiet_receiver(other_service: Detector) -> (Receiver, mpsc::Receiver<Update>, tempfile::TempDir) {
        let directory = tempfile::TempDir::new().unwrap();
        let (receiver, updates) = Receiver::start(quiet_config(&directory, other_service)).await.unwrap();
        (receiver, updates, directory)
    }

    /// The next status update, skipping the log lines.
    async fn next_status(updates: &mut mpsc::Receiver<Update>) -> Status {
        loop {
            if let Update::Status(status) = updates.recv().await.unwrap() {
                return status;
            }
        }
    }

    #[tokio::test]
    async fn the_status_at_the_start_says_whether_another_service_is_there() {
        let (detect, present) = detector();
        *present.lock().unwrap() = Some("nearby_share.exe".to_string());
        let (receiver, mut updates, _directory) = quiet_receiver(detect).await;

        assert_eq!(receiver.status().other_service.as_deref(), Some("nearby_share.exe"));
        // Said in the log too, for whoever reads it.
        let Update::Log(line) = updates.recv().await.unwrap() else { panic!("not a log line") };
        assert!(line.contains("another Quick Share service is running (nearby_share.exe)"), "{line}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_other_service_coming_and_going_is_noticed_without_being_asked() {
        let (detect, present) = detector();
        let (receiver, mut updates, _directory) = quiet_receiver(detect).await;
        assert_eq!(receiver.status().other_service, None);

        *present.lock().unwrap() = Some("nearby_share.exe".to_string());
        assert_eq!(next_status(&mut updates).await.other_service.as_deref(), Some("nearby_share.exe"));
        assert_eq!(receiver.status().other_service.as_deref(), Some("nearby_share.exe"));

        *present.lock().unwrap() = None;
        assert_eq!(next_status(&mut updates).await.other_service, None);
        assert_eq!(receiver.status().other_service, None);
    }

    #[tokio::test]
    async fn refreshing_looks_at_once_and_reports_the_change_once() {
        let (detect, present) = detector();
        let (receiver, mut updates, _directory) = quiet_receiver(detect).await;

        *present.lock().unwrap() = Some("nearby_share.exe".to_string());
        let status = receiver.refresh().await.unwrap();
        assert_eq!(status.other_service.as_deref(), Some("nearby_share.exe"));
        assert_eq!(next_status(&mut updates).await, status);

        // Nothing changed since: the answer is the same and no second update follows.
        assert_eq!(receiver.refresh().await.unwrap(), status);
        assert!(
            std::iter::from_fn(|| updates.try_recv().ok()).all(|update| !matches!(update, Update::Status(_))),
            "a status update without a change"
        );
    }

    #[tokio::test]
    async fn starting_leaves_a_recent_leftover_alone_and_says_nothing_of_it() {
        let directory = tempfile::TempDir::new().unwrap();
        let recent = directory.path().join(".frankini-share-incoming").join("t-1");
        fs::create_dir_all(&recent).unwrap();
        fs::write(recent.join("half.bin"), "data").unwrap();
        let (detect, _present) = detector();

        let (_receiver, mut updates) = Receiver::start(quiet_config(&directory, detect)).await.unwrap();

        assert!(recent.join("half.bin").is_file());
        while let Ok(update) = updates.try_recv() {
            assert!(!matches!(&update, Update::Log(line) if line.contains("leftover")), "{update:?}");
        }
    }
    // ---- visible for a time ----

    async fn timed_receiver(seconds: u64) -> (Receiver, mpsc::Receiver<Update>, tempfile::TempDir) {
        let directory = tempfile::TempDir::new().unwrap();
        let (detect, _present) = detector();
        let config = Config { visible_for: Some(Duration::from_secs(seconds)), ..quiet_config(&directory, detect) };
        let (receiver, updates) = Receiver::start(config).await.unwrap();
        (receiver, updates, directory)
    }

    #[tokio::test(start_paused = true)]
    async fn the_computer_hides_when_its_time_is_up_and_says_so() {
        let (receiver, mut updates, _directory) = timed_receiver(600).await;
        let status = receiver.status();
        assert!(status.visible);
        assert!(status.visible_until.is_some());
        assert!(receiver.is_visible());

        let hidden = next_status(&mut updates).await;

        assert!(!hidden.visible && hidden.visible_until.is_none() && hidden.transports.is_empty());
        assert_eq!(receiver.status(), hidden);
        assert!(!receiver.is_visible());
        // Nothing is left to ask.
        assert!(receiver.refresh().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_transfer_waiting_for_its_answer_keeps_the_computer_visible_past_the_time() {
        let (receiver, mut updates, _directory) = timed_receiver(100).await;
        let coordinator = Arc::clone(&receiver.coordinator);
        let sender = Sender {
            name: "Phone".into(),
            model: None,
            kind: Some("phone"),
            id: "AbCd".into(),
            address: None,
            bluetooth: None,
            key: None,
        };
        let file = FileSpec {
            id: "1".into(),
            name: "a.txt".into(),
            size: 3,
            mime: "text/plain".into(),
            sha256: None,
            folder: None,
        };
        let offer = tokio::spawn(async move { coordinator.offer(sender, vec![file], None).await.map(|_| ()) });
        let transfer_id = loop {
            if let Update::Offer { offer, .. } = updates.recv().await.unwrap() {
                break offer.transfer_id;
            }
        };

        // Well past the time: the offer is still waiting, so the computer stays.
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(receiver.is_visible(), "the time being up must not cut a transfer");
        assert!(receiver.status().visible);

        // The user says no; on the next round the computer hides.
        assert!(receiver.respond(&transfer_id, Decision::Reject));
        assert!(offer.await.unwrap().is_err());
        let hidden = next_status(&mut updates).await;
        assert!(!hidden.visible);
        assert!(!receiver.is_visible());
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_can_be_extended_and_removed_while_visible() {
        let (receiver, mut updates, _directory) = timed_receiver(100).await;
        let first = receiver.status().visible_until.unwrap();

        let extended = receiver.set_visible_for(Some(Duration::from_secs(1000))).await.unwrap();
        assert!(extended.visible_until.unwrap() > first);
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(receiver.is_visible(), "the old time no longer applies");

        let unlimited = receiver.set_visible_for(None).await.unwrap();
        assert_eq!(unlimited.visible_until, None);
        tokio::time::sleep(Duration::from_secs(5000)).await;
        assert!(receiver.is_visible());
        assert!(
            std::iter::from_fn(|| updates.try_recv().ok())
                .all(|update| !matches!(&update, Update::Status(s) if !s.visible)),
            "it never hid"
        );
    }

    #[tokio::test]
    async fn stopping_by_hand_marks_the_status_as_not_visible() {
        let (detect, _present) = detector();
        let (mut receiver, _updates, _directory) = quiet_receiver(detect).await;
        assert!(receiver.status().visible);
        receiver.stop();
        let status = receiver.status();
        assert!(!status.visible && status.transports.is_empty());
    }
    #[tokio::test]
    async fn a_stopped_receiver_does_not_answer_a_refresh() {
        let (detect, _present) = detector();
        let (mut receiver, _updates, _directory) = quiet_receiver(detect).await;
        receiver.stop();
        assert!(receiver.refresh().await.is_none());
    }
}

#[cfg(test)]
mod adapter_tests {
    use super::*;
    use tokio::time::Instant;

    fn present() -> ble::Adapter {
        ble::Adapter::Present(ble::AdapterInfo { address: [1, 2, 3, 4, 5, 6], extended_advertising: true })
    }

    #[test]
    fn an_adapter_reset_of_a_few_seconds_is_not_a_computer_without_one() {
        // A reset: the advertisement stops, the adapter is away for 3 s, then back.
        let mut presence = AdapterPresence::default();
        let start = Instant::now();
        assert!(!presence.observe(&present(), start));
        assert!(!presence.observe(&ble::Adapter::Absent, start + Duration::from_secs(3)));
        assert!(!presence.observe(&ble::Adapter::Absent, start + Duration::from_secs(6)));
        assert!(!presence.observe(&present(), start + Duration::from_secs(9)));
        // Away for longer: the stick takes over; back, it gives back.
        assert!(!presence.observe(&ble::Adapter::Absent, start + Duration::from_secs(20)));
        assert!(presence.observe(&ble::Adapter::Absent, start + Duration::from_secs(20) + ADAPTER_GONE_FOR));
        assert!(!presence.observe(&present(), start + Duration::from_secs(40)));
    }

    #[test]
    fn only_the_adapter_query_decides_and_a_failed_query_changes_nothing() {
        let start = Instant::now();
        // Never seen in this run: none at once.
        let mut never = AdapterPresence::default();
        assert!(never.observe(&ble::Adapter::Absent, start));
        assert!(never.observe(&ble::Adapter::Unknown("busy".into()), start + Duration::from_secs(3)));
        // Present: a query that fails is no reason to think it gone.
        let mut seen = AdapterPresence::default();
        seen.observe(&present(), start);
        assert!(!seen.observe(&ble::Adapter::Unknown("busy".into()), start + Duration::from_secs(60)));
    }

    #[test]
    fn what_did_not_start_is_tried_again_ever_later_and_reported_once() {
        let mut retry = Retry::default();
        let start = Instant::now();
        assert!(retry.due(start));
        assert!(retry.failed(start), "the first failure is reported");
        assert!(!retry.due(start + Duration::from_secs(2)));
        assert!(retry.due(start + RETRY_FIRST));
        assert!(!retry.failed(start + RETRY_FIRST), "the next ones are not");
        assert!(!retry.due(start + RETRY_FIRST * 2));
        assert!(retry.due(start + RETRY_FIRST * 3));
        let mut later = start;
        for _ in 0..10 {
            retry.failed(later);
            later += RETRY_LONGEST;
            assert!(retry.due(later), "never more than the longest wait");
        }
        retry.started();
        assert!(retry.due(later) && retry.failed(later), "a start begins a new run");
    }

    #[test]
    fn a_radio_that_went_away_is_used_again_once_it_has_been_back_for_a_while() {
        let mut watch = RadioWatch::default();
        let start = Instant::now();
        assert!(watch.observe(false, start), "never away");
        assert!(!watch.observe(true, start));
        assert!(!watch.observe(false, start + RADIO_SETTLES / 2), "back a moment ago");
        assert!(!watch.observe(true, start + RADIO_SETTLES), "away again: the wait begins again");
        assert!(!watch.observe(false, start + RADIO_SETTLES + RADIO_SETTLES / 2));
        assert!(watch.observe(false, start + RADIO_SETTLES * 2));
        assert!(watch.observe(false, start + RADIO_SETTLES * 9), "and stays so");
    }

    #[test]
    fn an_advertisement_off_the_air_for_a_moment_is_left_running() {
        let mut off_air = OffAir::default();
        let start = Instant::now();
        assert!(!off_air.observe(false, start), "not at the first look");
        assert!(!off_air.observe(true, start + Duration::from_secs(1)), "back on the air");
        assert!(!off_air.observe(false, start + Duration::from_secs(2)), "a new stretch begins");
        assert!(!off_air.observe(false, start + Duration::from_secs(2) + OFF_AIR_FOR / 2));
        assert!(off_air.observe(false, start + Duration::from_secs(2) + OFF_AIR_FOR), "off for long enough");
    }

    #[test]
    fn an_advertisement_off_the_air_is_released_once_and_reported_with_why() {
        let (updates, mut lines) = mpsc::channel(8);
        let why = "status Aborted; last change Aborted, error OtherError".to_string();
        let off = || Some(ble::OnAir::No { why: why.clone(), radio_gone: false });
        let look = |advertisement: &ble::OnAir| advertisement.clone();
        let mut advertisement = off();
        let mut off_air = OffAir::default();
        let start = Instant::now();

        release_off_air(&mut advertisement, &mut off_air, look, start, &updates, "the GATT advertisement");
        assert!(advertisement.is_some(), "kept at the first look");
        assert!(lines.try_recv().is_err(), "nothing said yet");

        // One round later, still off: released, said once, with Windows' reason.
        release_off_air(
            &mut advertisement,
            &mut off_air,
            look,
            start + HOUSEKEEPING,
            &updates,
            "the GATT advertisement",
        );
        assert!(advertisement.is_none());
        let Ok(Update::Log(line)) = lines.try_recv() else { panic!("nothing was reported") };
        assert!(line.contains("the GATT advertisement went off the air") && line.contains("OtherError"), "{line}");

        // Nothing to look at until it is started again, and nothing more is said.
        release_off_air(
            &mut advertisement,
            &mut off_air,
            look,
            start + HOUSEKEEPING * 2,
            &updates,
            "the GATT advertisement",
        );
        assert!(lines.try_recv().is_err());

        // Started again and on the air: kept.
        let mut advertisement = Some(ble::OnAir::Yes);
        for round in 3..6 {
            release_off_air(&mut advertisement, &mut off_air, look, start + HOUSEKEEPING * round, &updates, "x");
        }
        assert!(advertisement.is_some() && lines.try_recv().is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_empty_answer_is_no_adapter_not_a_failure() {
        // What windows-rs gives for a null result: an error carrying S_OK.
        assert!(ble::is_empty_answer(windows::core::Error::empty().code().0));
        assert!(!ble::is_empty_answer(
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8007_0005_u32 as i32)).code().0
        ));
    }
}
