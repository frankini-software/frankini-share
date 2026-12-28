// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The link between the broker and the worker: one private pipe
//! carrying control messages, awdl0's IPv6 packets and Weave packets of the stick's Bluetooth.
//!
//! Frames: one byte of kind, two bytes of length (little endian), the payload. Kind 1 is a control message (JSON, at
//! most [`MAX_CONTROL`] bytes, a closed set of messages with no unknown fields, each checked beyond its shape); kind
//! 2 is an IPv6 packet (at most [`MAX_PACKET`] bytes, version 6, at least a header); kind 3 is a Weave packet on one
//! BLE link (two bytes of link id, then 1 to [`MAX_WEAVE_PACKET`] bytes); kind 4 is an IPv4 packet of the stick's
//! Wi-Fi (20 to [`MAX_IPV4`] bytes, version 4, a header that fits and a total length equal to
//! the frame's). Anything else ends the link: each side
//! treats the other as a possible attacker, since the worker parses frames from the air and the broker is the
//! privileged one.
//!
//! BLE link ids: the broker numbers the links it asks for (`bleConnect`) from 1 to [`LAST_BROKER_LINK`]; the worker
//! numbers the links phones open to us above it, so that neither side can take the other's.

use std::io;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use zeroize::Zeroizing;

use crate::protocol::{AwdlPeer, Model, AWDL_CHANNELS, MAX_PEERS};

/// The worker's pipe, served by the broker.
pub const WORKER_PIPE: &str = crate::flavor::WORKER_PIPE;
pub const MAX_CONTROL: usize = 4096;
/// awdl0's MTU is 1450; the margin is for headers a peer may add, never more.
pub const MAX_PACKET: usize = 2048;
/// The shortest IPv6 packet: its header.
const IPV6_HEADER: usize = 40;
/// A failure's text, at most.
const MAX_REASON: usize = 200;
/// A device instance id, at most (Windows' own limit is 200 characters).
pub const MAX_INSTANCE: usize = 200;
/// The longest Weave packet: the largest ATT MTU (517) less the ATT header.
pub const MAX_WEAVE_PACKET: usize = 514;
/// The smallest packet size a Weave link may report (Weave's own minimum).
pub const MIN_WEAVE_PACKET: u16 = 20;
/// The longest service data of one advertisement or one sighting (a long Quick Share form is under 200 bytes).
pub const MAX_SERVICE_DATA: usize = 254;
/// The GATT server's name, in bytes, and the advertisement characteristic's value (ATT's longest value).
pub const MAX_BLE_NAME: usize = 64;
pub const MAX_ADVERTISEMENT: usize = 512;
/// Advertising slots a client may use (the RTL8851B has 10 sets).
pub const MAX_SLOTS: u8 = 8;
/// The last link id the broker gives; the worker's start after it.
pub const LAST_BROKER_LINK: u16 = 0x7fff;
/// The 16-bit service UUIDs the medium advertises and reports: Quick Share's and its wake beacon's.
pub const BLE_UUIDS: [u16; 2] = [0xfef3, 0xfe2c];

const CONTROL: u8 = 1;
const PACKET: u8 = 2;
const WEAVE: u8 = 3;
const IPV4: u8 = 4;
/// The stick's Wi-Fi carries Ethernet's MTU.
pub const MAX_IPV4: usize = 1500;
/// An SSID's length, and a WPA2 passphrase's (printable ASCII).
pub const MAX_SSID: usize = 32;
pub const PASSPHRASE: std::ops::RangeInclusive<usize> = 8..=63;

/// A Wi-Fi network's passphrase: never printed (`Debug` hides it), wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    pub fn new(text: String) -> Passphrase {
        Passphrase(Zeroizing::new(text))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    /// 8 to 63 printable ASCII characters, as WPA2-Personal has it.
    pub fn is_valid(&self) -> bool {
        PASSPHRASE.contains(&self.0.len()) && self.0.bytes().all(|b| (0x20..=0x7e).contains(&b))
    }
}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase(hidden)")
    }
}

impl Serialize for Passphrase {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Passphrase {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Passphrase::new(String::deserialize(deserializer)?))
    }
}

/// Whether `ssid` can be a network's name: 1 to 32 bytes.
pub fn is_ssid(ssid: &[u8]) -> bool {
    (1..=MAX_SSID).contains(&ssid.len())
}

/// The 2.4 and 5 GHz channels a station may be asked to join on (the stick's band list: 1-13, and 5 GHz from 36 to
/// 177 in steps of 4); 14 and 6 GHz are not.
pub fn is_wifi_channel(channel: u8) -> bool {
    (1..=13).contains(&channel)
        || ((36..=177).contains(&channel) && channel.is_multiple_of(4))
        || matches!(channel, 149 | 153 | 157 | 161 | 165 | 169 | 173 | 177)
}

/// Broker to worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ToWorker {
    /// Open the stick with this device instance id (one the broker has taken) and run AWDL on `channel`, or where the
    /// Apple devices are without one. For a board
    /// on a serial port (the ESP32 radio), `port` is the port's handle in the worker: the broker opened it and
    /// duplicated it into the worker with read and write access only, so the worker never opens a port by name.
    Start {
        instance: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u64>,
    },
    /// Stop AWDL; the stick's Bluetooth, if open, goes on.
    AwdlStop,
    /// Open the Bluetooth of the stick `instance` as Quick Share's BLE medium, with a GATT server named `name` and,
    /// when given, the advertisement characteristic's value.
    BleOpen {
        instance: String,
        name: String,
        advertisement: Option<Vec<u8>>,
    },
    BleAdvertise {
        slot: u8,
        uuid: u16,
        data: Vec<u8>,
        extended: bool,
        connectable: bool,
    },
    BleStopAdvertising {
        slot: u8,
    },
    BleScan {
        on: bool,
    },
    /// Open a Weave link to the GATT server at `address`, numbered `link`.
    BleConnect {
        link: u16,
        address: [u8; 6],
        random: bool,
    },
    BleCloseLink {
        link: u16,
    },
    /// Close the Bluetooth part; AWDL, if it runs, goes on.
    BleClose,
    /// Join the network `ssid` with the stick `instance`'s Wi-Fi (AWDL stops first): on `channel` when known, else
    /// scanning all.
    WlanJoin {
        instance: String,
        ssid: Vec<u8>,
        passphrase: Passphrase,
        channel: Option<u8>,
    },
    /// Leave the network; AWDL may start again.
    WlanStop,
    /// Read the Wi-Fi MAC address of the stick `instance` from its efuse, its Wi-Fi being idle (no AWDL, no join).
    ReadMac {
        instance: String,
    },
    /// End everything: the stick is powered off and the worker ends.
    Stop,
}

/// Worker to broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum FromWorker {
    /// The stick is up and AWDL runs; its address (from the efuse).
    Up {
        mac: [u8; 6],
    },
    /// AWDL moved to this channel, where the Apple devices are.
    Channel {
        channel: u8,
    },
    /// The answer to `readMac`: the address, or why it could not be read.
    Mac {
        mac: Option<[u8; 6]>,
        reason: Option<String>,
    },
    Peers {
        peers: Vec<AwdlPeer>,
    },
    Failed {
        reason: String,
    },
    /// The stick's Bluetooth is up: its public address, its advertising slots, and whether it has the antenna now.
    BleUp {
        address: [u8; 6],
        slots: u8,
        antenna: bool,
    },
    /// Whether the stick's Bluetooth has the antenna (it has not while the stick's Wi-Fi is on 2.4 GHz).
    BleAntenna {
        on: bool,
    },
    /// A Quick Share advertisement (or wake beacon) heard: the service data under `uuid`.
    BleSighting {
        address: [u8; 6],
        random: bool,
        rssi: i8,
        connectable: bool,
        extended: bool,
        uuid: u16,
        data: Vec<u8>,
    },
    /// A phone opened a Weave link to us, through advertising slot `slot` when known.
    BleIncoming {
        link: u16,
        slot: Option<u8>,
        max_packet: u16,
    },
    /// The link the broker asked for is open.
    BleLink {
        link: u16,
        max_packet: u16,
    },
    BleLinkClosed {
        link: u16,
        reason: String,
    },
    /// The peer took the link's last packet (`ok`), or it could not be delivered.
    BleSent {
        link: u16,
        ok: bool,
    },
    /// The answer to the last `bleAdvertise`, `bleStopAdvertising` or `bleScan`: done, or why not.
    BleAnswer {
        error: Option<String>,
    },
    /// awdl0's packets the worker dropped since AWDL started, its queues being full: on their way to the air, and from
    /// it to the broker. Sent when they change, at most every few seconds.
    Dropped {
        to_air: u64,
        from_air: u64,
    },
    /// The stick's Wi-Fi ended, but could not be powered off: why.
    StillOn {
        reason: String,
    },
    /// The stick's Bluetooth stopped by itself.
    BleFailed {
        reason: String,
    },
    /// Joined, with a lease: the network's BSSID and channel, our address with its prefix, and the gateway. IPv4
    /// packets (kind 4) cross from now on.
    WlanUp {
        bssid: [u8; 6],
        channel: u8,
        address: [u8; 4],
        prefix: u8,
        gateway: [u8; 4],
    },
    /// The network cannot be (or is no longer) used: why, without anything of the peer's.
    WlanDown {
        reason: String,
    },
    /// One line of the AWDL layer's own log (owly-awdl's and frankini-airdrop's, INFO and above): at most
    /// [`MAX_LOG_LINE`] bytes, text only ([`is_text_char`]); a few a second. The broker paces them again and logs only
    /// the known kinds, with every MAC address replaced by a peer's number (`system::worker_log::BrokerLog`).
    Log {
        line: String,
    },
}

/// The longest line of [`FromWorker::Log`].
pub const MAX_LOG_LINE: usize = 400;

/// Whether `line` can be a line of the worker's log: not empty, within [`MAX_LOG_LINE`], text only ([`is_text_char`]).
pub fn is_log_line(line: &str) -> bool {
    !line.is_empty() && line.len() <= MAX_LOG_LINE && line.chars().all(is_text_char)
}

/// Whether `c` is text that shows as itself: not a control character, and not a bidi or format mark that would
/// reorder or hide what is around it (the embeddings and overrides U+202A-202E, the isolates U+2066-2069, the marks
/// U+200E, U+200F and U+061C, the zero-width characters U+200B-200D and U+2060-2064, the soft hyphen, the byte-order
/// mark, the interlinear annotations U+FFF9-FFFB).
pub fn is_text_char(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
        )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<C> {
    Control(C),
    Packet(Vec<u8>),
    /// A Weave packet on BLE link `link`.
    Weave {
        link: u16,
        packet: Vec<u8>,
    },
    /// An IPv4 packet of the stick's Wi-Fi.
    Ipv4(Vec<u8>),
}

/// Whether the stick `instance` is a board driven over a serial port the broker hands over (no driver package).
pub fn on_serial_port(instance: &str) -> bool {
    Model::of_instance(instance).is_some_and(|m| !m.needs_driver_package())
}

/// Whether `value` can be a handle in a process: not zero, a multiple of 4, below 2^32.
fn is_handle_value(value: u64) -> bool {
    value != 0 && value.is_multiple_of(4) && value < 1 << 32
}

fn bad(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

/// Whether `bytes` can be an IPv6 packet: version 6, a whole header, within the limit.
pub fn plausible_ipv6(bytes: &[u8]) -> bool {
    (IPV6_HEADER..=MAX_PACKET).contains(&bytes.len()) && bytes[0] >> 4 == 6
}

/// IPv6 packets of one direction of awdl0, counted by what they carry (for the log: counts only, no addresses).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    pub packets: u64,
    /// mDNS: UDP to or from port 5353.
    pub mdns: u64,
    /// AirDrop: TCP to or from port 8770.
    pub airdrop: u64,
    /// The bytes of those AirDrop packets (IPv6 header included).
    pub airdrop_bytes: u64,
    /// AirDrop TCP segments with SYN and no ACK: a connection asked (from the air: a peer asks ours).
    pub airdrop_syn: u64,
    /// AirDrop TCP segments with SYN and ACK: a connection accepted (to the air: ours accepts a peer's).
    pub airdrop_syn_ack: u64,
}

/// TCP's SYN and ACK flags, in the flags byte (the TCP header's 14th byte).
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

impl Traffic {
    /// Counts `packet`.
    pub fn count(&mut self, packet: &[u8]) {
        self.packets += 1;
        // The next header right after the fixed header (mDNS and AirDrop's TCP carry no extension header), then the
        // two ports at the start of the UDP or TCP header.
        let ports = packet.get(40..44).map(|p| [u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]])]);
        match (packet.get(6), ports) {
            (Some(17), Some(ports)) if ports.contains(&5353) => self.mdns += 1,
            (Some(6), Some(ports)) if ports.contains(&8770) => {
                self.airdrop += 1;
                self.airdrop_bytes += packet.len() as u64;
                match packet.get(IPV6_HEADER + 13).map(|flags| flags & (TCP_SYN | TCP_ACK)) {
                    Some(TCP_SYN) => self.airdrop_syn += 1,
                    Some(flags) if flags == TCP_SYN | TCP_ACK => self.airdrop_syn_ack += 1,
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

/// Whether `bytes` can be one IPv4 packet: version 4, a header of at least 20 bytes that fits, and a total length equal
/// to `bytes`' within [`MAX_IPV4`]. The broker parses no further.
pub fn plausible_ipv4(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else { return false };
    let header = usize::from(first & 0x0f) * 4;
    (20..=MAX_IPV4).contains(&bytes.len())
        && first >> 4 == 4
        && header >= 20
        && header <= bytes.len()
        && usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) == bytes.len()
}

/// Whether a Weave packet may cross: a link id, 1 to [`MAX_WEAVE_PACKET`] bytes.
pub fn plausible_weave(link: u16, packet: &[u8]) -> bool {
    link != 0 && (1..=MAX_WEAVE_PACKET).contains(&packet.len())
}

/// Checks a control message a side received, beyond its shape.
pub trait Checked: Sized {
    fn checked(self) -> io::Result<Self>;
}

/// A text that may cross: within `max` bytes, without control characters, and not empty.
fn is_plain(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

fn is_reason(text: &str) -> bool {
    text.len() <= MAX_REASON && !text.chars().any(char::is_control)
}

impl Checked for ToWorker {
    fn checked(self) -> io::Result<Self> {
        match &self {
            ToWorker::Start { channel: Some(channel), .. } if !AWDL_CHANNELS.contains(channel) => {
                Err(bad("not an AWDL channel"))
            }
            ToWorker::Start { instance, port, .. } if port.is_some() != on_serial_port(instance) => {
                Err(bad("a handed port for a stick that has none, or none for a board that needs one"))
            }
            ToWorker::Start { port: Some(port), .. } if !is_handle_value(*port) => Err(bad("not a handle")),
            ToWorker::Start { instance, .. } | ToWorker::BleOpen { instance, .. } if !is_usb_instance(instance) => {
                Err(bad("not a USB device instance"))
            }
            ToWorker::BleOpen { name, .. } if !is_plain(name, MAX_BLE_NAME) => Err(bad("not a name")),
            ToWorker::BleOpen { advertisement: Some(value), .. } if value.len() > MAX_ADVERTISEMENT => {
                Err(bad("advertisement too long"))
            }
            ToWorker::BleAdvertise { slot, .. } | ToWorker::BleStopAdvertising { slot } if *slot >= MAX_SLOTS => {
                Err(bad("not an advertising slot"))
            }
            ToWorker::BleAdvertise { uuid, .. } if !BLE_UUIDS.contains(uuid) => Err(bad("not a Quick Share UUID")),
            ToWorker::BleAdvertise { data, .. } if data.len() > MAX_SERVICE_DATA => Err(bad("service data too long")),
            ToWorker::BleConnect { link, .. } if !(1..=LAST_BROKER_LINK).contains(link) => {
                Err(bad("not a broker link"))
            }
            ToWorker::BleConnect { address, .. } if *address == [0; 6] => Err(bad("not an address")),
            ToWorker::BleCloseLink { link: 0 } => Err(bad("not a link")),
            ToWorker::WlanJoin { instance, .. } if !is_usb_instance(instance) => Err(bad("not a USB device instance")),
            ToWorker::WlanJoin { ssid, .. } if !is_ssid(ssid) => Err(bad("not an SSID")),
            ToWorker::WlanJoin { passphrase, .. } if !passphrase.is_valid() => Err(bad("not a passphrase")),
            ToWorker::WlanJoin { channel: Some(channel), .. } if !is_wifi_channel(*channel) => {
                Err(bad("not a Wi-Fi channel"))
            }
            _ => Ok(self),
        }
    }
}

impl Checked for FromWorker {
    fn checked(self) -> io::Result<Self> {
        match &self {
            FromWorker::Peers { peers } if peers.len() > MAX_PEERS => Err(bad("too many peers")),
            FromWorker::Peers { peers } if peers.iter().any(|p| !is_mac_text(&p.mac)) => Err(bad("not a MAC address")),
            FromWorker::Failed { reason }
            | FromWorker::StillOn { reason }
            | FromWorker::BleFailed { reason }
            | FromWorker::BleLinkClosed { reason, .. }
                if !is_reason(reason) =>
            {
                Err(bad("not a reason"))
            }
            FromWorker::BleAnswer { error: Some(reason) } if !is_reason(reason) => Err(bad("not a reason")),
            FromWorker::Channel { channel } if !AWDL_CHANNELS.contains(channel) => Err(bad("not an AWDL channel")),
            FromWorker::BleUp { slots, .. } if *slots > MAX_SLOTS => Err(bad("too many slots")),
            FromWorker::BleSighting { uuid, .. } if !BLE_UUIDS.contains(uuid) => Err(bad("not a Quick Share UUID")),
            FromWorker::BleSighting { data, .. } if data.len() > MAX_SERVICE_DATA => Err(bad("service data too long")),
            FromWorker::BleIncoming { link, .. } if *link <= LAST_BROKER_LINK => Err(bad("not a worker link")),
            FromWorker::BleIncoming { slot: Some(slot), .. } if *slot >= MAX_SLOTS => {
                Err(bad("not an advertising slot"))
            }
            FromWorker::BleIncoming { max_packet, .. } | FromWorker::BleLink { max_packet, .. }
                if !(MIN_WEAVE_PACKET..=MAX_WEAVE_PACKET as u16).contains(max_packet) =>
            {
                Err(bad("not a packet size"))
            }
            FromWorker::BleLink { link, .. } if !(1..=LAST_BROKER_LINK).contains(link) => Err(bad("not a broker link")),
            FromWorker::BleLinkClosed { link: 0, .. } | FromWorker::BleSent { link: 0, .. } => Err(bad("not a link")),
            FromWorker::WlanDown { reason } if !is_reason(reason) => Err(bad("not a reason")),
            FromWorker::Log { line } if !is_log_line(line) => Err(bad("not a log line")),
            FromWorker::WlanUp { channel, .. } if !is_wifi_channel(*channel) => Err(bad("not a Wi-Fi channel")),
            FromWorker::WlanUp { prefix, .. } if !(8..=30).contains(prefix) => Err(bad("not a prefix")),
            FromWorker::WlanUp { address, gateway, prefix, .. } if !is_lease(*address, *gateway, *prefix) => {
                Err(bad("not a lease"))
            }
            _ => Ok(self),
        }
    }
}

/// A lease the broker accepts: a private (RFC 1918) host address, and a gateway that is another host of its subnet.
pub fn is_lease(address: [u8; 4], gateway: [u8; 4], prefix: u8) -> bool {
    let (a, g) = (std::net::Ipv4Addr::from(address), std::net::Ipv4Addr::from(gateway));
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
    let host = |ip: std::net::Ipv4Addr| {
        let bits = u32::from(ip) & !mask;
        bits != 0 && bits != !mask
    };
    a.is_private() && a != g && u32::from(a) & mask == u32::from(g) & mask && host(a) && host(g)
}

/// A Bluetooth address in over-the-air order (least significant byte first, as HCI and the driver keep it) as a
/// number, most significant byte first, as Windows and the protocol write it.
pub fn address_value(over_the_air: [u8; 6]) -> u64 {
    over_the_air.iter().rev().fold(0, |value, byte| value << 8 | u64::from(*byte))
}

/// The other way.
pub fn address_bytes(value: u64) -> [u8; 6] {
    let be = value.to_be_bytes();
    [be[7], be[6], be[5], be[4], be[3], be[2]]
}

/// A USB device's instance id as Windows writes it (`USB\VID_0BDA&PID_B851\00E04C000001`): printable ASCII without
/// spaces or commas, within [`MAX_INSTANCE`].
pub fn is_usb_instance(text: &str) -> bool {
    text.len() <= MAX_INSTANCE
        && text.len() > 4
        && text.as_bytes()[..4].eq_ignore_ascii_case(b"USB\\")
        && text.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

/// `AA:BB:CC:DD:EE:FF`, upper or lower case.
fn is_mac_text(text: &str) -> bool {
    let parts: Vec<&str> = text.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Writes one frame.
pub async fn write_control<W: AsyncWrite + Unpin, C: Serialize>(writer: &mut W, message: &C) -> io::Result<()> {
    let json = serde_json::to_vec(message).map_err(io::Error::other)?;
    write_raw(writer, CONTROL, &json, MAX_CONTROL).await
}

pub async fn write_packet<W: AsyncWrite + Unpin>(writer: &mut W, packet: &[u8]) -> io::Result<()> {
    if !plausible_ipv6(packet) {
        return Err(bad("not an IPv6 packet"));
    }
    write_raw(writer, PACKET, packet, MAX_PACKET).await
}

pub async fn write_ipv4<W: AsyncWrite + Unpin>(writer: &mut W, packet: &[u8]) -> io::Result<()> {
    if !plausible_ipv4(packet) {
        return Err(bad("not an IPv4 packet"));
    }
    write_raw(writer, IPV4, packet, MAX_IPV4).await
}

pub async fn write_weave<W: AsyncWrite + Unpin>(writer: &mut W, link: u16, packet: &[u8]) -> io::Result<()> {
    if !plausible_weave(link, packet) {
        return Err(bad("not a Weave packet"));
    }
    let mut payload = Vec::with_capacity(2 + packet.len());
    payload.extend_from_slice(&link.to_le_bytes());
    payload.extend_from_slice(packet);
    write_raw(writer, WEAVE, &payload, 2 + MAX_WEAVE_PACKET).await
}

/// Writes any frame.
pub async fn write_frame<W: AsyncWrite + Unpin, C: Serialize>(writer: &mut W, frame: &Frame<C>) -> io::Result<()> {
    match frame {
        Frame::Control(message) => write_control(writer, message).await,
        Frame::Packet(packet) => write_packet(writer, packet).await,
        Frame::Weave { link, packet } => write_weave(writer, *link, packet).await,
        Frame::Ipv4(packet) => write_ipv4(writer, packet).await,
    }
}

async fn write_raw<W: AsyncWrite + Unpin>(writer: &mut W, kind: u8, payload: &[u8], max: usize) -> io::Result<()> {
    if payload.len() > max {
        return Err(bad("frame too large"));
    }
    let mut frame = Vec::with_capacity(3 + payload.len());
    frame.push(kind);
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await
}

/// Reads one frame; `Ok(None)` at the end of the link. A frame of an unknown kind, over its limit, a control message
/// outside its set, a packet that is not IPv6, or a Weave packet without a link or bytes is an error, and the link
/// ends.
pub async fn read_frame<R, C>(reader: &mut R) -> io::Result<Option<Frame<C>>>
where
    R: AsyncRead + Unpin,
    C: for<'de> Deserialize<'de> + Checked,
{
    let mut head = [0u8; 3];
    match reader.read_exact(&mut head[..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    reader.read_exact(&mut head[1..]).await?;
    let len = usize::from(u16::from_le_bytes([head[1], head[2]]));
    let max = match head[0] {
        CONTROL => MAX_CONTROL,
        PACKET => MAX_PACKET,
        WEAVE => 2 + MAX_WEAVE_PACKET,
        IPV4 => MAX_IPV4,
        _ => return Err(bad("unknown frame kind")),
    };
    if len > max {
        return Err(bad("frame too large"));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    match head[0] {
        CONTROL => {
            let message: C = serde_json::from_slice(&payload).map_err(|_| bad("not a control message"))?;
            Ok(Some(Frame::Control(message.checked()?)))
        }
        PACKET if plausible_ipv6(&payload) => Ok(Some(Frame::Packet(payload))),
        PACKET => Err(bad("not an IPv6 packet")),
        IPV4 if plausible_ipv4(&payload) => Ok(Some(Frame::Ipv4(payload))),
        IPV4 => Err(bad("not an IPv4 packet")),
        _ => {
            let link = payload.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0);
            let packet = payload.split_off(2.min(payload.len()));
            if !plausible_weave(link, &packet) {
                return Err(bad("not a Weave packet"));
            }
            Ok(Some(Frame::Weave { link, packet }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STICK: &str = r"USB\VID_0BDA&PID_B851\00E04C000001";

    fn start(channel: u8) -> ToWorker {
        ToWorker::Start { instance: STICK.into(), channel: Some(channel), port: None }
    }

    fn packet(len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x60;
        p
    }

    #[tokio::test]
    async fn frames_go_through_both_ways() {
        let (mut a, mut b) = tokio::io::duplex(16 * 1024);
        write_control(&mut a, &start(44)).await.unwrap();
        write_packet(&mut a, &packet(100)).await.unwrap();
        write_control(&mut a, &ToWorker::Stop).await.unwrap();
        drop(a);
        assert_eq!(read_frame::<_, ToWorker>(&mut b).await.unwrap(), Some(Frame::Control(start(44))));
        assert_eq!(read_frame::<_, ToWorker>(&mut b).await.unwrap(), Some(Frame::Packet(packet(100))));
        assert_eq!(read_frame::<_, ToWorker>(&mut b).await.unwrap(), Some(Frame::Control(ToWorker::Stop)));
        assert_eq!(read_frame::<_, ToWorker>(&mut b).await.unwrap(), None);
    }

    #[tokio::test]
    async fn the_worker_s_messages_are_checked() {
        let (mut a, mut b) = tokio::io::duplex(16 * 1024);
        let peers = FromWorker::Peers { peers: vec![AwdlPeer { mac: "02:A1:D0:00:00:01".into(), rssi: Some(-40) }] };
        write_control(&mut a, &FromWorker::Up { mac: [2, 0, 0, 0, 0, 1] }).await.unwrap();
        write_control(&mut a, &peers).await.unwrap();
        write_control(&mut a, &FromWorker::Channel { channel: 149 }).await.unwrap();
        assert!(matches!(
            read_frame::<_, FromWorker>(&mut b).await.unwrap(),
            Some(Frame::Control(FromWorker::Up { .. }))
        ));
        assert_eq!(read_frame::<_, FromWorker>(&mut b).await.unwrap(), Some(Frame::Control(peers)));
        let moved = Some(Frame::Control(FromWorker::Channel { channel: 149 }));
        assert_eq!(read_frame::<_, FromWorker>(&mut b).await.unwrap(), moved);
        // A peer that is not a MAC address, a reason with control characters: the link ends.
        for wrong in [
            FromWorker::Peers { peers: vec![AwdlPeer { mac: "../../x".into(), rssi: None }] },
            FromWorker::Failed { reason: "line\nbreak".into() },
            FromWorker::Channel { channel: 1 },
        ] {
            let (mut a, mut b) = tokio::io::duplex(16 * 1024);
            write_control(&mut a, &wrong).await.unwrap();
            assert!(read_frame::<_, FromWorker>(&mut b).await.is_err());
        }
    }

    #[tokio::test]
    async fn malformed_frames_end_the_link() {
        let cases: Vec<Vec<u8>> = vec![
            vec![9, 1, 0, 0],                                                  // unknown kind
            vec![2, 0xff, 0xff],                                               // packet over the limit
            [vec![2, 50, 0], vec![0x40; 50]].concat(),                         // IPv4, not IPv6
            [vec![2, 10, 0], packet(10)].concat(),                             // shorter than a header
            [vec![1, 17, 0], br#"{"start":{"x":1}}"#.to_vec()].concat(),       // an unknown field
            [vec![1, 23, 0], br#"{"start":{"channel":1}}"#.to_vec()].concat(), // no instance
            [vec![1, 3, 0], b"[1]".to_vec()].concat(),                         // not a message
            vec![1, 10, 0, b'{'],                                              // cut short
        ];
        for bytes in cases {
            let mut reader = &bytes[..];
            assert!(read_frame::<_, ToWorker>(&mut reader).await.is_err(), "{bytes:?}");
        }
    }

    fn ipv4(len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p
    }

    fn join() -> ToWorker {
        ToWorker::WlanJoin {
            instance: STICK.into(),
            ssid: b"DIRECT-ab".to_vec(),
            passphrase: Passphrase::new("12345678".into()),
            channel: Some(149),
        }
    }

    #[tokio::test]
    async fn the_stick_s_wifi_crosses_as_kind_4_and_its_messages_are_checked() {
        let (mut a, mut b) = tokio::io::duplex(16 * 1024);
        write_control(&mut a, &join()).await.unwrap();
        write_ipv4(&mut a, &ipv4(20)).await.unwrap();
        write_ipv4(&mut a, &ipv4(MAX_IPV4)).await.unwrap();
        assert!(write_ipv4(&mut a, &ipv4(MAX_IPV4 + 1)).await.is_err());
        drop(a);
        assert_eq!(read_frame::<_, ToWorker>(&mut b).await.unwrap(), Some(Frame::Control(join())));
        assert_eq!(read_frame::<_, ToWorker>(&mut b).await.unwrap(), Some(Frame::Ipv4(ipv4(20))));
        assert_eq!(read_frame::<_, ToWorker>(&mut b).await.unwrap(), Some(Frame::Ipv4(ipv4(MAX_IPV4))));
        // The passphrase is never printed.
        assert!(!format!("{:?}", join()).contains("12345678"));
        // Malformed IPv4 frames end the link: IPv6 in kind 4, a total length that is not the frame's, a short header.
        let mut wrong_len = ipv4(40);
        wrong_len[3] = 41;
        let mut short_header = ipv4(40);
        short_header[0] = 0x44;
        for packet in [packet(40), wrong_len, short_header, vec![0x45; 19]] {
            let bytes = [vec![4, packet.len() as u8, 0], packet].concat();
            assert!(read_frame::<_, FromWorker>(&mut &bytes[..]).await.is_err());
        }
        // Checks of the join and of the lease.
        let joining = |ssid: &[u8], passphrase: &str, channel: Option<u8>| {
            ToWorker::WlanJoin {
                instance: STICK.into(),
                ssid: ssid.to_vec(),
                passphrase: Passphrase::new(passphrase.into()),
                channel,
            }
            .checked()
        };
        assert!(joining(b"x", "12345678", None).is_ok());
        assert!(joining(b"", "12345678", None).is_err());
        assert!(joining(&[b'a'; 33], "12345678", None).is_err());
        assert!(joining(b"x", "1234567", None).is_err());
        assert!(joining(b"x", &"a".repeat(64), None).is_err());
        assert!(joining(b"x", "1234567é", None).is_err());
        assert!(joining(b"x", "12345678", Some(14)).is_err());
        assert!(joining(b"x", "12345678", Some(52)).is_ok());
        let up = |address: [u8; 4], prefix: u8, gateway: [u8; 4]| {
            FromWorker::WlanUp { bssid: [2, 0, 0, 0, 0, 1], channel: 6, address, prefix, gateway }.checked()
        };
        assert!(up([192, 168, 49, 23], 24, [192, 168, 49, 1]).is_ok());
        assert!(up([8, 8, 8, 8], 24, [8, 8, 8, 1]).is_err(), "not private");
        assert!(up([192, 168, 49, 23], 24, [192, 168, 50, 1]).is_err(), "gateway elsewhere");
        assert!(up([192, 168, 49, 255], 24, [192, 168, 49, 1]).is_err(), "broadcast address");
        assert!(up([192, 168, 49, 23], 31, [192, 168, 49, 22]).is_err());
        assert!(FromWorker::WlanDown {
            reason: "a
b"
            .into()
        }
        .checked()
        .is_err());
    }

    #[tokio::test]
    async fn the_broker_s_start_is_checked() {
        let started = |instance: &str, channel: Option<u8>| {
            ToWorker::Start { instance: instance.into(), channel, port: None }.checked()
        };
        assert!(started(STICK, None).is_ok(), "where the Apple devices are");
        assert!(started(STICK, Some(44)).is_ok());
        assert!(started(&STICK.to_lowercase(), Some(149)).is_ok());
        assert!(started(STICK, Some(1)).is_err(), "not an AWDL channel");
        let long = format!("{STICK}{}", "0".repeat(MAX_INSTANCE));
        for wrong in [
            "",
            "USB\\",
            r"PCI\VEN_10EC&DEV_8852\1",
            r"USB\VID_0BDA&PID_B851\a b",
            r"USB\a,b",
            "USB\\x\n",
            "USé\\x",
            &long,
        ] {
            assert!(started(wrong, None).is_err(), "{wrong:?}");
        }
    }

    /// The ESP32 board comes with the port the broker handed over, and only it: a Realtek stick never carries one, and
    /// the worker is never left to open a board's port by name.
    #[tokio::test]
    async fn a_handed_port_goes_with_the_board_that_needs_it() {
        const BOARD: &str = r"USB\VID_303A&PID_1001\020000E53201";
        let start =
            |instance: &str, port: Option<u64>| ToWorker::Start { instance: instance.into(), channel: None, port };
        assert!(start(BOARD, Some(0x2a4)).checked().is_ok());
        assert!(start(BOARD, None).checked().is_err(), "the board without its port");
        assert!(start(STICK, Some(0x2a4)).checked().is_err(), "a port for a stick on our driver");
        for wrong in [0, 0x2a5, 1 << 32] {
            assert!(start(BOARD, Some(wrong)).checked().is_err(), "{wrong:#x}");
        }
        // Written and read back as the link carries it; a start without a port is written as before.
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_control(&mut a, &start(BOARD, Some(0x2a4))).await.unwrap();
        write_control(&mut a, &start(STICK, None)).await.unwrap();
        drop(a);
        assert_eq!(read_frame::<_, ToWorker>(&mut b).await.unwrap(), Some(Frame::Control(start(BOARD, Some(0x2a4)))));
        assert_eq!(read_frame::<_, ToWorker>(&mut b).await.unwrap(), Some(Frame::Control(start(STICK, None))));
        assert!(!serde_json::to_string(&start(STICK, None)).unwrap().contains("port"));
    }

    #[tokio::test]
    async fn weave_packets_go_through_on_their_link() {
        let (mut a, mut b) = tokio::io::duplex(16 * 1024);
        let largest = vec![0x5a; MAX_WEAVE_PACKET];
        write_weave(&mut a, 3, &[0x80, 1, 2]).await.unwrap();
        write_frame(&mut a, &Frame::<ToWorker>::Weave { link: 0x8001, packet: largest.clone() }).await.unwrap();
        drop(a);
        assert_eq!(
            read_frame::<_, FromWorker>(&mut b).await.unwrap(),
            Some(Frame::Weave { link: 3, packet: vec![0x80, 1, 2] })
        );
        assert_eq!(
            read_frame::<_, FromWorker>(&mut b).await.unwrap(),
            Some(Frame::Weave { link: 0x8001, packet: largest })
        );
        // Not written: no link, no bytes, too many bytes.
        let mut sink = Vec::new();
        assert!(write_weave(&mut sink, 0, &[1]).await.is_err());
        assert!(write_weave(&mut sink, 1, &[]).await.is_err());
        assert!(write_weave(&mut sink, 1, &vec![0; MAX_WEAVE_PACKET + 1]).await.is_err());
        assert!(sink.is_empty());
        // Not read: the same, and a frame too short to hold a link id.
        for bytes in [
            vec![3, 1, 0, 7],
            vec![3, 2, 0, 1, 0],
            vec![3, 3, 0, 0, 0, 9],
            [vec![3, 0x05, 0x02], vec![1; 0x205]].concat(),
        ] {
            assert!(read_frame::<_, FromWorker>(&mut &bytes[..]).await.is_err(), "{:?}", &bytes[..6.min(bytes.len())]);
        }
    }

    #[test]
    fn traffic_is_counted_by_what_it_carries() {
        let ip = |next: u8, src: u16, dst: u16| {
            let mut p = packet(60);
            p[6] = next;
            p[40..42].copy_from_slice(&src.to_be_bytes());
            p[42..44].copy_from_slice(&dst.to_be_bytes());
            p
        };
        let mut traffic = Traffic::default();
        traffic.count(&ip(17, 5353, 5353)); // an mDNS query or answer
        traffic.count(&ip(6, 50123, 8770)); // a sender to our receiver
        traffic.count(&ip(6, 8770, 50123)); // our receiver back
        traffic.count(&ip(58, 0, 0)); // ICMPv6
        traffic.count(&ip(6, 443, 50000)); // other TCP
        traffic.count(&packet(40)); // a header and nothing else
        let tcp = ip(6, 50123, 8770).len() as u64;
        assert_eq!(traffic, Traffic { packets: 6, mdns: 1, airdrop: 2, airdrop_bytes: 2 * tcp, ..Traffic::default() });
    }

    #[test]
    fn airdrop_connections_asked_and_accepted_are_counted() {
        let segment = |flags: u8| {
            let mut p = packet(60);
            p[6] = 6;
            p[40..42].copy_from_slice(&50123u16.to_be_bytes());
            p[42..44].copy_from_slice(&8770u16.to_be_bytes());
            p[40 + 13] = flags;
            p
        };
        let mut traffic = Traffic::default();
        traffic.count(&segment(0x02)); // SYN: a connection asked
        traffic.count(&segment(0x12)); // SYN+ACK: accepted
        traffic.count(&segment(0x10)); // ACK: neither
        traffic.count(&segment(0x18)); // PSH+ACK: data
        traffic.count(&segment(0x11)); // FIN+ACK
        traffic.count(&segment(0x06)); // SYN+RST: no ACK, still a SYN
        assert_eq!((traffic.airdrop, traffic.airdrop_syn, traffic.airdrop_syn_ack), (6, 2, 1));
        // Short of the flags byte, or another port: not counted as either.
        let mut short = segment(0x02);
        short.truncate(40 + 13);
        let mut other = segment(0x02);
        other[42..44].copy_from_slice(&443u16.to_be_bytes());
        let mut traffic = Traffic::default();
        traffic.count(&short);
        traffic.count(&other);
        assert_eq!((traffic.airdrop_syn, traffic.airdrop_syn_ack), (0, 0));
    }

    #[test]
    fn worker_log_lines_are_bounded_and_single() {
        let from = |line: &str| FromWorker::Log { line: line.into() }.checked().is_ok();
        assert!(from("owly_awdl: STATS tx 12 rx 40"));
        assert!(from(&"x".repeat(MAX_LOG_LINE)));
        assert!(!from(&"x".repeat(MAX_LOG_LINE + 1)));
        assert!(!from(""));
        assert!(!from("two\nlines"));
        assert!(!from("a\u{1b}[31mcolour"));
        for mark in ['\u{202E}', '\u{2066}', '\u{200F}', '\u{200B}', '\u{FEFF}', '\u{061C}'] {
            assert!(!from(&format!("name{mark}eman")), "{mark:?}");
        }
        assert!(from("µs and é are text"));
    }

    #[test]
    fn addresses_turn_around_between_the_air_and_windows() {
        let air = [0x23, 0x4e, 0x3d, 0x2c, 0x1b, 0x0a];
        assert_eq!(address_value(air), 0x0a1b_2c3d_4e23);
        assert_eq!(address_bytes(0x0a1b_2c3d_4e23), air);
        assert_eq!(crate::protocol::bluetooth_address_text(address_value(air)), "0A:1B:2C:3D:4E:23");
    }

    #[test]
    fn the_bluetooth_messages_are_checked() {
        let to = |m: ToWorker| m.checked().is_ok();
        let from = |m: FromWorker| m.checked().is_ok();
        let open = |name: &str, advertisement: Option<Vec<u8>>| ToWorker::BleOpen {
            instance: STICK.into(),
            name: name.into(),
            advertisement,
        };
        assert!(to(open("Frankini PC", Some(vec![1; MAX_ADVERTISEMENT]))));
        assert!(!to(open("", None)), "an empty name");
        assert!(!to(open("a\nb", None)), "a control character");
        assert!(!to(open(&"x".repeat(MAX_BLE_NAME + 1), None)));
        assert!(!to(open("PC", Some(vec![1; MAX_ADVERTISEMENT + 1]))));
        assert!(!to(ToWorker::BleOpen { instance: "C:\\x".into(), name: "PC".into(), advertisement: None }));
        let advertise = |slot: u8, uuid: u16, data: usize| ToWorker::BleAdvertise {
            slot,
            uuid,
            data: vec![0; data],
            extended: false,
            connectable: true,
        };
        assert!(to(advertise(0, 0xfef3, 27)));
        assert!(to(advertise(MAX_SLOTS - 1, 0xfe2c, MAX_SERVICE_DATA)));
        assert!(!to(advertise(MAX_SLOTS, 0xfef3, 1)));
        assert!(!to(advertise(0, 0x180f, 1)), "not Quick Share's UUID");
        assert!(!to(advertise(0, 0xfef3, MAX_SERVICE_DATA + 1)));
        // An address is not part of the message: one sent anyway is an unknown field.
        let with_address = br#"{"bleAdvertise":{"slot":0,"uuid":65267,"data":[],"extended":false,"connectable":true,"address":[1,2,3,4,5,6]}}"#;
        assert!(serde_json::from_slice::<ToWorker>(with_address).is_err());
        assert!(to(ToWorker::BleConnect { link: 1, address: [1; 6], random: true }));
        assert!(!to(ToWorker::BleConnect { link: 0, address: [1; 6], random: true }));
        assert!(
            !to(ToWorker::BleConnect { link: LAST_BROKER_LINK + 1, address: [1; 6], random: true }),
            "a worker's link id"
        );
        assert!(!to(ToWorker::BleCloseLink { link: 0 }));

        let sighting = |uuid: u16, data: usize| FromWorker::BleSighting {
            address: [1; 6],
            random: true,
            rssi: -60,
            connectable: true,
            extended: false,
            uuid,
            data: vec![0; data],
        };
        assert!(from(sighting(0xfef3, MAX_SERVICE_DATA)));
        assert!(!from(sighting(0xfef3, MAX_SERVICE_DATA + 1)));
        assert!(!from(sighting(0x004c, 3)));
        assert!(from(FromWorker::BleIncoming { link: LAST_BROKER_LINK + 1, slot: Some(0), max_packet: 509 }));
        assert!(!from(FromWorker::BleIncoming { link: 1, slot: None, max_packet: 509 }), "a broker's link id");
        assert!(!from(FromWorker::BleIncoming { link: 0x9000, slot: Some(MAX_SLOTS), max_packet: 509 }));
        assert!(!from(FromWorker::BleLink { link: 1, max_packet: 19 }));
        assert!(!from(FromWorker::BleLink { link: 1, max_packet: MAX_WEAVE_PACKET as u16 + 1 }));
        assert!(!from(FromWorker::BleLink { link: 0x8000, max_packet: 100 }), "a worker's link id");
        assert!(from(FromWorker::BleLinkClosed { link: 1, reason: "the phone left".into() }));
        assert!(!from(FromWorker::BleLinkClosed { link: 1, reason: "a\nb".into() }));
        assert!(!from(FromWorker::BleFailed { reason: "x".repeat(MAX_REASON + 1) }));
        assert!(!from(FromWorker::StillOn { reason: "a\nb".into() }));
        assert!(!from(FromWorker::BleUp { address: [1; 6], slots: MAX_SLOTS + 1, antenna: true }));
        assert!(!from(FromWorker::BleSent { link: 0, ok: true }));
        assert!(from(FromWorker::BleAnswer { error: None }));
        assert!(from(FromWorker::Dropped { to_air: 3, from_air: 0 }));
        assert!(!from(FromWorker::BleAnswer { error: Some("a\rb".into()) }));
    }

    #[tokio::test]
    async fn oversized_or_foreign_payloads_are_not_written() {
        let mut sink = Vec::new();
        assert!(write_packet(&mut sink, &packet(MAX_PACKET + 1)).await.is_err());
        assert!(write_packet(&mut sink, &[0x45; 60]).await.is_err());
        assert!(sink.is_empty());
    }

    #[tokio::test]
    async fn random_bytes_never_panic_the_reader() {
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..5000 {
            let len = (state % 64) as usize;
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push(state as u8);
            }
            let mut reader = &bytes[..];
            while let Ok(Some(_)) = read_frame::<_, FromWorker>(&mut reader).await {}
        }
    }
}
