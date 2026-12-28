// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The radio service's protocol: one UTF-8 JSON object per line over
//! the named pipe, the same message shapes as the core's protocol (`kind` request, response or event).
//!
//! The service is the privileged side, so every request is parsed strictly: the envelope and the parameters of each
//! method reject unknown fields, every value is checked against its allowed set before anything acts on it, and no
//! parameter is a path, a command or free text. The app and the service come from the same installer, so they always
//! speak the same version and strictness costs no compatibility.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::link::{BLE_UUIDS, MAX_ADVERTISEMENT, MAX_BLE_NAME, MAX_SERVICE_DATA, MAX_SLOTS, MAX_WEAVE_PACKET};

/// The protocol version announced in `hello`. Any change of shape bumps it.
pub const PROTOCOL_VERSION: u32 = 1;

/// The service's pipe.
pub const PIPE_NAME: &str = crate::flavor::PIPE_NAME;

/// The longest line either side accepts. No request needs more than a few hundred bytes; the adapter list and the
/// peer list are bounded well below this.
pub const MAX_LINE: usize = 64 * 1024;

/// Clients of one Windows session connected at once, at most: the app, the core's AirDrop link and its Bluetooth link of
/// the signed-in user, with room for a restart of each.
pub const MAX_SESSION_CLIENTS: usize = 6;
/// Clients connected at once, at most: one session that has all of its own leaves as many to another user's.
pub const MAX_CLIENTS: usize = 2 * MAX_SESSION_CLIENTS;

/// The largest request id: ids must survive a round trip through JavaScript numbers.
pub const MAX_ID: u64 = (1 << 53) - 1;

/// The AWDL channels the service runs on: the ones Apple devices use for AirDrop.
pub const AWDL_CHANNELS: &[u8] = &[6, 44, 149];

/// The channel AWDL starts on when a request names none, before it goes where the Apple devices are: 44 has the best range
/// for the stick under the ETSI limits.
pub const DEFAULT_AWDL_CHANNEL: u8 = 44;

/// AWDL peers reported at most; more are not listed.
pub const MAX_PEERS: usize = 64;

/// Weave links open at once on the stick's Bluetooth, at most.
pub const MAX_BLE_LINKS: usize = 8;

/// Bytes as the protocol carries them: standard base64 with padding.
pub fn encode_bytes(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The bytes of `text` (standard base64), when there are at most `max` of them.
pub fn decode_bytes(text: &str, max: usize) -> Option<Vec<u8>> {
    if text.len() > max.div_ceil(3) * 4 {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(text).ok().filter(|bytes| bytes.len() <= max)
}

/// A Bluetooth address as the protocol writes it, `AA:BB:CC:DD:EE:FF` (most significant byte first), as a number.
pub fn parse_bluetooth_address(text: &str) -> Option<u64> {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        return None;
    }
    let mut value = 0u64;
    for part in parts {
        value = value << 8 | u64::from(u8::from_str_radix(part, 16).ok()?);
    }
    (value != 0).then_some(value)
}

pub fn bluetooth_address_text(value: u64) -> String {
    let bytes = value.to_be_bytes();
    bytes[2..].iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// What the stick's Bluetooth medium is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BleState {
    Off,
    Starting,
    On,
    Failed,
}

/// The stick's Bluetooth as Quick Share's second BLE medium.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BleStatus {
    pub state: BleState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_id: Option<String>,
    /// The stick's public Bluetooth address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Advertising slots that run at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots: Option<u8>,
    /// Whether the stick's Bluetooth has the antenna: not while its Wi-Fi runs on 2.4 GHz.
    #[serde(default)]
    pub antenna: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Default for BleStatus {
    fn default() -> Self {
        BleStatus::off()
    }
}

impl BleStatus {
    pub fn off() -> Self {
        BleStatus { state: BleState::Off, adapter_id: None, address: None, slots: None, antenna: false, error: None }
    }
}

/// Stable error codes: clients branch on them, never on the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ErrorCode {
    InvalidRequest,
    UnknownMethod,
    /// No adapter has that id.
    UnknownAdapter,
    /// The adapter is not plugged in.
    Unplugged,
    /// The adapter (or, for AWDL, any adapter) is not in use by the service.
    NotTaken,
    /// Another change is being made; try again when it ends.
    Busy,
    /// The service cannot do this on this computer (no driver package, a fake backend, ...).
    Unavailable,
    /// The change was tried and failed for a reason none of the codes below names; the message says why.
    Failed,
    /// The driver package is not installed on this computer (installing the app again puts it back).
    DriverMissing,
    /// Windows did not put the stick on Fraŋkini Share's driver.
    TakeFailed,
    /// Windows did not give the stick back to its own drivers.
    ReleaseFailed,
    /// Windows has not finished listing the stick (it was just plugged in, or its driver just changed).
    StickNotReady,
    /// The ESP32 board does not answer as Fraŋkini's firmware, or Windows has no driver on its serial link yet.
    BoardNotReady,
    /// The AWDL worker could not be started, did not connect, was refused, or ended.
    WorkerFailed,
    /// The stick did not come up, or did not answer, in time.
    StickTimeout,
    /// The stick reported a failure (its firmware, its radio).
    StickFailed,
    /// A network interface of the service (awdl0, fsq0) or its firewall rules could not be made.
    InterfaceFailed,
    /// The phone did not take a packet sent over the stick's Bluetooth.
    PeerRefused,
    /// Too many requests in a short time.
    RateLimited,
    /// Only the app of the user at the console may change sticks or AWDL; others may look.
    Forbidden,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: ErrorCode,
    pub message: String,
}

impl RpcError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        RpcError { code, message: message.into() }
    }
}

/// A radio of a stick: a stick has one or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Part {
    /// AWDL for AirDrop, and joins of a phone's hotspot for Quick Share.
    Wifi,
    /// Quick Share's second Bluetooth LE medium.
    Bluetooth,
}

/// What a radio serves in Fraŋkini Share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Serves {
    pub quick_share: bool,
    pub airdrop: bool,
}

impl Serves {
    /// Both together: a stick with Wi-Fi and Bluetooth serves what either does.
    pub fn and(self, other: Serves) -> Serves {
        Serves { quick_share: self.quick_share || other.quick_share, airdrop: self.airdrop || other.airdrop }
    }
}

impl Part {
    /// What this radio of a stick serves: the Wi-Fi part runs AWDL for AirDrop and joins a phone's hotspot for
    /// Quick Share; the Bluetooth part is Quick Share's second Bluetooth LE medium.
    pub fn serves_on_stick(self) -> Serves {
        match self {
            Part::Wifi => Serves { quick_share: true, airdrop: true },
            Part::Bluetooth => Serves { quick_share: true, airdrop: false },
        }
    }

    /// What this radio of the computer itself (driven by Windows) serves: Quick Share, over the local network and
    /// Windows' Bluetooth. AirDrop needs AWDL, which only a stick the service drives runs.
    pub fn serves_on_computer(self) -> Serves {
        match self {
            Part::Wifi | Part::Bluetooth => Serves { quick_share: true, airdrop: false },
        }
    }
}

/// The models the service drives: the sticks tried with it, and any other stick of a tried chip (frankini-radio's
/// `SAME_CHIP`, one model per chip), which may not work fully yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Model {
    Tx10ub,
    Ma60xnb,
    /// TP-Link Archer T3U (v1): RTL8812BU, Wi-Fi only.
    T3u,
    /// Tenda U11: AIC8800D80, Wi-Fi and Bluetooth, once its firmware runs.
    U11,
    /// An ESP32 board with Fraŋkini's radio firmware, over its USB Serial/JTAG: Wi-Fi only, 20 MHz.
    Esp32,
    /// Another stick with an RTL8851BU, not tried yet: Wi-Fi and Bluetooth, laid out as the TX10UB.
    Rtl8851bu,
    /// Another stick with an RTL8812BU or RTL8822BU, not tried yet: Wi-Fi only, as the whole device, as the T3U.
    Rtl8822bu,
}

impl Model {
    /// The name shown, from the service's own table: never from strings the device reports.
    pub fn name(self) -> &'static str {
        match self {
            Model::Tx10ub => "TP-Link Archer TX10UB Nano",
            Model::Ma60xnb => "Mercusys MA60XNB",
            Model::T3u => "TP-Link Archer T3U",
            Model::U11 => "Tenda U11",
            Model::Esp32 => "ESP32 radio",
            Model::Rtl8851bu => "Realtek RTL8851BU",
            Model::Rtl8822bu => "Realtek RTL8812BU/RTL8822BU",
        }
    }

    /// The USB vendor and product ids of a tried stick's Wi-Fi mode; `None` for a same-chip model, which stands for
    /// many sticks (their ids are frankini-radio's `SAME_CHIP`).
    pub fn usb_id(self) -> Option<(u16, u16)> {
        match self {
            Model::Tx10ub => Some((0x3625, 0x010b)),
            Model::Ma60xnb => Some((0x2c4e, 0x0128)),
            Model::T3u => Some((0x2357, 0x012d)),
            Model::U11 => Some((0x2604, 0x001f)),
            Model::Esp32 => Some((0x303a, 0x1001)),
            Model::Rtl8851bu | Model::Rtl8822bu => None,
        }
    }

    /// Every tried model, in the order the service lists them.
    pub const ALL: [Model; 5] = [Model::Tx10ub, Model::Ma60xnb, Model::T3u, Model::U11, Model::Esp32];

    /// The same-chip models: sticks of a tried chip that were not tried themselves.
    pub const SAME_CHIP: [Model; 2] = [Model::Rtl8851bu, Model::Rtl8822bu];

    /// Whether the stick was tried with the service; a same-chip one may not work fully yet.
    pub fn tried(self) -> bool {
        !Model::SAME_CHIP.contains(&self)
    }

    /// The stick's radios, in the order they are shown.
    pub fn parts(self) -> &'static [Part] {
        match self {
            Model::Tx10ub | Model::Ma60xnb | Model::Rtl8851bu | Model::U11 => &[Part::Wifi, Part::Bluetooth],
            Model::T3u | Model::Esp32 | Model::Rtl8822bu => &[Part::Wifi],
        }
    }

    /// What the stick serves: what its radios serve together ([`Part::serves_on_stick`]).
    pub fn serves(self) -> Serves {
        self.parts().iter().fold(Serves::default(), |all, part| all.and(part.serves_on_stick()))
    }

    /// Whether the stick is driven through our driver package (WinUSB). The ESP32 board is not: its serial
    /// interface stays on Windows' own driver, and taking it means recognising the firmware on it.
    pub fn needs_driver_package(self) -> bool {
        !matches!(self, Model::Esp32)
    }

    /// Where AWDL goes among the sticks in use, the lower the sooner, by what each Wi-Fi part can do: the T3U's
    /// RTL8812BU (two spatial streams, 2.4 and 5 GHz, 802.11ac), then the TX10UB's and the MA60XNB's RTL8851BU (one
    /// stream, 2.4 and 5 GHz), then the U11's AIC8800D80 (two streams, 2.4 and 5 GHz, whose firmware
    /// does not say how often a frame was sent), then the ESP32 board (one stream, 2.4 GHz, AWDL through its own
    /// firmware), then the same-chip sticks, not tried yet, in the order of their chips.
    pub fn awdl_preference(self) -> u8 {
        match self {
            Model::T3u => 0,
            Model::Tx10ub | Model::Ma60xnb => 1,
            Model::U11 => 2,
            Model::Esp32 => 3,
            Model::Rtl8822bu => 4,
            Model::Rtl8851bu => 5,
        }
    }

    /// The stick has a Wi-Fi part.
    pub fn has_wifi(self) -> bool {
        self.parts().contains(&Part::Wifi)
    }

    /// The stick has a Bluetooth part.
    pub fn has_bluetooth(self) -> bool {
        self.parts().contains(&Part::Bluetooth)
    }

    /// The interface of the Wi-Fi part in a composite stick (`MI_02`; the ESP32 board's serial link, `MI_00`), or
    /// `None` when the Wi-Fi part is the whole device (a stick with one function).
    pub fn wifi_interface(self) -> Option<u8> {
        match self {
            Model::Tx10ub | Model::Ma60xnb | Model::Rtl8851bu | Model::U11 => Some(2),
            Model::Esp32 => Some(0),
            Model::T3u | Model::Rtl8822bu => None,
        }
    }

    /// The tried model of a USB device instance id (`USB\VID_xxxx&PID_xxxx...`), by its vendor and product ids; a
    /// same-chip stick's model needs frankini-radio's table (the service's `Hardware::model_of`).
    pub fn of_instance(instance: &str) -> Option<Model> {
        let upper = instance.to_ascii_uppercase();
        Model::ALL.into_iter().find(|m| {
            m.usb_id().is_some_and(|(vendor, product)| upper.contains(&format!("VID_{vendor:04X}&PID_{product:04X}")))
        })
    }
}

/// Who drives an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AdapterState {
    /// Taken: the service drives it.
    Ours,
    /// A Windows or vendor driver runs it.
    Windows,
    /// Plugged in and driven by nobody: Windows has no driver for it, or ours is bound but the stick was not taken.
    Free,
    /// Taken earlier and not plugged in now.
    Unplugged,
}

/// Something about an adapter that needs saying.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Problem {
    /// Still in its driver-CD mode; it switches to Wi-Fi by itself or when ejected.
    CdMode,
    /// The last take or release failed.
    DriverFailed,
    /// The stick did not come up (firmware, USB).
    RadioFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Adapter {
    pub id: String,
    pub name: String,
    pub model: Model,
    /// The stick's radios, from the model ([`Model::parts`]): what the stick can be used for.
    #[serde(default)]
    pub parts: Vec<Part>,
    pub state: AdapterState,
    /// Known once the stick has been driven (its efuse holds it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bluetooth_address: Option<String>,
    /// Who drives the stick's Bluetooth part (plugged sticks only): taken with the stick, or left to Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bluetooth: Option<AdapterState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<Problem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AwdlState {
    Off,
    Starting,
    On,
    Failed,
    /// Stopped while the stick's Wi-Fi is joined to a network for a transfer (one radio, one channel); it comes back
    /// by itself when the join ends, if a client still wants it.
    Paused,
}

/// AWDL and awdl0: what the AirDrop layer above needs to bind its sockets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AwdlStatus {
    pub state: AwdlState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u8>,
    /// awdl0's interface index, the scope of its link-local addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_index: Option<u32>,
    /// awdl0's IPv6 link-local address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Default for AwdlStatus {
    fn default() -> Self {
        AwdlStatus::off()
    }
}

impl AwdlStatus {
    pub fn off() -> Self {
        AwdlStatus {
            state: AwdlState::Off,
            adapter_id: None,
            channel: None,
            interface_index: None,
            address: None,
            error: None,
        }
    }
}

/// A device heard on AWDL. Its address is random and changes with every session of the device: it identifies
/// nothing beyond the session, and the service never logs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AwdlPeer {
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi: Option<i8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogLine {
    /// Unix milliseconds.
    pub at: u64,
    pub level: Level,
    pub message: String,
}

/// An adapter's id: `a-` and 16 lowercase hexadecimal digits. Opaque to clients.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AdapterId(String);

impl AdapterId {
    pub fn parse(text: &str) -> Option<AdapterId> {
        let digits = text.strip_prefix("a-")?;
        (digits.len() == 16 && digits.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .then(|| AdapterId(text.to_string()))
    }

    /// The id of a device instance: a stable hash of its instance id (FNV-1a, 64 bits), so that the app can remember
    /// a "not this one" across restarts without the service handing out Windows' instance ids.
    pub fn of_instance(instance: &str) -> AdapterId {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in instance.to_ascii_uppercase().bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        AdapterId(format!("a-{hash:016x}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where the stick's Wi-Fi join is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WlanState {
    Joining,
    Up,
    Down,
}

/// The `wlan.status` event, to the join's owner only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WlanStatus {
    pub state: WlanState,
    /// fsq0's interface index, our address on it and the gateway, once up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// Why it is down.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl WlanStatus {
    pub fn joining() -> WlanStatus {
        WlanStatus {
            state: WlanState::Joining,
            if_index: None,
            address: None,
            prefix: None,
            gateway: None,
            reason: None,
        }
    }

    pub fn down(reason: impl Into<String>) -> WlanStatus {
        WlanStatus { state: WlanState::Down, reason: Some(reason.into()), ..WlanStatus::joining() }
    }
}

/// The channel of a 2.4 or 5 GHz frequency in MHz (IEEE 802.11-2020, 15.4.4.3 and 19.3.15.4), when the stick may join
/// on it: 2412-2472 (channels 1-13) and 5180-5885 (36-177).
pub fn channel_of_frequency(mhz: u32) -> Option<u8> {
    let channel = match mhz {
        2412..=2472 if (mhz - 2407).is_multiple_of(5) => (mhz - 2407) / 5,
        5180..=5885 if (mhz - 5000).is_multiple_of(5) => (mhz - 5000) / 5,
        _ => return None,
    };
    let channel = u8::try_from(channel).ok()?;
    crate::link::is_wifi_channel(channel).then_some(channel)
}

/// What a request asks for, with its parameters checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    AdaptersList,
    AdaptersTake(AdapterId),
    AdaptersRelease(AdapterId),
    AwdlStatus,
    AwdlStart {
        channel: Option<u8>,
    },
    AwdlStop,
    AwdlPeers,
    LogRecent,
    /// Only with the fake backend: a stick plugged in.
    DebugPlug(Model),
    /// Only with the fake backend: a stick unplugged.
    DebugUnplug(AdapterId),
    /// Only with the fake backend: this many AWDL peers around.
    DebugPeers(u8),
    BleStatus,
    /// Opens the stick's Bluetooth for this client, with a GATT server named `name` and, when given, the value of its
    /// advertisement characteristic.
    BleOpen {
        name: String,
        advertisement: Option<Vec<u8>>,
    },
    BleClose,
    BleAdvertise(BleAdvertisement),
    BleStopAdvertising {
        slot: u8,
    },
    BleScan {
        on: bool,
    },
    /// Opens a Weave link to the GATT server at `address`; answered at once with the link's id, then `ble.link` or
    /// `ble.linkClosed`.
    BleConnect {
        address: u64,
        random: bool,
    },
    /// One Weave packet; answered once the peer took it.
    BleSend {
        link: u16,
        packet: Vec<u8>,
    },
    BleCloseLink {
        link: u16,
    },
    /// Joins the phone's hotspot with the stick's Wi-Fi (the core only): answered once asked, then `wlan.status`.
    WlanJoin(crate::hardware::WlanRequest),
    WlanStop,
    /// The hotspot the core hosts for a phone is up, the core having `address` on it (the core only): the core's TCP
    /// is let in on that hotspot's interface until `hotspot.close` or the core goes.
    HotspotOpen {
        address: std::net::Ipv4Addr,
    },
    HotspotClose,
}

/// One advertising slot of the stick's Bluetooth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleAdvertisement {
    pub slot: u8,
    pub uuid: u16,
    pub data: Vec<u8>,
    pub extended: bool,
    pub connectable: bool,
}

impl Call {
    /// Whether the call changes something (sticks or AWDL), as opposed to reading.
    pub fn changes(&self) -> bool {
        !matches!(self, Call::AdaptersList | Call::AwdlStatus | Call::AwdlPeers | Call::LogRecent | Call::BleStatus)
    }

    /// Only for the console's clients: what changes things, and what tells about people nearby (the AWDL peers'
    /// addresses) or what the service did (its log).
    pub fn console_only(&self) -> bool {
        self.changes() || matches!(self, Call::AwdlPeers | Call::LogRecent)
    }

    pub fn is_debug(&self) -> bool {
        matches!(self, Call::DebugPlug(_) | Call::DebugUnplug(_) | Call::DebugPeers(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub call: Call,
}

/// Why a line is not a request. `id` is there when the line carried a readable one, so that the error can be
/// answered; a line without one is only logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub id: Option<u64>,
    pub error: RpcError,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    kind: String,
    id: u64,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdParams {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AwdlStartParams {
    #[serde(default)]
    channel: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlugParams {
    #[serde(default)]
    model: Option<Model>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeersParams {
    count: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BleOpenParams {
    name: String,
    #[serde(default)]
    advertisement: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BleAdvertiseParams {
    slot: u8,
    uuid: u16,
    data: String,
    extended: bool,
    connectable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotParams {
    slot: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OnParams {
    on: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BleConnectParams {
    address: String,
    random: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BleSendParams {
    link: u16,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkParams {
    link: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HotspotParams {
    address: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WlanJoinParams {
    ssid: String,
    passphrase: crate::link::Passphrase,
    frequency: u32,
    gateway: String,
}

fn invalid(id: Option<u64>, message: impl Into<String>) -> Refused {
    Refused { id, error: RpcError::new(ErrorCode::InvalidRequest, message) }
}

/// Parses one line into a request. The line has already been bounded by the framing.
pub fn parse_request(line: &str) -> Result<Request, Refused> {
    let value: Value = serde_json::from_str(line).map_err(|_| invalid(None, "not JSON"))?;
    let readable_id = value.get("id").and_then(Value::as_u64).filter(|id| *id <= MAX_ID);
    let envelope: Envelope =
        serde_json::from_value(value).map_err(|e| invalid(readable_id, format!("not a request: {e}")))?;
    let id = envelope.id;
    if id > MAX_ID {
        return Err(invalid(None, "the id is too large"));
    }
    if envelope.kind != "request" {
        return Err(invalid(Some(id), "kind must be \"request\""));
    }
    let params = envelope.params;
    let none = |params: &Value| -> Result<(), Refused> {
        match params {
            Value::Null => Ok(()),
            Value::Object(map) if map.is_empty() => Ok(()),
            _ => Err(invalid(Some(id), "this method takes no parameters")),
        }
    };
    let typed = |params: Value| -> Result<_, Refused> {
        if !params.is_object() {
            return Err(invalid(Some(id), "params must be an object"));
        }
        Ok(params)
    };
    let adapter = |params: Value| -> Result<AdapterId, Refused> {
        let p: IdParams = serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
        AdapterId::parse(&p.id).ok_or_else(|| invalid(Some(id), "not an adapter id"))
    };
    let call = match envelope.method.as_str() {
        "adapters.list" => none(&params).map(|_| Call::AdaptersList)?,
        "adapters.take" => Call::AdaptersTake(adapter(params)?),
        "adapters.release" => Call::AdaptersRelease(adapter(params)?),
        "awdl.status" => none(&params).map(|_| Call::AwdlStatus)?,
        "awdl.stop" => none(&params).map(|_| Call::AwdlStop)?,
        "awdl.peers" => none(&params).map(|_| Call::AwdlPeers)?,
        "log.recent" => none(&params).map(|_| Call::LogRecent)?,
        "awdl.start" => {
            let params = if params.is_null() { json!({}) } else { params };
            let p: AwdlStartParams =
                serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            if p.channel.is_some_and(|channel| !AWDL_CHANNELS.contains(&channel)) {
                return Err(invalid(Some(id), "AWDL runs on channel 6, 44 or 149"));
            }
            Call::AwdlStart { channel: p.channel }
        }
        "debug.plug" => {
            let params = if params.is_null() { json!({}) } else { params };
            let p: PlugParams = serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            Call::DebugPlug(p.model.unwrap_or(Model::Tx10ub))
        }
        "debug.unplug" => Call::DebugUnplug(adapter(params)?),
        "debug.peers" => {
            let p: PeersParams =
                serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            if usize::from(p.count) > MAX_PEERS {
                return Err(invalid(Some(id), "too many peers"));
            }
            Call::DebugPeers(p.count)
        }
        "ble.status" => none(&params).map(|_| Call::BleStatus)?,
        "ble.close" => none(&params).map(|_| Call::BleClose)?,
        "ble.open" => {
            let p: BleOpenParams =
                serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            if p.name.trim().is_empty() || p.name.len() > MAX_BLE_NAME || p.name.chars().any(char::is_control) {
                return Err(invalid(Some(id), "not a name"));
            }
            let advertisement = match p.advertisement {
                Some(text) => Some(
                    decode_bytes(&text, MAX_ADVERTISEMENT).ok_or_else(|| invalid(Some(id), "not an advertisement"))?,
                ),
                None => None,
            };
            Call::BleOpen { name: p.name, advertisement }
        }
        "ble.advertise" => {
            let p: BleAdvertiseParams =
                serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            if p.slot >= MAX_SLOTS {
                return Err(invalid(Some(id), "not an advertising slot"));
            }
            if !BLE_UUIDS.contains(&p.uuid) {
                return Err(invalid(Some(id), "only Quick Share's UUIDs are advertised"));
            }
            // No address of the client's choosing: a slot advertises from the stick's own address (any process of the
            // console user can call this, and a chosen address would let it pose as another device).
            let data = decode_bytes(&p.data, MAX_SERVICE_DATA).ok_or_else(|| invalid(Some(id), "not service data"))?;
            Call::BleAdvertise(BleAdvertisement {
                slot: p.slot,
                uuid: p.uuid,
                data,
                extended: p.extended,
                connectable: p.connectable,
            })
        }
        "ble.stopAdvertising" => {
            let p: SlotParams = serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            if p.slot >= MAX_SLOTS {
                return Err(invalid(Some(id), "not an advertising slot"));
            }
            Call::BleStopAdvertising { slot: p.slot }
        }
        "ble.scan" => {
            let p: OnParams = serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            Call::BleScan { on: p.on }
        }
        "ble.connect" => {
            let p: BleConnectParams =
                serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            let address = parse_bluetooth_address(&p.address).ok_or_else(|| invalid(Some(id), "not an address"))?;
            Call::BleConnect { address, random: p.random }
        }
        "ble.send" => {
            let p: BleSendParams =
                serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            let packet = decode_bytes(&p.data, MAX_WEAVE_PACKET)
                .filter(|b| !b.is_empty())
                .ok_or_else(|| invalid(Some(id), "not a Weave packet"))?;
            if p.link == 0 {
                return Err(invalid(Some(id), "not a link"));
            }
            Call::BleSend { link: p.link, packet }
        }
        "wlan.stop" => none(&params).map(|_| Call::WlanStop)?,
        "hotspot.close" => none(&params).map(|_| Call::HotspotClose)?,
        "hotspot.open" => {
            let p: HotspotParams =
                serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            let address: std::net::Ipv4Addr =
                p.address.parse().map_err(|_| invalid(Some(id), "not an IPv4 address"))?;
            // The hotspot's own subnet is private; anything else is not one.
            if !address.is_private() {
                return Err(invalid(Some(id), "the address is not a private address"));
            }
            Call::HotspotOpen { address }
        }
        "wlan.join" => {
            let p: WlanJoinParams =
                serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            if !crate::link::is_ssid(p.ssid.as_bytes()) {
                return Err(invalid(Some(id), "not an SSID"));
            }
            if !p.passphrase.is_valid() {
                return Err(invalid(Some(id), "not a WPA2 passphrase"));
            }
            let channel = channel_of_frequency(p.frequency)
                .ok_or_else(|| invalid(Some(id), "not a frequency the stick joins on"))?;
            let gateway: std::net::Ipv4Addr =
                p.gateway.parse().map_err(|_| invalid(Some(id), "not an IPv4 address"))?;
            // A phone's hotspot hands out private addresses; anything else is not one.
            if !gateway.is_private() {
                return Err(invalid(Some(id), "the gateway is not a private address"));
            }
            Call::WlanJoin(crate::hardware::WlanRequest {
                ssid: p.ssid.into_bytes(),
                passphrase: p.passphrase,
                channel: Some(channel),
                gateway,
            })
        }
        "ble.closeLink" => {
            let p: LinkParams = serde_json::from_value(typed(params)?).map_err(|e| invalid(Some(id), e.to_string()))?;
            if p.link == 0 {
                return Err(invalid(Some(id), "not a link"));
            }
            Call::BleCloseLink { link: p.link }
        }
        _ => {
            return Err(Refused { id: Some(id), error: RpcError::new(ErrorCode::UnknownMethod, "unknown method") });
        }
    };
    Ok(Request { id, call })
}

/// A response line.
pub fn response(id: u64, result: Result<Value, RpcError>) -> String {
    match result {
        Ok(result) => json!({"kind": "response", "id": id, "ok": true, "result": result}),
        Err(error) => json!({"kind": "response", "id": id, "ok": false, "error": error}),
    }
    .to_string()
}

/// An event line.
pub fn event(name: &str, data: &Value) -> String {
    json!({"kind": "event", "event": name, "data": data}).to_string()
}

/// The first line the service writes.
pub fn hello(backend: &str) -> String {
    event(
        "hello",
        &json!({"protocol": PROTOCOL_VERSION, "serviceVersion": env!("CARGO_PKG_VERSION"), "backend": backend}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Call, Refused> {
        parse_request(line).map(|r| r.call)
    }

    #[test]
    fn the_pipes_are_local_named_pipes() {
        // `\\.\pipe\<name>`: with one backslash fewer, every client would fail to connect.
        for name in [PIPE_NAME, crate::link::WORKER_PIPE] {
            let rest = name.strip_prefix(r"\\.\pipe\").unwrap_or_else(|| panic!("{name}"));
            assert!(rest.starts_with("frankini-share-radio") && !rest.contains('\\'), "{name}");
        }
        assert_eq!(crate::link::WORKER_PIPE, format!("{PIPE_NAME}-worker"));
    }

    #[test]
    fn every_method_parses_with_its_parameters() {
        let id = "a-0123456789abcdef";
        assert_eq!(parse(r#"{"kind":"request","id":1,"method":"adapters.list"}"#), Ok(Call::AdaptersList));
        assert_eq!(parse(r#"{"kind":"request","id":1,"method":"adapters.list","params":{}}"#), Ok(Call::AdaptersList));
        assert_eq!(
            parse(&format!(r#"{{"kind":"request","id":2,"method":"adapters.take","params":{{"id":"{id}"}}}}"#)),
            Ok(Call::AdaptersTake(AdapterId::parse(id).unwrap()))
        );
        assert_eq!(
            parse(&format!(r#"{{"kind":"request","id":2,"method":"adapters.release","params":{{"id":"{id}"}}}}"#)),
            Ok(Call::AdaptersRelease(AdapterId::parse(id).unwrap()))
        );
        assert_eq!(parse(r#"{"kind":"request","id":3,"method":"awdl.start"}"#), Ok(Call::AwdlStart { channel: None }));
        assert_eq!(
            parse(r#"{"kind":"request","id":3,"method":"awdl.start","params":{"channel":149}}"#),
            Ok(Call::AwdlStart { channel: Some(149) })
        );
        assert_eq!(parse(r#"{"kind":"request","id":4,"method":"awdl.stop"}"#), Ok(Call::AwdlStop));
        assert_eq!(parse(r#"{"kind":"request","id":4,"method":"awdl.status"}"#), Ok(Call::AwdlStatus));
        assert_eq!(parse(r#"{"kind":"request","id":4,"method":"awdl.peers"}"#), Ok(Call::AwdlPeers));
        assert_eq!(parse(r#"{"kind":"request","id":4,"method":"log.recent"}"#), Ok(Call::LogRecent));
        assert_eq!(
            parse(r#"{"kind":"request","id":5,"method":"debug.plug","params":{"model":"ma60xnb"}}"#),
            Ok(Call::DebugPlug(Model::Ma60xnb))
        );
        assert_eq!(
            parse(r#"{"kind":"request","id":5,"method":"debug.peers","params":{"count":3}}"#),
            Ok(Call::DebugPeers(3))
        );
    }

    #[test]
    fn anything_outside_the_schema_is_refused() {
        let refused = |line: &str| parse(line).unwrap_err();
        // Unknown fields, in the envelope and in the parameters.
        assert_eq!(refused(r#"{"kind":"request","id":1,"method":"adapters.list","extra":1}"#).id, Some(1));
        assert_eq!(
            refused(r#"{"kind":"request","id":1,"method":"adapters.take","params":{"id":"a-0123456789abcdef","path":"C:\\x"}}"#).error.code,
            ErrorCode::InvalidRequest
        );
        // Parameters on a method that takes none.
        assert_eq!(
            refused(r#"{"kind":"request","id":1,"method":"awdl.stop","params":{"x":1}}"#).error.code,
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            refused(r#"{"kind":"request","id":1,"method":"awdl.stop","params":[1]}"#).error.code,
            ErrorCode::InvalidRequest
        );
        // Ids of adapters that are not ours in form.
        for bad in ["a-0123", "a-0123456789ABCDEF", "b-0123456789abcdef", "a-0123456789abcdeg", "..\\..\\x", ""] {
            let line =
                format!(r#"{{"kind":"request","id":1,"method":"adapters.take","params":{{"id":{}}}}}"#, json!(bad));
            assert_eq!(refused(&line).error.code, ErrorCode::InvalidRequest, "{bad}");
        }
        // Channels outside AWDL's.
        assert_eq!(refused(r#"{"kind":"request","id":1,"method":"awdl.start","params":{"channel":1}}"#).id, Some(1));
        assert!(parse(r#"{"kind":"request","id":1,"method":"awdl.start","params":{"channel":300}}"#).is_err());
        // Too many fake peers.
        assert!(parse(r#"{"kind":"request","id":1,"method":"debug.peers","params":{"count":200}}"#).is_err());
        // The wrong kind, a missing or oversized id, not JSON.
        assert_eq!(refused(r#"{"kind":"event","id":7,"method":"adapters.list"}"#).id, Some(7));
        assert_eq!(refused(r#"{"kind":"request","method":"adapters.list"}"#).id, None);
        assert_eq!(refused(r#"{"kind":"request","id":9007199254740992,"method":"adapters.list"}"#).id, None);
        assert_eq!(refused(r#"{"kind":"request","id":-1,"method":"adapters.list"}"#).id, None);
        assert_eq!(refused("not json").id, None);
        assert_eq!(refused("[]").id, None);
    }

    #[test]
    fn the_bluetooth_methods_parse_with_their_checks() {
        let request = |method: &str, params: Value| {
            json!({"kind": "request", "id": 8, "method": method, "params": params}).to_string()
        };
        let packet = encode_bytes(&[0x80, 0, 1, 1, 0xfd]);
        assert_eq!(
            parse(&request("ble.open", json!({"name": "Frankini PC", "advertisement": encode_bytes(&[1, 2])}))),
            Ok(Call::BleOpen { name: "Frankini PC".into(), advertisement: Some(vec![1, 2]) })
        );
        assert_eq!(
            parse(&request(
                "ble.advertise",
                json!({"slot": 1, "uuid": 0xfe2c, "data": encode_bytes(&[9; 14]), "extended": false, "connectable": false})
            )),
            Ok(Call::BleAdvertise(BleAdvertisement {
                slot: 1,
                uuid: 0xfe2c,
                data: vec![9; 14],
                extended: false,
                connectable: false
            }))
        );
        assert_eq!(
            parse(&request("ble.connect", json!({"address": "4A:2C:16:8E:D0:35", "random": true}))),
            Ok(Call::BleConnect { address: 0x4a2c_168e_d035, random: true })
        );
        assert_eq!(
            parse(&request("ble.send", json!({"link": 3, "data": packet}))),
            Ok(Call::BleSend { link: 3, packet: vec![0x80, 0, 1, 1, 0xfd] })
        );
        assert_eq!(parse(&request("ble.scan", json!({"on": true}))), Ok(Call::BleScan { on: true }));
        assert_eq!(parse(&request("ble.closeLink", json!({"link": 3}))), Ok(Call::BleCloseLink { link: 3 }));
        assert_eq!(
            parse(&request("ble.stopAdvertising", json!({"slot": 0}))),
            Ok(Call::BleStopAdvertising { slot: 0 })
        );
        assert_eq!(parse(r#"{"kind":"request","id":1,"method":"ble.status"}"#), Ok(Call::BleStatus));
        assert_eq!(parse(r#"{"kind":"request","id":1,"method":"ble.close"}"#), Ok(Call::BleClose));
        assert!(!Call::BleStatus.changes() && Call::BleClose.changes());

        for (method, params) in [
            ("ble.open", json!({"name": ""})),
            ("ble.open", json!({"name": "a\u{7}b"})),
            ("ble.open", json!({"name": "x".repeat(MAX_BLE_NAME + 1)})),
            ("ble.open", json!({"name": "PC", "advertisement": encode_bytes(&vec![0; MAX_ADVERTISEMENT + 1])})),
            ("ble.open", json!({"name": "PC", "path": "C:\\x"})),
            (
                "ble.advertise",
                json!({"slot": MAX_SLOTS, "uuid": 0xfef3, "data": "", "extended": false, "connectable": true}),
            ),
            ("ble.advertise", json!({"slot": 0, "uuid": 0x180d, "data": "", "extended": false, "connectable": true})),
            (
                "ble.advertise",
                json!({"slot": 0, "uuid": 0xfef3, "data": encode_bytes(&vec![0; MAX_SERVICE_DATA + 1]), "extended": true, "connectable": true}),
            ),
            (
                "ble.advertise",
                json!({"slot": 0, "uuid": 0xfef3, "data": "", "extended": false, "connectable": true, "address": "0A:1B:2C:3D:4E:23"}),
            ),
            ("ble.connect", json!({"address": "4A:2C:16:8E:D0", "random": true})),
            ("ble.connect", json!({"address": "4A:2C:16:8E:D0:35"})),
            ("ble.send", json!({"link": 3, "data": ""})),
            ("ble.send", json!({"link": 0, "data": packet})),
            ("ble.send", json!({"link": 3, "data": encode_bytes(&vec![0; MAX_WEAVE_PACKET + 1])})),
            ("ble.send", json!({"link": 3, "data": "not base64!"})),
            ("ble.send", json!({"link": 70000, "data": packet})),
            ("ble.closeLink", json!({"link": 0})),
            ("ble.scan", json!({"on": 1})),
        ] {
            assert!(parse(&request(method, params.clone())).is_err(), "{method} {params}");
        }
    }

    #[test]
    fn bytes_and_addresses_have_one_form() {
        assert_eq!(decode_bytes(&encode_bytes(&[1, 2, 3]), 3), Some(vec![1, 2, 3]));
        assert_eq!(decode_bytes(&encode_bytes(&[1, 2, 3, 4]), 3), None);
        assert_eq!(decode_bytes("AQID", 3), Some(vec![1, 2, 3]));
        assert_eq!(decode_bytes("AQ", 3), None, "padding is required");
        assert_eq!(bluetooth_address_text(0x4a2c_168e_d035), "4A:2C:16:8E:D0:35");
        assert_eq!(parse_bluetooth_address("4a:2c:16:8e:d0:35"), Some(0x4a2c_168e_d035));
        assert_eq!(parse_bluetooth_address("4A:2C:16:8E:D0:3"), None);
        assert_eq!(parse_bluetooth_address("4A-2C-16-8E-D0-35"), None);
    }

    #[test]
    fn an_unknown_method_is_answered_as_such() {
        let refused = parse_request(r#"{"kind":"request","id":4,"method":"adapters.format"}"#).unwrap_err();
        assert_eq!(refused, Refused { id: Some(4), error: RpcError::new(ErrorCode::UnknownMethod, "unknown method") });
    }

    #[test]
    fn adapter_ids_are_stable_and_well_formed() {
        let a = AdapterId::of_instance(r"USB\VID_3625&PID_010B\00E04C000001");
        assert_eq!(a, AdapterId::of_instance(r"usb\vid_3625&pid_010b\00e04c000001"));
        assert_ne!(a, AdapterId::of_instance(r"USB\VID_3625&PID_010B\6&1234&0&2"));
        assert_eq!(AdapterId::parse(a.as_str()), Some(a));
    }

    #[test]
    fn messages_have_the_documented_shapes() {
        let ok: Value = serde_json::from_str(&response(3, Ok(json!({"a": 1})))).unwrap();
        assert_eq!(ok, json!({"kind": "response", "id": 3, "ok": true, "result": {"a": 1}}));
        let err: Value = serde_json::from_str(&response(4, Err(RpcError::new(ErrorCode::Busy, "wait")))).unwrap();
        assert_eq!(
            err,
            json!({"kind": "response", "id": 4, "ok": false, "error": {"code": "busy", "message": "wait"}})
        );
        let hello: Value = serde_json::from_str(&hello("fake")).unwrap();
        assert_eq!(hello["event"], "hello");
        assert_eq!(hello["data"]["protocol"], PROTOCOL_VERSION);
        let adapter = Adapter {
            id: "a-0123456789abcdef".into(),
            name: Model::Tx10ub.name().into(),
            model: Model::Tx10ub,
            parts: Model::Tx10ub.parts().to_vec(),
            state: AdapterState::Free,
            wifi_mac: None,
            bluetooth_address: None,
            bluetooth: None,
            problem: Some(Problem::CdMode),
        };
        assert_eq!(
            serde_json::to_value(&adapter).unwrap(),
            json!({"id": "a-0123456789abcdef", "name": "TP-Link Archer TX10UB Nano", "model": "tx10ub", "parts": ["wifi", "bluetooth"], "state": "free", "problem": "cdMode"})
        );
    }

    /// Every model names its radios, and what the rest of the service reads of them agrees: a stick is shown with
    /// whichever parts it has, Wi-Fi only, Bluetooth only or both.
    #[test]
    fn each_model_names_its_parts() {
        for model in Model::ALL.into_iter().chain(Model::SAME_CHIP) {
            let parts = model.parts();
            assert!(!parts.is_empty(), "{model:?} has no radio");
            assert_eq!(model.has_wifi(), parts.contains(&Part::Wifi));
            assert_eq!(model.has_bluetooth(), parts.contains(&Part::Bluetooth));
            if model.wifi_interface().is_some() {
                assert!(model.has_wifi(), "{model:?}: a Wi-Fi interface without a Wi-Fi part");
            }
        }
        assert_eq!(Model::Tx10ub.parts(), [Part::Wifi, Part::Bluetooth]);
        assert_eq!(Model::Ma60xnb.parts(), [Part::Wifi, Part::Bluetooth]);
        assert_eq!(Model::T3u.parts(), [Part::Wifi]);
        assert_eq!(Model::Esp32.parts(), [Part::Wifi]);
        assert_eq!(Model::of_instance(r"USB\VID_303A&PID_1001\020000E53201"), Some(Model::Esp32));
        let packaged: Vec<Model> = Model::ALL.into_iter().filter(|m| m.needs_driver_package()).collect();
        assert_eq!(packaged, [Model::Tx10ub, Model::Ma60xnb, Model::T3u, Model::U11]);
        assert_eq!(serde_json::to_value(Model::U11).unwrap(), json!("u11"));
        assert_eq!(serde_json::to_value(Model::Esp32).unwrap(), json!("esp32"));
        assert_eq!(serde_json::to_value(Model::Rtl8851bu).unwrap(), json!("rtl8851bu"));
        assert_eq!(serde_json::to_value(Model::Rtl8822bu).unwrap(), json!("rtl8822bu"));
        assert!(Model::ALL.iter().all(|m| m.tried() && m.usb_id().is_some()));
        assert!(Model::SAME_CHIP.iter().all(|m| !m.tried() && m.usb_id().is_none() && m.needs_driver_package()));
        // A same-chip stick is laid out as the tried stick of its chip.
        assert_eq!(Model::Rtl8851bu.parts(), Model::Tx10ub.parts());
        assert_eq!(Model::Rtl8851bu.wifi_interface(), Model::Tx10ub.wifi_interface());
        assert_eq!(Model::Rtl8822bu.parts(), Model::T3u.parts());
        assert_eq!(Model::Rtl8822bu.wifi_interface(), Model::T3u.wifi_interface());
    }

    /// What a radio serves: a stick's Wi-Fi AirDrop and Quick Share, its Bluetooth Quick Share; the computer's own
    /// radios Quick Share only.
    #[test]
    fn what_each_radio_serves() {
        let both = Serves { quick_share: true, airdrop: true };
        let quick_share = Serves { quick_share: true, airdrop: false };
        assert_eq!(Part::Wifi.serves_on_stick(), both);
        assert_eq!(Part::Bluetooth.serves_on_stick(), quick_share);
        assert_eq!(Part::Wifi.serves_on_computer(), quick_share);
        assert_eq!(Part::Bluetooth.serves_on_computer(), quick_share);
        assert_eq!(Model::Tx10ub.serves(), both);
        assert_eq!(Model::T3u.serves(), both);
    }

    /// The parts are written as the protocol documents them for each combination, and read back; an adapter of a
    /// service that did not send them reads with none.
    #[test]
    fn parts_have_the_documented_shape() {
        for (parts, written) in [
            (vec![Part::Wifi], json!(["wifi"])),
            (vec![Part::Bluetooth], json!(["bluetooth"])),
            (vec![Part::Wifi, Part::Bluetooth], json!(["wifi", "bluetooth"])),
        ] {
            let adapter = Adapter {
                id: "a-0123456789abcdef".into(),
                name: Model::T3u.name().into(),
                model: Model::T3u,
                parts: parts.clone(),
                state: AdapterState::Free,
                wifi_mac: None,
                bluetooth_address: None,
                bluetooth: None,
                problem: None,
            };
            let value = serde_json::to_value(&adapter).unwrap();
            assert_eq!(value["parts"], written);
            assert_eq!(serde_json::from_value::<Adapter>(value).unwrap().parts, parts);
        }
        let old = json!({"id": "a-0123456789abcdef", "name": "x", "model": "t3u", "state": "free"});
        assert_eq!(serde_json::from_value::<Adapter>(old).unwrap().parts, Vec::<Part>::new());
    }

    #[test]
    fn hotspot_requests_name_a_private_address_only() {
        assert_eq!(
            parse(r#"{"kind":"request","id":1,"method":"hotspot.open","params":{"address":"192.168.137.1"}}"#),
            Ok(Call::HotspotOpen { address: std::net::Ipv4Addr::new(192, 168, 137, 1) })
        );
        for address in ["8.8.8.8", "fe80::1", "192.168.137", ""] {
            let line =
                format!(r#"{{"kind":"request","id":1,"method":"hotspot.open","params":{{"address":"{address}"}}}}"#);
            assert!(parse(&line).is_err(), "{address}");
        }
        assert!(parse(r#"{"kind":"request","id":1,"method":"hotspot.open","params":{"address":"10.0.0.1","x":1}}"#)
            .is_err());
        assert_eq!(parse(r#"{"kind":"request","id":2,"method":"hotspot.close"}"#), Ok(Call::HotspotClose));
        assert!(Call::HotspotOpen { address: std::net::Ipv4Addr::new(10, 0, 0, 1) }.changes());
    }
}
