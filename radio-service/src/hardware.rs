// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What the service asks of the machine: which sticks are plugged in and how Windows binds them, binding one device
//! instance to our driver package or giving it back, AWDL with awdl0 on a taken stick, and the stick's Bluetooth as
//! Quick Share's BLE medium. [`crate::radio::Radio`] keeps the rules (what may be taken, when AWDL and Bluetooth may
//! run, whose Bluetooth it is); a [`Hardware`] only does what it is told.
//!
//! Two implementations: `fake::FakeHardware` (no stick, for developing and testing the app) and the system
//! one, built on the `frankini-radio` crate, SetupAPI and Wintun.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::protocol::{
    bluetooth_address_text, parse_bluetooth_address, AwdlPeer, BleAdvertisement, ErrorCode, Level, Model, RpcError,
};

/// Where the machine tells, on its own threads, what it did by itself (a stick switched out of its driver-CD mode):
/// the service's log.
pub type Notices = Arc<dyn Fn(Level, String) + Send + Sync>;

/// The Wi-Fi addresses a machine read from its sticks, by instance, each for as long as its stick stays plugged in:
/// sticks that keep the chip maker's default serial number share one name in Windows, so the next stick under a name may
/// be another one.
#[derive(Debug, Default)]
pub struct KnownMacs(HashMap<String, [u8; 6]>);

impl KnownMacs {
    pub fn learn(&mut self, instance: &str, mac: [u8; 6]) {
        self.0.insert(instance.to_string(), mac);
    }

    pub fn of(&self, instance: &str) -> Option<[u8; 6]> {
        self.0.get(instance).copied()
    }

    /// Forgets the sticks a scan did not find: `present` are the instances it found.
    pub fn keep<'a>(&mut self, present: impl IntoIterator<Item = &'a str>) {
        let present: HashSet<&str> = present.into_iter().collect();
        self.0.retain(|instance, _| present.contains(instance.as_str()));
    }
}

/// How Windows binds one part of a stick (its Wi-Fi interface, or its Bluetooth function).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// Our driver package (WinUSB); for a board that needs none (the ESP32 radio), Windows' serial driver, which
    /// the service drives it through.
    Ours,
    /// A Windows or vendor driver.
    Other,
    /// No driver.
    None,
}

/// A stick plugged in now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Windows' device instance id of the stick (the composite parent).
    pub instance: String,
    pub model: Model,
    /// The Wi-Fi part's binding.
    pub binding: Binding,
    /// The Bluetooth part's binding (`MI_00`).
    pub bluetooth: Binding,
    /// From the efuse, once the stick has been driven.
    pub wifi_mac: Option<[u8; 6]>,
    /// The Bluetooth address Windows' Bluetooth stack has for the stick's Bluetooth part, while that part is on
    /// Windows' driver and Windows runs it.
    pub bluetooth_address: Option<u64>,
    /// Still in its driver-CD mode.
    pub cd_mode: bool,
}

/// awdl0 as it came up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwdlLink {
    pub interface_index: u32,
    pub address: Ipv6Addr,
}

/// awdl0's traffic since AWDL started: to the air (from Windows to the worker) and from it, and packets dropped on the
/// way (a full queue, no buffer in Wintun).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AwdlCounters {
    pub to_air: crate::link::Traffic,
    pub from_air: crate::link::Traffic,
    /// Dropped by the broker (Wintun had no buffer, or the worker's link was gone).
    pub dropped: u64,
    /// Dropped by the worker, its queues being full: on the way to the air, and from it.
    pub worker_dropped_to_air: u64,
    pub worker_dropped_from_air: u64,
}

/// A failure of the machine, with the code the client gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HwError {
    pub code: ErrorCode,
    pub message: String,
}

impl HwError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        HwError { code, message: message.into() }
    }

    /// The same failure under `code`, when it is the generic one: what the caller was doing names it.
    pub fn named(self, code: ErrorCode) -> Self {
        match self.code {
            ErrorCode::Failed => HwError { code, ..self },
            _ => self,
        }
    }
}

impl From<HwError> for RpcError {
    fn from(e: HwError) -> Self {
        RpcError::new(e.code, e.message)
    }
}

/// A Quick Share advertisement heard by the stick's Bluetooth: who, how, and the service data under `uuid`. Bytes
/// from the air: the service hands them to the client that owns the medium and never logs them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleSighting {
    /// Most significant byte first, as Windows writes Bluetooth addresses.
    pub address: u64,
    pub random: bool,
    pub rssi: i8,
    pub connectable: bool,
    pub extended: bool,
    pub uuid: u16,
    pub data: Vec<u8>,
}

/// What the stick's Bluetooth tells while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BleReport {
    /// Whether it has the antenna (not while the stick's Wi-Fi is on 2.4 GHz).
    Antenna(bool),
    Sighting(BleSighting),
    /// A phone opened a Weave link to us.
    Incoming {
        link: u16,
        slot: Option<u8>,
        max_packet: u16,
    },
    /// A link asked for with [`BleCommand::Connect`] is open.
    Link {
        link: u16,
        max_packet: u16,
    },
    LinkClosed {
        link: u16,
        reason: String,
    },
    /// A Weave packet from the peer of `link`.
    Packet {
        link: u16,
        packet: Vec<u8>,
    },
    /// The medium stopped by itself.
    Failed(String),
}

/// Where the machine sends what the stick's Bluetooth tells.
pub type BleSink = Arc<dyn Fn(BleReport) + Send + Sync>;

/// A join of the stick's Wi-Fi: the network, its passphrase (never printed), the channel
/// when known, and the gateway the phone announced, which the lease must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WlanRequest {
    pub ssid: Vec<u8>,
    pub passphrase: crate::link::Passphrase,
    pub channel: Option<u8>,
    pub gateway: std::net::Ipv4Addr,
}

/// The stick's Wi-Fi joined: fsq0's interface index, our leased address and its prefix, the gateway, the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WlanLink {
    pub interface_index: u32,
    pub address: std::net::Ipv4Addr,
    pub prefix: u8,
    pub gateway: std::net::Ipv4Addr,
    pub channel: u8,
}

/// What a join reports after it was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WlanReport {
    Up(WlanLink),
    /// It cannot be (or is no longer) used: why, with nothing of the peer's.
    Down(String),
}

pub type WlanSink = Arc<dyn Fn(WlanReport) + Send + Sync>;

/// The stick's Bluetooth as it came up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleUp {
    pub address: u64,
    pub slots: u8,
    pub antenna: bool,
}

/// What the medium is asked to do, once it is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BleCommand {
    Advertise(BleAdvertisement),
    StopAdvertising(u8),
    Scan(bool),
    /// Opens Weave link `link` to the GATT server at `address`; [`BleReport::Link`] or [`BleReport::LinkClosed`]
    /// follows.
    Connect {
        link: u16,
        address: u64,
        random: bool,
    },
    CloseLink(u16),
}

fn no_bluetooth() -> HwError {
    HwError::new(ErrorCode::Unavailable, "this machine has no stick Bluetooth")
}

/// The controls of the fake backend, reached through the `debug.*` methods.
pub trait DebugControls: Send + Sync {
    fn plug(&self, model: Model) -> String;
    fn unplug(&self, instance: &str) -> bool;
    fn set_peers(&self, count: u8);
}

/// The machine. Every method may block (SetupAPI and the stick's bring-up take seconds): the service calls them off
/// its async threads.
pub trait Hardware: Send + Sync + 'static {
    /// `fake` or `system`, told to clients in `hello`.
    fn kind(&self) -> &'static str;
    /// The supported sticks plugged in now.
    fn scan(&self) -> Result<Vec<Seen>, HwError>;
    /// The model of the stick with this instance id, plugged in or not, from its USB id: a tried model by the
    /// protocol's own ids, a same-chip one by the driver's table where the machine has it.
    fn model_of(&self, instance: &str) -> Option<Model> {
        Model::of_instance(instance)
    }
    /// Binds the stick's Wi-Fi interface to our driver package (this device instance only).
    fn bind(&self, instance: &str) -> Result<(), HwError>;
    /// Gives the stick's Wi-Fi interface back: the best other driver Windows has, or none.
    fn unbind(&self, instance: &str) -> Result<(), HwError>;
    /// Reads the Wi-Fi MAC address of a stick taken here, without bringing it up. `Busy` when the stick (or the
    /// worker) is in use: the read is tried again later.
    fn read_mac(&self, instance: &str) -> Result<[u8; 6], HwError> {
        let _ = instance;
        Err(HwError::new(ErrorCode::Unavailable, "this machine cannot read a stick's address"))
    }
    /// Brings the stick up, AWDL and awdl0 with it: on `channel`, or without one from
    /// [`crate::protocol::DEFAULT_AWDL_CHANNEL`] to where the Apple devices are.
    fn awdl_start(&self, instance: &str, channel: Option<u8>) -> Result<AwdlLink, HwError>;
    /// The channel AWDL moved to since it started, if it did.
    fn awdl_channel(&self) -> Option<u8> {
        None
    }
    /// Stops AWDL, removes awdl0 and powers the stick off. Stopping what is not running is fine.
    fn awdl_stop(&self) -> Result<(), HwError>;
    /// The valid AWDL peers now.
    fn awdl_peers(&self) -> Vec<AwdlPeer>;
    /// Whether AWDL, once started, still runs; an error says why it stopped by itself.
    fn awdl_check(&self) -> Result<(), HwError> {
        Ok(())
    }
    /// awdl0's traffic since AWDL started, while it runs.
    fn awdl_counters(&self) -> Option<AwdlCounters> {
        None
    }
    /// Opens the Bluetooth of the taken stick `instance` with a GATT server named `name` (and, when given, the
    /// advertisement characteristic's value); what it tells from then on goes to `sink`, until [`Hardware::ble_close`].
    fn ble_open(
        &self,
        _instance: &str,
        _name: &str,
        _advertisement: Option<&[u8]>,
        _sink: BleSink,
    ) -> Result<BleUp, HwError> {
        Err(no_bluetooth())
    }
    fn ble_command(&self, _command: BleCommand) -> Result<(), HwError> {
        Err(no_bluetooth())
    }
    /// Puts one Weave packet on `link` and returns once the peer took it.
    fn ble_send(&self, _link: u16, _packet: &[u8]) -> Result<(), HwError> {
        Err(no_bluetooth())
    }
    /// Closes the stick's Bluetooth and every link on it. Closing what is not open is fine.
    fn ble_close(&self) -> Result<(), HwError> {
        Ok(())
    }
    /// The fake backend's controls; `None` for the system one.
    fn debug(&self) -> Option<&dyn DebugControls> {
        None
    }
    /// The service is stopping: a call that waits for a stick to come up fails now, and none is brought up any more.
    /// What runs is still stopped by its own call. Does not wait.
    fn interrupt(&self) {}
    /// Where to tell what the machine does by itself, from now on.
    fn set_notices(&self, _notices: Notices) {}
    /// Joins a network with the stick `instance`'s Wi-Fi (AWDL, if it runs there, stops first); what follows goes to
    /// `sink`: up with fsq0, or down.
    fn wlan_join(&self, _instance: &str, _request: WlanRequest, _sink: WlanSink) -> Result<(), HwError> {
        Err(HwError::new(ErrorCode::Unavailable, "this machine cannot join with a stick's Wi-Fi"))
    }
    /// Leaves the network and removes fsq0. Leaving what is not joined is fine.
    fn wlan_stop(&self) -> Result<(), HwError> {
        Ok(())
    }
    /// Lets the core's TCP in on the hotspot this computer hosts, where it has `address` (one at a time: a new one
    /// replaces the last).
    fn hotspot_allow(&self, _address: std::net::Ipv4Addr) -> Result<(), HwError> {
        Err(HwError::new(ErrorCode::Unavailable, "this machine has no firewall of its own"))
    }
    /// Takes that back. Taking back what is not there is fine.
    fn hotspot_close(&self) -> Result<(), HwError> {
        Ok(())
    }
}

/// What a taken stick is known by besides its device instance: its hardware addresses, once the service has learnt
/// them. Windows names a second stick with the same USB serial by its port, so a taken stick moved to another port
/// comes back as another instance; these addresses tell it is the same stick.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Addresses {
    /// The Wi-Fi MAC address from the stick's efuse.
    pub wifi_mac: Option<[u8; 6]>,
    /// The Bluetooth address of the stick's Bluetooth part.
    pub bluetooth: Option<u64>,
}

impl Addresses {
    /// Fills what is not known yet from `other`; an address already known is never replaced.
    pub fn learn(&mut self, other: Addresses) -> bool {
        let before = *self;
        self.wifi_mac = self.wifi_mac.or(other.wifi_mac);
        self.bluetooth = self.bluetooth.or(other.bluetooth);
        *self != before
    }

    /// Whether `other` has an address that equals one of these.
    pub fn shares_with(&self, other: &Addresses) -> bool {
        (self.wifi_mac.is_some() && self.wifi_mac == other.wifi_mac)
            || (self.bluetooth.is_some() && self.bluetooth == other.bluetooth)
    }

    pub fn is_empty(&self) -> bool {
        self.wifi_mac.is_none() && self.bluetooth.is_none()
    }
}

/// The taken sticks: their device instances, each with the addresses it is known by.
pub type Taken = BTreeMap<String, Addresses>;

/// Where the service keeps the sticks it has taken, so that they stay taken across restarts.
pub trait Store: Send + Sync + 'static {
    fn load(&self) -> Taken;
    fn save(&self, taken: &Taken) -> io::Result<()>;
}

impl<T: Store> Store for std::sync::Arc<T> {
    fn load(&self) -> Taken {
        self.as_ref().load()
    }

    fn save(&self, taken: &Taken) -> io::Result<()> {
        self.as_ref().save(taken)
    }
}

/// A store in memory, for tests and the fake backend.
#[derive(Default)]
pub struct MemoryStore(std::sync::Mutex<Taken>);

impl Store for MemoryStore {
    fn load(&self) -> Taken {
        self.0.lock().map(|s| s.clone()).unwrap_or_default()
    }

    fn save(&self, taken: &Taken) -> io::Result<()> {
        *self.0.lock().map_err(|_| io::Error::other("poisoned"))? = taken.clone();
        Ok(())
    }
}

/// A store in a JSON file of the service's own folder (`%ProgramData%\Frankini\Share\Radio`, writable by SYSTEM and
/// the administrators only), written atomically: a new file, then a rename over the old one. A file that cannot be
/// read or parsed counts as empty, which only means that taken sticks show as free until taken again.
///
/// The file is a list of the taken sticks, `{"instance": ..., "wifiMac": ..., "bluetoothAddress": ...}`, the
/// addresses written as `AA:BB:CC:DD:EE:FF` and left out while not known. An address that cannot be read is left out;
/// its stick stays in the list.
pub struct FileStore {
    path: PathBuf,
}

impl FileStore {
    pub fn new(path: PathBuf) -> Self {
        FileStore { path }
    }
}

/// Taken sticks kept, at most; a longer list in the file is cut.
const MAX_STORED: usize = 64;

/// A taken stick as `taken.json` writes it.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredStick {
    instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wifi_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bluetooth_address: Option<String>,
}

impl Store for FileStore {
    fn load(&self) -> Taken {
        let Ok(bytes) = std::fs::read(&self.path) else { return Taken::new() };
        if bytes.len() > 64 * 1024 {
            return Taken::new();
        }
        let Ok(list) = serde_json::from_slice::<Vec<StoredStick>>(&bytes) else { return Taken::new() };
        let address = |text: Option<String>| text.as_deref().and_then(parse_bluetooth_address);
        list.into_iter()
            .filter(|s| s.instance.len() <= 200)
            .take(MAX_STORED)
            .map(|s| {
                let wifi_mac = address(s.wifi_mac).map(|v| {
                    let b = v.to_be_bytes();
                    [b[2], b[3], b[4], b[5], b[6], b[7]]
                });
                (s.instance, Addresses { wifi_mac, bluetooth: address(s.bluetooth_address) })
            })
            .collect()
    }

    fn save(&self, taken: &Taken) -> io::Result<()> {
        let list: Vec<StoredStick> = taken
            .iter()
            .take(MAX_STORED)
            .map(|(instance, a)| StoredStick {
                instance: instance.clone(),
                wifi_mac: a.wifi_mac.map(mac_text),
                bluetooth_address: a.bluetooth.map(bluetooth_address_text),
            })
            .collect();
        let bytes = serde_json::to_vec(&list).map_err(io::Error::other)?;
        let temporary = self.path.with_extension("json.new");
        std::fs::write(&temporary, bytes)?;
        std::fs::rename(&temporary, &self.path)
    }
}

/// A MAC address as clients see it.
pub fn mac_text(mac: [u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_store_keeps_what_it_was_given() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taken.json");
        let store = FileStore::new(path.clone());
        assert!(store.load().is_empty());
        let mut taken = Taken::new();
        taken.insert(r"USB\VID_3625&PID_010B\1".to_string(), Addresses::default());
        let known = Addresses { wifi_mac: Some([0x02, 0x46, 0x4b, 0, 0, 1]), bluetooth: Some(0x0246_4b00_0002) };
        taken.insert(r"USB\VID_3625&PID_010B\5&1&0&3".to_string(), known);
        store.save(&taken).unwrap();
        assert_eq!(store.load(), taken);
        // An address not known is left out of the file.
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("wifiMac").count(), 1, "{text}");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(store.load().is_empty());
    }

    #[test]
    fn an_address_that_cannot_be_read_is_left_out_and_its_stick_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taken.json");
        std::fs::write(&path, br#"[{"instance":"USB\\VID_3625&PID_010B\\1","wifiMac":"nonsense"}]"#).unwrap();
        let taken = FileStore::new(path).load();
        assert_eq!(taken.get(r"USB\VID_3625&PID_010B\1"), Some(&Addresses::default()));
    }

    #[test]
    fn a_list_of_instances_alone_counts_as_empty() {
        // The list without addresses was written only by builds that were never released.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taken.json");
        std::fs::write(&path, br#"["USB\\VID_3625&PID_010B\\1"]"#).unwrap();
        assert!(FileStore::new(path).load().is_empty());
    }

    #[test]
    fn addresses_are_learnt_once_and_compared_by_any_key() {
        let mac = Some([2, 0, 0, 0, 0, 1]);
        let mut known = Addresses { wifi_mac: mac, bluetooth: None };
        assert!(!known.learn(Addresses { wifi_mac: Some([2, 0, 0, 0, 0, 9]), bluetooth: None }));
        assert_eq!(known.wifi_mac, mac);
        assert!(known.learn(Addresses { wifi_mac: None, bluetooth: Some(7) }));
        assert!(known.shares_with(&Addresses { wifi_mac: None, bluetooth: Some(7) }));
        assert!(known.shares_with(&Addresses { wifi_mac: mac, bluetooth: Some(8) }));
        assert!(!known.shares_with(&Addresses::default()));
        assert!(!Addresses::default().shares_with(&Addresses::default()));
    }

    #[test]
    fn macs_are_written_as_windows_shows_them() {
        assert_eq!(mac_text([0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x78]), "0A:1B:2C:3D:4E:78");
    }
}
