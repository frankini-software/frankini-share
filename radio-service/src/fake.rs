// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! A machine with no stick behind it: sticks are plugged and unplugged on request (`debug.plug`, `debug.unplug`),
//! binding always works (unless told to fail), AWDL comes up with a made-up awdl0, and peers appear on request
//! (`debug.peers`). The stick's Bluetooth opens too, and a made-up phone behind it answers a Weave connection request
//! and keeps what it is sent, so that the core's BLE medium can be tested end to end. The app is developed and tested
//! against it; nothing here touches USB, drivers or the network.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv6Addr;
use std::sync::Mutex;

use crate::hardware::{
    mac_text, AwdlLink, Binding, BleCommand, BleReport, BleSighting, BleSink, BleUp, DebugControls, Hardware, HwError,
    KnownMacs, Seen,
};
use crate::protocol::{AwdlPeer, BleAdvertisement, ErrorCode, Model};

/// The advertising slots of the fake stick's Bluetooth.
pub const FAKE_SLOTS: u8 = 4;
/// The packet size the fake phone takes (an ATT MTU of 512).
pub const FAKE_PHONE_PACKET: u16 = 509;

/// The fake stick's Bluetooth while it is open.
struct FakeBle {
    sink: BleSink,
    scanning: bool,
    advertising: BTreeMap<u8, BleAdvertisement>,
    /// Open links, with what their phone was sent.
    links: HashMap<u16, Vec<Vec<u8>>>,
}

struct FakeStick {
    instance: String,
    model: Model,
    binding: Binding,
    bluetooth: Binding,
    plugged: bool,
    mac: [u8; 6],
}

#[derive(Default)]
struct State {
    sticks: Vec<FakeStick>,
    /// The addresses read from the sticks, as the system keeps them.
    macs: KnownMacs,
    next: u32,
    awdl: Option<String>,
    peers: u8,
    fail_bind: bool,
    /// AWDL stopped by itself, with this reason.
    awdl_failure: Option<String>,
    /// The channel AWDL moved to.
    awdl_channel: Option<u8>,
    /// The channel the last start asked for, if any.
    awdl_asked: Option<Option<u8>>,
    /// Taking a stick leaves its Bluetooth with Windows.
    keep_bluetooth: bool,
    ble: Option<FakeBle>,
    /// The addresses the fake phone refuses connections from.
    refuse: Vec<u64>,
    /// The join of a stick's Wi-Fi: its stick, what was asked, where its reports go.
    wlan: Option<(String, crate::hardware::WlanRequest, crate::hardware::WlanSink)>,
    traffic: crate::hardware::AwdlCounters,
    /// Models on which AWDL does not come up.
    awdl_refused: Vec<Model>,
    /// The hotspot address the core's TCP is let in on.
    hotspot: Option<std::net::Ipv4Addr>,
    /// How long a bind takes (Windows changing a stick's driver).
    bind_time: std::time::Duration,
    /// How long AWDL takes to come up on a stick, unless the service stops meanwhile.
    awdl_time: std::time::Duration,
    /// How long the stick's Bluetooth takes to open.
    ble_time: std::time::Duration,
    /// The service is stopping.
    interrupted: bool,
}

/// The fake machine.
#[derive(Default)]
pub struct FakeHardware {
    state: Mutex<State>,
    interrupt: std::sync::Condvar,
}

impl FakeHardware {
    /// A machine with one TX10UB plugged in, its Wi-Fi part without a driver (as Windows leaves it).
    pub fn with_one_stick() -> Self {
        let fake = FakeHardware::default();
        fake.plug(Model::Tx10ub);
        fake
    }

    /// awdl0's traffic as the machine counts it.
    pub fn set_traffic(&self, counters: crate::hardware::AwdlCounters) {
        self.lock().traffic = counters;
    }

    /// AWDL stops by itself, as when the worker ends.
    pub fn fail_awdl(&self, reason: &str) {
        self.lock().awdl_failure = Some(reason.to_string());
    }

    /// AWDL moves to `channel`, where the devices are.
    pub fn move_awdl(&self, channel: u8) {
        self.lock().awdl_channel = Some(channel);
    }

    /// What the last start of AWDL asked for: a channel, or none.
    pub fn awdl_asked(&self) -> Option<Option<u8>> {
        self.lock().awdl_asked
    }

    /// AWDL does not come up on sticks of `model` (a board whose firmware does not answer).
    pub fn refuse_awdl_on(&self, model: Model) {
        self.lock().awdl_refused.push(model);
    }

    /// Binds take `time` from now on.
    pub fn slow_binds(&self, time: std::time::Duration) {
        self.lock().bind_time = time;
    }

    /// AWDL takes `time` to come up from now on.
    pub fn slow_awdl(&self, time: std::time::Duration) {
        self.lock().awdl_time = time;
    }

    /// The stick's Bluetooth takes `time` to open from now on.
    pub fn slow_ble(&self, time: std::time::Duration) {
        self.lock().ble_time = time;
    }

    /// The hotspot address the core's TCP is let in on.
    pub fn hotspot(&self) -> Option<std::net::Ipv4Addr> {
        self.lock().hotspot
    }

    /// The stick AWDL runs on.
    pub fn awdl_instance(&self) -> Option<String> {
        self.lock().awdl.clone()
    }

    /// The next bind fails, once.
    pub fn fail_next_bind(&self) {
        self.lock().fail_bind = true;
    }

    /// Unplugs the stick `instance` and plugs it into another USB port: Windows lists it as a new instance, its Wi-Fi
    /// part bound to our driver package by Plug and Play when `bound`, its Bluetooth part on Windows' driver. Returns
    /// the new instance.
    pub fn move_to_another_port(&self, instance: &str, bound: bool) -> Option<String> {
        let mut state = self.lock();
        let at = state.sticks.iter().position(|s| s.instance == instance && s.plugged)?;
        state.sticks[at].plugged = false;
        if state.awdl.as_deref() == Some(instance) {
            state.awdl = None;
        }
        state.next += 1;
        let n = state.next;
        let (model, mac) = (state.sticks[at].model, state.sticks[at].mac);
        let moved = format!(r"{}\5&{n:04}&0&3", instance.rsplit_once('\\').map_or(instance, |(id, _)| id));
        state.sticks.push(FakeStick {
            instance: moved.clone(),
            model,
            binding: if bound { Binding::Ours } else { Binding::None },
            bluetooth: Binding::Other,
            plugged: true,
            mac,
        });
        Some(moved)
    }

    /// Plugs in another stick of the same model with the addresses of the stick `instance` (two sticks that should
    /// not exist), its Wi-Fi part bound to our driver package. Returns its instance.
    pub fn plug_twin(&self, instance: &str) -> Option<String> {
        let mut state = self.lock();
        let (model, mac) = state.sticks.iter().find(|s| s.instance == instance).map(|s| (s.model, s.mac))?;
        state.next += 1;
        let n = state.next;
        let twin = format!(r"{}\6&{n:04}&0&4", instance.rsplit_once('\\').map_or(instance, |(id, _)| id));
        state.sticks.push(FakeStick {
            instance: twin.clone(),
            model,
            binding: Binding::Ours,
            bluetooth: Binding::Other,
            plugged: true,
            mac,
        });
        Some(twin)
    }

    /// Plugs another stick of the same model in under the name of the unplugged stick `instance`, as sticks that keep
    /// the chip maker's default serial number do: Windows lists it as the same instance, its Wi-Fi part bound to our
    /// driver package by Plug and Play, its address its own.
    pub fn plug_another_under(&self, instance: &str) -> bool {
        let mut state = self.lock();
        state.next += 1;
        let n = state.next;
        let Some(stick) = state.sticks.iter_mut().find(|s| s.instance == instance && !s.plugged) else { return false };
        stick.plugged = true;
        stick.binding = Binding::Ours;
        stick.bluetooth = Binding::Other;
        stick.mac = [0x02, 0x46, 0x4b, 0x01, (n >> 8) as u8, n as u8];
        true
    }

    /// The stick `instance` comes back after an unplug, itself.
    pub fn plug_back(&self, instance: &str) -> bool {
        let mut state = self.lock();
        let Some(stick) = state.sticks.iter_mut().find(|s| s.instance == instance && !s.plugged) else { return false };
        stick.plugged = true;
        true
    }

    /// Takes the Bluetooth part of the stick `instance` off Windows' driver, so that Windows knows no address for it.
    pub fn bluetooth_without_driver(&self, instance: &str) {
        if let Some(stick) = self.lock().sticks.iter_mut().find(|s| s.instance == instance) {
            stick.bluetooth = Binding::None;
        }
    }

    /// Taking a stick from now on leaves its Bluetooth with Windows (a binding Windows refused).
    pub fn keep_bluetooth_with_windows(&self) {
        self.lock().keep_bluetooth = true;
    }

    /// The stick's Bluetooth hears `sighting` (when it scans).
    pub fn hear(&self, sighting: BleSighting) {
        let sink = self.lock().ble.as_ref().filter(|ble| ble.scanning).map(|ble| ble.sink.clone());
        if let Some(sink) = sink {
            sink(BleReport::Sighting(sighting));
        }
    }

    /// A phone opens a Weave link to us through `slot`.
    pub fn phone_connects(&self, link: u16, slot: Option<u8>) {
        let sink = {
            let mut state = self.lock();
            let Some(ble) = state.ble.as_mut() else { return };
            ble.links.insert(link, Vec::new());
            ble.sink.clone()
        };
        sink(BleReport::Incoming { link, slot, max_packet: FAKE_PHONE_PACKET });
    }

    /// The phone at the other end of `link` sends `packet`.
    pub fn phone_sends(&self, link: u16, packet: Vec<u8>) {
        let sink = self.lock().ble.as_ref().filter(|ble| ble.links.contains_key(&link)).map(|ble| ble.sink.clone());
        if let Some(sink) = sink {
            sink(BleReport::Packet { link, packet });
        }
    }

    /// The phone at the other end of `link` goes away.
    pub fn phone_leaves(&self, link: u16) {
        let sink = self.lock().ble.as_mut().and_then(|ble| ble.links.remove(&link).map(|_| ble.sink.clone()));
        if let Some(sink) = sink {
            sink(BleReport::LinkClosed { link, reason: "the phone went away".into() });
        }
    }

    /// The phone at `address` refuses connections.
    pub fn refuse_connections(&self, address: u64) {
        self.lock().refuse.push(address);
    }

    /// What the phone of `link` was sent, in order.
    pub fn phone_received(&self, link: u16) -> Vec<Vec<u8>> {
        self.lock().ble.as_ref().and_then(|ble| ble.links.get(&link).cloned()).unwrap_or_default()
    }

    /// The advertisements running, by slot.
    pub fn advertising(&self) -> BTreeMap<u8, BleAdvertisement> {
        self.lock().ble.as_ref().map(|ble| ble.advertising.clone()).unwrap_or_default()
    }

    /// Whether link `link` is open.
    pub fn link_is_open(&self, link: u16) -> bool {
        self.lock().ble.as_ref().is_some_and(|ble| ble.links.contains_key(&link))
    }

    /// What the running join was asked for (its stick and request).
    pub fn wlan_join_asked(&self) -> Option<(String, crate::hardware::WlanRequest)> {
        self.lock().wlan.as_ref().map(|(instance, request, _)| (instance.clone(), request.clone()))
    }

    /// The running join gets its lease: fsq0 is up.
    pub fn wlan_up(&self, link: crate::hardware::WlanLink) {
        let sink = self.lock().wlan.as_ref().map(|(_, _, sink)| sink.clone());
        if let Some(sink) = sink {
            sink(crate::hardware::WlanReport::Up(link));
        }
    }

    /// The running join ends by itself.
    pub fn wlan_down(&self, reason: &str) {
        let sink = self.lock().wlan.take().map(|(_, _, sink)| sink);
        if let Some(sink) = sink {
            sink(crate::hardware::WlanReport::Down(reason.to_string()));
        }
    }

    pub fn ble_is_open(&self) -> bool {
        self.lock().ble.is_some()
    }

    /// The stick's Bluetooth stops by itself.
    pub fn fail_ble(&self, reason: &str) {
        let sink = self.lock().ble.take().map(|ble| ble.sink);
        if let Some(sink) = sink {
            sink(BleReport::Failed(reason.to_string()));
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// The Bluetooth address of a fake stick, next to its Wi-Fi MAC as on a real one.
fn bluetooth_address_of(m: [u8; 6]) -> u64 {
    u64::from_be_bytes([0, 0, m[0], m[1], m[2], m[3], m[4], m[5].wrapping_add(1)])
}

impl DebugControls for FakeHardware {
    fn plug(&self, model: Model) -> String {
        let mut state = self.lock();
        state.next += 1;
        let n = state.next;
        // A same-chip model stands for many sticks: the fake plugs one of each chip's.
        let (vendor, product) = model.usb_id().unwrap_or(match model {
            Model::Rtl8851bu => (0x2001, 0x332a),
            _ => (0x7392, 0xb822),
        });
        let instance = format!(r"USB\VID_{vendor:04X}&PID_{product:04X}\FAKE{n:04}");
        // A locally administered address, different for each fake stick.
        let mac = [0x02, 0x46, 0x4b, 0x00, (n >> 8) as u8, n as u8];
        state.sticks.push(FakeStick {
            instance: instance.clone(),
            model,
            binding: Binding::None,
            bluetooth: Binding::Other,
            plugged: true,
            mac,
        });
        instance
    }

    fn unplug(&self, instance: &str) -> bool {
        let mut state = self.lock();
        let Some(stick) = state.sticks.iter_mut().find(|s| s.instance == instance && s.plugged) else { return false };
        stick.plugged = false;
        if state.awdl.as_deref() == Some(instance) {
            state.awdl = None;
        }
        true
    }

    fn set_peers(&self, count: u8) {
        self.lock().peers = count;
    }
}

impl Hardware for FakeHardware {
    fn kind(&self) -> &'static str {
        "fake"
    }

    fn model_of(&self, instance: &str) -> Option<Model> {
        self.lock().sticks.iter().find(|s| s.instance == instance).map(|s| s.model)
    }

    fn scan(&self) -> Result<Vec<Seen>, HwError> {
        let mut state = self.lock();
        let State { sticks, macs, .. } = &mut *state;
        macs.keep(sticks.iter().filter(|s| s.plugged).map(|s| s.instance.as_str()));
        Ok(sticks
            .iter()
            .filter(|s| s.plugged)
            .map(|s| Seen {
                instance: s.instance.clone(),
                model: s.model,
                binding: s.binding,
                bluetooth: s.bluetooth,
                wifi_mac: macs.of(&s.instance),
                bluetooth_address: (s.bluetooth == Binding::Other).then(|| bluetooth_address_of(s.mac)),
                cd_mode: false,
            })
            .collect())
    }

    /// The address of a stick taken here, as the system reads it from the efuse.
    fn read_mac(&self, instance: &str) -> Result<[u8; 6], HwError> {
        let mut state = self.lock();
        let stick = state
            .sticks
            .iter()
            .find(|s| s.instance == instance && s.plugged)
            .ok_or_else(|| HwError::new(ErrorCode::Unplugged, "the stick is not plugged in"))?;
        if stick.binding != Binding::Ours {
            return Err(HwError::new(ErrorCode::Failed, "the stick is not taken"));
        }
        let mac = stick.mac;
        state.macs.learn(instance, mac);
        Ok(mac)
    }

    fn bind(&self, instance: &str) -> Result<(), HwError> {
        let time = self.lock().bind_time;
        std::thread::sleep(time);
        let mut state = self.lock();
        if std::mem::take(&mut state.fail_bind) {
            return Err(HwError::new(ErrorCode::Failed, "Windows refused the driver (simulated)"));
        }
        let keep_bluetooth = state.keep_bluetooth;
        let stick = state
            .sticks
            .iter_mut()
            .find(|s| s.instance == instance && s.plugged)
            .ok_or_else(|| HwError::new(ErrorCode::Unplugged, "the stick is not plugged in"))?;
        stick.binding = Binding::Ours;
        if !keep_bluetooth {
            stick.bluetooth = Binding::Ours;
        }
        Ok(())
    }

    fn unbind(&self, instance: &str) -> Result<(), HwError> {
        let mut state = self.lock();
        let stick = state
            .sticks
            .iter_mut()
            .find(|s| s.instance == instance && s.plugged)
            .ok_or_else(|| HwError::new(ErrorCode::Unplugged, "the stick is not plugged in"))?;
        stick.binding = Binding::None;
        stick.bluetooth = Binding::Other;
        Ok(())
    }

    fn awdl_channel(&self) -> Option<u8> {
        self.lock().awdl_channel
    }

    fn awdl_start(&self, instance: &str, channel: Option<u8>) -> Result<AwdlLink, HwError> {
        let state = self.lock();
        let time = state.awdl_time;
        let (mut state, _) =
            self.interrupt.wait_timeout_while(state, time, |s| !s.interrupted).unwrap_or_else(|p| p.into_inner());
        if state.interrupted {
            return Err(HwError::new(ErrorCode::Unavailable, "the service is stopping"));
        }
        let refused = state.awdl_refused.clone();
        let stick = state
            .sticks
            .iter_mut()
            .find(|s| s.instance == instance && s.plugged)
            .ok_or_else(|| HwError::new(ErrorCode::Unplugged, "the stick is not plugged in"))?;
        if refused.contains(&stick.model) {
            return Err(HwError::new(ErrorCode::StickTimeout, "the stick did not come up in time"));
        }
        let m = stick.mac;
        let address =
            Ipv6Addr::from([0xfe, 0x80, 0, 0, 0, 0, 0, 0, m[0] ^ 0x02, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]]);
        state.macs.learn(instance, m);
        state.awdl = Some(instance.to_string());
        state.awdl_failure = None;
        state.awdl_channel = None;
        state.awdl_asked = Some(channel);
        Ok(AwdlLink { interface_index: 99, address })
    }

    fn awdl_stop(&self) -> Result<(), HwError> {
        self.lock().awdl = None;
        Ok(())
    }

    fn hotspot_allow(&self, address: std::net::Ipv4Addr) -> Result<(), HwError> {
        self.lock().hotspot = Some(address);
        Ok(())
    }

    fn hotspot_close(&self) -> Result<(), HwError> {
        self.lock().hotspot = None;
        Ok(())
    }

    fn awdl_peers(&self) -> Vec<AwdlPeer> {
        let state = self.lock();
        if state.awdl.is_none() {
            return Vec::new();
        }
        (0..state.peers)
            .map(|i| AwdlPeer { mac: mac_text([0x02, 0xa1, 0xd0, 0x00, 0x00, i]), rssi: Some(-40 - i as i8) })
            .collect()
    }

    fn awdl_counters(&self) -> Option<crate::hardware::AwdlCounters> {
        let state = self.lock();
        state.awdl.is_some().then_some(state.traffic)
    }

    fn awdl_check(&self) -> Result<(), HwError> {
        match &self.lock().awdl_failure {
            Some(reason) => Err(HwError::new(ErrorCode::Failed, reason.clone())),
            None => Ok(()),
        }
    }

    fn ble_open(
        &self,
        instance: &str,
        _name: &str,
        _advertisement: Option<&[u8]>,
        sink: BleSink,
    ) -> Result<BleUp, HwError> {
        let time = self.lock().ble_time;
        std::thread::sleep(time);
        let mut state = self.lock();
        let stick = state
            .sticks
            .iter()
            .find(|s| s.instance == instance && s.plugged)
            .ok_or_else(|| HwError::new(ErrorCode::Unplugged, "the stick is not plugged in"))?;
        if stick.bluetooth != Binding::Ours {
            return Err(HwError::new(ErrorCode::Failed, "the stick's Bluetooth is not on our driver"));
        }
        let address = bluetooth_address_of(stick.mac);
        state.ble = Some(FakeBle { sink, scanning: false, advertising: BTreeMap::new(), links: HashMap::new() });
        Ok(BleUp { address, slots: FAKE_SLOTS, antenna: true })
    }

    fn wlan_join(
        &self,
        instance: &str,
        request: crate::hardware::WlanRequest,
        sink: crate::hardware::WlanSink,
    ) -> Result<(), HwError> {
        let mut state = self.lock();
        let stick = state
            .sticks
            .iter()
            .find(|s| s.instance == instance && s.plugged)
            .ok_or_else(|| HwError::new(ErrorCode::Unplugged, "the stick is not plugged in"))?;
        if stick.binding != Binding::Ours {
            return Err(HwError::new(ErrorCode::Failed, "the stick's Wi-Fi is not on our driver"));
        }
        // One radio, one channel: AWDL is not on the air during the join.
        if state.awdl.as_deref() == Some(instance) {
            state.awdl = None;
        }
        state.wlan = Some((instance.to_string(), request, sink));
        Ok(())
    }

    fn wlan_stop(&self) -> Result<(), HwError> {
        self.lock().wlan = None;
        Ok(())
    }

    fn ble_command(&self, command: BleCommand) -> Result<(), HwError> {
        let mut state = self.lock();
        let refused = state.refuse.clone();
        let ble = state.ble.as_mut().ok_or_else(|| HwError::new(ErrorCode::Unavailable, "not open"))?;
        let report = match command {
            BleCommand::Advertise(advertisement) => {
                ble.advertising.insert(advertisement.slot, advertisement);
                None
            }
            BleCommand::StopAdvertising(slot) => {
                ble.advertising.remove(&slot);
                None
            }
            BleCommand::Scan(on) => {
                ble.scanning = on;
                None
            }
            BleCommand::Connect { link, address, .. } if refused.contains(&address) => {
                Some(BleReport::LinkClosed { link, reason: "the phone did not answer".into() })
            }
            BleCommand::Connect { link, .. } => {
                ble.links.insert(link, Vec::new());
                Some(BleReport::Link { link, max_packet: FAKE_PHONE_PACKET })
            }
            BleCommand::CloseLink(link) => {
                ble.links.remove(&link);
                None
            }
        };
        let sink = ble.sink.clone();
        drop(state);
        if let Some(report) = report {
            sink(report);
        }
        Ok(())
    }

    fn ble_send(&self, link: u16, packet: &[u8]) -> Result<(), HwError> {
        let (sink, answer) = {
            let mut state = self.lock();
            let ble = state.ble.as_mut().ok_or_else(|| HwError::new(ErrorCode::Unavailable, "not open"))?;
            let sent = ble.links.get_mut(&link).ok_or_else(|| HwError::new(ErrorCode::Failed, "the link is gone"))?;
            sent.push(packet.to_vec());
            // A Weave connection request (a control packet, command 0) is confirmed with version 1 and the smaller of
            // the two packet sizes.
            let answer = match packet {
                [header, _, _, _, _, high, low, ..] if header & 0x8f == 0x80 => {
                    let size = u16::from_be_bytes([*high, *low]).min(FAKE_PHONE_PACKET);
                    let [h, l] = size.to_be_bytes();
                    Some(vec![0x81, 0x00, 0x01, h, l])
                }
                _ => None,
            };
            (ble.sink.clone(), answer)
        };
        if let Some(confirm) = answer {
            sink(BleReport::Packet { link, packet: confirm });
        }
        Ok(())
    }

    fn ble_close(&self) -> Result<(), HwError> {
        self.lock().ble = None;
        Ok(())
    }

    fn interrupt(&self) {
        self.lock().interrupted = true;
        self.interrupt.notify_all();
    }

    fn debug(&self) -> Option<&dyn DebugControls> {
        Some(self)
    }
}
