// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Quick Share's BLE medium on the stick's Bluetooth: what the core needs to use the stick beside (or instead of)
//! the PC's own adapter, shaped as two traits so that the core can hold either.
//!
//! - [`QuickShareBle`]: advertising slots (the fast form as a legacy advertisement, the long form as an extended
//!   one, several at once, each from its own address if asked), scanning for Quick Share sightings, phones that
//!   open a Weave link to us, and Weave links we open to a phone.
//! - [`WeaveLink`]: one Weave link carrying Weave packets, whichever side opened it: as the server our packets go
//!   out as indications (each confirmed before the next) and the phone's come as writes to `...0101`; as the
//!   client ours are writes and the phone's come as indications on `...0102`. The Weave packet logic itself (the
//!   connection request and confirm, data packets, socket messages) stays above, in the core's `weave.rs` (its
//!   `PacketSink` is a [`WeaveLink::send`]); [`crate::weave`] holds the same bytes for this crate's own tests.
//!
//! [`StickQuickShare`] implements both over [`BleRadio`]: its GATT server holds the GAP name, the Weave service
//! (FEF3) and, if given, the characteristic with the whole advertisement Google's receivers keep there. The controller
//! ends a connectable set when a phone connects through it: the medium starts it again ([`Adverts`]), so a slot runs
//! until it is told to stop. A phone that connects and writes no Weave packet within [`FIRST_PACKET_TIME`] is let go,
//! so that it does not keep the controller's connections from the others. When a thread that reads the radio ends with an
//! error (the stick unplugged), the medium says so ([`MediumEvent::Failed`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::att::{self, prop, Database, Served, Uuid};
use crate::ble::{Advertising, BleEvent, BleRadio};
use crate::hci;

/// Quick Share's service UUID and the fast-initiation (wake) UUID.
pub const SERVICE_UUID: u16 = 0xfef3;
pub const FAST_INIT_UUID: u16 = 0xfe2c;
/// The characteristic of the FEF3 service holding the whole advertisement (Google's `ble_gatt_server.cc`).
pub const ADVERTISEMENT_CHARACTERISTIC: u128 = 0x0000_0000_0000_3000_8000_0000_0000_0000;
/// How long an indication may wait for its confirmation.
const CONFIRM_TIME: Duration = Duration::from_secs(5);
/// What the router queues for the core: sightings and incoming links. A sighting that finds the queue full is
/// dropped (the phone keeps advertising); an incoming link that finds it full is closed.
const EVENT_QUEUE: usize = 1024;
/// A link's Weave packets waiting for the core (each at most the ATT MTU, 517 bytes). A peer that sends more than
/// the core takes overflows it, and the link is closed: a packet is never dropped from the middle of a stream.
const PACKET_QUEUE: usize = 256;

/// How long a phone that connected to us has to write its first Weave packet (it exchanges the MTU, finds the service
/// and subscribes before that).
const FIRST_PACKET_TIME: Duration = Duration::from_secs(20);
/// A slot whose advertising a connection ended starts again at once, but no more often than this.
const RESTART_GAP: Duration = Duration::from_secs(1);
/// When to try again after the controller refused to start a slot again (its connections may all be taken: a link that
/// ends brings the next try forward).
const RESTART_RETRY: Duration = Duration::from_secs(5);

/// An advertisement of one slot: service data under `uuid` ([`SERVICE_UUID`] with the core's `fast_on_air` /
/// `long_on_air` bytes, or [`FAST_INIT_UUID`] with a wake beacon).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QsAdvertisement {
    pub uuid: u16,
    pub service_data: Vec<u8>,
    /// An extended advertisement (the long form; up to the controller's longest data) instead of a legacy one.
    pub extended: bool,
    /// Phones may connect (Weave) through this slot.
    pub connectable: bool,
    /// A random static address of the slot's own, so that phones tell slots apart.
    pub address: Option<[u8; 6]>,
}

/// A device heard advertising Quick Share (FEF3) or its wake-up (FE2C).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    pub address: [u8; 6],
    pub random: bool,
    pub rssi: i8,
    pub connectable: bool,
    pub extended: bool,
    pub uuid: u16,
    pub service_data: Vec<u8>,
}

/// What the medium hands the core.
pub enum MediumEvent {
    Sighting(Sighting),
    /// A phone opened a Weave link to us, through advertising slot `slot` when known.
    Incoming {
        link: Box<dyn WeaveLink>,
        slot: Option<u8>,
    },
    /// The radio stopped by itself, with this reason: nothing more comes, and its links are gone.
    Failed(String),
}

/// Quick Share's BLE medium.
pub trait QuickShareBle: Send + Sync {
    /// How many advertising slots run at once.
    fn slots(&self) -> u8;
    fn advertise(&self, slot: u8, adv: &QsAdvertisement) -> Result<(), String>;
    fn stop_advertising(&self, slot: u8) -> Result<(), String>;
    fn scan(&self, on: bool) -> Result<(), String>;
    /// The next sighting or incoming link, waiting up to `timeout`.
    fn next(&self, timeout: Duration) -> Option<MediumEvent>;
    /// Opens a Weave link to a phone's GATT server (it advertises a connectable FEF3 header), giving up once
    /// `cancelled`: at once while the phone does not answer, within a request's time after.
    fn connect(
        &self,
        address: [u8; 6],
        random: bool,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<Box<dyn WeaveLink>, String>;
}

/// One Weave link.
pub trait WeaveLink: Send {
    /// Puts one Weave packet on the link and returns once the peer took it.
    fn send(&self, packet: &[u8]) -> Result<(), String>;
    /// The peer's next Weave packet; `Ok(None)` after `timeout`; an error once the link is gone.
    fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String>;
    /// The largest Weave packet the link carries (the ATT MTU less 3).
    fn max_packet(&self) -> u16;
    fn peer(&self) -> [u8; 6];
    fn close(&self);
}

/// The slots told to advertise, until they are told to stop.
#[derive(Default)]
struct Adverts {
    slots: HashMap<u8, Advert>,
}

struct Advert {
    advertising: Advertising,
    /// When it was last started, or tried.
    tried: Instant,
    /// When to start it again, once the controller has ended it.
    again: Option<Instant>,
}

impl Adverts {
    fn started(&mut self, slot: u8, advertising: Advertising, now: Instant) {
        self.slots.insert(slot, Advert { advertising, tried: now, again: None });
    }

    fn stopped(&mut self, slot: u8) {
        self.slots.remove(&slot);
    }

    /// The controller ended the slot's advertising.
    fn ended(&mut self, slot: u8, now: Instant) {
        if let Some(advert) = self.slots.get_mut(&slot) {
            advert.again = Some(now.max(advert.tried + RESTART_GAP));
        }
    }

    /// A connection ended: the controller may have room again for a slot it refused to start.
    fn link_ended(&mut self, now: Instant) {
        for advert in self.slots.values_mut() {
            advert.again = advert.again.map(|at| at.min(now.max(advert.tried + RESTART_GAP)));
        }
    }

    /// Starts again, with `start`, the slots due to be; gives how each went.
    fn restart(
        &mut self,
        now: Instant,
        mut start: impl FnMut(u8, &Advertising) -> Result<(), String>,
    ) -> Vec<(u8, Result<(), String>)> {
        let mut done = Vec::new();
        for (slot, advert) in &mut self.slots {
            if advert.again.is_some_and(|at| at <= now) {
                let started = start(*slot, &advert.advertising);
                advert.tried = now;
                advert.again = started.is_err().then(|| now + RESTART_RETRY);
                done.push((*slot, started));
            }
        }
        done
    }
}

/// What the router keeps of a link.
struct Route {
    packets: SyncSender<Vec<u8>>,
    /// One indication is outstanding at a time: a second confirmation has nothing to confirm and is dropped.
    confirms: SyncSender<()>,
    /// Whether the link was handed to the core already (servers: at the client's subscription or first write).
    announced: bool,
    link: Option<StickLink>,
    /// Until when a phone that connected to us may go without writing its first packet; none once it has, and for a
    /// link we opened.
    silent_until: Option<Instant>,
}

/// The links whose phone has written nothing in its time.
fn silent(routes: &HashMap<u16, Route>, now: Instant) -> Vec<u16> {
    routes.iter().filter(|(_, r)| r.silent_until.is_some_and(|until| until <= now)).map(|(conn, _)| *conn).collect()
}

/// The stick's medium.
pub struct StickQuickShare {
    radio: Arc<BleRadio>,
    write: u16,
    indicate: u16,
    events: Mutex<Receiver<MediumEvent>>,
    routes: Arc<Mutex<HashMap<u16, Route>>>,
    /// Held while the controller is told to start or stop a slot, so that none is started again once it was told to
    /// stop.
    adverts: Arc<Mutex<Adverts>>,
    stop: Arc<AtomicBool>,
    router: Option<JoinHandle<()>>,
}

impl StickQuickShare {
    /// Opens the first stick's Bluetooth (the test bench's way); see [`StickQuickShare::open_device`].
    pub fn open(
        name: &str,
        advertisement: Option<&[u8]>,
        firmware: &std::path::Path,
        log: Option<Arc<dyn Fn(String) + Send + Sync>>,
    ) -> Result<StickQuickShare, String> {
        let say = log.clone();
        let radio = BleRadio::open(firmware, move |line| {
            if let Some(log) = &say {
                log(line);
            }
        })?;
        Self::serve(Arc::new(radio), name, advertisement, log)
    }

    /// Opens the Bluetooth of the stick `stick` (one of [`crate::sticks`]) with a GATT server named `name`;
    /// `advertisement` goes in the advertisement characteristic; `log`, if given, hears every ATT PDU and link
    /// change. The firmware comes from the folder `firmware` ([`crate::firmware`]).
    pub fn open_device(
        stick: &nusb::DeviceInfo,
        name: &str,
        advertisement: Option<&[u8]>,
        firmware: &std::path::Path,
        log: Option<Arc<dyn Fn(String) + Send + Sync>>,
    ) -> Result<StickQuickShare, String> {
        let say = log.clone();
        let radio = BleRadio::open_device(stick, firmware, move |line| {
            if let Some(log) = &say {
                log(line);
            }
        })?;
        Self::serve(Arc::new(radio), name, advertisement, log)
    }

    fn serve(
        radio: Arc<BleRadio>,
        name: &str,
        advertisement: Option<&[u8]>,
        log: Option<Arc<dyn Fn(String) + Send + Sync>>,
    ) -> Result<StickQuickShare, String> {
        let (mut db, write, indicate) = Database::weave(name);
        if let Some(adv) = advertisement {
            db.characteristic(Uuid::Long(ADVERTISEMENT_CHARACTERISTIC), prop::READ, adv);
        }
        radio.serve(db);
        radio.trace_att(log.is_some());
        let (send, events) = mpsc::sync_channel(EVENT_QUEUE);
        let routes: Arc<Mutex<HashMap<u16, Route>>> = Default::default();
        let adverts: Arc<Mutex<Adverts>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let router = {
            let (radio, routes, adverts, stop) = (radio.clone(), routes.clone(), adverts.clone(), stop.clone());
            std::thread::Builder::new()
                .name("qs-ble-router".into())
                .spawn(move || route(&radio, &routes, &adverts, &stop, &send, write, indicate, log))
                .map_err(|e| e.to_string())?
        };
        let events = Mutex::new(events);
        Ok(StickQuickShare { radio, write, indicate, events, routes, adverts, stop, router: Some(router) })
    }

    pub fn radio(&self) -> &BleRadio {
        &self.radio
    }

    /// Our Weave characteristics' value handles: write, indicate.
    pub fn handles(&self) -> (u16, u16) {
        (self.write, self.indicate)
    }
}

impl Drop for StickQuickShare {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(router) = self.router.take() {
            let _ = router.join();
        }
    }
}

impl QuickShareBle for StickQuickShare {
    fn slots(&self) -> u8 {
        self.radio.advertising_limits().1
    }

    fn advertise(&self, slot: u8, adv: &QsAdvertisement) -> Result<(), String> {
        // The flags go first unless the service data needs their three bytes (a fast form of 27 bytes fills a
        // legacy advertisement alone).
        let service = hci::ad_service_data16(adv.uuid, &adv.service_data);
        let flags = hci::ad(hci::AD_FLAGS, &[hci::FLAGS_GENERAL_LE_ONLY]);
        let data = if !adv.extended && flags.len() + service.len() > hci::LEGACY_DATA_MAX {
            service
        } else {
            [flags, service].concat()
        };
        let properties = match (adv.extended, adv.connectable) {
            (false, true) => hci::props::LEGACY_CONNECTABLE,
            (false, false) => hci::props::LEGACY_NONCONNECTABLE,
            (true, true) => hci::props::CONNECTABLE,
            (true, false) => 0,
        };
        let a = Advertising { properties, data, scan_response: Vec::new(), interval_ms: 100, address: adv.address };
        let mut adverts = self.adverts.lock().map_err(|_| "poisoned")?;
        adverts.stopped(slot);
        self.radio.set_advertising(slot, &a)?;
        adverts.started(slot, a, Instant::now());
        Ok(())
    }

    fn stop_advertising(&self, slot: u8) -> Result<(), String> {
        let mut adverts = self.adverts.lock().map_err(|_| "poisoned")?;
        adverts.stopped(slot);
        self.radio.stop_set(slot)
    }

    fn scan(&self, on: bool) -> Result<(), String> {
        self.radio.scan(on, true)
    }

    fn next(&self, timeout: Duration) -> Option<MediumEvent> {
        self.events.lock().ok()?.recv_timeout(timeout).ok()
    }

    fn connect(
        &self,
        address: [u8; 6],
        random: bool,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<Box<dyn WeaveLink>, String> {
        let c = self.radio.connect(address, random, timeout, cancelled)?;
        let (packets_in, packets) = mpsc::sync_channel(PACKET_QUEUE);
        let (confirms_in, confirms) = mpsc::sync_channel(1);
        if let Ok(mut routes) = self.routes.lock() {
            routes.insert(
                c.handle,
                Route { packets: packets_in, confirms: confirms_in, announced: true, link: None, silent_until: None },
            );
        }
        let set_up = (|| -> Result<StickLink, String> {
            let (mtu, services) = self.radio.discover(c.handle, cancelled)?;
            let weave =
                services.iter().find(|(s, _)| s.uuid.is(Uuid::Short(att::WEAVE_SERVICE))).ok_or("no FEF3 service")?;
            let write = weave
                .1
                .iter()
                .find(|ch| ch.uuid.is(Uuid::Long(att::WEAVE_WRITE)))
                .ok_or("no Weave write characteristic")?;
            let indicate = weave
                .1
                .iter()
                .find(|ch| ch.uuid.is(Uuid::Long(att::WEAVE_INDICATE)))
                .ok_or("no Weave indicate characteristic")?;
            let end = weave
                .1
                .iter()
                .map(|ch| ch.declaration)
                .filter(|d| *d > indicate.value)
                .min()
                .map_or(weave.0.end, |d| d - 1);
            // The descriptors sit between the value and the next characteristic (or the service's end), if anywhere.
            const NO_CONFIG: &str = "no configuration descriptor on the indicate characteristic";
            let first = indicate.value.checked_add(1).filter(|first| *first <= end).ok_or(NO_CONFIG)?;
            let rsp = self.radio.request(c.handle, &att::find_info_req(first, end), Duration::from_secs(5))?;
            let config = att::parse_find_info(&rsp)
                .and_then(|info| info.into_iter().find(|(_, u)| u.is(Uuid::Short(att::CLIENT_CONFIG))).map(|(h, _)| h))
                .filter(|config| (first..=end).contains(config))
                .ok_or(NO_CONFIG)?;
            let rsp =
                self.radio.request(c.handle, &att::write_req(config, &[0x02, 0x00], true), Duration::from_secs(5))?;
            if rsp.first() != Some(&att::op::WRITE_RSP) {
                return Err(format!("indications not turned on: {rsp:02x?}"));
            }
            Ok(StickLink {
                radio: self.radio.clone(),
                conn: c.handle,
                peer: address,
                side: Side::Client { write: write.value, acknowledged: write.props & prop::WRITE != 0 },
                packets: Arc::new(Mutex::new(packets)),
                confirms: Arc::new(Mutex::new(confirms)),
                mtu: Arc::new(AtomicU16::new(mtu)),
            })
        })();
        match set_up {
            Ok(link) => Ok(Box::new(link)),
            Err(e) => {
                let _ = self.radio.disconnect(c.handle);
                Err(e)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Side {
    /// We serve: our packets are indications on `indicate`.
    Server { indicate: u16 },
    /// We are the client: our packets are writes to `write` (with response if it allows them).
    Client { write: u16, acknowledged: bool },
}

/// A Weave link on the stick.
#[derive(Clone)]
pub struct StickLink {
    radio: Arc<BleRadio>,
    conn: u16,
    peer: [u8; 6],
    side: Side,
    packets: Arc<Mutex<Receiver<Vec<u8>>>>,
    confirms: Arc<Mutex<Receiver<()>>>,
    mtu: Arc<AtomicU16>,
}

impl WeaveLink for StickLink {
    fn send(&self, packet: &[u8]) -> Result<(), String> {
        match self.side {
            Side::Server { indicate } => {
                let confirms = self.confirms.lock().map_err(|_| "poisoned")?;
                while confirms.try_recv().is_ok() {}
                self.radio.indicate(self.conn, indicate, packet)?;
                confirms.recv_timeout(CONFIRM_TIME).map_err(|_| "the indication was not confirmed".to_string())
            }
            Side::Client { write, acknowledged: true } => {
                let rsp = self.radio.request(self.conn, &att::write_req(write, packet, true), CONFIRM_TIME)?;
                match rsp.first() {
                    Some(&att::op::WRITE_RSP) => Ok(()),
                    _ => Err(format!("write refused: {rsp:02x?}")),
                }
            }
            Side::Client { write, acknowledged: false } => {
                self.radio.att_command(self.conn, &att::write_req(write, packet, false))
            }
        }
    }

    fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        match self.packets.lock().map_err(|_| "poisoned")?.recv_timeout(timeout) {
            Ok(packet) => Ok(Some(packet)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err("the link is gone".into()),
        }
    }

    fn max_packet(&self) -> u16 {
        let mtu = match self.side {
            Side::Server { .. } => self.radio.server_mtu(self.conn).unwrap_or(att::DEFAULT_MTU),
            Side::Client { .. } => self.mtu.load(Ordering::Relaxed),
        };
        mtu.saturating_sub(3)
    }

    fn peer(&self) -> [u8; 6] {
        self.peer
    }

    fn close(&self) {
        let _ = self.radio.disconnect(self.conn);
    }
}

/// A short name of an ATT PDU, for logs.
pub fn att_name(pdu: &[u8]) -> &'static str {
    match pdu.first().copied().unwrap_or(0) {
        att::op::ERROR => "error",
        att::op::MTU_REQ => "MTU request",
        att::op::MTU_RSP => "MTU response",
        att::op::FIND_INFO_REQ => "find information",
        att::op::FIND_INFO_RSP => "information",
        att::op::READ_BY_TYPE_REQ => "read by type",
        att::op::READ_BY_TYPE_RSP => "by type",
        att::op::READ_REQ => "read",
        att::op::READ_RSP => "read response",
        att::op::READ_BLOB_REQ => "read blob",
        att::op::READ_BY_GROUP_REQ => "read by group",
        att::op::READ_BY_GROUP_RSP => "by group",
        att::op::WRITE_REQ => "write",
        att::op::WRITE_RSP => "write response",
        att::op::WRITE_CMD => "write command",
        att::op::NOTIFY => "notification",
        att::op::INDICATE => "indication",
        att::op::CONFIRM => "confirmation",
        _ => "other",
    }
}

/// Queues a Weave packet for the core; false when the link's queue is full (the core has dropped the link if it is
/// gone, and then the packet has nowhere to go either way).
fn deliver(packets: &SyncSender<Vec<u8>>, packet: Vec<u8>) -> bool {
    match packets.try_send(packet) {
        Ok(()) | Err(TrySendError::Disconnected(_)) => true,
        Err(TrySendError::Full(_)) => false,
    }
}

/// Tells the core that the radio stopped, waiting for room in its queue.
fn tell_failure(out: &SyncSender<MediumEvent>, stop: &AtomicBool, why: String) {
    let mut event = MediumEvent::Failed(why);
    while !stop.load(Ordering::Relaxed) {
        match out.try_send(event) {
            Err(TrySendError::Full(back)) => event = back,
            Ok(()) | Err(TrySendError::Disconnected(_)) => return,
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The router: the radio's events to sightings, incoming links and each link's packets and confirmations; the slots a
/// connection ended started again, and the phones that connect and say nothing let go.
#[allow(clippy::too_many_arguments)]
fn route(
    radio: &Arc<BleRadio>,
    routes: &Mutex<HashMap<u16, Route>>,
    adverts: &Mutex<Adverts>,
    stop: &AtomicBool,
    out: &SyncSender<MediumEvent>,
    write: u16,
    indicate: u16,
    log: Option<Arc<dyn Fn(String) + Send + Sync>>,
) {
    let say = |line: String| {
        if let Some(log) = &log {
            log(line);
        }
    };
    let ended = |set: u8| {
        if let Ok(mut adverts) = adverts.lock() {
            adverts.ended(set, Instant::now());
        }
    };
    // A controller without advertising sets ends its advertising at a connection without saying so.
    let says_ended = radio.advertising_limits().0;
    while !stop.load(Ordering::Relaxed) {
        if let Some(why) = radio.failed() {
            say(format!("the radio stopped: {why}"));
            if let Ok(mut r) = routes.lock() {
                r.clear();
            }
            tell_failure(out, stop, why);
            return;
        }
        let now = Instant::now();
        let restarted = adverts.lock().map(|mut a| a.restart(now, |slot, adv| radio.set_advertising(slot, adv)));
        for (slot, started) in restarted.unwrap_or_default() {
            match started {
                Ok(()) => say(format!("advertising set {slot} started again")),
                Err(why) => say(format!("advertising set {slot} not started again: {why}")),
            }
        }
        for conn in routes.lock().map(|r| silent(&r, now)).unwrap_or_default() {
            say(format!("link {conn:#x} closed: no Weave packet from the phone"));
            if let Ok(mut r) = routes.lock() {
                r.remove(&conn);
            }
            let _ = radio.disconnect(conn);
        }
        let Some(event) = radio.next_event(Duration::from_millis(50)) else { continue };
        match event {
            BleEvent::Report(r) => {
                for uuid in [SERVICE_UUID, FAST_INIT_UUID] {
                    if let Some(data) = hci::service_data16(&r.data, uuid) {
                        let _ = out.try_send(MediumEvent::Sighting(Sighting {
                            address: r.address,
                            random: r.address_type == 1,
                            rssi: r.rssi,
                            connectable: r.connectable(),
                            extended: !r.legacy(),
                            uuid,
                            service_data: data.to_vec(),
                        }));
                    }
                }
            }
            BleEvent::Connected(c) => {
                say(format!(
                    "connected: handle {:#x}, {} {} ({}), interval {:.2} ms",
                    c.handle,
                    if c.role == 1 { "peer" } else { "we connected to" },
                    hci::address_text(&c.peer),
                    if c.peer_type == 0 { "public" } else { "random" },
                    f32::from(c.interval) * 1.25
                ));
                if c.status == 0 && c.role == 1 {
                    if !says_ended {
                        ended(0);
                    }
                    let (packets_in, packets) = mpsc::sync_channel(PACKET_QUEUE);
                    let (confirms_in, confirms) = mpsc::sync_channel(1);
                    let link = StickLink {
                        radio: radio.clone(),
                        conn: c.handle,
                        peer: c.peer,
                        side: Side::Server { indicate },
                        packets: Arc::new(Mutex::new(packets)),
                        confirms: Arc::new(Mutex::new(confirms)),
                        mtu: Arc::new(AtomicU16::new(att::DEFAULT_MTU)),
                    };
                    if let Ok(mut r) = routes.lock() {
                        r.insert(
                            c.handle,
                            Route {
                                packets: packets_in,
                                confirms: confirms_in,
                                announced: false,
                                link: Some(link),
                                silent_until: Some(Instant::now() + FIRST_PACKET_TIME),
                            },
                        );
                    }
                }
            }
            BleEvent::Served { conn, what } => {
                say(format!("served on {conn:#x}: {what:?}"));
                let mut close = false;
                {
                    let Ok(mut r) = routes.lock() else { continue };
                    let Some(route) = r.get_mut(&conn) else { continue };
                    let announce = match &what {
                        Served::Written { handle, value, .. } if *handle == write => {
                            route.silent_until = None;
                            close |= !deliver(&route.packets, value.clone());
                            true
                        }
                        Served::Subscribed { handle, bits } if *handle == indicate => bits & 0x2 != 0,
                        Served::Confirmed => {
                            let _ = route.confirms.try_send(());
                            false
                        }
                        _ => false,
                    };
                    if announce && !route.announced && !close {
                        route.announced = true;
                        if let Some(link) = route.link.take() {
                            let incoming = MediumEvent::Incoming { link: Box::new(link), slot: radio.set_of(conn) };
                            close |= out.try_send(incoming).is_err();
                        }
                    }
                    if close {
                        r.remove(&conn);
                    }
                }
                if close {
                    say(format!("link {conn:#x} closed: the core does not keep up"));
                    let _ = radio.disconnect(conn);
                }
            }
            BleEvent::Value { conn, value, .. } => {
                let close = match routes.lock() {
                    Ok(mut r) => match r.get(&conn) {
                        Some(route) if !deliver(&route.packets, value) => r.remove(&conn).is_some(),
                        _ => false,
                    },
                    Err(_) => false,
                };
                if close {
                    say(format!("link {conn:#x} closed: the core does not keep up"));
                    let _ = radio.disconnect(conn);
                }
            }
            BleEvent::Disconnected { conn, reason } => {
                say(format!("disconnected: handle {conn:#x}, reason {reason:#04x}"));
                if let Ok(mut r) = routes.lock() {
                    r.remove(&conn);
                }
                if let Ok(mut adverts) = adverts.lock() {
                    adverts.link_ended(Instant::now());
                }
            }
            BleEvent::AdvertisingEnded { set, conn } => {
                say(format!(
                    "advertising set {set} ended{}",
                    conn.map(|c| format!(" by connection {c:#x}")).unwrap_or_default()
                ));
                ended(set);
            }
            BleEvent::Att { conn, from_peer, pdu } => say(format!(
                "ATT {conn:#x} {} {}: {:02x?}",
                if from_peer { "<-" } else { "->" },
                att_name(&pdu),
                &pdu[..pdu.len().min(40)]
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connectable() -> Advertising {
        Advertising {
            properties: hci::props::LEGACY_CONNECTABLE,
            data: vec![1],
            scan_response: Vec::new(),
            interval_ms: 100,
            address: None,
        }
    }

    /// The slots started again at `now`, by a controller that takes them or refuses them.
    fn restarted(adverts: &mut Adverts, now: Instant, taken: bool) -> Vec<u8> {
        let mut asked = Vec::new();
        let done = adverts.restart(now, |slot, adv| {
            assert_eq!(adv, &connectable());
            asked.push(slot);
            taken.then_some(()).ok_or("no connection left".to_string())
        });
        assert_eq!(done.iter().map(|(slot, _)| *slot).collect::<Vec<_>>(), asked);
        assert!(done.iter().all(|(_, started)| started.is_ok() == taken));
        asked.sort_unstable();
        asked
    }

    #[test]
    fn a_slot_a_connection_ended_starts_again_until_told_to_stop() {
        let mut adverts = Adverts::default();
        let start = Instant::now();
        adverts.started(1, connectable(), start);
        adverts.started(2, connectable(), start);
        assert!(restarted(&mut adverts, start, true).is_empty(), "both run");
        let later = start + Duration::from_secs(60);
        adverts.ended(1, later);
        assert_eq!(restarted(&mut adverts, later, true), [1]);
        assert!(restarted(&mut adverts, later, true).is_empty(), "it runs again");
        // A phone that connects over and over starts it once per gap.
        let soon = later + RESTART_GAP / 4;
        adverts.ended(1, soon);
        assert!(restarted(&mut adverts, soon, true).is_empty());
        assert_eq!(restarted(&mut adverts, later + RESTART_GAP, true), [1]);
        // Told to stop: neither its end nor a link's starts it, whichever comes first.
        adverts.ended(2, later);
        adverts.stopped(2);
        adverts.ended(2, later);
        adverts.link_ended(later);
        assert!(restarted(&mut adverts, later + Duration::from_secs(600), true).is_empty());
    }

    #[test]
    fn a_slot_the_controller_refuses_is_tried_again_later_or_when_a_link_ends() {
        let mut adverts = Adverts::default();
        let start = Instant::now();
        adverts.started(1, connectable(), start);
        let full = start + Duration::from_secs(60);
        adverts.ended(1, full);
        assert_eq!(restarted(&mut adverts, full, false), [1]);
        assert!(restarted(&mut adverts, full + RESTART_RETRY / 2, false).is_empty());
        assert_eq!(restarted(&mut adverts, full + RESTART_RETRY, false), [1]);
        let freed = full + RESTART_RETRY + RESTART_GAP * 2;
        adverts.link_ended(freed);
        assert_eq!(restarted(&mut adverts, freed, true), [1]);
        // A slot that runs is left alone when a link ends.
        adverts.link_ended(freed + RESTART_GAP);
        assert!(restarted(&mut adverts, freed + RESTART_GAP * 2, true).is_empty());
    }

    #[test]
    fn a_phone_that_connects_and_writes_nothing_is_found_after_its_time() {
        let now = Instant::now();
        let route = |silent_until| Route {
            packets: mpsc::sync_channel(1).0,
            confirms: mpsc::sync_channel(1).0,
            announced: false,
            link: None,
            silent_until,
        };
        let routes = HashMap::from([(1, route(Some(now + FIRST_PACKET_TIME))), (2, route(None))]);
        assert!(silent(&routes, now + FIRST_PACKET_TIME / 2).is_empty());
        assert_eq!(silent(&routes, now + FIRST_PACKET_TIME), [1]);
    }

    #[test]
    fn the_radio_s_failure_is_told_even_to_a_full_queue() {
        let (out, events) = mpsc::sync_channel(1);
        out.try_send(MediumEvent::Failed("the queue is full".into())).ok().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| tell_failure(&out, &AtomicBool::new(false), "event endpoint: gone".into()));
            std::thread::sleep(Duration::from_millis(100));
            events.recv().unwrap();
            let told = events.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(told, MediumEvent::Failed(why) if why == "event endpoint: gone"));
        });
        // A medium that is closing is not kept by a core that reads no more.
        out.try_send(MediumEvent::Failed("the queue is full".into())).ok().unwrap();
        tell_failure(&out, &AtomicBool::new(true), "event endpoint: gone".into());
    }
}
