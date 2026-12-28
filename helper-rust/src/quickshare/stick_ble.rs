// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The stick's Bluetooth as a second BLE medium for Quick Share: the radio service
//! owns the stick and runs its Bluetooth in its restricted worker; this is the core's end of it, over the service's pipe.
//!
//! The medium is opened only while something holds it ([`StickBle::hold`]: the device list without an adapter of the
//! computer's own, a send that goes over the stick, the receiver without an adapter of the computer's own) and let go
//! [`LET_GO_AFTER`] after nothing does. While it is open it scans: what it hears comes as the same [`Sighting`]s as the
//! computer's own scanner gives. A send opens a Weave link ([`StickBle::connect`]) and gets the same byte stream as over
//! the computer's adapter; the receiver ([`StickBle::receive`]) has its advertisements run on the stick and the Weave
//! links phones open to them served by the core's own Weave server, each as a byte stream handed to it as an RFCOMM
//! connection is. The Weave logic is the core's own ([`super::weave`]): the service only carries its packets.
//!
//! The service lets one connection own the stick's Bluetooth, so the core has one medium for the whole process
//! ([`StickBle::shared`]), which the sending half and the receiver share.
//!
//! The service is optional: without it, or without a stick whose Bluetooth it may use, the medium is simply
//! [`Availability::Unavailable`] and the computer's adapter is used as before.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use frankini_share_radio::client::Client;
use frankini_share_radio::protocol::{decode_bytes, parse_bluetooth_address, BleAdvertisement, BleState, BleStatus};
use serde_json::Value;
use tokio::io::DuplexStream;
use tokio::runtime::Handle;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use super::ble::{fast_init_beacon, Central, FastInitKind, GattEvent, FAST_INIT_UUID};
use super::scan::{Section, Sighting};
use super::weave;

use crate::BoxError;

/// How long the medium stays open once nothing holds it: a list closed and opened again does not pay the bring-up.
pub const LET_GO_AFTER: Duration = Duration::from_secs(30);
/// How long after a refusal (no stick, no service) the medium is asked for again while it is held.
const RETRY_AFTER: Duration = Duration::from_secs(15);
const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
const ASK_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a Weave link to a phone may take to open.
const LINK_TIMEOUT: Duration = Duration::from_secs(15);
/// The advertising slot of the wake beacon; the receiver's start after it.
const WAKE_SLOT: u8 = 0;
pub const FIRST_RECEIVER_SLOT: u8 = 1;
/// The name of the stick's GATT server: the product's, not the computer's.
pub const GATT_NAME: &str = "Fraŋkini Share";
/// Sightings kept for a listener that is behind; older ones are dropped (the next advertisement repeats them).
const SIGHTINGS: usize = 256;
/// Events of links not claimed yet (the service may report a link before it answers `ble.connect`), at most.
const EARLY: usize = 64;
/// Packets of one link that may wait for its Weave side: a phone's over many seconds, since it reads them as fast as the
/// conversation takes them, while a phone that never stops cannot fill the memory.
const LINK_BACKLOG: usize = 4096;
/// The AD structure type of service data with a 16-bit UUID.
const SERVICE_DATA_16: u8 = 0x16;

/// Whether the stick's Bluetooth can be used now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    /// Not held, or being opened.
    Idle,
    Ready {
        address: String,
        slots: u8,
        antenna: bool,
    },
    /// No service, no stick whose Bluetooth it may use, or it failed: why.
    Unavailable(String),
}

impl Availability {
    /// Ready and able to send: a stick whose Wi-Fi is on 2.4 GHz has no antenna for Bluetooth.
    pub fn usable(&self) -> bool {
        matches!(self, Availability::Ready { antenna: true, .. })
    }
}

/// How the core reaches the service: the named pipe, or an in-memory session in tests.
pub type Connect = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<(Client, mpsc::Receiver<(String, Value)>)>> + Send>>
        + Send
        + Sync,
>;

/// The pipe of the installed service ([`frankini_share_radio::protocol::PIPE_NAME`]).
pub fn connect_to_service() -> Connect {
    connect_to(frankini_share_radio::protocol::PIPE_NAME)
}

/// The pipe `name` (`\\.\pipe\...`) of a service registered under it, its owner checked as the installed service's
/// is: LocalSystem, the service itself.
pub fn connect_to(name: &str) -> Connect {
    let name: Arc<str> = name.into();
    Arc::new(move || {
        let name = name.clone();
        Box::pin(async move {
            #[cfg(windows)]
            {
                use frankini_share_radio::pipe::{connect, ServerCheck};
                let pipe = connect(&name, ServerCheck::for_this_build())?;
                let (client, _hello, events) = Client::start(pipe).await?;
                Ok((client, events))
            }
            #[cfg(not(windows))]
            {
                let _ = name;
                Err(io::Error::new(io::ErrorKind::NotFound, "the radio service runs on Windows only"))
            }
        })
    })
}

/// A link's way back to its owner.
struct Route {
    packets: mpsc::Sender<Vec<u8>>,
    opened: Option<oneshot::Sender<Result<u16, String>>>,
}

/// One advertisement of the receiver on the stick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickAdvert {
    pub slot: u8,
    pub uuid: u16,
    pub data: Vec<u8>,
    pub extended: bool,
    pub connectable: bool,
}

impl StickAdvert {
    fn advertisement(&self) -> BleAdvertisement {
        BleAdvertisement {
            slot: self.slot,
            uuid: self.uuid,
            data: self.data.clone(),
            extended: self.extended,
            connectable: self.connectable,
        }
    }
}

type Log = Arc<dyn Fn(String) + Send + Sync>;

/// What the receiver asked for: its advertisements, and where the BLE sockets phones open go.
struct Incoming {
    adverts: Vec<StickAdvert>,
    connections: mpsc::Sender<DuplexStream>,
    log: Log,
}

#[derive(Default)]
struct Links {
    routes: HashMap<u16, Route>,
    /// Events for links not claimed yet, in order.
    early: Vec<(String, Value)>,
}

struct Inner {
    handle: Handle,
    name: String,
    holders: AtomicUsize,
    held: watch::Sender<bool>,
    availability: watch::Sender<Availability>,
    client: Mutex<Option<Client>>,
    links: Mutex<Links>,
    sightings: broadcast::Sender<Sighting>,
    incoming: Mutex<Option<Incoming>>,
    /// How the medium reaches the service.
    service: Connect,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// The core's end of the stick's Bluetooth; cheap to clone. Its task ends when the last clone goes.
#[derive(Clone)]
pub struct StickBle {
    inner: Arc<Inner>,
    _task: Arc<TaskGuard>,
}

struct TaskGuard(JoinHandle<()>);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Keeps the medium open while it lives.
pub struct Hold {
    inner: Arc<Inner>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        if self.inner.holders.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.inner.held.send_replace(false);
        }
    }
}

/// The wake beacon while it runs on the stick; it stops when this is dropped.
pub struct Beacon {
    inner: Arc<Inner>,
    _hold: Hold,
}

impl Drop for Beacon {
    fn drop(&mut self) {
        if let Some(client) = lock(&self.inner.client).clone() {
            self.inner.handle.spawn(async move {
                let _ = client.ble_stop_advertising(WAKE_SLOT, ASK_TIMEOUT).await;
            });
        }
    }
}

/// The receiver's use of the stick, while it lives: its advertisements run and phones' BLE sockets are served.
pub struct Receiving {
    inner: Arc<Inner>,
    _hold: Hold,
}

impl Drop for Receiving {
    fn drop(&mut self) {
        let Some(incoming) = lock(&self.inner.incoming).take() else { return };
        if let Some(client) = lock(&self.inner.client).clone() {
            self.inner.handle.spawn(async move {
                for advert in incoming.adverts {
                    let _ = client.ble_stop_advertising(advert.slot, ASK_TIMEOUT).await;
                }
            });
        }
    }
}

impl StickBle {
    /// The process's medium, on the installed service: started on `handle` the first time.
    pub fn shared(handle: &Handle) -> StickBle {
        static SHARED: std::sync::OnceLock<StickBle> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| StickBle::start(handle, GATT_NAME, connect_to_service())).clone()
    }

    /// Starts the medium's task on `handle`; `name` is the name of the stick's GATT server.
    pub fn start(handle: &Handle, name: &str, connect: Connect) -> StickBle {
        Self::start_with(handle, name, connect, LET_GO_AFTER)
    }

    pub fn start_with(handle: &Handle, name: &str, connect: Connect, let_go: Duration) -> StickBle {
        let (held, wanted) = watch::channel(false);
        let inner = Arc::new(Inner {
            handle: handle.clone(),
            name: name.chars().filter(|c| !c.is_control()).take(32).collect::<String>(),
            holders: AtomicUsize::new(0),
            held,
            availability: watch::channel(Availability::Idle).0,
            client: Mutex::new(None),
            links: Mutex::new(Links::default()),
            sightings: broadcast::channel(SIGHTINGS).0,
            incoming: Mutex::new(None),
            service: connect.clone(),
        });
        let task = handle.spawn(run(Arc::downgrade(&inner), wanted, connect, let_go));
        StickBle { inner, _task: Arc::new(TaskGuard(task)) }
    }

    /// How the medium reaches the radio service: for other requests of the same service (a hotspot's firewall rule).
    pub fn service(&self) -> Connect {
        self.inner.service.clone()
    }

    /// Keeps the medium open (and scanning) while the returned value lives.
    pub fn hold(&self) -> Hold {
        hold(&self.inner)
    }

    pub fn availability(&self) -> Availability {
        self.inner.availability.borrow().clone()
    }

    /// Waits up to `limit` for the medium to be ready or known to be unavailable, and says which.
    pub async fn settled(&self, limit: Duration) -> Availability {
        let mut changes = self.inner.availability.subscribe();
        let _ = tokio::time::timeout(limit, changes.wait_for(|a| *a != Availability::Idle)).await;
        self.availability()
    }

    /// Receives over the stick while the returned value lives: `adverts` run on the stick (again after every open), and
    /// each BLE socket a phone opens goes to `connections` as a byte stream. `log` hears the Weave server's lines.
    pub fn receive(
        &self,
        adverts: Vec<StickAdvert>,
        connections: mpsc::Sender<DuplexStream>,
        log: impl Fn(String) + Send + Sync + 'static,
    ) -> Receiving {
        let hold = self.hold();
        *lock(&self.inner.incoming) = Some(Incoming { adverts, connections, log: Arc::new(log) });
        if let Some(client) = lock(&self.inner.client).clone() {
            let inner = self.inner.clone();
            self.inner.handle.spawn(async move { advertise(&inner, &client).await });
        }
        Receiving { inner: self.inner.clone(), _hold: hold }
    }

    /// What the stick hears while it is open.
    pub fn sightings(&self) -> broadcast::Receiver<Sighting> {
        self.inner.sightings.subscribe()
    }

    /// Sends the wake beacon (`kind`) from the stick until the returned value is dropped.
    pub async fn wake(&self, kind: FastInitKind) -> Result<Beacon, BoxError> {
        let hold = self.hold();
        let client = self.ready_client().await?;
        let beacon = fast_init_beacon(kind, crate::quickshare::crypto::random::<10>()?);
        let advertisement = BleAdvertisement {
            slot: WAKE_SLOT,
            uuid: FAST_INIT_UUID,
            data: beacon,
            extended: false,
            connectable: false,
        };
        client.ble_advertise(&advertisement, ASK_TIMEOUT).await.map_err(|e| e.message)?;
        Ok(Beacon { inner: self.inner.clone(), _hold: hold })
    }

    async fn ready_client(&self) -> Result<Client, BoxError> {
        match self.settled(OPEN_TIMEOUT).await {
            Availability::Ready { .. } => {
                lock(&self.inner.client).clone().ok_or_else(|| "the radio service went away".into())
            }
            Availability::Unavailable(why) => Err(why.into()),
            Availability::Idle => Err("the stick's Bluetooth did not open in time".into()),
        }
    }

    /// Opens a BLE socket to the phone's GATT server at `address` over the stick, as [`super::gatt_client::connect`]
    /// does over the computer's adapter, and returns the byte stream of the Nearby conversation. The medium stays
    /// open while the stream lives.
    pub async fn connect(
        &self,
        address: u64,
        log: impl Fn(String) + Send + Sync + 'static,
    ) -> Result<DuplexStream, BoxError> {
        let hold = self.hold();
        let client = self.ready_client().await?;
        // Phones advertise from random addresses.
        let link = client.ble_connect(address, true, ASK_TIMEOUT).await.map_err(|e| e.message)?;
        let (opened, open) = oneshot::channel();
        let (packets, incoming) = mpsc::channel(LINK_BACKLOG);
        let early = {
            let mut links = lock(&self.inner.links);
            links.routes.insert(link, Route { packets, opened: Some(opened) });
            let (mine, others): (Vec<_>, Vec<_>) =
                std::mem::take(&mut links.early).into_iter().partition(|(_, data)| link_of(data) == Some(link));
            links.early = others;
            mine
        };
        for (name, data) in early {
            route_link_event(&self.inner, &name, &data);
        }
        let sink = StickLink { inner: self.inner.clone(), client, link, _hold: hold };
        let max_packet = match tokio::time::timeout(LINK_TIMEOUT, open).await {
            Ok(Ok(Ok(size))) => size,
            Ok(Ok(Err(why))) => return Err(format!("the stick could not connect to the phone: {why}").into()),
            Ok(Err(_)) => return Err("the radio service went away".into()),
            Err(_) => return Err("the stick did not connect to the phone in time".into()),
        };
        log(format!("connected over the stick's Bluetooth (packets up to {max_packet} bytes)"));
        weave::connect_client(sink, incoming, usize::from(max_packet), log).await
    }
}

fn hold(inner: &Arc<Inner>) -> Hold {
    if inner.holders.fetch_add(1, Ordering::SeqCst) == 0 {
        // Held again: an earlier refusal is asked about again rather than taken as the answer.
        inner.availability.send_if_modified(|a| {
            let refused = matches!(a, Availability::Unavailable(_));
            if refused {
                *a = Availability::Idle;
            }
            refused
        });
        inner.held.send_replace(true);
    }
    Hold { inner: inner.clone() }
}

/// Runs the receiver's advertisements on the stick.
async fn advertise(inner: &Inner, client: &Client) {
    let adverts: Vec<StickAdvert> = lock(&inner.incoming).as_ref().map(|i| i.adverts.clone()).unwrap_or_default();
    for advert in adverts {
        if let Err(e) = client.ble_advertise(&advert.advertisement(), ASK_TIMEOUT).await {
            let log = lock(&inner.incoming).as_ref().map(|i| i.log.clone());
            if let Some(log) = log {
                log(format!("the stick's advertisement on slot {} did not start: {}", advert.slot, e.message));
            }
        }
    }
}

/// A phone opened Weave link `link` to us: served by the core's Weave server, whose byte stream goes to the receiver.
/// Nobody receiving: the link is let go.
fn serve_incoming(inner: &Arc<Inner>, client: &Client, link: u16, max_packet: u16) {
    let receiving = lock(&inner.incoming).as_ref().map(|i| (i.connections.clone(), i.log.clone()));
    let Some((connections, log)) = receiving else {
        let client = client.clone();
        inner.handle.spawn(async move {
            let _ = client.ble_close_link(link, ASK_TIMEOUT).await;
        });
        return;
    };
    let (packets, mut incoming) = mpsc::channel::<Vec<u8>>(LINK_BACKLOG);
    lock(&inner.links).routes.insert(link, Route { packets, opened: None });
    // The phone's packets are its writes to the Weave characteristic, as Windows reports them for the adapter.
    let (writes, events) = super::ble::gatt_events();
    let max_value = usize::from(max_packet);
    // The stick serves each phone on a link of its own: the link is the device.
    let central = Central(format!("stick link {link}"));
    inner.handle.spawn(async move {
        while let Some(bytes) = incoming.recv().await {
            if writes.send(GattEvent::Write { central: central.clone(), bytes, max_value }).await.is_err() {
                return;
            }
        }
    });
    let hold = hold(inner);
    let sink = StickLink { inner: inner.clone(), client: client.clone(), link, _hold: hold };
    inner.handle.spawn(weave::serve(events, sink, connections, move |line| log(line)));
}

/// One Weave link on the stick: [`weave::PacketSink`] for the core's Weave writer. Dropping it closes the link.
struct StickLink {
    inner: Arc<Inner>,
    client: Client,
    link: u16,
    _hold: Hold,
}

impl weave::PacketSink for StickLink {
    /// Blocks until the phone took the packet; called from the Weave writer's own thread.
    fn send(&self, packet: &[u8]) -> Result<(), BoxError> {
        self.inner.handle.block_on(self.client.ble_send(self.link, packet, ASK_TIMEOUT)).map_err(|e| e.message.into())
    }
}

impl weave::CentralSink for StickLink {
    /// The link leads to the one device its Weave server serves.
    fn send_to(&self, _central: &Central, packet: &[u8]) -> Result<(), BoxError> {
        weave::PacketSink::send(self, packet)
    }
}

impl Drop for StickLink {
    fn drop(&mut self) {
        lock(&self.inner.links).routes.remove(&self.link);
        let (client, link) = (self.client.clone(), self.link);
        self.inner.handle.spawn(async move {
            let _ = client.ble_close_link(link, ASK_TIMEOUT).await;
        });
    }
}

fn link_of(data: &Value) -> Option<u16> {
    data["link"].as_u64().and_then(|l| u16::try_from(l).ok())
}

/// A sighting of the stick as the computer's scanner reports one: the service data as the AD structure it came in.
pub fn sighting_of(data: &Value) -> Option<Sighting> {
    let address = parse_bluetooth_address(data["address"].as_str()?)?;
    let uuid = u16::try_from(data["uuid"].as_u64()?).ok()?;
    let service = decode_bytes(data["data"].as_str()?, frankini_share_radio::link::MAX_SERVICE_DATA)?;
    let rssi = i16::try_from(data["rssi"].as_i64()?).ok()?;
    let mut section = uuid.to_le_bytes().to_vec();
    section.extend_from_slice(&service);
    Some(Sighting {
        address,
        rssi,
        connectable: data["connectable"].as_bool()?,
        name: None,
        sections: vec![Section { kind: SERVICE_DATA_16, data: section }],
    })
}

/// An event about a link, to its route; `false` when no route has claimed it.
fn route_link_event(inner: &Inner, name: &str, data: &Value) -> bool {
    let Some(link) = link_of(data) else { return true };
    let mut links = lock(&inner.links);
    let Some(route) = links.routes.get_mut(&link) else { return false };
    match name {
        "ble.link" => {
            let size = data["maxPacket"].as_u64().and_then(|s| u16::try_from(s).ok()).unwrap_or(20);
            if let Some(opened) = route.opened.take() {
                let _ = opened.send(Ok(size));
            }
        }
        "ble.linkClosed" => {
            let why = data["reason"].as_str().map(|r| crate::peer_text::clean(r, 200)).unwrap_or_default();
            if let Some(opened) = route.opened.take() {
                let _ = opened.send(Err(why));
            }
            // The stream ends when its packets do.
            links.routes.remove(&link);
        }
        "ble.packet" => {
            if let Some(packet) =
                data["data"].as_str().and_then(|d| decode_bytes(d, frankini_share_radio::link::MAX_WEAVE_PACKET))
            {
                // A packet that finds no room ends the link: the stream would go on with a hole in it, and waiting would
                // hold up the events of every other link.
                if let Err(mpsc::error::TrySendError::Full(_)) = route.packets.try_send(packet) {
                    links.routes.remove(&link);
                }
            }
        }
        _ => {}
    }
    true
}

fn availability_of(status: &BleStatus) -> Availability {
    match status.state {
        BleState::On => Availability::Ready {
            address: status.address.clone().unwrap_or_default(),
            slots: status.slots.unwrap_or(0),
            antenna: status.antenna,
        },
        BleState::Failed => Availability::Unavailable(
            status.error.as_ref().map_or_else(|| "the stick's Bluetooth failed".into(), |e| e.message.clone()),
        ),
        BleState::Off | BleState::Starting => Availability::Idle,
    }
}

/// The medium's life: connected and open while held, closed after the let-go time.
async fn run(inner: std::sync::Weak<Inner>, mut wanted: watch::Receiver<bool>, connect: Connect, let_go: Duration) {
    loop {
        // Not held: nothing to do until it is.
        if wanted.wait_for(|held| *held).await.is_err() {
            return;
        }
        let Some(me) = inner.upgrade() else { return };
        let connected = connect().await;
        let (client, events) = match connected {
            Ok(connected) => connected,
            Err(e) => {
                me.availability.send_replace(Availability::Unavailable(format!("no radio service: {e}")));
                drop(me);
                tokio::time::sleep(RETRY_AFTER).await;
                continue;
            }
        };
        serve(&me, client, events, &mut wanted, let_go).await;
        *lock(&me.client) = None;
        lock(&me.links).routes.clear();
        // A refusal stays known (a send asks for it); an open medium that ended is idle again.
        me.availability.send_if_modified(|a| {
            let open = matches!(a, Availability::Ready { .. });
            if open {
                *a = Availability::Idle;
            }
            open
        });
    }
}

/// One connection to the service: opens the medium, routes its events, and closes it when it is no longer held.
async fn serve(
    me: &Arc<Inner>,
    client: Client,
    mut events: mpsc::Receiver<(String, Value)>,
    wanted: &mut watch::Receiver<bool>,
    let_go: Duration,
) {
    let name = if me.name.trim().is_empty() { "Frankini Share" } else { me.name.as_str() };
    let opened = client.ble_open(name, None, OPEN_TIMEOUT).await;
    match opened.ok() {
        Some(status) if status.state == BleState::On => {
            // The client first: whoever waits for the medium to be ready (`ready_client`) takes it as soon as the
            // availability says so, and found none ("the radio service went away") when this was the other way round.
            *lock(&me.client) = Some(client.clone());
            me.availability.send_replace(availability_of(&status));
            let _ = client.ble_scan(true, ASK_TIMEOUT).await;
            advertise(me, &client).await;
        }
        _ => {
            let why = client.ble_status(ASK_TIMEOUT).await.ok().and_then(|s| s.error).map(|e| e.message);
            me.availability.send_replace(Availability::Unavailable(
                why.unwrap_or_else(|| "no stick whose Bluetooth may be used".into()),
            ));
            // Asked again later, as long as it is held.
            let _ = tokio::time::timeout(RETRY_AFTER, wanted.wait_for(|held| !*held)).await;
            return;
        }
    }
    let mut let_go_at: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            event = events.recv() => {
                let Some((name, data)) = event else { return };
                match name.as_str() {
                    "ble.status" => {
                        // Status events may arrive after the answer to the open (a late `starting`): only `on` (an
                        // antenna change), `off` and `failed` count.
                        if let Ok(status) = serde_json::from_value::<BleStatus>(data) {
                            match status.state {
                                BleState::On => {
                                    me.availability.send_replace(availability_of(&status));
                                }
                                BleState::Off | BleState::Failed => {
                                    me.availability.send_replace(availability_of(&status));
                                    return;
                                }
                                BleState::Starting => {}
                            }
                        }
                    }
                    "ble.sighting" => {
                        if let Some(sighting) = sighting_of(&data) {
                            let _ = me.sightings.send(sighting);
                        }
                    }
                    "ble.link" | "ble.linkClosed" | "ble.packet" => {
                        if !route_link_event(me, &name, &data) {
                            let mut links = lock(&me.links);
                            if links.early.len() >= EARLY {
                                links.early.remove(0);
                            }
                            links.early.push((name, data));
                        }
                    }
                    "ble.incoming" => {
                        let size = data["maxPacket"].as_u64().and_then(|s| u16::try_from(s).ok()).unwrap_or(20);
                        if let Some(link) = link_of(&data) {
                            serve_incoming(me, &client, link, size);
                        }
                    }
                    _ => {}
                }
            }
            changed = wanted.changed() => {
                if changed.is_err() {
                    return;
                }
                let_go_at = (!*wanted.borrow()).then(|| tokio::time::Instant::now() + let_go);
            }
            () = async { tokio::time::sleep_until(let_go_at.expect("the branch runs only while `let_go_at` is set (its `if`)")).await }, if let_go_at.is_some() => {
                let _ = client.ble_close(ASK_TIMEOUT).await;
                me.availability.send_replace(Availability::Idle);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests;
