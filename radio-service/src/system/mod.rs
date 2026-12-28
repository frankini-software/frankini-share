// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The real machine, behind [`crate::hardware::Hardware`]:
//!
//! - [`pnp`]: the sticks Windows sees, and how their Wi-Fi interface and Bluetooth function are bound;
//! - [`arrivals`]: sticks plugged in that are not themselves yet (driver-CD mode, a loader without its firmware);
//! - [`setup`]: taking and releasing one interface with SetupAPI;
//! - [`notify`]: USB arrivals and removals;
//! - [`awdl0`]: the Wintun adapter and its network settings;
//! - [`scm`]: the worker's service;
//! - [`worker`]: the worker itself (its own process), with [`ble_part`], its Bluetooth part;
//! - [`package`]: the driver package, signed and staged by the installer;
//! - [`state`]: what the broker keeps about this computer.
//!
//! The broker side ([`SystemHardware`]) never parses data from the air: it starts the worker when AWDL or the stick's
//! Bluetooth is wanted and stops it when neither is, checks it, tells it what to run, copies awdl0's packets between
//! Wintun and the worker's pipe, and Weave packets between the worker and the client that owns the stick's Bluetooth,
//! after checking their form only.

pub mod arrivals;
pub mod awdl0;
pub mod ble_part;
pub mod firewall;
pub mod fsq0;
pub mod handoff;
pub mod notify;
pub mod package;
pub mod pnp;
pub mod registration;
pub mod scm;
// The folders' rules, which other programs of the product use without the machine, reached from here too.
pub use crate::secure_dir;
pub mod setup;
pub mod state;
pub mod worker;
pub mod worker_log;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::mpsc;

use crate::hardware::{
    AwdlCounters, AwdlLink, Binding, BleCommand, BleReport, BleSighting, BleSink, BleUp, Hardware, HwError, KnownMacs,
    Notices, Seen, Store, Taken, WlanLink, WlanReport, WlanRequest, WlanSink,
};
use crate::link::{
    address_bytes, address_value, plausible_ipv4, plausible_ipv6, read_frame, write_frame, Frame, FromWorker, ToWorker,
};
use crate::pipe::{check_worker, PipeFactory, CLIENT_ACCESS};
use crate::protocol::{AwdlPeer, ErrorCode, Level, Model};
use crate::registration::{Names, Registration};
use crate::sid::service_sid;
use state::Machine;

/// How long the worker has to connect, and then to bring the stick up (a stick in driver-CD mode is switched first,
/// up to 15 s, then its firmware is loaded).
const WORKER_CONNECT: Duration = Duration::from_secs(30);
const WORKER_UP: Duration = Duration::from_secs(60);
/// How long the worker has to close its pipe once asked to stop, before its service is stopped, and how long its
/// service then has; both shorter once the broker itself is stopping ([`crate::radio::STOP_TIME`] holds both).
const WORKER_STOP: Duration = Duration::from_secs(5);
const WORKER_SERVICE_STOP: Duration = Duration::from_secs(10);
const WORKER_STOP_SOON: Duration = Duration::from_secs(3);
const WORKER_SERVICE_STOP_SOON: Duration = Duration::from_secs(5);
/// Why a call fails once the broker is stopping.
const STOPPING: &str = "the service is stopping";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// A call waiting for the worker's answer: where the answer goes, while it waits.
type Waiting<T> = Mutex<Option<std_mpsc::Sender<Result<T, String>>>>;

/// What the worker reports, kept for the machine's calls; filled by the relay task that reads the worker's pipe.
/// Each lock is held alone, only to look or to set ([`SystemHardware`] says how all the locks go together).
#[derive(Default)]
struct Relay {
    /// awdl0's Wintun session while AWDL runs: packets from peers go there.
    awdl0: Mutex<Option<Arc<wintun::Session>>>,
    peers: Mutex<Vec<AwdlPeer>>,
    /// AWDL stopped by itself, with this reason.
    awdl_failed: Mutex<Option<String>>,
    /// The channel AWDL moved to since it started, if it did.
    channel: Mutex<Option<u8>>,
    /// Waiting for AWDL to come up.
    up: Waiting<[u8; 6]>,
    /// Waiting for the stick's MAC address (read_mac).
    mac: Waiting<[u8; 6]>,
    /// Where the stick's Bluetooth reports go while it is open.
    ble: Mutex<Option<BleSink>>,
    /// Waiting for the stick's Bluetooth to come up.
    ble_up: Waiting<BleUp>,
    /// Waiting for the answers to the advertising and scanning commands, in their order, which is the answers'. A command
    /// whose call waits no more keeps its place, or its late answer would be taken for the next one's.
    answers: Mutex<VecDeque<std_mpsc::Sender<Option<String>>>>,
    /// Waiting for the peer of a link to take a packet, by link; kept, as above, until the worker says how it went or
    /// the link ends, and until then the link takes no other packet.
    sends: Mutex<HashMap<u16, std_mpsc::Sender<bool>>>,
    /// The worker ended, with this reason.
    ended: Mutex<Option<String>>,
    /// awdl0's traffic since AWDL started.
    traffic: Mutex<AwdlCounters>,
    /// The join of the stick's Wi-Fi, while one runs: what the worker reports goes there.
    wlan: Mutex<Option<Arc<WlanJoin>>>,
    /// Where the AWDL layer's log lines go: the broker's log.
    notices: Arc<Mutex<Option<Notices>>>,
    /// Those lines, paced again, of the known kinds only, peers numbered ([`worker_log::BrokerLog`]).
    log: Mutex<worker_log::BrokerLog>,
    /// The calls that hold the worker ([`WorkerUse`]): while one does, the worker is not stopped as idle.
    users: AtomicUsize,
}

/// Packets on their way to the worker, at most.
const PACKET_QUEUE: usize = 512;

/// The way to the worker. Its orders have a queue of their own and go before the packets, so that no amount of packets
/// loses or delays one: a stop above all. That queue needs no bound: each order comes from a call on the machine, and
/// the clients' calls are few ([`crate::session`]).
#[derive(Clone)]
struct WorkerIn {
    orders: mpsc::UnboundedSender<ToWorker>,
    packets: mpsc::Sender<Frame<ToWorker>>,
}

/// The other end of [`WorkerIn`], which the pipe's writer reads.
struct WorkerOut {
    orders: mpsc::UnboundedReceiver<ToWorker>,
    packets: mpsc::Receiver<Frame<ToWorker>>,
}

impl WorkerIn {
    fn new() -> (WorkerIn, WorkerOut) {
        let (orders, orders_out) = mpsc::unbounded_channel();
        let (packets, packets_out) = mpsc::channel(PACKET_QUEUE);
        (WorkerIn { orders, packets }, WorkerOut { orders: orders_out, packets: packets_out })
    }

    fn tell(&self, order: ToWorker) -> Result<(), HwError> {
        self.orders.send(order).map_err(|_| HwError::new(ErrorCode::WorkerFailed, "the worker is gone"))
    }
}

impl WorkerOut {
    /// The next frame for the worker; none once nobody can send one any more.
    async fn next(&mut self) -> Option<Frame<ToWorker>> {
        tokio::select! {
            biased;
            Some(order) = self.orders.recv() => Some(Frame::Control(order)),
            Some(packet) = self.packets.recv() => Some(packet),
            else => None,
        }
    }
}

/// The worker's way in, its reports, and a call's hold on it.
type HeldWorker<'a> = (WorkerIn, Arc<Relay>, WorkerUse<'a>);

/// A call's hold on the worker, from [`SystemHardware::worker_for`] to the end of the call: the worker is not stopped
/// as idle between its start and the moment the call has recorded what it runs there. Let go, the worker is stopped
/// if nothing runs on it.
struct WorkerUse<'a> {
    hardware: &'a SystemHardware,
    relay: Arc<Relay>,
}

impl<'a> WorkerUse<'a> {
    fn new(hardware: &'a SystemHardware, relay: &Arc<Relay>) -> WorkerUse<'a> {
        relay.users.fetch_add(1, Ordering::SeqCst);
        WorkerUse { hardware, relay: relay.clone() }
    }
}

impl Drop for WorkerUse<'_> {
    fn drop(&mut self) {
        self.relay.users.fetch_sub(1, Ordering::SeqCst);
        self.hardware.worker_idle();
    }
}

/// What the worker reports about a join that its consumer acts on, in the order the worker reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JoinUp {
    channel: u8,
    address: [u8; 4],
    prefix: u8,
    gateway: [u8; 4],
}

/// Reports of one join waiting for its consumer, at most: a worker that reports faster has its extra reports dropped.
const JOIN_QUEUE: usize = 8;

/// Where one join is, as its consumer sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JoinState {
    /// No lease yet.
    Waiting,
    /// fsq0 is there with this address.
    Up(std::net::Ipv4Addr),
}

/// What the consumer does with a lease the worker reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JoinStep {
    /// A renewal that kept the address: nothing.
    Ignore,
    /// A lease from another gateway than the phone announced: not the network asked for; the join ends.
    Refuse,
    /// fsq0 made (again) with the lease.
    MakeFsq0,
}

fn join_step(state: JoinState, up: &JoinUp, announced: std::net::Ipv4Addr) -> JoinStep {
    let address = std::net::Ipv4Addr::from(up.address);
    match state {
        _ if std::net::Ipv4Addr::from(up.gateway) != announced => JoinStep::Refuse,
        JoinState::Up(current) if current == address => JoinStep::Ignore,
        _ => JoinStep::MakeFsq0,
    }
}

/// One join of the stick's Wi-Fi as the broker carries it: fsq0 made when the worker has a lease, packets both ways,
/// fsq0 removed when the join is down. The worker's reports go to one consumer thread of the join, in their order;
/// its state ([`join_step`]) decides what each does. The worker's packets are copied, never parsed beyond their form.
struct WlanJoin {
    sink: WlanSink,
    /// The gateway the phone announced: a lease with another one is not the network asked for.
    gateway: std::net::Ipv4Addr,
    guid: u128,
    /// The broker's loaded Wintun.
    wintun: wintun::Wintun,
    to_worker: WorkerIn,
    fsq0: Mutex<Option<fsq0::Fsq0>>,
    /// Packets dropped on their way to Windows or to the worker (full queues).
    dropped: std::sync::atomic::AtomicU64,
    /// The consumer's queue; gone once the join is ending.
    reports: Mutex<Option<std_mpsc::SyncSender<JoinUp>>>,
    /// Why the join ends, once it does: told to the owner when there is a reason (none when the broker stopped it).
    ending: Mutex<Option<Option<String>>>,
    consumer: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// The service's runtime, entered by the consumer: what the reports set off runs there.
    runtime: tokio::runtime::Handle,
}

impl WlanJoin {
    /// The join, with its consumer running.
    fn start(
        sink: WlanSink,
        gateway: std::net::Ipv4Addr,
        guid: u128,
        wintun: wintun::Wintun,
        to_worker: WorkerIn,
        runtime: tokio::runtime::Handle,
    ) -> Result<Arc<WlanJoin>, HwError> {
        let (reports, queue) = std_mpsc::sync_channel(JOIN_QUEUE);
        let join = Arc::new(WlanJoin {
            sink,
            gateway,
            guid,
            wintun,
            to_worker,
            fsq0: Mutex::new(None),
            dropped: std::sync::atomic::AtomicU64::new(0),
            reports: Mutex::new(Some(reports)),
            ending: Mutex::new(None),
            consumer: Mutex::new(None),
            runtime,
        });
        let consuming = join.clone();
        let consumer = std::thread::Builder::new()
            .name("fsq0-join".into())
            .spawn(move || consuming.consume(queue))
            .map_err(|e| HwError::new(ErrorCode::Failed, format!("the join's thread: {e}")))?;
        *lock(&join.consumer) = Some(consumer);
        Ok(join)
    }

    /// The worker has a lease: queued for the consumer.
    fn report(&self, up: JoinUp) {
        let reports = lock(&self.reports).clone();
        if let Some(reports) = reports {
            if reports.try_send(up).is_err() {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// The join ends, `why` told to the owner when there is one: the consumer stops at its next step and removes fsq0.
    fn finish(&self, why: Option<String>) {
        lock(&self.ending).get_or_insert(why);
        lock(&self.reports).take();
    }

    /// Waits until the consumer has ended (fsq0 is removed then). Whoever else waits meanwhile does so on the lock,
    /// which the consumer never takes.
    fn wait(&self) {
        if let Some(consumer) = lock(&self.consumer).take() {
            let _ = consumer.join();
        }
    }

    fn consume(&self, queue: std_mpsc::Receiver<JoinUp>) {
        let _runtime = self.runtime.enter();
        let mut state = JoinState::Waiting;
        let told = loop {
            let next = queue.recv();
            if let Some(why) = lock(&self.ending).clone() {
                break why;
            }
            let Ok(up) = next else { break None };
            match join_step(state, &up, self.gateway) {
                JoinStep::Ignore => {}
                JoinStep::Refuse => {
                    let _ = self.to_worker.tell(ToWorker::WlanStop);
                    break Some("the network's gateway is not the one the phone announced".into());
                }
                JoinStep::MakeFsq0 => match self.make(&up) {
                    Ok(address) => state = JoinState::Up(address),
                    Err(why) => {
                        let _ = self.to_worker.tell(ToWorker::WlanStop);
                        break Some(why);
                    }
                },
            }
        };
        lock(&self.fsq0).take();
        lock(&self.reports).take();
        if let Some(why) = told {
            (self.sink)(WlanReport::Down(why));
        }
    }

    /// fsq0 made with the lease `up` (the one before removed first), and Windows' packets on it sent to the worker.
    fn make(&self, up: &JoinUp) -> Result<std::net::Ipv4Addr, String> {
        let (address, gateway) = (std::net::Ipv4Addr::from(up.address), std::net::Ipv4Addr::from(up.gateway));
        lock(&self.fsq0).take();
        let adapter = fsq0::Fsq0::create(&self.wintun, self.guid, address, up.prefix)
            .map_err(|e| format!("fsq0 could not be made: {}", e.message))?;
        let link =
            WlanLink { interface_index: adapter.index, address, prefix: up.prefix, gateway, channel: up.channel };
        // Windows to the worker: only IPv4 from our own address (Windows also sends IPv6 and other traffic to any
        // adapter). Ends when the session is shut down (fsq0 removed).
        let session = adapter.session.clone();
        let to_worker = self.to_worker.clone();
        let _ = std::thread::Builder::new().name("fsq0-out".into()).spawn(move || {
            while let Ok(packet) = session.receive_blocking() {
                let bytes = packet.bytes().to_vec();
                if !plausible_ipv4(&bytes) || bytes[12..16] != address.octets() {
                    continue;
                }
                if let Err(mpsc::error::TrySendError::Closed(_)) = to_worker.packets.try_send(Frame::Ipv4(bytes)) {
                    break;
                }
            }
        });
        *lock(&self.fsq0) = Some(adapter);
        (self.sink)(WlanReport::Up(link));
        Ok(address)
    }

    /// A packet from the network, for Windows.
    fn packet(&self, packet: &[u8]) {
        let fsq0 = lock(&self.fsq0);
        let delivered = match (fsq0.as_ref(), u16::try_from(packet.len())) {
            (Some(adapter), Ok(size)) => match adapter.session.allocate_send_packet(size) {
                Ok(mut out) => {
                    out.bytes_mut().copy_from_slice(packet);
                    adapter.session.send_packet(out);
                    true
                }
                Err(_) => false,
            },
            _ => false,
        };
        if !delivered {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Relay {
    fn sink(&self) -> Option<BleSink> {
        lock(&self.ble).clone()
    }

    fn tell(&self, report: BleReport) {
        if let Some(sink) = self.sink() {
            sink(report);
        }
    }

    /// A line for the broker's log.
    fn notice(&self, level: Level, line: String) {
        let notices = lock(&self.notices).clone();
        if let Some(notices) = notices {
            notices(level, line);
        }
    }

    /// One frame from the worker.
    fn take(&self, frame: Frame<FromWorker>) {
        match frame {
            Frame::Packet(packet) => {
                lock(&self.traffic).from_air.count(&packet);
                let session = lock(&self.awdl0).clone();
                let delivered = match (session, u16::try_from(packet.len())) {
                    (Some(session), Ok(size)) => match session.allocate_send_packet(size) {
                        Ok(mut out) => {
                            out.bytes_mut().copy_from_slice(&packet);
                            session.send_packet(out);
                            true
                        }
                        Err(_) => false,
                    },
                    _ => false,
                };
                if !delivered {
                    lock(&self.traffic).dropped += 1;
                }
            }
            Frame::Weave { link, packet } => self.tell(BleReport::Packet { link, packet }),
            Frame::Ipv4(packet) => {
                let join = lock(&self.wlan).clone();
                if let Some(join) = join {
                    join.packet(&packet);
                }
            }
            Frame::Control(message) => match message {
                FromWorker::Up { mac } => {
                    if let Some(waiting) = lock(&self.up).take() {
                        let _ = waiting.send(Ok(mac));
                    }
                }
                FromWorker::Mac { mac, reason } => {
                    if let Some(waiting) = lock(&self.mac).take() {
                        let _ = waiting.send(mac.ok_or_else(|| reason.unwrap_or_default()));
                    }
                }
                FromWorker::Channel { channel } => *lock(&self.channel) = Some(channel),
                FromWorker::Peers { peers } => *lock(&self.peers) = peers,
                FromWorker::Failed { reason } => {
                    let waiting = lock(&self.up).take();
                    match waiting {
                        Some(waiting) => {
                            let _ = waiting.send(Err(reason));
                        }
                        None => *lock(&self.awdl_failed) = Some(reason),
                    }
                }
                FromWorker::BleUp { address, slots, antenna } => {
                    if let Some(waiting) = lock(&self.ble_up).take() {
                        let _ = waiting.send(Ok(BleUp { address: address_value(address), slots, antenna }));
                    }
                }
                FromWorker::BleFailed { reason } => {
                    let waiting = lock(&self.ble_up).take();
                    match waiting {
                        Some(waiting) => {
                            let _ = waiting.send(Err(reason));
                        }
                        None => self.tell(BleReport::Failed(reason)),
                    }
                }
                FromWorker::BleAnswer { error } => {
                    if let Some(waiting) = lock(&self.answers).pop_front() {
                        let _ = waiting.send(error);
                    }
                }
                FromWorker::BleSent { link, ok } => {
                    if let Some(waiting) = lock(&self.sends).remove(&link) {
                        let _ = waiting.send(ok);
                    }
                }
                FromWorker::BleAntenna { on } => self.tell(BleReport::Antenna(on)),
                FromWorker::WlanUp { bssid: _, channel, address, prefix, gateway } => {
                    // Making fsq0 takes a moment: the join's own consumer does it, in the order of the reports.
                    let join = lock(&self.wlan).clone();
                    if let Some(join) = join {
                        join.report(JoinUp { channel, address, prefix, gateway });
                    }
                }
                FromWorker::Log { line } => {
                    let lines = lock(&self.log).take(&line, std::time::Instant::now());
                    for line in lines {
                        self.notice(Level::Info, line);
                    }
                }
                FromWorker::StillOn { reason } => {
                    self.notice(Level::Warn, format!("the stick was not powered off: {reason}"));
                }
                FromWorker::WlanDown { reason } => {
                    let join = lock(&self.wlan).take();
                    if let Some(join) = join {
                        join.finish(Some(reason));
                    }
                }
                FromWorker::Dropped { to_air, from_air } => {
                    let mut traffic = lock(&self.traffic);
                    traffic.worker_dropped_to_air = to_air;
                    traffic.worker_dropped_from_air = from_air;
                }
                FromWorker::BleSighting { address, random, rssi, connectable, extended, uuid, data } => {
                    self.tell(BleReport::Sighting(BleSighting {
                        address: address_value(address),
                        random,
                        rssi,
                        connectable,
                        extended,
                        uuid,
                        data,
                    }))
                }
                FromWorker::BleIncoming { link, slot, max_packet } => {
                    self.tell(BleReport::Incoming { link, slot, max_packet })
                }
                FromWorker::BleLink { link, max_packet } => self.tell(BleReport::Link { link, max_packet }),
                FromWorker::BleLinkClosed { link, reason } => {
                    if let Some(waiting) = lock(&self.sends).remove(&link) {
                        let _ = waiting.send(false);
                    }
                    self.tell(BleReport::LinkClosed { link, reason });
                }
            },
        }
    }

    /// Whoever waits for the stick to come up, or for its address, waits no more.
    fn give_up(&self, why: &str) {
        let up = lock(&self.up).take();
        let mac = lock(&self.mac).take();
        for waiting in up.into_iter().chain(mac) {
            let _ = waiting.send(Err(why.to_string()));
        }
        if let Some(waiting) = lock(&self.ble_up).take() {
            let _ = waiting.send(Err(why.to_string()));
        }
    }

    /// The worker is gone: everyone waiting is answered, and both parts learn why.
    fn end(&self, why: String) {
        *lock(&self.ended) = Some(why.clone());
        self.give_up(&why);
        lock(&self.answers).clear();
        lock(&self.sends).clear();
        if lock(&self.awdl0).is_some() {
            *lock(&self.awdl_failed) = Some(why.clone());
        }
        let sink = lock(&self.ble).take();
        if let Some(sink) = sink {
            sink(BleReport::Failed(why.clone()));
        }
        let join = lock(&self.wlan).take();
        if let Some(join) = join {
            join.finish(Some(why));
        }
    }
}

/// The worker while it runs, for one stick.
struct WorkerRun {
    instance: String,
    /// The worker's process id, as the pipe's client check found it: opened only to hand the worker the ESP32
    /// board's serial port.
    pid: u32,
    to_worker: WorkerIn,
    relay: Arc<Relay>,
    writer: tokio::task::JoinHandle<()>,
    /// Ends when the worker closes its end of the pipe.
    reader: tokio::task::JoinHandle<()>,
}

/// When each stick was last restarted for not coming up, until it does.
#[derive(Default)]
struct Restarts(HashMap<String, Instant>);

impl Restarts {
    /// How long before a stick is restarted again: one that a restart does not help is left alone.
    const AGAIN: Duration = Duration::from_secs(5 * 60);

    /// Whether `instance` may be restarted `now`, which then counts as done.
    fn begin(&mut self, instance: &str, now: Instant) -> bool {
        if self.0.get(instance).is_some_and(|last| now.duration_since(*last) < Self::AGAIN) {
            return false;
        }
        self.0.insert(instance.to_string(), now);
        true
    }

    fn came_up(&mut self, instance: &str) {
        self.0.remove(instance);
    }
}

/// The real machine.
///
/// **Locks.** Two are held across other work, and are taken before any other: `worker_start` (a start or an end of the
/// worker, which wait for its service and its pipe) and `ble_commands` (a command and its answer); no call takes both.
/// Every other lock, here, in [`Relay`] and in [`WlanJoin`], is held alone: a call that needs two things reads one, lets
/// it go, and reads the other, and no sink is called with one held. What `worker` holds changes under `worker_start`
/// only.
pub struct SystemHardware {
    /// The folder of the service's files: `wintun.dll`, the firmware and the shipped driver package.
    resources: PathBuf,
    /// Who this service is: its worker's service and pipe, and its firewall rules' names.
    names: Names,
    /// The program the firewall rules let in: the registration's listener.
    listener: PathBuf,
    runtime: tokio::runtime::Handle,
    machine_path: PathBuf,
    macs: Mutex<KnownMacs>,
    wintun: Mutex<Option<wintun::Wintun>>,
    worker: Mutex<Option<WorkerRun>>,
    /// One start of the worker at a time; the worker's own lock is not held while it starts.
    worker_start: Mutex<()>,
    /// The last join of the stick's Wi-Fi: a new one waits until its fsq0 is removed.
    last_join: Mutex<Option<Arc<WlanJoin>>>,
    awdl0: Mutex<Option<awdl0::Awdl0>>,
    /// The medium's commands with an answer go one at a time.
    ble_commands: Mutex<()>,
    /// The broker is stopping ([`Hardware::interrupt`]).
    stopping: tokio::sync::watch::Sender<bool>,
    arrivals: arrivals::Arrivals,
    restarts: Mutex<Restarts>,
    notices: Arc<Mutex<Option<Notices>>>,
}

impl SystemHardware {
    /// `resources` is `<install>\radio`; `registration` says who this service is. Must be called inside the
    /// service's runtime.
    pub fn new(resources: PathBuf, registration: &Registration) -> SystemHardware {
        let notices = Arc::new(Mutex::new(None));
        SystemHardware {
            arrivals: arrivals::Arrivals::new(resources.join("firmware").join("aic8800"), Arc::clone(&notices)),
            resources,
            names: registration.names.clone(),
            listener: registration.listener.clone(),
            runtime: tokio::runtime::Handle::current(),
            machine_path: secure_dir::Chain::of(&registration.names.folder).radio().join("machine.json"),
            macs: Mutex::new(KnownMacs::default()),
            wintun: Mutex::new(None),
            worker: Mutex::new(None),
            worker_start: Mutex::new(()),
            last_join: Mutex::new(None),
            awdl0: Mutex::new(None),
            ble_commands: Mutex::new(()),
            stopping: tokio::sync::watch::channel(false).0,
            restarts: Mutex::default(),
            notices,
        }
    }

    /// The stick `instance` did not come up, with `error`: one whose firmware a new opening does not start again is
    /// restarted. It then leaves the bus and arrives as when it is plugged in.
    fn restart_if_stuck(&self, instance: &str, error: &HwError) {
        let stuck = matches!(error.code, ErrorCode::StickFailed | ErrorCode::StickTimeout)
            && pnp::keeps_running(instance)
            && pnp::is_present(instance);
        // With the worker still there, its other part has the stick open.
        if !stuck || self.is_stopping() || self.running().is_some() {
            return;
        }
        if !lock(&self.restarts).begin(instance, Instant::now()) {
            return;
        }
        let (level, line) = match setup::restart(instance) {
            Ok(()) => (Level::Info, "a stick that did not come up was restarted, as if plugged in again".to_string()),
            Err(e) => (Level::Warn, format!("a stick that did not come up could not be restarted: {}", e.message)),
        };
        let notices = lock(&self.notices).clone();
        if let Some(notices) = notices {
            notices(level, line);
        }
    }

    fn machine(&self) -> Machine {
        Machine::load(&self.machine_path)
    }

    /// fsq0's GUID: fixed for this computer, made the first time.
    fn wlan_guid(&self) -> Result<u128, HwError> {
        let mut machine = self.machine();
        if let Some(guid) = machine.wlan_guid() {
            return Ok(guid);
        }
        // SAFETY: CoCreateGuid fills a GUID from the system's random source.
        let guid = unsafe { windows::Win32::System::Com::CoCreateGuid() }
            .map_err(|e| HwError::new(ErrorCode::Failed, e.message()))?
            .to_u128();
        machine.wlan_guid = Some(format!("{guid:032x}"));
        machine.save(&self.machine_path).map_err(|e| HwError::new(ErrorCode::Failed, format!("machine.json: {e}")))?;
        Ok(guid)
    }

    /// awdl0's GUID: fixed for this computer, made the first time.
    fn adapter_guid(&self) -> Result<u128, HwError> {
        let mut machine = self.machine();
        if let Some(guid) = machine.guid() {
            return Ok(guid);
        }
        // SAFETY: CoCreateGuid fills a GUID from the system's random source.
        let guid = unsafe { windows::Win32::System::Com::CoCreateGuid() }
            .map_err(|e| HwError::new(ErrorCode::Failed, e.message()))?
            .to_u128();
        machine.adapter_guid = Some(format!("{guid:032x}"));
        machine.save(&self.machine_path).map_err(|e| HwError::new(ErrorCode::Failed, format!("machine.json: {e}")))?;
        Ok(guid)
    }

    /// Wintun, loaded once for the broker's life.
    fn wintun(&self) -> Result<wintun::Wintun, HwError> {
        let mut loaded = lock(&self.wintun);
        if loaded.is_none() {
            *loaded = Some(awdl0::load_wintun(&self.resources)?);
        }
        loaded.clone().ok_or_else(|| HwError::new(ErrorCode::Internal, "wintun is not loaded"))
    }

    fn is_stopping(&self) -> bool {
        *self.stopping.borrow()
    }

    fn stopping_error() -> HwError {
        HwError::new(ErrorCode::Unavailable, STOPPING)
    }

    /// Puts a call's wait for the worker in `slot`; it is answered at once when the worker has ended or the broker is
    /// stopping, whoever answers those waiting having perhaps come by just before.
    fn wait_in<T>(&self, relay: &Relay, slot: &Waiting<T>) -> std_mpsc::Receiver<Result<T, String>> {
        let (waiting, answer) = std_mpsc::channel();
        *lock(slot) = Some(waiting);
        let ended = lock(&relay.ended).clone();
        if let Some(why) = ended.or_else(|| self.is_stopping().then(|| STOPPING.to_string())) {
            if let Some(waiting) = lock(slot).take() {
                let _ = waiting.send(Err(why));
            }
        }
        answer
    }

    /// Starts the worker's service and waits for it on the private pipe; returns the pipe's halves and the worker's
    /// process id (the pipe's client, checked). A worker still running from a broker that ended is stopped first: it
    /// would not connect to this one.
    async fn start_worker(
        worker: String,
        pipe: String,
    ) -> Result<(ReadHalf<NamedPipeServer>, WriteHalf<NamedPipeServer>, u32), HwError> {
        let worker_sid = service_sid(&worker);
        let sddl = format!("O:SYG:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;{CLIENT_ACCESS:#x};;;{worker_sid})");
        let failed = |e: std::io::Error| HwError::new(ErrorCode::WorkerFailed, format!("the worker's pipe: {e}"));
        let mut factory = PipeFactory::new(&pipe, &sddl).map_err(failed)?;
        let server = factory.create().map_err(failed)?;
        let start = move || scm::stop(&worker, WORKER_SERVICE_STOP).and_then(|()| scm::start(&worker));
        tokio::task::spawn_blocking(start).await.map_err(|e| HwError::new(ErrorCode::Internal, e.to_string()))??;
        tokio::time::timeout(WORKER_CONNECT, server.connect())
            .await
            .map_err(|_| HwError::new(ErrorCode::WorkerFailed, "the worker did not connect"))?
            .map_err(failed)?;
        let pid = check_worker(&server, &worker_sid)
            .map_err(|reason| HwError::new(ErrorCode::WorkerFailed, format!("the worker was refused: {reason}")))?;
        let (read, write) = tokio::io::split(server);
        Ok((read, write, pid))
    }

    /// The running worker for the stick `instance`, started if needed, and the use of it the caller holds until it
    /// has recorded what it runs there. A worker runs for one stick: another is `busy` while anything runs on it.
    fn worker_for(&self, instance: &str) -> Result<HeldWorker<'_>, HwError> {
        // Starts one after the other; the worker's lock is taken only to look and to set, so the calls that only read
        // the running worker never wait for a start. The worker looked at here stays the one there is until this
        // lock is let go, and only a call that holds it (`WorkerUse`) sets something running on it.
        let _one_start = lock(&self.worker_start);
        if self.is_stopping() {
            return Err(Self::stopping_error());
        }
        let current = lock(&self.worker)
            .as_ref()
            .map(|run| (run.instance.eq_ignore_ascii_case(instance), run.to_worker.clone(), run.relay.clone()));
        if let Some((same_stick, to_worker, relay)) = current {
            let ended = lock(&relay.ended).is_some();
            if !ended && same_stick {
                let used = WorkerUse::new(self, &relay);
                return Ok((to_worker, relay, used));
            }
            if !ended && !self.nothing_runs(&relay) {
                return Err(HwError::new(ErrorCode::Busy, "the worker drives another stick"));
            }
        }
        let ended = lock(&self.worker).take();
        // A worker that ended, or runs nothing for its stick any more, is cleaned up before a new one starts.
        if let Some(old) = ended {
            self.end_worker(old);
        }
        let (mut read, mut write, pid) = self
            .runtime
            .block_on(async {
                let mut stopping = self.stopping.subscribe();
                tokio::select! {
                    started = Self::start_worker(self.names.worker.clone(), self.names.worker_pipe()) => started,
                    _ = stopping.wait_for(|s| *s) => Err(Self::stopping_error()),
                }
            })
            .inspect_err(|_| self.stop_worker())?;
        let relay = Arc::new(Relay { notices: self.notices.clone(), ..Relay::default() });
        let (to_worker, mut outgoing) = WorkerIn::new();
        let writer = self.runtime.spawn(async move {
            while let Some(frame) = outgoing.next().await {
                if write_frame(&mut write, &frame).await.is_err() {
                    break;
                }
            }
        });
        let reading = relay.clone();
        let reader = self.runtime.spawn(async move {
            let why = loop {
                match read_frame::<_, FromWorker>(&mut read).await {
                    Ok(Some(frame)) => reading.take(frame),
                    Ok(None) => break "the worker ended".to_string(),
                    Err(e) => break format!("the worker broke the link: {e}"),
                }
            };
            reading.end(why);
        });
        *lock(&self.worker) = Some(WorkerRun {
            instance: instance.to_string(),
            pid,
            to_worker: to_worker.clone(),
            relay: relay.clone(),
            writer,
            reader,
        });
        let used = WorkerUse::new(self, &relay);
        Ok((to_worker, relay, used))
    }

    fn read_mac_now(&self, instance: &str) -> Result<[u8; 6], HwError> {
        // The ESP32 board says its address in the firmware's handshake, which the broker makes itself: the worker
        // never opens a board's port.
        if crate::link::on_serial_port(instance) {
            let info =
                frankini_radio::esp32::handshake(instance).map_err(|e| HwError::new(ErrorCode::BoardNotReady, e))?;
            lock(&self.macs).learn(instance, info.mac);
            return Ok(info.mac);
        }
        let (to_worker, relay, _in_use) = self.worker_for(instance)?;
        let answer = self.wait_in(&relay, &relay.mac);
        let read = to_worker.tell(ToWorker::ReadMac { instance: instance.to_string() }).and_then(|()| {
            match answer.recv_timeout(MAC_READ) {
                Ok(Ok(mac)) => Ok(mac),
                Ok(Err(reason)) if reason.contains("in use") || reason.contains("another stick") => {
                    Err(HwError::new(ErrorCode::Busy, reason))
                }
                Ok(Err(reason)) => Err(HwError::new(ErrorCode::StickFailed, reason)),
                Err(_) => Err(HwError::new(ErrorCode::StickTimeout, "the stick's address was not read in time")),
            }
        });
        lock(&relay.mac).take();
        self.worker_idle();
        if let Ok(mac) = read {
            lock(&self.macs).learn(instance, mac);
        }
        read
    }

    fn awdl_start_now(&self, instance: &str, channel: Option<u8>) -> Result<AwdlLink, HwError> {
        self.awdl_stop()?;
        let guid = self.adapter_guid()?;
        let wintun = self.wintun()?;
        let (to_worker, relay, _in_use) = self.worker_for(instance)?;
        *lock(&relay.awdl_failed) = None;
        *lock(&relay.channel) = None;
        let up = self.wait_in(&relay, &relay.up);
        // The ESP32 board's serial port, opened here and handed to the worker (it may not open it itself).
        let port = match crate::link::on_serial_port(instance) {
            true => {
                let pid = lock(&self.worker).as_ref().map(|run| run.pid);
                let pid = pid.ok_or_else(|| HwError::new(ErrorCode::WorkerFailed, "the worker is gone"))?;
                let handed = handoff::worker_process(pid)
                    .and_then(|process| handoff::hand_serial_port(instance, &process).map(|value| (value, process)));
                if handed.is_err() {
                    lock(&relay.up).take();
                    self.worker_idle();
                }
                Some(handed?)
            }
            false => None,
        };
        let start = ToWorker::Start { instance: instance.to_string(), channel, port: port.as_ref().map(|(p, _)| *p) };
        let told = to_worker.tell(start);
        if let (Err(_), Some((value, process))) = (&told, &port) {
            handoff::take_back(process, *value);
        }
        let started = told.and_then(|()| match up.recv_timeout(WORKER_UP) {
            Ok(Ok(mac)) => Ok(mac),
            Ok(Err(reason)) => Err(HwError::new(ErrorCode::StickFailed, reason)),
            Err(_) => Err(HwError::new(ErrorCode::StickTimeout, "the stick did not come up in time")),
        });
        let mac = match started {
            Ok(mac) => mac,
            Err(e) => {
                lock(&relay.up).take();
                let _ = to_worker.tell(ToWorker::AwdlStop);
                self.worker_idle();
                return Err(e);
            }
        };
        lock(&self.macs).learn(instance, mac);
        let adapter = match awdl0::Awdl0::create(&wintun, guid, mac) {
            Ok(adapter) => adapter,
            Err(e) => {
                let _ = to_worker.tell(ToWorker::AwdlStop);
                self.worker_idle();
                return Err(e);
            }
        };
        let link = AwdlLink { interface_index: adapter.index, address: adapter.address };
        // AirDrop's two inbound rules, on awdl0 alone (it stays Public): made again each time, so that they follow the
        // installed core and no older, wider copy remains.
        let rules = firewall::ensure(&firewall::airdrop_rules(&self.names, &self.listener));
        if let Err(why) = rules {
            let _ = to_worker.tell(ToWorker::AwdlStop);
            drop(adapter);
            self.worker_idle();
            return Err(HwError::new(ErrorCode::InterfaceFailed, why));
        }
        lock(&relay.peers).clear();
        *lock(&relay.traffic) = AwdlCounters::default();
        *lock(&relay.awdl0) = Some(adapter.session.clone());
        // Windows to the worker: packets awdl0 is given to send. Ends when the session is shut down (awdl0 removed).
        let session = adapter.session.clone();
        let counting = relay.clone();
        let _ = std::thread::Builder::new().name("awdl0-out".into()).spawn(move || {
            while let Ok(packet) = session.receive_blocking() {
                let bytes = packet.bytes().to_vec();
                // Windows also hands the adapter IPv4: it does not go to AWDL, and is not counted.
                if !plausible_ipv6(&bytes) {
                    continue;
                }
                lock(&counting.traffic).to_air.count(&bytes);
                if to_worker.packets.blocking_send(Frame::Packet(bytes)).is_err() {
                    lock(&counting.traffic).dropped += 1;
                    break;
                }
            }
        });
        *lock(&self.awdl0) = Some(adapter);
        Ok(link)
    }

    /// The running worker, if any.
    fn running(&self) -> Option<(WorkerIn, Arc<Relay>)> {
        lock(&self.worker).as_ref().map(|run| (run.to_worker.clone(), run.relay.clone()))
    }

    /// Whether no part runs on the worker of `relay` and no call holds it.
    fn nothing_runs(&self, relay: &Relay) -> bool {
        let awdl = lock(&self.awdl0).is_some();
        let ble = relay.sink().is_some();
        let ble_coming_up = lock(&relay.ble_up).is_some();
        let wlan = lock(&relay.wlan).is_some();
        relay.users.load(Ordering::SeqCst) == 0 && !awdl && !ble && !ble_coming_up && !wlan
    }

    /// Stops the worker once nothing runs on it. Under the start's lock, so a worker is never started while the one
    /// before it is still ending.
    fn worker_idle(&self) {
        let _one_start = lock(&self.worker_start);
        if self.running().is_some_and(|(_, relay)| self.nothing_runs(&relay)) {
            let run = lock(&self.worker).take();
            if let Some(run) = run {
                self.end_worker(run);
            }
        }
    }

    /// Asks the worker to stop and waits until it has closed its end of the pipe (it ends then), at most
    /// [`WORKER_STOP`] (or [`WORKER_STOP_SOON`]); then its service is stopped whatever it did. Returns once this side's
    /// pipe is closed too (both tasks that held its halves have ended), so the next worker's pipe, the first of its
    /// name, can be made.
    fn end_worker(&self, mut run: WorkerRun) {
        let _ = run.to_worker.tell(ToWorker::Stop);
        let wait = if self.is_stopping() { WORKER_STOP_SOON } else { WORKER_STOP };
        let closed = self.runtime.block_on(async { tokio::time::timeout(wait, &mut run.reader).await });
        if closed.is_err() {
            run.reader.abort();
            let _ = self.runtime.block_on(&mut run.reader);
        }
        run.writer.abort();
        let _ = self.runtime.block_on(run.writer);
        self.stop_worker();
    }

    fn stop_worker(&self) {
        let wait = if self.is_stopping() { WORKER_SERVICE_STOP_SOON } else { WORKER_SERVICE_STOP };
        let _ = scm::stop(&self.names.worker, wait);
    }

    fn ble_command_within(&self, command: BleCommand, wait: Duration) -> Result<(), HwError> {
        let (to_worker, relay) = self
            .running()
            .filter(|(_, relay)| relay.sink().is_some())
            .ok_or_else(|| HwError::new(ErrorCode::Unavailable, "the stick's Bluetooth is not open"))?;
        let message = match command {
            BleCommand::Connect { link, address, random } => {
                return to_worker.tell(ToWorker::BleConnect { link, address: address_bytes(address), random });
            }
            BleCommand::CloseLink(link) => {
                if let Some(waiting) = lock(&relay.sends).remove(&link) {
                    let _ = waiting.send(false);
                }
                return to_worker.tell(ToWorker::BleCloseLink { link });
            }
            BleCommand::Advertise(a) => ToWorker::BleAdvertise {
                slot: a.slot,
                uuid: a.uuid,
                data: a.data,
                extended: a.extended,
                connectable: a.connectable,
            },
            BleCommand::StopAdvertising(slot) => ToWorker::BleStopAdvertising { slot },
            BleCommand::Scan(on) => ToWorker::BleScan { on },
        };
        let _one_at_a_time = lock(&self.ble_commands);
        let (waiting, answer) = std_mpsc::channel();
        lock(&relay.answers).push_back(waiting);
        to_worker.tell(message)?;
        match answer.recv_timeout(wait) {
            Ok(None) => Ok(()),
            Ok(Some(reason)) => Err(HwError::new(ErrorCode::StickFailed, reason)),
            Err(_) => Err(HwError::new(ErrorCode::StickTimeout, "the stick's Bluetooth did not answer")),
        }
    }

    fn ble_send_within(&self, link: u16, packet: &[u8], wait: Duration) -> Result<(), HwError> {
        let (to_worker, relay) =
            self.running().ok_or_else(|| HwError::new(ErrorCode::Unavailable, "the stick's Bluetooth is not open"))?;
        let (waiting, taken) = std_mpsc::channel();
        {
            let mut sends = lock(&relay.sends);
            if sends.contains_key(&link) {
                return Err(HwError::new(ErrorCode::Busy, "a packet is already on its way on this link"));
            }
            sends.insert(link, waiting);
        }
        if to_worker.packets.blocking_send(Frame::Weave { link, packet: packet.to_vec() }).is_err() {
            lock(&relay.sends).remove(&link);
            return Err(HwError::new(ErrorCode::WorkerFailed, "the worker is gone"));
        }
        match taken.recv_timeout(wait) {
            Ok(true) => Ok(()),
            Ok(false) => Err(HwError::new(ErrorCode::PeerRefused, "the phone did not take the packet")),
            Err(_) => Err(HwError::new(ErrorCode::PeerRefused, "the phone did not take the packet in time")),
        }
    }
}

/// How long the stick's Bluetooth has to come up (its firmware is sent first), an advertising or scanning command to
/// be done, and the peer of a link to take a packet.
const BLE_UP: Duration = Duration::from_secs(30);
/// How long the read of a stick's address may take (power-on, efuse, power-off).
const MAC_READ: Duration = Duration::from_secs(15);
const BLE_ANSWER: Duration = Duration::from_secs(5);
const BLE_SEND: Duration = Duration::from_secs(10);

impl Hardware for SystemHardware {
    fn model_of(&self, instance: &str) -> Option<Model> {
        pnp::model_of_instance(instance)
    }

    fn kind(&self) -> &'static str {
        "system"
    }

    fn set_notices(&self, notices: Notices) {
        *lock(&self.notices) = Some(notices);
    }

    fn interrupt(&self) {
        self.stopping.send_replace(true);
        if let Some((_, relay)) = self.running() {
            relay.give_up(STOPPING);
        }
    }

    fn scan(&self) -> Result<Vec<Seen>, HwError> {
        let staged = self.machine().staged_inf;
        let scan = pnp::scan(staged.as_deref())?;
        self.arrivals.take_in(&scan, staged.as_deref());
        let found = scan.sticks;
        let mut macs = lock(&self.macs);
        macs.keep(found.iter().map(|f| f.instance.as_str()));
        Ok(found
            .into_iter()
            .map(|f| Seen {
                wifi_mac: macs.of(&f.instance),
                bluetooth_address: f
                    .bluetooth
                    .as_deref()
                    .filter(|_| f.bluetooth_binding == Binding::Other)
                    .and_then(pnp::windows_bluetooth_address),
                cd_mode: false,
                instance: f.instance,
                model: f.model,
                binding: f.binding,
                bluetooth: f.bluetooth_binding,
            })
            .collect())
    }

    /// Binds the Wi-Fi part (required), then the Bluetooth part: a Bluetooth part that cannot be taken stays with
    /// Windows, and the scan shows it so.
    fn bind(&self, instance: &str) -> Result<(), HwError> {
        let stick = pnp::stick(instance)?;
        // A board without a driver package of ours is taken once its firmware answers as ours.
        if !stick.model.needs_driver_package() {
            if stick.binding != Binding::Ours {
                return Err(HwError::new(
                    ErrorCode::BoardNotReady,
                    "Windows has no driver on the board's serial link yet",
                ));
            }
            return frankini_radio::esp32::handshake(instance)
                .map(|_| ())
                .map_err(|e| HwError::new(ErrorCode::BoardNotReady, e));
        }
        let staged = self
            .machine()
            .staged_inf
            .ok_or_else(|| HwError::new(ErrorCode::DriverMissing, "the driver package is not installed"))?;
        let wifi = stick
            .wifi
            .ok_or_else(|| HwError::new(ErrorCode::StickNotReady, "Windows has not listed the stick's Wi-Fi part"))?;
        let inf = package::staged_path(&staged);
        setup::take(&wifi, &inf).map_err(|e| e.named(ErrorCode::TakeFailed))?;
        if let Some(bluetooth) = stick.bluetooth {
            let _ = setup::take(&bluetooth, &inf);
        }
        Ok(())
    }

    /// Gives both parts back; the Wi-Fi part's failure is the one reported.
    fn unbind(&self, instance: &str) -> Result<(), HwError> {
        let stick = pnp::stick(instance)?;
        // Nothing was bound: the board's serial link stays on Windows' driver.
        if !stick.model.needs_driver_package() {
            return Ok(());
        }
        let bluetooth = match stick.bluetooth.filter(|_| stick.bluetooth_binding == Binding::Ours) {
            Some(bluetooth) => setup::release(&bluetooth).map_err(|e| e.named(ErrorCode::ReleaseFailed)),
            None => Ok(()),
        };
        let wifi = stick
            .wifi
            .ok_or_else(|| HwError::new(ErrorCode::StickNotReady, "Windows has not listed the stick's Wi-Fi part"))?;
        setup::release(&wifi).map_err(|e| e.named(ErrorCode::ReleaseFailed))?;
        bluetooth
    }

    /// Joins with the stick's Wi-Fi: the worker takes the Wi-Fi part from AWDL (stopped here first, awdl0 with it),
    /// and its reports go to `sink` through the relay.
    fn wlan_join(&self, instance: &str, request: WlanRequest, sink: WlanSink) -> Result<(), HwError> {
        if crate::link::on_serial_port(instance) {
            return Err(HwError::new(ErrorCode::Unavailable, "the ESP32 radio cannot join a network"));
        }
        self.wlan_stop()?;
        self.awdl_stop()?;
        // A join that ended by itself (the worker said so, or ended): its fsq0 is gone before a new one is made.
        let earlier = lock(&self.last_join).take();
        if let Some(earlier) = earlier {
            earlier.finish(None);
            earlier.wait();
        }
        let guid = self.wlan_guid()?;
        let wintun = self.wintun()?;
        let (to_worker, relay, _in_use) = self.worker_for(instance)?;
        let join = WlanJoin::start(sink, request.gateway, guid, wintun, to_worker.clone(), self.runtime.clone())?;
        *lock(&self.last_join) = Some(join.clone());
        *lock(&relay.wlan) = Some(join);
        let message = ToWorker::WlanJoin {
            instance: instance.to_string(),
            ssid: request.ssid,
            passphrase: request.passphrase,
            channel: request.channel,
        };
        if let Err(e) = to_worker.tell(message) {
            let join = lock(&relay.wlan).take();
            if let Some(join) = join {
                join.finish(None);
                join.wait();
            }
            self.worker_idle();
            return Err(e);
        }
        Ok(())
    }

    /// Ends the join, if one runs, and waits until its fsq0 is removed. The worker is let go after a join that ended by
    /// itself too: the relay took that one away when the worker said so.
    fn wlan_stop(&self) -> Result<(), HwError> {
        let Some((to_worker, relay)) = self.running() else { return Ok(()) };
        let join = lock(&relay.wlan).take();
        if let Some(join) = join {
            let _ = to_worker.tell(ToWorker::WlanStop);
            join.finish(None);
            join.wait();
        }
        self.worker_idle();
        Ok(())
    }

    /// Reads the stick's Wi-Fi MAC address through the worker (which powers the Wi-Fi on for the read and off again),
    /// unless the worker drives another stick or the stick's Wi-Fi is in use: then it is busy, and read later.
    fn read_mac(&self, instance: &str) -> Result<[u8; 6], HwError> {
        self.read_mac_now(instance).inspect_err(|e| self.restart_if_stuck(instance, e))
    }

    fn awdl_channel(&self) -> Option<u8> {
        self.running().and_then(|(_, relay)| *lock(&relay.channel))
    }

    fn awdl_start(&self, instance: &str, channel: Option<u8>) -> Result<AwdlLink, HwError> {
        self.awdl_start_now(instance, channel)
            .inspect(|_| lock(&self.restarts).came_up(instance))
            .inspect_err(|e| self.restart_if_stuck(instance, e))
    }

    fn awdl_stop(&self) -> Result<(), HwError> {
        let Some(adapter) = lock(&self.awdl0).take() else { return Ok(()) };
        if let Some((to_worker, relay)) = self.running() {
            lock(&relay.awdl0).take();
            lock(&relay.peers).clear();
            let _ = to_worker.tell(ToWorker::AwdlStop);
        }
        drop(adapter);
        self.worker_idle();
        Ok(())
    }

    fn awdl_peers(&self) -> Vec<AwdlPeer> {
        if lock(&self.awdl0).is_none() {
            return Vec::new();
        }
        self.running().map(|(_, relay)| lock(&relay.peers).clone()).unwrap_or_default()
    }

    fn awdl_counters(&self) -> Option<AwdlCounters> {
        if lock(&self.awdl0).is_none() {
            return None;
        }
        self.running().map(|(_, relay)| *lock(&relay.traffic))
    }

    fn awdl_check(&self) -> Result<(), HwError> {
        if lock(&self.awdl0).is_none() {
            return Ok(());
        }
        let Some((_, relay)) = self.running() else {
            return Err(HwError::new(ErrorCode::WorkerFailed, "the worker is not running"));
        };
        let failed = lock(&relay.awdl_failed).clone();
        let ended = lock(&relay.ended).clone();
        failed.or(ended).map_or(Ok(()), |why| Err(HwError::new(ErrorCode::StickFailed, why)))
    }

    fn ble_open(
        &self,
        instance: &str,
        name: &str,
        advertisement: Option<&[u8]>,
        sink: BleSink,
    ) -> Result<BleUp, HwError> {
        let (to_worker, relay, _in_use) = self.worker_for(instance)?;
        *lock(&relay.ble) = Some(sink);
        let up = self.wait_in(&relay, &relay.ble_up);
        let message = ToWorker::BleOpen {
            instance: instance.to_string(),
            name: name.to_string(),
            advertisement: advertisement.map(<[u8]>::to_vec),
        };
        let opened = to_worker.tell(message).and_then(|()| match up.recv_timeout(BLE_UP) {
            Ok(Ok(up)) => Ok(up),
            Ok(Err(reason)) => Err(HwError::new(ErrorCode::StickFailed, reason)),
            Err(_) => Err(HwError::new(ErrorCode::StickTimeout, "the stick's Bluetooth did not come up in time")),
        });
        if opened.is_err() {
            lock(&relay.ble_up).take();
            lock(&relay.ble).take();
            let _ = to_worker.tell(ToWorker::BleClose);
            self.worker_idle();
        }
        opened
    }

    fn ble_command(&self, command: BleCommand) -> Result<(), HwError> {
        self.ble_command_within(command, BLE_ANSWER)
    }

    fn ble_send(&self, link: u16, packet: &[u8]) -> Result<(), HwError> {
        self.ble_send_within(link, packet, BLE_SEND)
    }

    fn hotspot_allow(&self, address: std::net::Ipv4Addr) -> Result<(), HwError> {
        let failed = |why: String| HwError::new(ErrorCode::InterfaceFailed, why);
        let interface = firewall::hosted_interface(address).map_err(failed)?.ok_or_else(|| {
            HwError::new(ErrorCode::InvalidRequest, "no Wi-Fi interface of this computer has that address")
        })?;
        firewall::ensure(&[firewall::hotspot_rule(&self.names, &self.listener, &interface, address)]).map_err(failed)
    }

    fn hotspot_close(&self) -> Result<(), HwError> {
        firewall::remove(&self.names.firewall_hotspot()).map_err(|why| HwError::new(ErrorCode::InterfaceFailed, why))
    }

    fn ble_close(&self) -> Result<(), HwError> {
        let Some((to_worker, relay)) = self.running() else { return Ok(()) };
        if lock(&relay.ble).take().is_none() {
            return Ok(());
        }
        lock(&relay.sends).clear();
        let _ = to_worker.tell(ToWorker::BleClose);
        self.worker_idle();
        Ok(())
    }
}

/// `setup driver-package install`: signs and stages the shipped package (stages it as it is when `signed`: its
/// catalog came signed), moves the taken sticks to it, and removes the previous package and certificate, and any left
/// from an earlier install whose removal had failed. The new package is in use by then: a removal that fails is said,
/// stays listed for the next install or the uninstall, and does not undo this one.
pub fn install_driver_package(
    resources: &Path,
    taken: &dyn Store,
    chain: &secure_dir::Chain,
    signed: bool,
) -> Result<(), HwError> {
    let (mut machine, previous) = package::install(&resources.join("driver"), chain, signed)?;
    let new_inf = machine.staged_inf.clone().unwrap_or_default();
    if previous.staged_inf.as_deref().is_some_and(|old| !old.eq_ignore_ascii_case(&new_inf)) {
        // Taken sticks move to the new package before the old one goes; when one cannot, the old package stays (the
        // stick still uses it) and remains listed as retired.
        let found = pnp::scan(previous.staged_inf.as_deref())?.sticks;
        let wanted: BTreeSet<String> = taken.load().into_keys().collect();
        let ours = |f: &&pnp::Found| f.model.needs_driver_package() && f.binding == Binding::Ours;
        for stick in found.iter().filter(|f| wanted.contains(&f.instance)).filter(ours) {
            if let Some(wifi) = &stick.wifi {
                setup::take(wifi, &package::staged_path(&new_inf))?;
            }
            if let Some(bluetooth) = stick.bluetooth.as_ref().filter(|_| stick.bluetooth_binding == Binding::Ours) {
                setup::take(bluetooth, &package::staged_path(&new_inf))?;
            }
        }
    }
    let path = chain.ensure().map_err(|e| HwError::new(ErrorCode::Failed, e.to_string()))?.join("machine.json");
    if let Err(e) = package::remove_retired(&mut machine, &path) {
        println!("the previous driver package stays for now: {}", e.message);
    }
    Ok(())
}

/// `setup driver-package remove`. `machine.json` names the packages and the certificates removed: it is read only from
/// a folder that is safe (`secure_dir`), or a planted one could have the uninstaller remove someone else's.
pub fn remove_driver_package(chain: &secure_dir::Chain) -> Result<(), HwError> {
    let folder = chain.ensure().map_err(|e| HwError::new(ErrorCode::Failed, e.to_string()))?;
    let path = folder.join("machine.json");
    let machine = Machine::load(&path);
    package::remove(&machine)?;
    let left = Machine { adapter_guid: machine.adapter_guid, wlan_guid: machine.wlan_guid, ..Machine::default() };
    left.save(&path).map_err(|e| HwError::new(ErrorCode::Failed, format!("machine.json: {e}")))
}

/// `setup release-all`: every part of a present stick that is on our driver goes back to Windows, whatever
/// `taken.json` says (a file is not trusted to decide what the uninstaller does: the bindings are), and the list is
/// emptied.
pub fn release_all(taken: &dyn Store) -> Result<(), HwError> {
    // Ours by the package's provider, which needs no file of ours.
    let scan = pnp::scan(None)?;
    let mut first_error = None;
    for loader in scan.loaders.iter().filter(|l| l.binding == Binding::Ours) {
        if let Err(e) = setup::release(&loader.instance) {
            first_error.get_or_insert(e);
        }
    }
    for stick in scan.sticks.iter().filter(|f| f.model.needs_driver_package()) {
        let wifi = stick.wifi.as_ref().filter(|_| stick.binding == Binding::Ours);
        let bluetooth = stick.bluetooth.as_ref().filter(|_| stick.bluetooth_binding == Binding::Ours);
        for part in wifi.into_iter().chain(bluetooth) {
            if let Err(e) = setup::release(part) {
                first_error.get_or_insert(e);
            }
        }
    }
    taken.save(&Taken::new()).map_err(|e| HwError::new(ErrorCode::Failed, format!("taken.json: {e}")))?;
    first_error.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up(address: [u8; 4], gateway: [u8; 4]) -> JoinUp {
        JoinUp { channel: 6, address, prefix: 24, gateway }
    }

    /// The machine with a worker running for `instance` (a worker that ends when asked to), under names no service has.
    fn with_worker(instance: &str, relay: Arc<Relay>) -> SystemHardware {
        let folder = std::env::temp_dir().join("frankini-share-radio-test-no-such-folder");
        let mut registration = Registration::of_this_build(&folder);
        registration.names.worker = "FrankiniShareTestNoSuchWorker".into();
        registration.names.pipe = format!(r"\\.\pipe\frankini-share-radio-test-{}", std::process::id());
        let hardware = SystemHardware::new(folder, &registration);
        let (to_worker, mut outgoing) = WorkerIn::new();
        *lock(&hardware.worker) = Some(WorkerRun {
            instance: instance.into(),
            pid: 0,
            to_worker,
            relay,
            writer: hardware.runtime.spawn(std::future::pending()),
            reader: hardware.runtime.spawn(async move {
                while !matches!(outgoing.next().await, None | Some(Frame::Control(ToWorker::Stop))) {}
            }),
        });
        hardware
    }

    #[tokio::test]
    async fn an_order_goes_before_any_number_of_packets() {
        let (to_worker, mut outgoing) = WorkerIn::new();
        while to_worker.packets.try_send(Frame::Ipv4(vec![0; 20])).is_ok() {}
        to_worker.tell(ToWorker::WlanStop).unwrap();
        to_worker.tell(ToWorker::Stop).unwrap();
        assert_eq!(outgoing.next().await, Some(Frame::Control(ToWorker::WlanStop)));
        assert_eq!(outgoing.next().await, Some(Frame::Control(ToWorker::Stop)));
        for _ in 0..PACKET_QUEUE {
            assert_eq!(outgoing.next().await, Some(Frame::Ipv4(vec![0; 20])));
        }
        drop(to_worker);
        assert_eq!(outgoing.next().await, None);
    }

    #[test]
    fn a_late_answer_is_not_taken_for_the_next_one_s() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _in_it = runtime.enter();
        let relay = Arc::new(Relay::default());
        let hardware = with_worker("USB\\A", relay.clone());
        *lock(&relay.ble) = Some(Arc::new(|_| {}));
        let at_once = Duration::from_millis(50);
        // The phone takes the first packet late: the link takes no other until then.
        assert_eq!(hardware.ble_send_within(1, &[1], at_once).unwrap_err().code, ErrorCode::PeerRefused);
        assert_eq!(hardware.ble_send_within(1, &[2], at_once).unwrap_err().code, ErrorCode::Busy);
        relay.take(Frame::Control(FromWorker::BleSent { link: 1, ok: true }));
        assert_eq!(hardware.ble_send_within(1, &[2], at_once).unwrap_err().code, ErrorCode::PeerRefused);
        // The answer to a command nobody waits for any more is the first one's, not the second's.
        let scan = |wait| hardware.ble_command_within(BleCommand::Scan(true), wait);
        assert_eq!(scan(at_once).unwrap_err().code, ErrorCode::StickTimeout);
        std::thread::scope(|scope| {
            let second = scope.spawn(|| scan(Duration::from_secs(30)));
            while lock(&relay.answers).len() < 2 {
                std::thread::yield_now();
            }
            relay.take(Frame::Control(FromWorker::BleAnswer { error: Some("the first one's".into()) }));
            relay.take(Frame::Control(FromWorker::BleAnswer { error: None }));
            assert_eq!(second.join().unwrap(), Ok(()));
        });
    }

    #[test]
    fn a_stopping_broker_waits_for_no_stick_and_starts_no_worker() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _in_it = runtime.enter();
        let relay = Arc::new(Relay::default());
        let hardware = with_worker("USB\\A", relay.clone());
        let waiting = hardware.wait_in(&relay, &relay.up);
        assert!(waiting.try_recv().is_err(), "the stick is coming up");
        hardware.interrupt();
        assert_eq!(waiting.try_recv(), Ok(Err(STOPPING.to_string())));
        // A call that comes to wait only now is answered too, and no worker is given to a new one.
        assert_eq!(hardware.wait_in(&relay, &relay.mac).try_recv(), Ok(Err(STOPPING.to_string())));
        assert_eq!(hardware.worker_for("USB\\A").err().unwrap().message, STOPPING);
    }

    #[test]
    fn a_join_that_ended_by_itself_leaves_no_worker_behind() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _in_it = runtime.enter();
        // The worker's `wlanDown` took the join away; then the join is stopped, as after every end.
        let relay = Arc::new(Relay::default());
        let hardware = with_worker("USB\\A", relay.clone());
        relay.take(Frame::Control(FromWorker::WlanDown { reason: "BeaconLoss".into() }));
        hardware.wlan_stop().unwrap();
        assert!(hardware.running().is_none());
    }

    #[test]
    fn a_worker_that_runs_nothing_gives_way_to_another_stick() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _in_it = runtime.enter();
        let relay = Arc::new(Relay::default());
        let hardware = with_worker("USB\\A", relay.clone());
        // Its Bluetooth is open: the other stick waits.
        *lock(&relay.ble) = Some(Arc::new(|_| {}));
        let refused = hardware.worker_for("USB\\B").err().unwrap();
        assert_eq!(refused.code, ErrorCode::Busy);
        assert!(hardware.running().is_some());
        // Nothing runs on it: it is ended (and here no service is there to start the next one).
        lock(&relay.ble).take();
        let started = hardware.worker_for("USB\\B").err().unwrap();
        assert_ne!(started.code, ErrorCode::Busy);
        assert!(hardware.running().is_none());
    }

    /// `call`, blocked on `held`, holds none of the locks `others` looks at.
    fn holds_nothing_while_it_waits<T: Send>(
        held: &Mutex<T>,
        call: impl FnOnce() + Send,
        others: impl FnOnce() -> bool,
    ) {
        std::thread::scope(|scope| {
            let guard = lock(held);
            scope.spawn(call);
            std::thread::sleep(Duration::from_millis(200));
            let free = others();
            drop(guard);
            assert!(free, "a lock is held while another is waited for");
        });
    }

    #[test]
    fn no_call_holds_one_lock_while_it_waits_for_another() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _in_it = runtime.enter();
        let relay = Arc::new(Relay::default());
        let hardware = with_worker("USB\\A", relay.clone());
        *lock(&relay.ble) = Some(Arc::new(|_| {}));
        let another = || assert!(hardware.worker_for("USB\\B").is_err());
        holds_nothing_while_it_waits(&hardware.awdl0, another, || hardware.worker.try_lock().is_ok());
        holds_nothing_while_it_waits(&relay.ended, another, || hardware.worker.try_lock().is_ok());
        let peers = || assert!(hardware.awdl_peers().is_empty());
        holds_nothing_while_it_waits(&hardware.worker, peers, || hardware.awdl0.try_lock().is_ok());
        let failed = || relay.take(Frame::Control(FromWorker::Failed { reason: "gone".into() }));
        holds_nothing_while_it_waits(&relay.awdl_failed, failed, || relay.up.try_lock().is_ok());
        holds_nothing_while_it_waits(&relay.mac, || relay.give_up(STOPPING), || relay.up.try_lock().is_ok());
    }

    #[test]
    fn a_stick_that_a_restart_does_not_help_is_left_alone() {
        let (mut restarts, start) = (Restarts::default(), Instant::now());
        assert!(restarts.begin("one", start));
        assert!(!restarts.begin("one", start + Duration::from_secs(20)));
        assert!(restarts.begin("two", start + Duration::from_secs(20)), "each stick by itself");
        assert!(restarts.begin("one", start + Restarts::AGAIN));
        // One that came up and stopped again later is another matter.
        restarts.came_up("one");
        assert!(restarts.begin("one", start + Restarts::AGAIN));
    }

    #[test]
    fn the_medium_s_reports_are_told_with_no_lock_held() {
        let relay = Arc::new(Relay::default());
        let told = Arc::new(Mutex::new(Vec::new()));
        let (seen, looking) = (told.clone(), Arc::downgrade(&relay));
        *lock(&relay.ble) = Some(Arc::new(move |_| {
            let relay = looking.upgrade().unwrap();
            let free = relay.ble.try_lock().is_ok() && relay.ble_up.try_lock().is_ok();
            lock(&seen).push(free);
        }));
        relay.take(Frame::Control(FromWorker::BleFailed { reason: "gone".into() }));
        relay.end("the worker ended".into());
        assert_eq!(*lock(&told), [true, true]);
    }

    #[test]
    fn a_join_s_reports_are_taken_in_order_by_its_state() {
        let phone = std::net::Ipv4Addr::new(192, 168, 49, 1);
        let first = up([192, 168, 49, 20], [192, 168, 49, 1]);
        // The first lease makes fsq0; a renewal that keeps the address changes nothing; a new address makes it again.
        assert_eq!(join_step(JoinState::Waiting, &first, phone), JoinStep::MakeFsq0);
        let on = JoinState::Up(std::net::Ipv4Addr::new(192, 168, 49, 20));
        assert_eq!(join_step(on, &first, phone), JoinStep::Ignore);
        assert_eq!(join_step(on, &up([192, 168, 49, 21], [192, 168, 49, 1]), phone), JoinStep::MakeFsq0);
        // Another gateway is another network, whenever it comes.
        let other = up([10, 0, 0, 5], [10, 0, 0, 1]);
        assert_eq!(join_step(JoinState::Waiting, &other, phone), JoinStep::Refuse);
        assert_eq!(join_step(on, &other, phone), JoinStep::Refuse);
    }
}
