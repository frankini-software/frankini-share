// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The stick's Bluetooth as a Low Energy radio: a small HCI host over WinUSB. Commands go as class
//! requests ([`crate::bt::Commands`]), events come on the interrupt endpoint and ACL data on the bulk endpoints; two
//! threads read events and data. On top: advertising, scanning, connections in both roles, the ATT channel
//! (L2CAP CID 4) with a GATT server answering by itself ([`BleRadio::serve`]) and client requests that wait for
//! their answers ([`BleRadio::request`]).
//!
//! The controller's firmware is sent at open when the chip answers from its ROM ([`crate::btfw`]). A controller
//! with extended advertising (the RTL8851B: 10 sets, 932 bytes of data) is driven with the extended commands
//! only, as the specification asks once one is used: advertising sets ([`BleRadio::set_advertising`], legacy or
//! extended PDUs, several at once), extended scanning (long reports put back together) and the extended create
//! connection.
//!
//! Sharing the antenna with the stick's Wi-Fi: see [`crate::stick::Stick::share_antenna`]. This radio does not
//! touch the Wi-Fi part.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nusb::transfer::{Buffer, Bulk, In, Interrupt, Out};
use nusb::{Device, Endpoint, MaybeFuture};

use crate::att::{self, Database, Served, Server};
use crate::hci::{self, op, Connection, Event, Report};
use crate::Family;

const POLL: Duration = Duration::from_millis(50);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a server may take to answer one of the requests that find its services, and all of them.
const REQUEST_TIME: Duration = Duration::from_secs(5);
const DISCOVERY_TIME: Duration = Duration::from_secs(15);
/// The most advertising reports kept for the user (they come fast while scanning), and the most of its links' events.
const EVENT_QUEUE: usize = 4096;
/// How long the controller has to say how a connection attempt ended, once told to cancel it.
const CANCEL_TIME: Duration = Duration::from_secs(1);
/// How long a connection's first data waits for the event that tells of the connection.
const TOLD_TIME: Duration = Duration::from_millis(200);

/// What happened on the radio, for its user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BleEvent {
    Report(Report),
    Connected(Connection),
    /// Every ATT PDU on the link, both ways, while tracing ([`BleRadio::trace_att`]).
    Att {
        conn: u16,
        from_peer: bool,
        pdu: Vec<u8>,
    },
    /// Advertising set `set` stopped; `conn` when a client's connection ended it (connectable sets stop then).
    AdvertisingEnded {
        set: u8,
        conn: Option<u16>,
    },
    Disconnected {
        conn: u16,
        reason: u8,
    },
    /// A client did something to our GATT server on connection `conn`.
    Served {
        conn: u16,
        what: Served,
    },
    /// A notification or indication from a server we are a client of (indications are confirmed already).
    Value {
        conn: u16,
        handle: u16,
        value: Vec<u8>,
        indication: bool,
    },
}

/// A command's opcode and what the controller answered: the return parameters, or the status of a refusal.
type CommandResult = (u16, Result<Vec<u8>, u8>);

#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    trace: AtomicBool,
    events: Mutex<Events>,
    event_ready: Condvar,
    /// Command Complete / Status by opcode.
    results: Mutex<VecDeque<CommandResult>>,
    result_ready: Condvar,
    /// The controller's ACL buffers, per connection, and the largest packet it takes.
    credits: Mutex<AclCredits>,
    credit_ready: Condvar,
    acl_max: Mutex<usize>,
    acl_out: Mutex<Option<AclOut>>,
    /// One L2CAP frame at a time per connection: its ACL packets are never interleaved with another's.
    sending: Mutex<HashMap<u16, Arc<Mutex<()>>>>,
    /// The database a new connection's GATT server starts from, and each connection's server.
    template: Mutex<Option<Database>>,
    servers: Mutex<HashMap<u16, Server>>,
    /// Our ATT requests as a client: one outstanding per connection, and its answer.
    transactions: Mutex<Transactions>,
    response_ready: Condvar,
    connections: Mutex<HashMap<u16, Connection>>,
    connection_ready: Condvar,
    /// Connection attempts the controller ended without a connection, so far.
    failed_connects: AtomicU32,
    /// The advertising set each connection came through.
    connection_sets: Mutex<HashMap<u16, u8>>,
    /// Extended reports whose data comes in several reports.
    partial_reports: Mutex<Gatherer>,
    last_error: Mutex<Option<String>>,
}

/// The events waiting for the user: the links' first. Advertising reports have a queue of their own, so that a flood of
/// them neither pushes out what happens on the links nor delays it.
#[derive(Default)]
struct Events {
    links: VecDeque<BleEvent>,
    reports: VecDeque<BleEvent>,
}

impl Events {
    fn is_empty(&self) -> bool {
        self.links.is_empty() && self.reports.is_empty()
    }

    fn pop(&mut self) -> Option<BleEvent> {
        self.links.pop_front().or_else(|| self.reports.pop_front())
    }

    /// Keeps `event`; the oldest of its queue goes when that is full. A user that lets the links' events pile up loses
    /// their data before it loses a connection, a disconnection or the end of an advertising set.
    fn push(&mut self, event: BleEvent) {
        if matches!(event, BleEvent::Report(_)) {
            if self.reports.len() >= EVENT_QUEUE {
                self.reports.pop_front();
            }
            self.reports.push_back(event);
            return;
        }
        if self.links.len() >= EVENT_QUEUE {
            let data =
                |e: &BleEvent| matches!(e, BleEvent::Att { .. } | BleEvent::Served { .. } | BleEvent::Value { .. });
            let oldest = self.links.iter().position(data).unwrap_or(0);
            self.links.remove(oldest);
        }
        self.links.push_back(event);
    }
}

/// What [`AclCredits::take`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Credit {
    Taken,
    /// Every buffer of the controller holds a packet not yet reported sent.
    Busy,
    /// No such connection (it ended, or never was).
    Gone,
}

/// The controller's ACL buffers (HCI flow control, Core Vol 4 Part E 4.1): it holds `total` packets; each packet
/// sent takes one until Number Of Completed Packets gives it back for its connection, and a Disconnection Complete
/// gives back all of that connection's (the controller drops them).
#[derive(Debug, Default)]
struct AclCredits {
    total: u16,
    /// Packets held by the controller, per live connection.
    held: HashMap<u16, u16>,
}

impl AclCredits {
    fn new(total: u16) -> AclCredits {
        AclCredits { total, held: HashMap::new() }
    }

    fn free(&self) -> u16 {
        let held: u32 = self.held.values().map(|n| u32::from(*n)).sum();
        u16::try_from(u32::from(self.total).saturating_sub(held)).unwrap_or(0)
    }

    fn connected(&mut self, conn: u16) {
        self.held.insert(conn, 0);
    }

    fn disconnected(&mut self, conn: u16) {
        self.held.remove(&conn);
    }

    /// Whether a packet for `conn` has to wait for a buffer.
    fn take_would_wait(&self, conn: u16) -> bool {
        self.held.contains_key(&conn) && self.free() == 0
    }

    fn take(&mut self, conn: u16) -> Credit {
        if !self.held.contains_key(&conn) {
            return Credit::Gone;
        }
        if self.free() == 0 {
            return Credit::Busy;
        }
        if let Some(n) = self.held.get_mut(&conn) {
            *n += 1;
        }
        Credit::Taken
    }

    /// `n` packets of `conn` sent (Number Of Completed Packets), or not taken by the controller at all. A count
    /// above what the connection holds gives back only what it holds.
    fn give_back(&mut self, conn: u16, n: u16) {
        if let Some(held) = self.held.get_mut(&conn) {
            *held = held.saturating_sub(n);
        }
    }
}

/// One client ATT transaction per connection (Core Vol 3 Part F 3.3.2): a request waits for its response or an
/// Error Response naming it; anything else from the server is dropped. A request with no answer in time leaves the
/// bearer unusable for requests until the link ends (3.3.3).
#[derive(Debug, Default)]
struct Transactions {
    links: HashMap<u16, Transaction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Transaction {
    Waiting(u8),
    Answered(Vec<u8>),
    /// The link ended while the request waited.
    Gone,
    TimedOut,
}

impl Transactions {
    /// Whether a request on `conn` has to wait for the one outstanding.
    fn busy(&self, conn: u16) -> bool {
        matches!(self.links.get(&conn), Some(Transaction::Waiting(_) | Transaction::Answered(_) | Transaction::Gone))
    }

    fn begin(&mut self, conn: u16, request: u8) -> Result<(), String> {
        match self.links.get(&conn) {
            Some(Transaction::TimedOut) => {
                Err("an earlier ATT request on this link had no answer: no more requests until it reconnects".into())
            }
            Some(_) => Err("another ATT request is outstanding on this link".into()),
            None => {
                self.links.insert(conn, Transaction::Waiting(request));
                Ok(())
            }
        }
    }

    /// A response, error or other client-side PDU from `conn`'s server: true when it answers the request waiting.
    fn answer(&mut self, conn: u16, pdu: &[u8]) -> bool {
        let Some(Transaction::Waiting(request)) = self.links.get(&conn) else { return false };
        let answers = match pdu {
            [att::op::ERROR, of, ..] => *of == *request && pdu.len() == 5,
            [opcode, ..] => *opcode == request.wrapping_add(1),
            [] => false,
        };
        if answers {
            self.links.insert(conn, Transaction::Answered(pdu.to_vec()));
        }
        answers
    }

    fn waiting(&self, conn: u16) -> bool {
        matches!(self.links.get(&conn), Some(Transaction::Waiting(_)))
    }

    /// Ends the transaction on `conn`: its answer, or why there is none (`timed_out`: the wait ended).
    fn finish(&mut self, conn: u16, timed_out: bool) -> Result<Vec<u8>, String> {
        match self.links.remove(&conn) {
            Some(Transaction::Answered(pdu)) => Ok(pdu),
            Some(Transaction::Gone) => Err("the link ended before the ATT answer".into()),
            Some(Transaction::Waiting(request)) if timed_out => {
                self.links.insert(conn, Transaction::TimedOut);
                Err(format!("no ATT answer to {request:02x}"))
            }
            _ => Err("the ATT request was lost".into()),
        }
    }

    /// The request was not sent after all.
    fn cancel(&mut self, conn: u16) {
        if self.waiting(conn) {
            self.links.remove(&conn);
        }
    }

    fn disconnected(&mut self, conn: u16) {
        match self.links.get(&conn) {
            Some(Transaction::Waiting(_) | Transaction::Answered(_)) => {
                self.links.insert(conn, Transaction::Gone);
            }
            Some(Transaction::TimedOut) => {
                self.links.remove(&conn);
            }
            _ => {}
        }
    }
}

/// The most advertising data of one extended advertising event (Core Vol 4 Part E 7.8.54: up to 1650 bytes).
const REPORT_DATA_MAX: usize = 1650;
/// Advertisers whose reports are being put together at once, and how long one may take: the pieces of an event
/// follow each other within an AuxPtr offset (at most 8191 x 300 us, about 2.5 s; Core Vol 6 Part B 2.3.4.5).
const PARTIAL_MAX: usize = 64;
const PARTIAL_AGE: Duration = Duration::from_secs(3);

/// Extended reports whose data comes in pieces, by address and SID.
#[derive(Debug, Default)]
struct Gatherer {
    partial: HashMap<([u8; 6], u8), Partial>,
    /// Advertisers whose report in progress was given out unfinished (expired or pushed out by the bound), and when:
    /// pieces that still come for it have lost their start.
    cut: HashMap<([u8; 6], u8), Instant>,
}

#[derive(Debug)]
struct Partial {
    report: Report,
    /// When its last piece came.
    last: Instant,
    /// Pieces are missing (its start, or data past [`REPORT_DATA_MAX`], which is dropped): it ends truncated.
    truncated: bool,
}

impl Partial {
    fn truncated(mut self) -> Report {
        self.report.properties = (self.report.properties & !(0x3 << 5)) | (2 << 5);
        self.report
    }
}

impl Gatherer {
    /// The reports that `r` completes. A piece is kept until the last one (data status 0 complete, or 2 truncated by
    /// the controller); a legacy or whole report passes at once. A report missing pieces is given out with data
    /// status 2 (truncated): one past [`REPORT_DATA_MAX`], one whose start was lost, and one whose next piece has not
    /// come within [`PARTIAL_AGE`] of the last or that the bound of [`PARTIAL_MAX`] advertisers pushes out.
    fn gather(&mut self, r: Report, now: Instant) -> Vec<Report> {
        let mut out = Vec::new();
        let expired: Vec<_> =
            self.partial.iter().filter(|(_, p)| now.duration_since(p.last) >= PARTIAL_AGE).map(|(k, _)| *k).collect();
        for key in expired {
            if let Some(p) = self.partial.remove(&key) {
                self.cut.insert(key, now);
                out.push(p.truncated());
            }
        }
        self.cut.retain(|_, at| now.duration_since(*at) < PARTIAL_AGE);
        let Some(sid) = r.sid else {
            out.push(r);
            return out;
        };
        let key = (r.address, sid);
        let status = r.data_status();
        let mut piece = match self.partial.remove(&key) {
            Some(mut earlier) => {
                earlier.report.data.extend_from_slice(&r.data);
                earlier.report.properties = r.properties;
                earlier.report.rssi = r.rssi;
                earlier.last = now;
                earlier
            }
            None => Partial { report: r, last: now, truncated: self.cut.remove(&key).is_some() },
        };
        if piece.report.data.len() > REPORT_DATA_MAX {
            piece.report.data.truncate(REPORT_DATA_MAX);
            piece.truncated = true;
        }
        if status == 1 {
            if self.partial.len() >= PARTIAL_MAX {
                let oldest = self.partial.iter().min_by_key(|(_, p)| p.last).map(|(k, _)| *k);
                if let Some((k, p)) = oldest.and_then(|k| self.partial.remove(&k).map(|p| (k, p))) {
                    self.cut.insert(k, now);
                    out.push(p.truncated());
                }
            }
            if self.cut.len() > PARTIAL_MAX {
                let oldest = self.cut.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k);
                if let Some(k) = oldest {
                    self.cut.remove(&k);
                }
            }
            self.partial.insert(key, piece);
            return out;
        }
        if piece.truncated || status != 0 {
            out.push(piece.truncated());
        } else {
            out.push(piece.report);
        }
        out
    }
}

/// The ACL OUT endpoint, with the connection of each packet submitted and not yet completed, oldest first: the
/// endpoint completes them in the order submitted, so each completion, a late one included, is told to its own
/// packet's connection.
struct AclOut {
    endpoint: Endpoint<Bulk, Out>,
    in_flight: VecDeque<u16>,
}

/// What the end of the oldest ACL transfer in flight means for the credits: its packet's connection, and whether
/// that packet's buffer is free again (the transfer failed, so the controller never got it).
fn transfer_ended(in_flight: &mut VecDeque<u16>, ok: bool) -> Option<(u16, bool)> {
    in_flight.pop_front().map(|conn| (conn, !ok))
}

/// The ACL buffers from LE Read Buffer Size's return parameters, or, when the controller shares its buffers between
/// LE and BR/EDR (a length of 0, Core Vol 4 Part E 7.8.2), from Read Buffer Size's (7.4.5): the largest packet and
/// how many the controller holds.
fn acl_buffers(le: &[u8], shared: impl FnOnce() -> Result<Vec<u8>, String>) -> Result<(usize, u16), String> {
    match le {
        [0, l0, l1, n, ..] if u16::from_le_bytes([*l0, *l1]) > 0 && *n > 0 => {
            return Ok((usize::from(u16::from_le_bytes([*l0, *l1])), u16::from(*n)))
        }
        [0, ..] => {}
        _ => return Err(format!("LE Read Buffer Size answered {le:02x?}")),
    }
    let r = shared()?;
    match r.as_slice() {
        [0, l0, l1, _, n0, n1, ..] if u16::from_le_bytes([*l0, *l1]) > 0 && u16::from_le_bytes([*n0, *n1]) > 0 => {
            Ok((usize::from(u16::from_le_bytes([*l0, *l1])), u16::from_le_bytes([*n0, *n1])))
        }
        _ => Err(format!("the controller gives no ACL buffers (Read Buffer Size answered {r:02x?})")),
    }
}

impl Shared {
    fn push_event(&self, event: BleEvent) {
        if let Ok(mut events) = self.events.lock() {
            events.push(event);
            self.event_ready.notify_all();
        }
    }

    /// Waits until `deadline`, or until `cancelled`, for the connection to `peer` as central: `Ok(None)` when neither it
    /// nor its failure has come. `failed` is how many attempts had failed before this one.
    fn wait_connection(
        &self,
        peer: [u8; 6],
        failed: u32,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<Option<Connection>, String> {
        loop {
            let connection =
                self.connections.lock().ok().and_then(|c| c.values().find(|c| c.peer == peer && c.role == 0).cloned());
            if connection.is_some() {
                return Ok(connection);
            }
            if self.failed_connects.load(Ordering::SeqCst) != failed {
                return Err("no connection".into());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || cancelled.load(Ordering::Relaxed) {
                return Ok(None);
            }
            std::thread::sleep(left.min(Duration::from_millis(20)));
        }
    }

    /// Whether `conn` is a connection, waiting a moment for one not told of yet: data and events come on endpoints of
    /// their own, so a client's first request can be read before the event of its connection.
    fn is_connected(&self, conn: u16) -> bool {
        let Ok(conns) = self.connections.lock() else { return false };
        self.connection_ready
            .wait_timeout_while(conns, TOLD_TIME, |c| !c.contains_key(&conn) && !self.stop.load(Ordering::Relaxed))
            .is_ok_and(|(conns, _)| conns.contains_key(&conn))
    }

    /// A connection attempt to `peer`: `create` starts it; `cancel` ends it when it has not succeeded within `timeout`
    /// or is `cancelled`. The controller tells how an attempt ended after a cancel too, and one that had succeeded just
    /// before it is a connection like any other: it is given back, never left open with no owner.
    fn connect(
        &self,
        peer: [u8; 6],
        timeout: Duration,
        cancelled: &AtomicBool,
        create: impl FnOnce() -> Result<(), String>,
        cancel: impl FnOnce(),
    ) -> Result<Connection, String> {
        let failed = self.failed_connects.load(Ordering::SeqCst);
        create()?;
        if let Some(connection) = self.wait_connection(peer, failed, Instant::now() + timeout, cancelled)? {
            return Ok(connection);
        }
        cancel();
        let told = Instant::now() + CANCEL_TIME;
        self.wait_connection(peer, failed, told, &AtomicBool::new(false))?.ok_or_else(|| "no connection".into())
    }

    /// One L2CAP frame to `conn`, cut into ACL packets as the controller's buffers allow.
    fn send_l2cap(&self, conn: u16, cid: u16, payload: &[u8]) -> Result<(), String> {
        if cid == hci::CID_ATT && self.trace.load(Ordering::Relaxed) {
            self.push_event(BleEvent::Att { conn, from_peer: false, pdu: payload.to_vec() });
        }
        let max = *self.acl_max.lock().map_err(|_| "poisoned")?;
        let one_frame = self.sending.lock().map_err(|_| "poisoned")?.entry(conn).or_default().clone();
        let _frame = one_frame.lock().map_err(|_| "poisoned")?;
        for packet in hci::acl_packets(conn, cid, payload, max) {
            {
                let credits = self.credits.lock().map_err(|_| "poisoned")?;
                let (mut credits, _) = self
                    .credit_ready
                    .wait_timeout_while(credits, COMMAND_TIMEOUT, |c| {
                        c.take_would_wait(conn) && !self.stop.load(Ordering::Relaxed)
                    })
                    .map_err(|_| "poisoned")?;
                match credits.take(conn) {
                    Credit::Taken => {}
                    Credit::Busy => return Err("the controller took no ACL data for 2 s".into()),
                    Credit::Gone => return Err("the link has ended".into()),
                }
            }
            self.submit_acl(conn, packet)?;
        }
        Ok(())
    }

    /// One ACL packet of `conn` onto the bulk OUT endpoint, waiting for its transfer. A transfer that ends in
    /// failure frees its packet's buffer; one not done in time is cancelled; one neither done nor cancelled stays in
    /// flight, and its completion, whenever it comes, is told to its own connection before the next packet goes.
    fn submit_acl(&self, conn: u16, packet: Vec<u8>) -> Result<(), String> {
        let mut out = self.acl_out.lock().map_err(|_| "poisoned")?;
        let Some(out) = out.as_mut() else {
            self.free_buffers(conn, 1);
            return Err("the radio is closed".into());
        };
        while !out.in_flight.is_empty() {
            let Some(done) = out.endpoint.wait_next_complete(COMMAND_TIMEOUT) else {
                self.free_buffers(conn, 1);
                return Err("an earlier ACL packet is still neither taken nor cancelled".into());
            };
            self.transfer_done(&mut out.in_flight, done.status.is_ok());
        }
        out.endpoint.submit(packet.into());
        out.in_flight.push_back(conn);
        let done = match out.endpoint.wait_next_complete(COMMAND_TIMEOUT) {
            Some(done) => done,
            None => {
                out.endpoint.cancel_all();
                out.endpoint
                    .wait_next_complete(COMMAND_TIMEOUT)
                    .ok_or("an ACL packet was neither taken nor cancelled in 4 s")?
            }
        };
        self.transfer_done(&mut out.in_flight, done.status.is_ok());
        done.status.map_err(|e| format!("ACL packet not taken: {e}"))
    }

    fn transfer_done(&self, in_flight: &mut VecDeque<u16>, ok: bool) {
        if let Some((conn, true)) = transfer_ended(in_flight, ok) {
            self.free_buffers(conn, 1);
        }
    }

    /// `n` packets of `conn` the controller never got: their buffers are free again.
    fn free_buffers(&self, conn: u16, n: u16) {
        if let Ok(mut credits) = self.credits.lock() {
            credits.give_back(conn, n);
            self.credit_ready.notify_all();
        }
    }
}

/// One advertising set's advertising.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertising {
    /// Advertising event properties ([`hci::props`]): legacy PDUs (data up to 31 bytes) or extended ones (data up
    /// to the controller's longest; connectable or scannable, not both).
    pub properties: u16,
    pub data: Vec<u8>,
    /// For a scannable set.
    pub scan_response: Vec<u8>,
    pub interval_ms: u16,
    /// A random static address of this set's own (extended advertising only), so that a scanner tells the sets
    /// apart; `None` uses the radio's address.
    pub address: Option<[u8; 6]>,
}

/// The stick's Bluetooth LE radio.
pub struct BleRadio {
    commands: crate::bt::Commands,
    address: [u8; 6],
    /// The address type we advertise, scan and connect with (public, or the random one set), and the random one.
    own: AtomicU8,
    random: Mutex<[u8; 6]>,
    /// Whether the controller has extended advertising (then only the extended commands are used), its number of
    /// advertising sets and its longest advertising data.
    extended: bool,
    sets: u8,
    max_data: usize,
    shared: Arc<Shared>,
    command_lock: Mutex<()>,
    threads: Vec<JoinHandle<()>>,
    _device: Device,
}

impl BleRadio {
    /// Opens the Bluetooth of the first stick that has one (the test bench's way); see [`BleRadio::open_device`].
    pub fn open(firmware: &std::path::Path, log: impl FnMut(String)) -> Result<BleRadio, String> {
        Self::start(crate::open_with_bluetooth()?, Family::Rtl8851b, firmware, log)
    }

    /// Opens the Bluetooth of the stick `stick` (one of [`crate::sticks`]): the firmware sent if needed, the
    /// controller reset, LE events on, its ACL buffers read; `log` hears the bring-up. The firmware comes from the
    /// folder `firmware` ([`crate::firmware`]).
    pub fn open_device(
        stick: &nusb::DeviceInfo,
        firmware: &std::path::Path,
        log: impl FnMut(String),
    ) -> Result<BleRadio, String> {
        let model = crate::model_of(stick).ok_or("not a stick this driver knows")?;
        if !model.bluetooth {
            return Err("this stick has no Bluetooth".into());
        }
        let device = stick.open().wait().map_err(|e| format!("cannot open the stick: {e}"))?;
        Self::start(device, model.family, firmware, log)
    }

    fn start(
        device: Device,
        family: Family,
        firmware: &std::path::Path,
        log: impl FnMut(String),
    ) -> Result<BleRadio, String> {
        let interface = device
            .claim_interface(crate::bt::HCI_INTERFACE)
            .wait()
            .map_err(|e| format!("cannot claim the Bluetooth interface (is it on WinUSB?): {e}"))?;
        let (address, acl_max, credits, extended, sets, max_data) = {
            let mut hci = crate::bt::Hci::new(interface.clone(), family)?;
            match family {
                // The firmware its loader started runs its Bluetooth part too.
                Family::Aic8800d80 => crate::bt::reset(&mut hci)?,
                _ => crate::btfw::bring_up(&mut hci, true, firmware, log).map(|_| ())?,
            }
            hci.command(op::SET_EVENT_MASK, &hci::EVENT_MASK.to_le_bytes(), COMMAND_TIMEOUT)?;
            hci.command(op::LE_SET_EVENT_MASK, &hci::LE_EVENT_MASK.to_le_bytes(), COMMAND_TIMEOUT)?;
            let buffers = hci.command(op::LE_READ_BUFFER_SIZE, &[], COMMAND_TIMEOUT)?;
            let (acl_max, credits) = acl_buffers(&buffers, || hci.command(op::READ_BUFFER_SIZE, &[], COMMAND_TIMEOUT))?;
            let r = hci.command(op::READ_BD_ADDR, &[], COMMAND_TIMEOUT)?;
            let address: [u8; 6] = r.get(1..7).and_then(|a| a.try_into().ok()).ok_or("no address")?;
            let features = hci.command(op::LE_READ_LOCAL_FEATURES, &[], COMMAND_TIMEOUT)?;
            let extended = features.get(2).is_some_and(|b| b & 1 << 4 != 0);
            let (sets, max_data) = if extended {
                let sets = hci.command(op::LE_READ_ADV_SETS, &[], COMMAND_TIMEOUT)?;
                let length = hci.command(op::LE_READ_MAX_ADV_DATA, &[], COMMAND_TIMEOUT)?;
                (
                    sets.get(1).copied().unwrap_or(1),
                    length.get(1..3).map_or(31, |b| usize::from(u16::from_le_bytes([b[0], b[1]]))),
                )
            } else {
                (1, hci::LEGACY_DATA_MAX)
            };
            (address, acl_max, credits, extended, sets, max_data)
        };
        let endpoints = crate::bt::Endpoints::of(&interface)?;
        let events =
            interface.endpoint::<Interrupt, In>(endpoints.events).map_err(|e| format!("event endpoint: {e}"))?;
        let acl_in = interface.endpoint::<Bulk, In>(endpoints.acl_in).map_err(|e| format!("ACL in endpoint: {e}"))?;
        let acl_out =
            interface.endpoint::<Bulk, Out>(endpoints.acl_out).map_err(|e| format!("ACL out endpoint: {e}"))?;
        let shared = Arc::new(Shared::default());
        *shared.credits.lock().map_err(|_| "poisoned")? = AclCredits::new(credits);
        *shared.acl_max.lock().map_err(|_| "poisoned")? = acl_max;
        *shared.acl_out.lock().map_err(|_| "poisoned")? =
            Some(AclOut { endpoint: acl_out, in_flight: VecDeque::new() });
        let mut threads = Vec::new();
        {
            let shared = shared.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("ble-events".into())
                    .spawn(move || read_events(events, &shared))
                    .map_err(|e| e.to_string())?,
            );
        }
        {
            let shared = shared.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("ble-acl".into())
                    .spawn(move || read_acl(acl_in, &shared))
                    .map_err(|e| e.to_string())?,
            );
        }
        Ok(BleRadio {
            commands: crate::bt::Commands::new(interface, family),
            address,
            own: AtomicU8::new(hci::OWN_PUBLIC),
            random: Mutex::new([0; 6]),
            extended,
            sets,
            max_data,
            shared,
            command_lock: Mutex::new(()),
            threads,
            _device: device,
        })
    }

    /// Our public address, over-the-air order.
    pub fn address(&self) -> [u8; 6] {
        self.address
    }

    /// Advertises, scans and connects from the random static `address` (over-the-air order; its two top bits set)
    /// from now on.
    pub fn use_random_address(&self, mut address: [u8; 6]) -> Result<(), String> {
        address[5] |= 0xc0;
        self.command(op::LE_SET_RANDOM_ADDRESS, &address)?;
        *self.random.lock().map_err(|_| "poisoned")? = address;
        self.own.store(hci::OWN_RANDOM, Ordering::Relaxed);
        Ok(())
    }

    /// Whether the controller has extended advertising, how many advertising sets, its longest advertising data.
    pub fn advertising_limits(&self) -> (bool, u8, usize) {
        (self.extended, self.sets, self.max_data)
    }

    /// Starts (or changes) advertising set `set` (0 to the number of sets less one; only 0, with legacy PDUs, on a
    /// controller without extended advertising), from our address. Sets run at the same time.
    pub fn set_advertising(&self, set: u8, adv: &Advertising) -> Result<(), String> {
        let legacy = adv.properties & hci::props::LEGACY != 0;
        let limit = if legacy { hci::LEGACY_DATA_MAX } else { self.max_data };
        if adv.data.len() > limit || adv.scan_response.len() > limit {
            return Err(format!("advertising data over {limit} bytes"));
        }
        if !self.extended {
            let kind = match adv.properties {
                hci::props::LEGACY_CONNECTABLE => hci::AdvType::Connectable,
                hci::props::LEGACY_SCANNABLE => hci::AdvType::Scannable,
                hci::props::LEGACY_NONCONNECTABLE => hci::AdvType::NonConnectable,
                _ => return Err("this controller has legacy advertising only".into()),
            };
            if set != 0 {
                return Err("this controller has one advertising set".into());
            }
            let _ = self.command(op::LE_SET_ADV_ENABLE, &[0]);
            let interval = f32::from(adv.interval_ms);
            self.command(op::LE_SET_ADV_PARAMETERS, &hci::adv_parameters(interval, interval + 10.0, kind, self.own()))?;
            self.command(op::LE_SET_ADV_DATA, &hci::legacy_data(&adv.data).ok_or("data over 31 bytes")?)?;
            self.command(
                op::LE_SET_SCAN_RESPONSE_DATA,
                &hci::legacy_data(&adv.scan_response).ok_or("data over 31 bytes")?,
            )?;
            return self.command(op::LE_SET_ADV_ENABLE, &[1]).map(|_| ());
        }
        if set >= self.sets {
            return Err(format!("the controller has {} advertising sets", self.sets));
        }
        let _ = self.command(op::LE_SET_EXT_ADV_ENABLE, &hci::ext_adv_enable(false, &[set]));
        let own = if adv.address.is_some() { hci::OWN_RANDOM } else { self.own() };
        self.command(
            op::LE_SET_EXT_ADV_PARAMETERS,
            &hci::ext_adv_parameters(set, adv.properties, f32::from(adv.interval_ms), own, set),
        )?;
        if own == hci::OWN_RANDOM {
            let mut address = match adv.address {
                Some(a) => a,
                None => *self.random.lock().map_err(|_| "poisoned")?,
            };
            address[5] |= 0xc0;
            let mut p = vec![set];
            p.extend_from_slice(&address);
            self.command(op::LE_SET_ADV_SET_RANDOM_ADDRESS, &p)?;
        }
        for piece in hci::ext_adv_data(set, &adv.data) {
            self.command(op::LE_SET_EXT_ADV_DATA, &piece)?;
        }
        if adv.properties & hci::props::SCANNABLE != 0 {
            for piece in hci::ext_adv_data(set, &adv.scan_response) {
                self.command(op::LE_SET_EXT_SCAN_RESPONSE_DATA, &piece)?;
            }
        }
        self.command(op::LE_SET_EXT_ADV_ENABLE, &hci::ext_adv_enable(true, &[set])).map(|_| ())
    }

    /// Stops advertising set `set`.
    pub fn stop_set(&self, set: u8) -> Result<(), String> {
        if self.extended {
            self.command(op::LE_SET_EXT_ADV_ENABLE, &hci::ext_adv_enable(false, &[set])).map(|_| ())
        } else {
            self.command(op::LE_SET_ADV_ENABLE, &[0]).map(|_| ())
        }
    }

    /// Every ATT PDU, both ways, as events from now on (or not).
    pub fn trace_att(&self, on: bool) {
        self.shared.trace.store(on, Ordering::Relaxed);
    }

    /// The ATT MTU of our GATT server on `conn` (as the client asked for it).
    pub fn server_mtu(&self, conn: u16) -> Option<u16> {
        self.shared.servers.lock().ok()?.get(&conn).map(|s| s.mtu)
    }

    /// The advertising set a connection came through, when a client connected to one.
    pub fn set_of(&self, conn: u16) -> Option<u8> {
        self.shared.connection_sets.lock().ok()?.get(&conn).copied()
    }

    fn own(&self) -> u8 {
        self.own.load(Ordering::Relaxed)
    }

    /// The largest ACL packet the controller takes, and how many it holds.
    pub fn buffers(&self) -> (usize, u16) {
        (self.shared.acl_max.lock().map(|m| *m).unwrap_or(0), self.shared.credits.lock().map(|c| c.total).unwrap_or(0))
    }

    /// Sends an HCI command and waits for its Command Complete (the return parameters, status first) or a
    /// Command Status (an empty answer when accepted).
    pub fn command(&self, opcode: u16, parameters: &[u8]) -> Result<Vec<u8>, String> {
        let _one_at_a_time = self.command_lock.lock().map_err(|_| "poisoned")?;
        if let Ok(mut results) = self.shared.results.lock() {
            results.retain(|(o, _)| *o != opcode);
        }
        self.commands.send(opcode, parameters, COMMAND_TIMEOUT)?;
        let results = self.shared.results.lock().map_err(|_| "poisoned")?;
        let (mut results, waited) = self
            .shared
            .result_ready
            .wait_timeout_while(results, COMMAND_TIMEOUT, |r| !r.iter().any(|(o, _)| *o == opcode))
            .map_err(|_| "poisoned")?;
        if waited.timed_out() {
            return Err(format!("no answer to command {opcode:04x}"));
        }
        let at = results.iter().position(|(o, _)| *o == opcode).ok_or("lost answer")?;
        let (_, result) = results.remove(at).ok_or("lost answer")?;
        match result {
            Ok(ret) if ret.first().is_some_and(|s| *s != 0) => {
                Err(format!("command {opcode:04x} failed, status {:02x}", ret[0]))
            }
            Ok(ret) => Ok(ret),
            Err(status) => Err(format!("command {opcode:04x} refused, status {status:02x}")),
        }
    }

    /// Legacy advertising of `data` (and `scan_response`, if scannable) every `interval_ms` on set 0.
    pub fn advertise(
        &self,
        data: &[u8],
        scan_response: &[u8],
        kind: hci::AdvType,
        interval_ms: f32,
    ) -> Result<(), String> {
        let properties = match kind {
            hci::AdvType::Connectable => hci::props::LEGACY_CONNECTABLE,
            hci::AdvType::Scannable => hci::props::LEGACY_SCANNABLE,
            hci::AdvType::NonConnectable => hci::props::LEGACY_NONCONNECTABLE,
        };
        let adv = Advertising {
            properties,
            data: data.to_vec(),
            scan_response: scan_response.to_vec(),
            interval_ms: interval_ms as u16,
            address: None,
        };
        self.set_advertising(0, &adv)
    }

    pub fn stop_advertising(&self) -> Result<(), String> {
        self.stop_set(0)
    }

    /// Scanning on or off (`active`: with scan requests), every 60 ms for 30 ms; reports come as events (extended
    /// ones put together from their pieces).
    pub fn scan(&self, on: bool, active: bool) -> Result<(), String> {
        if self.extended {
            let _ = self.command(op::LE_SET_EXT_SCAN_ENABLE, &hci::ext_scan_enable(false));
            if !on {
                return Ok(());
            }
            self.command(op::LE_SET_EXT_SCAN_PARAMETERS, &hci::ext_scan_parameters(active, 60.0, 30.0, self.own()))?;
            return self.command(op::LE_SET_EXT_SCAN_ENABLE, &hci::ext_scan_enable(true)).map(|_| ());
        }
        if on {
            let _ = self.command(op::LE_SET_SCAN_ENABLE, &[0, 0]);
            self.command(op::LE_SET_SCAN_PARAMETERS, &hci::scan_parameters(active, 60.0, 30.0, self.own()))?;
            self.command(op::LE_SET_SCAN_ENABLE, &[1, 0]).map(|_| ())
        } else {
            self.command(op::LE_SET_SCAN_ENABLE, &[0, 0]).map(|_| ())
        }
    }

    /// The next event, waiting up to `timeout`.
    pub fn next_event(&self, timeout: Duration) -> Option<BleEvent> {
        let events = self.shared.events.lock().ok()?;
        let (mut events, _) = self.shared.event_ready.wait_timeout_while(events, timeout, |e| e.is_empty()).ok()?;
        events.pop()
    }

    /// Serves `db` on every connection from now on: each gets its own copy, answered by the receive thread.
    pub fn serve(&self, db: Database) {
        if let Ok(mut template) = self.shared.template.lock() {
            *template = Some(db);
        }
    }

    /// An indication of `value` on `handle` to the client on `conn` (its confirmation comes as an event).
    pub fn indicate(&self, conn: u16, handle: u16, value: &[u8]) -> Result<(), String> {
        let pdu = {
            let servers = self.shared.servers.lock().map_err(|_| "poisoned")?;
            servers.get(&conn).ok_or("no GATT server on that connection")?.indication(handle, value)?
        };
        self.shared.send_l2cap(conn, hci::CID_ATT, &pdu)
    }

    /// Connects to `peer` as central and waits for the connection, up to `timeout` or until `cancelled`.
    pub fn connect(
        &self,
        peer: [u8; 6],
        peer_random: bool,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> Result<Connection, String> {
        let create = || {
            if self.extended {
                let parameters = hci::ext_create_connection(peer, peer_random, self.own());
                return self.command(op::LE_EXTENDED_CREATE_CONNECTION, &parameters).map(|_| ());
            }
            self.command(op::LE_CREATE_CONNECTION, &hci::create_connection(peer, peer_random, self.own())).map(|_| ())
        };
        let cancel = || {
            let _ = self.command(op::LE_CREATE_CONNECTION_CANCEL, &[]);
        };
        self.shared.connect(peer, timeout, cancelled, create, cancel)
    }

    pub fn disconnect(&self, conn: u16) -> Result<(), String> {
        let mut p = conn.to_le_bytes().to_vec();
        p.push(0x13);
        self.command(op::DISCONNECT, &p).map(|_| ())
    }

    /// Asks the controller for the longest LE data packets on `conn` (251 bytes).
    pub fn longest_packets(&self, conn: u16) -> Result<(), String> {
        let mut p = conn.to_le_bytes().to_vec();
        p.extend_from_slice(&251u16.to_le_bytes());
        p.extend_from_slice(&2120u16.to_le_bytes());
        self.command(op::LE_SET_DATA_LENGTH, &p).map(|_| ())
    }

    /// An ATT request to the server on `conn`, and its answer (its response or an Error Response naming it). One
    /// request is outstanding per link: a second waits for the first, within `timeout`.
    pub fn request(&self, conn: u16, pdu: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        let opcode = *pdu.first().ok_or("an empty ATT request")?;
        if !for_server(opcode) || opcode & 0x40 != 0 || opcode == att::op::CONFIRM {
            return Err(format!("{opcode:02x} is not an ATT request"));
        }
        let deadline = Instant::now() + timeout;
        {
            let t = self.shared.transactions.lock().map_err(|_| "poisoned")?;
            let (mut t, _) =
                self.shared.response_ready.wait_timeout_while(t, timeout, |t| t.busy(conn)).map_err(|_| "poisoned")?;
            t.begin(conn, opcode)?;
        }
        if let Err(e) = self.shared.send_l2cap(conn, hci::CID_ATT, pdu) {
            if let Ok(mut t) = self.shared.transactions.lock() {
                t.cancel(conn);
            }
            self.shared.response_ready.notify_all();
            return Err(e);
        }
        let t = self.shared.transactions.lock().map_err(|_| "poisoned")?;
        let left = deadline.saturating_duration_since(Instant::now());
        let (mut t, waited) =
            self.shared.response_ready.wait_timeout_while(t, left, |t| t.waiting(conn)).map_err(|_| "poisoned")?;
        let timed_out = waited.timed_out() && t.waiting(conn);
        let answer = t.finish(conn, timed_out);
        drop(t);
        self.shared.response_ready.notify_all();
        answer
    }

    /// An ATT command (no answer) to `conn`.
    pub fn att_command(&self, conn: u16, pdu: &[u8]) -> Result<(), String> {
        self.shared.send_l2cap(conn, hci::CID_ATT, pdu)
    }

    /// The services and characteristics of the server on `conn`, after an MTU exchange ([`att::discover`]), all within
    /// [`DISCOVERY_TIME`], or until `cancelled`.
    pub fn discover(&self, conn: u16, cancelled: &AtomicBool) -> Result<(u16, att::Services), String> {
        let deadline = Instant::now() + DISCOVERY_TIME;
        att::discover(|pdu| {
            if cancelled.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("the server's services were not read within {} s", DISCOVERY_TIME.as_secs()));
            }
            self.request(conn, pdu, left.min(REQUEST_TIME))
        })
    }

    /// The error that stopped a reading thread, if any.
    pub fn failed(&self) -> Option<String> {
        self.shared.last_error.lock().ok().and_then(|e| e.clone())
    }
}

impl Drop for BleRadio {
    fn drop(&mut self) {
        if self.extended {
            let _ = self.command(op::LE_SET_EXT_ADV_ENABLE, &[0, 0]);
            let _ = self.command(op::LE_SET_EXT_SCAN_ENABLE, &hci::ext_scan_enable(false));
        } else {
            let _ = self.command(op::LE_SET_ADV_ENABLE, &[0]);
            let _ = self.command(op::LE_SET_SCAN_ENABLE, &[0, 0]);
        }
        let conns: Vec<u16> = self.shared.connections.lock().map(|c| c.keys().copied().collect()).unwrap_or_default();
        for conn in conns {
            let _ = self.disconnect(conn);
        }
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.credit_ready.notify_all();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// The event thread: events put together from interrupt packets, command answers handed to `command`, the rest
/// to the connection table, the ACL credits and the user.
fn read_events(mut endpoint: Endpoint<Interrupt, In>, shared: &Shared) {
    let mut bytes: Vec<u8> = Vec::new();
    for _ in 0..4 {
        let buffer = endpoint.allocate(endpoint.max_packet_size());
        endpoint.submit(buffer);
    }
    while !shared.stop.load(Ordering::Relaxed) {
        let Some(done) = endpoint.wait_next_complete(POLL) else { continue };
        if let Err(e) = done.status {
            if let Ok(mut last) = shared.last_error.lock() {
                *last = Some(format!("event endpoint: {e}"));
            }
            return;
        }
        bytes.extend_from_slice(&done.buffer[..done.actual_len]);
        endpoint.submit(done.buffer);
        while bytes.len() >= 2 && bytes.len() >= 2 + usize::from(bytes[1]) {
            let length = usize::from(bytes[1]);
            let event = hci::parse_event(bytes[0], &bytes[2..2 + length]);
            bytes.drain(..2 + length);
            handle_event(event, shared);
        }
    }
    endpoint.cancel_all();
}

fn handle_event(event: Event, shared: &Shared) {
    match event {
        Event::CommandComplete { opcode, ret } if opcode != 0 => {
            if let Ok(mut r) = shared.results.lock() {
                r.push_back((opcode, Ok(ret)));
                shared.result_ready.notify_all();
            }
        }
        Event::CommandStatus { status, opcode } if opcode != 0 => {
            if let Ok(mut r) = shared.results.lock() {
                r.push_back((opcode, if status == 0 { Ok(Vec::new()) } else { Err(status) }));
                shared.result_ready.notify_all();
            }
        }
        Event::Completed(pairs) => {
            if let Ok(mut credits) = shared.credits.lock() {
                for (conn, n) in pairs {
                    credits.give_back(conn, n);
                }
                shared.credit_ready.notify_all();
            }
        }
        Event::Connected(c) => {
            if c.status == 0 {
                if let Ok(mut credits) = shared.credits.lock() {
                    credits.connected(c.handle);
                }
                let template = shared.template.lock().ok().and_then(|t| t.clone());
                if let (Some(db), Ok(mut servers)) = (template, shared.servers.lock()) {
                    servers.insert(c.handle, Server::new(db));
                }
                // Last, as its first data may be waiting for it with all the rest in place.
                if let Ok(mut conns) = shared.connections.lock() {
                    conns.insert(c.handle, c.clone());
                    shared.connection_ready.notify_all();
                }
            } else {
                shared.failed_connects.fetch_add(1, Ordering::SeqCst);
            }
            shared.push_event(BleEvent::Connected(c));
        }
        Event::Disconnected { handle, reason } => {
            if let Ok(mut conns) = shared.connections.lock() {
                conns.remove(&handle);
            }
            if let Ok(mut servers) = shared.servers.lock() {
                servers.remove(&handle);
            }
            if let Ok(mut sets) = shared.connection_sets.lock() {
                sets.remove(&handle);
            }
            if let Ok(mut credits) = shared.credits.lock() {
                credits.disconnected(handle);
                shared.credit_ready.notify_all();
            }
            if let Ok(mut sending) = shared.sending.lock() {
                sending.remove(&handle);
            }
            if let Ok(mut t) = shared.transactions.lock() {
                t.disconnected(handle);
                shared.response_ready.notify_all();
            }
            shared.push_event(BleEvent::Disconnected { conn: handle, reason });
        }
        Event::Reports(reports) => {
            for r in reports {
                let done = shared.partial_reports.lock().map(|mut g| g.gather(r, Instant::now())).unwrap_or_default();
                for whole in done {
                    shared.push_event(BleEvent::Report(whole));
                }
            }
        }
        Event::AdvertisingEnded { set, conn, .. } => {
            if let (Some(conn), Ok(mut sets)) = (conn, shared.connection_sets.lock()) {
                sets.insert(conn, set);
            }
            shared.push_event(BleEvent::AdvertisingEnded { set, conn });
        }
        _ => {}
    }
}

/// Whether an ATT PDU goes to our server (requests, commands, confirmations) rather than to our client side
/// (responses, errors, notifications, indications).
pub fn for_server(opcode: u8) -> bool {
    match opcode {
        att::op::CONFIRM => true,
        att::op::ERROR | att::op::NOTIFY | att::op::INDICATE => false,
        other => (other & 0x3f) % 2 == 0,
    }
}

/// The ACL thread: L2CAP frames put together; ATT on CID 4 answered by the connection's server, handed to a
/// waiting request, or given to the user.
fn read_acl(mut endpoint: Endpoint<Bulk, In>, shared: &Shared) {
    let mut reassembler = hci::Reassembler::default();
    for _ in 0..4 {
        endpoint.submit(Buffer::new(1024));
    }
    while !shared.stop.load(Ordering::Relaxed) {
        let Some(done) = endpoint.wait_next_complete(POLL) else { continue };
        if let Err(e) = done.status {
            if let Ok(mut last) = shared.last_error.lock() {
                *last = Some(format!("ACL endpoint: {e}"));
            }
            return;
        }
        let frame = reassembler.packet(&done.buffer[..done.actual_len]);
        endpoint.submit(Buffer::new(1024));
        let Some((conn, cid, pdu)) = frame else { continue };
        if cid != hci::CID_ATT || pdu.is_empty() || !shared.is_connected(conn) {
            continue;
        }
        if shared.trace.load(Ordering::Relaxed) {
            shared.push_event(BleEvent::Att { conn, from_peer: true, pdu: pdu.clone() });
        }
        if for_server(pdu[0]) {
            let answer = {
                let Ok(mut servers) = shared.servers.lock() else { continue };
                match servers.get_mut(&conn) {
                    Some(server) => server.handle(&pdu),
                    None if pdu[0] & 0x40 == 0 && pdu[0] != att::op::CONFIRM => {
                        (Some(att::error_rsp(pdu[0], 0, att::error::REQUEST_NOT_SUPPORTED)), None)
                    }
                    None => (None, None),
                }
            };
            if let Some(rsp) = answer.0 {
                let _ = shared.send_l2cap(conn, hci::CID_ATT, &rsp);
            }
            if let Some(what) = answer.1 {
                shared.push_event(BleEvent::Served { conn, what });
            }
        } else if let Some((handle, value, indication)) = att::parse_value(&pdu) {
            if indication {
                let _ = shared.send_l2cap(conn, hci::CID_ATT, &[att::op::CONFIRM]);
            }
            shared.push_event(BleEvent::Value { conn, handle, value: value.to_vec(), indication });
        } else if let Ok(mut t) = shared.transactions.lock() {
            // Anything but the answer to our one request outstanding is dropped.
            if t.answer(conn, &pdu) {
                shared.response_ready.notify_all();
            }
        }
    }
    endpoint.cancel_all();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn att_pdus_go_to_the_right_side() {
        for request in
            [att::op::MTU_REQ, att::op::READ_BY_GROUP_REQ, att::op::WRITE_REQ, att::op::WRITE_CMD, att::op::CONFIRM]
        {
            assert!(for_server(request), "{request:02x}");
        }
        for answer in [
            att::op::ERROR,
            att::op::MTU_RSP,
            att::op::READ_RSP,
            att::op::WRITE_RSP,
            att::op::NOTIFY,
            att::op::INDICATE,
        ] {
            assert!(!for_server(answer), "{answer:02x}");
        }
    }

    fn connected_to(peer: [u8; 6], status: u8) -> Event {
        Event::Connected(Connection {
            status,
            handle: 0x40,
            role: 0,
            peer_type: 1,
            peer,
            interval: 24,
            latency: 0,
            timeout: 500,
        })
    }

    #[test]
    fn a_flood_of_reports_neither_pushes_out_nor_delays_what_happens_on_a_link() {
        let shared = Shared::default();
        handle_event(Event::Disconnected { handle: 0x40, reason: 0x13 }, &shared);
        for _ in 0..EVENT_QUEUE + 10 {
            shared.push_event(BleEvent::Report(piece(None, 0, b"flood")));
        }
        let mut events = shared.events.lock().unwrap();
        assert_eq!(events.pop(), Some(BleEvent::Disconnected { conn: 0x40, reason: 0x13 }));
        assert_eq!(events.reports.len(), EVENT_QUEUE);
        drop(events);
        // The links' own data piling up goes before a disconnection does.
        shared.push_event(BleEvent::Disconnected { conn: 0x41, reason: 0x08 });
        for _ in 0..EVENT_QUEUE + 10 {
            shared.push_event(BleEvent::Value { conn: 0x42, handle: 3, value: vec![1], indication: true });
        }
        let mut events = shared.events.lock().unwrap();
        assert_eq!(events.links.len(), EVENT_QUEUE);
        assert_eq!(events.pop(), Some(BleEvent::Disconnected { conn: 0x41, reason: 0x08 }));
    }

    #[test]
    fn a_connection_s_first_data_waits_for_the_connection() {
        let shared = Shared::default();
        shared.template.lock().unwrap().replace(Database::default());
        std::thread::scope(|threads| {
            let served =
                threads.spawn(|| shared.is_connected(0x40) && shared.servers.lock().unwrap().contains_key(&0x40));
            std::thread::sleep(Duration::from_millis(20));
            handle_event(connected_to([9; 6], 0), &shared);
            assert!(served.join().unwrap());
        });
        handle_event(Event::Disconnected { handle: 0x40, reason: 0x13 }, &shared);
        assert!(!shared.is_connected(0x40));
    }

    #[test]
    fn a_connection_made_as_its_attempt_is_cancelled_is_given_back() {
        let shared = Shared::default();
        let (peer, go_on) = ([9; 6], AtomicBool::new(false));
        let at_once = Duration::from_millis(30);
        let made = shared.connect(peer, at_once, &go_on, || Ok(()), || handle_event(connected_to(peer, 0), &shared));
        assert_eq!(made.unwrap().handle, 0x40);
        handle_event(Event::Disconnected { handle: 0x40, reason: 0x13 }, &shared);
        // Cancelled in time: the controller says so, and the attempt ends then, not after the whole wait.
        let started = Instant::now();
        let none = shared.connect(peer, at_once, &go_on, || Ok(()), || handle_event(connected_to(peer, 2), &shared));
        assert!(none.is_err() && started.elapsed() < CANCEL_TIME);
        // Told to give up while it waits: cancelled at once.
        let cancelled = AtomicBool::new(true);
        let long = Duration::from_secs(60);
        let none = shared.connect(peer, long, &cancelled, || Ok(()), || handle_event(connected_to(peer, 2), &shared));
        assert!(none.is_err() && started.elapsed() < CANCEL_TIME);
    }

    #[test]
    fn acl_credits_come_back_per_connection_on_completion_failure_and_disconnection() {
        let mut c = AclCredits::new(3);
        assert_eq!(c.take(0x40), Credit::Gone, "no such connection yet");
        c.connected(0x40);
        c.connected(0x41);
        assert_eq!((c.take(0x40), c.take(0x40), c.take(0x41)), (Credit::Taken, Credit::Taken, Credit::Taken));
        assert_eq!(c.take(0x41), Credit::Busy);
        assert!(c.take_would_wait(0x41) && !c.take_would_wait(0x42));
        // A completion for more packets than the connection holds, or for an unknown one, frees no more.
        c.give_back(0x41, u16::MAX);
        c.give_back(0x99, 5);
        assert_eq!(c.free(), 1);
        // A packet the controller never took.
        c.give_back(0x40, 1);
        assert_eq!(c.free(), 2);
        // The phone walks away: its packets are the controller's to drop.
        c.disconnected(0x40);
        assert_eq!(c.free(), 3);
        assert_eq!(c.take(0x40), Credit::Gone);
        c.give_back(0x40, 1);
        assert_eq!(c.free(), 3, "a late completion of a link gone");
    }

    #[test]
    fn one_att_request_per_link_matched_by_its_response_or_error() {
        let mut t = Transactions::default();
        t.begin(1, att::op::READ_REQ).unwrap();
        assert!(t.busy(1) && t.begin(1, att::op::WRITE_REQ).is_err());
        // Unsolicited PDUs, another request's answer and an error about another request are dropped.
        assert!(!t.answer(1, &[att::op::WRITE_RSP]));
        assert!(!t.answer(1, &[att::op::ERROR, att::op::WRITE_REQ, 0, 0, 0x0a]));
        assert!(!t.answer(2, &[att::op::READ_RSP, 1]));
        assert!(t.answer(1, &[att::op::READ_RSP, 7]));
        assert!(!t.answer(1, &[att::op::READ_RSP, 8]), "a second answer");
        assert_eq!(t.finish(1, false), Ok(vec![att::op::READ_RSP, 7]));
        assert!(!t.busy(1));
        // An Error Response naming the request answers it.
        t.begin(1, att::op::WRITE_REQ).unwrap();
        assert!(t.answer(1, &[att::op::ERROR, att::op::WRITE_REQ, 3, 0, 0x03]));
        assert_eq!(t.finish(1, false).unwrap()[0], att::op::ERROR);
        // The link ends while a request waits.
        t.begin(1, att::op::READ_REQ).unwrap();
        t.disconnected(1);
        assert!(!t.waiting(1) && t.finish(1, false).is_err());
        assert!(!t.busy(1));
        // No answer in time: no more requests on that link until it ends.
        t.begin(1, att::op::READ_REQ).unwrap();
        assert!(t.finish(1, true).is_err());
        assert!(!t.answer(1, &[att::op::READ_RSP, 1]), "a late answer");
        assert!(t.begin(1, att::op::READ_REQ).is_err());
        t.disconnected(1);
        assert!(t.begin(1, att::op::READ_REQ).is_ok(), "a new link on the same handle");
        // A request never sent.
        t.cancel(1);
        assert!(!t.busy(1));
    }

    fn piece(sid: Option<u8>, status: u16, data: &[u8]) -> Report {
        Report {
            properties: hci::props::CONNECTABLE | status << 5,
            address_type: 1,
            address: [1, 2, 3, 4, 5, 6],
            data: data.to_vec(),
            rssi: -50,
            sid,
        }
    }

    #[test]
    fn extended_reports_are_put_together_and_keep_their_status() {
        let mut g = Gatherer::default();
        let now = Instant::now();
        assert_eq!(g.gather(piece(None, 0, b"legacy"), now)[0].data, b"legacy");
        assert!(g.gather(piece(Some(3), 1, b"ab"), now).is_empty());
        let whole = g.gather(piece(Some(3), 0, b"cd"), now);
        assert_eq!((whole[0].data.as_slice(), whole[0].data_status()), (&b"abcd"[..], 0));
        // Truncated by the controller: it stays truncated.
        assert!(g.gather(piece(Some(3), 1, b"ab"), now).is_empty());
        assert_eq!(g.gather(piece(Some(3), 2, b"c"), now)[0].data_status(), 2);
    }

    #[test]
    fn extended_reports_past_the_limit_end_truncated_and_nothing_starts_mid_chain() {
        let mut g = Gatherer::default();
        let now = Instant::now();
        let chunk = [0x55u8; 229];
        for _ in 0..8 {
            assert!(g.gather(piece(Some(1), 1, &chunk), now).is_empty());
        }
        // Past 1650 bytes: the pieces up to the last are dropped, no report starts from one of them.
        for _ in 0..3 {
            assert!(g.gather(piece(Some(1), 1, &chunk), now).is_empty());
        }
        let end = g.gather(piece(Some(1), 0, b"tail"), now);
        assert_eq!((end.len(), end[0].data.len(), end[0].data_status()), (1, REPORT_DATA_MAX, 2));
        assert!(g.partial.is_empty());
    }

    #[test]
    fn a_chain_lives_while_its_pieces_keep_coming_and_one_that_stops_ends_truncated() {
        let mut g = Gatherer::default();
        let start = Instant::now();
        let step = PARTIAL_AGE / 2;
        // Pieces each within the age of the one before: the chain outlives the age of its first piece.
        assert!(g.gather(piece(Some(1), 1, b"a"), start).is_empty());
        assert!(g.gather(piece(Some(1), 1, b"b"), start + step).is_empty());
        assert!(g.gather(piece(Some(1), 1, b"c"), start + step * 2).is_empty());
        let whole = g.gather(piece(Some(1), 0, b"d"), start + step * 3);
        assert_eq!((whole[0].data.as_slice(), whole[0].data_status()), (&b"abcd"[..], 0));
        // A chain whose next piece does not come in time is given out truncated...
        let t = start + step * 4;
        assert!(g.gather(piece(Some(1), 1, b"old"), t).is_empty());
        let later = t + PARTIAL_AGE;
        let out = g.gather(piece(Some(1), 1, b"rest"), later);
        assert_eq!((out[0].data.as_slice(), out[0].data_status()), (&b"old"[..], 2));
        // ...and the pieces still coming for it have lost their start: truncated too.
        let end = g.gather(piece(Some(1), 0, b"!"), later);
        assert_eq!((end[0].data.as_slice(), end[0].data_status()), (&b"rest!"[..], 2));
        // Once that is over, a new chain of the same advertiser is whole again.
        let much_later = later + PARTIAL_AGE;
        assert!(g.gather(piece(Some(1), 1, b"x"), much_later).is_empty());
        assert_eq!(g.gather(piece(Some(1), 0, b"y"), much_later)[0].data_status(), 0);
    }

    #[test]
    fn partial_reports_are_bounded_and_one_pushed_out_ends_truncated() {
        let mut g = Gatherer::default();
        let now = Instant::now();
        let mut pushed_out = Vec::new();
        for i in 0..(PARTIAL_MAX as u8 + 10) {
            let mut r = piece(Some(1), 1, b"x");
            r.address[0] = i;
            pushed_out.extend(g.gather(r, now + Duration::from_millis(u64::from(i))));
        }
        assert_eq!(g.partial.len(), PARTIAL_MAX);
        assert_eq!(pushed_out.len(), 10);
        assert!(pushed_out.iter().all(|r| r.data_status() == 2 && r.address[0] < 10));
        // The rest of a chain pushed out has lost its start.
        let mut r = piece(Some(1), 0, b"end");
        r.address[0] = 0;
        assert_eq!(g.gather(r, now + Duration::from_millis(100))[0].data_status(), 2);
        assert!(g.cut.len() <= PARTIAL_MAX + 1);
    }

    #[test]
    fn a_late_acl_completion_is_told_to_its_own_connection() {
        let mut in_flight: VecDeque<u16> = VecDeque::new();
        // A packet of 0x40 neither done nor cancelled in time; then 0x41's packet is about to go.
        in_flight.push_back(0x40);
        // The completion that comes next is 0x40's: its failure frees 0x40's buffer, not 0x41's.
        assert_eq!(transfer_ended(&mut in_flight, false), Some((0x40, true)));
        in_flight.push_back(0x41);
        assert_eq!(transfer_ended(&mut in_flight, true), Some((0x41, false)));
        assert_eq!(transfer_ended(&mut in_flight, true), None);
    }

    #[test]
    fn the_packets_of_one_frame_are_never_interleaved_with_another_s_on_the_same_link() {
        // The send lock as send_l2cap takes it: per connection, held for the whole frame.
        let shared = Shared::default();
        let lock_of = |conn: u16| shared.sending.lock().unwrap().entry(conn).or_default().clone();
        let a = lock_of(0x40);
        let held = a.lock().unwrap();
        assert!(lock_of(0x40).try_lock().is_err(), "a second frame on the same link waits");
        assert!(lock_of(0x41).try_lock().is_ok(), "another link does not");
        drop(held);
        assert!(lock_of(0x40).try_lock().is_ok());
    }

    #[test]
    fn acl_buffers_from_le_or_shared_with_br_edr() {
        let never = || -> Result<Vec<u8>, String> { panic!("not asked") };
        assert_eq!(acl_buffers(&[0, 251, 0, 8], never), Ok((251, 8)));
        // Shared buffers: Read Buffer Size's ACL length and count.
        let shared = || Ok(vec![0, 0xfd, 0x03, 0xff, 0x08, 0x00, 0x00, 0x00]);
        assert_eq!(acl_buffers(&[0, 0, 0, 0], shared), Ok((1021, 8)));
        assert!(acl_buffers(&[0, 0, 0, 0], || Ok(vec![0, 0, 0, 0, 0, 0, 0, 0])).is_err());
        assert!(acl_buffers(&[0x01], never).is_err());
    }
}
