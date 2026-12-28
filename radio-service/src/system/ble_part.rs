// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The worker's Bluetooth part: Quick Share's BLE medium on the stick
//! ([`frankini_radio::qsble`]), relayed to the broker.
//!
//! One router thread reads the medium: sightings go up as `bleSighting` (dropped when the broker's queue is full, as
//! the next advertisement repeats them), phones that open a Weave link get a link id of the worker's range and a
//! thread of their own. Each link's thread alternates between the broker's packets for it (each answered with
//! `bleSent` once the phone took it, one at a time) and the phone's packets, which go up as Weave frames. A link
//! that fails, or whose phone leaves, is reported closed and its thread ends. At most [`MAX_BLE_LINKS`] links, those
//! still connecting included. A link has its place and its thread from the moment it is asked for, so the broker's close
//! reaches it while it connects too. The part ends once all its threads have: nothing uses the medium after it.
//!
//! A medium that stops by itself (its stick unplugged) is reported with `bleFailed`; the broker then closes the part.
//!
//! Everything from the air is checked for size before it crosses: a sighting with more service data than
//! [`MAX_SERVICE_DATA`] or a packet longer than [`MAX_WEAVE_PACKET`] is dropped here.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use frankini_radio::qsble::{MediumEvent, QsAdvertisement, QuickShareBle, WeaveLink};
use tokio::sync::mpsc;

use crate::link::{
    Frame, FromWorker, ToWorker, LAST_BROKER_LINK, MAX_SERVICE_DATA, MAX_WEAVE_PACKET, MIN_WEAVE_PACKET,
};
use crate::protocol::MAX_BLE_LINKS;

/// How long a link's thread waits for the phone before it looks at the broker's packets again.
const LINK_POLL: Duration = Duration::from_millis(20);
/// How long the router waits for the medium before it looks at the stop flag again.
const ROUTER_POLL: Duration = Duration::from_millis(50);
/// How long a connection to a phone may take.
const CONNECT_TIME: Duration = Duration::from_secs(10);

enum LinkCommand {
    Send(Vec<u8>),
    Close,
}

/// A link's way in.
#[derive(Clone)]
struct LinkEntry {
    commands: std_mpsc::Sender<LinkCommand>,
    /// The broker closed it, or the part is ending.
    closed: Arc<AtomicBool>,
}

impl LinkEntry {
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.commands.send(LinkCommand::Close);
    }
}

type Links = Arc<Mutex<HashMap<u16, LinkEntry>>>;

/// An open link of the medium, closed when dropped, whatever ends it.
struct OpenLink(Box<dyn WeaveLink>);

impl Drop for OpenLink {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// What the link's threads share with the part.
#[derive(Clone)]
struct Shared {
    out: mpsc::Sender<Frame<FromWorker>>,
    links: Links,
    /// The threads of the links, until each is found ended.
    threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

/// The medium while it is open.
pub struct BlePart {
    medium: Arc<dyn QuickShareBle>,
    shared: Shared,
    stop: Arc<AtomicBool>,
    router: Option<JoinHandle<()>>,
}

fn reason(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// A report to the broker from a thread; the link to it may be gone, which ends the worker anyway.
fn report(out: &mpsc::Sender<Frame<FromWorker>>, message: FromWorker) {
    let _ = out.blocking_send(Frame::Control(message));
}

fn packet_size(link: &dyn WeaveLink) -> u16 {
    link.max_packet().clamp(MIN_WEAVE_PACKET, MAX_WEAVE_PACKET as u16)
}

impl BlePart {
    /// Starts relaying `medium` to the broker through `out`.
    pub fn start(medium: Arc<dyn QuickShareBle>, out: mpsc::Sender<Frame<FromWorker>>) -> std::io::Result<BlePart> {
        let shared = Shared { out, links: Links::default(), threads: Arc::default() };
        let stop = Arc::new(AtomicBool::new(false));
        let router = {
            let (medium, shared, stop) = (medium.clone(), shared.clone(), stop.clone());
            std::thread::Builder::new()
                .name("ble-router".into())
                .spawn(move || route(medium.as_ref(), &shared, &stop))?
        };
        Ok(BlePart { medium, shared, stop, router: Some(router) })
    }

    /// Runs one of the broker's commands that have an answer (advertising and scanning).
    pub fn command(&self, command: &ToWorker) -> Result<(), String> {
        match command {
            ToWorker::BleAdvertise { slot, uuid, data, extended, connectable } => {
                // From the stick's own address: no address is taken from the client.
                let advertisement = QsAdvertisement {
                    uuid: *uuid,
                    service_data: data.clone(),
                    extended: *extended,
                    connectable: *connectable,
                    address: None,
                };
                self.medium.advertise(*slot, &advertisement)
            }
            ToWorker::BleStopAdvertising { slot } => self.medium.stop_advertising(*slot),
            ToWorker::BleScan { on } => self.medium.scan(*on),
            _ => Err("not a command with an answer".into()),
        }
    }

    /// Opens link `link` to `address`, off the caller's thread; `bleLink` or `bleLinkClosed` follows, or neither when the
    /// broker closes it first. An error says why it was not even tried.
    pub fn connect(&self, link: u16, address: [u8; 6], random: bool) -> Result<(), &'static str> {
        let medium = self.medium.clone();
        self.shared.link(link, move |closed| {
            let weave = OpenLink(medium.connect(address, random, CONNECT_TIME, closed)?);
            let max_packet = packet_size(weave.0.as_ref());
            Ok((weave, FromWorker::BleLink { link, max_packet }))
        })
    }

    /// Puts `packet` on `link`; `bleSent` answers it, unless there is no such link (false).
    pub fn send(&self, link: u16, packet: Vec<u8>) -> bool {
        lock(&self.shared.links).get(&link).is_some_and(|l| l.commands.send(LinkCommand::Send(packet)).is_ok())
    }

    pub fn close_link(&self, link: u16) {
        if let Some(link) = lock(&self.shared.links).remove(&link) {
            link.close();
        }
    }
}

impl Drop for BlePart {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // The router first: it adds no link afterwards.
        if let Some(router) = self.router.take() {
            let _ = router.join();
        }
        for (_, link) in lock(&self.shared.links).drain() {
            link.close();
        }
        let threads = std::mem::take(&mut *lock(&self.shared.threads));
        for thread in threads {
            let _ = thread.join();
        }
    }
}

impl Shared {
    /// Gives link `link` its place and a thread, where `open` makes it and says how to announce it; then its packets
    /// go both ways until it ends. An error when there is no room (or no thread).
    fn link(
        &self,
        link: u16,
        open: impl FnOnce(&AtomicBool) -> Result<(OpenLink, FromWorker), String> + Send + 'static,
    ) -> Result<(), &'static str> {
        let (commands, queue) = std_mpsc::channel();
        let entry = LinkEntry { commands, closed: Arc::default() };
        {
            let mut links = lock(&self.links);
            if links.len() >= MAX_BLE_LINKS || links.contains_key(&link) {
                return Err("too many links");
            }
            links.insert(link, entry.clone());
        }
        let (out, links, closed) = (self.out.clone(), self.links.clone(), entry.closed.clone());
        let spawned = std::thread::Builder::new().name("ble-link".into()).spawn(move || {
            let why = match open(&closed) {
                Ok((weave, announced)) => {
                    if !closed.load(Ordering::Relaxed) {
                        report(&out, announced);
                    }
                    let why = serve_link(link, weave.0.as_ref(), &queue, &out, &closed);
                    drop(weave);
                    why
                }
                Err(why) => Some(why),
            };
            // The broker may have closed this one and opened another by the same number.
            let mut links = lock(&links);
            if links.get(&link).is_some_and(|l| Arc::ptr_eq(&l.closed, &closed)) {
                links.remove(&link);
            }
            drop(links);
            if let Some(why) = why.filter(|_| !closed.load(Ordering::Relaxed)) {
                report(&out, FromWorker::BleLinkClosed { link, reason: reason(&why) });
            }
        });
        let mut threads = lock(&self.threads);
        threads.retain(|t| !t.is_finished());
        match spawned {
            Ok(thread) => {
                threads.push(thread);
                Ok(())
            }
            Err(_) => {
                lock(&self.links).remove(&link);
                Err("no thread for the link")
            }
        }
    }
}

/// One link until it ends: `Some(reason)` when it ended by itself, `None` when the broker closed it.
fn serve_link(
    link: u16,
    weave: &dyn WeaveLink,
    queue: &std_mpsc::Receiver<LinkCommand>,
    out: &mpsc::Sender<Frame<FromWorker>>,
    closed: &AtomicBool,
) -> Option<String> {
    loop {
        if closed.load(Ordering::Relaxed) {
            return None;
        }
        match queue.try_recv() {
            Ok(LinkCommand::Send(packet)) => {
                let ok = weave.send(&packet).is_ok();
                report(out, FromWorker::BleSent { link, ok });
                continue;
            }
            Ok(LinkCommand::Close) | Err(std_mpsc::TryRecvError::Disconnected) => return None,
            Err(std_mpsc::TryRecvError::Empty) => {}
        }
        match weave.recv(LINK_POLL) {
            Ok(Some(packet)) if (1..=MAX_WEAVE_PACKET).contains(&packet.len()) => {
                if out.blocking_send(Frame::Weave { link, packet }).is_err() {
                    return None;
                }
            }
            // An empty or oversized packet is not Weave's: dropped.
            Ok(Some(_)) | Ok(None) => {}
            Err(why) => return Some(why),
        }
    }
}

/// The router: sightings and phones that open links.
fn route(medium: &dyn QuickShareBle, shared: &Shared, stop: &AtomicBool) {
    let mut next_link = LAST_BROKER_LINK + 1;
    while !stop.load(Ordering::Relaxed) {
        let Some(event) = medium.next(ROUTER_POLL) else { continue };
        match event {
            MediumEvent::Sighting(s) => {
                if s.service_data.len() > MAX_SERVICE_DATA || !crate::link::BLE_UUIDS.contains(&s.uuid) {
                    continue;
                }
                let sighting = FromWorker::BleSighting {
                    address: s.address,
                    random: s.random,
                    rssi: s.rssi,
                    connectable: s.connectable,
                    extended: s.extended,
                    uuid: s.uuid,
                    data: s.service_data,
                };
                // Sightings repeat: one the broker has no room for is dropped.
                let _ = shared.out.try_send(Frame::Control(sighting));
            }
            MediumEvent::Incoming { link: weave, slot } => {
                let link = {
                    let held = lock(&shared.links);
                    let mut candidate = next_link;
                    while held.contains_key(&candidate) {
                        candidate = if candidate == u16::MAX { LAST_BROKER_LINK + 1 } else { candidate + 1 };
                    }
                    candidate
                };
                next_link = if link == u16::MAX { LAST_BROKER_LINK + 1 } else { link + 1 };
                let max_packet = packet_size(weave.as_ref());
                let slot = slot.filter(|s| *s < crate::link::MAX_SLOTS);
                let announced = FromWorker::BleIncoming { link, slot, max_packet };
                // Past the limit the phone is let go, and the broker is not told of it.
                let weave = OpenLink(weave);
                let _ = shared.link(link, move |_| Ok((weave, announced)));
            }
            MediumEvent::Failed(why) => {
                report(&shared.out, FromWorker::BleFailed { reason: reason(&why) });
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use crate::link::Checked;
    use frankini_radio::qsble::Sighting;

    /// A medium in memory: events are queued by the test, links are pairs of queues.
    #[derive(Default)]
    struct Memory {
        events: Mutex<std::collections::VecDeque<MediumEvent>>,
        advertised: Mutex<Vec<(u8, QsAdvertisement)>>,
        refuse: AtomicBool,
        /// Connections take this long, unless cancelled.
        connect_time: Mutex<Duration>,
        /// The links the part has closed.
        closed: Arc<AtomicUsize>,
        phones: Mutex<Vec<Phone>>,
    }

    /// The phone's end of a link.
    struct Phone {
        to_us: std_mpsc::Sender<Vec<u8>>,
        from_us: std_mpsc::Receiver<Vec<u8>>,
    }

    struct MemoryLink {
        incoming: Mutex<std_mpsc::Receiver<Vec<u8>>>,
        outgoing: std_mpsc::Sender<Vec<u8>>,
        closed: Arc<AtomicUsize>,
    }

    impl WeaveLink for MemoryLink {
        fn send(&self, packet: &[u8]) -> Result<(), String> {
            self.outgoing.send(packet.to_vec()).map_err(|_| "the phone left".to_string())
        }
        fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
            match lock(&self.incoming).recv_timeout(timeout) {
                Ok(packet) => Ok(Some(packet)),
                Err(std_mpsc::RecvTimeoutError::Timeout) => Ok(None),
                Err(std_mpsc::RecvTimeoutError::Disconnected) => Err("the phone left".into()),
            }
        }
        fn max_packet(&self) -> u16 {
            509
        }
        fn peer(&self) -> [u8; 6] {
            [1; 6]
        }
        fn close(&self) {
            self.closed.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Memory {
        fn link(&self) -> Box<dyn WeaveLink> {
            let (to_us, incoming) = std_mpsc::channel();
            let (outgoing, from_us) = std_mpsc::channel();
            lock(&self.phones).push(Phone { to_us, from_us });
            Box::new(MemoryLink { incoming: Mutex::new(incoming), outgoing, closed: self.closed.clone() })
        }
    }

    impl QuickShareBle for Memory {
        fn slots(&self) -> u8 {
            4
        }
        fn advertise(&self, slot: u8, adv: &QsAdvertisement) -> Result<(), String> {
            lock(&self.advertised).push((slot, adv.clone()));
            Ok(())
        }
        fn stop_advertising(&self, _slot: u8) -> Result<(), String> {
            Ok(())
        }
        fn scan(&self, _on: bool) -> Result<(), String> {
            Ok(())
        }
        fn next(&self, timeout: Duration) -> Option<MediumEvent> {
            let event = lock(&self.events).pop_front();
            if event.is_none() {
                std::thread::sleep(timeout.min(Duration::from_millis(5)));
            }
            event
        }
        fn connect(
            &self,
            _address: [u8; 6],
            _random: bool,
            _timeout: Duration,
            cancelled: &AtomicBool,
        ) -> Result<Box<dyn WeaveLink>, String> {
            let up = std::time::Instant::now() + *lock(&self.connect_time);
            while std::time::Instant::now() < up {
                if cancelled.load(Ordering::Relaxed) {
                    return Err("no connection".into());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if self.refuse.load(Ordering::Relaxed) {
                return Err("no answer\nfrom the phone".into());
            }
            Ok(self.link())
        }
    }

    fn next(reports: &mut mpsc::Receiver<Frame<FromWorker>>) -> Frame<FromWorker> {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match reports.try_recv() {
                Ok(frame) => return frame,
                Err(_) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(2)),
                Err(e) => panic!("no report: {e}"),
            }
        }
    }

    #[test]
    fn links_we_open_carry_packets_both_ways() {
        let medium = Arc::new(Memory::default());
        let (out, mut reports) = mpsc::channel(64);
        let part = BlePart::start(medium.clone(), out).unwrap();
        part.connect(1, [9; 6], true).unwrap();
        assert_eq!(next(&mut reports), Frame::Control(FromWorker::BleLink { link: 1, max_packet: 509 }));
        assert!(part.send(1, vec![0x80, 0, 1, 0, 1, 1, 0xfd]));
        assert_eq!(next(&mut reports), Frame::Control(FromWorker::BleSent { link: 1, ok: true }));
        let phone = lock(&medium.phones).pop().unwrap();
        assert_eq!(phone.from_us.recv().unwrap(), vec![0x80, 0, 1, 0, 1, 1, 0xfd]);
        phone.to_us.send(vec![0x81, 0, 1, 1, 0xfd]).unwrap();
        assert_eq!(next(&mut reports), Frame::Weave { link: 1, packet: vec![0x81, 0, 1, 1, 0xfd] });
        // Too long for Weave: dropped; the next one still comes.
        phone.to_us.send(vec![0; MAX_WEAVE_PACKET + 1]).unwrap();
        phone.to_us.send(vec![0x04]).unwrap();
        assert_eq!(next(&mut reports), Frame::Weave { link: 1, packet: vec![0x04] });
        // The phone leaves: the link is reported closed, with a reason that may cross.
        drop(phone);
        let Frame::Control(closed) = next(&mut reports) else { panic!("not a report") };
        assert!(matches!(&closed, FromWorker::BleLinkClosed { link: 1, .. }));
        assert!(closed.checked().is_ok());
        // There is no such link for a packet any more.
        assert!(!part.send(1, vec![1]));
    }

    #[test]
    fn a_refused_connection_is_reported_with_a_clean_reason() {
        let medium = Arc::new(Memory::default());
        medium.refuse.store(true, Ordering::Relaxed);
        let (out, mut reports) = mpsc::channel(64);
        let part = BlePart::start(medium, out).unwrap();
        part.connect(7, [9; 6], true).unwrap();
        let Frame::Control(closed) = next(&mut reports) else { panic!("not a report") };
        assert_eq!(closed, FromWorker::BleLinkClosed { link: 7, reason: "no answerfrom the phone".into() });
        drop(part);
    }

    #[test]
    fn phones_that_connect_get_links_of_the_worker_s_range_and_sightings_are_checked() {
        let medium = Arc::new(Memory::default());
        let (out, mut reports) = mpsc::channel(64);
        let sighting = |uuid: u16, data: usize| {
            MediumEvent::Sighting(Sighting {
                address: [1; 6],
                random: true,
                rssi: -50,
                connectable: true,
                extended: false,
                uuid,
                service_data: vec![7; data],
            })
        };
        {
            let mut events = lock(&medium.events);
            events.push_back(sighting(0xfef3, MAX_SERVICE_DATA + 1));
            events.push_back(sighting(0x1234, 3));
            events.push_back(sighting(0xfef3, 24));
            for _ in 0..MAX_BLE_LINKS + 1 {
                events.push_back(MediumEvent::Incoming { link: medium.link(), slot: Some(1) });
            }
        }
        let part = BlePart::start(medium.clone(), out).unwrap();
        let Frame::Control(FromWorker::BleSighting { uuid, data, .. }) = next(&mut reports) else {
            panic!("not a sighting")
        };
        assert_eq!((uuid, data.len()), (0xfef3, 24), "the oversized and foreign ones were dropped");
        let mut ids = Vec::new();
        for _ in 0..MAX_BLE_LINKS {
            let Frame::Control(incoming) = next(&mut reports) else { panic!("not a report") };
            assert!(incoming.clone().checked().is_ok());
            let FromWorker::BleIncoming { link, slot: Some(1), max_packet: 509 } = incoming else {
                panic!("{incoming:?}")
            };
            ids.push(link);
        }
        assert!(ids.iter().all(|link| *link > LAST_BROKER_LINK));
        std::thread::sleep(Duration::from_millis(100));
        assert!(reports.try_recv().is_err(), "the link past the limit was not taken");
        assert_eq!(lock(&part.shared.links).len(), MAX_BLE_LINKS);
        assert_eq!(medium.closed.load(Ordering::Relaxed), 1, "its phone was let go");
        part.close_link(ids[0]);
        assert_eq!(lock(&part.shared.links).len(), MAX_BLE_LINKS - 1);
        drop(part);
        assert_eq!(medium.closed.load(Ordering::Relaxed), MAX_BLE_LINKS + 1);
    }

    #[test]
    fn a_link_closed_while_it_connects_does_not_stay_open() {
        let medium = Arc::new(Memory::default());
        let (out, mut reports) = mpsc::channel(64);
        let part = BlePart::start(medium.clone(), out).unwrap();
        *lock(&medium.connect_time) = Duration::from_secs(60);
        part.connect(1, [9; 6], true).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        part.close_link(1);
        // Its number is free, and the one opened by it next is not taken for the first.
        *lock(&medium.connect_time) = Duration::ZERO;
        part.connect(1, [9; 6], true).unwrap();
        assert_eq!(next(&mut reports), Frame::Control(FromWorker::BleLink { link: 1, max_packet: 509 }));
        // The first gives up at once: its connection would have taken a minute.
        let started = std::time::Instant::now();
        while lock(&part.shared.threads).iter().filter(|t| !t.is_finished()).count() > 1 {
            assert!(started.elapsed() < Duration::from_secs(30), "the first is still connecting");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(part.send(1, vec![1]));
        assert_eq!(next(&mut reports), Frame::Control(FromWorker::BleSent { link: 1, ok: true }));
    }

    #[test]
    fn links_that_are_connecting_have_their_place() {
        let medium = Arc::new(Memory::default());
        let (out, _reports) = mpsc::channel(64);
        let part = BlePart::start(medium.clone(), out).unwrap();
        *lock(&medium.connect_time) = Duration::from_secs(60);
        for link in 1..=MAX_BLE_LINKS as u16 {
            part.connect(link, [9; 6], true).unwrap();
        }
        assert_eq!(part.connect(100, [9; 6], true), Err("too many links"));
        // The part ends with all of its threads: nothing of it keeps the medium.
        let started = std::time::Instant::now();
        drop(part);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(Arc::strong_count(&medium), 1);
    }

    #[test]
    fn a_medium_that_stops_by_itself_is_reported() {
        let medium = Arc::new(Memory::default());
        let (out, mut reports) = mpsc::channel(64);
        let _part = BlePart::start(medium.clone(), out).unwrap();
        lock(&medium.events).push_back(MediumEvent::Failed("event endpoint: gone".into()));
        assert_eq!(next(&mut reports), Frame::Control(FromWorker::BleFailed { reason: "event endpoint: gone".into() }));
    }

    #[test]
    fn advertising_commands_reach_the_medium() {
        let medium = Arc::new(Memory::default());
        let (out, _reports) = mpsc::channel(64);
        let part = BlePart::start(medium.clone(), out).unwrap();
        let advertise =
            ToWorker::BleAdvertise { slot: 2, uuid: 0xfe2c, data: vec![1, 2], extended: false, connectable: false };
        part.command(&advertise).unwrap();
        assert_eq!(lock(&medium.advertised)[0].1.uuid, 0xfe2c);
        assert!(part.command(&ToWorker::BleClose).is_err());
    }
}
