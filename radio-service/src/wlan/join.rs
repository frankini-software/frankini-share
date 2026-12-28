// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! One join of a network, in the worker: the station (`frankini-radio`'s `StickStation`, behind [`Station`]) and the
//! network's IPv4 side ([`super::lan::Lan`]) together, reporting to the broker.
//!
//! The station connects; then the lease is asked for; once it is there the broker hears [`Report::Up`] and IPv4
//! packets cross both ways ([`Report::Packet`] to the broker, [`Join::from_broker`] to the network). Any end (the
//! station's, the lease's, [`Join::stop`]) is one [`Report::Down`] with a reason that carries nothing of the peer's,
//! after which nothing crosses. A join that is not up within [`JOIN_LIMIT`] ends too, whatever the network goes on
//! answering.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::lan::{Lan, Lease, Out};
use super::Mac;

/// How long a join may take from its beginning until it is up: more than an answering network ever needs, less than the
/// core waits for one.
pub const JOIN_LIMIT: Duration = Duration::from_secs(20);

/// What the station tells (the meaning of `frankini-radio`'s `station::Event`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StationEvent {
    Connected {
        bssid: Mac,
        channel: u8,
    },
    Received {
        source: Mac,
        destination: Mac,
        ethertype: u16,
        payload: Vec<u8>,
    },
    /// Why it stopped, as text (`End`'s name: nothing of the peer's).
    Ended(String),
}

/// The station under a join (`StickStation`: its address, its events, sending).
pub trait Station {
    fn address(&self) -> Mac;
    /// The next event within `wait`, running the radio meanwhile.
    fn poll(&mut self, wait: Duration) -> Option<StationEvent>;
    fn send(&mut self, destination: Mac, ethertype: u16, payload: &[u8]) -> Result<(), &'static str>;
}

/// What the join tells the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    Up { bssid: Mac, channel: u8, lease: Lease },
    Packet(Vec<u8>),
    Down(String),
}

enum Phase {
    Connecting,
    Leasing { bssid: Mac, channel: u8, lan: Lan },
    Up { bssid: Mac, channel: u8, lan: Lan },
    Down,
}

/// A join in progress, connected, or ended.
pub struct Join {
    own: Mac,
    gateway: Option<Ipv4Addr>,
    xid: u32,
    phase: Phase,
    reports: VecDeque<Report>,
}

impl Join {
    /// `gateway`: the one the phone announced, when known; `xid`: a random DHCP exchange id. The times given to it are
    /// counted from here.
    pub fn new(own: Mac, gateway: Option<Ipv4Addr>, xid: u32) -> Join {
        Join { own, gateway, xid, phase: Phase::Connecting, reports: VecDeque::new() }
    }

    pub fn next_report(&mut self) -> Option<Report> {
        self.reports.pop_front()
    }

    pub fn is_down(&self) -> bool {
        matches!(self.phase, Phase::Down)
    }

    fn down(&mut self, why: String) {
        if !self.is_down() {
            self.phase = Phase::Down;
            self.reports.push_back(Report::Down(why));
        }
    }

    /// When [`Join::tick`] should run next (the lease's timers, and [`JOIN_LIMIT`] until it is up).
    pub fn next_deadline(&self) -> Option<Duration> {
        match &self.phase {
            Phase::Connecting => Some(JOIN_LIMIT),
            Phase::Leasing { lan, .. } => Some(lan.next_deadline().map_or(JOIN_LIMIT, |at| at.min(JOIN_LIMIT))),
            Phase::Up { lan, .. } => lan.next_deadline(),
            Phase::Down => None,
        }
    }

    pub fn station_event(&mut self, station: &mut dyn Station, now: Duration, event: StationEvent) {
        match event {
            StationEvent::Connected { bssid, channel } => {
                if matches!(self.phase, Phase::Connecting) {
                    let mut lan = Lan::new(self.own, self.gateway, self.xid);
                    lan.start(now);
                    self.phase = Phase::Leasing { bssid, channel, lan };
                }
            }
            StationEvent::Received { source, destination, ethertype, payload } => {
                if let Phase::Leasing { lan, .. } | Phase::Up { lan, .. } = &mut self.phase {
                    lan.received(now, source, destination, ethertype, &payload);
                }
            }
            StationEvent::Ended(why) => self.down(why),
        }
        self.drain(station);
    }

    /// An IPv4 packet from the broker: sent on only while up, and only as the lease allows.
    pub fn from_broker(&mut self, station: &mut dyn Station, now: Duration, packet: &[u8]) {
        if let Phase::Up { lan, .. } = &mut self.phase {
            lan.from_broker(now, packet);
        }
        self.drain(station);
    }

    pub fn tick(&mut self, station: &mut dyn Station, now: Duration) {
        if matches!(self.phase, Phase::Connecting | Phase::Leasing { .. }) && now >= JOIN_LIMIT {
            self.down("the network was not joined in time".into());
        }
        if let Phase::Leasing { lan, .. } | Phase::Up { lan, .. } = &mut self.phase {
            lan.tick(now);
        }
        self.drain(station);
    }

    /// Ends the join (the broker's `wlanStop`).
    pub fn stop(&mut self) {
        if let Phase::Leasing { lan, .. } | Phase::Up { lan, .. } = &mut self.phase {
            lan.stop();
        }
        self.down("stopped".into());
    }

    /// Carries out what the network logic asked: frames to the station, reports to the broker.
    fn drain(&mut self, station: &mut dyn Station) {
        loop {
            let (lan, bssid, channel, up) = match &mut self.phase {
                Phase::Leasing { lan, bssid, channel } => (lan, *bssid, *channel, false),
                Phase::Up { lan, bssid, channel } => (lan, *bssid, *channel, true),
                _ => return,
            };
            let Some(out) = lan.poll() else { return };
            match out {
                Out::Send { destination, ethertype, payload } => {
                    if let Err(why) = station.send(destination, ethertype, &payload) {
                        self.down(format!("the network could not be sent to: {why}"));
                    }
                }
                Out::ToBroker(packet) => {
                    if up {
                        self.reports.push_back(Report::Packet(packet));
                    }
                }
                Out::Up(lease) => {
                    // The first lease opens the way; a renewal that changed it is told again.
                    if matches!(self.phase, Phase::Leasing { .. }) {
                        if let Phase::Leasing { bssid, channel, lan } = std::mem::replace(&mut self.phase, Phase::Down)
                        {
                            self.phase = Phase::Up { bssid, channel, lan };
                        }
                    }
                    self.reports.push_back(Report::Up { bssid, channel, lease });
                }
                Out::Down(why) => self.down(why.to_string()),
            }
        }
    }
}

/// What the broker asks of a running join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// An IPv4 packet for the network.
    Packet(Vec<u8>),
    Stop,
}

/// How long the station is polled at most before the join looks at the broker's commands again.
pub const POLL: Duration = Duration::from_millis(10);

/// Runs one join on its own thread until it is down: the station polled, the broker's commands taken, the lease's
/// timers run, and every report handed to `report` (which answers false when the broker is gone, which stops the
/// join). `now` is the time since the join began.
pub fn drive(
    station: &mut dyn Station,
    gateway: Option<Ipv4Addr>,
    xid: u32,
    commands: &std::sync::mpsc::Receiver<Command>,
    mut report: impl FnMut(Report) -> bool,
    now: impl Fn() -> Duration,
) {
    let mut join = Join::new(station.address(), gateway, xid);
    loop {
        let wait = join.next_deadline().map_or(POLL, |at| at.saturating_sub(now()).min(POLL));
        if let Some(event) = station.poll(wait) {
            join.station_event(station, now(), event);
        }
        loop {
            match commands.try_recv() {
                Ok(Command::Packet(packet)) => join.from_broker(station, now(), &packet),
                Ok(Command::Stop) | Err(std::sync::mpsc::TryRecvError::Disconnected) => join.stop(),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
            }
            if join.is_down() {
                break;
            }
        }
        if join.next_deadline().is_some_and(|at| now() >= at) {
            join.tick(station, now());
        }
        while let Some(told) = join.next_report() {
            if !report(told) {
                join.stop();
            }
        }
        if join.is_down() {
            return;
        }
    }
}

#[cfg(test)]
mod tests;
