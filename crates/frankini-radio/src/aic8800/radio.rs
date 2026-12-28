// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The started firmware as a raw radio: set up once with a monitor interface, tuned from channel to channel, what it
//! hears handed on by the link's readers, what it is to send written by a thread of its own.
//!
//! The firmware is set up once for each radio, never anew while it runs: set up again for another channel, it was seen
//! to stop. Taken down ([`Radio::power_off`]), it can be set up again.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::link::{self, id, Link, Outlet, Pipes, Said};
use super::loader::REVISION;
use super::wire::{self, le16, le32, words, Confirmation, Format};
use nusb::DeviceInfo;

use crate::phy::{Bandwidth, Chan};
use crate::stick::{Incoming, Outgoing, Rate, Stats, TxReport};
use crate::wlan::ie::channel_of_frequency;

const RX_QUEUE: usize = 4096;
const TX_QUEUE: usize = 64;
/// The numbers of the frames whose outcome the firmware says: 0 to one less than this, then 0 again.
const NUMBERS: usize = 64;
/// The most outcomes and log lines kept for whoever asks for them; the oldest go first.
const KEPT: usize = 1024;

/// Message parameters filled in at their offsets.
struct Params(Vec<u8>);

impl Params {
    fn new(size: usize) -> Params {
        Params(vec![0; size])
    }

    fn set(mut self, at: usize, bytes: &[u8]) -> Params {
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
        self
    }

    fn set16(self, at: usize, value: u16) -> Params {
        self.set(at, &value.to_le_bytes())
    }

    fn set32(self, at: usize, value: u32) -> Params {
        self.set(at, &value.to_le_bytes())
    }
}

/// The power levels in dBm per rate, by band and format: 2.4 GHz legacy, HT/VHT, HE; 5 GHz legacy (its first four
/// unused), HT/VHT, HE. The maker's values for the U11.
fn power_levels() -> Vec<u8> {
    let mut out = vec![1];
    out.extend([20, 20, 20, 20, 20, 20, 20, 20, 20, 19, 18, 17]);
    out.extend([20, 20, 20, 20, 20, 19, 18, 17, 17, 16]);
    out.extend([20, 20, 20, 20, 20, 19, 18, 17, 17, 16, 15, 15]);
    out.extend([0x80, 0x80, 0x80, 0x80, 19, 19, 19, 18, 18, 18, 18, 18]);
    out.extend([19, 19, 19, 18, 18, 18, 18, 17, 15, 15]);
    out.extend([19, 19, 19, 18, 18, 18, 18, 17, 15, 15, 13, 13]);
    out
}

/// What the radio may use: HT, VHT and HE with one stream, up to 80 MHz, LDPC, short guard intervals.
fn capabilities() -> Vec<u8> {
    Params::new(112)
        // HT: LDPC, 40 MHz, no power save, short guard intervals, STBC, long A-MSDU; the longest A-MPDU; MCS 0-7, 32.
        .set16(0, 0x096f)
        .set(2, &[0x1b])
        .set(3, &[0xff, 0, 0, 0, 1])
        .set16(13, 150)
        .set(15, &[1])
        // VHT: 7991-byte MPDUs, LDPC, short guard interval at 80 MHz, STBC, the longest A-MPDU; one stream, MCS 0-9.
        .set32(32, 1 | 1 << 4 | 1 << 5 | 1 << 8 | 7 << 23)
        .set16(36, 0xfffe)
        .set16(38, 433)
        .set16(40, 0xfffe)
        .set16(42, 433)
        // HE: 40 MHz at 2.4 GHz, 40 and 80 MHz at 5 GHz, LDPC; one stream, MCS 0-11; nothing at 160 MHz.
        .set(50, &[0x06, 0x20])
        .set16(62, 0xfffe)
        .set16(64, 0xfffe)
        .set(66, &[0xff; 8])
        // Frames wait 1 s to be sent; 80 MHz; HT, VHT and HE on; no power save.
        .set16(100, 1000)
        .set(102, &[2, 1, 1, 1])
        .0
}

/// The channels the radio may use, 14 at 2.4 GHz and 28 at 5 GHz: frequency, band, flags, power.
fn channels() -> Vec<u8> {
    let mut out = Vec::new();
    for chan in (1..=177).filter_map(|channel| Chan::new(channel).ok()) {
        out.extend((chan.freq() as u16).to_le_bytes());
        out.extend([u8::from(chan.is_5g), 0, 30, 0]);
    }
    let counts = [14, (out.len() / 6 - 14) as u8];
    out.extend(counts);
    out
}

/// The channel a monitor listens on, and whether the chip acknowledges the frames sent to its address.
fn monitor_channel(chan: Chan, answer: bool) -> Vec<u8> {
    let width = match chan.bw {
        Bandwidth::Mhz20 => 0,
        Bandwidth::Mhz40 => 1,
        Bandwidth::Mhz80 => 2,
    };
    let primary = Chan { bw: Bandwidth::Mhz20, ..chan };
    Params::new(14)
        .set(0, &[u8::from(chan.is_5g), width])
        .set16(2, primary.freq() as u16)
        .set16(4, chan.freq() as u16)
        // The power, then: the channel is given, no unsupported frames, the chip's own answers.
        .set(8, &[30, 0, 1, 0, u8::from(answer)])
        .0
}

/// The receive filter: every frame of every network, control frames too, those with errors left out.
const HEAR_ALL: u32 = {
    // Group and broadcast, other networks, unicast and unicast to us, probe requests and answers, beacons (all),
    // other management, block ACK and its requests, PS-Poll, RTS, CTS, ACK, data, QoS data, QoS null, other data.
    let bits = [2u32, 3, 4, 6, 7, 8, 9, 10, 13, 15, 16, 17, 18, 19, 20, 21, 24, 26, 28, 29];
    let (mut mask, mut i) = (0, 0);
    while i < bits.len() {
        mask |= 1 << bits[i];
        i += 1;
    }
    mask
};

/// What the chip said of itself as it was set up, and its monitor interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// The chip's revision register ([`super::loader::Revision`]).
    pub register: u32,
    pub five_ghz: bool,
    /// The firmware's version text.
    pub firmware: String,
    pub address: [u8; 6],
    /// How many stations and interfaces the firmware takes, and its features, a bit each.
    pub stations: u16,
    pub interfaces: u8,
    pub features: u32,
    interface: u8,
}

/// Brings the started firmware up as a receiver; [`tune`] gives it its channel.
fn set_up(link: &Link) -> Result<Info, String> {
    let register = link.read(REVISION)?;
    let stack = link.ask(id::START_STACK, &[1, 0, 0x20, 0], 1)?;
    let version = link.ask(id::GET_FIRMWARE_VERSION, &[], 1)?;
    let text = version[1..].iter().take(version[0].into()).copied().collect::<Vec<_>>();
    link.ask(id::SET_POWER_LEVELS, &power_levels(), 0)?;
    let calibrate = Params::new(24).set32(0, 0x0f8f).set32(4, 0x0f0f).set32(8, 0x0c34_c008).set32(16, 0x0026_4203);
    link.ask(id::CALIBRATE, &calibrate.0, 0)?;
    let address = link.ask(id::GET_ADDRESS, &words(&[1]), 6)?;
    link.ask(id::RESET, &[], 0)?;
    let limits = link.ask(id::VERSION, &[], 27)?;
    link.ask(id::CONFIGURE, &capabilities(), 0)?;
    link.ask(id::SET_CHANNELS, &channels(), 0)?;
    // The PHY's own defaults, then the power save timeout and the sleep clock's error.
    link.ask(id::START, &Params::new(72).set32(64, 300).set16(68, 20).0, 0)?;
    link.ask(id::SET_COEXISTENCE, &Params::new(16).set(0, &[1, 0, 1]).0, 0)?;
    // A monitor interface (kind 4) with the chip's address.
    let added = link.ask(id::ADD_INTERFACE, &Params::new(10).set(0, &[4]).set(2, &address[..6]).0, 2)?;
    if added[0] != 0 {
        return Err(format!("the monitor interface was refused ({})", added[0]));
    }
    Ok(Info {
        register,
        five_ghz: stack[0] != 0,
        firmware: String::from_utf8_lossy(&text).trim_matches('\0').to_string(),
        address: [0, 1, 2, 3, 4, 5].map(|i| address[i]),
        stations: le16(&limits, 24).unwrap_or(0),
        interfaces: limits[26],
        features: le32(&limits, 20).unwrap_or(0),
        interface: added[1],
    })
}

/// Listens on `chan` from now on: the first time and at every change of channel, with no reset between.
fn tune(link: &Link, chan: Chan, answer: bool) -> Result<(), String> {
    link.ask(id::MONITOR, &monitor_channel(chan, answer), 0)?;
    link.ask(id::SET_FILTER, &words(&[HEAR_ALL]), 0).map(|_| ())
}

/// Ends the radio's work: nobody reads what it would go on receiving. Its interface goes, then the rest is reset.
fn take_down(link: &Link, info: &Info) -> Result<(), String> {
    link.ask(id::REMOVE_INTERFACE, &[info.interface], 0)?;
    link.ask(id::RESET, &[], 0).map(|_| ())
}

/// What was received, counted, for measurements.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reception {
    /// Frames by modulation and width in MHz, those with a wrong FCS among them.
    pub rates: BTreeMap<(Format, u16), u64>,
    /// Those that came for the monitor interface.
    pub monitor: u64,
    pub wrong_fcs: u64,
    /// Frames whose header could not be read, and transfers that could not be read to their end, the first one's
    /// reason kept.
    pub unread_frames: u64,
    pub broken_transfers: u64,
    pub first_broken: Option<String>,
}

/// A frame handed to the firmware: when, to whom, at which rate and with which sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sent {
    at: Instant,
    to: Option<[u8; 6]>,
    rate: Rate,
    seq: Option<u16>,
}

impl Sent {
    fn now(frame: &Outgoing) -> Sent {
        let to = frame.bytes.get(4..10).and_then(|to| to.try_into().ok());
        Sent { at: Instant::now(), to, rate: frame.rate, seq: le16(&frame.bytes, 22).map(|control| control >> 4) }
    }
}

/// The frames whose outcome is still to come, by their number.
struct Numbers {
    next: usize,
    sent: [Option<Sent>; NUMBERS],
}

impl Numbers {
    /// The number of a frame sent now, and whether the frame that had it before never had its outcome.
    fn give(&mut self, sent: Sent) -> (u16, bool) {
        let number = self.next;
        self.next = (number + 1) % NUMBERS;
        (number as u16, self.sent[number].replace(sent).is_some())
    }

    /// The frame `number` was given to; its bits above ours are the firmware's.
    fn take(&mut self, number: u16) -> Option<Sent> {
        self.sent[usize::from(number) % NUMBERS].take()
    }
}

/// A queue for whoever asks, which loses its oldest when nobody does.
fn keep<T>(queue: &Mutex<VecDeque<T>>, value: T) {
    if let Ok(mut queue) = queue.lock() {
        if queue.len() == KEPT {
            queue.pop_front();
        }
        queue.push_back(value);
    }
}

fn take_all<T>(queue: &Mutex<VecDeque<T>>) -> Vec<T> {
    queue.lock().map(|mut q| q.drain(..).collect()).unwrap_or_default()
}

struct Shared {
    frames: SyncSender<Incoming>,
    channel: AtomicU8,
    /// The interface is there to send from.
    up: AtomicBool,
    /// The chip's clock and the host's time of the last frame heard.
    last_heard: Mutex<Option<(u64, Instant)>>,
    reception: Mutex<Reception>,
    numbers: Mutex<Numbers>,
    reports: Mutex<VecDeque<TxReport>>,
    log: Mutex<VecDeque<String>>,
    rx_frames: AtomicU64,
    rx_dropped: AtomicU64,
    tx_submitted: AtomicU64,
    tx_failed: AtomicU64,
    tx_unconfirmed: AtomicU64,
}

impl Shared {
    fn new(frames: SyncSender<Incoming>) -> Shared {
        Shared {
            frames,
            channel: AtomicU8::new(0),
            up: AtomicBool::new(false),
            last_heard: Mutex::new(None),
            reception: Mutex::new(Reception::default()),
            numbers: Mutex::new(Numbers { next: 0, sent: [None; NUMBERS] }),
            reports: Mutex::new(VecDeque::new()),
            log: Mutex::new(VecDeque::new()),
            rx_frames: AtomicU64::new(0),
            rx_dropped: AtomicU64::new(0),
            tx_submitted: AtomicU64::new(0),
            tx_failed: AtomicU64::new(0),
            tx_unconfirmed: AtomicU64::new(0),
        }
    }

    fn count(&self, change: impl FnOnce(&mut Reception)) {
        if let Ok(mut reception) = self.reception.lock() {
            change(&mut reception)
        }
    }

    /// What the chip says, on a reader's thread.
    fn said(&self, said: Said, at: Instant) {
        match said {
            Said::Frame { header, frame } => self.heard(header, frame, at),
            Said::Confirmation(confirmation) => self.confirmed(confirmation, at),
            Said::Log(line) => keep(&self.log, line),
            Said::Broken(why) => self.count(|r| {
                r.broken_transfers += 1;
                r.first_broken.get_or_insert(why);
            }),
        }
    }

    fn heard(&self, header: &[u8], frame: &[u8], host_time: Instant) {
        let Some(received) = wire::received(header) else { return self.count(|r| r.unread_frames += 1) };
        self.count(|r| {
            *r.rates.entry((received.format, received.width)).or_default() += 1;
            r.monitor += u64::from(received.monitor);
            r.wrong_fcs += u64::from(received.fcs_error);
        });
        if received.fcs_error {
            return;
        }
        if let Ok(mut last) = self.last_heard.lock() {
            *last = Some((received.tsf, host_time));
        }
        let end = if wire::ends_with_fcs(frame) { frame.len() - 4 } else { frame.len() };
        let heard = Incoming {
            bytes: frame[..end].to_vec(),
            rssi: Some(received.rssi),
            rate: received.format.rate_code(),
            channel: channel_of_frequency(received.frequency.into())
                .unwrap_or_else(|| self.channel.load(Ordering::Relaxed)),
            chip_us: received.tsf as u32,
            host_time,
            ampdu: false,
            cfo: None,
        };
        self.rx_frames.fetch_add(1, Ordering::Relaxed);
        if self.frames.try_send(heard).is_err() {
            self.rx_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn confirmed(&self, confirmation: Confirmation, at: Instant) {
        let sent = self.numbers.lock().ok().and_then(|mut numbers| numbers.take(confirmation.number));
        let Some(sent) = sent else { return };
        if confirmation.status & Confirmation::NOT_SENT != 0 {
            self.tx_failed.fetch_add(1, Ordering::Relaxed);
        }
        let report = TxReport {
            sn: (usize::from(confirmation.number) % NUMBERS) as u8,
            result: u8::from(confirmation.status & Confirmation::ACKNOWLEDGED == 0),
            attempts: 0,
            submitted: Some(sent.at),
            reported: at,
            to: sent.to,
            rate: Some(sent.rate),
            seq: sent.seq,
        };
        keep(&self.reports, report);
    }
}

/// The sending thread: each frame handed to the chip as it is, its sequence number kept.
fn write_frames(
    shared: Arc<Shared>,
    link: Arc<link::Shared>,
    mut outlet: Box<dyn Outlet>,
    interface: u8,
    frames: Receiver<Outgoing>,
) {
    let failed = || shared.tx_failed.fetch_add(1, Ordering::Relaxed);
    for frame in frames {
        if link.failed().is_some() {
            break;
        }
        if !shared.up.load(Ordering::Relaxed) {
            failed();
            continue;
        }
        let number = shared.numbers.lock().ok().map(|mut numbers| {
            let (number, unconfirmed) = numbers.give(Sent::now(&frame));
            shared.tx_unconfirmed.fetch_add(unconfirmed.into(), Ordering::Relaxed);
            number
        });
        let packet = number.and_then(|number| wire::outgoing(&frame.bytes, interface, frame.rate, number).ok());
        let Some(packet) = packet else {
            failed();
            continue;
        };
        if let Err(e) = outlet.put(packet) {
            failed();
            link.fail(format!("a frame to send {e}"));
            break;
        }
        shared.tx_submitted.fetch_add(1, Ordering::Relaxed);
    }
}

struct Tuned {
    chan: Chan,
    answer: bool,
}

/// An AIC8800D80 whose firmware runs, set up on a channel: every frame heard with a good FCS, frames sent, the frames
/// to its address acknowledged by the chip.
pub struct Radio {
    link: Link,
    shared: Arc<Shared>,
    info: Info,
    /// How wide 5 GHz channels are tuned.
    width: Bandwidth,
    tuned: Mutex<Tuned>,
    frames: Mutex<Receiver<Incoming>>,
    tx: Option<SyncSender<Outgoing>>,
    writer: Option<JoinHandle<()>>,
}

impl Radio {
    /// Opens the stick `info`, whose firmware runs ([`super::loader`]), and sets it up on `chan`; later channels at
    /// 5 GHz are as wide as this one's width allows.
    pub fn open(info: &DeviceInfo, chan: Chan) -> Result<Radio, String> {
        Radio::over(Pipes::open(info)?, chan)
    }

    fn over(pipes: Pipes, chan: Chan) -> Result<Radio, String> {
        let outlet = pipes.frames.ok_or("the stick has no endpoint for frames")?;
        let (frames_in, frames) = mpsc::sync_channel(RX_QUEUE);
        let shared = Arc::new(Shared::new(frames_in));
        let listener = shared.clone();
        let link = Link::new(pipes.messages, pipes.into, Box::new(move |said, at| listener.said(said, at)))?;
        let info = set_up(&link)?;
        let (tx, queued) = mpsc::sync_channel(TX_QUEUE);
        let writer = {
            let (shared, link, interface) = (shared.clone(), link.shared().clone(), info.interface);
            std::thread::Builder::new()
                .name("aic8800 writer".into())
                .spawn(move || write_frames(shared, link, outlet, interface, queued))
                .map_err(|e| format!("cannot start the stick's writer: {e}"))?
        };
        let radio = Radio {
            link,
            shared,
            info,
            width: chan.bw,
            tuned: Mutex::new(Tuned { chan, answer: true }),
            frames: Mutex::new(frames),
            tx: Some(tx),
            writer: Some(writer),
        };
        // From here on, a radio that does not come up is taken down as it is dropped.
        radio.shared.up.store(true, Ordering::Relaxed);
        radio.retune(|_| {})?;
        Ok(radio)
    }

    pub fn info(&self) -> &Info {
        &self.info
    }

    /// The stick's address, which the chip acknowledges.
    pub fn address(&self) -> [u8; 6] {
        self.info.address
    }

    pub fn channel(&self) -> u8 {
        self.shared.channel.load(Ordering::Relaxed)
    }

    /// Tunes as the present tuning changed by `change`, which is kept when the chip took it.
    fn retune(&self, change: impl FnOnce(&mut Tuned)) -> Result<(), String> {
        let mut tuned = self.tuned.lock().map_err(|_| "the channel lock is poisoned")?;
        let mut next = Tuned { ..*tuned };
        change(&mut next);
        tune(&self.link, next.chan, next.answer)?;
        self.shared.channel.store(next.chan.channel, Ordering::Relaxed);
        *tuned = next;
        Ok(())
    }

    /// Tunes to `channel`, at 5 GHz as wide as the radio was opened. Frames already queued may go out on either.
    pub fn set_channel(&self, channel: u8) -> Result<(), String> {
        let chan = Chan::at_most(channel, self.width)?;
        self.retune(|tuned| tuned.chan = chan)
    }

    /// The channel tuned, with its width.
    pub fn tuned(&self) -> Result<Chan, String> {
        self.tuned.lock().map(|tuned| tuned.chan).map_err(|_| "the channel lock is poisoned".into())
    }

    /// Asks the chip to acknowledge the frames sent to its address, as it does from the start, or not to.
    pub fn acknowledge(&self, answer: bool) -> Result<(), String> {
        self.retune(|tuned| tuned.answer = answer)
    }

    /// Queues `frame` for sending at its rate; gives it back at once when the queue is full. A frame to one station is
    /// repeated by the chip, at the same rate and 8 times at most, until it is acknowledged; the frame's `no_ack` and
    /// queue are not used. One at a rate the chip does not send is counted as failed.
    pub fn send(&self, frame: Outgoing) -> Result<(), Outgoing> {
        let Some(tx) = self.tx.as_ref() else { return Err(frame) };
        match tx.try_send(frame) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(frame) | TrySendError::Disconnected(frame)) => Err(frame),
        }
    }

    /// The outcomes of the frames sent that came since the last call: 0 acknowledged (a broadcast too), 1 not. The
    /// firmware does not say how many times a frame went out.
    pub fn take_tx_reports(&self) -> Vec<TxReport> {
        take_all(&self.shared.reports)
    }

    /// The lines of the firmware's log since the last call.
    pub fn take_log(&self) -> Vec<String> {
        take_all(&self.shared.log)
    }

    /// What was received since the last call, counted.
    pub fn take_reception(&self) -> Reception {
        self.shared.reception.lock().map(|mut r| std::mem::take(&mut *r)).unwrap_or_default()
    }

    /// The next frame heard, waiting at most `timeout`; what was heard before the link ended is still given.
    pub fn recv(&self, timeout: Duration) -> Result<Option<Incoming>, String> {
        let frames = self.frames.lock().map_err(|_| "the receive lock is poisoned")?;
        if let Ok(frame) = frames.try_recv() {
            return Ok(Some(frame));
        }
        if let Some(why) = self.link.shared().failed() {
            return Err(why);
        }
        match frames.recv_timeout(timeout) {
            Ok(frame) => Ok(Some(frame)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err("the stick's reader ended".into()),
        }
    }

    /// The chip's receive clock now, in microseconds: the last frame's time moved on by the host's time since.
    pub fn tsf(&self) -> Result<u64, String> {
        let last = *self.shared.last_heard.lock().map_err(|_| "the clock lock is poisoned")?;
        let (at, when) = last.ok_or("no frame heard yet to read the chip's receive clock from")?;
        Ok(at.wrapping_add(when.elapsed().as_micros() as u64))
    }

    /// Whether the chip still answers.
    pub fn alive(&self) -> Result<(), String> {
        self.link.read(REVISION).map(|_| ())
    }

    /// Stops receiving and sending; the firmware stays, and can be set up again.
    pub fn power_off(&self) -> Result<(), String> {
        if !self.shared.up.swap(false, Ordering::Relaxed) {
            return Ok(());
        }
        take_down(&self.link, &self.info)
    }

    pub fn stats(&self) -> Stats {
        let s = &self.shared;
        Stats {
            rx_transfers: self.link.shared().transfers(),
            rx_frames: s.rx_frames.load(Ordering::Relaxed),
            rx_dropped: s.rx_dropped.load(Ordering::Relaxed),
            rx_without_rssi: 0,
            tx_submitted: s.tx_submitted.load(Ordering::Relaxed),
            tx_failed: s.tx_failed.load(Ordering::Relaxed),
            tx_reports_missing: s.tx_unconfirmed.load(Ordering::Relaxed),
        }
    }
}

impl Drop for Radio {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        // On a link that has ended this fails at once: the firmware is gone, or no longer answers.
        let _ = self.power_off();
    }
}

#[cfg(test)]
mod tests {
    use super::super::link::pretend::{self, Transfer};
    use super::super::wire::tests::{answer, heard};
    use super::*;
    use crate::stick::Queue;
    use std::sync::mpsc::Sender;

    #[test]
    fn the_messages_have_the_sizes_the_firmware_expects() {
        assert_eq!(power_levels().len(), 69);
        assert_eq!(capabilities().len(), 112);
        assert_eq!(monitor_channel(Chan::new(6).unwrap(), false).len(), 14);
        let channels = channels();
        assert_eq!((channels.len(), &channels[252..]), (254, &[14, 28][..]));
        assert_eq!(&channels[..6], [0x6c, 0x09, 0, 0, 30, 0]);
        assert_eq!(&channels[13 * 6..15 * 6], [0xb4, 0x09, 0, 0, 30, 0, 0x3c, 0x14, 1, 0, 30, 0]);
    }

    #[test]
    fn a_monitor_channel_has_its_primary_and_its_centre() {
        let m = monitor_channel(Chan::with_width(44, Bandwidth::Mhz80).unwrap(), false);
        assert_eq!((&m[..2], le16(&m, 2), le16(&m, 4)), (&[1, 2][..], Some(5220), Some(5210)));
        assert_eq!(&m[8..13], [30, 0, 1, 0, 0]);
        let m = monitor_channel(Chan::new(6).unwrap(), true);
        assert_eq!(m[12], 1);
        assert_eq!((&m[..2], le16(&m, 2), le16(&m, 4)), (&[0, 0][..], Some(2437), Some(2437)));
    }

    #[test]
    fn the_filter_leaves_out_frames_with_errors() {
        assert_eq!(HEAR_ALL & 1 << 5, 0);
        assert_ne!(HEAR_ALL & (1 << 2 | 1 << 6), 0);
    }

    #[test]
    fn a_number_given_again_tells_of_an_outcome_that_never_came() {
        let mut numbers = Numbers { next: 0, sent: [None; NUMBERS] };
        let sent = Sent::now(&outgoing(Rate::Legacy(12)));
        assert_eq!((sent.to, sent.seq), (Some([0xd0; 6]), Some(0xd0d)));
        assert!((0..64).all(|n| numbers.give(sent) == (n, false)));
        assert_eq!((numbers.take(0), numbers.take(0)), (Some(sent), None));
        assert_eq!((numbers.give(sent), numbers.give(sent)), ((0, false), (1, true)));
    }

    const ADDRESS: [u8; 6] = [2, 0, 0, 0, 0, 9];

    type Asked = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;

    /// A radio on a pretend chip: what the chip was asked, what puts transfers in, the frames it was given.
    fn radio(chan: Chan) -> (Radio, Asked, Sender<Transfer>, Receiver<Vec<u8>>) {
        let asked = Asked::default();
        let ask = asked.clone();
        let (pipes, air, sent) = pretend::chip(move |id, params| {
            ask.lock().unwrap().push((id, params.to_vec()));
            let reply = match id {
                id::READ => words(&[REVISION, 0x0007_0000]),
                id::START_STACK => vec![1],
                id::GET_FIRMWARE_VERSION => b"\x04v1.0  ".to_vec(),
                id::GET_ADDRESS => ADDRESS.to_vec(),
                id::VERSION => Params::new(28).set32(20, 0xf0).set16(24, 32).set(26, &[4]).0,
                id::ADD_INTERFACE => vec![0, 3],
                _ => Vec::new(),
            };
            vec![answer(id + 1, &reply)]
        });
        (Radio::over(pipes, chan).unwrap(), asked, air, sent)
    }

    /// What was asked since the last time, by number.
    fn drain(asked: &Asked) -> Vec<(u16, Vec<u8>)> {
        asked.lock().unwrap().drain(..).collect()
    }

    /// Waits for what another thread does.
    fn wait_until(mut done: impl FnMut() -> bool) {
        let until = Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(Instant::now() < until, "not done in 5 s");
            std::thread::yield_now();
        }
    }

    fn outgoing(rate: Rate) -> Outgoing {
        Outgoing { bytes: vec![0xd0; 26], rate, no_ack: false, queue: Queue::Management }
    }

    #[test]
    fn a_radio_is_set_up_once_tuned_and_taken_down() {
        let (radio, asked, _air, _sent) = radio(Chan::with_width(44, Bandwidth::Mhz80).unwrap());
        assert_eq!((radio.address(), radio.channel(), radio.info().firmware.as_str()), (ADDRESS, 44, "v1.0"));
        assert_eq!((radio.info().stations, radio.info().interfaces, radio.info().features), (32, 4, 0xf0));
        let first = drain(&asked);
        let added = first.iter().find(|(id, _)| *id == id::ADD_INTERFACE).unwrap();
        assert_eq!(added.1, [4, 0, 2, 0, 0, 0, 0, 9, 0, 0]);
        // The width where the channel has it; the chip's own acknowledgements on unless told otherwise.
        radio.set_channel(6).unwrap();
        radio.set_channel(149).unwrap();
        radio.acknowledge(false).unwrap();
        assert_eq!((radio.channel(), radio.tuned().unwrap().bw), (149, Bandwidth::Mhz80));
        assert!(radio.set_channel(15).is_err());
        let tuned: Vec<_> = drain(&asked).into_iter().filter(|(id, _)| *id == id::MONITOR).map(|(_, p)| p).collect();
        assert_eq!(
            tuned.iter().map(|p| (p[1], le16(p, 2), p[12])).collect::<Vec<_>>(),
            [(0, Some(2437), 1), (2, Some(5745), 1), (2, Some(5745), 0)]
        );
        // Once, though it is dropped after.
        radio.power_off().unwrap();
        drop(radio);
        assert_eq!(drain(&asked), [(id::REMOVE_INTERFACE, vec![3]), (id::RESET, vec![])]);
    }

    #[test]
    fn frames_heard_come_whole_and_counted() {
        let (radio, _asked, air, _sent) = radio(Chan::new(44).unwrap());
        assert!(radio.tsf().is_err());
        // One with its FCS, one without, one with a wrong FCS, and a broken item after them.
        let mut with_fcs = b"123456789".to_vec();
        with_fcs.extend(0xcbf4_3926u32.to_le_bytes());
        let mut wrong = heard(&[0x88; 30]);
        wrong[37] = 1;
        let transfer = [heard(&with_fcs), heard(&[0xd0; 30]), wrong, vec![200, 0, 0x11, 0]].concat();
        air.send(Ok(transfer)).unwrap();
        let next = || radio.recv(Duration::from_secs(5)).unwrap().unwrap();
        let first = next();
        assert_eq!((first.bytes.as_slice(), first.rssi, first.rate), (&b"123456789"[..], Some(-51), 0x103));
        assert_eq!((first.channel, first.chip_us), (44, 2));
        assert_eq!(next().bytes, [0xd0; 30]);
        assert!(radio.tsf().unwrap() >= 0x1_0000_0002);
        // The third is counted before the transfer's end is found broken.
        wait_until(|| radio.shared.reception.lock().unwrap().broken_transfers > 0);
        assert!(radio.recv(Duration::ZERO).unwrap().is_none());
        let reception = radio.take_reception();
        assert_eq!(reception.rates, BTreeMap::from([((Format::Vht { mcs: 3, streams: 1 }, 80), 3)]));
        assert_eq!((reception.monitor, reception.wrong_fcs, reception.broken_transfers), (3, 1, 1));
        assert_eq!(radio.take_reception(), Reception::default());
    }

    #[test]
    fn frames_go_out_as_they_are_and_their_outcomes_come_back() {
        let (radio, _asked, air, sent) = radio(Chan::new(44).unwrap());
        let next = || sent.recv_timeout(Duration::from_secs(5)).unwrap();
        let (slow, fast) = (Rate::Legacy(12), Rate::Vht { mcs: 8, sgi: false, bw: Bandwidth::Mhz20 });
        radio.send(outgoing(slow)).unwrap();
        let first = next();
        assert_eq!(first, wire::outgoing(&[0xd0; 26], 3, slow, 0).unwrap());
        // A rate the chip does not send is not sent; the next one is.
        radio.send(outgoing(Rate::Ht { mcs: 8, sgi: false })).unwrap();
        radio.send(outgoing(fast)).unwrap();
        let second = next();
        assert_eq!(second, wire::outgoing(&[0xd0; 26], 3, fast, 2).unwrap());
        // The first acknowledged, the other not sent; then the first's word again, which says nothing new.
        let outcome = |status: u8, sent: &[u8]| [&[8, 0, 0x12, 0, status, 0, 0, 0], &sent[8..12]].concat();
        air.send(Ok([outcome(9, &first), outcome(4, &second), outcome(1, &first)].concat())).unwrap();
        let mut reports = Vec::new();
        wait_until(|| {
            reports.extend(radio.take_tx_reports());
            reports.len() == 2 && radio.stats().tx_submitted == 2
        });
        assert_eq!(
            reports.iter().map(|r| (r.sn, r.result, r.rate, r.to)).collect::<Vec<_>>(),
            [(0, 0, Some(slow), Some([0xd0; 6])), (2, 1, Some(fast), Some([0xd0; 6]))]
        );
        assert_eq!((radio.stats().tx_submitted, radio.stats().tx_failed), (2, 2));
    }

    #[test]
    fn a_firmware_that_stops_still_gives_what_was_heard() {
        let (radio, _asked, air, _sent) = radio(Chan::new(6).unwrap());
        air.send(Ok([heard(&[0xd0; 30]), answer(id::PANIC, b"stopped")].concat())).unwrap();
        assert!(radio.recv(Duration::from_secs(5)).unwrap().is_some());
        wait_until(|| radio.link.shared().failed().is_some());
        assert!(radio.recv(Duration::ZERO).unwrap_err().contains("stopped"));
        assert!(radio.alive().is_err());
        assert!(radio.set_channel(1).is_err());
        assert_eq!(radio.channel(), 6);
    }
}
