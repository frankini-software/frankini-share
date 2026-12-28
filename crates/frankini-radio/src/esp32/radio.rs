// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The board as a raw radio: a thread reads the link and hands each message to whoever waits for it (a command's
//! reply) or to the receive queue (a frame heard); another writes the frames to send, each with the rate it goes at.
//! Every command carries a number of its own, which its reply (or the board's refusal) carries back: a reply goes to
//! the command with its number, and one nobody waits for (an earlier session's, or one that came after its command
//! gave up) is dropped. A command not answered in time fails; the link stays usable, since a late reply cannot
//! answer another command.
//!
//! What the time goes to is kept in [`Timings`]: per command, the host's round trip and the board's own time in
//! the ESP-IDF call; per frame, its wait in the queue and its write to the link.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::link::{self, Heard, Info};
use super::port::Port;
use crate::stick::{Incoming, Outgoing, Stats};

/// Frames waiting to be written to the link: at its ~0.7 MB/s, 32 full frames are ~70 ms.
const TX_QUEUE: usize = 32;
const RX_QUEUE: usize = 1024;
/// How long a command's reply may take: the board answers within milliseconds, a channel change included.
const REPLY_WAIT: Duration = Duration::from_millis(500);

/// How long the link must stay quiet before the handshake's ping, after the receiver was turned off, and the
/// longest wait for that.
const QUIET: Duration = Duration::from_millis(50);
const QUIET_WAIT: Duration = Duration::from_secs(1);

/// A command waiting for its reply.
#[derive(Debug)]
struct Pending {
    seq: u16,
    command: u8,
    reply: u8,
    answer: SyncSender<Result<Vec<u8>, i32>>,
}

/// A host and a board duration summed, with their largest.
#[derive(Debug, Default, Clone, Copy)]
pub struct Spread {
    pub count: u64,
    pub sum: Duration,
    pub max: Duration,
}

impl Spread {
    fn add(&mut self, d: Duration) {
        self.count += 1;
        self.sum += d;
        self.max = self.max.max(d);
    }

    pub fn mean(&self) -> Duration {
        if self.count == 0 {
            Duration::ZERO
        } else {
            self.sum / self.count as u32
        }
    }
}

/// Where the time goes.
#[derive(Debug, Default, Clone, Copy)]
pub struct Timings {
    /// Channel changes: the host's round trip, and the board's time in `esp_wifi_set_channel`.
    pub channel_round_trip: Spread,
    pub channel_board: Spread,
    /// Frames: from `send` to the start of their write, and the write itself.
    pub tx_queued: Spread,
    pub tx_write: Spread,
    pub tx_bytes: u64,
    /// Bytes and messages read from the link.
    pub rx_bytes: u64,
    pub rx_messages: u64,
    /// Bytes skipped looking for a message's start, and damaged messages (a CRC that did not match).
    pub rx_skipped: u64,
    pub rx_damaged: u64,
}

struct Shared {
    port: Port,
    pending: Mutex<VecDeque<Pending>>,
    next_seq: AtomicU16,
    frames: SyncSender<Incoming>,
    receiving: AtomicBool,
    stop: AtomicBool,
    failed: Mutex<Option<String>>,
    channel: AtomicU8,
    /// The board's receive clock and the host's time of the last frame heard.
    last_heard: Mutex<Option<(u32, Instant)>>,
    last_seq: Mutex<Option<u32>>,
    timings: Mutex<Timings>,
    rx_frames: AtomicU64,
    rx_dropped: AtomicU64,
    rx_bad: AtomicU64,
    rx_cut_short: AtomicU64,
    board_dropped: AtomicU64,
    tx_submitted: AtomicU64,
    tx_failed: AtomicU64,
    rate_failed: AtomicU64,
}

impl Shared {
    fn fail(&self, why: String) {
        if let Ok(mut failed) = self.failed.lock() {
            failed.get_or_insert(why);
        }
        self.stop.store(true, Ordering::Relaxed);
    }

    fn failed(&self) -> Option<String> {
        self.failed.lock().ok().and_then(|f| f.clone())
    }

    fn timings(&self, change: impl FnOnce(&mut Timings)) {
        if let Ok(mut t) = self.timings.lock() {
            change(&mut t)
        }
    }

    /// The next command number: 1 to 65535, then 1 again (0 is the board's own events').
    fn seq(&self) -> u16 {
        loop {
            let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
            if seq != 0 {
                return seq;
            }
        }
    }

    fn forget(&self, seq: u16) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.retain(|p| p.seq != seq);
        }
    }

    /// Sends a command and waits for its reply's payload. No answer in [`REPLY_WAIT`] fails the command (a reply
    /// coming later is dropped).
    fn call(&self, command: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
        if let Some(why) = self.failed() {
            return Err(why);
        }
        let reply = link::reply_of(command).ok_or_else(|| format!("command {command:#04x} has no reply"))?;
        let (answer, answered) = mpsc::sync_channel(1);
        let seq = self.seq();
        // Waiting before it is written, so that no reply comes before its command is known.
        self.pending.lock().map_err(|_| "the reply list is poisoned")?.push_back(Pending {
            seq,
            command,
            reply,
            answer,
        });
        if let Err(e) = self.port.write_all(&link::encode(command, seq, payload)) {
            self.forget(seq);
            return Err(e);
        }
        match answered.recv_timeout(REPLY_WAIT) {
            Ok(Ok(payload)) => Ok(payload),
            Ok(Err(code)) => Err(format!("the board refused command {command:#04x}: {}", link::esp_error(code))),
            Err(_) => {
                self.forget(seq);
                Err(self.failed().unwrap_or_else(|| format!("the board did not answer command {command:#04x}")))
            }
        }
    }

    /// Sends a command whose reply nobody waits for.
    fn tell(&self, command: u8, payload: &[u8]) -> Result<(), String> {
        self.port.write_all(&link::encode(command, self.seq(), payload))
    }

    /// A command whose reply starts with an ESP-IDF error and the board's microseconds in the call.
    fn call_checked(&self, command: u8, payload: &[u8]) -> Result<(Vec<u8>, Duration), String> {
        let reply = self.call(command, payload)?;
        if reply.len() < 4 {
            return Err(format!("a reply of {} bytes to command {command:#04x}", reply.len()));
        }
        let error = link::u32_at(&reply, 0) as i32;
        if error != 0 {
            return Err(format!("command {command:#04x} failed on the board: {}", link::esp_error(error)));
        }
        let board = if reply.len() >= 8 { link::u32_at(&reply, 4) } else { 0 };
        Ok((reply, Duration::from_micros(u64::from(board))))
    }

    /// One message read from the link.
    fn dispatch(&self, message: link::Message, host_time: Instant) {
        if message.kind == link::EVENT_RX {
            return self.heard(&message.payload, host_time);
        }
        let routed = match self.pending.lock() {
            Ok(mut pending) => route(&mut pending, message),
            Err(_) => return,
        };
        match routed {
            Routed::Answer(p, reply) => {
                let _ = p.answer.try_send(reply);
            }
            Routed::TxRefused { rate } => {
                self.tx_failed.fetch_add(1, Ordering::Relaxed);
                if rate {
                    self.rate_failed.fetch_add(1, Ordering::Relaxed);
                }
            }
            Routed::Nobody => {}
        }
    }

    fn heard(&self, payload: &[u8], host_time: Instant) {
        // Frames still on their way after the receiver was turned off count for nothing, gaps included.
        if !self.receiving.load(Ordering::Relaxed) {
            return;
        }
        let Some(h) = Heard::parse(payload) else { return };
        if let Ok(mut last) = self.last_seq.lock() {
            if let Some(before) = *last {
                let gap = h.seq.wrapping_sub(before).wrapping_sub(1);
                // A gap is frames the board dropped; a step back is a board restarted.
                if gap < 1 << 31 {
                    self.board_dropped.fetch_add(u64::from(gap), Ordering::Relaxed);
                }
            }
            *last = Some(h.seq);
        }
        if h.rx_state != 0 || h.bytes.len() < 10 {
            self.rx_bad.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Part of a frame is not the frame: counted, not passed on.
        if h.cut_short() {
            self.rx_cut_short.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let Ok(mut last) = self.last_heard.lock() {
            *last = Some((h.timestamp_us, host_time));
        }
        let frame = Incoming {
            rate: h.rate_code(),
            rssi: Some(h.rssi),
            channel: h.channel,
            chip_us: h.timestamp_us,
            host_time,
            ampdu: false,
            cfo: None,
            bytes: h.bytes,
        };
        self.rx_frames.fetch_add(1, Ordering::Relaxed);
        if self.frames.try_send(frame).is_err() {
            self.rx_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Where a message other than a frame heard goes.
#[derive(Debug)]
enum Routed {
    /// To the command with the message's number: its reply, or the board's refusal (EVENT_ERROR).
    Answer(Pending, Result<Vec<u8>, i32>),
    /// A frame the board refused (`rate`: its rate was refused), sent without a reply asked for.
    TxRefused { rate: bool },
    /// To no one: an earlier session's reply, one that came after its command gave up, or one whose type is not
    /// its command's.
    Nobody,
}

fn route(pending: &mut VecDeque<Pending>, message: link::Message) -> Routed {
    let link::Message { kind, seq, payload } = message;
    let mut take = |which: &dyn Fn(&Pending) -> bool| pending.iter().position(which).and_then(|at| pending.remove(at));
    if kind == link::EVENT_ERROR {
        let Some((command, code, what)) = link::refusal(&payload) else { return Routed::Nobody };
        return match take(&|p| p.seq == seq && p.command == command) {
            Some(p) => Routed::Answer(p, Err(code)),
            None if command == link::CMD_TX => Routed::TxRefused { rate: what == link::REFUSED_RATE },
            None => Routed::Nobody,
        };
    }
    match take(&|p| p.seq == seq && p.reply == kind) {
        Some(p) => Routed::Answer(p, Ok(payload)),
        None => Routed::Nobody,
    }
}

/// The link's reading thread.
fn read_link(shared: Arc<Shared>) {
    let mut framer = link::Framer::default();
    let mut buf = vec![0u8; 64 * 1024];
    while !shared.stop.load(Ordering::Relaxed) {
        let n = match shared.port.read_some(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                shared.fail(e);
                break;
            }
        };
        if n == 0 {
            continue;
        }
        let now = Instant::now();
        framer.push(&buf[..n]);
        let mut messages = 0;
        while let Some(message) = framer.message() {
            messages += 1;
            shared.dispatch(message, now);
        }
        let (skipped, damaged) = (framer.skipped, framer.damaged);
        shared.timings(|t| {
            t.rx_bytes += n as u64;
            t.rx_messages += messages;
            t.rx_skipped = skipped;
            t.rx_damaged = damaged;
        });
    }
}

/// A frame to send, with when it was queued.
struct Queued {
    frame: Outgoing,
    at: Instant,
}

/// The sending thread: each frame written as CMD_TX with its rate, its sequence number kept and no reply asked
/// for; the board's refusal (of the frame or of its rate) comes as an EVENT_ERROR and is counted.
fn write_frames(shared: Arc<Shared>, frames: Receiver<Queued>) {
    for Queued { frame, at } in frames {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        let five_ghz = shared.channel.load(Ordering::Relaxed) > 14;
        let len = frame.bytes.len();
        let Some(rate) =
            link::phy_rate(frame.rate, five_ghz).filter(|_| (link::MIN_FRAME..=link::MAX_FRAME).contains(&len))
        else {
            shared.tx_failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let start = Instant::now();
        let bytes =
            link::encode(link::CMD_TX, shared.seq(), &link::tx_payload(0, link::TX_FLAG_QUIET, rate, &frame.bytes));
        match shared.port.write_all(&bytes) {
            Ok(()) => {
                shared.tx_submitted.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                shared.tx_failed.fetch_add(1, Ordering::Relaxed);
                shared.fail(e);
                break;
            }
        }
        let wrote = start.elapsed();
        shared.timings(|t| {
            t.tx_queued.add(start - at);
            t.tx_write.add(wrote);
            t.tx_bytes += bytes.len() as u64;
        });
    }
}

/// The board, open: its link read and written by threads of its own.
struct Board {
    shared: Arc<Shared>,
    frames: Mutex<Receiver<Incoming>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Board {
    /// Finds the firmware on the board behind `port`: a ping answered with what was sent, then its INFO, which must
    /// be this driver's protocol with the Wi-Fi started.
    fn open(port: Port) -> Result<(Board, Info), String> {
        let (frames_in, frames) = mpsc::sync_channel(RX_QUEUE);
        let shared = Arc::new(Shared {
            port,
            pending: Mutex::new(VecDeque::new()),
            next_seq: AtomicU16::new(1),
            frames: frames_in,
            receiving: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            failed: Mutex::new(None),
            channel: AtomicU8::new(0),
            last_heard: Mutex::new(None),
            last_seq: Mutex::new(None),
            timings: Mutex::new(Timings::default()),
            rx_frames: AtomicU64::new(0),
            rx_dropped: AtomicU64::new(0),
            rx_bad: AtomicU64::new(0),
            rx_cut_short: AtomicU64::new(0),
            board_dropped: AtomicU64::new(0),
            tx_submitted: AtomicU64::new(0),
            tx_failed: AtomicU64::new(0),
            rate_failed: AtomicU64::new(0),
        });
        let reader = {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("esp32 link reader".into())
                .spawn(move || read_link(shared))
                .map_err(|e| format!("cannot start the link's reader: {e}"))?
        };
        let board = Board { shared, frames: Mutex::new(frames), reader: Some(reader) };
        let info = board.handshake().map_err(|e| format!("not Fraŋkini's ESP32 radio firmware: {e}"))?;
        Ok((board, info))
    }

    /// Filler first, so that a message an earlier session left half-written is completed and refused by its CRC;
    /// then a receiver an earlier session left on is turned off and what it still sends is let through (and dropped)
    /// until the link is quiet; then a ping must come back with this session's nonce, and the INFO must be this
    /// driver's protocol with the Wi-Fi started.
    fn handshake(&self) -> Result<Info, String> {
        self.shared.port.write_all(&[link::FILLER_BYTE; link::RESYNC_FILLER])?;
        self.shared.tell(link::CMD_RX, &[0, 0, 0, 0, 0])?;
        self.wait_quiet();
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| format!("no random ping: {e}"))?;
        let echo = self.shared.call(link::CMD_PING, &nonce).map_err(|e| {
            format!("{e} (a firmware older than protocol {} does not read this driver's messages)", link::VERSION)
        })?;
        if echo != nonce {
            return Err("the ping came back different".into());
        }
        let info = Info::parse(&self.shared.call(link::CMD_INFO, &[])?)?;
        info.check()?;
        Ok(info)
    }

    /// Waits until no byte has come for [`QUIET`], at most [`QUIET_WAIT`].
    fn wait_quiet(&self) {
        let bytes = || self.shared.timings.lock().map(|t| t.rx_bytes).unwrap_or(0);
        let deadline = Instant::now() + QUIET_WAIT;
        let (mut seen, mut since) = (bytes(), Instant::now());
        while Instant::now() < deadline && since.elapsed() < QUIET {
            std::thread::sleep(Duration::from_millis(5));
            let now = bytes();
            if now != seen {
                (seen, since) = (now, Instant::now());
            }
        }
    }

    fn receive(&self, on: bool, filter: u32) -> Result<(), String> {
        let mut payload = vec![u8::from(on)];
        payload.extend_from_slice(&filter.to_le_bytes());
        if on {
            // The board's frame numbers went on while the receiver was off: no gap is counted across.
            if let Ok(mut last) = self.shared.last_seq.lock() {
                *last = None;
            }
        }
        self.shared.receiving.store(on, Ordering::Relaxed);
        self.shared.call_checked(link::CMD_RX, &payload).map(|_| ())
    }
}

impl Drop for Board {
    fn drop(&mut self) {
        if self.shared.failed().is_none() {
            let _ = self.receive(false, 0);
        }
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// Opens the board `instance` long enough to recognise the firmware, and closes it: what the board is.
pub fn handshake(instance: &str) -> Result<Info, String> {
    Board::open(Port::open(instance)?).map(|(_, info)| info)
}

/// Fraŋkini's ESP32 radio, up on a channel, 20 MHz wide: management and data frames heard, frames sent.
pub struct Radio {
    board: Board,
    info: Info,
    tx: Option<SyncSender<Queued>>,
    writer: Option<std::thread::JoinHandle<()>>,
}

impl Radio {
    /// Opens the board `instance`, recognises the firmware, tunes to `channel` (20 MHz) and starts receiving.
    pub fn start(instance: &str, channel: u8) -> Result<Radio, String> {
        Radio::start_on(Port::open(instance)?, channel)
    }

    /// As [`Radio::start`], on a serial port [`super::open_serial`] opened, possibly in another process, and handed
    /// over with read and write access: the port is not opened here.
    pub fn start_with(port: std::os::windows::io::OwnedHandle, channel: u8) -> Result<Radio, String> {
        Radio::start_on(Port::from_handle(port)?, channel)
    }

    fn start_on(port: Port, channel: u8) -> Result<Radio, String> {
        let (board, info) = Board::open(port)?;
        let (tx, queued) = mpsc::sync_channel(TX_QUEUE);
        let writer = {
            let shared = board.shared.clone();
            std::thread::Builder::new()
                .name("esp32 link writer".into())
                .spawn(move || write_frames(shared, queued))
                .map_err(|e| format!("cannot start the link's writer: {e}"))?
        };
        let radio = Radio { board, info, tx: Some(tx), writer: Some(writer) };
        radio.set_channel(channel)?;
        radio.board.receive(true, link::FILTER_MGMT | link::FILTER_DATA)?;
        Ok(radio)
    }

    /// What the firmware said of itself.
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// The board's station address, which its hardware acknowledges.
    pub fn address(&self) -> [u8; 6] {
        self.info.mac
    }

    pub fn channel(&self) -> u8 {
        self.board.shared.channel.load(Ordering::Relaxed)
    }

    /// Tunes to `channel`, 20 MHz wide. Frames already queued may go out on either channel.
    pub fn set_channel(&self, channel: u8) -> Result<(), String> {
        let shared = &self.board.shared;
        let start = Instant::now();
        let (reply, board) = shared.call_checked(link::CMD_CHANNEL, &[channel, 0])?;
        let round_trip = start.elapsed();
        shared.timings(|t| {
            t.channel_round_trip.add(round_trip);
            t.channel_board.add(board);
        });
        if reply.len() >= 9 && reply[8] != channel {
            return Err(format!("the board is on channel {} after tuning to {channel}", reply[8]));
        }
        shared.channel.store(channel, Ordering::Relaxed);
        Ok(())
    }

    /// Queues `frame` for sending; gives it back at once when the queue is full. Its sequence number is kept; it
    /// is sent at its rate when the board sends that rate (CCK and OFDM, HT MCS 0-7), and counted as failed when
    /// not. The board's hardware retries unicast frames whatever `no_ack` says.
    pub fn send(&self, frame: Outgoing) -> Result<(), Outgoing> {
        let Some(tx) = self.tx.as_ref() else { return Err(frame) };
        match tx.try_send(Queued { frame, at: Instant::now() }) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(q) | TrySendError::Disconnected(q)) => Err(q.frame),
        }
    }

    pub fn recv(&self, timeout: Duration) -> Result<Option<Incoming>, String> {
        if let Some(why) = self.board.shared.failed() {
            return Err(why);
        }
        let frames = self.board.frames.lock().map_err(|_| "the receive lock is poisoned")?;
        match frames.recv_timeout(timeout) {
            Ok(frame) => Ok(Some(frame)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err("the link's reader ended".into()),
        }
    }

    /// The board's receive clock now, in microseconds: the last frame's receive time moved on by the host time
    /// since (the clock wraps at 32 bits; this one is continued past the wrap).
    pub fn tsf(&self) -> Result<u64, String> {
        let last = *self.board.shared.last_heard.lock().map_err(|_| "poisoned")?;
        let (at, when) = last.ok_or("no frame heard yet to read the board's receive clock from")?;
        Ok(u64::from(at) + when.elapsed().as_micros() as u64)
    }

    /// Whether the board still answers.
    pub fn alive(&self) -> Result<(), String> {
        self.board.shared.call(link::CMD_PING, b"alive").map(|_| ())
    }

    /// The board's own counters.
    pub fn board_stats(&self) -> Result<link::Stats, String> {
        link::Stats::parse(&self.board.shared.call(link::CMD_STATS, &[])?)
    }

    /// Where the time went so far.
    pub fn timings(&self) -> Timings {
        self.board.shared.timings.lock().map(|t| *t).unwrap_or_default()
    }

    /// Frames the board heard while receiving and could not pass on (its queue to the PC full), frames refused for
    /// a bad FCS or too short, and frames not sent because the board refused their rate.
    pub fn losses(&self) -> (u64, u64, u64) {
        let s = &self.board.shared;
        (
            s.board_dropped.load(Ordering::Relaxed),
            s.rx_bad.load(Ordering::Relaxed),
            s.rate_failed.load(Ordering::Relaxed),
        )
    }

    /// Frames the board's radio passed up only part of (dropped).
    pub fn frames_cut_short(&self) -> u64 {
        self.board.shared.rx_cut_short.load(Ordering::Relaxed)
    }

    /// Stops receiving and sending; the board stays up, quiet.
    pub fn power_off(&self) -> Result<(), String> {
        self.board.receive(false, 0)
    }

    pub fn stats(&self) -> Stats {
        let s = &self.board.shared;
        let t = self.timings();
        Stats {
            rx_transfers: t.rx_messages,
            rx_frames: s.rx_frames.load(Ordering::Relaxed),
            rx_dropped: s.rx_dropped.load(Ordering::Relaxed) + s.board_dropped.load(Ordering::Relaxed),
            rx_without_rssi: 0,
            tx_submitted: s.tx_submitted.load(Ordering::Relaxed),
            tx_failed: s.tx_failed.load(Ordering::Relaxed),
            tx_reports_missing: 0,
        }
    }
}

impl Drop for Radio {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiting(seq: u16, command: u8) -> Pending {
        Pending { seq, command, reply: link::reply_of(command).unwrap(), answer: mpsc::sync_channel(1).0 }
    }

    fn message(kind: u8, seq: u16, payload: Vec<u8>) -> link::Message {
        link::Message { kind, seq, payload }
    }

    #[test]
    fn replies_go_to_the_command_with_their_number() {
        let mut pending: VecDeque<Pending> =
            [waiting(1, link::CMD_PING), waiting(2, link::CMD_CHANNEL), waiting(3, link::CMD_PING)].into();
        // A late reply of a command that gave up, and a reply of the wrong type for its number, are dropped.
        assert!(matches!(route(&mut pending, message(link::REPLY_PING, 9, b"old".to_vec())), Routed::Nobody));
        assert!(matches!(route(&mut pending, message(link::REPLY_PING, 2, b"odd".to_vec())), Routed::Nobody));
        assert_eq!(pending.len(), 3);
        // The second ping's reply, even before the first's: no answer goes to the wrong caller.
        match route(&mut pending, message(link::REPLY_PING, 3, b"b".to_vec())) {
            Routed::Answer(p, Ok(r)) => assert_eq!((p.seq, r), (3, b"b".to_vec())),
            other => panic!("{other:?}"),
        }
        match route(&mut pending, message(link::REPLY_CHANNEL, 2, vec![0; 10])) {
            Routed::Answer(p, Ok(_)) => assert_eq!(p.seq, 2),
            other => panic!("{other:?}"),
        }
        assert_eq!(pending.iter().map(|p| p.seq).collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn a_refusal_goes_to_its_command_or_counts_as_a_frame_not_sent() {
        let mut pending: VecDeque<Pending> = [waiting(1, link::CMD_CHANNEL)].into();
        let refusal = |command: u8, what: u8| {
            let mut p = vec![command];
            p.extend_from_slice(&0x102i32.to_le_bytes());
            p.push(what);
            p
        };
        let tx = route(&mut pending, message(link::EVENT_ERROR, 7, refusal(link::CMD_TX, link::REFUSED_COMMAND)));
        assert!(matches!(tx, Routed::TxRefused { rate: false }));
        let rate = route(&mut pending, message(link::EVENT_ERROR, 8, refusal(link::CMD_TX, link::REFUSED_RATE)));
        assert!(matches!(rate, Routed::TxRefused { rate: true }));
        // A refusal with another command's number answers nobody.
        let other = route(&mut pending, message(link::EVENT_ERROR, 5, refusal(link::CMD_CHANNEL, 0)));
        assert!(matches!(other, Routed::Nobody));
        match route(&mut pending, message(link::EVENT_ERROR, 1, refusal(link::CMD_CHANNEL, 0))) {
            Routed::Answer(p, Err(0x102)) => assert_eq!(p.seq, 1),
            other => panic!("{other:?}"),
        }
        assert!(matches!(route(&mut pending, message(link::EVENT_ERROR, 1, vec![1])), Routed::Nobody));
    }
}
