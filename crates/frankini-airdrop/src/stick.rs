// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The RTL8851BU stick (frankini-radio's [`Stick`]) as a [`Radio`]: AWDL on real hardware.
//!
//! A passive stick hears everything and sends nothing: the frames AWDL hands it are counted and dropped, so the
//! node can run beside an iPhone without being on the air.
//!
//! A peer's request for a Block Ack session (ADDBA) can be declined here, below the node: owly-awdl does not
//! answer one unless it accepts, and the chip has no Block Ack session for the peer, so a declined request keeps
//! the peer on single MPDUs that the chip acknowledges. With `block_ack`, sessions are made instead, both ways
//! ([`crate::blockack`]): the peer gets a MAC ID of its own in the chip, its sessions towards us a BA CAM entry,
//! and our data to it goes in A-MPDUs once it accepts ours.
//!
//! What is kept per peer (its VHT rate, its block-ack sessions, its MAC ID and BA CAM entries in the chip) is kept for
//! the AWDL node's valid peers only ([`Radio::peers`]), and given back when the node drops or expires one: frames from
//! any other address, which anyone can send, take nothing.
//!
//! The stick receives 20 MHz only. owly-awdl announces fixed HT capabilities that include 40 MHz; a peer that
//! believes them may send 40 MHz PPDUs the stick cannot receive. With `ht20`, the HT Capabilities TLV of the
//! node's action frames is narrowed to 20 MHz on the way out (the capability belongs to the radio; owly-awdl
//! has no setting for it).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use frankini_radio::stick::{Outgoing, Queue, Rate, Stick};
use frankini_radio::Family;

use owly_awdl::channel::{Encoding, Sequence};

use crate::blockack::{addba_response, BlockAck, Heard, Reordering, Through};
use crate::frames::{self, ADDBA_REQUEST, CATEGORY_BLOCK_ACK, STATUS_REQUEST_DECLINED, TLV_HT_CAPABILITIES};
use crate::rate::Change;

use crate::radio::{Channel, MacAddr, Radio, RadioError, RxFrame, RxRate, SendError, TxFrame, TxRate};

pub struct StickRadio {
    stick: Stick,
    passive: bool,
    dropped: AtomicU64,
    decline_addba: bool,
    declined: AtomicU64,
    ht20: bool,
    ht20_shown: AtomicBool,
    /// The senders whose malformed AWDL frame was logged, and when: at most [`MAX_MALFORMED_SHOWN`], each for
    /// [`MALFORMED_SHOWN_FOR`].
    malformed_shown: std::sync::Mutex<HashMap<[u8; 6], Instant>>,
    /// The AWDL node's valid peers, as it last said.
    valid: std::sync::Mutex<HashSet<[u8; 6]>>,
    /// The number each valid peer has in the log, given when it is first named: the log never carries a peer's
    /// address or name.
    labels: std::sync::Mutex<Labels>,
    /// Each valid peer's channel sequence, as its AWDL frames last announced it.
    sequences: std::sync::Mutex<HashMap<[u8; 6], Sequence>>,
    /// Sequence numbers of the frames this layer sends itself.
    sequence: AtomicU16,
    /// VHT for data to VHT peers, with its per-peer rates (see [`crate::rate`]).
    vht: std::sync::Mutex<crate::rate::VhtPolicy>,
    /// Data frames sent as VHT, and their TX reports by result (sent, retry limit, lifetime, MAC ID dropped).
    pub vht_frames: AtomicU64,
    vht_results: [AtomicU64; 4],
    /// Block-ack sessions, when made.
    block_ack: Option<std::sync::Mutex<BlockAck>>,
    ba_counts: BaCounts,
    /// The reorder buffers of the peers' sessions towards us, and the frames they have handed on.
    reorder: std::sync::Mutex<Reordering<RxFrame>>,
    ready: std::sync::Mutex<std::collections::VecDeque<RxFrame>>,
}

/// What the block-ack sessions did.
#[derive(Debug, Default)]
struct BaCounts {
    accepted: AtomicU64,
    declined: AtomicU64,
    ended: AtomicU64,
    requested: AtomicU64,
    granted: AtomicU64,
    aggregated: AtomicU64,
    block_ack_requests: AtomicU64,
}

/// Whether `frame` is an AWDL action frame and, if so, whether its sender was already a VHT peer.
fn announces_vht_peer(policy: &crate::rate::VhtPolicy, frame: &[u8]) -> Option<([u8; 6], bool)> {
    crate::rate::announces_vht(frame).map(|(peer, _)| (peer, policy.peer_mcs(peer).is_some()))
}

/// A sender's malformed AWDL frame is logged once in this long, for this many senders at most.
const MALFORMED_SHOWN_FOR: Duration = Duration::from_secs(600);
const MAX_MALFORMED_SHOWN: usize = 64;

/// The ADDBA request in `frame` if it is one addressed to `us`: (sender, dialog token, parameters, timeout).
fn addba_request(frame: &[u8], us: [u8; 6]) -> Option<([u8; 6], u8, u16, u16)> {
    // Management action (type 0, subtype 13), to us, body: category, action, token, parameters, timeout.
    if frame.first()? & 0xfc != 0xd0 || frame.get(4..10)? != us {
        return None;
    }
    let body = frame.get(24..31)?;
    if body[0] != CATEGORY_BLOCK_ACK || body[1] != ADDBA_REQUEST {
        return None;
    }
    let sender: [u8; 6] = frame.get(10..16)?.try_into().ok()?;
    Some((sender, body[2], u16::from_le_bytes([body[3], body[4]]), u16::from_le_bytes([body[5], body[6]])))
}

/// The numbers peers have in the log.
#[derive(Debug, Default)]
struct Labels {
    given: u32,
    by_peer: HashMap<[u8; 6], u32>,
}

impl Labels {
    /// `peer`'s number, given now if it has none.
    fn of(&mut self, peer: [u8; 6]) -> u32 {
        if let Some(n) = self.by_peer.get(&peer) {
            return *n;
        }
        self.given += 1;
        self.by_peer.insert(peer, self.given);
        self.given
    }
}

/// The width of a 5 GHz or 2.4 GHz operating class (802.11 Annex E, global classes), in MHz.
fn opclass_width(class: u8) -> Option<u16> {
    match class {
        81..=84 | 115 | 118 | 121 | 124 | 125 => Some(20),
        116 | 117 | 119 | 120 | 122 | 123 | 126 | 127 => Some(40),
        128 | 130 => Some(80),
        129 => Some(160),
        _ => None,
    }
}

/// A channel sequence for the log: each channel with its width (from the operating class; the flags byte as it is in
/// the legacy encoding), and how many of the 16 slots it has, in the order the channels first come.
fn sequence_text(sequence: &Sequence) -> String {
    let mut seen: Vec<(String, usize)> = Vec::new();
    for slot in sequence.slots {
        let name = match sequence.encoding {
            Encoding::OpClass => match opclass_width(slot[1]) {
                Some(width) => format!("{}/{width}", slot[0]),
                None => format!("{}/class {}", slot[0], slot[1]),
            },
            Encoding::Legacy => format!("{}/flags {:#04x}", slot[1], slot[0]),
            Encoding::Simple => format!("{}", slot[0]),
        };
        match seen.iter_mut().find(|(seen, _)| *seen == name) {
            Some((_, count)) => *count += 1,
            None => seen.push((name, 1)),
        }
    }
    seen.iter().map(|(name, count)| format!("{name} x{count}")).collect::<Vec<_>>().join(", ")
}

/// HT capability bits of a 40 MHz receiver: supported channel width set, short GI for 40 MHz, DSSS/CCK in 40 MHz.
const HT_CAP_40MHZ: u16 = 1 << 1 | 1 << 6 | 1 << 12;

/// What is wrong with the TLVs of an AWDL action frame, or `None` when they end with the frame (zero padding
/// allowed), as owly-awdl reads them; `None` too for other frames.
fn awdl_tlv_fault(frame: &[u8]) -> Option<String> {
    if !frames::is_awdl_action(frame) {
        return None;
    }
    let mut walk = frames::tlvs(frame);
    walk.by_ref().for_each(drop);
    let at = walk.position();
    let rest = &frame[at.min(frame.len())..];
    if rest.iter().all(|&b| b == 0) {
        return None;
    }
    Some(match walk.overrun() {
        Some((kind, length)) => format!(
            "the TLV at {at} (type {kind}, {length} bytes) runs {} bytes past the frame's {} bytes",
            at + 3 + length - frame.len(),
            frame.len()
        ),
        None => format!("{} bytes after the last TLV, not zero padding", rest.len()),
    })
}

/// The HT Capabilities TLV of an AWDL action frame, with at least its capabilities.
fn ht_capabilities(frame: &[u8]) -> Option<frames::Tlv> {
    if !frames::is_awdl_action(frame) {
        return None;
    }
    frames::tlvs(frame).find(|tlv| tlv.kind == TLV_HT_CAPABILITIES && tlv.length >= 4)
}

/// Narrows the HT Capabilities TLV of an AWDL action frame to 20 MHz. Returns whether it changed the frame.
fn ht_to_20mhz(frame: &mut [u8]) -> bool {
    let Some(tlv) = ht_capabilities(frame) else { return false };
    let caps = u16::from_le_bytes([frame[tlv.at + 2], frame[tlv.at + 3]]);
    let narrowed = caps & !HT_CAP_40MHZ;
    frame[tlv.at + 2..tlv.at + 4].copy_from_slice(&narrowed.to_le_bytes());
    narrowed != caps
}

/// The channel `channel` received `mhz` wide (20, 40 or 80) around it as primary.
fn width(
    channel: Channel,
    mhz: u32,
) -> Result<(frankini_radio::phy::Chan, frankini_radio::phy::Bandwidth), RadioError> {
    use frankini_radio::phy::{Bandwidth, Chan};
    let bw = match mhz {
        20 => Bandwidth::Mhz20,
        40 => Bandwidth::Mhz40,
        80 => Bandwidth::Mhz80,
        _ => return Err(RadioError(format!("{mhz} MHz is not a width the stick receives"))),
    };
    Ok((Chan::with_width(channel.0, bw).map_err(RadioError)?, bw))
}

impl StickRadio {
    /// Opens the stick and brings it up on `channel`; a `passive` radio does not transmit.
    pub fn open(channel: Channel, passive: bool) -> Result<StickRadio, RadioError> {
        StickRadio::open_width(channel, 20, passive)
    }

    /// As [`StickRadio::open`], receiving `mhz` wide (20, 40 or 80) around `channel` as primary; the node's frames
    /// still go out 20 MHz wide on the primary.
    pub fn open_width(channel: Channel, mhz: u32, passive: bool) -> Result<StickRadio, RadioError> {
        let (chan, _) = width(channel, mhz)?;
        StickRadio::around(Stick::open_with(chan).map_err(RadioError)?, passive)
    }

    /// As [`StickRadio::open_width`], on the stick whose Windows instance id is `instance` (the one taken, and no other
    /// plugged in), with its firmware from `firmware` checked against the recorded hashes. What the product uses.
    #[cfg(windows)]
    pub fn open_device(
        instance: &str,
        channel: Channel,
        mhz: u32,
        passive: bool,
        firmware: &std::path::Path,
    ) -> Result<StickRadio, RadioError> {
        let (chan, _) = width(channel, mhz)?;
        let (info, _) = frankini_radio::stick_by_instance(instance).map_err(RadioError)?;
        StickRadio::around(Stick::open_device(&info, chan, firmware).map_err(RadioError)?, passive)
    }

    /// Around a stick already up, receiving `mhz` wide (the width it was opened at): one the caller opened its own
    /// way, as the radio service's worker does with the ESP32 board's handed serial port.
    pub fn with_stick(stick: Stick, mhz: u32, passive: bool) -> Result<StickRadio, RadioError> {
        width(Channel(stick.channel()), mhz)?;
        StickRadio::around(stick, passive)
    }

    fn around(stick: Stick, passive: bool) -> Result<StickRadio, RadioError> {
        // AWDL's start is a role's start: the calibration the stick's tuning left pending runs now, once.
        stick.prepare_tx().map_err(RadioError)?;
        let us = stick.address();
        Ok(StickRadio {
            // The RTL8851B, the RTL8822B and the AIC8800D80 send VHT; the ESP32 board does not.
            vht: std::sync::Mutex::new(crate::rate::VhtPolicy::new(matches!(
                stick.family(),
                Family::Rtl8851b | Family::Rtl8822b | Family::Aic8800d80
            ))),
            vht_frames: AtomicU64::new(0),
            vht_results: Default::default(),
            stick,
            passive,
            dropped: AtomicU64::new(0),
            decline_addba: false,
            declined: AtomicU64::new(0),
            ht20: false,
            ht20_shown: AtomicBool::new(false),
            malformed_shown: Default::default(),
            valid: Default::default(),
            sequences: Default::default(),
            labels: Default::default(),
            sequence: AtomicU16::new(0),
            block_ack: None,
            ba_counts: BaCounts::default(),
            reorder: std::sync::Mutex::new(Reordering::new(us)),
            ready: Default::default(),
        })
    }

    /// Makes block-ack sessions with peers, both ways (off by default; see [`crate::blockack`]).
    pub fn block_ack(mut self, on: bool) -> StickRadio {
        self.block_ack = on.then(|| std::sync::Mutex::new(BlockAck::new(self.stick.address())));
        self
    }

    /// The block-ack sessions in a line, when they are made.
    pub fn block_ack_summary(&self) -> Option<String> {
        self.block_ack.as_ref()?;
        let c = &self.ba_counts;
        let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
        Some(format!(
            "block ack: peers' sessions accepted {}, declined {}, ended {}; ours requested {}, granted {}; frames sent for A-MPDUs {}, block-ack requests {}",
            n(&c.accepted),
            n(&c.declined),
            n(&c.ended),
            n(&c.requested),
            n(&c.granted),
            n(&c.aggregated),
            n(&c.block_ack_requests)
        ))
    }

    /// A received frame through the block-ack sessions: the peers' session data in order (their requests moving
    /// the windows, holes given up after the timeout), block-ack requests after our idle sessions.
    fn through_sessions(&self, frame: Option<RxFrame>) -> Option<RxFrame> {
        let now = Instant::now();
        let bars = match self.block_ack.as_ref().map(|b| b.lock()) {
            Some(Ok(mut ba)) => ba.idle(now),
            _ => Vec::new(),
        };
        for bar in bars {
            if self.send_own(bar, true) {
                self.ba_counts.block_ack_requests.fetch_add(1, Ordering::Relaxed);
            }
        }
        let (Ok(mut reorder), Ok(mut ready)) = (self.reorder.lock(), self.ready.lock()) else { return frame };
        if let Some(f) = frame {
            let header = f.bytes[..f.bytes.len().min(26)].to_vec();
            match reorder.received(&header, f, now) {
                Through::Pass(f) => ready.push_back(f),
                Through::Released(frames) => ready.extend(frames),
            }
        }
        ready.extend(reorder.expire(now));
        ready.pop_front()
    }

    fn next_sequence(&self) -> u16 {
        self.sequence.fetch_add(1, Ordering::Relaxed) & 0xfff
    }

    /// A management or control frame of this layer, at 6 Mb/s.
    fn send_own(&self, bytes: Vec<u8>, no_ack: bool) -> bool {
        self.stick.send(Outgoing { bytes, rate: Rate::Legacy(12), no_ack, queue: Queue::Management }).is_ok()
    }

    /// A frame heard, for the block-ack sessions: a peer's request set up in the chip and answered, a session
    /// ended, ours granted.
    fn block_ack_heard(&self, frame: &[u8]) {
        let Some(ba) = &self.block_ack else { return };
        let heard = match ba.lock() {
            Ok(mut ba) => ba.heard(frame, || self.next_sequence()),
            Err(_) => return,
        };
        let c = &self.ba_counts;
        match heard {
            Some(Heard::Requested { peer, tid, ssn, window, accept, decline }) => {
                let set = self
                    .stick
                    .add_peer(peer)
                    .and_then(|id| self.stick.set_rx_block_ack(peer, tid, ssn).map(|entry| (id, entry)));
                match set {
                    Ok((id, entry)) => {
                        if let (Ok(mut reorder), Ok(mut ready)) = (self.reorder.lock(), self.ready.lock()) {
                            ready.extend(reorder.start(peer, tid, ssn, window));
                        }
                        let how = if entry { "a BA CAM entry" } else { "no static BA CAM entry left (dynamic)" };
                        tracing::info!(
                            "block ack: {} on MAC ID {id}, its TID {tid} from {ssn} accepted, {how}",
                            self.label(peer)
                        );
                        self.send_own(accept, false);
                        c.accepted.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        tracing::warn!("block ack: {}'s request declined: {e}", self.label(peer));
                        self.send_own(decline, false);
                        c.declined.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Some(Heard::Declined { peer, decline }) => {
                tracing::info!("block ack: {}'s request for a TID above 7 declined", self.label(peer));
                self.send_own(decline, false);
                c.declined.fetch_add(1, Ordering::Relaxed);
            }
            Some(Heard::Ended { peer, tid }) => {
                if let (Ok(mut reorder), Ok(mut ready)) = (self.reorder.lock(), self.ready.lock()) {
                    ready.extend(reorder.stop(peer, tid));
                }
                if let Err(e) = self.stick.clear_rx_block_ack(peer, tid) {
                    tracing::warn!("block ack: {}'s TID {tid} not cleared: {e}", self.label(peer));
                }
                tracing::info!("block ack: {} ended its TID {tid}", self.label(peer));
                c.ended.fetch_add(1, Ordering::Relaxed);
            }
            Some(Heard::Accepted { peer }) => match self.stick.add_peer(peer) {
                Ok(id) => {
                    tracing::info!(
                        "block ack: {} accepted ours; data to it in A-MPDUs on MAC ID {id}",
                        self.label(peer)
                    );
                    c.granted.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => tracing::warn!("block ack: {} accepted ours, but it has no MAC ID: {e}", self.label(peer)),
            },
            None => {}
        }
    }

    /// How the log names `peer`: `peer N`, N given in the order peers are first named in this run.
    fn label(&self, peer: [u8; 6]) -> String {
        let Ok(mut labels) = self.labels.lock() else { return "a peer".into() };
        format!("peer {}", labels.of(peer))
    }

    /// Whether `peer` is one of the AWDL node's valid peers.
    fn is_valid(&self, peer: [u8; 6]) -> bool {
        self.valid.lock().is_ok_and(|valid| valid.contains(&peer))
    }

    /// Logs a malformed AWDL frame from `sender`, once in [`MALFORMED_SHOWN_FOR`] per sender, for at most
    /// [`MAX_MALFORMED_SHOWN`] senders at a time: what is wrong and how long the frame is, never its bytes (they carry
    /// addresses and names).
    fn show_malformed(&self, sender: [u8; 6], frame: &[u8], fault: &str) {
        let Ok(mut shown) = self.malformed_shown.lock() else { return };
        let now = Instant::now();
        shown.retain(|_, at| now.duration_since(*at) < MALFORMED_SHOWN_FOR);
        if shown.contains_key(&sender) || shown.len() >= MAX_MALFORMED_SHOWN {
            return;
        }
        shown.insert(sender, now);
        tracing::debug!("a malformed AWDL frame ({} bytes): {fault}", frame.len());
    }

    /// The TX reports since the last call: each counts (a failed frame reports several times) and moves its VHT
    /// peer's rate.
    fn take_reports(&self) {
        let reports = self.stick.take_tx_reports();
        if reports.is_empty() {
            return;
        }
        if let Ok(mut policy) = self.vht.lock() {
            for r in &reports {
                if matches!(r.rate, Some(Rate::Vht { .. })) {
                    self.vht_results[usize::from(r.result & 3)].fetch_add(1, Ordering::Relaxed);
                }
                match policy.report(r, Instant::now()) {
                    Some((peer, Change::Mcs(mcs))) => {
                        tracing::info!("VHT: data to {} now at MCS {mcs}", self.label(peer));
                    }
                    Some((peer, Change::Legacy)) => tracing::info!(
                        "VHT: data to {} failed {} times in a row; at the legacy rate for {} s, then VHT from MCS 0",
                        self.label(peer),
                        crate::rate::FALL_BACK_AFTER,
                        crate::rate::LEGACY_FOR.as_secs()
                    ),
                    None => {}
                }
            }
        }
        let bars: Vec<Vec<u8>> = match self.block_ack.as_ref().map(|b| b.lock()) {
            Some(Ok(ba)) => reports.iter().filter_map(|r| ba.report(r)).collect(),
            _ => Vec::new(),
        };
        for bar in bars {
            if self.send_own(bar, true) {
                self.ba_counts.block_ack_requests.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Takes `peer` as announcing VHT without an AWDL frame from it (tests against an access point).
    pub fn add_vht_peer(&self, peer: [u8; 6]) {
        if let Ok(mut policy) = self.vht.lock() {
            policy.add_peer(peer);
        }
    }

    /// The MCS data to `peer` goes at, if it is a VHT peer.
    pub fn vht_mcs(&self, peer: [u8; 6]) -> Option<u8> {
        self.vht.lock().ok().and_then(|p| p.peer_mcs(peer))
    }

    /// Feeds the TX reports so far to the rate control (also done on every send).
    pub fn poll_reports(&self) {
        self.take_reports();
    }

    /// TX reports of VHT data frames by result: sent, retry limit, lifetime over, MAC ID dropped.
    pub fn vht_results(&self) -> [u64; 4] {
        std::array::from_fn(|i| self.vht_results[i].load(Ordering::Relaxed))
    }

    /// Answers peers' ADDBA requests with a decline (when not passive).
    pub fn decline_addba(mut self, decline: bool) -> StickRadio {
        self.decline_addba = decline;
        self
    }

    /// Announces HT at 20 MHz only in the node's action frames.
    pub fn ht20(mut self, only_20mhz: bool) -> StickRadio {
        self.ht20 = only_20mhz;
        self
    }

    /// ADDBA requests declined so far.
    pub fn declined(&self) -> u64 {
        self.declined.load(Ordering::Relaxed)
    }

    pub fn stick(&self) -> &Stick {
        &self.stick
    }

    /// Frames not sent because the radio is passive.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// The rate of a received frame, from the RX descriptor's rate code.
fn rx_rate(code: u16) -> Option<RxRate> {
    const LEGACY: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
    match code {
        0..=11 => Some(RxRate::Legacy(LEGACY[usize::from(code)])),
        0x80..=0xff => Some(RxRate::Ht { mcs: (code - 0x80) as u8 }),
        0x100..=0x17f => Some(RxRate::Vht { mcs: (code & 0xf) as u8, nss: ((code >> 4) & 0x7) as u8 + 1 }),
        0x180..=0x1ff => Some(RxRate::He { mcs: (code & 0xf) as u8, nss: ((code >> 4) & 0x7) as u8 + 1 }),
        _ => None,
    }
}

impl Radio for StickRadio {
    fn address(&self) -> MacAddr {
        MacAddr(self.stick.address())
    }

    fn set_channel(&self, channel: Channel) -> Result<(), RadioError> {
        if self.stick.channel() == channel.0 {
            return Ok(());
        }
        // AWDL sends there from now on: the calibration the change leaves pending runs with it.
        self.stick.set_channel(channel.0).and_then(|()| self.stick.prepare_tx()).map_err(RadioError)
    }

    fn visit(&self, channel: Channel) -> Result<(), RadioError> {
        self.stick.scan_channel(channel.0).map_err(RadioError)
    }

    fn go_back(&self, channel: Channel) -> Result<(), RadioError> {
        self.stick.return_channel(channel.0).map_err(RadioError)
    }

    fn channel(&self) -> Channel {
        Channel(self.stick.channel())
    }

    fn send_raw(&self, frame: TxFrame) -> Result<(), SendError> {
        if self.passive {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let mut frame = frame;
        if self.ht20 && ht_to_20mhz(&mut frame.bytes) && !self.ht20_shown.swap(true, Ordering::Relaxed) {
            if let Some(tlv) = ht_capabilities(&frame.bytes) {
                tracing::info!("HT Capabilities TLV sent as {:02x?} (20 MHz only)", tlv.value(&frame.bytes));
            }
        }
        self.take_reports();
        let node_rate = match frame.rate {
            TxRate::Legacy(r) => Rate::Legacy(r),
            TxRate::Ht { mcs, sgi } => Rate::Ht { mcs, sgi },
        };
        // Unicast data to a VHT peer: VHT at our width, acknowledged (the reports drive its rate).
        let vht = self.vht.lock().ok().and_then(|p| p.rate_for(&frame.bytes, Instant::now()));
        let (rate, no_ack) = match vht {
            Some(rate) => {
                self.vht_frames.fetch_add(1, Ordering::Relaxed);
                (rate, false)
            }
            None => (node_rate, frame.no_ack),
        };
        // Data to a peer of a block-ack session goes as the session's QoS data; an ADDBA request goes first when
        // one is due.
        let (bytes, queue) = match self.block_ack.as_ref().map(|b| b.lock()) {
            Some(Ok(mut ba)) => {
                let original = frame.bytes.clone();
                let out = ba.outgoing(frame.bytes, Instant::now(), || self.next_sequence());
                if let Some(request) = out.request {
                    if self.send_own(request, false) {
                        self.ba_counts.requested.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if matches!(out.queue, Queue::Data { .. }) {
                    // Sent as the session's frame unless the queue is full: then the node keeps its own frame and
                    // the session its sequence number.
                    let sent = self.stick.send(Outgoing { bytes: out.bytes.clone(), rate, no_ack, queue: out.queue });
                    return match sent {
                        Ok(()) => {
                            self.ba_counts.aggregated.fetch_add(1, Ordering::Relaxed);
                            Ok(())
                        }
                        Err(_) => {
                            ba.give_back(&out.bytes);
                            Err(SendError::Full(TxFrame { bytes: original, rate: frame.rate, no_ack: frame.no_ack }))
                        }
                    };
                }
                (out.bytes, out.queue)
            }
            _ => (frame.bytes, Queue::Management),
        };
        let out = Outgoing { bytes, rate, no_ack, queue };
        self.stick
            .send(out)
            .map_err(|back| SendError::Full(TxFrame { bytes: back.bytes, rate: frame.rate, no_ack: back.no_ack }))
    }

    fn recv_raw(&self, timeout: Duration) -> Result<Option<RxFrame>, RadioError> {
        if let Some(f) = self.ready.lock().ok().and_then(|mut r| r.pop_front()) {
            return Ok(Some(f));
        }
        let frame = self.stick.recv(timeout).map_err(RadioError)?;
        if let Some(f) = &frame {
            // An AWDL frame the node will refuse as malformed: its bytes, once in a while per sender.
            if let Some(fault) = awdl_tlv_fault(&f.bytes) {
                self.show_malformed(frames::sender(&f.bytes).unwrap_or_default(), &f.bytes, &fault);
            }
            let from_a_peer = frames::sender(&f.bytes).is_some_and(|sender| self.is_valid(sender));
            if let (true, Some((peer, sequence))) = (from_a_peer, frames::channel_sequence(&f.bytes)) {
                if let Ok(mut sequences) = self.sequences.lock() {
                    sequences.insert(peer, sequence);
                }
            }
            if let (true, Ok(mut policy)) = (from_a_peer, self.vht.lock()) {
                let before = announces_vht_peer(&policy, &f.bytes);
                policy.heard(&f.bytes);
                if let Some((peer, false)) = before {
                    if policy.peer_mcs(peer).is_some() {
                        tracing::info!(
                            "VHT: {} announces VHT; data to it at VHT MCS {}",
                            self.label(peer),
                            crate::rate::START_MCS
                        );
                    }
                }
            }
            if !self.passive {
                self.block_ack_heard(&f.bytes);
            }
            if let (true, false, None, Some((peer, token, params, timeout))) = (
                self.decline_addba,
                self.passive,
                self.block_ack.as_ref(),
                addba_request(&f.bytes, self.stick.address()).filter(|(peer, ..)| self.is_valid(*peer)),
            ) {
                let seq = self.next_sequence();
                let us = self.stick.address();
                let bytes = addba_response(us, peer, seq, token, STATUS_REQUEST_DECLINED, params, timeout);
                if self.send_own(bytes, false) {
                    self.declined.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let frame = frame.map(|f| RxFrame {
            bytes: f.bytes,
            rssi: f.rssi,
            channel: Channel(f.channel),
            rate: rx_rate(f.rate),
            tsf: Some(u64::from(f.chip_us)),
            aggregated: Some(f.ampdu),
            host_time: f.host_time,
        });
        if self.block_ack.is_none() || self.passive {
            return Ok(frame);
        }
        Ok(self.through_sessions(frame))
    }

    fn tsf(&self) -> Result<u64, RadioError> {
        self.stick.tsf().map_err(RadioError)
    }

    fn summary(&self) -> Vec<String> {
        let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let [sent, retry_limit, lifetime, dropped] = self.vht_results();
        let fallbacks = self.vht.lock().map_or(0, |p| p.fallbacks);
        let mut line = format!(
            "TX data as VHT {}: reports sent {sent}, retry limit {retry_limit}, lifetime {lifetime}, MAC ID dropped \
             {dropped}; falls back to the legacy rate {fallbacks}",
            n(&self.vht_frames)
        );
        if self.passive {
            line.push_str(&format!("; not sent (passive) {}", n(&self.dropped)));
        }
        let mut lines = vec![line];
        lines.extend(self.block_ack_summary());
        // One line per peer, in the order of their numbers.
        let sequences = self.sequences.lock().map(|s| s.clone()).unwrap_or_default();
        let mut peers: Vec<(String, Sequence)> =
            sequences.into_iter().map(|(peer, sequence)| (self.label(peer), sequence)).collect();
        peers.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then(a.cmp(b)));
        lines.extend(
            peers.into_iter().map(|(label, sequence)| format!("{label} channels {}", sequence_text(&sequence))),
        );
        lines
    }

    fn peers(&self, valid: &[MacAddr]) {
        let valid: Vec<[u8; 6]> = valid.iter().map(|m| m.0).collect();
        if let Ok(mut known) = self.valid.lock() {
            *known = valid.iter().copied().collect();
        }
        if let Ok(mut policy) = self.vht.lock() {
            policy.retain(|peer| valid.contains(peer));
        }
        if let Ok(mut sequences) = self.sequences.lock() {
            sequences.retain(|peer, _| valid.contains(peer));
        }
        let gone = match self.block_ack.as_ref().map(|b| b.lock()) {
            Some(Ok(mut ba)) => ba.peers(&valid),
            _ => Vec::new(),
        };
        for left in gone {
            let peer = left.peer;
            if let (Ok(mut reorder), Ok(mut ready)) = (self.reorder.lock(), self.ready.lock()) {
                for tid in &left.receiving {
                    ready.extend(reorder.stop(peer, *tid));
                }
            }
            // The sessions end with the peer too, as mac80211 ends a leaving station's: a DELBA for each.
            if !self.passive {
                for delba in left.delbas(self.stick.address(), || self.next_sequence()) {
                    self.send_own(delba, false);
                }
            }
            // Its BA CAM entries and its MAC ID go back to the chip, when it was given one.
            if self.stick.peer_mac_id(peer).is_none() {
                tracing::info!("block ack: {} left the AWDL peers; its sessions ended", self.label(peer));
                continue;
            }
            match self.stick.remove_peer(peer) {
                Ok(()) => {
                    tracing::info!("block ack: {} left the AWDL peers; sessions ended, MAC ID freed", self.label(peer))
                }
                Err(e) => {
                    tracing::warn!("block ack: {} left the AWDL peers; its MAC ID was not freed: {e}", self.label(peer))
                }
            }
        }
        // A peer that left keeps no number: one that comes back is a new one, as its address is.
        if let Ok(mut labels) = self.labels.lock() {
            labels.by_peer.retain(|peer, _| valid.contains(peer));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up AWDL master indication frame (72 bytes): the 802.11 action header from a locally administered address,
    /// AWDL's fixed header (MIF), then a Version TLV, an HT Capabilities TLV and a 13-byte host name TLV, ending with
    /// the frame.
    const MADE_UP_MIF: [u8; 72] = [
        0xd0, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x25,
        0x00, 0xff, 0x94, 0x73, 0x00, 0x00, // 802.11: action, to broadcast, from 02:00:00:00:00:01, AWDL's BSSID
        127, 0x00, 0x17, 0xf2, 8, 0x10, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, // vendor action, AWDL, version 1.0, MIF
        21, 2, 0, 0x34, 1, // Version
        7, 8, 0, 0, 0, 0xce, 0x11, 0x1b, 0xff, 0, 0, // HT Capabilities
        16, 13, 0, 3, 11, b'E', b'x', b'a', b'm', b'p', b'l', b'e', b'-', b'M', b'a', b'c', // host name
    ];

    /// The first AWDL action frame an iPhone sent in the capture the build names (`FRANKINI_BENCH_AWDL_CAPTURE`, pcap
    /// with radiotap), for the checks that run on a real frame too; `None` without one.
    fn captured_mif() -> Option<Vec<u8>> {
        let pcap = std::fs::read(option_env!("FRANKINI_BENCH_AWDL_CAPTURE")?).ok()?;
        let mut at = 24;
        while at + 16 <= pcap.len() {
            let captured = u32::from_le_bytes(pcap[at + 8..at + 12].try_into().unwrap()) as usize;
            let packet = &pcap[at + 16..at + 16 + captured];
            at += 16 + captured;
            let frame = &packet[usize::from(u16::from_le_bytes([packet[2], packet[3]]))..];
            if frames::is_awdl_action(frame) {
                return Some(frame.to_vec());
            }
        }
        panic!("no AWDL action frame in the capture");
    }

    #[test]
    fn a_malformed_awdl_frame_says_what_is_wrong() {
        let candidates = [Some(MADE_UP_MIF.to_vec()), captured_mif()];
        for frame in candidates.into_iter().flatten() {
            assert!(frames::is_awdl_action(&frame));
            assert_eq!(awdl_tlv_fault(&frame), None, "the frame whole");
            let mut padded = frame.clone();
            padded.extend([0, 0]);
            assert_eq!(awdl_tlv_fault(&padded), None, "zero padding");
            let mut with_fcs = frame.clone();
            with_fcs.extend([0x12, 0x34, 0x56, 0x78]);
            let fault = awdl_tlv_fault(&with_fcs).unwrap();
            assert!(fault.contains("runs") || fault.contains("after the last TLV"), "{fault}");
        }
        // The host name TLV cut by 4 bytes.
        let fault = awdl_tlv_fault(&MADE_UP_MIF[..68]).unwrap();
        assert_eq!(fault, "the TLV at 56 (type 16, 13 bytes) runs 4 bytes past the frame's 68 bytes");
        if let Some(frame) = captured_mif() {
            let fault = awdl_tlv_fault(&frame[..331]).unwrap();
            assert!(fault.contains("past the frame's 331 bytes"), "{fault}");
        }
        assert_eq!(awdl_tlv_fault(&[0x08, 0, 0, 0]), None, "not an AWDL action frame");
    }

    #[test]
    fn the_ht_tlv_is_narrowed_to_20_mhz() {
        // An AWDL PSF header, then a Version TLV and Owly's HT Capabilities TLV (capabilities 0x11ce).
        let mut frame = vec![0xd0, 0x00, 0x00, 0x00];
        frame.extend_from_slice(&[0xff; 6]);
        frame.extend_from_slice(&[2; 6]);
        frame.extend_from_slice(&frames::AWDL_BSSID);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&[127, 0x00, 0x17, 0xf2, 8, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        frame.extend_from_slice(&[21, 2, 0, 0x34, 1]);
        frame.extend_from_slice(&[7, 8, 0, 0, 0, 0xce, 0x11, 0x1b, 0xff, 0, 0]);
        let mut narrowed = frame.clone();
        assert!(ht_to_20mhz(&mut narrowed));
        let at = frame.len() - 8;
        assert_eq!(u16::from_le_bytes([narrowed[at + 2], narrowed[at + 3]]), 0x018c);
        assert_eq!(narrowed[..at + 2], frame[..at + 2]);
        assert_eq!(narrowed[at + 4..], frame[at + 4..]);
        assert!(!ht_to_20mhz(&mut narrowed));
    }

    #[test]
    fn addba_requests_are_declined_with_status_37() {
        let us = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x78];
        let peer = [0x72, 0x82, 0x0a, 0x6a, 0xe5, 0xbd];
        let mut request = vec![0xd0, 0x00, 0x00, 0x00];
        request.extend_from_slice(&us);
        request.extend_from_slice(&peer);
        request.extend_from_slice(&frames::AWDL_BSSID);
        request.extend_from_slice(&[0x10, 0x00, 3, 0, 7, 0x02, 0x10, 0x00, 0x00, 0x00, 0x00]);
        let (sender, token, params, timeout) = addba_request(&request, us).unwrap();
        assert_eq!((sender, token, params, timeout), (peer, 7, 0x1002, 0));
        assert!(addba_request(&request, peer).is_none());
        let response = addba_response(us, sender, 5, token, STATUS_REQUEST_DECLINED, params, timeout);
        assert_eq!(&response[4..10], &peer);
        assert_eq!(&response[24..29], &[3, 1, 7, 37, 0]);
        assert_eq!(response.len(), 33);
    }

    #[test]
    fn peers_are_named_by_number_in_the_log() {
        let mut labels = Labels::default();
        assert_eq!((labels.of([2; 6]), labels.of([4; 6]), labels.of([2; 6])), (1, 2, 1));
        // One that left and came back is a new one.
        labels.by_peer.remove(&[2; 6]);
        assert_eq!(labels.of([2; 6]), 3);
        // A malformed frame is told without its bytes.
        for frame in [Some(MADE_UP_MIF.to_vec()), captured_mif()].into_iter().flatten() {
            let fault = awdl_tlv_fault(&[&frame[..], &[0x12, 0x34, 0x56, 0x78]].concat()).unwrap();
            assert!(!fault.contains('['), "{fault}");
        }
    }

    #[test]
    fn a_channel_sequence_is_told_with_its_widths() {
        // The opclass encoding: 44 at 80 MHz (class 128) for 8 slots, then 6 at 20 MHz (class 81) for 8.
        let mut value = vec![15, 3, 0, 3, 0xff, 0xff];
        for i in 0..16 {
            value.extend_from_slice(if i < 8 { &[44, 128] } else { &[6, 81] });
        }
        let sequence = Sequence::parse(&value).unwrap();
        assert_eq!(sequence_text(&sequence), "44/80 x8, 6/20 x8");
        // In an AWDL frame, from its sender.
        let mut frame = vec![0xd0, 0, 0, 0];
        frame.extend_from_slice(&[0xff; 6]);
        frame.extend_from_slice(&[2; 6]);
        frame.extend_from_slice(&frames::AWDL_BSSID);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&[127, 0x00, 0x17, 0xf2, 8, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        frame.extend_from_slice(&[18, value.len() as u8, 0]);
        frame.extend_from_slice(&value);
        assert_eq!(frames::channel_sequence(&frame), Some(([2; 6], sequence)));
    }

    #[test]
    fn rate_codes_become_rates() {
        assert_eq!(rx_rate(0), Some(RxRate::Legacy(2)));
        assert_eq!(rx_rate(6), Some(RxRate::Legacy(24)));
        assert_eq!(rx_rate(0x87), Some(RxRate::Ht { mcs: 7 }));
        assert_eq!(rx_rate(0x199), Some(RxRate::He { mcs: 9, nss: 2 }));
    }
}
