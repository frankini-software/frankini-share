// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Block-ack sessions with AWDL peers, both ways, below the AWDL node (owly-awdl does not take part).
//!
//! Receive: a peer's ADDBA request to us is accepted (immediate block ack, the requested TID, a window of at most
//! 64, no A-MSDU inside A-MPDUs) once the radio has set the session up in the chip, so that the hardware answers
//! the peer's A-MPDUs with block acks; a DELBA from the peer ends it. The session's QoS data goes through a
//! reorder buffer ([`Reorder`], as mac80211's `ieee80211_sta_manage_reorder_buf`): frames are handed on in
//! sequence order, a frame seen before is dropped, a hole is skipped when a frame beyond the window arrives, after
//! [`REORDER_TIMEOUT`], or when the peer's block-ack request moves the window.
//!
//! Send: unicast data to a peer whose AWDL frames announce HT starts our own session for TID 0 (an ADDBA
//! request, again after 1 s without an answer, and 10 s after a refusal). Once the peer accepts, its data goes
//! as QoS data of TID 0 with sequence numbers of their own, on the TID's data queue with A-MPDU allowed, up to
//! the peer's window and its largest A-MPDU, spaced as its HT capabilities ask. A frame of the session that
//! fails is followed by a block-ack request moving the peer's window past it. A DELBA from the peer ends the
//! session. Frames before the session keep the node's sequence number and the management queue.
//!
//! Only the AWDL node's valid peers take part ([`BlockAck::peers`]): what anyone else sends, an ADDBA request or HT
//! capabilities, is not answered and leaves nothing behind, and a peer that leaves the node's table (gone, expired)
//! takes its sessions with it, so that the radio can give its chip entries back. A session is for TIDs 0 to 7 only.
//!
//! A frame of an A-MPDU reports its outcome only when a report number is free, so a failure can go unseen. A hole
//! in the middle of a transfer closes by itself: the peer moves its window once frames beyond it arrive. At the
//! end of a burst nothing comes after the hole, so a session idle for [`IDLE_BAR`] after frames were sent gets a
//! block-ack request starting at its next sequence number: the peer hands on what it holds and stops waiting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use frankini_radio::stick::{Ampdu, Queue, TxReport};

use crate::frames::{
    self, ADDBA_REQUEST, ADDBA_RESPONSE, AWDL_BSSID, CATEGORY_BLOCK_ACK, DELBA, IE_VHT_CAPABILITIES, MAX_TID,
    STATUS_REQUEST_DECLINED, STATUS_SUCCESS, TLV_HT_CAPABILITIES, TLV_IEEE80211_CONTAINER,
};

/// Our sessions' TID and window.
pub const TID: u8 = 0;
pub const WINDOW: u16 = 64;
/// An ADDBA request unanswered for this long is sent again; a refused one is tried again after `RETRY_REFUSED`.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);
const RETRY_REFUSED: Duration = Duration::from_secs(10);
/// A buffered frame waits this long for the holes before it (mac80211's `HT_RX_REORDER_BUF_TIMEOUT`).
pub const REORDER_TIMEOUT: Duration = Duration::from_millis(100);
/// A session that sent frames and then nothing for this long gets a block-ack request past them: longer than the
/// chip takes to send or give up on everything queued (64 frames at the slowest rates and 8 attempts).
pub const IDLE_BAR: Duration = Duration::from_millis(50);
/// The largest MPDU counted when the peer's largest A-MPDU limits the frames per A-MPDU (data of 1500 bytes and
/// the AWDL and 802.11 headers).
const MPDU_BYTES: u32 = 1600;

/// What a peer's AWDL frames say about A-MPDUs it receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmpduLimits {
    /// Minimum MPDU start spacing (HT A-MPDU parameters, 0-7).
    pub density: u8,
    /// Largest A-MPDU in bytes (VHT capabilities if announced, else HT).
    pub max_bytes: u32,
}

/// The A-MPDU limits announced in an AWDL action frame, with its sender; `None` for other frames and for one whose
/// TLVs run past it.
pub fn ampdu_limits(frame: &[u8]) -> Option<([u8; 6], AmpduLimits)> {
    if !frames::is_awdl_action(frame) {
        return None;
    }
    let sender = frames::sender(frame)?;
    let (mut ht, mut vht_exponent) = (None, None);
    let mut walk = frames::tlvs(frame);
    for tlv in walk.by_ref() {
        let value = tlv.value(frame);
        if tlv.kind == TLV_HT_CAPABILITIES && value.len() >= 5 {
            // Two bytes, HT capabilities (2), A-MPDU parameters: largest length exponent (1:0), density (4:2).
            ht = Some(value[4]);
        }
        if tlv.kind == TLV_IEEE80211_CONTAINER {
            for (id, body) in frames::elements(value) {
                if id == IE_VHT_CAPABILITIES && body.len() >= 4 {
                    let info = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    vht_exponent = Some((info >> 23) & 0x7);
                }
            }
        }
    }
    if walk.overrun().is_some() {
        return None;
    }
    let params = ht?;
    let exponent = vht_exponent.unwrap_or(u32::from(params & 0x3));
    Some((sender, AmpduLimits { density: (params >> 2) & 0x7, max_bytes: (1 << (13 + exponent)) - 1 }))
}

/// Our side of a session towards a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Send {
    Idle,
    Requested { token: u8, at: Instant },
    Active { ampdu: Ampdu },
    Refused { at: Instant },
}

#[derive(Debug, Clone)]
struct Peer {
    limits: Option<AmpduLimits>,
    send: Send,
    /// The next sequence number of our TID's QoS data to it.
    next_seq: u16,
    /// When the session last sent a frame, while no block-ack request has followed it.
    unsettled_since: Option<Instant>,
    /// The TIDs of its sessions towards us.
    receiving: Vec<u8>,
}

impl Peer {
    fn new() -> Peer {
        Peer { limits: None, send: Send::Idle, next_seq: 0, unsettled_since: None, receiving: Vec::new() }
    }
}

/// What the radio is to do for a frame heard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// A peer asks for a session towards us: set it up in the chip (`tid` from `ssn`, `window` frames), then send
    /// `accept`, or `decline` if the chip could not.
    Requested { peer: [u8; 6], tid: u8, ssn: u16, window: u16, accept: Vec<u8>, decline: Vec<u8> },
    /// The peer ended its session towards us for `tid`.
    Ended { peer: [u8; 6], tid: u8 },
    /// The peer accepted our session: frames to it now carry its MAC ID (add it to the chip).
    Accepted { peer: [u8; 6] },
    /// A request this side cannot take (a TID above 7): send `decline`.
    Declined { peer: [u8; 6], decline: Vec<u8> },
}

/// A peer that left the AWDL node's peers, with the sessions it had: its own towards us (their TIDs), and whether ours
/// towards it was up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    pub peer: [u8; 6],
    pub receiving: Vec<u8>,
    pub sending: bool,
}

impl Left {
    /// The DELBAs that end its sessions: one for each of its own (we are the recipient), one for ours. `seq` gives
    /// the sequence numbers.
    pub fn delbas(&self, us: [u8; 6], mut seq: impl FnMut() -> u16) -> Vec<Vec<u8>> {
        let theirs = self.receiving.iter().map(|tid| (*tid, false));
        let ours = self.sending.then_some((TID, true));
        theirs.chain(ours).map(|(tid, initiator)| delba(us, self.peer, seq(), tid, initiator, REASON_LEAVING)).collect()
    }
}

/// A data frame ready to go: the frame, its queue, and an ADDBA request to send before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub bytes: Vec<u8>,
    pub queue: Queue,
    pub request: Option<Vec<u8>>,
}

/// Every peer's sessions.
#[derive(Debug)]
pub struct BlockAck {
    us: [u8; 6],
    /// The AWDL node's valid peers: the only ones heard.
    valid: HashSet<[u8; 6]>,
    peers: HashMap<[u8; 6], Peer>,
    token: u8,
}

impl BlockAck {
    pub fn new(us: [u8; 6]) -> BlockAck {
        BlockAck { us, valid: HashSet::new(), peers: HashMap::new(), token: 0 }
    }

    /// The AWDL node's valid peers now. A peer no longer among them is forgotten with its sessions; it is given
    /// back with them, for the radio to end them in the chip and with the peer.
    pub fn peers(&mut self, valid: &[[u8; 6]]) -> Vec<Left> {
        self.valid = valid.iter().copied().collect();
        let gone: Vec<[u8; 6]> = self.peers.keys().filter(|p| !self.valid.contains(*p)).copied().collect();
        gone.into_iter()
            .filter_map(|peer| {
                let left = self.peers.remove(&peer)?;
                let sending = matches!(left.send, Send::Active { .. });
                Some(Left { peer, receiving: left.receiving, sending })
            })
            .collect()
    }

    /// A frame heard. `seq` gives the sequence numbers of frames this layer sends.
    pub fn heard(&mut self, frame: &[u8], mut seq: impl FnMut() -> u16) -> Option<Heard> {
        if let Some((sender, limits)) = ampdu_limits(frame) {
            if self.valid.contains(&sender) {
                self.peers.entry(sender).or_insert_with(Peer::new).limits = Some(limits);
            }
            return None;
        }
        if frame.first()? & 0xfc != 0xd0 || frame.get(4..10)? != self.us || frame.get(24) != Some(&CATEGORY_BLOCK_ACK) {
            return None;
        }
        let peer = frames::sender(frame)?;
        if !self.valid.contains(&peer) {
            return None;
        }
        let le16 = |at: usize| frame.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
        match *frame.get(25)? {
            ADDBA_REQUEST => {
                let (token, params, timeout, ssn) = (*frame.get(26)?, le16(27)?, le16(29)?, le16(31)? >> 4);
                let tid = ((params >> 2) & 0xf) as u8;
                let decline = addba_response(self.us, peer, seq(), token, STATUS_REQUEST_DECLINED, params, timeout);
                if tid > MAX_TID {
                    return Some(Heard::Declined { peer, decline });
                }
                let mut window = (params >> 6) & 0x3ff;
                if window == 0 || window > WINDOW {
                    window = WINDOW;
                }
                // Immediate block ack, the TID, no A-MSDU, the window.
                let accepted = 0x0002 | u16::from(tid) << 2 | window << 6;
                let accept = addba_response(self.us, peer, seq(), token, STATUS_SUCCESS, accepted, timeout);
                let p = self.peers.entry(peer).or_insert_with(Peer::new);
                if !p.receiving.contains(&tid) {
                    p.receiving.push(tid);
                }
                Some(Heard::Requested { peer, tid, ssn, window, accept, decline })
            }
            ADDBA_RESPONSE => {
                let (token, status, params) = (*frame.get(26)?, le16(27)?, le16(29)?);
                let p = self.peers.get_mut(&peer)?;
                let Send::Requested { token: asked, at } = p.send else { return None };
                if token != asked {
                    return None;
                }
                if status != STATUS_SUCCESS {
                    p.send = Send::Refused { at };
                    return None;
                }
                let window = match (params >> 6) & 0x3ff {
                    0 => WINDOW,
                    w => w.min(WINDOW),
                };
                let limits = p.limits.unwrap_or(AmpduLimits { density: 7, max_bytes: 8191 });
                let by_length = (limits.max_bytes / MPDU_BYTES).clamp(1, 64) as u16;
                let max_frames = window.min(by_length) as u8;
                p.send = Send::Active { ampdu: Ampdu { max_frames, density: limits.density } };
                Some(Heard::Accepted { peer })
            }
            DELBA => {
                let params = le16(26)?;
                let tid = ((params >> 12) & 0xf) as u8;
                let p = self.peers.get_mut(&peer)?;
                if params & (1 << 11) != 0 {
                    // The peer started that session: it was towards us.
                    p.receiving.retain(|t| *t != tid);
                    Some(Heard::Ended { peer, tid })
                } else {
                    p.send = Send::Idle;
                    None
                }
            }
            _ => None,
        }
    }

    /// A data frame the node sends: unchanged before a session (with an ADDBA request to send first when one is
    /// due), as QoS data of the session on its data queue once the peer accepted.
    pub fn outgoing(&mut self, frame: Vec<u8>, now: Instant, mut seq: impl FnMut() -> u16) -> Outgoing {
        let unchanged = |bytes: Vec<u8>| Outgoing { bytes, queue: Queue::Management, request: None };
        let data = frame.first().is_some_and(|fc| (fc >> 2) & 0x3 == 2);
        let Some(to) = frame.get(4..10).and_then(|a| <[u8; 6]>::try_from(a).ok()) else { return unchanged(frame) };
        if !data || to[0] & 1 != 0 || frame.len() < 24 {
            return unchanged(frame);
        }
        let Some(p) = self.peers.get_mut(&to) else { return unchanged(frame) };
        if p.limits.is_none() {
            return unchanged(frame);
        }
        let due = match p.send {
            Send::Idle => true,
            Send::Requested { at, .. } => now.duration_since(at) >= REQUEST_TIMEOUT,
            Send::Refused { at } => now.duration_since(at) >= RETRY_REFUSED,
            Send::Active { ampdu } => {
                let seq = p.next_seq;
                p.next_seq = (p.next_seq + 1) & 0xfff;
                p.unsettled_since = Some(now);
                // An A-MSDU stays a single MPDU: our request offered no A-MSDU inside A-MPDUs.
                let amsdu = frame[0] & 0xf0 == 0x80 && frame.get(24).is_some_and(|q| q & 0x80 != 0);
                let ampdu = (!amsdu).then_some(ampdu);
                return Outgoing {
                    bytes: as_qos_data(&frame, seq, TID),
                    queue: Queue::Data { tid: TID, ampdu },
                    request: None,
                };
            }
        };
        if !due {
            return unchanged(frame);
        }
        self.token = self.token.wrapping_add(1).max(1);
        p.send = Send::Requested { token: self.token, at: now };
        let request = addba_request(self.us, to, seq(), self.token, TID, WINDOW, p.next_seq);
        Outgoing { bytes: frame, queue: Queue::Management, request: Some(request) }
    }

    /// A session frame the radio could not queue: its sequence number is given back if it was the last one taken.
    pub fn give_back(&mut self, frame: &[u8]) {
        let (Some(to), Some(seq)) = (
            frame.get(4..10).and_then(|a| <[u8; 6]>::try_from(a).ok()),
            frame.get(22..24).map(|b| u16::from_le_bytes([b[0], b[1]]) >> 4),
        ) else {
            return;
        };
        if let Some(p) = self.peers.get_mut(&to) {
            if (seq + 1) & 0xfff == p.next_seq {
                p.next_seq = seq;
            }
        }
    }

    /// Block-ack requests for the sessions idle for [`IDLE_BAR`] since their last frame, each starting at the
    /// session's next sequence number.
    pub fn idle(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let us = self.us;
        let mut out = Vec::new();
        for (peer, p) in self.peers.iter_mut() {
            if let (Send::Active { .. }, Some(since)) = (p.send, p.unsettled_since) {
                if now.duration_since(since) >= IDLE_BAR {
                    out.push(block_ack_request(us, *peer, TID, p.next_seq));
                    p.unsettled_since = None;
                }
            }
        }
        out
    }

    /// A TX report: a session frame that failed calls for a block-ack request past it.
    pub fn report(&self, r: &TxReport) -> Option<Vec<u8>> {
        let (Some(to), Some(seq)) = (r.to, r.seq) else { return None };
        if r.result == 0 {
            return None;
        }
        let p = self.peers.get(&to)?;
        matches!(p.send, Send::Active { .. }).then(|| block_ack_request(self.us, to, TID, (seq + 1) & 0xfff))
    }

    /// Whether our session towards `peer` is up.
    pub fn sending(&self, peer: [u8; 6]) -> bool {
        self.peers.get(&peer).is_some_and(|p| matches!(p.send, Send::Active { .. }))
    }

    /// The TIDs of `peer`'s sessions towards us.
    pub fn receiving(&self, peer: [u8; 6]) -> Vec<u8> {
        self.peers.get(&peer).map(|p| p.receiving.clone()).unwrap_or_default()
    }
}

/// `a` minus `b` in the 12-bit sequence space.
fn seq_sub(a: u16, b: u16) -> u16 {
    a.wrapping_sub(b) & 0xfff
}

/// The receive reorder buffer of one session: frames handed on in sequence order from `head`, within a window of
/// `size` (at most 64); slot k holds sequence number head + k.
#[derive(Debug)]
pub struct Reorder<T> {
    head: u16,
    slots: VecDeque<Option<(T, Instant)>>,
}

impl<T> Reorder<T> {
    pub fn new(ssn: u16, size: u16) -> Reorder<T> {
        let size = size.clamp(1, WINDOW);
        Reorder { head: ssn & 0xfff, slots: (0..size).map(|_| None).collect() }
    }

    fn size(&self) -> u16 {
        self.slots.len() as u16
    }

    /// The head moves one on: its frame, if any, handed on.
    fn step(&mut self, out: &mut Vec<T>) {
        if let Some(Some((frame, _))) = self.slots.pop_front() {
            out.push(frame);
        }
        self.slots.push_back(None);
        self.head = (self.head + 1) & 0xfff;
    }

    /// Hands on the frames from the head while there is no hole.
    fn release_in_order(&mut self, out: &mut Vec<T>) {
        while self.slots.front().is_some_and(Option::is_some) {
            self.step(out);
        }
    }

    /// Moves the head to `to`, handing on in order what it passes (holes skipped).
    fn advance(&mut self, to: u16, out: &mut Vec<T>) {
        let steps = seq_sub(to, self.head);
        for _ in 0..steps.min(self.size()) {
            self.step(out);
        }
        self.head = to & 0xfff;
    }

    /// A frame of the session with sequence number `seq`: the frames now in order, this one among them or not.
    pub fn push(&mut self, seq: u16, frame: T, now: Instant) -> Vec<T> {
        let seq = seq & 0xfff;
        let mut out = Vec::new();
        if seq_sub(seq, self.head) >= 2048 {
            // Before the window: seen already, or given up on.
            return out;
        }
        if seq_sub(seq, self.head) >= self.size() {
            // Beyond the window: the window moves so that this frame is its last.
            self.advance(seq_sub(seq, self.size() - 1), &mut out);
        }
        let k = usize::from(seq_sub(seq, self.head));
        if self.slots[k].is_none() {
            self.slots[k] = Some((frame, now));
        }
        self.release_in_order(&mut out);
        out
    }

    /// The peer's block-ack request: everything before `ssn` handed on, holes given up.
    pub fn bar(&mut self, ssn: u16) -> Vec<T> {
        let mut out = Vec::new();
        let ahead = seq_sub(ssn, self.head);
        if ahead != 0 && ahead < 2048 {
            self.advance(ssn, &mut out);
            self.release_in_order(&mut out);
        }
        out
    }

    /// Frames that waited [`REORDER_TIMEOUT`] for the holes before them: handed on with everything before them.
    pub fn expire(&mut self, now: Instant) -> Vec<T> {
        let mut out = Vec::new();
        let latest_expired = self
            .slots
            .iter()
            .rposition(|s| s.as_ref().is_some_and(|(_, at)| now.duration_since(*at) >= REORDER_TIMEOUT));
        if let Some(k) = latest_expired {
            self.advance((self.head + k as u16 + 1) & 0xfff, &mut out);
            self.release_in_order(&mut out);
        }
        out
    }

    /// Everything held, in order (the session ends).
    pub fn flush(&mut self) -> Vec<T> {
        let mut out = Vec::new();
        for _ in 0..self.size() {
            self.step(&mut out);
        }
        out
    }
}

/// The reorder buffers of the sessions towards us, by peer and TID.
#[derive(Debug)]
pub struct Reordering<T> {
    us: [u8; 6],
    sessions: HashMap<([u8; 6], u8), Reorder<T>>,
}

/// What a received frame is to the reorder buffers.
#[derive(Debug, PartialEq, Eq)]
pub enum Through<T> {
    /// Not a session's: hand it on as it is.
    Pass(T),
    /// A session's data or block-ack request: these frames are now in order (maybe none).
    Released(Vec<T>),
}

impl<T> Reordering<T> {
    pub fn new(us: [u8; 6]) -> Reordering<T> {
        Reordering { us, sessions: HashMap::new() }
    }

    /// A session begins, in place of the one there was: what that one held, in order.
    pub fn start(&mut self, peer: [u8; 6], tid: u8, ssn: u16, window: u16) -> Vec<T> {
        let before = self.sessions.insert((peer, tid), Reorder::new(ssn, window));
        before.map(|mut r| r.flush()).unwrap_or_default()
    }

    /// The session ends: what it held, in order.
    pub fn stop(&mut self, peer: [u8; 6], tid: u8) -> Vec<T> {
        self.sessions.remove(&(peer, tid)).map(|mut r| r.flush()).unwrap_or_default()
    }

    /// A received frame `item` with bytes `frame`: QoS data to us of a session goes through its buffer, the
    /// peer's block-ack request moves it; anything else passes.
    pub fn received(&mut self, frame: &[u8], item: T, now: Instant) -> Through<T> {
        let addressed = frame.get(4..10) == Some(&self.us[..]);
        let peer = frame.get(10..16).and_then(|a| <[u8; 6]>::try_from(a).ok());
        let (Some(peer), true) = (peer, addressed) else { return Through::Pass(item) };
        match frame.first() {
            // QoS data: TID in the QoS control, sequence number in the sequence control.
            Some(0x88) if frame.len() >= 26 => {
                let tid = frame[24] & 0xf;
                let seq = u16::from_le_bytes([frame[22], frame[23]]) >> 4;
                match self.sessions.get_mut(&(peer, tid)) {
                    Some(r) => Through::Released(r.push(seq, item, now)),
                    None => Through::Pass(item),
                }
            }
            // Block-ack request: TID in the BAR control, starting sequence number after it.
            Some(0x84) if frame.len() >= 20 => {
                let tid = (frame[17] >> 4) & 0xf;
                let ssn = u16::from_le_bytes([frame[18], frame[19]]) >> 4;
                match self.sessions.get_mut(&(peer, tid)) {
                    Some(r) => {
                        let mut out = r.bar(ssn);
                        out.push(item);
                        Through::Released(out)
                    }
                    None => Through::Pass(item),
                }
            }
            _ => Through::Pass(item),
        }
    }

    /// Frames that waited too long for holes, from every session.
    pub fn expire(&mut self, now: Instant) -> Vec<T> {
        self.sessions.values_mut().flat_map(|r| r.expire(now)).collect()
    }
}

/// A data frame as QoS data of `tid` with sequence number `seq`: the QoS control field (normal ack, no A-MSDU)
/// after the 24-byte header. A frame that is QoS data already keeps its QoS control with `tid` set in it.
pub fn as_qos_data(frame: &[u8], seq: u16, tid: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(frame.len() + 2);
    out.extend_from_slice(&frame[..24]);
    out[0] = 0x88;
    out[22..24].copy_from_slice(&((seq & 0xfff) << 4).to_le_bytes());
    if frame[0] & 0xf0 == 0x80 {
        out.push((frame.get(24).copied().unwrap_or(0) & 0xf0) | (tid & 0xf));
        out.push(frame.get(25).copied().unwrap_or(0));
        out.extend_from_slice(frame.get(26..).unwrap_or(&[]));
    } else {
        out.extend_from_slice(&[tid & 0xf, 0]);
        out.extend_from_slice(&frame[24..]);
    }
    out
}

fn action_header(us: [u8; 6], peer: [u8; 6], seq: u16) -> Vec<u8> {
    let mut f = vec![0xd0, 0x00, 0x00, 0x00];
    f.extend_from_slice(&peer);
    f.extend_from_slice(&us);
    f.extend_from_slice(&AWDL_BSSID);
    f.extend_from_slice(&((seq & 0xfff) << 4).to_le_bytes());
    f
}

/// An ADDBA response with `status` and `params`.
pub fn addba_response(
    us: [u8; 6],
    peer: [u8; 6],
    seq: u16,
    token: u8,
    status: u16,
    params: u16,
    timeout: u16,
) -> Vec<u8> {
    let mut f = action_header(us, peer, seq);
    f.extend_from_slice(&[CATEGORY_BLOCK_ACK, ADDBA_RESPONSE, token]);
    f.extend_from_slice(&status.to_le_bytes());
    f.extend_from_slice(&params.to_le_bytes());
    f.extend_from_slice(&timeout.to_le_bytes());
    f
}

/// The reason a session ends when its peer leaves (802.11 reason 36, as mac80211 tears sessions down for a station
/// that goes).
const REASON_LEAVING: u16 = 36;

/// A DELBA ending the session of `tid`: `initiator` when we started it (ours towards the peer), with `reason`.
pub fn delba(us: [u8; 6], peer: [u8; 6], seq: u16, tid: u8, initiator: bool, reason: u16) -> Vec<u8> {
    let mut f = action_header(us, peer, seq);
    f.extend_from_slice(&[CATEGORY_BLOCK_ACK, DELBA]);
    f.extend_from_slice(&(u16::from(initiator) << 11 | u16::from(tid & 0xf) << 12).to_le_bytes());
    f.extend_from_slice(&reason.to_le_bytes());
    f
}

/// An ADDBA request for `tid`: immediate block ack, no A-MSDU, `window`, no timeout, starting at `ssn`.
pub fn addba_request(us: [u8; 6], peer: [u8; 6], seq: u16, token: u8, tid: u8, window: u16, ssn: u16) -> Vec<u8> {
    let mut f = action_header(us, peer, seq);
    f.extend_from_slice(&[CATEGORY_BLOCK_ACK, ADDBA_REQUEST, token]);
    f.extend_from_slice(&(0x0002 | u16::from(tid & 0xf) << 2 | (window & 0x3ff) << 6).to_le_bytes());
    f.extend_from_slice(&0u16.to_le_bytes());
    f.extend_from_slice(&((ssn & 0xfff) << 4).to_le_bytes());
    f
}

/// A block-ack request (control frame) moving `peer`'s window for `tid` to `ssn`.
pub fn block_ack_request(us: [u8; 6], peer: [u8; 6], tid: u8, ssn: u16) -> Vec<u8> {
    let mut f = vec![0x84, 0x00, 0x00, 0x00];
    f.extend_from_slice(&peer);
    f.extend_from_slice(&us);
    // BAR control: normal ack policy, basic block ack (compressed bitmap, bit 2), TID (15:12).
    f.extend_from_slice(&(1u16 << 2 | u16::from(tid & 0xf) << 12).to_le_bytes());
    f.extend_from_slice(&((ssn & 0xfff) << 4).to_le_bytes());
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    const US: [u8; 6] = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x78];
    const PEER: [u8; 6] = [0x42, 0x3a, 0x4b, 0x4a, 0xac, 0x3c];

    /// `us`, with `peer` among the node's valid peers.
    fn with_peer(us: [u8; 6], peer: [u8; 6]) -> BlockAck {
        let mut ba = BlockAck::new(us);
        ba.peers(&[peer]);
        ba
    }

    /// `peer`'s ADDBA request to `US` for `tid`.
    fn addba_from(peer: [u8; 6], tid: u8) -> Vec<u8> {
        let mut request = action_header(peer, US, 9);
        request[4..10].copy_from_slice(&US);
        request[10..16].copy_from_slice(&peer);
        let params = 0x0002 | u16::from(tid) << 2 | 64 << 6;
        request.extend_from_slice(&[3, 0, 7]);
        request.extend_from_slice(&params.to_le_bytes());
        request.extend_from_slice(&[0, 0, 0x30, 0x12]);
        request
    }

    #[test]
    fn only_the_nodes_valid_peers_are_heard_and_one_that_leaves_is_given_back() {
        let stranger = [0x02, 1, 2, 3, 4, 5];
        let mut ba = with_peer(US, PEER);
        // A stranger's request and capabilities leave nothing behind and get no answer.
        assert_eq!(ba.heard(&addba_from(stranger, 0), || 0), None);
        let mut their_psf = psf(true);
        their_psf[10..16].copy_from_slice(&stranger);
        ba.heard(&their_psf, || 0);
        assert!(ba.receiving(stranger).is_empty() && ba.peers.is_empty());
        // The valid peer's request is taken; a TID above 7 is declined.
        assert!(matches!(ba.heard(&addba_from(PEER, 5), || 0), Some(Heard::Requested { tid: 5, .. })));
        let Some(Heard::Declined { peer, decline }) = ba.heard(&addba_from(PEER, 9), || 0) else {
            panic!("a TID above 7 is declined")
        };
        assert_eq!((peer, &decline[24..29]), (PEER, &[3, 1, 7, 37, 0][..]));
        assert_eq!(ba.receiving(PEER), vec![5]);
        // The peer leaves the node's table: given back with its sessions, and no longer heard.
        let left = ba.peers(&[]);
        assert_eq!(left, vec![Left { peer: PEER, receiving: vec![5], sending: false }]);
        // One DELBA for its session, as the recipient, TID 5, reason 36; the peer's own parser reads it so.
        let delbas = left[0].delbas(US, || 1);
        assert_eq!(delbas.len(), 1);
        assert_eq!(&delbas[0][4..10], &PEER);
        assert_eq!(&delbas[0][24..30], &[3, 2, 0x00, 0x50, 36, 0]);
        let mut them = with_peer(PEER, US);
        let mut heard = delbas[0].clone();
        heard[4..10].copy_from_slice(&PEER);
        heard[10..16].copy_from_slice(&US);
        assert_eq!(them.heard(&heard, || 0), None, "a recipient's DELBA ends the initiator's own session");
        // Ours towards a peer, when it was up, ends as the initiator's.
        let ours = Left { peer: PEER, receiving: Vec::new(), sending: true }.delbas(US, || 2);
        assert_eq!(&ours[0][26..28], &[0x00, 0x08]);
        assert_eq!(ba.heard(&addba_from(PEER, 0), || 0), None);
        assert!(ba.peers.is_empty());
    }

    /// A PSF from the peer with its HT capabilities TLV (A-MPDU parameters 0x1b: density 6, exponent 3) and,
    /// with `vht`, the iPhone's VHT capabilities (largest A-MPDU exponent 7).
    fn psf(vht: bool) -> Vec<u8> {
        let mut f = vec![0xd0, 0, 0, 0];
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&PEER);
        f.extend_from_slice(&AWDL_BSSID);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&[127, 0x00, 0x17, 0xf2, 8, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        f.extend_from_slice(&[7, 8, 0, 0, 0, 0xce, 0x11, 0x1b, 0xff, 0, 0]);
        if vht {
            let ie = [0xbf, 0x0c, 0x32, 0x00, 0x80, 0x03, 0xfa, 0xff, 0x00, 0x00, 0xfa, 0xff, 0x00, 0x00];
            f.extend_from_slice(&[17, ie.len() as u8, 0]);
            f.extend_from_slice(&ie);
        }
        f
    }

    fn data(seq: u16) -> Vec<u8> {
        let mut f = vec![0x08, 0, 0, 0];
        f.extend_from_slice(&PEER);
        f.extend_from_slice(&US);
        f.extend_from_slice(&AWDL_BSSID);
        f.extend_from_slice(&(seq << 4).to_le_bytes());
        f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2]);
        f
    }

    fn report(result: u8, seq: u16) -> TxReport {
        TxReport {
            sn: 1,
            result,
            attempts: 8,
            submitted: None,
            reported: Instant::now(),
            to: Some(PEER),
            rate: None,
            seq: Some(seq),
        }
    }

    #[test]
    fn limits_come_from_ht_and_vht_capabilities() {
        assert_eq!(ampdu_limits(&psf(false)), Some((PEER, AmpduLimits { density: 6, max_bytes: 65535 })));
        // VHT capabilities 0x03800032: exponent 7, 1 MB.
        assert_eq!(ampdu_limits(&psf(true)), Some((PEER, AmpduLimits { density: 6, max_bytes: (1 << 20) - 1 })));
        assert_eq!(ampdu_limits(&data(1)), None);
    }

    #[test]
    fn a_peer_request_is_accepted_after_the_chip() {
        let mut ba = with_peer(US, PEER);
        let mut request = action_header(PEER, US, 9);
        request[4..10].copy_from_slice(&US);
        request[10..16].copy_from_slice(&PEER);
        // Token 7, immediate, TID 0, window 64; timeout 0; SSN 0x123.
        request.extend_from_slice(&[3, 0, 7, 0x02, 0x10, 0, 0, 0x30, 0x12]);
        let mut n = 0;
        let Some(Heard::Requested { peer, tid, ssn, window, accept, decline }) = ba.heard(&request, || {
            n += 1;
            n
        }) else {
            panic!("not a request")
        };
        assert_eq!((peer, tid, ssn, window), (PEER, 0, 0x123, 64));
        assert_eq!(&accept[4..10], &PEER);
        assert_eq!(&accept[24..33], &[3, 1, 7, 0, 0, 0x02, 0x10, 0, 0]);
        assert_eq!(&decline[24..29], &[3, 1, 7, 37, 0]);
        assert_eq!(ba.receiving(PEER), vec![0]);
        // The peer's DELBA (initiator) ends it.
        let mut delba = action_header(PEER, US, 10);
        delba[4..10].copy_from_slice(&US);
        delba[10..16].copy_from_slice(&PEER);
        delba.extend_from_slice(&[3, 2, 0x00, 0x08, 0x01, 0x00]);
        assert_eq!(ba.heard(&delba, || 0), Some(Heard::Ended { peer: PEER, tid: 0 }));
        assert!(ba.receiving(PEER).is_empty());
    }

    #[test]
    fn our_session_starts_with_data_and_aggregates_once_accepted() {
        let mut ba = with_peer(US, PEER);
        let t0 = Instant::now();
        // A peer never heard announcing HT: nothing changes.
        let out = ba.outgoing(data(5), t0, || 1);
        assert_eq!((out.queue, out.request.is_none()), (Queue::Management, true));
        ba.heard(&psf(true), || 0);
        let out = ba.outgoing(data(6), t0, || 2);
        assert_eq!(out.bytes, data(6));
        let request = out.request.expect("an ADDBA request");
        assert_eq!(&request[24..33], &[3, 0, 1, 0x02, 0x10, 0, 0, 0, 0]);
        // Not again within a second.
        assert!(ba.outgoing(data(7), t0 + Duration::from_millis(500), || 3).request.is_none());
        // The peer accepts with a window of 32.
        let mut response = action_header(PEER, US, 11);
        response[4..10].copy_from_slice(&US);
        response[10..16].copy_from_slice(&PEER);
        response.extend_from_slice(&[3, 1, 1, 0, 0, 0x02, 0x08, 0, 0]);
        assert_eq!(ba.heard(&response, || 0), Some(Heard::Accepted { peer: PEER }));
        assert!(ba.sending(PEER));
        let out = ba.outgoing(data(8), t0, || 4);
        assert_eq!(out.queue, Queue::Data { tid: 0, ampdu: Some(Ampdu { max_frames: 32, density: 6 }) });
        assert_eq!(out.bytes[0], 0x88);
        assert_eq!(u16::from_le_bytes([out.bytes[22], out.bytes[23]]) >> 4, 0);
        assert_eq!(&out.bytes[24..26], &[0, 0]);
        assert_eq!(&out.bytes[26..], &data(8)[24..]);
        let second = ba.outgoing(data(9), t0, || 5).bytes;
        assert_eq!(u16::from_le_bytes([second[22], second[23]]) >> 4, 1);
        // A frame the radio could not queue gives its number back.
        ba.give_back(&second);
        assert_eq!(u16::from_le_bytes([ba.outgoing(data(9), t0, || 5).bytes[22], 0]) >> 4, 1);
        // A failed frame of the session calls for a block-ack request past it; a success does not.
        let bar = ba.report(&report(1, 0x41)).expect("a BAR");
        assert_eq!(&bar[..2], &[0x84, 0]);
        assert_eq!(&bar[16..20], &[0x04, 0x00, 0x20, 0x04]);
        assert!(ba.report(&report(0, 0x41)).is_none());
    }

    /// The peer's side, played by a second `BlockAck`: its request and our answer, then ours and its answer.
    #[test]
    fn two_nodes_agree_both_ways() {
        let mut us = with_peer(US, PEER);
        let mut them = with_peer(PEER, US);
        let t0 = Instant::now();
        // Each hears the other's PSF (HT and VHT capabilities).
        us.heard(&psf(true), || 0);
        let mut their_view = psf(true);
        their_view[10..16].copy_from_slice(&US);
        them.heard(&their_view, || 0);
        // Their data to us starts their session: their request reaches us, we accept.
        let mut to_us = data(1);
        to_us[4..10].copy_from_slice(&US);
        to_us[10..16].copy_from_slice(&PEER);
        let request = them.outgoing(to_us.clone(), t0, || 20).request.expect("their request");
        let Some(Heard::Requested { accept, tid, ssn, .. }) = us.heard(&request, || 30) else {
            panic!("not a request")
        };
        assert_eq!((tid, ssn), (0, 0));
        assert_eq!(them.heard(&accept, || 0), Some(Heard::Accepted { peer: US }));
        assert!(them.sending(US));
        let theirs = them.outgoing(to_us, t0, || 21);
        assert_eq!(theirs.queue, Queue::Data { tid: 0, ampdu: Some(Ampdu { max_frames: 64, density: 6 }) });
        // Ours the same way.
        let request = us.outgoing(data(2), t0, || 31).request.expect("our request");
        let Some(Heard::Requested { accept, .. }) = them.heard(&request, || 22) else { panic!("not a request") };
        assert_eq!(us.heard(&accept, || 0), Some(Heard::Accepted { peer: PEER }));
        assert!(us.sending(PEER) && us.receiving(PEER) == vec![0] && them.receiving(US) == vec![0]);
    }

    #[test]
    fn frames_out_of_order_come_out_in_order_and_duplicates_once() {
        let t = Instant::now();
        let mut r = Reorder::new(10, 8);
        assert_eq!(r.push(10, 10, t), vec![10]);
        // 12 and 13 wait for 11.
        assert!(r.push(12, 12, t).is_empty());
        assert!(r.push(13, 13, t).is_empty());
        // 13 again: dropped.
        assert!(r.push(13, 113, t).is_empty());
        assert_eq!(r.push(11, 11, t), vec![11, 12, 13]);
        // 11 again, now before the window: dropped.
        assert!(r.push(11, 111, t).is_empty());
        assert_eq!(r.push(14, 14, t), vec![14]);
    }

    #[test]
    fn a_lost_frame_is_skipped_by_the_window_the_timeout_or_a_bar() {
        let t = Instant::now();
        // The window: 0 lost; 1-7 wait; 8 is beyond the window (size 8) and moves it on past 0.
        let mut r = Reorder::new(0, 8);
        for seq in 1..8 {
            assert!(r.push(seq, seq, t).is_empty());
        }
        assert_eq!(r.push(8, 8, t), (1..=8).collect::<Vec<_>>());
        // A frame far beyond: everything held is handed on, the window ends at it (33-40), it waits for 33-39.
        assert!(r.push(10, 10, t).is_empty());
        assert_eq!(r.push(40, 40, t), vec![10]);
        assert_eq!(r.push(33, 33, t), vec![33]);
        assert!(r.push(32, 32, t).is_empty());
        assert_eq!(r.flush(), vec![40]);
        // The timeout: 0 lost again; 1 and 2 waited 100 ms; 3 has just come.
        let mut r = Reorder::new(0, 64);
        r.push(1, 1, t);
        r.push(2, 2, t);
        r.push(5, 5, t + Duration::from_millis(90));
        assert!(r.expire(t + Duration::from_millis(99)).is_empty());
        assert_eq!(r.expire(t + Duration::from_millis(100)), vec![1, 2]);
        // 3 and 4 still missing: 5 waits its own 100 ms.
        assert!(r.expire(t + Duration::from_millis(150)).is_empty());
        assert_eq!(r.expire(t + Duration::from_millis(190)), vec![5]);
        assert_eq!(r.push(6, 6, t), vec![6]);
        // The peer's block-ack request: 7 given up, 8 and 9 handed on.
        r.push(8, 8, t);
        r.push(9, 9, t);
        assert_eq!(r.bar(8), vec![8, 9]);
        // A request for the past changes nothing.
        assert!(r.bar(2).is_empty());
        assert_eq!(r.push(10, 10, t), vec![10]);
    }

    #[test]
    fn sequence_numbers_wrap() {
        let t = Instant::now();
        let mut r = Reorder::new(4094, 40);
        assert!(r.push(0, 0, t).is_empty());
        assert!(r.push(4095, 4095, t).is_empty());
        assert_eq!(r.push(4094, 4094, t), vec![4094, 4095, 0]);
        assert!(r.push(4094, 1, t).is_empty());
        assert_eq!(r.flush(), Vec::<u16>::new());
        let mut r = Reorder::new(4090, 64);
        r.push(3, 3, t);
        r.push(4093, 4093, t);
        assert_eq!(r.flush(), vec![4093, 3]);
    }

    #[test]
    fn the_session_frames_go_through_their_buffer_and_others_pass() {
        let t = Instant::now();
        let mut rx: Reordering<u16> = Reordering::new(US);
        assert!(rx.start(PEER, 0, 100, 64).is_empty());
        let qos = |seq: u16, tid: u8| {
            let mut f = vec![0x88, 0, 0, 0];
            f.extend_from_slice(&US);
            f.extend_from_slice(&PEER);
            f.extend_from_slice(&AWDL_BSSID);
            f.extend_from_slice(&(seq << 4).to_le_bytes());
            f.extend_from_slice(&[tid, 0]);
            f
        };
        assert_eq!(rx.received(&qos(101, 0), 101, t), Through::Released(vec![]));
        assert_eq!(rx.received(&qos(100, 0), 100, t), Through::Released(vec![100, 101]));
        // Another TID, plain data, action frames: as they are.
        assert_eq!(rx.received(&qos(5, 6), 5, t), Through::Pass(5));
        assert_eq!(rx.received(&data(7), 7, t), Through::Pass(7));
        assert_eq!(rx.received(&psf(true), 8, t), Through::Pass(8));
        // The peer's BAR for TID 0 from 104: 103 given up, 102 never came.
        rx.received(&qos(103, 0), 103, t);
        let mut bar = block_ack_request(PEER, US, 0, 104);
        bar[4..10].copy_from_slice(&US);
        bar[10..16].copy_from_slice(&PEER);
        assert_eq!(rx.received(&bar, 999, t), Through::Released(vec![103, 999]));
        rx.received(&qos(106, 0), 106, t);
        assert_eq!(rx.expire(t + REORDER_TIMEOUT), vec![106]);
        // The peer asks for the session again while frames wait: they are handed on, and it starts where it says.
        rx.received(&qos(109, 0), 109, t);
        rx.received(&qos(108, 0), 108, t);
        assert_eq!(rx.start(PEER, 0, 109, 64), vec![108, 109]);
        rx.received(&qos(110, 0), 110, t);
        assert_eq!(rx.stop(PEER, 0), vec![110]);
        assert_eq!(rx.received(&qos(111, 0), 111, t), Through::Pass(111));
    }

    #[test]
    fn an_idle_session_gets_a_block_ack_request_past_its_frames() {
        let mut ba = with_peer(US, PEER);
        let t0 = Instant::now();
        ba.heard(&psf(true), || 0);
        ba.outgoing(data(1), t0, || 1);
        let mut response = action_header(PEER, US, 11);
        response[4..10].copy_from_slice(&US);
        response[10..16].copy_from_slice(&PEER);
        response.extend_from_slice(&[3, 1, 1, 0, 0, 0x02, 0x10, 0, 0]);
        ba.heard(&response, || 0);
        assert!(ba.idle(t0 + Duration::from_secs(1)).is_empty());
        // Three frames (0, 1, 2), the last at t0 + 10 ms.
        for (i, ms) in [0u64, 5, 10].into_iter().enumerate() {
            let out = ba.outgoing(data(i as u16), t0 + Duration::from_millis(ms), || 2);
            assert!(matches!(out.queue, Queue::Data { .. }));
        }
        assert!(ba.idle(t0 + Duration::from_millis(59)).is_empty());
        let bars = ba.idle(t0 + Duration::from_millis(60));
        assert_eq!(bars.len(), 1);
        // From 3, the next sequence number: the peer stops waiting for anything before it.
        assert_eq!(&bars[0][16..20], &[0x04, 0x00, 0x30, 0x00]);
        assert!(ba.idle(t0 + Duration::from_millis(200)).is_empty());
    }

    #[test]
    fn a_refused_request_is_tried_again_later() {
        let mut ba = with_peer(US, PEER);
        let t0 = Instant::now();
        ba.heard(&psf(false), || 0);
        assert!(ba.outgoing(data(1), t0, || 1).request.is_some());
        let mut response = action_header(PEER, US, 11);
        response[4..10].copy_from_slice(&US);
        response[10..16].copy_from_slice(&PEER);
        response.extend_from_slice(&[3, 1, 1, 37, 0, 0x02, 0x10, 0, 0]);
        assert_eq!(ba.heard(&response, || 0), None);
        assert!(!ba.sending(PEER));
        assert!(ba.outgoing(data(2), t0 + Duration::from_secs(5), || 2).request.is_none());
        assert!(ba.outgoing(data(3), t0 + Duration::from_secs(11), || 3).request.is_some());
        // HT only (exponent 3, 64 KB): at most 40 frames of 1600 bytes per A-MPDU.
        let mut accept = response.clone();
        accept[26] = 2;
        accept[27] = 0;
        assert_eq!(ba.heard(&accept, || 0), Some(Heard::Accepted { peer: PEER }));
        let out = ba.outgoing(data(4), t0, || 4);
        assert_eq!(out.queue, Queue::Data { tid: 0, ampdu: Some(Ampdu { max_frames: 40, density: 6 }) });
    }
}
