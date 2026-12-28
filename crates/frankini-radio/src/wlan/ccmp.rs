// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! CCMP-128 in software (IEEE 802.11-2020, 12.5.3): AES-CCM with an 8-byte MIC and a 13-byte nonce over an MPDU's
//! body, the MAC header authenticated as additional data (AAD).
//!
//! A protected MPDU is `[MAC header][CCMP header 8][encrypted body][MIC 8]`. The CCMP header carries the 48-bit
//! packet number (PN) and the key id: `PN0 PN1 0 (ExtIV | key id << 6) PN2 PN3 PN4 PN5`.
//!
//! [`Key`] keeps the PN of what it sends (one more for each MPDU, never reused) and, for what it receives, the last
//! PN accepted per TID (and one more counter for frames without QoS): an MPDU whose PN is not greater is a replay
//! and is dropped. The counter moves only after the MIC was checked.

use aes::Aes128;
use ccm::aead::AeadInOut;
use ccm::consts::{U13, U8};
use ccm::{Ccm, KeyInit};
use zeroize::Zeroizing;

use super::keys::TK_LEN;
use super::Mac;

type Aes128Ccm8 = Ccm<Aes128, U8, U13>;

/// The CCMP header's and the MIC's lengths.
pub const HEADER_LEN: usize = 8;
pub const MIC_LEN: usize = 8;
/// The largest PN; a key whose PN would pass it must be replaced.
pub const PN_MAX: u64 = (1 << 48) - 1;

const EXT_IV: u8 = 0x20;

/// Why an MPDU was not protected or opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcmpError {
    /// Shorter than its MAC header (and, to open, its CCMP header and MIC).
    Short,
    /// A control frame, or a frame with the Protected bit already set (to protect) or clear (to open).
    NotProtectable,
    /// The CCMP header's ExtIV bit is clear.
    NoExtIv,
    /// Another key id than this key's.
    WrongKey,
    /// The PN is not greater than the last one accepted for the frame's TID.
    Replay,
    /// The MIC does not match: the frame was altered or protected with another key.
    Mic,
    /// The key's PN would pass 2^48 - 1.
    PnExhausted,
}

impl std::fmt::Display for CcmpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CcmpError::Short => "too short for CCMP",
            CcmpError::NotProtectable => "not a frame CCMP protects in that state",
            CcmpError::NoExtIv => "a CCMP header without ExtIV",
            CcmpError::WrongKey => "another key id",
            CcmpError::Replay => "a packet number already seen",
            CcmpError::Mic => "the MIC does not match",
            CcmpError::PnExhausted => "the key's packet numbers are used up",
        })
    }
}

impl std::error::Error for CcmpError {}

/// The parts of a MAC header that CCMP needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacHeader {
    /// Its length, HT Control included.
    pub len: usize,
    /// The frame's type: 0 management, 1 control, 2 data, 3 extension.
    pub kind: u8,
    /// The QoS Control field, for a QoS data frame.
    pub qos: Option<u16>,
    /// Whether Address 4 is present (ToDS and FromDS both set).
    pub four_addresses: bool,
}

impl MacHeader {
    /// Reads the header at the start of `frame` (from its Frame Control on, without FCS).
    pub fn parse(frame: &[u8]) -> Option<MacHeader> {
        let fc0 = *frame.first()?;
        let fc1 = *frame.get(1)?;
        let kind = (fc0 >> 2) & 3;
        if kind == 1 || kind == 3 {
            return None;
        }
        let four_addresses = kind == 2 && fc1 & 0x03 == 0x03;
        let mut len = 24 + if four_addresses { 6 } else { 0 };
        let mut qos = None;
        if kind == 2 && fc0 & 0x80 != 0 {
            let field = frame.get(len..len + 2)?;
            qos = Some(u16::from_le_bytes([field[0], field[1]]));
            len += 2;
        }
        // HT Control is present when Order is set on a QoS data frame or a management frame.
        if fc1 & 0x80 != 0 && (qos.is_some() || kind == 0) {
            len += 4;
        }
        (frame.len() >= len).then_some(MacHeader { len, kind, qos, four_addresses })
    }

    /// The TID of a QoS data frame.
    pub fn tid(&self) -> Option<u8> {
        self.qos.map(|q| (q & 0x0f) as u8)
    }
}

/// The additional data (12.5.3.3.3) and the nonce (12.5.3.3.4) of an MPDU whose header is `frame[..header.len]`.
fn aad_and_nonce(frame: &[u8], header: &MacHeader, pn: u64) -> (Vec<u8>, [u8; 13]) {
    let mut aad = Vec::with_capacity(30);
    let mut fc0 = frame[0];
    let mut fc1 = frame[1];
    if header.kind == 2 {
        // Subtype bits 4-6 of a data frame are masked; bit 7 (QoS) stays.
        fc0 &= 0x8f;
    }
    // Retry, Power Management and More Data masked, Protected set; Order masked on a QoS data frame.
    fc1 &= !(0x08 | 0x10 | 0x20);
    fc1 |= 0x40;
    if header.qos.is_some() {
        fc1 &= !0x80;
    }
    aad.extend_from_slice(&[fc0, fc1]);
    aad.extend_from_slice(&frame[4..22]);
    // Sequence Control: the fragment number only.
    aad.extend_from_slice(&[frame[22] & 0x0f, 0]);
    if header.four_addresses {
        aad.extend_from_slice(&frame[24..30]);
    }
    if let Some(qos) = header.qos {
        // The TID only (the A-MSDU Present bit is masked: no SPP A-MSDU).
        aad.extend_from_slice(&[(qos & 0x0f) as u8, 0]);
    }
    let mut nonce = [0u8; 13];
    nonce[0] = header.tid().unwrap_or(0) | if header.kind == 0 { 0x10 } else { 0 };
    nonce[1..7].copy_from_slice(&frame[10..16]);
    nonce[7..].copy_from_slice(&pn.to_be_bytes()[2..]);
    (aad, nonce)
}

/// Protects the plaintext MPDU `frame` (MAC header and body, the Protected bit clear) with `tk`, key id `key_id`
/// and packet number `pn`.
pub fn protect(tk: &[u8; TK_LEN], key_id: u8, pn: u64, frame: &[u8]) -> Result<Vec<u8>, CcmpError> {
    let header = MacHeader::parse(frame).ok_or(CcmpError::NotProtectable)?;
    if frame[1] & 0x40 != 0 {
        return Err(CcmpError::NotProtectable);
    }
    if pn > PN_MAX {
        return Err(CcmpError::PnExhausted);
    }
    let (aad, nonce) = aad_and_nonce(frame, &header, pn);
    let p = pn.to_le_bytes();
    let mut out = Vec::with_capacity(frame.len() + HEADER_LEN + MIC_LEN);
    out.extend_from_slice(&frame[..header.len]);
    out[1] |= 0x40;
    out.extend_from_slice(&[p[0], p[1], 0, EXT_IV | (key_id & 3) << 6, p[2], p[3], p[4], p[5]]);
    let body_start = out.len();
    out.extend_from_slice(&frame[header.len..]);
    let cipher = Aes128Ccm8::new(tk.into());
    let tag = cipher
        .encrypt_inout_detached(&nonce.into(), &aad, (&mut out[body_start..]).into())
        .map_err(|_| CcmpError::Short)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// What [`open`] found in a protected MPDU.
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    /// The MPDU in plaintext: its MAC header (Protected bit clear) and body.
    pub frame: Vec<u8>,
    pub pn: u64,
    pub key_id: u8,
    /// The frame's TID, or `None` without QoS.
    pub tid: Option<u8>,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("len", &self.frame.len())
            .field("pn", &self.pn)
            .field("key_id", &self.key_id)
            .finish()
    }
}

/// The key id and the PN of a protected MPDU, read without checking anything else.
pub fn peek(frame: &[u8]) -> Result<(u8, u64), CcmpError> {
    let header = MacHeader::parse(frame).ok_or(CcmpError::Short)?;
    let ccmp = frame.get(header.len..header.len + HEADER_LEN).ok_or(CcmpError::Short)?;
    if ccmp[3] & EXT_IV == 0 {
        return Err(CcmpError::NoExtIv);
    }
    let pn = u64::from_le_bytes([ccmp[0], ccmp[1], ccmp[4], ccmp[5], ccmp[6], ccmp[7], 0, 0]);
    Ok((ccmp[3] >> 6, pn))
}

/// Opens the protected MPDU `frame` with `tk`: checks its MIC and returns the plaintext. No replay check: see
/// [`Key::open`].
pub fn open(tk: &[u8; TK_LEN], frame: &[u8]) -> Result<Opened, CcmpError> {
    let header = MacHeader::parse(frame).ok_or(CcmpError::Short)?;
    if frame[1] & 0x40 == 0 {
        return Err(CcmpError::NotProtectable);
    }
    if frame.len() < header.len + HEADER_LEN + MIC_LEN {
        return Err(CcmpError::Short);
    }
    let (key_id, pn) = peek(frame)?;
    let (aad, nonce) = aad_and_nonce(frame, &header, pn);
    let body_end = frame.len() - MIC_LEN;
    let mut plain = Vec::with_capacity(body_end - HEADER_LEN);
    plain.extend_from_slice(&frame[..header.len]);
    plain[1] &= !0x40;
    let body_start = plain.len();
    plain.extend_from_slice(&frame[header.len + HEADER_LEN..body_end]);
    let tag: [u8; MIC_LEN] = frame[body_end..].try_into().expect("8 bytes");
    let cipher = Aes128Ccm8::new(tk.into());
    cipher
        .decrypt_inout_detached(&nonce.into(), &aad, (&mut plain[body_start..]).into(), &tag.into())
        .map_err(|_| CcmpError::Mic)?;
    Ok(Opened { frame: plain, pn, key_id, tid: header.tid() })
}

/// The replay counters: one per TID, one for data frames without QoS, and one for robust management frames
/// (12.5.3.4.4: management frames have their own).
const REPLAY_SLOTS: usize = 18;
const SLOT_NO_QOS: usize = 16;
const SLOT_MANAGEMENT: usize = 17;

/// An installed CCMP key: its TK, its key id, the next PN to send and the last PN accepted per TID.
pub struct Key {
    tk: Zeroizing<[u8; TK_LEN]>,
    id: u8,
    next_pn: u64,
    last_rx: [u64; REPLAY_SLOTS],
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key").field("id", &self.id).field("next_pn", &self.next_pn).finish_non_exhaustive()
    }
}

impl Key {
    /// A key that sends from PN 1 and accepts, on every TID, any PN greater than `rsc`: a GTK's RSC from the
    /// handshake (the last PN its sender used), 0 for a new PTK. PN 0 is never accepted.
    pub fn new(tk: &[u8; TK_LEN], id: u8, rsc: u64) -> Key {
        Key { tk: Zeroizing::new(*tk), id: id & 3, next_pn: 1, last_rx: [rsc; REPLAY_SLOTS] }
    }

    /// The last PN this key sent with (0 before the first): what an authenticator gives as the GTK's RSC.
    pub fn last_pn(&self) -> u64 {
        self.next_pn - 1
    }

    pub fn id(&self) -> u8 {
        self.id
    }

    /// Whether this key's TK is `tk`.
    pub fn is(&self, tk: &[u8]) -> bool {
        self.tk.as_slice() == tk
    }

    /// The next PN this key sends with.
    pub fn next_pn(&self) -> u64 {
        self.next_pn
    }

    /// Protects `frame` with the next PN.
    pub fn protect(&mut self, frame: &[u8]) -> Result<Vec<u8>, CcmpError> {
        if self.next_pn > PN_MAX {
            return Err(CcmpError::PnExhausted);
        }
        let out = protect(&self.tk, self.id, self.next_pn, frame)?;
        self.next_pn += 1;
        Ok(out)
    }

    /// Opens `frame`, refusing another key id and a PN not greater than the last one accepted for its TID.
    pub fn open(&mut self, frame: &[u8]) -> Result<Opened, CcmpError> {
        let (key_id, pn) = peek(frame)?;
        if key_id != self.id {
            return Err(CcmpError::WrongKey);
        }
        let header = MacHeader::parse(frame).ok_or(CcmpError::Short)?;
        let slot = if header.kind == 0 { SLOT_MANAGEMENT } else { header.tid().map_or(SLOT_NO_QOS, usize::from) };
        if pn <= self.last_rx[slot] {
            return Err(CcmpError::Replay);
        }
        let opened = open(&self.tk, frame)?;
        self.last_rx[slot] = pn;
        Ok(opened)
    }
}

/// The transmitter address (Address 2) of a frame with a MAC header.
pub fn transmitter(frame: &[u8]) -> Option<Mac> {
    frame.get(10..16)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wlan::keys::hex;

    /// IEEE 802.11 Annex J.6.4 (CCMP test MPDU 1, as FreeBSD's net80211 regression test carries it).
    const TK: &str = "c97c1f67ce371185514a8a19f2bdd52f";
    const PN: u64 = 0xB503_9776_E70C;
    const PLAIN: &str = "08 48 c3 2c 0f d2 e1 28 a5 7c 50 30 f1 84 44 08 ab ae a5 b8 fc ba 80 33
                         f8 ba 1a 55 d0 2f 85 ae 96 7b b6 2f b6 cd a8 eb 7e 78 a0 50";
    const PROTECTED: &str = "08 48 c3 2c 0f d2 e1 28 a5 7c 50 30 f1 84 44 08 ab ae a5 b8 fc ba 80 33
                             0c e7 00 20 76 97 03 b5
                             f3 d0 a2 fe 9a 3d bf 23 42 a6 43 e4 32 46 e8 0c 3c 04 d0 19
                             78 45 ce 0b 16 f9 76 23";

    fn tk() -> [u8; 16] {
        hex(TK).try_into().unwrap()
    }

    #[test]
    fn protecting_matches_annex_j6() {
        // The test vector's frame has the Protected bit set already (0x48); the plaintext we protect has it clear.
        let mut plain = hex(PLAIN);
        plain[1] &= !0x40;
        assert_eq!(protect(&tk(), 0, PN, &plain).unwrap(), hex(PROTECTED));
    }

    #[test]
    fn opening_matches_annex_j6() {
        let opened = open(&tk(), &hex(PROTECTED)).unwrap();
        let mut plain = hex(PLAIN);
        plain[1] &= !0x40;
        assert_eq!(opened.frame, plain);
        assert_eq!((opened.pn, opened.key_id, opened.tid), (PN, 0, None));
    }

    #[test]
    fn any_change_breaks_the_mic() {
        let good = hex(PROTECTED);
        for i in 0..good.len() {
            // What the MIC does not cover may change: the duration, the sequence number (the AAD keeps the fragment
            // number only), and the CCMP header's reserved and key id bytes (the key id is checked by `Key::open`).
            if matches!(i, 2 | 3 | 23 | 26 | 27) {
                continue;
            }
            let mut bad = good.clone();
            bad[i] ^= if i == 1 { 0x02 } else { 0x01 };
            assert!(open(&tk(), &bad).is_err(), "byte {i} changed and the frame still opened");
        }
        // The masked bits do not matter.
        let mut retried = good.clone();
        retried[1] |= 0x08;
        retried[22] ^= 0xf0;
        assert!(open(&tk(), &retried).is_ok());
    }

    #[test]
    fn a_qos_frame_round_trips_with_its_tid_in_the_nonce() {
        // QoS data, ToDS, TID 5, 4 addresses absent.
        let mut frame = vec![0x88, 0x01, 0, 0];
        frame.extend_from_slice(&[1, 2, 3, 4, 5, 6, 0x02, 0, 0, 0, 0, 1, 7, 7, 7, 7, 7, 7, 0x10, 0x00, 0x05, 0x00]);
        frame.extend_from_slice(b"hello over ccmp");
        let protected = protect(&tk(), 1, 42, &frame).unwrap();
        let opened = open(&tk(), &protected).unwrap();
        assert_eq!(opened.frame, frame);
        assert_eq!((opened.pn, opened.key_id, opened.tid), (42, 1, Some(5)));
        // The same frame claiming TID 6 does not open: the TID is in the nonce and the AAD.
        let mut moved = protected.clone();
        moved[24] = 0x06;
        assert_eq!(open(&tk(), &moved).unwrap_err(), CcmpError::Mic);
    }

    #[test]
    fn a_key_counts_its_pns_and_refuses_replays_per_tid() {
        let mut sender = Key::new(&tk(), 0, 0);
        let mut receiver = Key::new(&tk(), 0, 0);
        let qos = |tid: u8| {
            let mut f = vec![0x88, 0x02, 0, 0];
            f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 7, 7, 7, 7, 7, 0, 0, tid, 0]);
            f.extend_from_slice(b"data");
            f
        };
        let first = sender.protect(&qos(0)).unwrap();
        let second = sender.protect(&qos(3)).unwrap();
        assert_eq!(peek(&first).unwrap().1, 1);
        assert_eq!(peek(&second).unwrap().1, 2);
        // TID 3's PN 2 first, then TID 0's PN 1: different counters, both accepted.
        assert!(receiver.open(&second).is_ok());
        assert!(receiver.open(&first).is_ok());
        assert_eq!(receiver.open(&first).unwrap_err(), CcmpError::Replay);
        assert_eq!(receiver.open(&second).unwrap_err(), CcmpError::Replay);
        // A frame that fails its MIC does not move the counter.
        let third = sender.protect(&qos(0)).unwrap();
        let mut forged = third.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(receiver.open(&forged).unwrap_err(), CcmpError::Mic);
        assert!(receiver.open(&third).is_ok());
    }

    #[test]
    fn a_group_key_starts_from_its_rsc_and_checks_its_id() {
        let mut ap = Key::new(&tk(), 2, 0);
        for _ in 0..10 {
            ap.protect(
                &hex(PLAIN).iter().enumerate().map(|(i, &b)| if i == 1 { b & !0x40 } else { b }).collect::<Vec<_>>(),
            )
            .unwrap();
        }
        let mut plain = hex(PLAIN);
        plain[1] &= !0x40;
        let eleventh = ap.protect(&plain).unwrap();
        let mut station = Key::new(&tk(), 2, ap.last_pn() - 1);
        assert!(station.open(&eleventh).is_ok());
        let mut late = Key::new(&tk(), 2, ap.last_pn());
        assert_eq!(late.open(&eleventh).unwrap_err(), CcmpError::Replay);
        let mut other_id = Key::new(&tk(), 1, 0);
        assert_eq!(other_id.open(&eleventh).unwrap_err(), CcmpError::WrongKey);
    }

    #[test]
    fn what_cannot_be_protected_or_opened_is_refused() {
        let plain = {
            let mut p = hex(PLAIN);
            p[1] &= !0x40;
            p
        };
        assert_eq!(protect(&tk(), 0, PN_MAX + 1, &plain).unwrap_err(), CcmpError::PnExhausted);
        assert_eq!(protect(&tk(), 0, 1, &hex(PLAIN)).unwrap_err(), CcmpError::NotProtectable);
        assert_eq!(protect(&tk(), 0, 1, &[0xd4, 0, 0, 0]).unwrap_err(), CcmpError::NotProtectable);
        assert_eq!(open(&tk(), &plain).unwrap_err(), CcmpError::NotProtectable);
        let protected = hex(PROTECTED);
        assert_eq!(open(&tk(), &protected[..24 + 8 + 7]).unwrap_err(), CcmpError::Short);
        let mut no_ext_iv = protected.clone();
        no_ext_iv[27] = 0;
        assert_eq!(open(&tk(), &no_ext_iv).unwrap_err(), CcmpError::NoExtIv);
        // Every prefix is refused without a panic.
        for len in 0..protected.len() {
            let _ = open(&tk(), &protected[..len]);
            let _ = peek(&protected[..len]);
        }
    }
}
