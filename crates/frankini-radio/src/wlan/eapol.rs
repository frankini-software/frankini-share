// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! EAPOL-Key frames (IEEE 802.1X-2010, 11.9; IEEE 802.11-2020, 12.7.2) with the RSN key descriptor, and the KDEs of
//! their key data (12.7.2, table 12-9).
//!
//! An EAPOL frame is `[protocol version][packet type 3][body length u16 BE]` and then the descriptor:
//! `[type 2][key information u16][key length u16][replay counter u64][nonce 32][IV 16][RSC 8][reserved 8][MIC 16]
//! [key data length u16][key data]`, all big-endian. The MIC is 16 bytes long for AKM 2, the only AKM spoken here.

use super::keys::{MIC_LEN, NONCE_LEN};

/// EAPOL's packet type of a key frame.
const PACKET_KEY: u8 = 3;
/// The RSN key descriptor.
const DESCRIPTOR_RSN: u8 = 2;
/// The EAPOL header and the descriptor's fixed part.
const HEADER_LEN: usize = 4;
const FIXED_LEN: usize = 95;
/// Where the MIC is, from the start of the EAPOL frame.
pub const MIC_OFFSET: usize = HEADER_LEN + 77;

/// The key information field's bits (12.7.2, figure 12-33).
pub mod info {
    /// Key descriptor version 2: HMAC-SHA1-128 MIC and AES key wrap.
    pub const VERSION_2: u16 = 2;
    /// Key descriptor version 3: AES-128-CMAC MIC and AES key wrap (AKM 6, PSK-SHA256).
    pub const VERSION_3: u16 = 3;
    /// Key descriptor version 0: the AKM defines the MIC and the key wrap (AKM 8, SAE: AES-128-CMAC and AES key wrap).
    pub const VERSION_AKM: u16 = 0;
    pub const VERSION_MASK: u16 = 0x0007;
    pub const PAIRWISE: u16 = 1 << 3;
    pub const INSTALL: u16 = 1 << 6;
    pub const ACK: u16 = 1 << 7;
    pub const MIC: u16 = 1 << 8;
    pub const SECURE: u16 = 1 << 9;
    pub const ERROR: u16 = 1 << 10;
    pub const REQUEST: u16 = 1 << 11;
    pub const ENCRYPTED: u16 = 1 << 12;
    pub const SMK: u16 = 1 << 13;
}

/// Why bytes are not an EAPOL-Key frame we read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Short,
    NotKey,
    BadVersion,
    NotRsn,
    BadLength,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ParseError::Short => "shorter than an EAPOL-Key frame",
            ParseError::NotKey => "an EAPOL packet that is not a key frame",
            ParseError::BadVersion => "an EAPOL protocol version other than 1 to 3",
            ParseError::NotRsn => "a key descriptor other than RSN",
            ParseError::BadLength => "lengths that do not add up",
        })
    }
}

/// An EAPOL-Key frame with the RSN descriptor.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyFrame {
    /// The EAPOL protocol version (1 to 3).
    pub version: u8,
    pub info: u16,
    pub key_length: u16,
    pub replay_counter: u64,
    pub nonce: [u8; NONCE_LEN],
    pub iv: [u8; 16],
    pub rsc: [u8; 8],
    pub mic: [u8; MIC_LEN],
    pub key_data: Vec<u8>,
}

impl std::fmt::Debug for KeyFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyFrame")
            .field("info", &format_args!("{:#06x}", self.info))
            .field("replay_counter", &self.replay_counter)
            .field("key_data", &self.key_data.len())
            .finish_non_exhaustive()
    }
}

impl KeyFrame {
    /// A frame with every field zero but these.
    pub fn new(version: u8, info: u16, key_length: u16, replay_counter: u64) -> KeyFrame {
        KeyFrame {
            version,
            info,
            key_length,
            replay_counter,
            nonce: [0; 32],
            iv: [0; 16],
            rsc: [0; 8],
            mic: [0; 16],
            key_data: Vec::new(),
        }
    }

    /// Reads an EAPOL frame (from its protocol version on). Bytes after the body (an Ethernet frame's padding) are
    /// ignored.
    pub fn parse(frame: &[u8]) -> Result<KeyFrame, ParseError> {
        if frame.len() < HEADER_LEN {
            return Err(ParseError::Short);
        }
        let version = frame[0];
        if !(1..=3).contains(&version) {
            return Err(ParseError::BadVersion);
        }
        if frame[1] != PACKET_KEY {
            return Err(ParseError::NotKey);
        }
        let body_len = usize::from(u16::from_be_bytes([frame[2], frame[3]]));
        let body = frame.get(HEADER_LEN..HEADER_LEN + body_len).ok_or(ParseError::Short)?;
        if body.len() < FIXED_LEN {
            return Err(ParseError::Short);
        }
        if body[0] != DESCRIPTOR_RSN {
            return Err(ParseError::NotRsn);
        }
        let data_len = usize::from(u16::from_be_bytes([body[93], body[94]]));
        if FIXED_LEN + data_len != body.len() {
            return Err(ParseError::BadLength);
        }
        let mut key = KeyFrame::new(
            version,
            u16::from_be_bytes([body[1], body[2]]),
            u16::from_be_bytes([body[3], body[4]]),
            u64::from_be_bytes(body[5..13].try_into().expect("8 bytes")),
        );
        key.nonce.copy_from_slice(&body[13..45]);
        key.iv.copy_from_slice(&body[45..61]);
        key.rsc.copy_from_slice(&body[61..69]);
        key.mic.copy_from_slice(&body[77..93]);
        key.key_data = body[95..].to_vec();
        Ok(key)
    }

    /// The EAPOL frame's bytes. With `zero_mic`, the MIC field is zero, as the MIC is computed over.
    pub fn encode(&self, zero_mic: bool) -> Vec<u8> {
        let body_len = FIXED_LEN + self.key_data.len();
        let mut out = Vec::with_capacity(HEADER_LEN + body_len);
        out.push(self.version);
        out.push(PACKET_KEY);
        out.extend_from_slice(&(body_len as u16).to_be_bytes());
        out.push(DESCRIPTOR_RSN);
        out.extend_from_slice(&self.info.to_be_bytes());
        out.extend_from_slice(&self.key_length.to_be_bytes());
        out.extend_from_slice(&self.replay_counter.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.iv);
        out.extend_from_slice(&self.rsc);
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(if zero_mic { &[0; MIC_LEN] } else { &self.mic });
        out.extend_from_slice(&(self.key_data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.key_data);
        out
    }

    /// Whether every bit of `bits` is set.
    pub fn has(&self, bits: u16) -> bool {
        self.info & bits == bits
    }

    /// The key RSC as a packet number (its first six bytes, least significant first).
    pub fn rsc_pn(&self) -> u64 {
        let mut pn = [0u8; 8];
        pn[..6].copy_from_slice(&self.rsc[..6]);
        u64::from_le_bytes(pn)
    }
}

/// An EAPOL frame described for a log, without anything secret (the nonce, MIC and key data are not shown, only
/// their presence and length): its versions, its key information named bit by bit, which message of the
/// handshakes it is, its key length, replay counter and key data length.
pub fn describe(frame: &[u8]) -> String {
    let key = match KeyFrame::parse(frame) {
        Ok(key) => key,
        Err(error) => return format!("EAPOL frame of {} bytes, not read: {error}", frame.len()),
    };
    let names: Vec<&str> = [
        (info::PAIRWISE, "pairwise"),
        (info::INSTALL, "install"),
        (info::ACK, "ack"),
        (info::MIC, "mic"),
        (info::SECURE, "secure"),
        (info::ERROR, "error"),
        (info::REQUEST, "request"),
        (info::ENCRYPTED, "encrypted"),
    ]
    .iter()
    .filter(|(bit, _)| key.has(*bit))
    .map(|(_, name)| *name)
    .collect();
    let message = match (key.has(info::PAIRWISE), key.has(info::ACK), key.has(info::MIC), key.has(info::SECURE)) {
        (true, true, false, _) => "message 1",
        (true, true, true, _) => "message 3",
        (true, false, true, false) => "message 2",
        (true, false, true, true) => "message 4",
        (false, true, _, _) => "group message 1",
        (false, false, _, _) => "group message 2",
        _ => "unknown message",
    };
    format!(
        "{message}: EAPOL version {}, key info {:#06x} (descriptor version {}; {}), key length {}, replay counter {}, key data {} bytes",
        key.version,
        key.info,
        key.info & info::VERSION_MASK,
        names.join(" "),
        key.key_length,
        key.replay_counter,
        key.key_data.len()
    )
}

/// The OUI of IEEE 802.11's KDEs and suites.
pub const OUI_IEEE: [u8; 3] = [0x00, 0x0f, 0xac];
/// The KDE data type of a GTK.
const KDE_GTK: u8 = 1;
/// The KDE data type of an IGTK (management frame protection).
const KDE_IGTK: u8 = 9;

/// What the key data of message 3 or of a group message 1 carries.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct KeyData {
    /// The RSN element(s), whole (element id and length included).
    pub rsn_elements: Vec<Vec<u8>>,
    /// A GTK KDE: key id (0-3), the Tx bit and the key.
    pub gtk: Option<Gtk>,
    /// An IGTK KDE (when management frame protection is in use).
    pub igtk: Option<Igtk>,
}

/// An integrity group temporal key from an IGTK KDE: its key id (4 or 5), the last IPN its sender used, the key.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Igtk {
    #[zeroize(skip)]
    pub id: u16,
    #[zeroize(skip)]
    pub ipn: u64,
    pub key: Vec<u8>,
}

impl std::fmt::Debug for Igtk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Igtk").field("id", &self.id).field("ipn", &self.ipn).finish_non_exhaustive()
    }
}

/// An IGTK KDE: key id (2 bytes), IPN (6 bytes), the key; all little-endian.
pub fn igtk_kde(igtk: &Igtk) -> Vec<u8> {
    let mut out = vec![0xdd, (4 + 8 + igtk.key.len()) as u8, OUI_IEEE[0], OUI_IEEE[1], OUI_IEEE[2], KDE_IGTK];
    out.extend_from_slice(&igtk.id.to_le_bytes());
    out.extend_from_slice(&igtk.ipn.to_le_bytes()[..6]);
    out.extend_from_slice(&igtk.key);
    out
}

impl std::fmt::Debug for KeyData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyData")
            .field("rsn_elements", &self.rsn_elements.len())
            .field("gtk", &self.gtk.is_some())
            .finish()
    }
}

/// A group temporal key from a GTK KDE.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Gtk {
    #[zeroize(skip)]
    pub id: u8,
    #[zeroize(skip)]
    pub tx: bool,
    pub key: Vec<u8>,
}

impl std::fmt::Debug for Gtk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gtk").field("id", &self.id).field("len", &self.key.len()).finish_non_exhaustive()
    }
}

/// Reads key data (already unwrapped): elements and KDEs one after the other, then possibly the padding (0xdd and
/// zeros). Another vendor's KDEs and unknown elements are skipped; a second GTK or a GTK of another length than
/// CCMP's is an error.
pub fn parse_key_data(data: &[u8]) -> Result<KeyData, ParseError> {
    let mut out = KeyData::default();
    let mut rest = data;
    while !rest.is_empty() {
        let id = rest[0];
        // The padding: 0xdd followed by zeros only, or a lone 0xdd at the end.
        if id == 0xdd && (rest.len() == 1 || rest[1] == 0) {
            if rest[1..].iter().all(|&b| b == 0) {
                break;
            }
            return Err(ParseError::BadLength);
        }
        let len = usize::from(*rest.get(1).ok_or(ParseError::Short)?);
        let element = rest.get(..2 + len).ok_or(ParseError::Short)?;
        match id {
            48 => out.rsn_elements.push(element.to_vec()),
            0xdd if len >= 4 && element[2..5] == OUI_IEEE && element[5] == KDE_GTK => {
                // [key id and Tx][reserved][GTK]
                if out.gtk.is_some() || len != 4 + 2 + 16 {
                    return Err(ParseError::BadLength);
                }
                out.gtk = Some(Gtk { id: element[6] & 0x03, tx: element[6] & 0x04 != 0, key: element[8..].to_vec() });
            }
            0xdd if len >= 4 && element[2..5] == OUI_IEEE && element[5] == KDE_IGTK => {
                // [key id 2][IPN 6][IGTK 16]
                if out.igtk.is_some() || len != 4 + 8 + 16 {
                    return Err(ParseError::BadLength);
                }
                let id = u16::from_le_bytes([element[6], element[7]]);
                if !(4..=5).contains(&id) {
                    return Err(ParseError::BadLength);
                }
                let mut ipn = [0u8; 8];
                ipn[..6].copy_from_slice(&element[8..14]);
                out.igtk = Some(Igtk { id, ipn: u64::from_le_bytes(ipn), key: element[14..].to_vec() });
            }
            _ => {}
        }
        rest = &rest[2 + len..];
    }
    Ok(out)
}

/// A GTK KDE.
pub fn gtk_kde(gtk: &Gtk) -> Vec<u8> {
    let mut out = vec![0xdd, (4 + 2 + gtk.key.len()) as u8, OUI_IEEE[0], OUI_IEEE[1], OUI_IEEE[2], KDE_GTK];
    out.push(gtk.id & 0x03 | if gtk.tx { 0x04 } else { 0 });
    out.push(0);
    out.extend_from_slice(&gtk.key);
    out
}

/// Key data padded for the key wrap (12.7.2): at least 16 bytes and a multiple of 8, with 0xdd and then zeros.
pub fn pad(mut data: Vec<u8>) -> Vec<u8> {
    if data.len() < 16 || !data.len().is_multiple_of(8) {
        data.push(0xdd);
        while data.len() < 16 || !data.len().is_multiple_of(8) {
            data.push(0);
        }
    }
    data
}

/// What a handshake asks of its caller after a frame.
pub enum Output {
    /// An EAPOL frame to send to the peer (in a data frame with ethertype 0x888e).
    Send(Vec<u8>),
    /// The pairwise TK to install now, after the frame sent just before it.
    InstallPtk(zeroize::Zeroizing<[u8; super::keys::TK_LEN]>),
    /// A group key to install, with the last PN its sender used.
    InstallGtk { gtk: Gtk, rsc: u64 },
    /// An integrity group key to install (BIP), with the last IPN its sender used.
    InstallIgtk(Igtk),
    /// The 4-way handshake is over: both keys are in place.
    Complete,
}

impl std::fmt::Debug for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Output::Send(frame) => write!(f, "Send({} bytes)", frame.len()),
            Output::InstallPtk(_) => f.write_str("InstallPtk(..)"),
            Output::InstallGtk { gtk, rsc } => write!(f, "InstallGtk(id {}, rsc {rsc})", gtk.id),
            Output::InstallIgtk(igtk) => write!(f, "InstallIgtk(id {}, ipn {})", igtk.id, igtk.ipn),
            Output::Complete => f.write_str("Complete"),
        }
    }
}

/// Why a handshake did not take a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The frame is dropped and the handshake goes on (a replay, a bad MIC, a message out of turn).
    Ignored(&'static str),
    /// The handshake must end and the link with it (a downgrade attempt, a peer that cannot be talked to).
    Fatal(&'static str),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Ignored(why) => write!(f, "ignored: {why}"),
            Refusal::Fatal(why) => write!(f, "fatal: {why}"),
        }
    }
}

/// The EAPOL frame `frame` as its MIC is computed: its body only (no padding after it) and the MIC field zero.
pub fn mic_input(frame: &[u8]) -> Option<Vec<u8>> {
    let body_len = usize::from(u16::from_be_bytes([*frame.get(2)?, *frame.get(3)?]));
    let mut bytes = frame.get(..HEADER_LEN + body_len)?.to_vec();
    bytes.get_mut(MIC_OFFSET..MIC_OFFSET + MIC_LEN)?.fill(0);
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> KeyFrame {
        let mut key = KeyFrame::new(2, info::VERSION_2 | info::PAIRWISE | info::ACK, 16, 1);
        key.nonce = [0x2b; 32];
        key.rsc[0] = 7;
        key.key_data = vec![0x30, 2, 1, 0];
        key
    }

    #[test]
    fn a_key_frame_reads_back_as_written() {
        let key = sample();
        let bytes = key.encode(false);
        assert_eq!(bytes.len(), 4 + 95 + 4);
        assert_eq!(&bytes[..4], &[2, 3, 0, 99]);
        assert_eq!(KeyFrame::parse(&bytes).unwrap(), key);
        // Ethernet padding after the body is ignored.
        let mut padded = bytes.clone();
        padded.extend_from_slice(&[0; 10]);
        assert_eq!(KeyFrame::parse(&padded).unwrap(), key);
        assert_eq!(key.rsc_pn(), 7);
    }

    #[test]
    fn a_frame_is_described_without_its_secrets() {
        let mut key = sample();
        key.nonce = [0x5a; 32];
        let text = describe(&key.encode(false));
        assert!(
            text.starts_with("message 1: EAPOL version 2, key info 0x008a (descriptor version 2; pairwise ack)"),
            "{text}"
        );
        assert!(text.contains("key length 16, replay counter 1, key data 4 bytes"));
        assert!(!text.contains("5a"));
        assert!(describe(&[1, 0, 0, 0]).contains("not read"));
    }

    #[test]
    fn the_mic_field_is_where_the_mic_is_computed() {
        let mut key = sample();
        key.mic = [0xaa; 16];
        let bytes = key.encode(false);
        assert_eq!(&bytes[MIC_OFFSET..MIC_OFFSET + 16], &[0xaa; 16]);
        assert!(key.encode(true)[MIC_OFFSET..MIC_OFFSET + 16].iter().all(|&b| b == 0));
    }

    #[test]
    fn what_is_not_an_rsn_key_frame_is_refused() {
        let bytes = sample().encode(false);
        assert_eq!(KeyFrame::parse(&bytes[..3]).unwrap_err(), ParseError::Short);
        assert_eq!(KeyFrame::parse(&bytes[..50]).unwrap_err(), ParseError::Short);
        let mut other = bytes.clone();
        other[1] = 0;
        assert_eq!(KeyFrame::parse(&other).unwrap_err(), ParseError::NotKey);
        let mut other = bytes.clone();
        other[0] = 0;
        assert_eq!(KeyFrame::parse(&other).unwrap_err(), ParseError::BadVersion);
        let mut other = bytes.clone();
        other[4] = 254;
        assert_eq!(KeyFrame::parse(&other).unwrap_err(), ParseError::NotRsn);
        // A key data length that disagrees with the body length.
        let mut other = bytes.clone();
        other[4 + 94] = 5;
        assert_eq!(KeyFrame::parse(&other).unwrap_err(), ParseError::BadLength);
    }

    #[test]
    fn key_data_with_an_rsn_element_a_gtk_and_padding() {
        let gtk = Gtk { id: 1, tx: true, key: vec![9; 16] };
        let mut data = vec![0x30, 2, 1, 0];
        data.extend_from_slice(&[0xdd, 4, 0x00, 0x50, 0xf2, 1]); // another vendor's element, skipped
        data.extend(gtk_kde(&gtk));
        let data = pad(data);
        assert_eq!(data.len() % 8, 0);
        let read = parse_key_data(&data).unwrap();
        assert_eq!(read.rsn_elements, vec![vec![0x30, 2, 1, 0]]);
        assert_eq!(read.gtk, Some(gtk));
    }

    #[test]
    fn an_igtk_kde_reads_back_and_odd_ones_are_refused() {
        let igtk = Igtk { id: 4, ipn: 0x0102_0304_0506, key: vec![0x31; 16] };
        let kde = igtk_kde(&igtk);
        assert_eq!(&kde[..14], &[0xdd, 28, 0x00, 0x0f, 0xac, 9, 4, 0, 6, 5, 4, 3, 2, 1]);
        let read = parse_key_data(&pad(kde.clone())).unwrap();
        assert_eq!(read.igtk, Some(igtk.clone()));
        let mut bad_id = kde.clone();
        bad_id[6] = 1;
        assert_eq!(parse_key_data(&bad_id).unwrap_err(), ParseError::BadLength);
        assert_eq!(parse_key_data(&[kde.clone(), kde].concat()).unwrap_err(), ParseError::BadLength);
    }

    #[test]
    fn bad_key_data_is_refused() {
        // Truncated element.
        assert_eq!(parse_key_data(&[0x30, 5, 1]).unwrap_err(), ParseError::Short);
        // Padding followed by something else than zeros.
        assert_eq!(parse_key_data(&[0xdd, 0, 1, 0]).unwrap_err(), ParseError::BadLength);
        // Two GTKs.
        let kde = gtk_kde(&Gtk { id: 0, tx: false, key: vec![1; 16] });
        let mut two = kde.clone();
        two.extend(kde.clone());
        assert_eq!(parse_key_data(&two).unwrap_err(), ParseError::BadLength);
        // A GTK of another length than 16 bytes.
        let long = gtk_kde(&Gtk { id: 0, tx: false, key: vec![1; 32] });
        assert_eq!(parse_key_data(&long).unwrap_err(), ParseError::BadLength);
        // A lone padding byte is fine.
        assert!(parse_key_data(&[0xdd]).unwrap().gtk.is_none());
    }

    #[test]
    fn padding_is_only_added_when_needed() {
        assert_eq!(pad(vec![1; 16]).len(), 16);
        assert_eq!(pad(vec![1; 24]).len(), 24);
        assert_eq!(pad(vec![1; 4]), [vec![1; 4], vec![0xdd], vec![0; 11]].concat());
        assert_eq!(pad(vec![1; 17]).len(), 24);
    }
}
