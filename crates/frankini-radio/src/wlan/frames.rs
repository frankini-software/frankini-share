// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! 802.11 frames as a station and an access point of WPA2-Personal exchange them (IEEE 802.11-2020, 9.3): reading
//! any frame's MAC header, beacons and probe responses into a [`Bss`], and building and reading probe requests,
//! authentication (open system), association, deauthentication and disassociation, and data frames with their
//! LLC/SNAP header. Frames are from the Frame Control on, without FCS (the chip adds and strips it).

use super::ccmp::MacHeader;
use super::ie::{self, Rsn};
use super::{is_group, Mac, BROADCAST};

/// Frame types and the management subtypes used here.
pub const TYPE_MANAGEMENT: u8 = 0;
pub const TYPE_DATA: u8 = 2;
pub const ASSOC_REQUEST: u8 = 0;
pub const ASSOC_RESPONSE: u8 = 1;
pub const PROBE_REQUEST: u8 = 4;
pub const PROBE_RESPONSE: u8 = 5;
pub const BEACON: u8 = 8;
pub const DISASSOC: u8 = 10;
pub const AUTH: u8 = 11;
pub const DEAUTH: u8 = 12;
pub const ACTION: u8 = 13;
/// The SA Query action category (9.4.1.11) and its two actions.
pub const CATEGORY_SA_QUERY: u8 = 8;

/// Frame Control flags (second byte).
pub const TO_DS: u8 = 0x01;
pub const FROM_DS: u8 = 0x02;
pub const PROTECTED: u8 = 0x40;

/// Capability Information bits.
pub const CAP_ESS: u16 = 1 << 0;
pub const CAP_PRIVACY: u16 = 1 << 4;
pub const CAP_SHORT_PREAMBLE: u16 = 1 << 5;
pub const CAP_SPECTRUM_MGMT: u16 = 1 << 8;
pub const CAP_SHORT_SLOT: u16 = 1 << 10;

/// Status codes and reason codes used here (9.4.1.9, 9.4.1.7).
pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_UNSPECIFIED: u16 = 1;
pub const REASON_UNSPECIFIED: u16 = 1;
pub const REASON_LEAVING: u16 = 3;
pub const REASON_INACTIVITY: u16 = 4;
pub const REASON_4WAY_TIMEOUT: u16 = 15;
pub const REASON_IE_DIFFERENT: u16 = 17;

/// The LLC/SNAP header in front of an Ethernet type in a data frame's body.
const LLC_SNAP: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];

/// A frame read: its MAC header's fields and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    pub kind: u8,
    pub subtype: u8,
    /// The second byte of Frame Control (ToDS, FromDS, More Fragments, Retry, …, Protected, Order).
    pub flags: u8,
    pub addr1: Mac,
    pub addr2: Mac,
    pub addr3: Mac,
    pub sequence: u16,
    pub tid: Option<u8>,
    pub body: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Reads a management or data frame. Control and extension frames, and frames shorter than their header, are
    /// `None`.
    pub fn parse(frame: &'a [u8]) -> Option<Frame<'a>> {
        let header = MacHeader::parse(frame)?;
        let address = |at: usize| -> Mac { frame[at..at + 6].try_into().expect("6 bytes") };
        Some(Frame {
            kind: header.kind,
            subtype: frame[0] >> 4,
            flags: frame[1],
            addr1: address(4),
            addr2: address(10),
            addr3: address(16),
            sequence: u16::from_le_bytes([frame[22], frame[23]]) >> 4,
            tid: header.tid(),
            body: &frame[header.len..],
        })
    }

    pub fn is_management(&self, subtype: u8) -> bool {
        self.kind == TYPE_MANAGEMENT && self.subtype == subtype
    }

    pub fn is_protected(&self) -> bool {
        self.flags & PROTECTED != 0
    }

    /// A data frame with a body (not a null function).
    pub fn is_data(&self) -> bool {
        self.kind == TYPE_DATA && self.subtype & 0x04 == 0
    }
}

/// A MAC header: Frame Control, Duration 0, three addresses, the sequence number.
fn header(kind: u8, subtype: u8, flags: u8, addr1: &Mac, addr2: &Mac, addr3: &Mac, sequence: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.push(subtype << 4 | kind << 2);
    out.push(flags);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(addr1);
    out.extend_from_slice(addr2);
    out.extend_from_slice(addr3);
    out.extend_from_slice(&((sequence & 0x0fff) << 4).to_le_bytes());
    out
}

/// A management frame from `sa` to `da` in the BSS `bssid`.
pub fn management(subtype: u8, da: &Mac, sa: &Mac, bssid: &Mac, sequence: u16, body: &[u8]) -> Vec<u8> {
    let mut out = header(TYPE_MANAGEMENT, subtype, 0, da, sa, bssid, sequence);
    out.extend_from_slice(body);
    out
}

/// A network heard in a beacon or a probe response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bss {
    pub bssid: Mac,
    pub ssid: Vec<u8>,
    /// The channel the network says it is on, when it is one of the band it was heard on (a frame is heard on the
    /// channels beside its own too); else the one it was heard on.
    pub channel: u8,
    pub beacon_interval: u16,
    pub capability: u16,
    /// The RSN element, whole, as the 4-way handshake compares it.
    pub rsne: Option<Vec<u8>>,
    pub rsn: Option<Rsn>,
    pub wmm: bool,
    pub ht: bool,
    /// The DTIM period from the TIM element (beacons only; 1 when absent).
    pub dtim_period: u8,
    /// Its Supported and Extended Supported Rates, in order, basic-rate bits and membership selectors included.
    pub rates: Vec<u8>,
    /// Whether it announces Extended Capabilities.
    pub extended_capabilities: bool,
    /// Whether it says SAE hash-to-element (RSN Extension element, or the "SAE H2E only" selector).
    pub sae_h2e: bool,
}

impl Bss {
    /// Reads a beacon or a probe response heard on `heard_on`. A malformed RSN element makes the network
    /// unusable (`rsn` is `None` with `rsne` set), not the frame unreadable.
    pub fn parse(frame: &Frame<'_>, heard_on: u8) -> Option<Bss> {
        if !(frame.is_management(BEACON) || frame.is_management(PROBE_RESPONSE)) {
            return None;
        }
        // Timestamp 8, beacon interval 2, capability 2, then the elements.
        let fixed = frame.body.get(..12)?;
        let ies = &frame.body[12..];
        let ssid = ie::find(ies, ie::SSID)?;
        if ssid.len() > 32 {
            return None;
        }
        let rsne = ie::find_whole(ies, ie::RSN);
        let rsn = ie::find(ies, ie::RSN).and_then(|body| Rsn::parse(body).ok());
        Some(Bss {
            bssid: frame.addr3,
            ssid: ssid.to_vec(),
            channel: ie::channel(ies)
                .filter(|&c| ie::is_channel(c) && (c <= 14) == (heard_on <= 14))
                .unwrap_or(heard_on),
            beacon_interval: u16::from_le_bytes([fixed[8], fixed[9]]),
            capability: u16::from_le_bytes([fixed[10], fixed[11]]),
            rsne,
            rsn,
            wmm: ie::has_wmm(ies),
            ht: ie::find(ies, ie::HT_CAPABILITIES).is_some(),
            dtim_period: ie::find(ies, ie::TIM).and_then(|tim| tim.get(1).copied()).filter(|&p| p != 0).unwrap_or(1),
            rates: [ie::find(ies, ie::RATES).unwrap_or_default(), ie::find(ies, ie::EXT_RATES).unwrap_or_default()]
                .concat(),
            extended_capabilities: ie::find(ies, ie::EXT_CAPABILITIES).is_some(),
            sae_h2e: ie::sae_h2e(ies),
        })
    }
}

/// What an access point of ours announces in its beacons and probe responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announce {
    pub bssid: Mac,
    pub ssid: Vec<u8>,
    pub channel: u8,
    /// In time units (1024 µs).
    pub beacon_interval: u16,
    pub rsn: Rsn,
}

impl Announce {
    /// The body of a beacon (at `timestamp` µs) or a probe response: privacy, the SSID, rates, the channel, the RSN
    /// element, HT capabilities and WMM. **Hardware phase**: a beacon's timestamp is written by the chip when it
    /// sends it (`rtw89_fw_h2c_update_beacon` hands the firmware a template).
    pub fn body(&self, timestamp: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&timestamp.to_le_bytes());
        out.extend_from_slice(&self.beacon_interval.to_le_bytes());
        out.extend_from_slice(&(CAP_ESS | CAP_PRIVACY).to_le_bytes());
        ie::push(&mut out, ie::SSID, &self.ssid);
        out.extend(ie::rates(self.channel));
        ie::push(&mut out, ie::DS_PARAMS, &[self.channel]);
        out.extend(self.rsn.to_element());
        out.extend(ie::ht_capabilities());
        out.extend(ie::wmm_information());
        out
    }

    pub fn beacon(&self, sequence: u16, timestamp: u64) -> Vec<u8> {
        management(BEACON, &BROADCAST, &self.bssid, &self.bssid, sequence, &self.body(timestamp))
    }

    pub fn probe_response(&self, to: &Mac, sequence: u16, timestamp: u64) -> Vec<u8> {
        management(PROBE_RESPONSE, to, &self.bssid, &self.bssid, sequence, &self.body(timestamp))
    }
}

/// A probe request for `ssid` (wildcard when empty) on `channel`, to every BSS.
pub fn probe_request(sa: &Mac, ssid: &[u8], channel: u8, sequence: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);
    ie::push(&mut body, ie::SSID, ssid);
    body.extend(ie::rates(channel));
    body.extend(ie::ht_capabilities());
    management(PROBE_REQUEST, &BROADCAST, sa, &BROADCAST, sequence, &body)
}

/// The SSID a probe request asks for (empty: any).
pub fn probe_request_ssid<'a>(frame: &Frame<'a>) -> Option<&'a [u8]> {
    if !frame.is_management(PROBE_REQUEST) {
        return None;
    }
    ie::find(frame.body, ie::SSID).filter(|ssid| ssid.len() <= 32)
}

/// An Authentication frame's fixed fields (open system: algorithm 0, transaction 1 from the station, 2 from the AP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Auth {
    pub algorithm: u16,
    pub transaction: u16,
    pub status: u16,
}

impl Auth {
    pub fn parse(frame: &Frame<'_>) -> Option<Auth> {
        if !frame.is_management(AUTH) {
            return None;
        }
        let b = frame.body.get(..6)?;
        Some(Auth {
            algorithm: u16::from_le_bytes([b[0], b[1]]),
            transaction: u16::from_le_bytes([b[2], b[3]]),
            status: u16::from_le_bytes([b[4], b[5]]),
        })
    }

    pub fn frame(&self, da: &Mac, sa: &Mac, bssid: &Mac, sequence: u16) -> Vec<u8> {
        self.frame_with(&[], da, sa, bssid, sequence)
    }

    /// An authentication frame with `fields` after the fixed ones (SAE's commit and confirm).
    pub fn frame_with(&self, fields: &[u8], da: &Mac, sa: &Mac, bssid: &Mac, sequence: u16) -> Vec<u8> {
        let mut body = Vec::with_capacity(6 + fields.len());
        for field in [self.algorithm, self.transaction, self.status] {
            body.extend_from_slice(&field.to_le_bytes());
        }
        body.extend_from_slice(fields);
        management(AUTH, da, sa, bssid, sequence, &body)
    }

    /// What follows the fixed fields of an authentication frame.
    pub fn fields<'a>(frame: &Frame<'a>) -> &'a [u8] {
        frame.body.get(6..).unwrap_or_default()
    }
}

/// An SA Query request or response (9.6.9) with its transaction id.
pub fn sa_query(response: bool, da: &Mac, sa: &Mac, bssid: &Mac, sequence: u16, id: [u8; 2]) -> Vec<u8> {
    management(ACTION, da, sa, bssid, sequence, &[CATEGORY_SA_QUERY, u8::from(response), id[0], id[1]])
}

/// Whether a (plaintext) frame is an SA Query, and then whether it is a response, and its transaction id.
pub fn parse_sa_query(frame: &Frame<'_>) -> Option<(bool, [u8; 2])> {
    if !frame.is_management(ACTION) {
        return None;
    }
    match frame.body {
        [CATEGORY_SA_QUERY, action @ (0 | 1), a, b, ..] => Some((*action == 1, [*a, *b])),
        _ => None,
    }
}

/// An association request's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssocRequest {
    pub capability: u16,
    pub listen_interval: u16,
    pub ssid: Vec<u8>,
    /// The station's RSN element, whole: the authenticator compares it with message 2's.
    pub rsne: Option<Vec<u8>>,
    pub wmm: bool,
    pub ht: bool,
    /// The rates asked for, with their basic-rate bits; empty: ours for the band ([`ie::rates`]).
    pub rates: Vec<u8>,
    /// Power Capability and Supported Channels (the network uses spectrum management: the capability bit is set).
    pub spectrum: bool,
    pub extended_capabilities: bool,
    /// Our RSN Extension element (SAE hash-to-element), when we use it.
    pub rsnx: Option<Vec<u8>>,
}

impl AssocRequest {
    /// The request a station of ours sends to `bss`, asking for `rsn`, built as a 5 GHz (or 2.4 GHz) station
    /// builds it for that network: the network's own rates with its basic-rate bits (we send and receive every
    /// legacy rate; membership selectors left out), HT capabilities and WMM when the network has them (20 MHz,
    /// one stream: what the stick receives as tuned), Power Capability and Supported Channels with the spectrum
    /// management bit when the network uses spectrum management. No VHT capabilities: VHT implies receiving 80 MHz,
    /// and the station tunes 20 MHz. No Extended Capabilities: we claim none of their bits, and an element of zeros
    /// says nothing.
    ///
    /// The Capability Information follows Linux's mac80211 (`net/mac80211/mlme.c`, v6.12: ESS; Short Slot Time and
    /// Short Preamble on 2.4 GHz only; Spectrum Management when the BSS has it; Privacy copied from the BSS). The
    /// first hardware runs sent no Privacy bit to an RSN network and were refused with status 45.
    pub fn for_network(bss: &Bss, rsn: &Rsn) -> AssocRequest {
        let spectrum = bss.capability & CAP_SPECTRUM_MGMT != 0;
        let mut capability = CAP_ESS | if bss.channel <= 14 { CAP_SHORT_SLOT | CAP_SHORT_PREAMBLE } else { 0 };
        if spectrum {
            capability |= CAP_SPECTRUM_MGMT;
        }
        capability |= bss.capability & CAP_PRIVACY;
        AssocRequest {
            capability,
            listen_interval: 10,
            ssid: bss.ssid.clone(),
            rsne: Some(rsn.to_element()),
            wmm: bss.wmm,
            ht: bss.ht,
            rates: bss.rates.iter().copied().filter(|&r| !ie::is_selector(r)).collect(),
            spectrum,
            extended_capabilities: false,
            rsnx: None,
        }
    }

    /// Element order as 9.3.3.6 lists it: SSID, rates, (extended rates), power capability, supported channels, RSN,
    /// HT capabilities, extended capabilities, then vendor elements (WMM).
    pub fn frame(&self, sa: &Mac, bssid: &Mac, channel: u8, sequence: u16) -> Vec<u8> {
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(&self.capability.to_le_bytes());
        body.extend_from_slice(&self.listen_interval.to_le_bytes());
        ie::push(&mut body, ie::SSID, &self.ssid);
        if self.rates.is_empty() {
            body.extend(ie::rates(channel));
        } else {
            body.extend(ie::rate_elements(&self.rates));
        }
        if self.spectrum {
            body.extend(ie::power_capability());
            body.extend(ie::supported_channels(channel));
        }
        if let Some(rsne) = &self.rsne {
            body.extend_from_slice(rsne);
        }
        if self.ht {
            body.extend(ie::ht_capabilities());
        }
        if self.extended_capabilities {
            body.extend(ie::extended_capabilities());
        }
        if let Some(rsnx) = &self.rsnx {
            body.extend_from_slice(rsnx);
        }
        if self.wmm {
            body.extend(ie::wmm_information());
        }
        management(ASSOC_REQUEST, bssid, sa, bssid, sequence, &body)
    }

    pub fn parse(frame: &Frame<'_>) -> Option<AssocRequest> {
        if !frame.is_management(ASSOC_REQUEST) {
            return None;
        }
        let fixed = frame.body.get(..4)?;
        let ies = &frame.body[4..];
        let ssid = ie::find(ies, ie::SSID).filter(|ssid| ssid.len() <= 32)?;
        Some(AssocRequest {
            capability: u16::from_le_bytes([fixed[0], fixed[1]]),
            listen_interval: u16::from_le_bytes([fixed[2], fixed[3]]),
            ssid: ssid.to_vec(),
            rsne: ie::find_whole(ies, ie::RSN),
            wmm: ie::has_wmm(ies),
            ht: ie::find(ies, ie::HT_CAPABILITIES).is_some(),
            rates: [ie::find(ies, ie::RATES).unwrap_or_default(), ie::find(ies, ie::EXT_RATES).unwrap_or_default()]
                .concat(),
            spectrum: ie::find(ies, ie::POWER_CAPABILITY).is_some(),
            extended_capabilities: ie::find(ies, ie::EXT_CAPABILITIES).is_some(),
            rsnx: ie::find_whole(ies, ie::RSNX),
        })
    }
}

/// The name of a status code (IEEE 802.11-2020 table 9-50; the names as Linux's `include/linux/ieee80211.h`
/// v6.12 gives them, `WLAN_STATUS_*`), for logs. Codes not listed are "unknown".
pub fn status_name(status: u16) -> &'static str {
    match status {
        0 => "success",
        1 => "unspecified failure",
        10 => "capabilities unsupported",
        11 => "reassociation without association",
        12 => "association denied, unspecified",
        13 => "authentication algorithm not supported",
        14 => "unknown authentication transaction",
        15 => "challenge failure",
        16 => "authentication timeout",
        17 => "AP unable to handle a new station",
        18 => "association denied: rates",
        19 => "association denied: no short preamble",
        22 => "association denied: spectrum management required",
        23 => "association rejected: power capability",
        24 => "association rejected: supported channels",
        25 => "association denied: no short slot time",
        30 => "association rejected temporarily",
        31 => "robust management frame policy violation",
        32 => "unspecified QoS failure",
        33 => "association denied: bandwidth",
        34 => "association denied: low ACK",
        35 => "association denied: QoS unsupported",
        37 => "request declined",
        38 => "invalid QoS parameters",
        40 => "invalid element",
        41 => "invalid group cipher",
        42 => "invalid pairwise cipher",
        43 => "invalid AKMP",
        44 => "unsupported RSN version",
        45 => "invalid RSNE capabilities",
        46 => "cipher suite rejected",
        76 => "anti-clogging token required",
        77 => "finite cyclic group not supported",
        126 => "SAE hash-to-element",
        127 => "SAE-PK",
        _ => "unknown",
    }
}

/// The name of a reason code (IEEE 802.11-2020 table 9-49; Linux's `WLAN_REASON_*`), for logs.
pub fn reason_name(reason: u16) -> &'static str {
    match reason {
        1 => "unspecified",
        2 => "previous authentication no longer valid",
        3 => "leaving (deauthenticated)",
        4 => "inactivity",
        5 => "AP busy",
        6 => "class 2 frame from a non-authenticated station",
        7 => "class 3 frame from a non-associated station",
        8 => "leaving (disassociated)",
        9 => "not authenticated",
        13 => "invalid element",
        14 => "MIC failure",
        15 => "4-way handshake timeout",
        16 => "group key handshake timeout",
        17 => "element in the 4-way handshake differs",
        18 => "invalid group cipher",
        19 => "invalid pairwise cipher",
        20 => "invalid AKMP",
        21 => "unsupported RSN version",
        22 => "invalid RSNE capabilities",
        23 => "802.1X authentication failed",
        24 => "cipher suite rejected",
        _ => "unknown",
    }
}

/// An association response's fixed fields and what it agreed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssocResponse {
    pub capability: u16,
    pub status: u16,
    /// The association id (1-2007).
    pub aid: u16,
    pub wmm: bool,
}

impl AssocResponse {
    pub fn parse(frame: &Frame<'_>) -> Option<AssocResponse> {
        if !frame.is_management(ASSOC_RESPONSE) {
            return None;
        }
        let b = frame.body.get(..6)?;
        Some(AssocResponse {
            capability: u16::from_le_bytes([b[0], b[1]]),
            status: u16::from_le_bytes([b[2], b[3]]),
            aid: u16::from_le_bytes([b[4], b[5]]) & 0x3fff,
            wmm: ie::has_wmm(&frame.body[6..]),
        })
    }

    pub fn frame(&self, da: &Mac, bssid: &Mac, channel: u8, sequence: u16) -> Vec<u8> {
        let mut body = Vec::with_capacity(64);
        body.extend_from_slice(&self.capability.to_le_bytes());
        body.extend_from_slice(&self.status.to_le_bytes());
        body.extend_from_slice(&(self.aid | 0xc000).to_le_bytes());
        body.extend(ie::rates(channel));
        if self.wmm {
            body.extend(ie::wmm_information());
        }
        management(ASSOC_RESPONSE, da, bssid, bssid, sequence, &body)
    }
}

/// The reason code of a deauthentication or a disassociation.
pub fn reason(frame: &Frame<'_>) -> Option<u16> {
    if !(frame.is_management(DEAUTH) || frame.is_management(DISASSOC)) {
        return None;
    }
    let b = frame.body.get(..2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// A deauthentication (or, with `disassociate`, a disassociation) with `reason`.
pub fn goodbye(disassociate: bool, da: &Mac, sa: &Mac, bssid: &Mac, sequence: u16, reason: u16) -> Vec<u8> {
    management(if disassociate { DISASSOC } else { DEAUTH }, da, sa, bssid, sequence, &reason.to_le_bytes())
}

/// Where a data frame goes: a station's frame to its AP (ToDS) or an AP's frame to a station (FromDS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ToAp,
    FromAp,
}

/// A data frame carrying `payload` of `ethertype` from `sa` to `da` through `bssid`, with QoS (TID `tid`) when
/// `tid` is given. The body is in plaintext: CCMP protects it afterwards.
#[allow(clippy::too_many_arguments)]
pub fn data(
    direction: Direction,
    bssid: &Mac,
    sa: &Mac,
    da: &Mac,
    sequence: u16,
    tid: Option<u8>,
    ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    let subtype = if tid.is_some() { 0x08 } else { 0 };
    let mut out = match direction {
        Direction::ToAp => header(TYPE_DATA, subtype, TO_DS, bssid, sa, da, sequence),
        Direction::FromAp => header(TYPE_DATA, subtype, FROM_DS, da, bssid, sa, sequence),
    };
    if let Some(tid) = tid {
        out.extend_from_slice(&[tid & 0x0f, 0]);
    }
    out.extend_from_slice(&LLC_SNAP);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A null function frame (no data) from a station to its AP: tells the AP the station is still there and awake.
pub fn null_function(bssid: &Mac, sa: &Mac, sequence: u16) -> Vec<u8> {
    header(TYPE_DATA, 0x04, TO_DS, bssid, sa, bssid, sequence)
}

/// A data frame's source, destination, Ethernet type and payload, from its plaintext MPDU. Frames with four
/// addresses, A-MSDUs and bodies without LLC/SNAP are `None`.
pub fn ethernet(frame: &Frame<'_>) -> Option<(Mac, Mac, u16, Vec<u8>)> {
    if !frame.is_data() || frame.flags & (TO_DS | FROM_DS) == (TO_DS | FROM_DS) {
        return None;
    }
    let (sa, da) = match frame.flags & (TO_DS | FROM_DS) {
        FROM_DS => (frame.addr3, frame.addr1),
        TO_DS => (frame.addr2, frame.addr3),
        _ => (frame.addr2, frame.addr1),
    };
    let header = frame.body.get(..8)?;
    if header[..6] != LLC_SNAP {
        return None;
    }
    let ethertype = u16::from_be_bytes([header[6], header[7]]);
    Some((sa, da, ethertype, frame.body[8..].to_vec()))
}

/// Whether a station should take a data frame addressed to `own` (or to a group) from its AP `bssid`.
pub fn is_for_station(frame: &Frame<'_>, own: &Mac, bssid: &Mac) -> bool {
    frame.kind == TYPE_DATA
        && frame.flags & (TO_DS | FROM_DS) == FROM_DS
        && frame.addr2 == *bssid
        && (frame.addr1 == *own || is_group(&frame.addr1))
}

#[cfg(test)]
mod tests {
    use super::*;

    const AP: Mac = [0x02, 0xaa, 0xaa, 0xaa, 0xaa, 0x01];
    const STA: Mac = [0x02, 0x55, 0x55, 0x55, 0x55, 0x02];

    fn announce() -> Announce {
        Announce {
            bssid: AP,
            ssid: b"DIRECT-ab-Phone".to_vec(),
            channel: 44,
            beacon_interval: 100,
            rsn: Rsn::wpa2_personal(),
        }
    }

    #[test]
    fn a_beacon_reads_as_the_network_it_announces() {
        let beacon = announce().beacon(7, 123_456);
        let frame = Frame::parse(&beacon).unwrap();
        assert_eq!((frame.addr1, frame.addr2, frame.sequence), (BROADCAST, AP, 7));
        let bss = Bss::parse(&frame, 40).unwrap();
        assert_eq!(bss.bssid, AP);
        assert_eq!(bss.ssid, b"DIRECT-ab-Phone");
        assert_eq!(bss.channel, 44);
        assert_eq!(bss.beacon_interval, 100);
        assert_eq!(bss.capability & CAP_PRIVACY, CAP_PRIVACY);
        assert_eq!(bss.rsn, Some(Rsn::wpa2_personal()));
        assert_eq!(bss.rsne, Some(Rsn::wpa2_personal().to_element()));
        assert!(bss.wmm && bss.ht);
        // A probe response reads the same way.
        let response = announce().probe_response(&STA, 8, 0);
        assert_eq!(Bss::parse(&Frame::parse(&response).unwrap(), 44).unwrap().ssid, bss.ssid);
    }

    #[test]
    fn a_beacon_without_channel_takes_the_one_it_was_heard_on_and_a_bad_rsn_makes_it_unusable() {
        let mut body = vec![0; 8];
        body.extend_from_slice(&[100, 0, 0x11, 0]);
        ie::push(&mut body, ie::SSID, b"x");
        ie::push(&mut body, ie::RSN, &[1, 0, 0, 0x0f]);
        ie::push(&mut body, ie::TIM, &[0, 3, 0, 0]);
        let beacon = management(BEACON, &BROADCAST, &AP, &AP, 0, &body);
        let bss = Bss::parse(&Frame::parse(&beacon).unwrap(), 6).unwrap();
        assert_eq!(bss.channel, 6);
        assert_eq!(bss.dtim_period, 3);
        assert_eq!(Bss::parse(&Frame::parse(&announce().beacon(0, 0)).unwrap(), 44).unwrap().dtim_period, 1);
        assert!(bss.rsne.is_some() && bss.rsn.is_none());
        // A beacon without an SSID, or one cut before its elements, is not a network.
        let short = management(BEACON, &BROADCAST, &AP, &AP, 0, &[0; 11]);
        assert!(Bss::parse(&Frame::parse(&short).unwrap(), 6).is_none());
        let no_ssid = management(BEACON, &BROADCAST, &AP, &AP, 0, &[0; 12]);
        assert!(Bss::parse(&Frame::parse(&no_ssid).unwrap(), 6).is_none());
    }

    #[test]
    fn a_channel_that_cannot_be_the_network_s_gives_way_to_the_one_it_was_heard_on() {
        let on = |announced: u8, heard_on: u8| {
            let beacon = Announce { channel: announced, ..announce() }.beacon(0, 0);
            Bss::parse(&Frame::parse(&beacon).unwrap(), heard_on).unwrap().channel
        };
        // Heard on the channel beside its own.
        assert_eq!((on(6, 5), on(40, 36)), (6, 40));
        // No channel at all, or one of the other band.
        assert_eq!((on(0, 6), on(15, 6), on(255, 6), on(38, 36)), (6, 6, 6, 36));
        assert_eq!((on(149, 6), on(11, 149)), (6, 149));
    }

    #[test]
    fn probe_requests_say_what_they_look_for() {
        let probe = probe_request(&STA, b"DIRECT-ab-Phone", 44, 1);
        let frame = Frame::parse(&probe).unwrap();
        assert_eq!((frame.addr1, frame.addr2, frame.addr3), (BROADCAST, STA, BROADCAST));
        assert_eq!(probe_request_ssid(&frame), Some(&b"DIRECT-ab-Phone"[..]));
        assert_eq!(probe_request_ssid(&Frame::parse(&probe_request(&STA, b"", 6, 2)).unwrap()), Some(&b""[..]));
    }

    #[test]
    fn authentication_and_association_round_trip() {
        let auth = Auth { algorithm: 0, transaction: 1, status: 0 };
        let bytes = auth.frame(&AP, &STA, &AP, 3);
        assert_eq!(Auth::parse(&Frame::parse(&bytes).unwrap()), Some(auth));
        let bss = Bss::parse(&Frame::parse(&announce().beacon(0, 0)).unwrap(), 44).unwrap();
        let request = AssocRequest::for_network(&bss, &Rsn::wpa2_personal());
        let bytes = request.frame(&STA, &AP, 44, 4);
        let read = AssocRequest::parse(&Frame::parse(&bytes).unwrap()).unwrap();
        assert_eq!(read, request);
        assert_eq!(read.rsne, Some(Rsn::wpa2_personal().to_element()));
        assert!(request.rates.iter().all(|r| !ie::is_selector(*r)) && !request.rates.is_empty());
        let response = AssocResponse { capability: CAP_ESS | CAP_PRIVACY, status: STATUS_SUCCESS, aid: 1, wmm: true };
        let bytes = response.frame(&STA, &AP, 44, 5);
        assert_eq!(AssocResponse::parse(&Frame::parse(&bytes).unwrap()), Some(response));
        let bye = goodbye(false, &STA, &AP, &AP, 6, REASON_LEAVING);
        assert_eq!(reason(&Frame::parse(&bye).unwrap()), Some(REASON_LEAVING));
        assert!(Frame::parse(&goodbye(true, &STA, &AP, &AP, 6, 8)).unwrap().is_management(DISASSOC));
    }

    /// A 5 GHz network with spectrum management, extended capabilities, basic rates 6/12/24 and an HT selector: our
    /// request takes its rates and bits, leaves the selector out, adds power capability and supported channels.
    #[test]
    fn an_association_request_follows_the_network() {
        let mut body = vec![0; 8];
        body.extend_from_slice(&[100, 0]);
        body.extend_from_slice(&(CAP_ESS | CAP_PRIVACY | CAP_SPECTRUM_MGMT).to_le_bytes());
        ie::push(&mut body, ie::SSID, b"Example hotspot 0001");
        ie::push(&mut body, ie::RATES, &[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c, 0xff]);
        ie::push(&mut body, ie::DS_PARAMS, &[149]);
        let mut rsn = Rsn::wpa2_personal();
        rsn.capabilities = 0x000c;
        body.extend(rsn.to_element());
        body.extend(ie::ht_capabilities());
        ie::push(&mut body, ie::EXT_CAPABILITIES, &[4, 0, 0, 0, 0, 0, 0, 0x40]);
        body.extend(ie::wmm_information());
        let beacon = management(BEACON, &BROADCAST, &AP, &AP, 0, &body);
        let bss = Bss::parse(&Frame::parse(&beacon).unwrap(), 149).unwrap();
        let chosen = bss.rsn.as_ref().unwrap().choose_for_station().unwrap();
        let bytes = AssocRequest::for_network(&bss, &chosen).frame(&STA, &AP, 149, 1);
        let frame = Frame::parse(&bytes).unwrap();
        let ies = &frame.body[4..];
        // ESS, Spectrum Management and Privacy as the hotspot has them (its capability was 0x8331).
        assert_eq!(u16::from_le_bytes([frame.body[0], frame.body[1]]), CAP_ESS | CAP_PRIVACY | CAP_SPECTRUM_MGMT);
        assert_eq!(ie::find(ies, ie::RATES), Some(&[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c][..]));
        assert_eq!(ie::find(ies, ie::POWER_CAPABILITY), Some(&[0, 20][..]));
        assert_eq!(ie::find(ies, ie::SUPPORTED_CHANNELS), Some(&[36, 8, 100, 12, 149, 5][..]));
        assert_eq!(Rsn::parse(ie::find(ies, ie::RSN).unwrap()).unwrap().capabilities, 0x000c);
        assert!(ie::find(ies, ie::HT_CAPABILITIES).is_some() && ie::has_wmm(ies));
        assert!(ie::find(ies, ie::EXT_CAPABILITIES).is_none(), "no element of zeros");
        // In the order of 9.3.3.6.
        let order: Vec<u8> = ie::elements(ies).map(|(id, _)| id).collect();
        assert_eq!(
            order,
            vec![
                ie::SSID,
                ie::RATES,
                ie::POWER_CAPABILITY,
                ie::SUPPORTED_CHANNELS,
                ie::RSN,
                ie::HT_CAPABILITIES,
                ie::VENDOR
            ]
        );
        // An open network gets no Privacy bit.
        let mut open = bss.clone();
        open.capability &= !CAP_PRIVACY;
        assert_eq!(AssocRequest::for_network(&open, &chosen).capability & CAP_PRIVACY, 0);
        assert_eq!(status_name(45), "invalid RSNE capabilities");
        assert_eq!(reason_name(15), "4-way handshake timeout");
    }

    #[test]
    fn data_frames_carry_ethernet_both_ways() {
        let dst = [0x02, 0x33, 0x33, 0x33, 0x33, 0x03];
        let up = data(Direction::ToAp, &AP, &STA, &dst, 9, None, 0x0800, b"ip packet");
        let frame = Frame::parse(&up).unwrap();
        assert_eq!((frame.addr1, frame.addr2, frame.addr3), (AP, STA, dst));
        assert_eq!(ethernet(&frame), Some((STA, dst, 0x0800, b"ip packet".to_vec())));
        let down = data(Direction::FromAp, &AP, &dst, &STA, 10, Some(5), 0x888e, b"eapol");
        let frame = Frame::parse(&down).unwrap();
        assert_eq!(frame.tid, Some(5));
        assert!(is_for_station(&frame, &STA, &AP));
        assert!(!is_for_station(&frame, &dst, &AP));
        assert_eq!(ethernet(&frame), Some((dst, STA, 0x888e, b"eapol".to_vec())));
        // A null function is not data with a body; neither is a frame without LLC/SNAP.
        assert!(!Frame::parse(&null_function(&AP, &STA, 1)).unwrap().is_data());
        let mut raw = data(Direction::FromAp, &AP, &dst, &STA, 11, None, 0x0800, b"x");
        raw[24] = 0;
        assert_eq!(ethernet(&Frame::parse(&raw).unwrap()), None);
    }

    #[test]
    fn every_prefix_of_a_frame_is_read_without_a_panic() {
        let frames = [
            announce().beacon(1, 2),
            probe_request(&STA, b"abc", 6, 3),
            Auth { algorithm: 0, transaction: 2, status: 0 }.frame(&STA, &AP, &AP, 1),
            AssocResponse { capability: 1, status: 0, aid: 1, wmm: false }.frame(&STA, &AP, 6, 2),
            data(Direction::FromAp, &AP, &STA, &STA, 1, Some(1), 0x0800, b"payload"),
        ];
        for bytes in frames {
            for len in 0..=bytes.len() {
                if let Some(frame) = Frame::parse(&bytes[..len]) {
                    let _ = Bss::parse(&frame, 1);
                    let _ = Auth::parse(&frame);
                    let _ = AssocRequest::parse(&frame);
                    let _ = AssocResponse::parse(&frame);
                    let _ = reason(&frame);
                    let _ = ethernet(&frame);
                    let _ = probe_request_ssid(&frame);
                }
            }
        }
    }
}
