// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What the layers below the AWDL node read in frames: AWDL action frames and their TLVs, the 802.11 elements a TLV
//! can carry, and the Block Ack action frames. One walk of the TLVs for every reader.

pub use frankini_radio::rx::AWDL_BSSID;
use owly_awdl::Sequence;

/// Where an AWDL action frame's TLVs start: MAC header, then category, OUI, type, version, subtype, reserved, two
/// timestamps.
pub const AWDL_TLVS: usize = 24 + 16;
/// The AWDL TLV of HT capabilities.
pub const TLV_HT_CAPABILITIES: u8 = 7;
/// The AWDL TLV that carries 802.11 elements.
pub const TLV_IEEE80211_CONTAINER: u8 = 17;
/// The 802.11 element of VHT capabilities.
pub const IE_VHT_CAPABILITIES: u8 = 191;

/// Block Ack action frames: their category, actions, and the statuses used here.
pub const CATEGORY_BLOCK_ACK: u8 = 3;
pub const ADDBA_REQUEST: u8 = 0;
pub const ADDBA_RESPONSE: u8 = 1;
pub const DELBA: u8 = 2;
pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_REQUEST_DECLINED: u16 = 37;
/// The TIDs a block-ack session can be for (802.11 TIDs 8-15 are traffic streams, not used here).
pub const MAX_TID: u8 = 7;

/// Whether `frame` is an AWDL action frame (management action, Apple's OUI, AWDL).
pub fn is_awdl_action(frame: &[u8]) -> bool {
    frame.first() == Some(&0xd0) && frame.get(24..29) == Some(&[127, 0x00, 0x17, 0xf2, 8][..])
}

/// The sender of a frame (address 2).
pub fn sender(frame: &[u8]) -> Option<[u8; 6]> {
    frame.get(10..16)?.try_into().ok()
}

/// The channel sequence an AWDL action frame announces, with its sender.
pub fn channel_sequence(frame: &[u8]) -> Option<([u8; 6], Sequence)> {
    if !is_awdl_action(frame) {
        return None;
    }
    let tlv = tlvs(frame).find(|tlv| tlv.kind == owly_awdl::tlv::kind::CHANNEL_SEQUENCE)?;
    Some((sender(frame)?, Sequence::parse(tlv.value(frame)).ok()?))
}

/// One TLV: its type, and where its value is in the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv {
    pub kind: u8,
    /// The value's first byte, and its length.
    pub at: usize,
    pub length: usize,
}

impl Tlv {
    pub fn value<'a>(&self, frame: &'a [u8]) -> &'a [u8] {
        &frame[self.at..self.at + self.length]
    }
}

/// The TLVs of an AWDL action frame, in order, as long as each fits in the frame.
pub struct Tlvs<'a> {
    frame: &'a [u8],
    at: usize,
}

/// The TLVs of `frame`, which must be an AWDL action frame ([`is_awdl_action`]).
pub fn tlvs(frame: &[u8]) -> Tlvs<'_> {
    Tlvs { frame, at: AWDL_TLVS }
}

impl Tlvs<'_> {
    /// Where the walk stands: after the last TLV that fit.
    pub fn position(&self) -> usize {
        self.at
    }

    /// The TLV header at the walk's position that runs past the frame, once the walk ended: its type and length.
    pub fn overrun(&self) -> Option<(u8, usize)> {
        let header = self.frame.get(self.at..self.at + 3)?;
        Some((header[0], usize::from(u16::from_le_bytes([header[1], header[2]]))))
    }
}

impl Iterator for Tlvs<'_> {
    type Item = Tlv;

    fn next(&mut self) -> Option<Tlv> {
        let header = self.frame.get(self.at..self.at + 3)?;
        let length = usize::from(u16::from_le_bytes([header[1], header[2]]));
        let at = self.at + 3;
        if at + length > self.frame.len() {
            return None;
        }
        self.at = at + length;
        Some(Tlv { kind: header[0], at, length })
    }
}

/// The 802.11 elements in `value` (a container TLV's): id and body, as long as each fits.
pub fn elements(value: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let (id, length) = (*value.get(at)?, usize::from(*value.get(at + 1)?));
        let body = value.get(at + 2..at + 2 + length)?;
        at += 2 + length;
        Some((id, body))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(tlvs: &[u8]) -> Vec<u8> {
        let mut f = vec![0xd0, 0, 0, 0];
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&[2; 6]);
        f.extend_from_slice(&AWDL_BSSID);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&[127, 0x00, 0x17, 0xf2, 8, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        f.extend_from_slice(tlvs);
        f
    }

    #[test]
    fn the_walk_stops_at_a_tlv_that_runs_past_the_frame() {
        let f = frame(&[21, 2, 0, 0x34, 1, 7, 9, 0, 1, 2]);
        assert!(is_awdl_action(&f));
        assert_eq!(sender(&f), Some([2; 6]));
        let mut walk = tlvs(&f);
        let first = walk.next().unwrap();
        assert_eq!((first.kind, first.value(&f)), (21, &[0x34, 1][..]));
        assert_eq!(walk.next(), None);
        assert_eq!(walk.position(), AWDL_TLVS + 5);
        assert_eq!(walk.overrun(), Some((7, 9)));
        let complete = frame(&[21, 2, 0, 0x34, 1, 0]);
        let mut walk = tlvs(&complete);
        assert_eq!(walk.by_ref().count(), 1);
        assert_eq!(walk.overrun(), None, "a byte too short for a header is no TLV");
    }

    #[test]
    fn elements_end_where_one_does_not_fit() {
        let value = [0xbf, 2, 0xaa, 0xbb, 0xdd, 1, 0xcc, 0x01, 9, 0];
        let found: Vec<(u8, &[u8])> = elements(&value).collect();
        assert_eq!(found, vec![(0xbf, &[0xaa, 0xbb][..]), (0xdd, &[0xcc][..])]);
    }
}
