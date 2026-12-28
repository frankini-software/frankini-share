// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! BIP-CMAC-128 (IEEE 802.11-2020, 12.5.4): the integrity of group-addressed robust management frames
//! (deauthentication, disassociation, robust action frames) once management frame protection is in use. The
//! frame ends with a Management MIC element (MMIE: element 76, length 16: key id, IPN, MIC), whose MIC is the first
//! 64 bits of AES-128-CMAC(IGTK, AAD || body with the MIC field zero), the AAD being the Frame Control (Retry,
//! Power Management and More Data masked) and the three addresses.
//!
//! [`BipKey`] keeps the last IPN accepted: a frame whose IPN is not greater is a replay.

use p256::elliptic_curve::subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::keys::cmac_aes128;

/// The MMIE's element id and length (BIP-CMAC-128).
pub const MMIE_ID: u8 = 76;
pub const MMIE_LEN: usize = 18;

/// Why a frame was not protected or not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BipError {
    /// Shorter than a management header with an MMIE, or not ending with an MMIE.
    NoMmie,
    /// Another key id than this key's.
    WrongKey,
    /// An IPN not greater than the last one accepted.
    Replay,
    /// The MIC does not match.
    Mic,
    /// Not a management frame, or one with the Protected bit set (unicast robust frames use CCMP instead).
    NotGroupManagement,
}

impl std::fmt::Display for BipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            BipError::NoMmie => "no MMIE at the end",
            BipError::WrongKey => "another IGTK id",
            BipError::Replay => "an IPN already seen",
            BipError::Mic => "the MIC does not match",
            BipError::NotGroupManagement => "not a management frame BIP protects",
        })
    }
}

/// The AAD of a management frame (12.5.4.3): FC with Retry, Power Management and More Data masked, A1, A2, A3.
fn aad(frame: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0] = frame[0];
    out[1] = frame[1] & !(0x08 | 0x10 | 0x20);
    out[2..].copy_from_slice(&frame[4..22]);
    out
}

fn is_management(frame: &[u8]) -> bool {
    frame.len() >= 24 && (frame[0] >> 2) & 3 == 0 && frame[1] & 0x40 == 0
}

/// Appends the MMIE to the management frame `frame` (MAC header and body, 24-byte header) with key id `key_id` and
/// IPN `ipn`.
pub fn protect(igtk: &[u8; 16], key_id: u16, ipn: u64, frame: &[u8]) -> Result<Vec<u8>, BipError> {
    if !is_management(frame) {
        return Err(BipError::NotGroupManagement);
    }
    let mut out = frame.to_vec();
    out.extend_from_slice(&[MMIE_ID, 16]);
    out.extend_from_slice(&key_id.to_le_bytes());
    out.extend_from_slice(&ipn.to_le_bytes()[..6]);
    out.extend_from_slice(&[0; 8]);
    let mic = cmac_aes128(igtk, &[&aad(frame), &out[24..]]);
    let at = out.len() - 8;
    out[at..].copy_from_slice(&mic[..8]);
    Ok(out)
}

/// The key id and IPN of a frame's MMIE.
pub fn mmie(frame: &[u8]) -> Result<(u16, u64), BipError> {
    if !is_management(frame) {
        return Err(BipError::NotGroupManagement);
    }
    if frame.len() < 24 + MMIE_LEN {
        return Err(BipError::NoMmie);
    }
    let element = &frame[frame.len() - MMIE_LEN..];
    if element[0] != MMIE_ID || element[1] != 16 {
        return Err(BipError::NoMmie);
    }
    let mut ipn = [0u8; 8];
    ipn[..6].copy_from_slice(&element[4..10]);
    Ok((u16::from_le_bytes([element[2], element[3]]), u64::from_le_bytes(ipn)))
}

/// An installed IGTK: its key, its id and the last IPN accepted.
pub struct BipKey {
    key: Zeroizing<[u8; 16]>,
    id: u16,
    last_ipn: u64,
}

impl std::fmt::Debug for BipKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BipKey").field("id", &self.id).field("last_ipn", &self.last_ipn).finish_non_exhaustive()
    }
}

impl BipKey {
    /// A key that accepts any IPN greater than `ipn` (the IGTK KDE's: the last one its sender used).
    pub fn new(key: &[u8; 16], id: u16, ipn: u64) -> BipKey {
        BipKey { key: Zeroizing::new(*key), id, last_ipn: ipn }
    }

    pub fn id(&self) -> u16 {
        self.id
    }

    /// Checks `frame`'s MMIE: the key id, the IPN against replays, the MIC; the IPN moves only when it matched.
    pub fn verify(&mut self, frame: &[u8]) -> Result<(), BipError> {
        let (id, ipn) = mmie(frame)?;
        if id != self.id {
            return Err(BipError::WrongKey);
        }
        if ipn <= self.last_ipn {
            return Err(BipError::Replay);
        }
        let mut body = frame[24..].to_vec();
        let at = body.len() - 8;
        let received = body[at..].to_vec();
        body[at..].fill(0);
        let mic = cmac_aes128(&self.key, &[&aad(frame), &body]);
        if !bool::from(mic[..8].ct_eq(&received)) {
            return Err(BipError::Mic);
        }
        self.last_ipn = ipn;
        Ok(())
    }

    /// Protects a frame of ours with the next IPN (an AP's side).
    pub fn protect(&mut self, frame: &[u8]) -> Result<Vec<u8>, BipError> {
        let out = protect(&self.key, self.id, self.last_ipn + 1, frame)?;
        self.last_ipn += 1;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wlan::keys::hex;

    /// IEEE 802.11-2012 M.9.1 (802.11-2020 J.9.1), BIP with a broadcast deauthentication frame: the IGTK, IPN 4,
    /// key id 4 and the frame as hostapd's `wlantest/test_vectors.c` (test_vector_bip) gives them; the MIC as the
    /// Task Group w's test vector submission (11-08/1368) gives it.
    #[test]
    fn protecting_matches_annex_m91() {
        let igtk: [u8; 16] = hex("4ea9543e09cf2b1eca66ffc58bdecbcf").try_into().unwrap();
        let frame = hex("c0000000ffffffffffff020000000000020000000000090002 00");
        let protected = protect(&igtk, 4, 4, &frame).unwrap();
        assert_eq!(protected[26..], hex("4c10 0400 040000000000 48dfbfa7b8278872")[..]);
        let mut key = BipKey::new(&igtk, 4, 3);
        key.verify(&protected).unwrap();
        // Again: a replay.
        assert_eq!(key.verify(&protected).unwrap_err(), BipError::Replay);
    }

    #[test]
    fn a_changed_frame_or_another_key_is_refused() {
        let igtk = [0x11; 16];
        let frame = hex("c0000000ffffffffffff020000000000020000000000090002 00");
        let protected = protect(&igtk, 4, 10, &frame).unwrap();
        // Masked bits may change; the reason, an address or the MIC may not.
        let mut retried = protected.clone();
        retried[1] |= 0x08;
        assert!(BipKey::new(&igtk, 4, 0).verify(&retried).is_ok());
        for at in [10, 24, protected.len() - 1] {
            let mut changed = protected.clone();
            changed[at] ^= 1;
            assert!(BipKey::new(&igtk, 4, 0).verify(&changed).is_err(), "byte {at}");
        }
        assert_eq!(BipKey::new(&igtk, 5, 0).verify(&protected).unwrap_err(), BipError::WrongKey);
        assert_eq!(BipKey::new(&[0x12; 16], 4, 0).verify(&protected).unwrap_err(), BipError::Mic);
        assert_eq!(BipKey::new(&igtk, 4, 0).verify(&frame).unwrap_err(), BipError::NoMmie);
        assert_eq!(protect(&igtk, 4, 1, &[0x08; 30]).unwrap_err(), BipError::NotGroupManagement);
        for len in 0..protected.len() {
            let _ = BipKey::new(&igtk, 4, 0).verify(&protected[..len]);
        }
    }

    #[test]
    fn an_ap_side_key_counts_its_ipns() {
        let igtk = [0x22; 16];
        let frame = hex("c0000000ffffffffffff020000000000020000000000090002 00");
        let mut ap = BipKey::new(&igtk, 4, 0);
        let mut station = BipKey::new(&igtk, 4, 0);
        let first = ap.protect(&frame).unwrap();
        let second = ap.protect(&frame).unwrap();
        assert_eq!(mmie(&first).unwrap(), (4, 1));
        assert_eq!(mmie(&second).unwrap(), (4, 2));
        station.verify(&second).unwrap();
        assert_eq!(station.verify(&first).unwrap_err(), BipError::Replay);
    }
}
