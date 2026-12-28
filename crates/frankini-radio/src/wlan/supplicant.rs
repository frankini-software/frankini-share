// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The supplicant's side of the 4-way handshake and of the group-key handshake (IEEE 802.11-2020, 12.7.6 and
//! 12.7.7), for AKM 2 with CCMP-128.
//!
//! Message 1 (ANonce) → message 2 (SNonce, our RSN element, MIC) → message 3 (ANonce again, the AP's RSN element and
//! the GTK, wrapped; MIC) → message 4 (MIC), then the keys are installed. Later the AP may send a new GTK in group
//! message 1, answered by group message 2.
//!
//! The protections against key reinstallation (KRACK, Vanhoef and Piessens, CCS 2017) and against downgrades:
//! - The replay counter of a frame with a MIC must be greater than the last one accepted, and it is accepted only
//!   once the MIC matched. Message 1 has no MIC and changes nothing but the temporary PTK.
//! - A message 1 derives a temporary PTK; only a message 3 whose MIC matches it makes it the PTK. A message 1 that
//!   comes between two messages 3 cannot change the key a message 3 installs.
//! - A key is installed once. A retransmitted message 3 for the PTK in place is answered with message 4 and installs
//!   nothing; a GTK equal to the one in place is not installed again (so its replay counter is not reset).
//! - The RSN element in message 3 must be byte for byte the one the AP announced in its beacon or probe response;
//!   otherwise the handshake ends (someone in between changed what was offered).
//! - The SNonce is fresh for each handshake (from the caller's random source).

use zeroize::Zeroizing;

use super::eapol::{info, mic_input, parse_key_data, Gtk, Igtk, KeyFrame, Output, Refusal};
use super::keys::{self, Akm, Ptk, NONCE_LEN, PMK_LEN};
use super::Mac;

/// The key length field of messages 1 and 3 for CCMP-128.
const CCMP_KEY_LEN: u16 = 16;

/// What is checked of a frame from the authenticator before anything else: key descriptor version 2, Ack set,
/// neither Request, Error nor SMK.
const FROM_AUTHENTICATOR_FORBIDDEN: u16 = info::REQUEST | info::ERROR | info::SMK;

/// The supplicant of one association.
pub struct Supplicant {
    pmk: Zeroizing<[u8; PMK_LEN]>,
    aa: Mac,
    spa: Mac,
    /// Our RSN element as sent in the association request: it goes in message 2.
    own_rsne: Vec<u8>,
    /// The AP's RSN element from its beacon or probe response: message 3 must carry the same.
    ap_rsne: Vec<u8>,
    snonce: Option<[u8; NONCE_LEN]>,
    /// Whether the next message 1 starts a new handshake (and takes a new SNonce).
    renew_snonce: bool,
    anonce: Option<[u8; NONCE_LEN]>,
    tptk: Option<Ptk>,
    ptk: Option<Ptk>,
    /// The ANonce of the PTK in place, to recognise a retransmitted message 3.
    ptk_anonce: Option<[u8; NONCE_LEN]>,
    /// The replay counter of the last frame whose MIC matched.
    last_counter: Option<u64>,
    gtk: Option<Gtk>,
    igtk: Option<Igtk>,
    akm: Akm,
    /// Whether management frame protection was negotiated: message 3 must then carry an IGTK.
    pmf: bool,
    complete: bool,
}

impl std::fmt::Debug for Supplicant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Supplicant")
            .field("complete", &self.complete)
            .field("last_counter", &self.last_counter)
            .finish_non_exhaustive()
    }
}

/// The kinds of frames an authenticator sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Message {
    One,
    Three,
    GroupOne,
}

fn classify(key: &KeyFrame, akm: Akm) -> Result<Message, Refusal> {
    if key.info & info::VERSION_MASK != akm.descriptor_version() {
        return Err(Refusal::Ignored("a key descriptor version other than the AKM's"));
    }
    if key.info & FROM_AUTHENTICATOR_FORBIDDEN != 0 || !key.has(info::ACK) {
        return Err(Refusal::Ignored("not a message an authenticator sends"));
    }
    let pairwise = key.has(info::PAIRWISE);
    let protected = info::MIC | info::SECURE | info::ENCRYPTED;
    if pairwise && key.info & (info::MIC | info::INSTALL | info::SECURE | info::ENCRYPTED) == 0 {
        Ok(Message::One)
    } else if pairwise && key.has(protected | info::INSTALL) {
        Ok(Message::Three)
    } else if !pairwise && key.has(protected) && !key.has(info::INSTALL) {
        Ok(Message::GroupOne)
    } else {
        Err(Refusal::Ignored("an unexpected combination of key information bits"))
    }
}

impl Supplicant {
    /// A supplicant between the AP `aa` and us (`spa`), with the PMK, our RSN element (as in the association
    /// request) and the AP's (as in its beacon or probe response), both whole elements.
    pub fn new(pmk: &[u8; PMK_LEN], aa: Mac, spa: Mac, own_rsne: Vec<u8>, ap_rsne: Vec<u8>) -> Supplicant {
        Supplicant::with_akm(pmk, aa, spa, own_rsne, ap_rsne, Akm::Psk, false)
    }

    /// The same for an AKM (its descriptor version, PTK and MIC), and with management frame protection (`pmf`:
    /// the IGTK from message 3 is required and installed).
    pub fn with_akm(
        pmk: &[u8; PMK_LEN],
        aa: Mac,
        spa: Mac,
        own_rsne: Vec<u8>,
        ap_rsne: Vec<u8>,
        akm: Akm,
        pmf: bool,
    ) -> Supplicant {
        Supplicant {
            pmk: Zeroizing::new(*pmk),
            aa,
            spa,
            own_rsne,
            ap_rsne,
            snonce: None,
            renew_snonce: true,
            anonce: None,
            tptk: None,
            ptk: None,
            ptk_anonce: None,
            last_counter: None,
            gtk: None,
            igtk: None,
            akm,
            pmf,
            complete: false,
        }
    }

    /// Whether the 4-way handshake finished (the PTK and a GTK are installed).
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Takes an EAPOL frame from the authenticator. `random` fills a buffer with random bytes (for the SNonce).
    pub fn receive(&mut self, frame: &[u8], random: &mut dyn FnMut(&mut [u8])) -> Result<Vec<Output>, Refusal> {
        let key = KeyFrame::parse(frame).map_err(|_| Refusal::Ignored("not an EAPOL-Key frame"))?;
        match classify(&key, self.akm)? {
            Message::One => self.message_1(&key, random),
            Message::Three => self.message_3(frame, &key),
            Message::GroupOne => self.group_message_1(frame, &key),
        }
    }

    fn check_counter(&self, key: &KeyFrame) -> Result<(), Refusal> {
        match self.last_counter {
            Some(last) if key.replay_counter <= last => Err(Refusal::Ignored("a replay counter already used")),
            _ => Ok(()),
        }
    }

    fn message_1(&mut self, key: &KeyFrame, random: &mut dyn FnMut(&mut [u8])) -> Result<Vec<Output>, Refusal> {
        self.check_counter(key)?;
        if key.key_length != CCMP_KEY_LEN {
            return Err(Refusal::Ignored("message 1 for another cipher than CCMP-128"));
        }
        if self.renew_snonce || self.snonce.is_none() {
            let mut snonce = [0u8; NONCE_LEN];
            random(&mut snonce);
            self.snonce = Some(snonce);
            self.renew_snonce = false;
        }
        let snonce = self.snonce.expect("set just above");
        self.anonce = Some(key.nonce);
        let tptk = self.akm.derive_ptk(&self.pmk, &self.aa, &self.spa, &key.nonce, &snonce);
        let mut reply = KeyFrame::new(
            key.version,
            self.akm.descriptor_version() | info::PAIRWISE | info::MIC,
            0,
            key.replay_counter,
        );
        reply.nonce = snonce;
        reply.key_data = self.own_rsne.clone();
        reply.mic = self.akm.mic(&tptk.kck, &reply.encode(true));
        self.tptk = Some(tptk);
        Ok(vec![Output::Send(reply.encode(false))])
    }

    fn message_3(&mut self, frame: &[u8], key: &KeyFrame) -> Result<Vec<Output>, Refusal> {
        self.check_counter(key)?;
        if key.key_length != CCMP_KEY_LEN {
            return Err(Refusal::Ignored("message 3 for another cipher than CCMP-128"));
        }
        // The PTK it confirms: the temporary one of the last message 1, or the one in place for a retransmission.
        let fresh = self.tptk.is_some() && self.anonce == Some(key.nonce);
        let retransmitted = !fresh && self.ptk.is_some() && self.ptk_anonce == Some(key.nonce);
        let candidate = if fresh {
            self.tptk.as_ref()
        } else if retransmitted {
            self.ptk.as_ref()
        } else {
            return Err(Refusal::Ignored("message 3 with another ANonce than message 1"));
        }
        .expect("checked above");
        let input = mic_input(frame).ok_or(Refusal::Ignored("not an EAPOL-Key frame"))?;
        if !self.akm.mic_matches(&candidate.kck, &input, &key.mic) {
            return Err(Refusal::Ignored("message 3's MIC does not match"));
        }
        self.last_counter = Some(key.replay_counter);
        let data = keys::unwrap(&candidate.kek, &key.key_data)
            .map_err(|_| Refusal::Fatal("message 3's key data does not unwrap"))?;
        let data = parse_key_data(&data).map_err(|_| Refusal::Fatal("message 3's key data cannot be read"))?;
        if data.rsn_elements.first() != Some(&self.ap_rsne) {
            return Err(Refusal::Fatal("the RSN element of message 3 is not the one the AP announced"));
        }
        let gtk = data.gtk.clone().ok_or(Refusal::Fatal("message 3 carries no GTK"))?;
        let igtk = data.igtk.clone();
        if self.pmf && igtk.is_none() {
            return Err(Refusal::Fatal("message 3 carries no IGTK although management frame protection was agreed"));
        }
        let version = self.akm.descriptor_version();
        let mut reply =
            KeyFrame::new(key.version, version | info::PAIRWISE | info::MIC | info::SECURE, 0, key.replay_counter);
        reply.mic = self.akm.mic(&candidate.kck, &reply.encode(true));
        let mut out = vec![Output::Send(reply.encode(false))];
        if fresh {
            let ptk = self.tptk.take().expect("fresh");
            out.push(Output::InstallPtk(Zeroizing::new(ptk.tk)));
            self.ptk = Some(ptk);
            self.ptk_anonce = Some(key.nonce);
            self.renew_snonce = true;
        }
        self.take_gtk(gtk, key.rsc_pn(), &mut out);
        if let (true, Some(igtk)) = (self.pmf, igtk) {
            self.take_igtk(igtk, &mut out);
        }
        if !self.complete {
            self.complete = true;
            out.push(Output::Complete);
        }
        Ok(out)
    }

    fn group_message_1(&mut self, frame: &[u8], key: &KeyFrame) -> Result<Vec<Output>, Refusal> {
        let Some(ptk) = self.ptk.as_ref() else {
            return Err(Refusal::Ignored("a group message before the 4-way handshake"));
        };
        self.check_counter(key)?;
        let input = mic_input(frame).ok_or(Refusal::Ignored("not an EAPOL-Key frame"))?;
        if !self.akm.mic_matches(&ptk.kck, &input, &key.mic) {
            return Err(Refusal::Ignored("group message 1's MIC does not match"));
        }
        self.last_counter = Some(key.replay_counter);
        let data = keys::unwrap(&ptk.kek, &key.key_data)
            .map_err(|_| Refusal::Ignored("group message 1's key data does not unwrap"))?;
        let data = parse_key_data(&data).map_err(|_| Refusal::Ignored("group message 1's key data cannot be read"))?;
        let gtk = data.gtk.ok_or(Refusal::Ignored("group message 1 carries no GTK"))?;
        let mut reply =
            KeyFrame::new(key.version, self.akm.descriptor_version() | info::MIC | info::SECURE, 0, key.replay_counter);
        reply.mic = self.akm.mic(&ptk.kck, &reply.encode(true));
        let mut out = vec![Output::Send(reply.encode(false))];
        self.take_gtk(gtk, key.rsc_pn(), &mut out);
        if let (true, Some(igtk)) = (self.pmf, data.igtk) {
            self.take_igtk(igtk, &mut out);
        }
        Ok(out)
    }

    /// Installs `igtk` unless it is the one in place (the same key and id: not again, so its IPN is not reset).
    fn take_igtk(&mut self, igtk: Igtk, out: &mut Vec<Output>) {
        let same = self.igtk.as_ref().is_some_and(|known| known.id == igtk.id && known.key == igtk.key);
        if !same {
            self.igtk = Some(igtk.clone());
            out.push(Output::InstallIgtk(igtk));
        }
    }

    /// Installs `gtk` unless it is the one in place.
    fn take_gtk(&mut self, gtk: Gtk, rsc: u64, out: &mut Vec<Output>) {
        if self.gtk.as_ref() != Some(&gtk) {
            self.gtk = Some(gtk.clone());
            out.push(Output::InstallGtk { gtk, rsc });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wlan::authenticator::Authenticator;

    pub(crate) const AA: Mac = [0x02, 0xaa, 0xaa, 0xaa, 0xaa, 0x01];
    pub(crate) const SPA: Mac = [0x02, 0x55, 0x55, 0x55, 0x55, 0x02];

    /// The RSN element of WPA2-Personal with CCMP: version 1, group CCMP, one pairwise CCMP, one AKM PSK, no
    /// capabilities.
    pub(crate) fn rsne() -> Vec<u8> {
        vec![48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0]
    }

    pub(crate) fn counter_random() -> impl FnMut(&mut [u8]) {
        let mut next = 0u8;
        move |buf: &mut [u8]| {
            for b in buf {
                next = next.wrapping_add(37);
                *b = next;
            }
        }
    }

    fn pair(passphrase: &[u8], ap_passphrase: &[u8]) -> (Supplicant, Authenticator) {
        let pmk = keys::psk(passphrase, b"DIRECT-ab").unwrap();
        let ap_pmk = keys::psk(ap_passphrase, b"DIRECT-ab").unwrap();
        let gtk = Gtk { id: 1, tx: true, key: vec![0x47; 16] };
        let supplicant = Supplicant::new(&pmk, AA, SPA, rsne(), rsne());
        let authenticator = Authenticator::new(&ap_pmk, AA, SPA, rsne(), rsne(), gtk, 41, &mut counter_random());
        (supplicant, authenticator)
    }

    fn sent(outputs: &[Output]) -> Vec<u8> {
        outputs
            .iter()
            .find_map(|o| match o {
                Output::Send(frame) => Some(frame.clone()),
                _ => None,
            })
            .expect("a frame to send")
    }

    fn tk_of(outputs: &[Output]) -> Option<[u8; 16]> {
        outputs.iter().find_map(|o| match o {
            Output::InstallPtk(tk) => Some(**tk),
            _ => None,
        })
    }

    fn gtk_of(outputs: &[Output]) -> Option<(Gtk, u64)> {
        outputs.iter().find_map(|o| match o {
            Output::InstallGtk { gtk, rsc } => Some((gtk.clone(), *rsc)),
            _ => None,
        })
    }

    /// A real WPA2-PSK handshake captured for iwd's unit tests (`unit/test-eapol.c`, `eapol_wpa2_handshake_test`:
    /// SSID "TestWPA", passphrase "EasilyGuessedPassword", AA 02:00:00:00:00:00, SPA 02:00:00:00:01:00; iwd 3.12 as
    /// Debian ships it). Only the frames' bytes are taken (data, not code). Given message 1 and the capture's SNonce,
    /// our message 2 must be the captured one byte for byte (EAPOL version, key information, key length 0, replay
    /// counter, SNonce, MIC, RSN element); given message 3, our message 4 too. This checks the MIC framing and the
    /// PTK against another implementation, not only against our own authenticator.
    const M1: [u8; 99] = [
        0x02, 0x03, 0x00, 0x5f, 0x02, 0x00, 0x8a, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x2b,
        0x58, 0x52, 0xb8, 0x8e, 0x4c, 0xa3, 0x4d, 0xc5, 0x99, 0xed, 0x20, 0x2c, 0x63, 0x95, 0x7c, 0x53, 0x5e, 0x3e,
        0xfa, 0x92, 0x89, 0x87, 0x34, 0x11, 0x12, 0x7c, 0xba, 0xf3, 0x58, 0x84, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    const M2: [u8; 119] = [
        0x02, 0x03, 0x00, 0x73, 0x02, 0x01, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x72,
        0x7c, 0x65, 0x6c, 0x5e, 0xd6, 0x42, 0xd7, 0xf4, 0x7f, 0x48, 0x43, 0x51, 0xd8, 0x08, 0x94, 0x51, 0x18, 0xda,
        0x6a, 0x49, 0x33, 0xac, 0x7e, 0x29, 0x3f, 0x2f, 0x2a, 0xc0, 0x88, 0x34, 0x8c, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7d, 0x7c, 0x45, 0x98, 0x9f, 0x49, 0x2b, 0x4a, 0x36,
        0x58, 0x35, 0x29, 0x28, 0x2d, 0x8f, 0xed, 0x00, 0x14, 0x30, 0x12, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,
    ];
    const M3: [u8; 155] = [
        0x02, 0x03, 0x00, 0x97, 0x02, 0x13, 0xca, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x2b,
        0x58, 0x52, 0xb8, 0x8e, 0x4c, 0xa3, 0x4d, 0xc5, 0x99, 0xed, 0x20, 0x2c, 0x63, 0x95, 0x7c, 0x53, 0x5e, 0x3e,
        0xfa, 0x92, 0x89, 0x87, 0x34, 0x11, 0x12, 0x7c, 0xba, 0xf3, 0x58, 0x84, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x62, 0x6a, 0x57, 0x76, 0xc7, 0x33, 0xbf, 0xc0,
        0x71, 0xde, 0x62, 0xeb, 0xf7, 0xa7, 0xc5, 0x00, 0x38, 0x14, 0xdd, 0x52, 0x80, 0x3d, 0xc8, 0x3d, 0xf7, 0xba,
        0x7e, 0xb6, 0x48, 0x29, 0x6d, 0x65, 0x0e, 0x88, 0xcc, 0xc8, 0xdd, 0x67, 0x62, 0x04, 0xa2, 0xc7, 0xc1, 0xf2,
        0x65, 0x0b, 0xca, 0xf9, 0x6b, 0x66, 0xf5, 0xb4, 0x3d, 0x99, 0x26, 0xad, 0xc5, 0xce, 0x18, 0xc0, 0xa9, 0x9b,
        0xe5, 0x0e, 0x50, 0x85, 0x84, 0xb1, 0x57, 0xe3, 0x7a, 0x5e, 0x0f,
    ];
    const M4: [u8; 99] = [
        0x02, 0x03, 0x00, 0x5f, 0x02, 0x03, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x0f, 0x34, 0x23, 0x49, 0xf0, 0x85, 0x03, 0xe5,
        0xfc, 0x54, 0xb7, 0x2c, 0xb5, 0x32, 0x66, 0x00, 0x00,
    ];

    #[test]
    fn our_messages_2_and_4_match_a_captured_handshake_byte_for_byte() {
        let pmk = keys::psk(b"EasilyGuessedPassword", b"TestWPA").unwrap();
        assert_eq!(
            pmk.to_vec(),
            crate::wlan::keys::hex("bf9aa3155300125e7a5ebb2a549f8cd4edab8ee12e94bfc24b3357ad049665d9")
        );
        let aa = [0x02, 0, 0, 0, 0, 0];
        let spa = [0x02, 0, 0, 0, 0x01, 0];
        // Our RSN element is the one the capture's message 2 carries (in its key data).
        let m2 = KeyFrame::parse(&M2).unwrap();
        let own_rsne = m2.key_data.clone();
        // The AP's, from the capture's message 3 once unwrapped.
        let m1 = KeyFrame::parse(&M1).unwrap();
        let ptk = Ptk::derive(&pmk, &aa, &spa, &m1.nonce, &m2.nonce);
        let m3 = KeyFrame::parse(&M3).unwrap();
        let data = keys::unwrap(&ptk.kek, &m3.key_data).unwrap();
        let ap_rsne = crate::wlan::eapol::parse_key_data(&data).unwrap().rsn_elements[0].clone();
        let mut supplicant = Supplicant::new(&pmk, aa, spa, own_rsne, ap_rsne);
        let snonce = m2.nonce;
        let mut random = move |buf: &mut [u8]| buf.copy_from_slice(&snonce[..buf.len()]);
        let ours = supplicant.receive(&M1, &mut random).unwrap();
        assert_eq!(sent(&ours), M2.to_vec(), "message 2");
        let ours = supplicant.receive(&M3, &mut random).unwrap();
        assert_eq!(sent(&ours), M4.to_vec(), "message 4");
        assert!(tk_of(&ours).is_some() && gtk_of(&ours).is_some());
    }

    /// WPA3-Personal's handshake: AKM 8 (descriptor version 0, KDF-SHA-256, AES-128-CMAC) with management frame
    /// protection, the IGTK carried in message 3 and installed once.
    #[test]
    fn an_akm_8_handshake_with_pmf_installs_the_same_keys_and_the_igtk() {
        let pmk = [0x3c; 32];
        let igtk = Igtk { id: 4, ipn: 7, key: vec![0x91; 16] };
        let gtk = Gtk { id: 1, tx: true, key: vec![0x47; 16] };
        let mut s = Supplicant::with_akm(&pmk, AA, SPA, rsne(), rsne(), Akm::Sae, true);
        let mut a = Authenticator::new(&pmk, AA, SPA, rsne(), rsne(), gtk, 0, &mut counter_random())
            .with_akm(Akm::Sae, Some(igtk.clone()));
        let mut random = counter_random();
        let m1 = a.start();
        assert_eq!(KeyFrame::parse(&m1).unwrap().info & info::VERSION_MASK, 0);
        let m2 = sent(&s.receive(&m1, &mut random).unwrap());
        let m3 = sent(&a.receive(&m2).unwrap());
        let out = s.receive(&m3, &mut random).unwrap();
        let installed: Vec<Igtk> =
            out.iter().filter_map(|o| if let Output::InstallIgtk(i) = o { Some(i.clone()) } else { None }).collect();
        assert_eq!(installed, vec![igtk]);
        let station_tk = tk_of(&out).unwrap();
        assert_eq!(tk_of(&a.receive(&sent(&out)).unwrap()), Some(station_tk));
        // The keys differ from AKM 2's with the same nonces: the PTK and MIC really follow the AKM.
        let m2_bytes = KeyFrame::parse(&m2).unwrap();
        let m1_bytes = KeyFrame::parse(&m1).unwrap();
        let sha1_ptk = Ptk::derive(&pmk, &AA, &SPA, &m1_bytes.nonce, &m2_bytes.nonce);
        let sha256_ptk = Ptk::derive_sha256(&pmk, &AA, &SPA, &m1_bytes.nonce, &m2_bytes.nonce);
        assert_ne!(sha1_ptk.tk, sha256_ptk.tk);
        assert_eq!(sha256_ptk.tk, station_tk);
    }

    #[test]
    fn with_pmf_a_message_3_without_igtk_ends_the_handshake_and_a_wrong_version_is_dropped() {
        let pmk = [0x3c; 32];
        let gtk = Gtk { id: 1, tx: true, key: vec![0x47; 16] };
        let mut s = Supplicant::with_akm(&pmk, AA, SPA, rsne(), rsne(), Akm::Sae, true);
        let mut a = Authenticator::new(&pmk, AA, SPA, rsne(), rsne(), gtk.clone(), 0, &mut counter_random())
            .with_akm(Akm::Sae, None);
        let mut random = counter_random();
        let m2 = sent(&s.receive(&a.start(), &mut random).unwrap());
        let m3 = sent(&a.receive(&m2).unwrap());
        assert_eq!(
            s.receive(&m3, &mut random).unwrap_err(),
            Refusal::Fatal("message 3 carries no IGTK although management frame protection was agreed")
        );
        // An AKM 2 authenticator's message 1 (version 2) is not an AKM 8 supplicant's.
        let mut s = Supplicant::with_akm(&pmk, AA, SPA, rsne(), rsne(), Akm::Sae, true);
        let mut psk = Authenticator::new(&pmk, AA, SPA, rsne(), rsne(), gtk, 0, &mut counter_random());
        assert!(matches!(s.receive(&psk.start(), &mut random), Err(Refusal::Ignored(_))));
    }

    #[test]
    fn a_full_handshake_installs_the_same_keys_on_both_sides() {
        let (mut s, mut a) = pair(b"correct horse", b"correct horse");
        let mut random = counter_random();
        let m1 = a.start();
        let m2 = sent(&s.receive(&m1, &mut random).unwrap());
        let m3 = sent(&a.receive(&m2).unwrap());
        let out = s.receive(&m3, &mut random).unwrap();
        let m4 = sent(&out);
        let station_tk = tk_of(&out).unwrap();
        let (gtk, rsc) = gtk_of(&out).unwrap();
        assert_eq!((gtk.id, gtk.key.as_slice(), rsc), (1, &[0x47u8; 16][..], 41));
        assert!(matches!(out.last(), Some(Output::Complete)));
        assert!(s.is_complete());
        let out = a.receive(&m4).unwrap();
        assert_eq!(tk_of(&out), Some(station_tk));
        assert!(a.is_complete());
    }

    #[test]
    fn a_wrong_passphrase_never_gets_past_message_2() {
        let (mut s, mut a) = pair(b"correct horse", b"wrong horse!");
        let m2 = sent(&s.receive(&a.start(), &mut counter_random()).unwrap());
        assert_eq!(a.receive(&m2).unwrap_err(), Refusal::Ignored("message 2's MIC does not match"));
        assert!(!a.is_complete() && !s.is_complete());
    }

    #[test]
    fn a_retransmitted_message_3_is_answered_but_installs_nothing() {
        let (mut s, mut a) = pair(b"correct horse", b"correct horse");
        let mut random = counter_random();
        let m2 = sent(&s.receive(&a.start(), &mut random).unwrap());
        let m3 = sent(&a.receive(&m2).unwrap());
        let first = s.receive(&m3, &mut random).unwrap();
        assert!(tk_of(&first).is_some());
        // Message 4 was lost: the AP sends message 3 again with a higher counter.
        let again = a.retransmit().unwrap();
        let out = s.receive(&again, &mut random).unwrap();
        assert!(matches!(out.as_slice(), [Output::Send(_)]), "{out:?}");
        assert!(a.receive(&sent(&out)).is_ok());
        // The very same message 3 replayed (same counter) is dropped.
        assert_eq!(s.receive(&again, &mut random).unwrap_err(), Refusal::Ignored("a replay counter already used"));
    }

    #[test]
    fn a_message_1_between_two_messages_3_cannot_change_the_installed_key() {
        // The KRACK sequence: M1, M2, M3 (installed), then a forged or replayed M1 with another ANonce, then the
        // retransmitted M3. The M3 must not install a key derived from the new ANonce, nor reinstall the old one.
        let (mut s, mut a) = pair(b"correct horse", b"correct horse");
        let mut random = counter_random();
        let m1 = a.start();
        let m2 = sent(&s.receive(&m1, &mut random).unwrap());
        let m3 = sent(&a.receive(&m2).unwrap());
        let installed = tk_of(&s.receive(&m3, &mut random).unwrap()).unwrap();
        let mut forged = KeyFrame::parse(&m1).unwrap();
        forged.nonce = [0x99; 32];
        forged.replay_counter = 100;
        let _ = s.receive(&forged.encode(false), &mut random).unwrap();
        let again = a.retransmit().unwrap();
        let out = s.receive(&again, &mut random).unwrap();
        assert!(tk_of(&out).is_none(), "a key was installed again");
        assert!(gtk_of(&out).is_none(), "the GTK was installed again");
        assert_eq!(a.receive(&sent(&out)).ok().and_then(|o| tk_of(&o)), Some(installed));
    }

    #[test]
    fn a_changed_rsn_element_in_message_3_ends_the_handshake() {
        let pmk = keys::psk(b"correct horse", b"DIRECT-ab").unwrap();
        // The beacon said CCMP; message 3 says something else (here: capabilities changed).
        let mut altered = rsne();
        let last = altered.len() - 1;
        altered[last] = 0x80;
        let mut s = Supplicant::new(&pmk, AA, SPA, rsne(), rsne());
        let mut a = Authenticator::new(
            &pmk,
            AA,
            SPA,
            altered,
            rsne(),
            Gtk { id: 1, tx: true, key: vec![1; 16] },
            0,
            &mut counter_random(),
        );
        let mut random = counter_random();
        let m2 = sent(&s.receive(&a.start(), &mut random).unwrap());
        let m3 = sent(&a.receive(&m2).unwrap());
        assert_eq!(
            s.receive(&m3, &mut random).unwrap_err(),
            Refusal::Fatal("the RSN element of message 3 is not the one the AP announced")
        );
    }

    #[test]
    fn our_rsn_element_must_reach_the_authenticator_unchanged() {
        let pmk = keys::psk(b"correct horse", b"DIRECT-ab").unwrap();
        let mut other = rsne();
        other[21] = 0x0c;
        let mut s = Supplicant::new(&pmk, AA, SPA, other, rsne());
        let mut a = Authenticator::new(
            &pmk,
            AA,
            SPA,
            rsne(),
            rsne(),
            Gtk { id: 1, tx: true, key: vec![1; 16] },
            0,
            &mut counter_random(),
        );
        let m2 = sent(&s.receive(&a.start(), &mut counter_random()).unwrap());
        assert!(matches!(a.receive(&m2), Err(Refusal::Fatal(_))));
    }

    #[test]
    fn a_tampered_message_3_is_dropped_and_changes_nothing() {
        let (mut s, mut a) = pair(b"correct horse", b"correct horse");
        let mut random = counter_random();
        let m2 = sent(&s.receive(&a.start(), &mut random).unwrap());
        let m3 = sent(&a.receive(&m2).unwrap());
        let mut tampered = m3.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(s.receive(&tampered, &mut random).unwrap_err(), Refusal::Ignored("message 3's MIC does not match"));
        // The genuine one, with the same counter, still works: the counter moved only for a matching MIC.
        assert!(tk_of(&s.receive(&m3, &mut random).unwrap()).is_some());
    }

    #[test]
    fn a_new_group_key_is_installed_once() {
        let (mut s, mut a) = pair(b"correct horse", b"correct horse");
        let mut random = counter_random();
        let m2 = sent(&s.receive(&a.start(), &mut random).unwrap());
        let m4 = sent(&s.receive(&sent(&a.receive(&m2).unwrap()), &mut random).unwrap());
        a.receive(&m4).unwrap();
        let g1 = a.rekey_group(Gtk { id: 2, tx: true, key: vec![0x77; 16] }, 0).unwrap();
        let out = s.receive(&g1, &mut random).unwrap();
        let (gtk, _) = gtk_of(&out).unwrap();
        assert_eq!((gtk.id, gtk.key.as_slice()), (2, &[0x77u8; 16][..]));
        assert!(a.receive(&sent(&out)).is_ok());
        // The same GTK again in a new group message: answered, not reinstalled.
        let g1 = a.rekey_group(Gtk { id: 2, tx: true, key: vec![0x77; 16] }, 0).unwrap();
        let out = s.receive(&g1, &mut random).unwrap();
        assert!(gtk_of(&out).is_none());
        // Replayed: dropped.
        assert!(s.receive(&g1, &mut random).is_err());
    }

    #[test]
    fn a_group_message_before_the_handshake_is_dropped() {
        let (mut s, mut a) = pair(b"correct horse", b"correct horse");
        let mut random = counter_random();
        let m2 = sent(&s.receive(&a.start(), &mut random).unwrap());
        // The authenticator now has a PTK, the supplicant only a temporary one.
        a.receive(&m2).unwrap();
        let mut g1 = KeyFrame::new(2, info::VERSION_2 | info::ACK | info::MIC | info::SECURE | info::ENCRYPTED, 0, 9);
        g1.key_data = vec![0; 24];
        assert_eq!(
            s.receive(&g1.encode(false), &mut random).unwrap_err(),
            Refusal::Ignored("a group message before the 4-way handshake")
        );
    }

    #[test]
    fn messages_an_authenticator_does_not_send_are_dropped() {
        let (mut s, _) = pair(b"correct horse", b"correct horse");
        let mut random = counter_random();
        for bits in [
            info::VERSION_2 | info::PAIRWISE,                             // no Ack
            1 | info::PAIRWISE | info::ACK,                               // version 1 (TKIP)
            info::VERSION_2 | info::PAIRWISE | info::ACK | info::REQUEST, // a request
            info::VERSION_2 | info::PAIRWISE | info::ACK | info::INSTALL, // install without a MIC
            info::VERSION_2 | info::ACK | info::MIC,                      // group, not secure
        ] {
            let frame = KeyFrame::new(2, bits, 16, 1).encode(false);
            assert!(matches!(s.receive(&frame, &mut random), Err(Refusal::Ignored(_))), "{bits:#x}");
        }
        assert!(s.receive(&[1, 0, 0, 0], &mut random).is_err());
        assert!(!s.is_complete());
    }
}
