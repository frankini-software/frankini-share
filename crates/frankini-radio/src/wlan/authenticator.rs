// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The authenticator's side of the 4-way handshake and of the group-key handshake (IEEE 802.11-2020, 12.7.6 and
//! 12.7.7), for AKM 2 with CCMP-128: what an access point of ours runs with each station that associates, and what
//! the station's tests talk to.
//!
//! It sends message 1, checks message 2 (MIC, and the station's RSN element against the one of its association
//! request), sends message 3 (our RSN element and the GTK, wrapped), and installs the PTK on message 4. Each message
//! sent takes a new replay counter; [`Authenticator::retransmit`] sends the last one again with the next counter, as
//! the caller's timer decides. A reply must carry the counter of the last message sent.

use zeroize::Zeroizing;

use super::eapol::{self, info, mic_input, parse_key_data, Gtk, Igtk, KeyFrame, Output, Refusal};
use super::keys::{self, Akm, Ptk, NONCE_LEN, PMK_LEN};
use super::Mac;

/// The EAPOL protocol version we send (802.1X-2004).
const EAPOL_VERSION: u8 = 2;
const CCMP_KEY_LEN: u16 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    SentMessage1,
    SentMessage3,
    Done,
    SentGroupMessage1,
}

/// The authenticator of one station.
pub struct Authenticator {
    pmk: Zeroizing<[u8; PMK_LEN]>,
    aa: Mac,
    spa: Mac,
    /// Our RSN element, as in our beacons: it goes in message 3.
    own_rsne: Vec<u8>,
    /// The station's RSN element from its association request: message 2 must carry the same.
    sta_rsne: Vec<u8>,
    anonce: [u8; NONCE_LEN],
    counter: u64,
    ptk: Option<Ptk>,
    gtk: Gtk,
    gtk_rsc: u64,
    /// The IGTK sent in message 3 and group messages when management frame protection is in use.
    igtk: Option<Igtk>,
    akm: Akm,
    state: State,
}

impl std::fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authenticator")
            .field("state", &self.state)
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl Authenticator {
    /// An authenticator for the station `spa` at our address `aa`, with the PMK, our RSN element, the station's (as
    /// it sent it in its association request), the GTK in use and the last PN sent with it. `random` gives the
    /// ANonce.
    // The 4-way handshake's inputs (IEEE 802.11 12.7.6), each a separate key, address, element or counter.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pmk: &[u8; PMK_LEN],
        aa: Mac,
        spa: Mac,
        own_rsne: Vec<u8>,
        sta_rsne: Vec<u8>,
        gtk: Gtk,
        gtk_rsc: u64,
        random: &mut dyn FnMut(&mut [u8]),
    ) -> Authenticator {
        let mut anonce = [0u8; NONCE_LEN];
        random(&mut anonce);
        Authenticator {
            pmk: Zeroizing::new(*pmk),
            aa,
            spa,
            own_rsne,
            sta_rsne,
            anonce,
            counter: 0,
            ptk: None,
            gtk,
            gtk_rsc,
            igtk: None,
            akm: Akm::Psk,
            state: State::Idle,
        }
    }

    /// Uses `akm` (its descriptor version, PTK and MIC) and, with `igtk`, management frame protection: the IGTK goes
    /// in message 3 and in group messages.
    pub fn with_akm(mut self, akm: Akm, igtk: Option<Igtk>) -> Authenticator {
        self.akm = akm;
        self.igtk = igtk;
        self
    }

    /// Whether the station completed the 4-way handshake.
    pub fn is_complete(&self) -> bool {
        matches!(self.state, State::Done | State::SentGroupMessage1)
    }

    /// Message 1: the first frame of the handshake.
    pub fn start(&mut self) -> Vec<u8> {
        self.state = State::SentMessage1;
        self.message_1()
    }

    /// The last message again with the next replay counter, while an answer is awaited.
    pub fn retransmit(&mut self) -> Option<Vec<u8>> {
        match self.state {
            State::SentMessage1 => Some(self.message_1()),
            State::SentMessage3 => self.message_3().ok(),
            State::SentGroupMessage1 => self.group_message_1().ok(),
            State::Idle | State::Done => None,
        }
    }

    /// Sends a new GTK to the station that completed the handshake (group message 1).
    pub fn rekey_group(&mut self, gtk: Gtk, rsc: u64) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        self.gtk = gtk;
        self.gtk_rsc = rsc;
        self.state = State::SentGroupMessage1;
        self.group_message_1().ok()
    }

    fn next_counter(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn message_1(&mut self) -> Vec<u8> {
        let mut key = KeyFrame::new(
            EAPOL_VERSION,
            self.akm.descriptor_version() | info::PAIRWISE | info::ACK,
            CCMP_KEY_LEN,
            self.next_counter(),
        );
        key.nonce = self.anonce;
        key.encode(false)
    }

    /// Key data wrapped with the KEK, and a frame with the MIC.
    fn protected(
        &mut self,
        bits: u16,
        key_length: u16,
        nonce: [u8; NONCE_LEN],
        data: Vec<u8>,
    ) -> Result<Vec<u8>, Refusal> {
        let ptk = self.ptk.as_ref().ok_or(Refusal::Fatal("no PTK yet"))?;
        let wrapped =
            keys::wrap(&ptk.kek, &eapol::pad(data)).map_err(|_| Refusal::Fatal("the key data cannot be wrapped"))?;
        let kck = Zeroizing::new(ptk.kck);
        let bits = self.akm.descriptor_version() | info::ACK | info::MIC | info::SECURE | info::ENCRYPTED | bits;
        let mut key = KeyFrame::new(EAPOL_VERSION, bits, key_length, self.next_counter());
        key.nonce = nonce;
        key.rsc[..6].copy_from_slice(&self.gtk_rsc.to_le_bytes()[..6]);
        key.key_data = wrapped;
        key.mic = self.akm.mic(&kck, &key.encode(true));
        Ok(key.encode(false))
    }

    fn message_3(&mut self) -> Result<Vec<u8>, Refusal> {
        let mut data = self.own_rsne.clone();
        data.extend(eapol::gtk_kde(&self.gtk));
        if let Some(igtk) = &self.igtk {
            data.extend(eapol::igtk_kde(igtk));
        }
        self.protected(info::PAIRWISE | info::INSTALL, CCMP_KEY_LEN, self.anonce, data)
    }

    fn group_message_1(&mut self) -> Result<Vec<u8>, Refusal> {
        let mut data = eapol::gtk_kde(&self.gtk);
        if let Some(igtk) = &self.igtk {
            data.extend(eapol::igtk_kde(igtk));
        }
        self.protected(0, 0, [0; NONCE_LEN], data)
    }

    /// Takes an EAPOL frame from the station.
    pub fn receive(&mut self, frame: &[u8]) -> Result<Vec<Output>, Refusal> {
        let key = KeyFrame::parse(frame).map_err(|_| Refusal::Ignored("not an EAPOL-Key frame"))?;
        if key.info & info::VERSION_MASK != self.akm.descriptor_version() || key.has(info::ACK) || !key.has(info::MIC) {
            return Err(Refusal::Ignored("not a message a supplicant sends"));
        }
        if key.has(info::REQUEST) || key.has(info::ERROR) {
            return Err(Refusal::Ignored("a request from the supplicant (not supported)"));
        }
        if key.replay_counter != self.counter {
            return Err(Refusal::Ignored("not the replay counter of the last message sent"));
        }
        let input = mic_input(frame).ok_or(Refusal::Ignored("not an EAPOL-Key frame"))?;
        match self.state {
            State::SentMessage1 if key.has(info::PAIRWISE) && !key.has(info::SECURE) => {
                let ptk = self.akm.derive_ptk(&self.pmk, &self.aa, &self.spa, &self.anonce, &key.nonce);
                if !self.akm.mic_matches(&ptk.kck, &input, &key.mic) {
                    return Err(Refusal::Ignored("message 2's MIC does not match"));
                }
                let data =
                    parse_key_data(&key.key_data).map_err(|_| Refusal::Fatal("message 2's key data cannot be read"))?;
                if data.rsn_elements.first() != Some(&self.sta_rsne) {
                    return Err(Refusal::Fatal(
                        "the RSN element of message 2 is not the one of the association request",
                    ));
                }
                self.ptk = Some(ptk);
                self.state = State::SentMessage3;
                Ok(vec![Output::Send(self.message_3()?)])
            }
            State::SentMessage3 if key.has(info::PAIRWISE | info::SECURE) => {
                let ptk = self.ptk.as_ref().expect("set with message 3");
                if !self.akm.mic_matches(&ptk.kck, &input, &key.mic) {
                    return Err(Refusal::Ignored("message 4's MIC does not match"));
                }
                self.state = State::Done;
                Ok(vec![Output::InstallPtk(Zeroizing::new(ptk.tk)), Output::Complete])
            }
            State::SentGroupMessage1 if !key.has(info::PAIRWISE) && key.has(info::SECURE) => {
                let ptk = self.ptk.as_ref().expect("complete");
                if !self.akm.mic_matches(&ptk.kck, &input, &key.mic) {
                    return Err(Refusal::Ignored("group message 2's MIC does not match"));
                }
                self.state = State::Done;
                Ok(Vec::new())
            }
            _ => Err(Refusal::Ignored("a message out of turn")),
        }
    }
}
