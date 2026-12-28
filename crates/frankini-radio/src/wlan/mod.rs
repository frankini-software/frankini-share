// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The stick's Wi-Fi as a station or an access point of a WPA2- or WPA3-Personal network:
//! the protocol logic, with no USB and no firmware, driven on the stick through [`station::Radio`] ([`on_stick`]).
//!
//! - [`keys`]: the PSK from a passphrase (PBKDF2-SHA1), the PTK (PRF-SHA1), the EAPOL-Key MIC (HMAC-SHA1-128),
//!   AES key wrap of the key data.
//! - [`eapol`]: EAPOL-Key frames and the KDEs in their key data.
//! - [`ccmp`]: CCMP in software, with the packet number kept per key and checked per TID on receive.
//! - [`supplicant`] and [`authenticator`]: the 4-way handshake and the group-key handshake, both sides.
//! - [`ie`] and [`frames`]: 802.11 information elements (the RSN element above all) and frames (beacons, probes,
//!   authentication, association, data).
//! - [`station`]: scan, authentication, association, handshake, connected, as one state machine over [`station::Radio`].
//! - [`on_stick`]: that state machine on the stick ([`crate::stick::Stick::station`]), with the firmware's station role.
//!
//! - [`sae`] and [`bip`]: WPA3-Personal's SAE (group 19) and the integrity of group-addressed management frames
//!   (BIP-CMAC-128) under management frame protection.
//!
//! Spoken: pairwise and group CCMP-128 with AKM 8 (SAE, management frame protection required), AKM 2 (PSK, SHA-1;
//! with protection when the network requires it) or AKM 6 (PSK, SHA-256), chosen in that order
//! ([`ie::Rsn::choose`]). A network with TKIP, without CCMP, or whose management frame protection uses another
//! cipher than BIP-CMAC-128 is refused, never half-supported.
//!
//! Written from IEEE Std 802.11-2020 (clauses 9, 11.3, 12.4, 12.5.3, 12.5.4 and 12.7) and IEEE Std 802.1X-2010;
//! checked against the test vectors of 802.11's Annex J, RFC 3394 and RFC 6070. No code from Linux's mac80211,
//! cfg80211 or wpa_supplicant is used.

pub mod authenticator;
pub mod bip;
pub mod ccmp;
pub mod eapol;
pub mod frames;
pub mod ie;
pub mod keys;
pub mod on_stick;
pub mod sae;
pub mod station;
pub mod supplicant;

/// An IEEE 802 MAC address.
pub type Mac = [u8; 6];

/// The broadcast address.
pub const BROADCAST: Mac = [0xff; 6];

/// Whether `address` is a group (multicast or broadcast) address.
pub fn is_group(address: &Mac) -> bool {
    address[0] & 1 != 0
}

/// The ethertype of EAPOL (IEEE 802.1X).
pub const ETHERTYPE_EAPOL: u16 = 0x888e;
