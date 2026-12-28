// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! WPA2-Personal's keys (IEEE 802.11-2020, 12.7.1): the PMK from the passphrase, the PTK from the PMK and the two
//! handshakes' addresses and nonces, the EAPOL-Key MIC, and the key wrap that protects the key data.
//!
//! Every secret lives in a [`Zeroizing`] buffer or a type that wipes itself when dropped.

use aes::Aes128;
use aes_kw::KwAes128;
use cmac::Cmac;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::Mac;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type CmacAes128 = Cmac<Aes128>;

/// PBKDF2's iterations for the PSK (12.7.1.3).
const PSK_ITERATIONS: u32 = 4096;

/// The length of the PMK, of a nonce, of the KCK, KEK and TK (CCMP-128) and of the MIC (AKM 2).
pub const PMK_LEN: usize = 32;
pub const NONCE_LEN: usize = 32;
pub const KCK_LEN: usize = 16;
pub const KEK_LEN: usize = 16;
pub const TK_LEN: usize = 16;
pub const MIC_LEN: usize = 16;

/// Why a key could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// A passphrase is 8 to 63 printable ASCII characters (32 to 126).
    BadPassphrase,
    /// An SSID is 1 to 32 bytes.
    BadSsid,
    /// Key data to wrap must be a multiple of 8 bytes and at least 16; wrapped data must be a multiple of 8 and at
    /// least 24.
    BadLength,
    /// The unwrapped data's integrity check failed: wrong KEK or altered data.
    Integrity,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KeyError::BadPassphrase => "a passphrase is 8 to 63 printable ASCII characters",
            KeyError::BadSsid => "an SSID is 1 to 32 bytes",
            KeyError::BadLength => "key data of a length that cannot be wrapped",
            KeyError::Integrity => "the key data's integrity check failed",
        })
    }
}

impl std::error::Error for KeyError {}

/// The PMK of WPA2-Personal: PBKDF2-HMAC-SHA1 of the passphrase, salted with the SSID, 4096 iterations, 256 bits
/// (Annex J.4.1).
pub fn psk(passphrase: &[u8], ssid: &[u8]) -> Result<Zeroizing<[u8; PMK_LEN]>, KeyError> {
    if !(8..=63).contains(&passphrase.len()) || passphrase.iter().any(|&b| !(32..=126).contains(&b)) {
        return Err(KeyError::BadPassphrase);
    }
    if ssid.is_empty() || ssid.len() > 32 {
        return Err(KeyError::BadSsid);
    }
    let mut pmk = Zeroizing::new([0u8; PMK_LEN]);
    pbkdf2::pbkdf2_hmac::<Sha1>(passphrase, ssid, PSK_ITERATIONS, pmk.as_mut());
    Ok(pmk)
}

/// HMAC-SHA1 of `parts`, one after the other.
fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The PRF of 12.7.1.2 (PRF-n with SHA-1): `out.len()` bytes of HMAC-SHA1(K, A || 0 || B || i), i = 0, 1, …
pub fn prf_sha1(key: &[u8], label: &[u8], data: &[u8], out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(20).enumerate() {
        let mut block = hmac_sha1(key, &[label, &[0], data, &[i as u8]]);
        chunk.copy_from_slice(&block[..chunk.len()]);
        block.zeroize();
    }
}

/// HMAC-SHA-256 of `parts`, one after the other.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The KDF of 12.7.1.6.2 with SHA-256 (KDF-SHA-256, "KDF-Hash-Length"): `out.len()` bytes of
/// HMAC-SHA-256(K, i || label || context || length), i = 1, 2, … and the length in bits, both 16-bit
/// little-endian. SAE's keys, the PTK of AKMs 6 and 8.
pub fn kdf_sha256(key: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let bits = (out.len() * 8) as u16;
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let mut block = hmac_sha256(key, &[&((i + 1) as u16).to_le_bytes(), label, context, &bits.to_le_bytes()]);
        chunk.copy_from_slice(&block[..chunk.len()]);
        block.zeroize();
    }
}

/// AES-128-CMAC (RFC 4493) of `parts`, one after the other: the EAPOL-Key MIC of AKMs 6 and 8, and BIP's MIC.
pub fn cmac_aes128(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = <CmacAes128 as hmac::KeyInit>::new(key.into());
    for part in parts {
        hmac::Mac::update(&mut mac, part);
    }
    hmac::Mac::finalize(mac).into_bytes().into()
}

/// The key management a handshake uses, and what follows from it for the 4-way handshake: the key descriptor
/// version, the PTK's derivation and the EAPOL-Key MIC (12.7.2, table 12-11; 12.7.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Akm {
    /// AKM 2, WPA2-Personal: version 2, PRF-SHA1, HMAC-SHA1-128.
    Psk,
    /// AKM 6, WPA2-Personal with SHA-256: version 3, KDF-SHA-256, AES-128-CMAC.
    PskSha256,
    /// AKM 8, WPA3-Personal (SAE): version 0 (AKM-defined), KDF-SHA-256, AES-128-CMAC.
    Sae,
}

impl Akm {
    /// The key descriptor version of its EAPOL-Key frames.
    pub fn descriptor_version(self) -> u16 {
        match self {
            Akm::Psk => 2,
            Akm::PskSha256 => 3,
            Akm::Sae => 0,
        }
    }

    pub fn derive_ptk(
        self,
        pmk: &[u8; PMK_LEN],
        aa: &Mac,
        spa: &Mac,
        anonce: &[u8; NONCE_LEN],
        snonce: &[u8; NONCE_LEN],
    ) -> Ptk {
        match self {
            Akm::Psk => Ptk::derive(pmk, aa, spa, anonce, snonce),
            Akm::PskSha256 | Akm::Sae => Ptk::derive_sha256(pmk, aa, spa, anonce, snonce),
        }
    }

    /// The MIC of an EAPOL frame (its MIC field zero).
    pub fn mic(self, kck: &[u8; KCK_LEN], frame: &[u8]) -> [u8; MIC_LEN] {
        match self {
            Akm::Psk => mic(kck, frame),
            Akm::PskSha256 | Akm::Sae => cmac_aes128(kck, &[frame]),
        }
    }

    /// Whether `expected` is the MIC of `frame`, compared in constant time.
    pub fn mic_matches(self, kck: &[u8; KCK_LEN], frame: &[u8], expected: &[u8]) -> bool {
        match self {
            Akm::Psk => mic_matches(kck, frame, expected),
            Akm::PskSha256 | Akm::Sae => {
                use p256::elliptic_curve::subtle::ConstantTimeEq;
                expected.len() == MIC_LEN && bool::from(cmac_aes128(kck, &[frame])[..].ct_eq(expected))
            }
        }
    }
}

/// The pairwise transient key of AKM 2 with CCMP-128 (12.7.1.3): KCK, KEK and TK, 384 bits in all.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Ptk {
    pub kck: [u8; KCK_LEN],
    pub kek: [u8; KEK_LEN],
    pub tk: [u8; TK_LEN],
}

impl std::fmt::Debug for Ptk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ptk(..)")
    }
}

impl Ptk {
    /// PRF-384(PMK, "Pairwise key expansion", Min(AA, SPA) || Max(AA, SPA) || Min(ANonce, SNonce) ||
    /// Max(ANonce, SNonce)).
    pub fn derive(pmk: &[u8; PMK_LEN], aa: &Mac, spa: &Mac, anonce: &[u8; NONCE_LEN], snonce: &[u8; NONCE_LEN]) -> Ptk {
        let (low_mac, high_mac) = if aa <= spa { (aa, spa) } else { (spa, aa) };
        let (low_nonce, high_nonce) = if anonce <= snonce { (anonce, snonce) } else { (snonce, anonce) };
        let mut data = [0u8; 6 + 6 + NONCE_LEN + NONCE_LEN];
        data[..6].copy_from_slice(low_mac);
        data[6..12].copy_from_slice(high_mac);
        data[12..44].copy_from_slice(low_nonce);
        data[44..].copy_from_slice(high_nonce);
        let mut out = Zeroizing::new([0u8; KCK_LEN + KEK_LEN + TK_LEN]);
        prf_sha1(pmk, b"Pairwise key expansion", &data, out.as_mut());
        let mut ptk = Ptk { kck: [0; KCK_LEN], kek: [0; KEK_LEN], tk: [0; TK_LEN] };
        ptk.kck.copy_from_slice(&out[..16]);
        ptk.kek.copy_from_slice(&out[16..32]);
        ptk.tk.copy_from_slice(&out[32..48]);
        ptk
    }

    /// The same keys from KDF-SHA-256 (AKMs 6 and 8: PSK-SHA256 and SAE; 12.7.1.6.3), with the same label and
    /// data.
    pub fn derive_sha256(
        pmk: &[u8; PMK_LEN],
        aa: &Mac,
        spa: &Mac,
        anonce: &[u8; NONCE_LEN],
        snonce: &[u8; NONCE_LEN],
    ) -> Ptk {
        let (low_mac, high_mac) = if aa <= spa { (aa, spa) } else { (spa, aa) };
        let (low_nonce, high_nonce) = if anonce <= snonce { (anonce, snonce) } else { (snonce, anonce) };
        let mut data = [0u8; 6 + 6 + NONCE_LEN + NONCE_LEN];
        data[..6].copy_from_slice(low_mac);
        data[6..12].copy_from_slice(high_mac);
        data[12..44].copy_from_slice(low_nonce);
        data[44..].copy_from_slice(high_nonce);
        let mut out = Zeroizing::new([0u8; KCK_LEN + KEK_LEN + TK_LEN]);
        kdf_sha256(pmk, b"Pairwise key expansion", &data, out.as_mut());
        let mut ptk = Ptk { kck: [0; KCK_LEN], kek: [0; KEK_LEN], tk: [0; TK_LEN] };
        ptk.kck.copy_from_slice(&out[..16]);
        ptk.kek.copy_from_slice(&out[16..32]);
        ptk.tk.copy_from_slice(&out[32..48]);
        ptk
    }
}

/// The MIC of an EAPOL-Key frame with key descriptor version 2: HMAC-SHA1 of the whole EAPOL frame (from the
/// protocol version on, its MIC field zero) truncated to 128 bits.
pub fn mic(kck: &[u8; KCK_LEN], frame: &[u8]) -> [u8; MIC_LEN] {
    let full = hmac_sha1(kck, &[frame]);
    let mut mic = [0u8; MIC_LEN];
    mic.copy_from_slice(&full[..MIC_LEN]);
    mic
}

/// Whether `expected` is the MIC of `frame` (whose MIC field is zero), compared in constant time.
pub fn mic_matches(kck: &[u8; KCK_LEN], frame: &[u8], expected: &[u8]) -> bool {
    let mut mac = HmacSha1::new_from_slice(kck).expect("HMAC takes a key of any length");
    mac.update(frame);
    expected.len() == MIC_LEN && mac.verify_truncated_left(expected).is_ok()
}

/// AES key wrap (RFC 3394) of `data` with the KEK: 8 bytes longer than `data`.
pub fn wrap(kek: &[u8; KEK_LEN], data: &[u8]) -> Result<Vec<u8>, KeyError> {
    if data.len() < 16 || !data.len().is_multiple_of(8) {
        return Err(KeyError::BadLength);
    }
    let kw = KwAes128::new(kek.into());
    let mut out = vec![0u8; data.len() + 8];
    kw.wrap_key(data, &mut out).map_err(|_| KeyError::BadLength)?;
    Ok(out)
}

/// AES key unwrap (RFC 3394) of `data` with the KEK.
pub fn unwrap(kek: &[u8; KEK_LEN], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    if data.len() < 24 || !data.len().is_multiple_of(8) {
        return Err(KeyError::BadLength);
    }
    let kw = KwAes128::new(kek.into());
    let mut out = Zeroizing::new(vec![0u8; data.len() - 8]);
    kw.unwrap_key(data, &mut out).map_err(|_| KeyError::Integrity)?;
    Ok(out)
}

#[cfg(test)]
pub(crate) fn hex(text: &str) -> Vec<u8> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6070: PBKDF2-HMAC-SHA1 itself, through the same crate the PSK uses.
    #[test]
    fn pbkdf2_matches_rfc_6070() {
        let mut out = [0u8; 20];
        pbkdf2::pbkdf2_hmac::<Sha1>(b"password", b"salt", 1, &mut out);
        assert_eq!(out.to_vec(), hex("0c60c80f961f0e71f3a9b524af6012062fe037a6"));
        pbkdf2::pbkdf2_hmac::<Sha1>(b"password", b"salt", 4096, &mut out);
        assert_eq!(out.to_vec(), hex("4b007901b765489abead49d926f721d065a429c1"));
        let mut long = [0u8; 25];
        pbkdf2::pbkdf2_hmac::<Sha1>(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            &mut long,
        );
        assert_eq!(long.to_vec(), hex("3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"));
    }

    /// IEEE 802.11-2020 Annex J.4.2, the three passphrase-to-PSK test cases.
    #[test]
    fn psk_matches_annex_j4() {
        assert_eq!(
            psk(b"password", b"IEEE").unwrap().to_vec(),
            hex("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e")
        );
        assert_eq!(
            psk(b"ThisIsAPassword", b"ThisIsASSID").unwrap().to_vec(),
            hex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af")
        );
        assert_eq!(
            psk(&[b'a'; 32], &[b'Z'; 32]).unwrap().to_vec(),
            hex("becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62")
        );
    }

    #[test]
    fn psk_refuses_what_is_not_a_passphrase_or_an_ssid() {
        assert_eq!(psk(b"short", b"x").unwrap_err(), KeyError::BadPassphrase);
        assert_eq!(psk(&[b'a'; 64], b"x").unwrap_err(), KeyError::BadPassphrase);
        assert_eq!(psk(b"tab\there!", b"x").unwrap_err(), KeyError::BadPassphrase);
        assert_eq!(psk("perché è così".as_bytes(), b"x").unwrap_err(), KeyError::BadPassphrase);
        assert_eq!(psk(b"password", b"").unwrap_err(), KeyError::BadSsid);
        assert_eq!(psk(b"password", &[0; 33]).unwrap_err(), KeyError::BadSsid);
    }

    /// Annex J.7.1: the pairwise key derivation with the PMK of test case 2 (CCMP: the TK is the PTK's last 128 bits;
    /// the KCK and KEK are the same as for TKIP, whose PRF-512 starts with the same bytes).
    #[test]
    fn ptk_matches_annex_j7() {
        let pmk: [u8; 32] = hex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af").try_into().unwrap();
        let aa = [0xa0, 0xa1, 0xa1, 0xa3, 0xa4, 0xa5];
        let spa = [0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5];
        let snonce: [u8; 32] =
            hex("c0c1c2c3c4c5c6c7c8c9d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5").try_into().unwrap();
        let anonce: [u8; 32] =
            hex("e0e1e2e3e4e5e6e7e8e9f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405").try_into().unwrap();
        let ptk = Ptk::derive(&pmk, &aa, &spa, &anonce, &snonce);
        assert_eq!(ptk.kck.to_vec(), hex("379f9852d0199236b94e407ce4c00ec8"));
        assert_eq!(ptk.kek.to_vec(), hex("47c9edc01c2c6e5b4910caddfb3e51a7"));
        assert_eq!(ptk.tk.to_vec(), hex("b2360c79e9710fdd58bea93deaf06599"));
        // The derivation does not depend on which side is which.
        assert!(Ptk::derive(&pmk, &spa, &aa, &snonce, &anonce) == ptk);
    }

    /// The same derivation with a capture's real addresses and nonces (iwd's unit tests, PTK test 3).
    #[test]
    fn ptk_matches_a_captured_handshake() {
        let pmk: [u8; 32] = hex("9e9988bde2cba74395c0289ffda07bc41ffa889a3309237a2240c934bcdc7ddb").try_into().unwrap();
        let aa = [0x00, 0x0c, 0x41, 0xd2, 0x94, 0xfb];
        let spa = [0x00, 0x0d, 0x3a, 0x26, 0x10, 0xfb];
        let snonce: [u8; 32] =
            hex("893ee551214557fff3c076ac977915a2060727038e9bea9b6619a5bab40f89c1").try_into().unwrap();
        let anonce: [u8; 32] =
            hex("dabdc104d457411aee338c00fa8a1f32abfc6cfb794360adce3afb5d159a51f6").try_into().unwrap();
        let ptk = Ptk::derive(&pmk, &aa, &spa, &anonce, &snonce);
        assert_eq!(ptk.kck.to_vec(), hex("ccbf97a82b5c51a44325a77e9bc57050"));
        assert_eq!(ptk.kek.to_vec(), hex("daec5438430f00eb893d84d8b4b4b5e8"));
        assert_eq!(ptk.tk.to_vec(), hex("19f4dce0cc5f2166e94fdb3eaf68eb76"));
    }

    /// RFC 3394, 4.1: 128 bits of key data wrapped with a 128-bit KEK.
    #[test]
    fn key_wrap_matches_rfc_3394() {
        let kek: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let data = hex("00112233445566778899aabbccddeeff");
        let wrapped = wrap(&kek, &data).unwrap();
        assert_eq!(wrapped, hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"));
        assert_eq!(unwrap(&kek, &wrapped).unwrap().to_vec(), data);
        let mut altered = wrapped.clone();
        altered[5] ^= 1;
        assert_eq!(unwrap(&kek, &altered).unwrap_err(), KeyError::Integrity);
        assert_eq!(unwrap(&kek, &wrapped[..16]).unwrap_err(), KeyError::BadLength);
        assert_eq!(unwrap(&kek, &wrapped[..23]).unwrap_err(), KeyError::BadLength);
        assert_eq!(wrap(&kek, &data[..12]).unwrap_err(), KeyError::BadLength);
    }

    /// RFC 2202's HMAC-SHA1 test case 1 for the MIC's HMAC, truncated as the MIC is; and the comparison.
    #[test]
    fn mic_is_truncated_hmac_sha1() {
        let kck = [0x0b; 16];
        // HMAC-SHA1 with a 20-byte key of 0x0b and "Hi There" is b617318655057264e28bc0b6fb378c8ef146be00; the
        // MIC's key is 16 bytes, so only the comparison with itself and a change are checked here.
        let m = mic(&kck, b"Hi There");
        assert!(mic_matches(&kck, b"Hi There", &m));
        assert!(!mic_matches(&kck, b"Hi there", &m));
        assert!(!mic_matches(&kck, b"Hi There", &m[..15]));
        assert_eq!(hmac_sha1(&[0x0b; 20], &[b"Hi There"]).to_vec(), hex("b617318655057264e28bc0b6fb378c8ef146be00"));
    }

    /// iwd's KDF-SHA-256 test case (unit/test-kdf-sha256.c, iwd 3.12): key "abc", label "KDF test", data "data".
    #[test]
    fn kdf_sha256_matches_iwds_vector() {
        let mut out = [0u8; 32];
        kdf_sha256(b"abc", b"KDF test", b"data", &mut out);
        assert_eq!(out.to_vec(), hex("9efd6eb02758cb7370a86f8a305375d41f8f21c2e47447f584f7d2291143d4d4"));
    }

    /// RFC 4493 section 4, AES-CMAC examples 1 to 4 (the empty message, 16, 40 and 64 bytes).
    #[test]
    fn cmac_matches_rfc_4493() {
        let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        let message = hex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        );
        assert_eq!(cmac_aes128(&key, &[]).to_vec(), hex("bb1d6929e95937287fa37d129b756746"));
        assert_eq!(cmac_aes128(&key, &[&message[..16]]).to_vec(), hex("070a16b46b4d4144f79bdd9dd04a287c"));
        assert_eq!(cmac_aes128(&key, &[&message[..40]]).to_vec(), hex("dfa66747de9ae63030ca32611497c827"));
        assert_eq!(
            cmac_aes128(&key, &[&message[..20], &message[20..]]).to_vec(),
            hex("51f0bebf7e3b9d92fc49741779363cfe")
        );
    }

    /// The PRF test vector of 802.11's Annex J.3 (PRF-512, key 0x0b x 20, "prefix", "Hi There").
    #[test]
    fn prf_matches_annex_j3() {
        let mut out = [0u8; 64];
        prf_sha1(&[0x0b; 20], b"prefix", b"Hi There", &mut out);
        assert_eq!(
            out.to_vec(),
            hex("bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a")
        );
    }
}
