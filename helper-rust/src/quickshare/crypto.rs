// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The cryptographic building blocks of Quick Share's secure channel.
//!
//! Every constant and rule here was checked against Google's own UKEY2 and SecureMessage sources
//! (C++ and Java). Where Google's code does something that looks
//! unusual (the key agreement result is hashed, coordinates carry a sign byte, the HKDF has a single
//! block) it is reproduced exactly, because a phone will not interoperate with a "cleaner" variant.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use prost::Message;
use sha2::{Digest, Sha256};

use super::proto::securemessage::{EcP256PublicKey, GenericPublicKey, PublicKeyType};

type HmacSha256 = Hmac<Sha256>;

/// The only value of UKEY2's `next_protocol` that Google's implementation accepts.
pub const NEXT_PROTOCOL: &str = "AES_256_CBC-HMAC_SHA256";

pub(super) const UKEY2_AUTH_SALT: &[u8] = b"UKEY2 v1 auth";
pub(super) const UKEY2_NEXT_SALT: &[u8] = b"UKEY2 v1 next";

/// Salt of the per-direction key derivation: SHA-256("D2D").
pub(super) const D2D_SALT: [u8; 32] = [
    0x82, 0xAA, 0x55, 0xA0, 0xD3, 0x97, 0xF8, 0x83, 0x46, 0xCA, 0x1C, 0xEE, 0x8D, 0x39, 0x09, 0xB9, 0x5F, 0x13, 0xFA,
    0x7D, 0xEB, 0x1D, 0x4A, 0xB3, 0x83, 0x76, 0xB8, 0x25, 0x6D, 0xA8, 0x55, 0x10,
];

/// Salt of the encryption and signing key derivation inside a secure message:
/// SHA-256("SecureMessage").
pub(super) const SECURE_MESSAGE_SALT: [u8; 32] = [
    0xBF, 0x9D, 0x2A, 0x53, 0xC6, 0x36, 0x16, 0xD7, 0x5D, 0xB0, 0xA7, 0x16, 0x5B, 0x91, 0xC1, 0xEF, 0x73, 0xE5, 0x37,
    0xF2, 0x42, 0x74, 0x05, 0xFA, 0x23, 0x61, 0x0A, 0x4B, 0xE6, 0x57, 0x64, 0x2E,
];

/// Largest encoded coordinate of a P-256 point: 32 bytes plus the sign byte.
const MAX_ENCODED_COORDINATE: usize = 33;
const COORDINATE_BYTES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// The operating system could not provide random numbers.
    Random,
    /// A public key was malformed or not a point on the curve.
    InvalidPublicKey,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random => f.write_str("no secure randomness available"),
            Self::InvalidPublicKey => f.write_str("invalid public key"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// `N` random bytes from the operating system.
pub fn random<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;
    Ok(bytes)
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC accepts a key of any length, so this cannot fail.
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Checks an HMAC-SHA256 tag in constant time.
pub fn hmac_sha256_verify(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.verify_slice(tag).is_ok()
}

/// Google's HKDF-SHA256: a single block, so the output is always 32 bytes. Extract is
/// `HMAC(salt, ikm)` and expand is `HMAC(prk, info || 0x01)`, which is standard HKDF with an output
/// length of 32.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac_sha256(salt, ikm);
    let mut expand_input = Vec::with_capacity(info.len() + 1);
    expand_input.extend_from_slice(info);
    expand_input.push(0x01);
    hmac_sha256(&prk, &expand_input)
}

/// The four-digit code both users compare, from the 32-byte authentication string (Google's
/// `TokenToFourDigitString`). Bytes count as **signed**, as in the Java code it was ported from.
pub fn pin(auth_string: &[u8]) -> String {
    const MODULO: i32 = 9973;
    const MULTIPLIER: i32 = 31;
    let (mut hash, mut multiplier) = (0i32, 1i32);
    for &byte in auth_string {
        hash = (hash + i32::from(byte as i8) * multiplier) % MODULO;
        multiplier = (multiplier * MULTIPLIER) % MODULO;
    }
    format!("{:04}", hash.abs())
}

/// A fresh P-256 key pair.
pub fn generate_key_pair() -> Result<(SecretKey, PublicKey), CryptoError> {
    // A random 32-byte string is a valid scalar unless it is zero or above the group order, which
    // happens with a probability of about 2^-32; drawing again is the standard remedy.
    loop {
        let bytes = random::<32>()?;
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            let public = secret.public_key();
            return Ok((secret, public));
        }
    }
}

/// UKEY2's shared secret: the SHA-256 of the raw ECDH result (the x coordinate of the shared point).
pub fn shared_secret(secret: &SecretKey, peer: &PublicKey) -> [u8; 32] {
    let agreement = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    Sha256::digest(agreement.raw_secret_bytes()).into()
}

/// The `public_key` bytes of a UKEY2 message: a serialized `GenericPublicKey` of type EC_P256.
pub fn encode_public_key(key: &PublicKey) -> Vec<u8> {
    let point = key.to_sec1_point(false);
    // An uncompressed point is 0x04, x, y; the point at infinity cannot be a public key.
    let (Some(x), Some(y)) = (point.x(), point.y()) else {
        unreachable!("a public key is never the point at infinity")
    };
    GenericPublicKey {
        r#type: PublicKeyType::EcP256 as i32,
        ec_p256_public_key: Some(EcP256PublicKey { x: encode_coordinate(x), y: encode_coordinate(y) }),
        rsa2048_public_key: None,
        dh2048_public_key: None,
    }
    .encode_to_vec()
}

/// Parses the `public_key` bytes of a UKEY2 message, rejecting anything that is not a valid P-256
/// point.
pub fn decode_public_key(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
    let generic = GenericPublicKey::decode(bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    if generic.r#type != PublicKeyType::EcP256 as i32 {
        return Err(CryptoError::InvalidPublicKey);
    }
    let coordinates = generic.ec_p256_public_key.ok_or(CryptoError::InvalidPublicKey)?;
    let x = decode_coordinate(&coordinates.x)?;
    let y = decode_coordinate(&coordinates.y)?;

    let mut sec1 = Vec::with_capacity(1 + 2 * COORDINATE_BYTES);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    // Validates that the point is on the curve and is not the point at infinity.
    PublicKey::from_sec1_bytes(&sec1).map_err(|_| CryptoError::InvalidPublicKey)
}

/// Google's encoding of a coordinate: the minimal big-endian bytes, preceded by one `0x00` so the
/// number is positive in two's complement.
fn encode_coordinate(coordinate: &[u8]) -> Vec<u8> {
    let first_significant = coordinate.iter().position(|&byte| byte != 0).unwrap_or(coordinate.len());
    let mut encoded = Vec::with_capacity(1 + coordinate.len() - first_significant);
    encoded.push(0x00);
    encoded.extend_from_slice(&coordinate[first_significant..]);
    encoded
}

/// The inverse, with Google's validity rule: 1 to 33 bytes, and a 33-byte value must start with
/// `0x00`. Returns the coordinate as exactly 32 bytes.
fn decode_coordinate(encoded: &[u8]) -> Result<[u8; COORDINATE_BYTES], CryptoError> {
    let too_short = encoded.is_empty();
    let too_long = encoded.len() > MAX_ENCODED_COORDINATE;
    let bad_sign_byte = encoded.len() == MAX_ENCODED_COORDINATE && encoded[0] != 0;
    if too_short || too_long || bad_sign_byte {
        return Err(CryptoError::InvalidPublicKey);
    }
    // Leading zeros carry no value; what remains must fit in 32 bytes, which the length rule
    // above guarantees (at most 33 bytes, the first of them zero).
    let value = &encoded[encoded.len().saturating_sub(COORDINATE_BYTES)..];
    let mut coordinate = [0u8; COORDINATE_BYTES];
    coordinate[COORDINATE_BYTES - value.len()..].copy_from_slice(value);
    Ok(coordinate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }

    // --- constants, checked against what they are said to be ---

    #[test]
    fn the_d2d_salt_is_sha256_of_d2d() {
        assert_eq!(Sha256::digest(b"D2D").as_slice(), D2D_SALT);
        assert_eq!(
            D2D_SALT.to_vec(),
            hex("82AA55A0D397F88346CA1CEE8D3909B95F13FA7DEB1D4AB38376B8256DA85510"),
            "the value NearDrop documents"
        );
    }

    #[test]
    fn the_secure_message_salt_is_sha256_of_securemessage() {
        assert_eq!(Sha256::digest(b"SecureMessage").as_slice(), SECURE_MESSAGE_SALT);
        assert_eq!(
            SECURE_MESSAGE_SALT.to_vec(),
            hex("BF9D2A53C63616D75DB0A7165B91C1EF73E537F2427405FA23610A4BE657642E"),
            "the value NearDrop documents"
        );
    }

    // --- HKDF ---

    #[test]
    fn hkdf_matches_the_first_block_of_rfc_5869_test_case_1() {
        // RFC 5869, appendix A.1: IKM, salt and info below give an OKM that starts with these 32
        // bytes. Google's single-block HKDF is the first block of standard HKDF.
        let ikm = [0x0b; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        assert_eq!(
            hkdf(&ikm, &salt, &info).to_vec(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
        );
    }

    #[test]
    fn a_trailing_nul_in_the_salt_makes_no_difference() {
        // The C++ UKEY2 passes "UKEY2 v1 auth" with its NUL (14 bytes) and the Java without (13):
        // HMAC zero-pads a short key, so the two are the same key.
        let with_nul = [UKEY2_AUTH_SALT, &[0u8][..]].concat();
        assert_eq!(hkdf(b"secret", UKEY2_AUTH_SALT, b"info"), hkdf(b"secret", &with_nul, b"info"));
    }

    #[test]
    fn hmac_verification_accepts_only_the_right_tag() {
        let tag = hmac_sha256(b"key", b"data");
        assert!(hmac_sha256_verify(b"key", b"data", &tag));
        assert!(!hmac_sha256_verify(b"key", b"datb", &tag));
        assert!(!hmac_sha256_verify(b"kez", b"data", &tag));
        assert!(!hmac_sha256_verify(b"key", b"data", &tag[..31]));
        let mut flipped = tag;
        flipped[0] ^= 1;
        assert!(!hmac_sha256_verify(b"key", b"data", &flipped));
    }

    // --- the PIN ---

    #[test]
    fn the_pin_follows_googles_formula() {
        assert_eq!(pin(&[]), "0000");
        assert_eq!(pin(&[0x01]), "0001");
        assert_eq!(pin(&[0xff]), "0001", "0xff is -1 as a signed byte");
        assert_eq!(pin(&[0x80]), "0128", "0x80 is -128 as a signed byte");
        assert_eq!(pin(&[0x01, 0x01]), "0032", "1 + 1 * 31");
    }

    #[test]
    fn the_pin_of_32_bytes_matches_values_computed_independently() {
        // Computed with a separate implementation of the formula read in Google's source.
        let vector = hex("0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186");
        assert_eq!(pin(&vector), "7396");
        assert_eq!(pin(&[0xff; 32]), "6509");
    }

    // --- key agreement ---

    #[test]
    fn ecdh_matches_the_rfc_5903_p256_test_vector() {
        // RFC 5903, section 8.1 (256-bit random ECP group): two private keys and the shared x.
        let initiator =
            SecretKey::from_slice(&hex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433")).unwrap();
        let responder =
            SecretKey::from_slice(&hex("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53")).unwrap();
        let raw_x = hex("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");

        let from_initiator =
            p256::ecdh::diffie_hellman(initiator.to_nonzero_scalar(), responder.public_key().as_affine());
        let from_responder =
            p256::ecdh::diffie_hellman(responder.to_nonzero_scalar(), initiator.public_key().as_affine());
        assert_eq!(from_initiator.raw_secret_bytes().as_slice(), raw_x.as_slice());
        assert_eq!(from_responder.raw_secret_bytes().as_slice(), raw_x.as_slice());

        // UKEY2 hashes that value.
        let expected: [u8; 32] = Sha256::digest(&raw_x).into();
        assert_eq!(shared_secret(&initiator, &responder.public_key()), expected);
    }

    #[test]
    fn both_sides_compute_the_same_shared_secret() {
        let (secret_a, public_a) = generate_key_pair().unwrap();
        let (secret_b, public_b) = generate_key_pair().unwrap();
        assert_eq!(shared_secret(&secret_a, &public_b), shared_secret(&secret_b, &public_a));
    }

    // --- public keys on the wire ---

    #[test]
    fn a_public_key_round_trips() {
        for _ in 0..16 {
            let (_, public) = generate_key_pair().unwrap();
            assert_eq!(decode_public_key(&encode_public_key(&public)).unwrap(), public);
        }
    }

    #[test]
    fn encoded_coordinates_carry_a_leading_zero_byte() {
        let (_, public) = generate_key_pair().unwrap();
        let generic = GenericPublicKey::decode(encode_public_key(&public).as_slice()).unwrap();
        let coordinates = generic.ec_p256_public_key.unwrap();
        assert_eq!(generic.r#type, PublicKeyType::EcP256 as i32);
        for encoded in [&coordinates.x, &coordinates.y] {
            assert_eq!(encoded[0], 0, "the sign byte");
            assert!(encoded.len() <= 33 && encoded.len() >= 2);
        }
    }

    #[test]
    fn coordinates_use_the_minimal_form_plus_a_sign_byte() {
        let mut coordinate = [0u8; 32];
        coordinate[2] = 0x12;
        coordinate[31] = 0x34;
        // Two leading zero bytes are dropped, the sign byte is added: 0x00 + 30 bytes.
        let encoded = encode_coordinate(&coordinate);
        assert_eq!(encoded.len(), 31);
        assert_eq!(&encoded[..2], &[0x00, 0x12]);
        assert_eq!(decode_coordinate(&encoded).unwrap(), coordinate);

        // A full-width value with the top bit set gets the 33-byte form.
        let full = [0xff; 32];
        let encoded_full = encode_coordinate(&full);
        assert_eq!(encoded_full.len(), 33);
        assert_eq!(decode_coordinate(&encoded_full).unwrap(), full);
    }

    #[test]
    fn coordinates_are_decoded_by_googles_validity_rule() {
        assert!(decode_coordinate(&[]).is_err(), "empty");
        assert!(decode_coordinate(&[0u8; 34]).is_err(), "too long");
        let mut bad_sign = vec![0x01];
        bad_sign.extend_from_slice(&[0xaa; 32]);
        assert!(decode_coordinate(&bad_sign).is_err(), "33 bytes must start with 0x00");

        let mut padded = vec![0x00];
        padded.extend_from_slice(&[0xaa; 32]);
        assert_eq!(decode_coordinate(&padded).unwrap(), [0xaa; 32]);
        assert_eq!(decode_coordinate(&[0x07]).unwrap()[31], 0x07, "short values are padded to 32 bytes");
        assert_eq!(decode_coordinate(&[0xaa; 32]).unwrap(), [0xaa; 32], "32 bytes without a sign byte");
    }

    #[test]
    fn public_keys_that_are_not_valid_points_are_rejected() {
        let valid = GenericPublicKey::decode(encode_public_key(&generate_key_pair().unwrap().1).as_slice()).unwrap();
        let coordinates = valid.ec_p256_public_key.clone().unwrap();

        let encode = |generic: &GenericPublicKey| generic.encode_to_vec();
        let with = |x: Vec<u8>, y: Vec<u8>| GenericPublicKey {
            ec_p256_public_key: Some(EcP256PublicKey { x, y }),
            ..valid.clone()
        };

        // Not on the curve: the right x with a different y.
        assert!(decode_public_key(&encode(&with(coordinates.x.clone(), coordinates.x.clone()))).is_err());
        // The point (0, 0) is not on the curve either.
        assert!(decode_public_key(&encode(&with(vec![0], vec![0]))).is_err());
        // Wrong key type, missing key, and plain garbage.
        let wrong_type = GenericPublicKey { r#type: PublicKeyType::Rsa2048 as i32, ..valid.clone() };
        assert!(decode_public_key(&encode(&wrong_type)).is_err());
        let missing = GenericPublicKey { ec_p256_public_key: None, ..valid };
        assert!(decode_public_key(&encode(&missing)).is_err());
        assert!(decode_public_key(&[0xff, 0xff]).is_err());
        assert!(decode_public_key(&[]).is_err());
    }
}
