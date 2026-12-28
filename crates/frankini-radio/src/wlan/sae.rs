// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! SAE, the authentication of WPA3-Personal (IEEE 802.11-2020, 12.4), with ECC group 19 (NIST P-256) only: the
//! password element by hunting-and-pecking (12.4.4.2.2) or by hash-to-element (H2E, 12.4.4.2.3, with RFC 9380's
//! simplified SWU map), the commit and confirm exchange, anti-clogging tokens, and the PMK it yields for the
//! 4-way handshake with AKM 8.
//!
//! Each side picks `rand` and `mask`, sends `scalar = rand + mask` and `element = -mask·PWE`, and both reach
//! `K = rand·(peer-scalar·PWE + peer-element)`; from K's x coordinate come the KCK (for the confirm) and the PMK.
//! A commit whose scalar is 0, 1 or not below the group's order, whose element is not on the curve, or which is
//! our own sent back (a reflection) is refused.
//!
//! The hunting-and-pecking loop always runs its 40 iterations and keeps its choice with constant-time selects;
//! the field square root is the curve library's constant-time one. Secrets (the password, `rand`, `mask`, K, the
//! keys) are wiped when dropped.

use p256::elliptic_curve::bigint::{NonZero, U256};
use p256::elliptic_curve::ff::PrimeField;
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use p256::hash2curve::MapToCurve;
use p256::{AffinePoint, NistP256, ProjectivePoint, Scalar};
use primeorder::PrimeCurveParams;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::keys::{hmac_sha256, kdf_sha256};
use super::Mac;

type FieldElement = <NistP256 as p256::elliptic_curve::hazmat::FieldArithmetic>::FieldElement;

/// The finite cyclic group: 19, NIST P-256.
pub const GROUP: u16 = 19;
/// Status codes of SAE authentication frames (9.4.1.9).
pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_ANTI_CLOGGING_TOKEN_REQUIRED: u16 = 76;
pub const STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED: u16 = 77;
pub const STATUS_UNKNOWN_PASSWORD_IDENTIFIER: u16 = 123;
pub const STATUS_SAE_HASH_TO_ELEMENT: u16 = 126;
/// The authentication algorithm number of SAE.
pub const ALGORITHM: u16 = 3;

/// The prime p and the order n of P-256, big-endian.
const PRIME: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa,
    0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
/// Hunting-and-pecking's iterations, whatever iteration finds the point (k = 40, 12.4.4.2.2).
const HUNTING_ITERATIONS: u8 = 40;
/// The length of a scalar, of a coordinate, and of an element (x then y).
pub const SCALAR_LEN: usize = 32;
pub const ELEMENT_LEN: usize = 64;
/// The longest anti-clogging token we take.
const MAX_TOKEN: usize = 256;

/// Why SAE refused something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaeError {
    /// The password is empty, or longer than SAE needs (more than 256 bytes here).
    BadPassword,
    /// Hunting-and-pecking found no point in its iterations (practically never).
    NoPasswordElement,
    /// A commit or confirm that is too short or has bytes left over.
    Malformed,
    /// A group other than 19.
    UnsupportedGroup,
    /// A scalar of 0, 1 or not below the order, or an element not on the curve or the point at infinity.
    InvalidCommit,
    /// The peer sent our own commit back.
    Reflection,
    /// The shared secret is the point at infinity.
    NoSharedSecret,
    /// The peer's confirm does not match.
    BadConfirm,
}

impl SaeError {
    /// The error in words.
    pub fn as_str(&self) -> &'static str {
        match self {
            SaeError::BadPassword => "a password SAE does not take",
            SaeError::NoPasswordElement => "no password element found",
            SaeError::Malformed => "a malformed SAE message",
            SaeError::UnsupportedGroup => "a group other than 19",
            SaeError::InvalidCommit => "an invalid commit scalar or element",
            SaeError::Reflection => "our own commit sent back",
            SaeError::NoSharedSecret => "no shared secret",
            SaeError::BadConfirm => "the confirm does not match",
        }
    }
}

impl std::fmt::Display for SaeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for SaeError {}

/// The two addresses, larger first (MAX || MIN).
fn sorted_macs(a: &Mac, b: &Mac) -> [u8; 12] {
    let (high, low) = if a > b { (a, b) } else { (b, a) };
    let mut out = [0u8; 12];
    out[..6].copy_from_slice(high);
    out[6..].copy_from_slice(low);
    out
}

/// x³ + a·x + b on P-256.
fn curve_rhs(x: &FieldElement) -> FieldElement {
    x.square() * x + NistP256::EQUATION_A * x + NistP256::EQUATION_B
}

/// The point (x, y) with y's parity chosen by `odd`.
fn point_from_x(x: &FieldElement, odd: Choice) -> Option<ProjectivePoint> {
    let y = Option::<FieldElement>::from(curve_rhs(x).sqrt())?;
    let y = FieldElement::conditional_select(&y, &-y, y.is_odd() ^ odd);
    let mut bytes = [0u8; 65];
    bytes[0] = 4;
    bytes[1..33].copy_from_slice(&x.to_repr());
    bytes[33..].copy_from_slice(&y.to_repr());
    AffinePoint::from_sec1_bytes(&bytes).ok().map(ProjectivePoint::from)
}

/// The password element by hunting-and-pecking (12.4.4.2.2) between the stations `a` and `b`.
pub fn pwe_hunting_and_pecking(a: &Mac, b: &Mac, password: &[u8]) -> Result<ProjectivePoint, SaeError> {
    if password.is_empty() || password.len() > 256 {
        return Err(SaeError::BadPassword);
    }
    let macs = sorted_macs(a, b);
    let mut found = Choice::from(0);
    let mut chosen_x = Zeroizing::new([0u8; 32]);
    let mut chosen_seed_odd = Choice::from(0);
    let mut message = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    for counter in 1..=HUNTING_ITERATIONS {
        message.clear();
        message.extend_from_slice(password);
        message.push(counter);
        let mut seed = Zeroizing::new(hmac_sha256(&macs, &[&message]));
        let mut value = Zeroizing::new([0u8; 32]);
        kdf_sha256(&*seed, b"SAE Hunting and Pecking", &PRIME, &mut *value);
        // pwd-value < p, and x³ + ax + b a quadratic residue.
        let x = FieldElement::from_repr((*value).into());
        let below_p = x.is_some();
        let x = x.unwrap_or(FieldElement::ZERO);
        let residue = curve_rhs(&x).sqrt().is_some();
        let take = below_p & residue & !found;
        for (chosen, byte) in chosen_x.iter_mut().zip(value.iter()) {
            *chosen = u8::conditional_select(chosen, byte, take);
        }
        chosen_seed_odd = Choice::conditional_select(&chosen_seed_odd, &Choice::from(seed[31] & 1), take);
        found |= take;
        seed.zeroize();
    }
    if !bool::from(found) {
        return Err(SaeError::NoPasswordElement);
    }
    let x =
        Option::<FieldElement>::from(FieldElement::from_repr((*chosen_x).into())).ok_or(SaeError::NoPasswordElement)?;
    point_from_x(&x, chosen_seed_odd).ok_or(SaeError::NoPasswordElement)
}

/// The password's element of hash-to-element (12.4.4.2.3), which does not depend on the addresses: PT =
/// SSWU(u1) + SSWU(u2), with u1 and u2 from HKDF over the password (and its identifier, when it has one) salted
/// with the SSID.
#[derive(Clone)]
pub struct PasswordToken(ProjectivePoint);

impl std::fmt::Debug for PasswordToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordToken(..)")
    }
}

impl PasswordToken {
    pub fn derive(ssid: &[u8], password: &[u8], identifier: Option<&[u8]>) -> Result<PasswordToken, SaeError> {
        if password.is_empty() || password.len() > 256 {
            return Err(SaeError::BadPassword);
        }
        let mut ikm = Zeroizing::new(password.to_vec());
        if let Some(identifier) = identifier {
            ikm.extend_from_slice(identifier);
        }
        let (_, hkdf) = hkdf::Hkdf::<Sha256>::extract(Some(ssid), &ikm);
        let mut point = ProjectivePoint::IDENTITY;
        for label in [&b"SAE Hash to Element u1 P1"[..], b"SAE Hash to Element u2 P2"] {
            // len = olen(p) + floor(olen(p) / 2) = 48.
            let mut okm = Zeroizing::new([0u8; 48]);
            hkdf.expand(label, &mut *okm).map_err(|_| SaeError::BadPassword)?;
            let u = FieldElement::reduce(&(*okm).into());
            point += NistP256::map_to_curve(u);
        }
        Ok(PasswordToken(point))
    }

    /// PWE = val·PT, val = (HMAC-SHA-256(0³², MAX(a, b) || MIN(a, b)) mod (n − 1)) + 1.
    pub fn pwe(&self, a: &Mac, b: &Mac) -> ProjectivePoint {
        self.0 * pwe_multiplier(a, b)
    }

    /// The point itself, for tests and logs.
    pub fn point(&self) -> ProjectivePoint {
        self.0
    }
}

/// H2E's multiplier for the addresses `a` and `b`.
fn pwe_multiplier(a: &Mac, b: &Mac) -> Scalar {
    let val = hmac_sha256(&[0u8; 32], &[&sorted_macs(a, b)]);
    let n_minus_1 = U256::from_be_slice(&ORDER).wrapping_sub(&U256::ONE);
    let reduced =
        U256::from_be_slice(&val).rem(&NonZero::new(n_minus_1).expect("n − 1 is not zero")).wrapping_add(&U256::ONE);
    let bytes: [u8; 32] = reduced.to_be_bytes().into();
    Option::<Scalar>::from(Scalar::from_repr(bytes.into())).expect("below n")
}

/// A point as SAE writes it: x then y, big-endian; `None` for the point at infinity.
pub fn encode_element(point: &ProjectivePoint) -> Option<[u8; ELEMENT_LEN]> {
    let encoded = point.to_affine().to_sec1_point(false);
    let bytes = encoded.as_bytes();
    (bytes.len() == 65).then(|| bytes[1..].try_into().expect("64 bytes"))
}

/// A point from SAE's encoding, if it is on the curve.
pub fn decode_element(bytes: &[u8]) -> Option<ProjectivePoint> {
    if bytes.len() != ELEMENT_LEN {
        return None;
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 4;
    sec1[1..].copy_from_slice(bytes);
    AffinePoint::from_sec1_bytes(&sec1).ok().map(ProjectivePoint::from)
}

/// A scalar from 32 big-endian bytes, if it is below the order.
fn decode_scalar(bytes: &[u8]) -> Option<Scalar> {
    let array: [u8; 32] = bytes.try_into().ok()?;
    Option::from(Scalar::from_repr(array.into()))
}

/// A commit's scalar and element.
#[derive(Clone, PartialEq, Eq)]
pub struct Commit {
    pub scalar: [u8; SCALAR_LEN],
    pub element: [u8; ELEMENT_LEN],
}

impl std::fmt::Debug for Commit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Commit(..)")
    }
}

/// The keys SAE yields.
pub struct SaeKeys {
    pub kck: Zeroizing<[u8; 32]>,
    pub pmk: Zeroizing<[u8; 32]>,
    pub pmkid: [u8; 16],
}

impl std::fmt::Debug for SaeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaeKeys").field("pmkid", &self.pmkid).finish_non_exhaustive()
    }
}

/// One side's SAE: its password element, its secret `rand`, its commit, and once the peer's commit is in, the
/// keys.
pub struct Sae {
    pwe: ProjectivePoint,
    rand: Scalar,
    commit: Commit,
    peer: Option<Commit>,
    keys: Option<SaeKeys>,
}

impl std::fmt::Debug for Sae {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sae").field("keys", &self.keys.is_some()).finish_non_exhaustive()
    }
}

impl Drop for Sae {
    fn drop(&mut self) {
        self.rand = Scalar::ZERO;
    }
}

/// A random scalar in [2, n), from `random`.
fn random_scalar(random: &mut dyn FnMut(&mut [u8])) -> Scalar {
    loop {
        let mut bytes = Zeroizing::new([0u8; 32]);
        random(&mut *bytes);
        if let Some(s) = Option::<Scalar>::from(Scalar::from_repr((*bytes).into())) {
            if !bool::from(s.ct_eq(&Scalar::ZERO) | s.ct_eq(&Scalar::ONE)) {
                return s;
            }
        }
    }
}

impl Sae {
    /// A side with password element `pwe`, its `rand` and `mask` drawn from `random` (scalar ≥ 2 guaranteed).
    pub fn new(pwe: ProjectivePoint, random: &mut dyn FnMut(&mut [u8])) -> Sae {
        loop {
            let rand = random_scalar(random);
            let mask = random_scalar(random);
            if let Some(sae) = Sae::with(pwe, rand, mask) {
                return sae;
            }
        }
    }

    /// A side with given `rand` and `mask` (tests use the standard's): `None` when they make a scalar below 2 or
    /// an element at infinity.
    pub fn with(pwe: ProjectivePoint, rand: Scalar, mask: Scalar) -> Option<Sae> {
        let scalar = rand + mask;
        if bool::from(scalar.ct_eq(&Scalar::ZERO) | scalar.ct_eq(&Scalar::ONE)) {
            return None;
        }
        let element = encode_element(&-(pwe * mask))?;
        let commit = Commit { scalar: scalar.to_repr().into(), element };
        Some(Sae { pwe, rand, commit, peer: None, keys: None })
    }

    pub fn commit(&self) -> &Commit {
        &self.commit
    }

    /// Takes the peer's commit: checks it and derives the keys.
    pub fn process(&mut self, peer: &Commit) -> Result<&SaeKeys, SaeError> {
        let peer_scalar = decode_scalar(&peer.scalar).ok_or(SaeError::InvalidCommit)?;
        if bool::from(peer_scalar.ct_eq(&Scalar::ZERO) | peer_scalar.ct_eq(&Scalar::ONE)) {
            return Err(SaeError::InvalidCommit);
        }
        let peer_element = decode_element(&peer.element).ok_or(SaeError::InvalidCommit)?;
        if bool::from(peer_element.is_identity()) {
            return Err(SaeError::InvalidCommit);
        }
        if *peer == self.commit {
            return Err(SaeError::Reflection);
        }
        let k_point = (self.pwe * peer_scalar + peer_element) * self.rand;
        let k = Zeroizing::new(encode_element(&k_point).ok_or(SaeError::NoSharedSecret)?);
        // keyseed = H(<0>32, k); context = (scalar + peer-scalar) mod n.
        let keyseed = Zeroizing::new(hmac_sha256(&[0u8; 32], &[&k[..32]]));
        let own_scalar = decode_scalar(&self.commit.scalar).expect("ours");
        let context: [u8; 32] = (own_scalar + peer_scalar).to_repr().into();
        let mut both = Zeroizing::new([0u8; 64]);
        kdf_sha256(&*keyseed, b"SAE KCK and PMK", &context, &mut *both);
        let mut kck = Zeroizing::new([0u8; 32]);
        let mut pmk = Zeroizing::new([0u8; 32]);
        kck.copy_from_slice(&both[..32]);
        pmk.copy_from_slice(&both[32..]);
        let mut pmkid = [0u8; 16];
        pmkid.copy_from_slice(&context[..16]);
        self.peer = Some(peer.clone());
        Ok(self.keys.insert(SaeKeys { kck, pmk, pmkid }))
    }

    pub fn keys(&self) -> Option<&SaeKeys> {
        self.keys.as_ref()
    }

    /// Our confirm with the send-confirm counter `send_confirm` (12.4.5.5).
    pub fn confirm(&self, send_confirm: u16) -> Option<[u8; 32]> {
        let (keys, peer) = (self.keys.as_ref()?, self.peer.as_ref()?);
        Some(hmac_sha256(
            &*keys.kck,
            &[&send_confirm.to_le_bytes(), &self.commit.scalar, &self.commit.element, &peer.scalar, &peer.element],
        ))
    }

    /// Checks the peer's confirm (its counter and value), in constant time.
    pub fn verify(&self, send_confirm: u16, confirm: &[u8]) -> Result<(), SaeError> {
        let (keys, peer) =
            (self.keys.as_ref().ok_or(SaeError::BadConfirm)?, self.peer.as_ref().ok_or(SaeError::BadConfirm)?);
        let expected = hmac_sha256(
            &*keys.kck,
            &[&send_confirm.to_le_bytes(), &peer.scalar, &peer.element, &self.commit.scalar, &self.commit.element],
        );
        if confirm.len() == 32 && bool::from(expected.ct_eq(confirm)) {
            Ok(())
        } else {
            Err(SaeError::BadConfirm)
        }
    }
}

/// A commit message's fields (after the authentication frame's algorithm, transaction and status): the group,
/// the anti-clogging token if any, the scalar and the element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitMessage {
    pub group: u16,
    pub token: Option<Vec<u8>>,
    pub commit: Commit,
}

/// The extension elements SAE's frames carry (element 255 with these extension ids).
const EXT_ELEMENT: u8 = 255;
const EXT_REJECTED_GROUPS: u8 = 92;
const EXT_TOKEN_CONTAINER: u8 = 93;
const EXT_PASSWORD_IDENTIFIER: u8 = 33;

impl CommitMessage {
    /// The fields, written for a commit with status `status` (0 for hunting-and-pecking, where a token goes
    /// before the scalar; 126 for H2E, where it goes in an Anti-Clogging Token Container element after the
    /// element).
    pub fn encode(&self, status: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + SCALAR_LEN + ELEMENT_LEN + 8);
        out.extend_from_slice(&self.group.to_le_bytes());
        let h2e = status == STATUS_SAE_HASH_TO_ELEMENT;
        if let (Some(token), false) = (&self.token, h2e) {
            out.extend_from_slice(token);
        }
        out.extend_from_slice(&self.commit.scalar);
        out.extend_from_slice(&self.commit.element);
        if let (Some(token), true) = (&self.token, h2e) {
            out.extend_from_slice(&[EXT_ELEMENT, (1 + token.len()).min(255) as u8, EXT_TOKEN_CONTAINER]);
            out.extend_from_slice(&token[..token.len().min(254)]);
        }
        out
    }

    /// Reads a commit's fields. With hunting-and-pecking (status 0) any bytes between the group and the scalar
    /// are the token we sent (`expect_token`); with H2E (status 126) elements may follow the element (a Rejected
    /// Groups element, a token container), and a password identifier element is refused (we use none).
    pub fn parse(body: &[u8], status: u16, expect_token: bool) -> Result<CommitMessage, SaeError> {
        let group =
            u16::from_le_bytes([*body.first().ok_or(SaeError::Malformed)?, *body.get(1).ok_or(SaeError::Malformed)?]);
        if group != GROUP {
            return Err(SaeError::UnsupportedGroup);
        }
        let rest = &body[2..];
        let fixed = SCALAR_LEN + ELEMENT_LEN;
        let (token, fields, after) = if status == STATUS_SAE_HASH_TO_ELEMENT {
            let fields = rest.get(..fixed).ok_or(SaeError::Malformed)?;
            (None, fields, &rest[fixed..])
        } else {
            let extra = rest.len().checked_sub(fixed).ok_or(SaeError::Malformed)?;
            if extra > 0 && !expect_token {
                return Err(SaeError::Malformed);
            }
            if extra > MAX_TOKEN {
                return Err(SaeError::Malformed);
            }
            let token = (extra > 0).then(|| rest[..extra].to_vec());
            (token, &rest[extra..], &[][..])
        };
        let mut token = token;
        let mut remaining = after;
        while !remaining.is_empty() {
            let id = remaining[0];
            let len = usize::from(*remaining.get(1).ok_or(SaeError::Malformed)?);
            let element = remaining.get(2..2 + len).ok_or(SaeError::Malformed)?;
            if id != EXT_ELEMENT || element.is_empty() {
                return Err(SaeError::Malformed);
            }
            match element[0] {
                EXT_TOKEN_CONTAINER => token = Some(element[1..].to_vec()),
                EXT_REJECTED_GROUPS => {}
                EXT_PASSWORD_IDENTIFIER => return Err(SaeError::Malformed),
                _ => return Err(SaeError::Malformed),
            }
            remaining = &remaining[2 + len..];
        }
        let mut commit = Commit { scalar: [0; SCALAR_LEN], element: [0; ELEMENT_LEN] };
        commit.scalar.copy_from_slice(&fields[..SCALAR_LEN]);
        commit.element.copy_from_slice(&fields[SCALAR_LEN..]);
        Ok(CommitMessage { group, token, commit })
    }
}

/// The token of an anti-clogging request (status 76): after the group, raw (hunting-and-pecking) or in a token
/// container (H2E).
pub fn parse_token_request(body: &[u8], h2e: bool) -> Result<Vec<u8>, SaeError> {
    let group =
        u16::from_le_bytes([*body.first().ok_or(SaeError::Malformed)?, *body.get(1).ok_or(SaeError::Malformed)?]);
    if group != GROUP {
        return Err(SaeError::UnsupportedGroup);
    }
    let rest = &body[2..];
    let token = if h2e {
        match rest {
            [EXT_ELEMENT, len, EXT_TOKEN_CONTAINER, token @ ..] if usize::from(*len) == token.len() + 1 => {
                token.to_vec()
            }
            _ => return Err(SaeError::Malformed),
        }
    } else {
        rest.to_vec()
    };
    if token.is_empty() || token.len() > MAX_TOKEN {
        return Err(SaeError::Malformed);
    }
    Ok(token)
}

/// A confirm message's fields: the send-confirm counter and the confirm.
pub fn encode_confirm(send_confirm: u16, confirm: &[u8; 32]) -> Vec<u8> {
    let mut out = send_confirm.to_le_bytes().to_vec();
    out.extend_from_slice(confirm);
    out
}

pub fn parse_confirm(body: &[u8]) -> Result<(u16, [u8; 32]), SaeError> {
    if body.len() != 34 {
        return Err(SaeError::Malformed);
    }
    Ok((u16::from_le_bytes([body[0], body[1]]), body[2..].try_into().expect("32 bytes")))
}

/// Which password element derivation an exchange uses: hunting-and-pecking (status 0 in the commit) or
/// hash-to-element (status 126).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    HuntingAndPecking,
    HashToElement,
}

impl Variant {
    /// The status code a commit of this variant carries.
    pub fn commit_status(self) -> u16 {
        match self {
            Variant::HuntingAndPecking => STATUS_SUCCESS,
            Variant::HashToElement => STATUS_SAE_HASH_TO_ELEMENT,
        }
    }
}

/// What an SAE exchange asks of its caller.
pub enum SaeOutput {
    /// An authentication frame to send: algorithm 3, this transaction (1 commit, 2 confirm) and status, then
    /// `fields`.
    Send { transaction: u16, status: u16, fields: Vec<u8> },
    /// The peer is authenticated: the PMK and PMKID for the association and the 4-way handshake.
    Accepted { pmk: Zeroizing<[u8; 32]>, pmkid: [u8; 16] },
}

impl std::fmt::Debug for SaeOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SaeOutput::Send { transaction, status, fields } => {
                write!(f, "Send(transaction {transaction}, status {status}, {} bytes)", fields.len())
            }
            SaeOutput::Accepted { .. } => f.write_str("Accepted"),
        }
    }
}

/// Why an exchange did not take a frame: dropped (and the exchange goes on) or failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaeVerdict {
    Ignored(&'static str),
    Failed(SaeError),
}

/// The most times a station sends its commit, and its confirm: the first, the retransmissions (dot11RSNASAESync), and
/// those the AP's frames ask for. Those frames are not authenticated, so they get no more sends than silence does.
pub const MAX_SENDS: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StationState {
    Committed,
    Confirmed,
    Accepted,
}

/// A station's side of SAE (12.4.8.6, as an initiator): it sends its commit, takes the AP's commit (or an
/// anti-clogging request, then commits again with the token), sends its confirm, and is done when the AP's confirm
/// matches. [`SaeStation::retransmit`] sends the last message again. Each message goes [`MAX_SENDS`] times at most.
pub struct SaeStation {
    variant: Variant,
    sae: Sae,
    token: Option<Vec<u8>>,
    send_confirm: u16,
    state: StationState,
    last: Option<(u16, u16, Vec<u8>)>,
    /// How many times the message of this state was sent.
    sends: u8,
}

impl std::fmt::Debug for SaeStation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaeStation").field("variant", &self.variant).field("state", &self.state).finish_non_exhaustive()
    }
}

impl SaeStation {
    /// Starts the exchange with password element `pwe` (from [`pwe_hunting_and_pecking`] or
    /// [`PasswordToken::pwe`]): the commit to send.
    pub fn start(variant: Variant, pwe: ProjectivePoint, random: &mut dyn FnMut(&mut [u8])) -> (SaeStation, SaeOutput) {
        let mut station = SaeStation {
            variant,
            sae: Sae::new(pwe, random),
            token: None,
            send_confirm: 0,
            state: StationState::Committed,
            last: None,
            sends: 0,
        };
        let commit = station.commit_frame();
        (station, commit)
    }

    fn commit_frame(&mut self) -> SaeOutput {
        let status = self.variant.commit_status();
        let fields =
            CommitMessage { group: GROUP, token: self.token.clone(), commit: self.sae.commit().clone() }.encode(status);
        self.remember(1, status, fields)
    }

    fn confirm_frame(&mut self) -> SaeOutput {
        self.send_confirm = self.send_confirm.wrapping_add(1);
        let confirm = self.sae.confirm(self.send_confirm).expect("keys derived");
        self.remember(2, STATUS_SUCCESS, encode_confirm(self.send_confirm, &confirm))
    }

    fn remember(&mut self, transaction: u16, status: u16, fields: Vec<u8>) -> SaeOutput {
        self.last = Some((transaction, status, fields.clone()));
        self.sends += 1;
        SaeOutput::Send { transaction, status, fields }
    }

    pub fn is_accepted(&self) -> bool {
        self.state == StationState::Accepted
    }

    /// The last message again, while an answer is awaited and [`MAX_SENDS`] is not reached.
    pub fn retransmit(&mut self) -> Option<SaeOutput> {
        if self.state == StationState::Accepted || self.sends >= MAX_SENDS {
            return None;
        }
        let (transaction, status, fields) = self.last.clone()?;
        self.sends += 1;
        Some(SaeOutput::Send { transaction, status, fields })
    }

    /// Takes an SAE authentication frame from the AP: its transaction, status and fields.
    pub fn receive(&mut self, transaction: u16, status: u16, fields: &[u8]) -> Result<Vec<SaeOutput>, SaeVerdict> {
        match (transaction, self.state) {
            (_, StationState::Accepted) => Err(SaeVerdict::Ignored("the exchange is over")),
            (1, StationState::Committed)
                if status == STATUS_ANTI_CLOGGING_TOKEN_REQUIRED && self.sends >= MAX_SENDS =>
            {
                Err(SaeVerdict::Ignored("asked for a token once too often"))
            }
            (1, StationState::Committed) if status == STATUS_ANTI_CLOGGING_TOKEN_REQUIRED => {
                let token =
                    parse_token_request(fields, self.variant == Variant::HashToElement).map_err(SaeVerdict::Failed)?;
                self.token = Some(token);
                Ok(vec![self.commit_frame()])
            }
            (1, _) if status == STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED => {
                Err(SaeVerdict::Failed(SaeError::UnsupportedGroup))
            }
            (1, _) if status == STATUS_UNKNOWN_PASSWORD_IDENTIFIER => Err(SaeVerdict::Failed(SaeError::BadPassword)),
            (1, StationState::Committed) => {
                if status != self.variant.commit_status() {
                    return Err(SaeVerdict::Ignored("a commit with another status than ours"));
                }
                let peer = CommitMessage::parse(fields, status, false).map_err(SaeVerdict::Failed)?;
                self.sae.process(&peer.commit).map_err(SaeVerdict::Failed)?;
                self.state = StationState::Confirmed;
                self.sends = 0;
                Ok(vec![self.confirm_frame()])
            }
            (1, StationState::Confirmed) => {
                // The AP sent its commit again: our confirm was lost. Same commit: confirm again.
                let peer = CommitMessage::parse(fields, status, false)
                    .map_err(|_| SaeVerdict::Ignored("an unreadable repeated commit"))?;
                if self.sae.peer.as_ref() != Some(&peer.commit) {
                    return Err(SaeVerdict::Ignored("another commit after ours was answered"));
                }
                if self.sends >= MAX_SENDS {
                    return Err(SaeVerdict::Ignored("its commit repeated once too often"));
                }
                Ok(vec![self.confirm_frame()])
            }
            (2, StationState::Committed) => Err(SaeVerdict::Ignored("a confirm before the commits")),
            (2, StationState::Confirmed) => {
                if status != STATUS_SUCCESS {
                    return Err(SaeVerdict::Failed(SaeError::BadConfirm));
                }
                let (send_confirm, confirm) = parse_confirm(fields).map_err(SaeVerdict::Failed)?;
                self.sae.verify(send_confirm, &confirm).map_err(SaeVerdict::Failed)?;
                self.state = StationState::Accepted;
                let keys = self.sae.keys().expect("derived");
                Ok(vec![SaeOutput::Accepted { pmk: keys.pmk.clone(), pmkid: keys.pmkid }])
            }
            _ => Err(SaeVerdict::Ignored("an unknown transaction")),
        }
    }
}

/// An AP's side of SAE for one station (the responder of our tests, and of phase B's access point): it answers
/// a commit with its own (or with an anti-clogging request when it asks for tokens and the commit has none or a
/// wrong one), and a matching confirm with its own.
pub struct SaeResponder {
    variant: Variant,
    pwe: ProjectivePoint,
    sae: Option<Sae>,
    /// The token it requires, when it requires one (an AP derives it from a secret and the station's address).
    token: Option<Vec<u8>>,
    accepted: bool,
}

impl std::fmt::Debug for SaeResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaeResponder")
            .field("variant", &self.variant)
            .field("accepted", &self.accepted)
            .finish_non_exhaustive()
    }
}

impl SaeResponder {
    pub fn new(variant: Variant, pwe: ProjectivePoint, token: Option<Vec<u8>>) -> SaeResponder {
        SaeResponder { variant, pwe, sae: None, token, accepted: false }
    }

    pub fn is_accepted(&self) -> bool {
        self.accepted
    }

    pub fn receive(
        &mut self,
        transaction: u16,
        status: u16,
        fields: &[u8],
        random: &mut dyn FnMut(&mut [u8]),
    ) -> Result<Vec<SaeOutput>, SaeVerdict> {
        match transaction {
            1 => {
                if status != self.variant.commit_status() {
                    return Err(SaeVerdict::Ignored("a commit of another variant"));
                }
                let message = CommitMessage::parse(fields, status, self.token.is_some()).map_err(SaeVerdict::Failed)?;
                if let Some(required) = &self.token {
                    if message.token.as_ref() != Some(required) {
                        let mut request = GROUP.to_le_bytes().to_vec();
                        if self.variant == Variant::HashToElement {
                            request.extend_from_slice(&[EXT_ELEMENT, (1 + required.len()) as u8, EXT_TOKEN_CONTAINER]);
                        }
                        request.extend_from_slice(required);
                        return Ok(vec![SaeOutput::Send {
                            transaction: 1,
                            status: STATUS_ANTI_CLOGGING_TOKEN_REQUIRED,
                            fields: request,
                        }]);
                    }
                }
                let mut sae = Sae::new(self.pwe, random);
                sae.process(&message.commit).map_err(SaeVerdict::Failed)?;
                let reply = CommitMessage { group: GROUP, token: None, commit: sae.commit().clone() }.encode(status);
                self.sae = Some(sae);
                Ok(vec![SaeOutput::Send { transaction: 1, status, fields: reply }])
            }
            2 => {
                let sae = self.sae.as_ref().ok_or(SaeVerdict::Ignored("a confirm before a commit"))?;
                let (send_confirm, confirm) = parse_confirm(fields).map_err(SaeVerdict::Failed)?;
                sae.verify(send_confirm, &confirm).map_err(SaeVerdict::Failed)?;
                self.accepted = true;
                let ours = sae.confirm(send_confirm).expect("derived");
                let keys = sae.keys().expect("derived");
                Ok(vec![
                    SaeOutput::Send {
                        transaction: 2,
                        status: STATUS_SUCCESS,
                        fields: encode_confirm(send_confirm, &ours),
                    },
                    SaeOutput::Accepted { pmk: keys.pmk.clone(), pmkid: keys.pmkid },
                ])
            }
            _ => Err(SaeVerdict::Ignored("an unknown transaction")),
        }
    }
}

#[cfg(test)]
mod tests;
