// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! SAE against published vectors: IEEE 802.11-2020 Annex J.10 (hunting-and-pecking: the commit, then KCK, PMK and
//! PMKID; and H2E's PWE), as hostapd's `src/common/common_module_tests.c` carries them, and H2E's intermediate
//! values (PRK, OKMs, u1 and u2, P1 and P2, PT, val, PWE) as iwd's `unit/test-sae.c` (iwd 3.12) carries them. Only
//! the values are taken.

use super::*;
use crate::wlan::keys::hex;

// Annex J.10, hunting-and-pecking.
const ADDR1: &str = "4d3f2fffe387";
const ADDR2: &str = "a5d8aa958e3c";
const LOCAL_RAND: &str = "992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94";
const LOCAL_MASK: &str = "9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322";
const LOCAL_COMMIT: &str = "13002e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65d5ad9e00829707aa36ba8b859738fc961d08243505f47c035376d7ac4bc8d7b95083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1";
const PEER_COMMIT: &str = "1300591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223e71b9bb048d3873f20556953a96c91536fd8ee6ca9b4a68a148b056a909be03e83ae208f60f8ef5537858074db06687032399862999b511e0a1552a5fea317c2";
const KCK: &str = "1e733f6d9bd53256287304338831b09a39406d121017073a5c30db36f36cb81a";
const PMK: &str = "4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59";
const PMKID: &str = "8747a600eea3f9f22475df58ca1e5498";
// Annex J.10 and iwd: hash-to-element with the password identifier "psk4internet".
const PWE_X: &str = "c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e";
const PWE_Y: &str = "73634e94b53d82e7383a8d258199d9dc1a5ee8269d060382ccbf33e614ff59a0";
const PRK: &str = "3bd53fe9223dc0280fbfce17d7a3564064e20f48c6ec72246ce367b5569a22af";
const OKM1: &str = "a5044469ab16f25b6abf1e0e37a36b56f50be73369053df8db87989a6b66fd1a491f1cdacbd07931620f83008ffc0ecc";
const U1: &str = "dc941bc3c6a2b4948b6c61d55590ecb1f0c51c4b1bebaff677e593698d5a53c6";
const OKM2: &str = "9b4e0d5b1879f253c5319615099b05aec5b06fa5e788bcfd1e9ea60d33436927190814c322a62585c93c577bbaa3d307";
const U2: &str = "1b8375a518bc21396ad6a65e5597e0bf80d793b6d66e2534a6e7dfe3ee22616f";
const P1X: &str = "a07c260764a13445ff8cd97c5acc644e7119bde51bad42583eed6f4109639e6b";
const P1Y: &str = "3bdc8df0d32337936c74df604933a454142251c53c576c0351b28deaf9428d7e";
const P2X: &str = "72cd2a967a837fea5051f0133db46227775ba09f7b6dfb99ae7a8ef22c7d34a0";
const P2Y: &str = "864390d797d352b368d311af515bde116fe54459fec867ee18a8a1619ca3ff59";
const PTX: &str = "b6e38c98750c684b5d17c3d8c9a4100b39931279187ca6cced5f37ef46ddfa97";
const PTY: &str = "5687e972e50f73e3898861e7edad21bea7d5f622df88243bb804920ae8e647fa";
const VAL: &str = "bb7f9cac5aa8b72c02b5daacc2771abe74e72604612295eca2ce18363ae9a927";

fn mac(text: &str) -> Mac {
    hex(text).try_into().unwrap()
}

fn scalar(text: &str) -> Scalar {
    Option::from(Scalar::from_repr(<[u8; 32]>::try_from(hex(text)).unwrap().into())).unwrap()
}

fn xy(point: &ProjectivePoint) -> Vec<u8> {
    encode_element(point).unwrap().to_vec()
}

#[test]
fn hunting_and_pecking_matches_annex_j10() {
    let pwe = pwe_hunting_and_pecking(&mac(ADDR1), &mac(ADDR2), b"mekmitasdigoat").unwrap();
    // The addresses' order does not matter.
    assert_eq!(xy(&pwe), xy(&pwe_hunting_and_pecking(&mac(ADDR2), &mac(ADDR1), b"mekmitasdigoat").unwrap()));
    let mut sae = Sae::with(pwe, scalar(LOCAL_RAND), scalar(LOCAL_MASK)).unwrap();
    let message = CommitMessage { group: GROUP, token: None, commit: sae.commit().clone() };
    assert_eq!(message.encode(STATUS_SUCCESS), hex(LOCAL_COMMIT));
    let peer = CommitMessage::parse(&hex(PEER_COMMIT), STATUS_SUCCESS, false).unwrap();
    let keys = sae.process(&peer.commit).unwrap();
    assert_eq!(keys.kck.to_vec(), hex(KCK));
    assert_eq!(keys.pmk.to_vec(), hex(PMK));
    assert_eq!(keys.pmkid.to_vec(), hex(PMKID));
}

#[test]
fn hash_to_element_matches_annex_j10_step_by_step() {
    // pwd-seed = HKDF-Extract(SSID, password || identifier), then the two OKMs, u1 and u2.
    let (prk, hkdf) = hkdf::Hkdf::<Sha256>::extract(Some(b"byteme"), b"mekmitasdigoatpsk4internet");
    assert_eq!(prk.to_vec(), hex(PRK));
    let mut points = Vec::new();
    for (label, okm_expected, u_expected) in
        [(&b"SAE Hash to Element u1 P1"[..], OKM1, U1), (&b"SAE Hash to Element u2 P2"[..], OKM2, U2)]
    {
        let mut okm = [0u8; 48];
        hkdf.expand(label, &mut okm).unwrap();
        assert_eq!(okm.to_vec(), hex(okm_expected));
        let u = FieldElement::reduce(&okm.into());
        assert_eq!(u.to_repr().to_vec(), hex(u_expected));
        points.push(NistP256::map_to_curve(u));
    }
    assert_eq!(xy(&points[0]), hex(&(P1X.to_string() + P1Y)));
    assert_eq!(xy(&points[1]), hex(&(P2X.to_string() + P2Y)));
    let pt = PasswordToken::derive(b"byteme", b"mekmitasdigoat", Some(b"psk4internet")).unwrap();
    assert_eq!(xy(&pt.point()), hex(&(PTX.to_string() + PTY)));
    let a = mac("00095b66ec1e");
    let b = mac("000b6bd90246");
    assert_eq!(pwe_multiplier(&a, &b).to_repr().to_vec(), hex(VAL));
    assert_eq!(xy(&pt.pwe(&a, &b)), hex(&(PWE_X.to_string() + PWE_Y)));
    assert_eq!(xy(&pt.pwe(&b, &a)), hex(&(PWE_X.to_string() + PWE_Y)));
}

fn counter_random(seed: u8) -> impl FnMut(&mut [u8]) {
    let mut next = seed;
    move |buf: &mut [u8]| {
        for b in buf {
            next = next.wrapping_mul(31).wrapping_add(17);
            *b = next;
        }
    }
}

#[test]
fn two_sides_reach_the_same_keys_and_confirm_each_other() {
    let (sta, ap) = (mac("020000000001"), mac("020000000002"));
    for pwe in [
        pwe_hunting_and_pecking(&sta, &ap, b"secret123").unwrap(),
        PasswordToken::derive(b"DIRECT-ab", b"secret123", None).unwrap().pwe(&sta, &ap),
    ] {
        let mut a = Sae::new(pwe, &mut counter_random(3));
        let mut b = Sae::new(pwe, &mut counter_random(99));
        let commit_a = a.commit().clone();
        let commit_b = b.commit().clone();
        let pmk_a = a.process(&commit_b).unwrap().pmk.to_vec();
        let pmk_b = b.process(&commit_a).unwrap().pmk.to_vec();
        assert_eq!(pmk_a, pmk_b);
        assert_eq!(a.keys().unwrap().pmkid, b.keys().unwrap().pmkid);
        b.verify(1, &a.confirm(1).unwrap()).unwrap();
        a.verify(1, &b.confirm(1).unwrap()).unwrap();
        assert_eq!(b.verify(2, &a.confirm(1).unwrap()), Err(SaeError::BadConfirm));
    }
}

#[test]
fn a_wrong_password_gives_other_keys_and_the_confirm_fails() {
    let (sta, ap) = (mac("020000000001"), mac("020000000002"));
    let mut a = Sae::new(pwe_hunting_and_pecking(&sta, &ap, b"secret123").unwrap(), &mut counter_random(1));
    let mut b = Sae::new(pwe_hunting_and_pecking(&sta, &ap, b"secret124").unwrap(), &mut counter_random(2));
    let (ca, cb) = (a.commit().clone(), b.commit().clone());
    a.process(&cb).unwrap();
    b.process(&ca).unwrap();
    assert_eq!(b.verify(1, &a.confirm(1).unwrap()), Err(SaeError::BadConfirm));
}

#[test]
fn bad_commits_are_refused() {
    let (sta, ap) = (mac("020000000001"), mac("020000000002"));
    let pwe = pwe_hunting_and_pecking(&sta, &ap, b"secret123").unwrap();
    let mut a = Sae::new(pwe, &mut counter_random(5));
    let good = Sae::new(pwe, &mut counter_random(6)).commit().clone();
    // Our own commit back.
    let own = a.commit().clone();
    assert_eq!(a.process(&own).unwrap_err(), SaeError::Reflection);
    // Scalars 0, 1 and n.
    let mut one = [0u8; 32];
    one[31] = 1;
    for bad_scalar in [[0u8; 32], one, ORDER] {
        let commit = Commit { scalar: bad_scalar, element: good.element };
        assert_eq!(a.process(&commit).unwrap_err(), SaeError::InvalidCommit);
    }
    // An element off the curve.
    let mut off = good.clone();
    off.element[63] ^= 1;
    assert_eq!(a.process(&off).unwrap_err(), SaeError::InvalidCommit);
    assert!(a.keys().is_none());
    assert!(a.process(&good).is_ok());
}

#[test]
fn commit_messages_with_tokens_read_back() {
    let commit = CommitMessage::parse(&hex(LOCAL_COMMIT), STATUS_SUCCESS, false).unwrap().commit;
    // Hunting-and-pecking: the token between the group and the scalar.
    let with_token = CommitMessage { group: GROUP, token: Some(vec![7; 32]), commit: commit.clone() };
    let bytes = with_token.encode(STATUS_SUCCESS);
    assert_eq!(bytes.len(), 2 + 32 + 96);
    assert_eq!(CommitMessage::parse(&bytes, STATUS_SUCCESS, true).unwrap(), with_token);
    assert_eq!(CommitMessage::parse(&bytes, STATUS_SUCCESS, false).unwrap_err(), SaeError::Malformed);
    // H2E: the token in a container after the element.
    let bytes = with_token.encode(STATUS_SAE_HASH_TO_ELEMENT);
    assert_eq!(&bytes[2 + 96..2 + 96 + 3], &[255, 33, 93]);
    assert_eq!(CommitMessage::parse(&bytes, STATUS_SAE_HASH_TO_ELEMENT, false).unwrap(), with_token);
    // A token request, both ways.
    assert_eq!(parse_token_request(&[19, 0, 1, 2, 3], false).unwrap(), vec![1, 2, 3]);
    assert_eq!(parse_token_request(&[19, 0, 255, 4, 93, 1, 2, 3], true).unwrap(), vec![1, 2, 3]);
    assert_eq!(parse_token_request(&[20, 0, 1], false).unwrap_err(), SaeError::UnsupportedGroup);
    // Another group, short bodies, a password identifier.
    let mut other = hex(LOCAL_COMMIT);
    other[0] = 20;
    assert_eq!(CommitMessage::parse(&other, STATUS_SUCCESS, false).unwrap_err(), SaeError::UnsupportedGroup);
    assert_eq!(CommitMessage::parse(&hex(LOCAL_COMMIT)[..97], STATUS_SUCCESS, false).unwrap_err(), SaeError::Malformed);
    let mut with_id = hex(LOCAL_COMMIT);
    with_id.extend_from_slice(&[255, 2, 33, b'x']);
    assert_eq!(CommitMessage::parse(&with_id, STATUS_SAE_HASH_TO_ELEMENT, false).unwrap_err(), SaeError::Malformed);
    // A confirm.
    let confirm = encode_confirm(3, &[9; 32]);
    assert_eq!(parse_confirm(&confirm).unwrap(), (3, [9; 32]));
    assert_eq!(parse_confirm(&confirm[..33]).unwrap_err(), SaeError::Malformed);
}

/// Runs a station and a responder against each other: the frames each sends go to the other, until neither sends.
/// Returns both PMKs, if both accepted.
fn exchange(
    mut station: SaeStation,
    first: SaeOutput,
    responder: &mut SaeResponder,
) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let mut random = counter_random(77);
    let (mut station_pmk, mut responder_pmk) = (None, None);
    let mut to_responder = vec![first];
    for _ in 0..8 {
        let mut to_station = Vec::new();
        for output in to_responder.drain(..) {
            if let SaeOutput::Send { transaction, status, fields } = output {
                for reply in responder.receive(transaction, status, &fields, &mut random).unwrap_or_default() {
                    match reply {
                        SaeOutput::Accepted { pmk, .. } => responder_pmk = Some(pmk.to_vec()),
                        send => to_station.push(send),
                    }
                }
            }
        }
        for output in to_station {
            if let SaeOutput::Send { transaction, status, fields } = output {
                for reply in station.receive(transaction, status, &fields).unwrap_or_default() {
                    match reply {
                        SaeOutput::Accepted { pmk, .. } => station_pmk = Some(pmk.to_vec()),
                        send => to_responder.push(send),
                    }
                }
            }
        }
        if to_responder.is_empty() {
            break;
        }
    }
    (station_pmk, responder_pmk)
}

#[test]
fn a_station_and_an_ap_agree_in_both_variants_with_and_without_a_token() {
    let (sta, ap) = (mac("020000000001"), mac("020000000002"));
    for variant in [Variant::HuntingAndPecking, Variant::HashToElement] {
        let pwe = match variant {
            Variant::HuntingAndPecking => pwe_hunting_and_pecking(&sta, &ap, b"example-secret").unwrap(),
            Variant::HashToElement => {
                PasswordToken::derive(b"Example AP", b"example-secret", None).unwrap().pwe(&sta, &ap)
            }
        };
        for token in [None, Some(vec![0x5a; 32])] {
            let mut responder = SaeResponder::new(variant, pwe, token.clone());
            let (station, first) = SaeStation::start(variant, pwe, &mut counter_random(9));
            let (a, b) = exchange(station, first, &mut responder);
            assert!(a.is_some() && a == b, "{variant:?}, token {}", token.is_some());
            assert!(responder.is_accepted());
        }
    }
}

#[test]
fn a_wrong_password_never_accepts() {
    let (sta, ap) = (mac("020000000001"), mac("020000000002"));
    let mut responder =
        SaeResponder::new(Variant::HuntingAndPecking, pwe_hunting_and_pecking(&sta, &ap, b"right one").unwrap(), None);
    let (mut station, first) = SaeStation::start(
        Variant::HuntingAndPecking,
        pwe_hunting_and_pecking(&sta, &ap, b"wrong one").unwrap(),
        &mut counter_random(4),
    );
    let SaeOutput::Send { transaction, status, fields } = first else { panic!() };
    let replies = responder.receive(transaction, status, &fields, &mut counter_random(8)).unwrap();
    let SaeOutput::Send { transaction, status, fields } = &replies[0] else { panic!() };
    let confirm = station.receive(*transaction, *status, fields).unwrap();
    let SaeOutput::Send { transaction, status, fields } = &confirm[0] else { panic!() };
    assert_eq!(
        responder.receive(*transaction, *status, fields, &mut counter_random(8)).unwrap_err(),
        SaeVerdict::Failed(SaeError::BadConfirm)
    );
    assert!(!station.is_accepted() && !responder.is_accepted());
}

#[test]
fn the_station_retransmits_a_bounded_number_of_times_and_ignores_what_comes_out_of_turn() {
    let (sta, ap) = (mac("020000000001"), mac("020000000002"));
    let pwe = pwe_hunting_and_pecking(&sta, &ap, b"secret123").unwrap();
    let (mut station, first) = SaeStation::start(Variant::HuntingAndPecking, pwe, &mut counter_random(4));
    let SaeOutput::Send { fields, .. } = first else { panic!() };
    for _ in 1..MAX_SENDS {
        let SaeOutput::Send { fields: again, .. } = station.retransmit().unwrap() else { panic!() };
        assert_eq!(again, fields);
    }
    assert!(station.retransmit().is_none());
    // A confirm before any commit, an unknown transaction, a commit of the other variant.
    assert!(matches!(station.receive(2, 0, &[0; 34]), Err(SaeVerdict::Ignored(_))));
    assert!(matches!(station.receive(3, 0, &[]), Err(SaeVerdict::Ignored(_))));
    assert!(matches!(station.receive(1, STATUS_SAE_HASH_TO_ELEMENT, &[19, 0]), Err(SaeVerdict::Ignored(_))));
    // The AP does not do group 19.
    assert_eq!(
        station.receive(1, STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED, &[19, 0]).unwrap_err(),
        SaeVerdict::Failed(SaeError::UnsupportedGroup)
    );
}

#[test]
fn frames_that_ask_for_a_message_again_get_no_more_sends_than_silence() {
    let (sta, ap) = (mac("020000000001"), mac("020000000002"));
    let pwe = pwe_hunting_and_pecking(&sta, &ap, b"secret123").unwrap();
    let (mut station, first) = SaeStation::start(Variant::HuntingAndPecking, pwe, &mut counter_random(4));
    let SaeOutput::Send { transaction, status, fields } = first else { panic!() };
    // Anyone can write a token request in the AP's name, each with another token.
    let ask = |n: u8| [&GROUP.to_le_bytes()[..], &[n; 32]].concat();
    for n in 1..MAX_SENDS {
        assert_eq!(station.receive(1, STATUS_ANTI_CLOGGING_TOKEN_REQUIRED, &ask(n)).unwrap().len(), 1);
    }
    assert!(matches!(
        station.receive(1, STATUS_ANTI_CLOGGING_TOKEN_REQUIRED, &ask(MAX_SENDS)),
        Err(SaeVerdict::Ignored(_))
    ));
    assert!(station.retransmit().is_none());
    // The AP's commit still goes on with the exchange, and the confirm has its own count.
    let mut responder = SaeResponder::new(Variant::HuntingAndPecking, pwe, None);
    let replies = responder.receive(transaction, status, &fields, &mut counter_random(8)).unwrap();
    let SaeOutput::Send { transaction, status, fields } = &replies[0] else { panic!() };
    for _ in 0..MAX_SENDS {
        assert_eq!(station.receive(*transaction, *status, fields).unwrap().len(), 1);
    }
    assert!(matches!(station.receive(*transaction, *status, fields), Err(SaeVerdict::Ignored(_))));
    assert!(station.retransmit().is_none());
}
