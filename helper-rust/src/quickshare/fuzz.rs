// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Property tests of what a stranger nearby can reach: before the key exchange (what the air and the network announce,
//! Weave packets, the UKEY2 messages, a whole conversation up to its keys) and after it (the secure channel, the
//! payloads put back together, the sharing layer on both sides). Each is fed hostile values, built field by field or
//! mutated from real ones. They run in every `cargo test`; a seeded generator makes every failure replayable. The offers
//! to move to another medium have theirs in `upgrade/fuzz.rs`.
//!
//! What must hold whatever comes in: no panic, no wait without end, memory within the documented bounds, keys only from
//! an exchange nobody touched, and files only in the download folder.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::bytes::Bytes;
use prost::Message;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{duplex, AsyncReadExt, DuplexStream};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use super::ble::{self, Central, GattEvent, ENDPOINT_ID_LEN, SERVICE_ID_HASH};
use super::crypto::{hkdf, hmac_sha256, SECURE_MESSAGE_SALT};
use super::discovery::{device_from, kind_of, MAX_ADDRESSES};
use super::framing::{read_frame, write_frame, MAX_FRAME_BYTES, MAX_HANDSHAKE_FRAME_BYTES};
use super::payload::{Assembler, MAX_PAYLOAD_BYTES};
use super::proto::location::nearby::connections as nc;
use super::proto::location::nearby::connections::payload_transfer_frame as ptf;
use super::proto::nearby::sharing::service::proto as ns;
use super::proto::securemessage::{Header, HeaderAndBody, SecureMessage};
use super::receiver::testing::connection_request;
use super::receiver::{connection_response_accept, converse, endpoint_info, endpoint_info_name, METADATA_KEY_LEN};
use super::scan::{continuity_types, parse_on_air, Section, Sighting};
use super::secure::{SecureChannel, SecureError};
use super::sender::{self, Config, Event, LocalFile};
use super::sharing::testing::{introduction, kind_of as kind_of_sharing, Phone};
use super::sharing::{
    self, offline, paired_key_encryption, paired_key_result, payload_frame, response, sharing_frame, Options, Peer,
    LAST_CHUNK,
};
use super::stick_ble::sighting_of;
use super::ukey2::{Client, Server, Ukey2Error};
use super::upgrade::fuzz::XorShift;
use super::weave::{self, FrameLengths, FrameSplitter, Packet, Reassembler};
use super::{base64url, upgrade};
use crate::inbox::Inbox;
use crate::transfer::{Coordinator, Decision, Limits, Medium, Outcome, Timeouts, TransferEvent};
use crate::BoxError;

/// How long a conversation whose phone is gone may take to end.
const ENDS_WITHIN: Duration = Duration::from_secs(30);

// ---- What is announced ----

fn info(rng: &mut XorShift) -> Vec<u8> {
    let whole = endpoint_info(&rng.text(12), [7; METADATA_KEY_LEN]);
    if rng.chance(3) {
        whole
    } else {
        rng.mutated(&whole)
    }
}

fn on_air(rng: &mut XorShift) -> Vec<u8> {
    let info = info(rng);
    let short = &info[..info.len().min(17)];
    let payload = if rng.chance(2) {
        ble::fast_advertisement(b"AbCd", short).and_then(|payload| ble::fast_on_air(&payload, [1, 2]))
    } else {
        ble::long_advertisement(b"Wxyz", &info, [1, 2, 3, 4, 5, 6])
            .and_then(|payload| ble::long_on_air(&payload, [1, 2]))
    };
    payload.unwrap_or_default()
}

#[test]
fn hostile_advertisements_give_only_a_device_with_a_well_formed_id() {
    let mut rng = XorShift(0x00ad_5eed);
    let mut read = 0;
    for _ in 0..20_000 {
        let whole = on_air(&mut rng);
        let data = if rng.chance(8) { rng.bytes(64) } else { rng.mutated(&whole) };
        let Some(advert) = parse_on_air(&data) else { continue };
        read += 1;
        assert_eq!(advert.endpoint_id.len(), ENDPOINT_ID_LEN);
        assert!(advert.endpoint_id.bytes().all(|byte| byte.is_ascii_alphanumeric()), "{:?}", advert.endpoint_id);
        assert!(advert.info.len() <= data.len());
        let _ = kind_of(&advert.info);
        if let Some(name) = endpoint_info_name(&advert.info) {
            assert!(name.chars().count() <= 255);
        }
    }
    assert!(read > 1_000, "only {read} were read: the mutations leave nothing to look at");
}

#[test]
fn hostile_sections_and_events_of_the_stick_never_panic() {
    let mut rng = XorShift(0x5ec7_1045);
    for _ in 0..20_000 {
        let sections = (0..rng.below(4))
            .map(|_| {
                let mut data = ble::SERVICE_UUID.to_le_bytes().to_vec();
                data.extend(on_air(&mut rng));
                let kinds = [0x16, 0xff, 0x09, rng.next() as u8];
                Section { kind: kinds[rng.below(kinds.len())], data: rng.mutated(&data) }
            })
            .collect();
        let sighting = Sighting { address: rng.next(), rssi: -50, connectable: true, name: None, sections };
        let _ = (sighting.quick_share(), sighting.is_apple(), sighting.is_apple_in_use());
        let bytes = rng.bytes(40);
        assert!(continuity_types(&bytes).len() <= bytes.len() / 2);
        let event = json!({
            "address": rng.text(6), "uuid": rng.next() >> rng.below(64), "data": rng.text(8), "rssi": rng.next() as i64,
            "connectable": rng.chance(2),
        });
        assert!(sighting_of(&event).is_none(), "an address of {event} is not one");
    }
}

#[test]
fn hostile_announcements_on_the_network_give_only_devices_a_send_may_connect_to() {
    let mut rng = XorShift(0x3d25_0001);
    let mut found = 0;
    for _ in 0..20_000 {
        let mut instance = vec![ble::VERSION_AND_PCP];
        instance.extend_from_slice(b"AbCd");
        instance.extend_from_slice(&SERVICE_ID_HASH);
        instance.extend_from_slice(&[0, 0]);
        if rng.chance(3) {
            instance = rng.mutated(&instance);
        }
        let mut name = format!("{}.{}", base64url::encode(&instance), super::receiver::SERVICE_TYPE);
        if rng.chance(4) {
            name = String::from_utf8_lossy(&rng.mutated(name.as_bytes())).into_owned();
        }
        let addresses: HashSet<Ipv4Addr> = (0..rng.below(40))
            .map(|_| match rng.below(4) {
                0 => Ipv4Addr::new(127, 0, 0, rng.next() as u8),
                1 => Ipv4Addr::from([0; 4]),
                _ => Ipv4Addr::from(rng.next() as u32),
            })
            .collect();
        let record = match rng.below(4) {
            0 => rng.text(20),
            _ => base64url::encode(&info(&mut rng)),
        };
        let Some(device) = device_from(&name, &rng.text(20), rng.next() as u16, &addresses, Some(&record)) else {
            continue;
        };
        found += 1;
        assert!((1..=MAX_ADDRESSES).contains(&device.addresses.len()));
        assert!(device.addresses.iter().all(|address| {
            addresses.contains(address)
                && !address.is_loopback()
                && !address.is_unspecified()
                && !address.is_multicast()
                && !address.is_broadcast()
        }));
        assert_ne!(device.port, 0);
        assert!(device.endpoint_id.len() == ENDPOINT_ID_LEN);
        assert!(device.endpoint_id.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    }
    assert!(found > 1_000, "only {found} were taken");
}

// ---- Weave ----

/// A packet as a phone may write it: any kind, whole or not, with a frame, a control frame or anything in it.
fn weave_packet(rng: &mut XorShift, counter: &mut u8) -> Vec<Vec<u8>> {
    let mut message = if rng.chance(4) { vec![0, 0, 0] } else { SERVICE_ID_HASH.to_vec() };
    message.extend_from_slice(&[0, 0, 0, rng.next() as u8]);
    message.extend(rng.bytes(300));
    let packets = match rng.below(8) {
        0 => vec![weave::connection_request(rng.next() as u16)],
        1 => vec![weave::connection_confirm(rng.next() as u16)],
        2 => vec![weave::error_packet(*counter)],
        3 => vec![rng.bytes(24)],
        4 => vec![weave::introduction(), weave::disconnection(), weave::acknowledgement(rng.next() as u32)],
        _ => weave::data_packets(&message, 20 + rng.below(200), counter),
    };
    packets.into_iter().map(|packet| if rng.chance(12) { rng.mutated(&packet) } else { packet }).collect()
}

#[test]
fn hostile_weave_packets_are_put_together_within_their_bounds() {
    let mut rng = XorShift(0x0fef_3000);
    let (mut reassembler, mut lengths, mut counter) = (Reassembler::default(), FrameLengths::default(), 0);
    let mut whole = 0;
    // What a message may hold: every byte of it came in a packet since the one that began it.
    let mut came = 0;
    for _ in 0..20_000 {
        for packet in weave_packet(&mut rng, &mut counter) {
            let Some(Packet::Data { first, last, payload }) = weave::parse(&packet) else { continue };
            came = if first { payload.len() } else { came + payload.len() };
            if let Some(message) = reassembler.push(first, last, &payload) {
                whole += 1;
                assert_eq!(message.len(), came);
                assert!(lengths.push(&message).len() <= message.len() / 4 + 1);
            }
        }
        let bytes = rng.bytes(64);
        if let Ok(frames) = FrameSplitter::default().push(&bytes) {
            assert!(bytes.starts_with(&frames.concat()));
        }
    }
    assert!(whole > 1_000, "only {whole} messages were whole");
}

/// Notifications to phones nobody plays.
struct Unheard;

impl weave::CentralSink for Unheard {
    fn send_to(&self, _: &Central, _: &[u8]) -> Result<(), BoxError> {
        Ok(())
    }
}

#[tokio::test]
async fn a_weave_server_fed_anything_still_opens_the_next_socket() {
    let mut rng = XorShift(0x7ea5_e44e);
    let (events, gatt) = ble::gatt_events();
    let (opened, mut connections) = mpsc::channel::<DuplexStream>(4);
    let server = tokio::spawn(weave::serve(gatt, Unheard, opened, |_| {}));
    let latest = Arc::new(Mutex::new(0));
    let count = Arc::clone(&latest);
    // Each conversation reads what comes until its socket ends.
    tokio::spawn(async move {
        while let Some(mut stream) = connections.recv().await {
            *count.lock().unwrap() += 1;
            tokio::spawn(async move {
                let mut buffer = [0; 1024];
                while matches!(stream.read(&mut buffer).await, Ok(read) if read > 0) {}
            });
        }
    });
    let phones = [Central("one".to_string()), Central("two".to_string())];
    let write = |central: &Central, bytes| GattEvent::Write { central: central.clone(), bytes, max_value: 244 };
    let mut counter = 0;
    for _ in 0..5_000 {
        let phone = &phones[rng.below(2)];
        if rng.chance(20) {
            let subscribed = phones.iter().filter(|_| rng.chance(2)).cloned().collect();
            events.send(GattEvent::Subscribers(subscribed)).await.unwrap();
        }
        for packet in weave_packet(&mut rng, &mut counter) {
            events.send(write(phone, packet)).await.unwrap();
        }
    }
    // Whoever has the socket ends it, and the next one who asks gets one.
    for phone in &phones {
        events.send(write(phone, weave::error_packet(0))).await.unwrap();
    }
    let before = loop {
        let before = *latest.lock().unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        if before == *latest.lock().unwrap() && events.capacity() == events.max_capacity() {
            break before;
        }
    };
    events.send(write(&phones[0], weave::connection_request(244))).await.unwrap();
    timeout(ENDS_WITHIN, async {
        while *latest.lock().unwrap() == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the socket opened");
    drop(events);
    timeout(ENDS_WITHIN, server).await.expect("the server ends with its events").unwrap();
}

// ---- The key exchange ----

#[test]
fn an_exchange_that_was_touched_never_gives_keys() {
    let mut rng = XorShift(0x0ec_d5a);
    for _ in 0..40 {
        let (client, client_init) = Client::start().unwrap();
        let (server, server_init) = Server::accept(&client_init).unwrap();
        // The last message is held to its commitment, byte for byte.
        let (client_finish, session) = client.finish(&server_init).unwrap();
        let touched = rng.mutated(&client_finish);
        if touched != client_finish {
            assert_eq!(server.finish(&touched).unwrap_err(), Ukey2Error::CommitmentMismatch);
        } else {
            assert_eq!(server.finish(&touched).unwrap().pin(), session.pin());
        }
        // A first answer that was touched and still reads as one gives other keys than the server's.
        let (client, client_init) = Client::start().unwrap();
        let (server, server_init) = Server::accept(&client_init).unwrap();
        let touched = rng.mutated(&server_init);
        if let Ok((client_finish, mut session)) = client.finish(&touched) {
            let mut theirs = server.finish(&client_finish).unwrap();
            let sealed = session.channel.encrypt(b"hello").unwrap();
            assert_eq!(theirs.channel.decrypt(&sealed).is_ok(), touched == server_init);
        }
    }
}

#[test]
fn hostile_first_messages_are_refused_or_answered_and_never_panic() {
    let mut rng = XorShift(0x2222_c11e);
    let (_, client_init) = Client::start().unwrap();
    let (mut answered, mut refused) = (0, 0);
    // Each answer costs a key pair: enough of them, while most are refused before.
    while answered < 150 && refused < 20_000 {
        let message = if rng.chance(10) { rng.bytes(200) } else { rng.mutated(&client_init) };
        match Server::accept(&message) {
            Ok(_) => answered += 1,
            Err(error) => {
                refused += 1;
                assert!(error.to_string().chars().count() < 300);
            }
        }
    }
    assert!(answered > 0 && refused > 0);
}

// ---- The secure channel ----

const PHONE_KEY: [u8; 32] = [3; 32];
const COMPUTER_KEY: [u8; 32] = [9; 32];

fn channels() -> (SecureChannel, SecureChannel) {
    (SecureChannel::new(&PHONE_KEY, &COMPUTER_KEY), SecureChannel::new(&COMPUTER_KEY, &PHONE_KEY))
}

#[test]
fn a_secure_message_that_was_touched_is_refused_and_the_next_genuine_one_still_opens() {
    let mut rng = XorShift(0x5ec_c4a7);
    let (mut phone, mut computer) = channels();
    for _ in 0..3_000 {
        let message = rng.bytes(100);
        let sealed = phone.encrypt(&message).unwrap();
        for _ in 0..4 {
            let touched = rng.mutated(&sealed);
            // Bytes a decoder skips can be added around the signed part: what opens is then the message itself.
            match computer.open(Bytes::from(touched)) {
                Ok(opened) => {
                    assert_eq!(opened, message);
                    assert_eq!(computer.decrypt(&sealed), Err(SecureError::BadSequence), "it opens once");
                }
                Err(_) => continue,
            }
            break;
        }
        let again = phone.encrypt(&message).unwrap();
        match computer.decrypt(&sealed) {
            Ok(opened) => assert_eq!(opened, message),
            Err(error) => assert_eq!(error, SecureError::BadSequence),
        }
        assert_eq!(computer.decrypt(&again).unwrap(), message);
    }
}

/// What the phone's own key signs is still a stranger's: the header, the padding and the payload are anything.
#[test]
fn a_signed_message_with_anything_inside_is_refused_and_never_panics() {
    let mut rng = XorShift(0x0051_60ed);
    let signing = hkdf(&PHONE_KEY, &SECURE_MESSAGE_SALT, b"SIG:1");
    let (mut phone, mut computer) = channels();
    let genuine = SecureMessage::decode(phone.encrypt(b"hello").unwrap().as_slice()).unwrap();
    for _ in 0..20_000 {
        let header_and_body = if rng.chance(2) {
            rng.mutated(&genuine.header_and_body)
        } else {
            HeaderAndBody {
                header: Header {
                    signature_scheme: 1 + rng.below(2) as i32,
                    encryption_scheme: 1 + rng.below(3) as i32,
                    verification_key_id: None,
                    decryption_key_id: None,
                    iv: (!rng.chance(8)).then(|| if rng.chance(4) { rng.bytes(40) } else { vec![1; 16] }),
                    public_metadata: (!rng.chance(8)).then(|| rng.bytes(6)),
                    associated_data_length: None,
                },
                body: rng.bytes(80).into(),
            }
            .encode_to_vec()
        };
        let signature = hmac_sha256(&signing, &header_and_body).to_vec();
        let signed_length = header_and_body.len();
        let message = SecureMessage { header_and_body: header_and_body.into(), signature: signature.into() };
        if let Ok(opened) = computer.open(Bytes::from(message.encode_to_vec())) {
            assert!(opened.len() < signed_length);
            // It had all it needs, the first sequence number too: the channel starts again for the next round.
            computer = channels().1;
        }
    }
}

// ---- Payloads ----

#[test]
fn hostile_chunks_give_only_payloads_of_the_announced_size() {
    let mut rng = XorShift(0x0a55_e3b1);
    let mut whole = 0;
    for _ in 0..3_000 {
        let mut assembler = Assembler::default();
        let mut held = [0i64; 5];
        // The first error ends a conversation, and its assembler with it.
        for _ in 0..40 {
            let id = rng.below(held.len());
            let totals = [4, 64, 64, 64, 300, MAX_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES + 1, -1, i64::MAX];
            let total = totals[if rng.chance(40) { rng.below(totals.len()) } else { 1 }];
            let offset = if rng.chance(40) { rng.next() as i64 } else { held[id] };
            let mut body = rng.bytes(32);
            if !rng.chance(40) {
                body.truncate((total - held[id]).clamp(0, 32) as usize);
            }
            let length = body.len() as i64;
            let last = held[id] + length == total || rng.chance(40);
            let limit = if rng.chance(40) { 32 } else { MAX_PAYLOAD_BYTES };
            match assembler.push(id as i64, total, limit, offset, last, body.into()) {
                Ok(Some(payload)) => {
                    whole += 1;
                    assert!(last && payload.len() as i64 == total && total <= limit);
                    held[id] = 0;
                }
                Ok(None) => held[id] += length,
                Err(_) => break,
            }
        }
    }
    assert!(whole > 500, "only {whole} payloads were whole");
}

// ---- Whole conversations ----

const FILE_IDS: usize = 5;

fn sharing_message(rng: &mut XorShift) -> ns::Frame {
    use ns::connection_response_frame::Status;
    let sizes = [0, 1, 40, 40, 40, -1, i64::MAX, 1 << 40];
    match rng.below(8) {
        0 => paired_key_encryption().unwrap(),
        1 => paired_key_result(),
        2 => sharing_frame(ns::v1_frame::FrameType::Cancel, |_| {}),
        3 => response([Status::Accept, Status::Reject, Status::NotEnoughSpace, Status::Unknown][rng.below(4)]),
        _ => {
            let names: Vec<String> = (0..=rng.below(FILE_IDS)).map(|_| file_name(rng)).collect();
            let files: Vec<(i64, &str, i64)> = names
                .iter()
                .enumerate()
                .map(|(id, name)| {
                    let kinds = if rng.chance(4) { sizes.len() } else { 5 };
                    (id as i64, name.as_str(), sizes[rng.below(kinds)])
                })
                .collect();
            let mut frame = introduction(&files);
            let introduction = frame.v1.as_mut().and_then(|v1| v1.introduction.as_mut()).unwrap();
            for file in &mut introduction.file_metadata {
                file.parent_folder = rng.chance(3).then(|| format!("../{}/..\\{}", rng.text(4), rng.text(4)));
            }
            if rng.chance(3) {
                introduction.text_metadata.push(ns::TextMetadata {
                    text_title: Some(rng.text(10)),
                    payload_id: Some(rng.below(FILE_IDS + 2) as i64),
                    size: Some(sizes[rng.below(sizes.len())]),
                    ..Default::default()
                });
            }
            frame
        }
    }
}

/// A file name as a phone may give it: often one that would leave the download folder, or that Windows acts on.
fn file_name(rng: &mut XorShift) -> String {
    let hostile = ["../../out.txt", "C:\\out.txt", "CON", ".lnk", "a/../../b", "", "x:y"];
    if rng.chance(2) {
        hostile[rng.below(hostile.len())].to_string()
    } else {
        rng.text(12)
    }
}

/// A phone that does what it should up to the user's yes, and in part of the cases to the end of its files, all of 40
/// bytes: what comes after then meets a transfer that is under way or over, whatever the timing.
async fn begin_well(phone: &mut Phone<DuplexStream>, rng: &mut XorShift) {
    phone.send_sharing(&paired_key_encryption().unwrap()).await;
    phone.send_sharing(&paired_key_result()).await;
    let names: Vec<String> = (0..=rng.below(3)).map(|_| file_name(rng)).collect();
    let files: Vec<(i64, &str, i64)> =
        names.iter().enumerate().map(|(id, name)| (id as i64, name.as_str(), 40)).collect();
    phone.send_sharing(&introduction(&files)).await;
    while kind_of_sharing(&phone.read_sharing().await) != ns::v1_frame::FrameType::Response {}
    if rng.chance(3) {
        for (id, _, _) in &files {
            phone.send_file(*id, &[7; 40], 25).await;
        }
    }
}

/// The frames of one thing a phone does, most of them well formed: the conversation goes on far enough to be tried.
fn hostile_frames(rng: &mut XorShift) -> Vec<nc::OfflineFrame> {
    use nc::v1_frame::FrameType;
    let bytes = ptf::payload_header::PayloadType::Bytes;
    let file = ptf::payload_header::PayloadType::File;
    match rng.below(12) {
        0..=3 => {
            let body = sharing_message(rng).encode_to_vec();
            let body = if rng.chance(10) { rng.mutated(&body) } else { body };
            let (id, size) = (100 + rng.below(3) as i64, body.len() as i64);
            vec![payload_frame(id, bytes, size, 0, 0, body), payload_frame(id, bytes, size, size, LAST_CHUNK, vec![])]
        }
        4..=6 => {
            let id = rng.below(FILE_IDS) as i64;
            let mut chunk = payload_frame(id, file, 40, 0, 0, vec![7; 40]);
            let header = chunk
                .v1
                .as_mut()
                .and_then(|v1| v1.payload_transfer.as_mut())
                .and_then(|transfer| transfer.payload_header.as_mut())
                .unwrap();
            header.parent_folder = rng.chance(3).then(|| format!("..\\{}", rng.text(5)));
            header.last_modified_timestamp_millis = rng.chance(3).then(|| rng.next() as i64);
            vec![chunk, payload_frame(id, file, 40, 40, LAST_CHUNK, vec![])]
        }
        7 => {
            let (kind, body) = (if rng.chance(2) { file } else { bytes }, rng.bytes(60));
            let sizes = [40, 0, -1, i64::MAX, body.len() as i64];
            let (size, offset) = (sizes[rng.below(5)], sizes[rng.below(5)]);
            vec![payload_frame(rng.below(8) as i64, kind, size, offset, rng.below(4) as i32, body)]
        }
        8 => vec![[
            upgrade::last_write(),
            upgrade::safe_to_close(),
            upgrade::failure(5),
            upgrade::introduction_ack(),
            upgrade::client_introduction("AbCd", rng.chance(2)),
            upgrade::path_available(&[Ipv4Addr::new(192, 0, 2, 1)], 9),
        ][rng.below(6)]
        .clone()],
        9 => vec![offline(FrameType::BandwidthUpgradeRetry, |v1| {
            v1.bandwidth_upgrade_retry = Some(nc::BandwidthUpgradeRetryFrame {
                supported_medium: (0..rng.below(40)).map(|_| rng.below(12) as i32).collect(),
                ..Default::default()
            });
        })],
        10 => vec![offline(FrameType::KeepAlive, |_| {})],
        _ => {
            let whole = upgrade::path_available(&[Ipv4Addr::new(192, 0, 2, 1)], 9).encode_to_vec();
            nc::OfflineFrame::decode(rng.mutated(&whole).as_slice()).into_iter().collect()
        }
    }
}

/// Writes hostile frames until the computer hangs up or enough were tried, then goes.
async fn play(mut phone: Phone<DuplexStream>, rng: &mut XorShift, things: usize) {
    for _ in 0..things {
        for frame in hostile_frames(rng) {
            let sealed = if rng.chance(60) { rng.bytes(80) } else { phone.seal(&frame) };
            if write_frame(&mut phone.stream, &sealed).await.is_err() {
                return;
            }
        }
        tokio::task::yield_now().await;
    }
}

/// Every file under `dir`.
fn files_in(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_in(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// A receiver whose user takes every offer, with its download folder inside `dir`.
fn receiver_in(dir: &TempDir) -> (Arc<Coordinator>, mpsc::Receiver<TransferEvent>, Arc<Mutex<usize>>) {
    let downloads = dir.path().join("downloads");
    std::fs::create_dir(&downloads).unwrap();
    let (coordinator, mut offers, events) =
        Coordinator::new(Inbox::new(downloads), Limits::default(), Timeouts::default());
    let offered = Arc::new(Mutex::new(0));
    let count = Arc::clone(&offered);
    tokio::spawn(async move {
        while let Some(request) = offers.recv().await {
            *count.lock().unwrap() += 1;
            let _ = request.respond.send(Decision::Accept);
        }
    });
    (coordinator, events, offered)
}

fn on_loopback() -> Options {
    Options { upgrade_addresses: Some(vec![Ipv4Addr::LOCALHOST]), ..Options::default() }
}

#[tokio::test]
async fn a_receiver_told_anything_after_the_key_exchange_ends_and_writes_only_in_its_folder() {
    let mut rng = XorShift(0x5a4e_0001);
    let (mut started, mut completed) = (0, 0);
    for case in 0..250 {
        let dir = TempDir::new().unwrap();
        let (coordinator, mut events, _) = receiver_in(&dir);
        let (ours, theirs) = duplex(1 << 20);
        let (phone, computer) = channels();
        let peer = Peer {
            endpoint_id: "AbCd".to_string(),
            name: rng.text(8),
            kind: kind_of(&[2]),
            wifi_lan: rng.chance(2),
            wifi_hotspot: false,
            address: None,
        };
        let conversation = tokio::spawn(sharing::receive(
            ours,
            computer,
            peer,
            "0000".to_string(),
            Arc::clone(&coordinator),
            on_loopback(),
            |_| {},
        ));
        // The events are taken as they come, as the session does.
        let told = tokio::spawn(async move {
            let (mut accepted, mut saved, mut ends) = (HashSet::new(), Vec::new(), Vec::new());
            while let Some(event) = events.recv().await {
                match event {
                    TransferEvent::Medium { transfer_id, .. } => {
                        accepted.insert(transfer_id);
                    }
                    TransferEvent::Done { transfer_id, outcome } => {
                        ends.push(transfer_id);
                        if let Outcome::Completed { saved: files } = outcome {
                            saved.push(files);
                        }
                    }
                    _ => {}
                }
            }
            (accepted, saved, ends)
        });
        let mut phone = Phone { stream: theirs, channel: phone };
        if rng.chance(2) {
            begin_well(&mut phone, &mut rng).await;
        }
        play(phone, &mut rng, 24).await;
        let ended = timeout(ENDS_WITHIN, conversation).await;
        let _ = ended.unwrap_or_else(|_| panic!("case {case} did not end")).expect("no panic");
        coordinator.wait_until_idle(ENDS_WITHIN).await;
        assert!(!coordinator.is_busy(), "case {case} left its transfer open");
        drop(coordinator);
        let (accepted, saved, ends) = timeout(ENDS_WITHIN, told).await.expect("the events end").unwrap();
        started += accepted.len();
        completed += saved.len();
        assert!(accepted.iter().all(|id| ends.iter().filter(|end| *end == id).count() == 1), "case {case}: {ends:?}");
        let downloads = dir.path().join("downloads");
        assert!(saved.iter().flatten().all(|file| file.path.starts_with(&downloads) && file.path.is_file()));
        let written = files_in(dir.path());
        assert!(written.iter().all(|path| path.starts_with(&downloads)), "case {case}: {written:?}");
    }
    assert!(started > 80 && completed > 20, "{started} started and {completed} completed: too few to have tried much");
}

#[tokio::test]
async fn a_receiver_told_anything_before_the_key_exchange_offers_nothing() {
    let mut rng = XorShift(0x9e7_0002);
    let (_, client_init) = Client::start().unwrap();
    for case in 0..150 {
        let dir = TempDir::new().unwrap();
        let (coordinator, _events, offered) = receiver_in(&dir);
        let (ours, mut theirs) = duplex(1 << 20);
        let conversation = tokio::spawn(converse(ours, None, on_loopback(), coordinator, |_| {}));
        let genuine = [connection_request(), client_init.clone(), connection_response_accept()];
        let touched = rng.below(genuine.len());
        for (step, frame) in genuine.iter().enumerate() {
            let frame = match rng.below(6) {
                _ if step != touched => frame.clone(),
                0 => rng.bytes(200),
                1 => vec![0; MAX_HANDSHAKE_FRAME_BYTES + 1],
                _ => rng.mutated(frame),
            };
            if write_frame(&mut theirs, &frame).await.is_err() {
                break;
            }
        }
        drop(theirs);
        let ended = timeout(ENDS_WITHIN, conversation).await;
        let ended = ended.unwrap_or_else(|_| panic!("case {case} did not end")).expect("no panic");
        assert!(ended.is_err(), "case {case} went past the key exchange");
        assert_eq!(*offered.lock().unwrap(), 0, "case {case}");
    }
}

/// The key exchange as a phone that receives does it.
async fn answered(mut stream: DuplexStream) -> Phone<DuplexStream> {
    read_frame(&mut stream, MAX_FRAME_BYTES).await.unwrap();
    let client_init = read_frame(&mut stream, MAX_FRAME_BYTES).await.unwrap();
    let (server, server_init) = Server::accept(&client_init).unwrap();
    write_frame(&mut stream, &server_init).await.unwrap();
    let client_finish = read_frame(&mut stream, MAX_FRAME_BYTES).await.unwrap();
    let session = server.finish(&client_finish).unwrap();
    write_frame(&mut stream, &connection_response_accept()).await.unwrap();
    Phone { stream, channel: session.channel }
}

#[tokio::test]
async fn a_sender_told_anything_by_the_phone_ends() {
    let mut rng = XorShift(0x5e4d_0003);
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("a.bin");
    std::fs::write(&path, vec![7u8; 20_000]).unwrap();
    let (mut waited, mut went) = (0, 0);
    for case in 0..80 {
        let (ours, theirs) = duplex(1 << 20);
        let config = Config {
            endpoint_id: "Wxyz".to_string(),
            device_name: "Computer".to_string(),
            medium: Medium::Bluetooth,
            // No network of its own: an offered address is never connected to.
            upgrade_networks: Some(Vec::new()),
            local: None,
            hotspots: false,
            stick_wifi: None,
            hotspot_host: None,
            leaves_ble: false,
        };
        let (events, mut told) = mpsc::unbounded_channel::<Event>();
        let (_cancel, cancelled) = watch::channel(false);
        // The PIN is confirmed at some point while the phone talks, or never.
        let (confirm, confirmed) = watch::channel(false);
        let (held, after) = (rng.chance(3), rng.below(6));
        let files = vec![LocalFile::open(&path).await.unwrap()];
        let send = tokio::spawn(sender::send(ours, config, files, events, confirmed, cancelled));
        let mut phone = answered(theirs).await;
        if !rng.chance(4) {
            // A phone that begins as it should, so that the rest reaches the later states.
            for frame in [paired_key_encryption().unwrap(), paired_key_result()] {
                phone.send_sharing(&frame).await;
            }
            if rng.chance(2) {
                phone.send_sharing(&response(ns::connection_response_frame::Status::Accept)).await;
            }
        }
        tokio::spawn(async move {
            for _ in 0..after {
                tokio::task::yield_now().await;
            }
            if !held {
                let _ = confirm.send(true);
            }
        });
        play(phone, &mut rng, 16).await;
        let ended = timeout(ENDS_WITHIN, send).await;
        let _ = ended.unwrap_or_else(|_| panic!("case {case} did not end")).expect("no panic");
        let told: Vec<Event> = std::iter::from_fn(|| told.try_recv().ok()).collect();
        let started = told.iter().any(|event| matches!(event, Event::Accepted | Event::Progress { .. }));
        assert!(!(held && started), "case {case} sent files without the PIN confirmed: {told:?}");
        waited += usize::from(told.contains(&Event::WaitingForConfirmation));
        went += usize::from(started);
    }
    assert!(waited > 10 && went > 10, "{waited} waited for the PIN and {went} started: too few to have tried much");
}
