// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The stick's Bluetooth from the core's side, against the radio service's own session and rules on its fake machine:
//! opening while held, sightings, the wake beacon, a Weave link with the core's own Weave client, and letting go.

use std::sync::Arc;

use frankini_share_radio::fake::FakeHardware;
use frankini_share_radio::hardware::{BleSighting, MemoryStore};
use frankini_share_radio::protocol::encode_bytes;
use frankini_share_radio::radio::Radio;
use serde_json::json;
use tokio::io::AsyncWriteExt;

use super::*;
use crate::quickshare::ble;

const WAIT: Duration = Duration::from_secs(5);

/// A connector to an in-memory session of `radio`.
fn to(radio: &Arc<Radio>) -> Connect {
    let radio = radio.clone();
    Arc::new(move || {
        let radio = radio.clone();
        Box::pin(async move {
            let (ours, theirs) = tokio::io::duplex(256 * 1024);
            tokio::spawn(frankini_share_radio::session::serve(
                theirs,
                radio,
                Box::new(|| true),
                std::future::pending(),
            ));
            let (client, _, events) = Client::start(ours).await?;
            Ok((client, events))
        })
    })
}

/// A fake machine with one stick, taken (or not).
async fn machine(take: bool) -> (Arc<FakeHardware>, Arc<Radio>) {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
    if take {
        // The events are kept until the take is answered: a client whose events are dropped ends its connection at
        // the next event, and taking a stick sends some (the list changes, then its address is read).
        let (app, _events) = (to(&radio))().await.unwrap();
        let id = app.request("adapters.list", Value::Null, WAIT).await.unwrap()["adapters"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        app.request("adapters.take", json!({ "id": id }), WAIT).await.unwrap();
    }
    (fake, radio)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_it_opens_scans_and_hears_phones() {
    let (fake, radio) = machine(true).await;
    let stick = StickBle::start(&Handle::current(), "Frankini PC", to(&radio));
    assert_eq!(stick.availability(), Availability::Idle, "nothing opens before it is held");
    let _hold = stick.hold();
    let ready = stick.settled(WAIT).await;
    assert!(ready.usable(), "{ready:?}");
    let mut heard = stick.sightings();
    // A phone's fast advertisement, as the computer's own code builds them.
    let payload = ble::fast_advertisement(b"AB12", &[0x06, 1, 2, 3]).unwrap();
    let data = ble::fast_on_air(&payload, [0x11, 0x22]).unwrap();
    // The scan is turned on right after the open: give it the moment it takes.
    let sighting = loop {
        fake.hear(BleSighting {
            address: 0x4a2c_168e_d035,
            random: true,
            rssi: -51,
            connectable: true,
            extended: false,
            uuid: 0xfef3,
            data: data.clone(),
        });
        if let Ok(Ok(sighting)) = tokio::time::timeout(Duration::from_millis(200), heard.recv()).await {
            break sighting;
        }
    };
    assert_eq!((sighting.address, sighting.rssi, sighting.connectable), (0x4a2c_168e_d035, -51, true));
    let advert = sighting.quick_share().expect("a Quick Share advertisement");
    assert_eq!(advert.endpoint_id, "AB12");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ble_socket_over_the_stick_speaks_weave_with_the_phone() {
    let (fake, radio) = machine(true).await;
    let stick = StickBle::start(&Handle::current(), "Frankini PC", to(&radio));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let log = {
        let lines = lines.clone();
        move |line: String| lock(&lines).push(line)
    };
    let mut stream =
        tokio::time::timeout(WAIT, stick.connect(0x4a2c_168e_d035, log)).await.expect("in time").expect("a socket");
    // The fake phone confirmed the connection request: the client then introduces its socket (from its writer
    // thread, after the stream is handed over).
    let received = |count: usize| {
        let fake = fake.clone();
        async move {
            let deadline = tokio::time::Instant::now() + WAIT;
            while fake.phone_received(1).len() < count && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            fake.phone_received(1)
        }
    };
    let sent = received(2).await;
    assert_eq!(
        weave::parse(&sent[0]),
        Some(weave::Packet::ConnectionRequest { min_version: 1, max_version: 1, max_packet: 509 })
    );
    assert_eq!(sent.len(), 2, "the introduction follows the confirm");
    // A Nearby frame written to the stream goes to the phone as Weave data.
    stream.write_all(&[0, 0, 0, 3, 1, 2, 3]).await.unwrap();
    let last = received(3).await.pop().unwrap();
    assert!(matches!(weave::parse(&last), Some(weave::Packet::Data { .. })), "{last:02x?}");
    assert!(lock(&lines).iter().any(|l| l.contains("stick")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_that_does_not_answer_is_an_error_not_a_wait() {
    let (fake, radio) = machine(true).await;
    fake.refuse_connections(0x0102_0304_0506);
    let stick = StickBle::start(&Handle::current(), "Frankini PC", to(&radio));
    let error =
        tokio::time::timeout(WAIT, stick.connect(0x0102_0304_0506, |_| {})).await.expect("in time").unwrap_err();
    assert!(error.to_string().contains("did not answer"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wake_beacon_runs_on_its_slot_while_it_lives() {
    let (fake, radio) = machine(true).await;
    let stick = StickBle::start(&Handle::current(), "Frankini PC", to(&radio));
    let beacon = stick.wake(FastInitKind::Notify).await.unwrap();
    let running = fake.advertising();
    assert_eq!((running[&WAKE_SLOT].uuid, running[&WAKE_SLOT].connectable), (FAST_INIT_UUID, false));
    drop(beacon);
    let deadline = tokio::time::Instant::now() + WAIT;
    while fake.advertising().contains_key(&WAKE_SLOT) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!fake.advertising().contains_key(&WAKE_SLOT));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_stick_it_is_unavailable_and_says_why() {
    let (_fake, radio) = machine(false).await;
    let stick = StickBle::start(&Handle::current(), "Frankini PC", to(&radio));
    let _hold = stick.hold();
    let Availability::Unavailable(why) = stick.settled(WAIT).await else { panic!("not unavailable") };
    assert!(why.contains("stick"), "{why}");
    assert!(stick.connect(1, |_| {}).await.is_err());
    // Without the service at all.
    let none: Connect = Arc::new(|| Box::pin(async { Err(io::Error::new(io::ErrorKind::NotFound, "no pipe")) }));
    let alone = StickBle::start(&Handle::current(), "PC", none);
    let _hold = alone.hold();
    assert!(matches!(alone.settled(WAIT).await, Availability::Unavailable(why) if why.contains("no radio service")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_is_let_go_once_nothing_holds_it() {
    let (fake, radio) = machine(true).await;
    let stick = StickBle::start_with(&Handle::current(), "Frankini PC", to(&radio), Duration::from_millis(200));
    let hold = stick.hold();
    assert!(stick.settled(WAIT).await.usable());
    assert!(fake.ble_is_open());
    let mut changes = stick.inner.availability.subscribe();
    drop(hold);
    // The medium says it is idle once the service has answered its close, which it does after closing the stick's
    // Bluetooth: so the stick is closed by then. (Watching the stick instead and then the medium raced that answer.)
    tokio::time::timeout(WAIT, changes.wait_for(|a| *a == Availability::Idle)).await.expect("let go in time").unwrap();
    assert!(!fake.ble_is_open());
}

#[tokio::test]
async fn a_link_whose_packets_nobody_takes_ends_instead_of_filling_the_memory() {
    let none: Connect = Arc::new(|| Box::pin(async { Err(io::Error::new(io::ErrorKind::NotFound, "no pipe")) }));
    let stick = StickBle::start(&Handle::current(), "PC", none);
    let (packets, mut incoming) = mpsc::channel(LINK_BACKLOG);
    lock(&stick.inner.links).routes.insert(7, Route { packets, opened: None });
    let packet = json!({ "link": 7, "data": "AAAA" });
    for _ in 0..LINK_BACKLOG {
        assert!(route_link_event(&stick.inner, "ble.packet", &packet));
    }
    assert!(lock(&stick.inner.links).routes.contains_key(&7));
    route_link_event(&stick.inner, "ble.packet", &packet);
    assert!(!lock(&stick.inner.links).routes.contains_key(&7));
    // What had come is read, and then the end of the link.
    for _ in 0..LINK_BACKLOG {
        assert!(incoming.recv().await.is_some());
    }
    assert!(incoming.recv().await.is_none());
}

#[test]
fn sightings_from_the_service_are_read_strictly() {
    let good = json!({ "address": "4A:2C:16:8E:D0:35", "random": true, "rssi": -40, "connectable": false, "extended": true, "uuid": 0xfef3, "data": encode_bytes(&[1, 2]) });
    let sighting = sighting_of(&good).unwrap();
    assert_eq!(sighting.service_data(0xfef3), Some(&[1u8, 2][..]));
    for (field, bad) in [
        ("address", json!("4A:2C")),
        ("uuid", json!(70000)),
        ("data", json!("%%")),
        ("rssi", json!("loud")),
        ("connectable", json!(1)),
    ] {
        let mut wrong = good.clone();
        wrong[field] = bad;
        assert!(sighting_of(&wrong).is_none(), "{field}");
    }
}

/// What a phone sends to open a BLE socket to us and pass one Nearby frame: the connection request, its introduction,
/// and the frame behind the service id hash, as Weave data packets.
fn phone_says(fake: &FakeHardware, link: u16, frame: &[u8]) {
    fake.phone_sends(link, weave::connection_request(509));
    let mut counter = 1;
    let mut message = ble::SERVICE_ID_HASH.to_vec();
    message.extend_from_slice(frame);
    for whole in [weave::introduction(), message] {
        for packet in weave::data_packets(&whole, 509, &mut counter) {
            fake.phone_sends(link, packet);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_s_ble_socket_to_the_stick_reaches_the_receiver_as_a_byte_stream() {
    use tokio::io::AsyncReadExt;
    let (fake, radio) = machine(true).await;
    let stick = StickBle::start(&Handle::current(), "Frankini PC", to(&radio));
    let (connections, mut arrived) = mpsc::channel(4);
    let adverts = vec![
        StickAdvert {
            slot: FIRST_RECEIVER_SLOT,
            uuid: 0xfef3,
            data: vec![0x17; 40],
            extended: true,
            connectable: true,
        },
        StickAdvert {
            slot: FIRST_RECEIVER_SLOT + 1,
            uuid: 0xfef3,
            data: vec![0x37; 20],
            extended: false,
            connectable: true,
        },
    ];
    let receiving = stick.receive(adverts, connections, |_| {});
    assert!(stick.settled(WAIT).await.usable());
    // The advertisements run once the medium is open.
    let deadline = tokio::time::Instant::now() + WAIT;
    while fake.advertising().len() < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let running = fake.advertising();
    assert!(running[&FIRST_RECEIVER_SLOT].extended && running[&(FIRST_RECEIVER_SLOT + 1)].connectable);

    // The incoming link is announced before its packets, on the same queue: no wait between them.
    fake.phone_connects(0x8001, Some(FIRST_RECEIVER_SLOT));
    phone_says(&fake, 0x8001, &[0, 0, 0, 3, 7, 8, 9]);
    let mut stream = tokio::time::timeout(WAIT, arrived.recv()).await.expect("in time").expect("a byte stream");
    let mut frame = [0u8; 7];
    tokio::time::timeout(WAIT, stream.read_exact(&mut frame)).await.expect("in time").unwrap();
    assert_eq!(frame, [0, 0, 0, 3, 7, 8, 9]);
    // Our side answered the phone: the confirm first, then the acknowledgement of the frame's length.
    let deadline = tokio::time::Instant::now() + WAIT;
    while fake.phone_received(0x8001).len() < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let answered = fake.phone_received(0x8001);
    assert!(matches!(
        weave::parse(&answered[0]),
        Some(weave::Packet::ConnectionConfirm { version: Some(1), packet_size: Some(509) })
    ));
    assert!(matches!(weave::parse(&answered[1]), Some(weave::Packet::Data { .. })));

    // Receiving ends: the advertisements stop.
    drop(receiving);
    let deadline = tokio::time::Instant::now() + WAIT;
    while !fake.advertising().is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(fake.advertising().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_receiver_a_phone_s_link_is_let_go() {
    let (fake, radio) = machine(true).await;
    let stick = StickBle::start(&Handle::current(), "Frankini PC", to(&radio));
    let _hold = stick.hold();
    assert!(stick.settled(WAIT).await.usable());
    fake.phone_connects(0x8001, Some(1));
    let deadline = tokio::time::Instant::now() + WAIT;
    // The core closed it: the fake phone's link is gone, so what the phone sends no longer reaches anyone.
    loop {
        fake.phone_sends(0x8001, vec![1]);
        if fake.phone_received(0x8001).is_empty() && !fake.link_is_open(0x8001) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the link stayed open");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
