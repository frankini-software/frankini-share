// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The receiver end to end over the loopback interface: owly-airdrop's own sender (what an iPhone speaks, as Owly
//! implements it) against frankini-airdrop's receiver, with the core's coordinator deciding and storing. No radio, no
//! awdl0.

use std::net::Ipv6Addr;
use std::sync::Mutex as StdMutex;

use frankini_airdrop::receive::{install_crypto, start, Item, Receiving, Setup};
use frankini_airdrop::send::{self, Content, Listed};
use owly_airdrop::driver::sender::{Payload, Sender as AirSender};
use owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
use owly_airdrop::proto::sender::{Config as SenderConfig, Outcome as AirOutcome};
use tokio::sync::{mpsc, watch};

use super::*;
use crate::airdrop::sending;
use crate::airdrop::{Ended, Event, Events, SendState};
use crate::inbox::Inbox;
use crate::transfer::{Decision, OfferRequest, Outcome, Timeouts, TransferEvent};

struct Fixture {
    receiving: Receiving,
    offers: mpsc::Receiver<OfferRequest>,
    events: mpsc::Receiver<TransferEvent>,
    downloads: tempfile::TempDir,
    _identity: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    let downloads = tempfile::tempdir().unwrap();
    let identity = tempfile::tempdir().unwrap();
    install_crypto();
    let (coordinator, offers, events) =
        Coordinator::new(Inbox::new(downloads.path().to_path_buf()), Limits::default(), Timeouts::default());
    let setup = Setup {
        address: Ipv6Addr::LOCALHOST,
        scope: 0,
        port: 0,
        name: "Test PC".into(),
        identity: frankini_airdrop::receive::kept_identity(identity.path()).unwrap(),
        media: Default::default(),
    };
    let receiving =
        start(setup, Arc::new(CoreHost { coordinator, say: None }), limits(&Limits::default())).await.unwrap();
    Fixture { receiving, offers, events, downloads, _identity: identity }
}

fn sender(name: &str) -> AirSender {
    install_crypto();
    AirSender::new(SenderConfig::new(name, "0123456789ab")).unwrap()
}

/// Plays the user: answers the next offer, and gives back what was offered.
fn user(
    mut offers: mpsc::Receiver<OfferRequest>,
    decision: Decision,
) -> tokio::task::JoinHandle<crate::transfer::Offer> {
    tokio::spawn(async move {
        let request = offers.recv().await.expect("an offer");
        let _ = request.respond.send(decision);
        request.offer
    })
}

async fn done(events: &mut mpsc::Receiver<TransferEvent>) -> (Outcome, Vec<TransferEvent>) {
    let mut seen = Vec::new();
    loop {
        match events.recv().await.expect("an event") {
            TransferEvent::Done { outcome, .. } => return (outcome, seen),
            other => seen.push(other),
        }
    }
}

const FLAGS: u32 = RECEIVER_FLAGS | SUPPORTS_DVZIP;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_photo_from_an_iphone_is_asked_for_and_stored_through_the_inbox() {
    let mut fx = fixture().await;
    let source = tempfile::tempdir().unwrap();
    let photo = source.path().join("IMG_0001.JPG");
    std::fs::write(&photo, vec![7u8; 300_000]).unwrap();
    let asked = user(std::mem::replace(&mut fx.offers, mpsc::channel(1).1), Decision::Accept);

    let outcome =
        sender("iPhone di Test").send(fx.receiving.local, &Payload::Files(vec![photo]), FLAGS, None).await.unwrap();
    assert_eq!(outcome, AirOutcome::Delivered);

    let offer = asked.await.unwrap();
    assert_eq!(offer.sender.name, "iPhone di Test");
    assert_eq!(offer.files.len(), 1);
    assert_eq!(offer.files[0].name, "IMG_0001.JPG");
    let (outcome, seen) = done(&mut fx.events).await;
    let Outcome::Completed { saved } = outcome else { panic!("{outcome:?}") };
    assert_eq!(saved.len(), 1);
    assert_eq!(std::fs::read(fx.downloads.path().join("IMG_0001.JPG")).unwrap(), vec![7u8; 300_000]);
    assert!(seen.iter().any(|e| matches!(e, TransferEvent::Medium { medium: Medium::Awdl, .. })));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_arrives_as_a_folder() {
    let mut fx = fixture().await;
    let source = tempfile::tempdir().unwrap();
    let album = source.path().join("Album");
    std::fs::create_dir_all(album.join("Day 2")).unwrap();
    std::fs::write(album.join("a.txt"), b"first").unwrap();
    std::fs::write(album.join("Day 2").join("b.txt"), b"second").unwrap();
    let asked = user(std::mem::replace(&mut fx.offers, mpsc::channel(1).1), Decision::Accept);
    let outcome = sender("Mac").send(fx.receiving.local, &Payload::Files(vec![album]), FLAGS, None).await.unwrap();
    assert_eq!(outcome, AirOutcome::Delivered);
    asked.await.unwrap();
    let (outcome, _) = done(&mut fx.events).await;
    assert!(matches!(outcome, Outcome::Completed { .. }), "{outcome:?}");
    assert_eq!(std::fs::read(fx.downloads.path().join("Album").join("a.txt")).unwrap(), b"first");
    assert_eq!(std::fs::read(fx.downloads.path().join("Album").join("Day 2").join("b.txt")).unwrap(), b"second");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declined_offer_stores_nothing() {
    let mut fx = fixture().await;
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("secret.pdf");
    std::fs::write(&file, b"no").unwrap();
    let asked = user(std::mem::replace(&mut fx.offers, mpsc::channel(1).1), Decision::Reject);
    let outcome = sender("Stranger").send(fx.receiving.local, &Payload::Files(vec![file]), FLAGS, None).await.unwrap();
    assert_eq!(outcome, AirOutcome::Declined);
    asked.await.unwrap();
    assert_eq!(done(&mut fx.events).await.0, Outcome::Rejected);
    let left: Vec<_> = std::fs::read_dir(fx.downloads.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name() != ".frankini-share-incoming")
        .collect();
    assert!(left.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn links_arrive_as_texts_and_are_never_opened() {
    let mut fx = fixture().await;
    let asked = user(std::mem::replace(&mut fx.offers, mpsc::channel(1).1), Decision::Accept);
    let url = "https://example.com/a?b=c".to_string();
    let outcome =
        sender("iPhone").send(fx.receiving.local, &Payload::Urls(vec![url.clone()]), FLAGS, None).await.unwrap();
    assert_eq!(outcome, AirOutcome::Delivered);
    let offer = asked.await.unwrap();
    assert_eq!(offer.texts.len(), 1);
    assert_eq!(offer.texts[0].kind, TextKind::Url);
    let (outcome, seen) = done(&mut fx.events).await;
    assert!(matches!(outcome, Outcome::Completed { .. }), "{outcome:?}");
    assert!(seen.iter().any(|e| matches!(e, TransferEvent::Text { text, .. } if text.text == url)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sender_that_knocks_finds_us_by_name() {
    let fx = fixture().await;
    let found = send::knock(&sender("x"), fx.receiving.local).await.expect("listed");
    assert_eq!(found.name, "Test PC");
    assert!(found.id.starts_with("ad-"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_core_s_own_send_reaches_a_receiver_and_tells_the_whole_story() {
    let mut fx = fixture().await;
    let asked = user(std::mem::replace(&mut fx.offers, mpsc::channel(1).1), Decision::Accept);
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("report.pdf");
    std::fs::write(&file, vec![1u8; 50_000]).unwrap();
    let told: Arc<StdMutex<Vec<Event>>> = Arc::default();
    let log = told.clone();
    let events: Events = Arc::new(move |event: Event| log.lock().unwrap().push(event));
    let to = Listed { id: "ad-1".into(), name: "Test PC".into(), model: None, addr: fx.receiving.local, flags: FLAGS };
    let (_cancel, cancelled) = watch::channel(false);
    sending::run(&sender("This PC"), to, Content::Files(vec![file]), "t-1".into(), events, cancelled).await;
    asked.await.unwrap();
    assert!(matches!(done(&mut fx.events).await.0, Outcome::Completed { .. }));
    let told = told.lock().unwrap();
    let t1 = || "t-1".to_string();
    assert_eq!(told.first(), Some(&Event::State { transfer_id: t1(), state: SendState::Connecting }));
    assert!(told.contains(&Event::Medium { transfer_id: t1(), medium: crate::transfer::Medium::Awdl }));
    // The last progress has every byte.
    let last_progress = told.iter().rev().find_map(|e| match e {
        Event::Progress { transfer_id, bytes_done, bytes_total } if *transfer_id == t1() => {
            Some((*bytes_done, *bytes_total))
        }
        _ => None,
    });
    assert!(last_progress.is_some_and(|(done, total)| done == total && total > 0), "{last_progress:?}");
    assert_eq!(told.last(), Some(&Event::Done { transfer_id: t1(), ended: Ended::Delivered }));
    let dones = told.iter().filter(|e| matches!(e, Event::Done { .. })).count();
    assert_eq!(dones, 1);
    assert_eq!(std::fs::read(fx.downloads.path().join("report.pdf")).unwrap().len(), 50_000);
}

#[test]
fn an_ask_becomes_an_offer_of_its_items_and_links() {
    let asked = |items: Vec<Item>, links: Vec<String>| Asked {
        sender_name: "iPhone".into(),
        sender_model: Some("iPhone12,8".into()),
        sender_id: "abc".into(),
        sender_certificate: Some(b"certificate".to_vec()),
        peer: Ipv6Addr::LOCALHOST,
        items,
        links,
    };
    let items = vec![
        Item { name: "a.jpg".into(), kind: "public.jpeg".into(), size: Some(10), folder: false },
        Item { name: "Album".into(), kind: "x".repeat(1000), size: None, folder: true },
    ];
    let (sender, files, texts) = offer_of(asked(items, Vec::new())).unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!((files[0].id.as_str(), files[0].size, files[0].mime.as_str()), ("item-0", 10, "public.jpeg"));
    assert_eq!(files[1].size, 0, "a folder's size is not a file's");
    assert_eq!(files[1].mime.chars().count(), 255);
    assert!(texts.is_empty());
    assert_eq!(sender.model.as_deref(), Some("iPhone12,8"));
    assert_eq!(sender.address, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    // The certificate's SHA-256, as `sha256sum` writes it.
    assert_eq!(sender.key.as_deref(), Some("03d66dd08835c1ca3f128cceacd1f31ac94163096b20f445ae84285bc0832d72"));
    let (_, files, links) = offer_of(asked(Vec::new(), vec!["https://x.y".into()])).unwrap();
    assert!(files.is_empty());
    assert_eq!((links[0].id.as_str(), links[0].size, links[0].kind), ("url-0", 11, TextKind::Url));
    assert!(offer_of(asked(Vec::new(), vec![String::new()])).is_none());
    assert!(offer_of(asked(Vec::new(), vec!["x".repeat(MAX_TEXT_BYTES as usize + 1)])).is_none());
}

#[test]
fn the_receiver_s_limits_are_the_coordinator_s() {
    let core = Limits::default();
    let given = limits(&core);
    assert_eq!(given.max_files as usize, core.max_files);
    assert_eq!(given.max_total_bytes, core.max_total_bytes);
}

#[test]
fn the_receiver_s_steps_reach_the_log_without_the_sender() {
    let downloads = tempfile::tempdir().unwrap();
    let (coordinator, _offers, _events) =
        Coordinator::new(Inbox::new(downloads.path().to_path_buf()), Limits::default(), Timeouts::default());
    let lines: Arc<StdMutex<Vec<String>>> = Arc::default();
    let heard = lines.clone();
    let host = CoreHost { coordinator, say: Some(Arc::new(move |line: String| heard.lock().unwrap().push(line))) };
    host.step(frankini_airdrop::receive::ReceiveStep::Asked { items: 2, links: 0 });
    host.step(frankini_airdrop::receive::ReceiveStep::TlsFailed("received fatal alert: BadCertificate".into()));
    assert_eq!(
        *lines.lock().unwrap(),
        [
            "AirDrop receive: an /Ask arrived: 2 item(s), 0 link(s)",
            "AirDrop receive: a sender's TLS handshake failed: received fatal alert: BadCertificate"
        ]
    );
}
