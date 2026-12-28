// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

use super::*;

fn events() -> (Events, Arc<Mutex<Vec<Event>>>) {
    let told: Arc<Mutex<Vec<Event>>> = Arc::default();
    let log = told.clone();
    (Arc::new(move |event: Event| log.lock().unwrap().push(event)), told)
}

/// The log lines `received` brings until each of `expected` began one (or the time is up, a failure).
async fn lines_until(received: &mut tokio::sync::mpsc::Receiver<Update>, expected: &[&str]) -> Vec<String> {
    let mut lines = Vec::new();
    let all = |lines: &Vec<String>| expected.iter().all(|e| lines.iter().any(|l: &String| l.starts_with(e)));
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while !all(&lines) {
            match received.recv().await {
                Some(Update::Log(line)) => lines.push(line),
                Some(_) => {}
                None => return,
            }
        }
    })
    .await;
    lines
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_radio_service_airdrop_is_simply_not_there() {
    let (sink, told) = events();
    let (updates, mut received) = updates_channel();
    // No service, whatever the machine running the test has.
    let missing: radio::Connect =
        Arc::new(|| Box::pin(async { Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no pipe")) }));
    let airdrop = AirDrop::start_with(&Handle::current(), sink, updates, missing);
    airdrop.discover(true);
    airdrop.receive(Some(ReceiveWant {
        name: "PC".into(),
        download_dir: std::env::temp_dir(),
        file_dates: FileDates::default(),
        media: Default::default(),
        identity_dir: None,
    }));
    // The log says each step it reached, and why it went no further.
    let expected =
        ["AirDrop: looking for receivers", "AirDrop: waiting for awdl0", "AirDrop: the radio service is not reachable"];
    let lines = lines_until(&mut received, &expected).await;
    for expected in expected {
        assert!(lines.iter().any(|l| l.starts_with(expected)), "{expected:?} not in {lines:?}");
    }
    assert!(airdrop.radio.link.borrow().is_none(), "no AWDL without the service");
    // Nothing is listed, so nothing can be sent to.
    let error = airdrop.send("PC".into(), "ad-0123456789abcdef", Content::Files(Vec::new()), ANSWER_WAIT).unwrap_err();
    assert_eq!(error, SendError::PeerGone);
    assert!(!airdrop.respond("nope", Decision::Accept));
    assert!(!airdrop.cancel("nope").await);
    assert!(matches!(airdrop.set_destination("nope", std::env::temp_dir()), Err(TransferError::UnknownFile)));
    assert!(told.lock().unwrap().iter().all(|event| !matches!(event, Event::PeerFound(_))));
    airdrop.discover(false);
    let stopped = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(update) = received.recv().await {
            if matches!(update, Update::Log(line) if line == "AirDrop: no longer looking for receivers") {
                return;
            }
        }
    });
    assert!(stopped.await.is_ok());
}

#[test]
fn airdrop_offers_name_their_transport() {
    let offer = Offer {
        transfer_id: "t".into(),
        sender: crate::transfer::Sender {
            name: "iPhone".into(),
            model: None,
            kind: None,
            id: "x".into(),
            address: None,
            bluetooth: None,
            key: None,
        },
        files: Vec::new(),
        texts: Vec::new(),
        total_bytes: 0,
        verification_code: None,
    };
    assert_eq!(airdrop_transport(&offer), Transport::AirDropAwdl);
    assert_eq!(serde_json::to_value(Transport::AirDropAwdl).unwrap(), "airdrop-awdl");
}

/// AirDrop on the loopback interface: awdl0 as `link` says, receiving on any port, an announcement that is only
/// counted, and no Bluetooth.
mod on_loopback {
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use frankini_share_radio::protocol::AwdlPeer;
    use owly_airdrop::driver::sender::{Payload, Sender as AirSender};
    use owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
    use owly_airdrop::proto::sender::{Config as SenderConfig, Outcome as AirOutcome};

    use super::*;
    use crate::transfer::Outcome;

    const LOOPBACK: Link = Link { index: 0, address: Ipv6Addr::LOCALHOST };

    /// An announcement that only counts itself while it lasts.
    struct Counted(Arc<AtomicUsize>);

    impl Announced for Counted {
        fn withdraw(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async move { drop(self) })
        }
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct Bench {
        airdrop: AirDrop,
        link: watch::Sender<Option<Link>>,
        _peers: watch::Sender<Vec<AwdlPeer>>,
        announced: Arc<AtomicUsize>,
        received: mpsc::Receiver<Update>,
        downloads: tempfile::TempDir,
    }

    fn bench() -> Bench {
        let (sink, _) = events();
        let (updates, received) = updates_channel();
        let (link, link_rx) = watch::channel(None);
        let (peers, peers_rx) = watch::channel(Vec::new());
        let announced: Arc<AtomicUsize> = Arc::default();
        let air = Air {
            port: 0,
            announce: {
                let announced = announced.clone();
                Arc::new(move |_, _, _| {
                    let announced = announced.clone();
                    Box::pin(async move {
                        announced.fetch_add(1, Ordering::SeqCst);
                        Some(Box::new(Counted(announced)) as Box<dyn Announced>)
                    })
                })
            },
            advertise: Arc::new(|| Ok(Box::new(()) as Box<dyn Send>)),
        };
        let radio = RadioLink::fixed(&Handle::current(), link_rx, peers_rx);
        let airdrop = AirDrop::start_on(&Handle::current(), sink, updates, radio, air);
        Bench { airdrop, link, _peers: peers, announced, received, downloads: tempfile::tempdir().unwrap() }
    }

    impl Bench {
        fn want(&self) -> ReceiveWant {
            ReceiveWant {
                name: "Test PC".into(),
                download_dir: self.downloads.path().to_path_buf(),
                file_dates: FileDates::default(),
                media: Default::default(),
                identity_dir: None,
            }
        }

        /// Where the receiver listens now, if it does.
        fn local(&self) -> Option<SocketAddrV6> {
            lock(&self.airdrop.shared).receiving.as_ref().map(|r| r.receiver.local)
        }

        /// The next update `pick` takes, skipping the others.
        async fn next<T>(&mut self, mut pick: impl FnMut(Update) -> Option<T>) -> T {
            tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    if let Some(found) = pick(self.received.recv().await.expect("updates")) {
                        return found;
                    }
                }
            })
            .await
            .expect("the update in time")
        }
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    }

    fn sender(name: &str) -> AirSender {
        receive::install_crypto();
        AirSender::new(SenderConfig::new(name, "0123456789ab")).unwrap()
    }

    fn a_log_line(start: &'static str) -> impl FnMut(Update) -> Option<()> {
        move |u| matches!(u, Update::Log(line) if line.starts_with(start)).then_some(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn receiving_stops_while_discovery_runs_beside_it() {
        let b = bench();
        b.link.send_replace(Some(LOOPBACK));
        b.airdrop.discover(true);
        b.airdrop.receive(Some(b.want()));
        until("receiving starts and is announced", || b.local().is_some() && b.announced.load(Ordering::SeqCst) == 1)
            .await;
        let listening = b.local().unwrap();
        // Both tasks wait for the same change: neither takes it from the other.
        b.airdrop.receive(None);
        until("receiving stops and is no longer announced", || {
            b.local().is_none() && b.announced.load(Ordering::SeqCst) == 0
        })
        .await;
        assert!(tokio::net::TcpStream::connect(listening).await.is_err(), "nobody listens any more");
        // Many changes in a row end where the last one says.
        for i in 0..20 {
            b.airdrop.receive((i % 2 == 0).then(|| b.want()));
            b.airdrop.discover(i % 3 == 0);
        }
        b.airdrop.receive(None);
        tokio::time::sleep(Duration::from_millis(300)).await;
        until("nothing is left receiving", || b.local().is_none() && b.announced.load(Ordering::SeqCst) == 0).await;
    }

    /// The wake advertisement stops while the list rests, starts again after, and receiving goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn while_the_list_rests_no_wake_advertisement_goes_out_and_receiving_goes_on() {
        let mut b = bench();
        b.link.send_replace(Some(LOOPBACK));
        b.airdrop.receive(Some(b.want()));
        b.airdrop.discover(true);
        b.next(a_log_line("AirDrop: the Bluetooth wake advertisement is on")).await;
        b.airdrop.rest(true);
        b.next(a_log_line("AirDrop: the Bluetooth wake advertisement rests")).await;
        until("receiving goes on", || b.local().is_some()).await;
        b.airdrop.rest(false);
        b.next(a_log_line("AirDrop: the Bluetooth wake advertisement is on")).await;
    }

    /// Withdrawing ends receiving and its announcement at once, for good, and keeps a transfer that waits for its
    /// folder, which finishing the held files then puts in the download folder.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn withdrawing_hides_the_computer_and_keeps_the_held_files() {
        let mut b = bench();
        b.link.send_replace(Some(LOOPBACK));
        b.airdrop.receive(Some(b.want()));
        until("receiving starts", || b.local().is_some()).await;
        let source = tempfile::tempdir().unwrap();
        let photo = source.path().join("IMG_0002.JPG");
        std::fs::write(&photo, vec![7u8; 50_000]).unwrap();
        let to = b.local().unwrap();
        let sent = tokio::spawn(async move {
            sender("iPhone").send(to, &Payload::Files(vec![photo]), RECEIVER_FLAGS | SUPPORTS_DVZIP, None).await
        });
        let id = b.next(|u| if let Update::Offer { offer, .. } = u { Some(offer.transfer_id) } else { None }).await;
        assert!(b.airdrop.respond(&id, Decision::AcceptThenChoose));
        b.next(|u| matches!(u, Update::AwaitingDestination { .. }).then_some(())).await;
        assert_eq!(sent.await.unwrap().unwrap(), AirOutcome::Delivered);
        let started = std::time::Instant::now();
        b.airdrop.withdraw().await;
        assert!(started.elapsed() <= WITHDRAW_WITHIN);
        assert!(b.local().is_none() && b.announced.load(Ordering::SeqCst) == 0, "nothing offered");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(b.local().is_none(), "and nothing started again");
        b.airdrop.finish_held(Duration::from_secs(10)).await;
        let names: Vec<String> = std::fs::read_dir(b.downloads.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().any(|n| n.starts_with("IMG_0002")),
            "the held photo went to the download folder: {names:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transfer_waiting_for_its_folder_outlives_a_flap_of_the_link() {
        let mut b = bench();
        b.link.send_replace(Some(LOOPBACK));
        b.airdrop.receive(Some(b.want()));
        until("receiving starts", || b.local().is_some()).await;
        let source = tempfile::tempdir().unwrap();
        let photo = source.path().join("IMG_0001.JPG");
        std::fs::write(&photo, vec![7u8; 100_000]).unwrap();
        let to = b.local().unwrap();
        let sent = tokio::spawn(async move {
            sender("iPhone").send(to, &Payload::Files(vec![photo]), RECEIVER_FLAGS | SUPPORTS_DVZIP, None).await
        });
        let id = b.next(|u| if let Update::Offer { offer, .. } = u { Some(offer.transfer_id) } else { None }).await;
        assert!(b.airdrop.respond(&id, Decision::AcceptThenChoose));
        b.next(|u| matches!(u, Update::AwaitingDestination { .. }).then_some(())).await;
        assert_eq!(sent.await.unwrap().unwrap(), AirOutcome::Delivered);
        // The link goes and comes back: receiving stops and starts again.
        b.link.send_replace(None);
        until("receiving stops with the link", || b.local().is_none()).await;
        b.link.send_replace(Some(LOOPBACK));
        until("receiving starts again", || b.local().is_some()).await;
        // The transfer is still there to be given its folder.
        let folder = tempfile::tempdir().unwrap();
        b.airdrop.set_destination(&id, folder.path().to_path_buf()).unwrap();
        let outcome = b
            .next(|u| match u {
                Update::Done { transfer_id, outcome } if transfer_id == id => Some(outcome),
                _ => None,
            })
            .await;
        assert!(matches!(outcome, Outcome::Completed { .. }), "{outcome:?}");
        assert_eq!(std::fs::read(folder.path().join("IMG_0001.JPG")).unwrap().len(), 100_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_download_folder_is_for_the_next_transfer_only() {
        let mut b = bench();
        b.link.send_replace(Some(LOOPBACK));
        b.airdrop.receive(Some(b.want()));
        until("receiving starts", || b.local().is_some()).await;
        let source = tempfile::tempdir().unwrap();
        let photo = source.path().join("first.jpg");
        std::fs::write(&photo, vec![1u8; 1000]).unwrap();
        let to = b.local().unwrap();
        let flags = RECEIVER_FLAGS | SUPPORTS_DVZIP;
        let sent =
            tokio::spawn(async move { sender("iPhone").send(to, &Payload::Files(vec![photo]), flags, None).await });
        let id = b.next(|u| if let Update::Offer { offer, .. } = u { Some(offer.transfer_id) } else { None }).await;
        assert!(b.airdrop.respond(&id, Decision::AcceptThenChoose));
        b.next(|u| matches!(u, Update::AwaitingDestination { .. }).then_some(())).await;
        sent.await.unwrap().unwrap();
        // A new download folder while the first transfer waits for its destination.
        let later = tempfile::tempdir().unwrap();
        b.airdrop.receive(Some(ReceiveWant { download_dir: later.path().to_path_buf(), ..b.want() }));
        until("receiving starts with the new folder", || {
            lock(&b.airdrop.shared).receiving.as_ref().is_some_and(|r| r.want.download_dir == later.path())
        })
        .await;
        // The first goes where it was accepted for.
        b.airdrop.use_default_destination(&id).unwrap();
        b.next(|u| matches!(u, Update::Done { transfer_id, .. } if transfer_id == id).then_some(())).await;
        assert!(b.downloads.path().join("first.jpg").exists());
        // The next one goes to the new folder, through the same coordinator.
        let photo = source.path().join("second.jpg");
        std::fs::write(&photo, vec![2u8; 1000]).unwrap();
        let to = b.local().unwrap();
        let sent =
            tokio::spawn(async move { sender("iPhone").send(to, &Payload::Files(vec![photo]), flags, None).await });
        let id = b.next(|u| if let Update::Offer { offer, .. } = u { Some(offer.transfer_id) } else { None }).await;
        assert!(b.airdrop.respond(&id, Decision::Accept));
        b.next(|u| matches!(u, Update::Done { transfer_id, .. } if transfer_id == id).then_some(())).await;
        sent.await.unwrap().unwrap();
        assert!(later.path().join("second.jpg").exists());
        assert!(!b.downloads.path().join("second.jpg").exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_that_failed_is_tried_again() {
        let mut b = bench();
        // Nothing can listen at an address that is not this computer's.
        b.link.send_replace(Some(Link { index: 0, address: "2001:db8::1".parse().unwrap() }));
        b.airdrop.receive(Some(b.want()));
        b.next(a_log_line("AirDrop: receiving is tried again in 2 s")).await;
        b.next(a_log_line("AirDrop: receiving is tried again in 4 s")).await;
        // The link changes: tried at once, and it works.
        b.link.send_replace(Some(LOOPBACK));
        until("receiving starts on the new link", || b.local().is_some()).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_renewed_identity_restarts_receiving_with_a_new_certificate() {
        let b = bench();
        b.link.send_replace(Some(LOOPBACK));
        b.airdrop.receive(Some(b.want()));
        until("receiving starts", || b.local().is_some()).await;
        let first = lock(&b.airdrop.shared).identity.clone().unwrap().cert;
        let renewals = || lock(&b.airdrop.shared).receiving.as_ref().map(|r| r.renewals);
        // The same identity while the run lasts, whatever restarts receiving.
        b.link.send_replace(None);
        until("receiving stops", || b.local().is_none()).await;
        b.link.send_replace(Some(LOOPBACK));
        until("receiving starts again", || b.local().is_some()).await;
        assert_eq!(lock(&b.airdrop.shared).identity.clone().unwrap().cert, first);
        let kept = tempfile::tempdir().unwrap();
        receive::kept_identity(kept.path()).unwrap();
        b.airdrop.renew_identity(Some(kept.path())).unwrap();
        assert_eq!(std::fs::read_dir(kept.path()).unwrap().count(), 0, "the kept identity is deleted");
        // Receiving started again with the renewal, under a new certificate.
        until("receiving starts with a new identity", || {
            renewals() == Some(1) && lock(&b.airdrop.shared).identity.as_ref().is_some_and(|i| i.cert != first)
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_kept_identity_lives_on_disk_and_only_then() {
        let b = bench();
        let kept = tempfile::tempdir().unwrap();
        b.link.send_replace(Some(LOOPBACK));
        b.airdrop.receive(Some(ReceiveWant { identity_dir: Some(kept.path().join("airdrop")), ..b.want() }));
        until("receiving starts", || b.local().is_some()).await;
        assert_eq!(std::fs::read_dir(kept.path().join("airdrop")).unwrap().count(), 2, "certificate and key");
        assert!(lock(&b.airdrop.shared).identity.is_none(), "no identity of the run beside the kept one");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutting_down_withdraws_the_announcement_and_stops_everything() {
        let b = bench();
        b.link.send_replace(Some(LOOPBACK));
        b.airdrop.discover(true);
        b.airdrop.receive(Some(b.want()));
        until("receiving starts", || b.local().is_some()).await;
        let listening = b.local().unwrap();
        b.airdrop.shutdown().await;
        assert_eq!(b.announced.load(Ordering::SeqCst), 0, "withdrawn before shutdown returns");
        assert!(b.local().is_none());
        assert!(tokio::net::TcpStream::connect(listening).await.is_err());
        let shared = lock(&b.airdrop.shared);
        assert!(shared.receive.is_none() && !shared.discover && !shared.wanted());
    }
}
