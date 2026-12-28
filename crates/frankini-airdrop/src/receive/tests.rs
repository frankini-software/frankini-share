// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The receiver end to end over the loopback interface, with owly-airdrop's own sender and a host that keeps
//! everything in memory. No radio, no awdl0.

use owly_airdrop::driver::sender::{Payload, Sender as AirSender};
use owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
use owly_airdrop::proto::messages::AskFile;
use owly_airdrop::proto::plist;
use owly_airdrop::proto::sender::{Config as SenderConfig, Outcome};

use super::*;
use crate::send::{self, Content, Ended, Listed, Step};

#[derive(Default)]
struct Got {
    asked: Vec<Asked>,
    started: bool,
    files: Vec<(String, Option<String>, Vec<u8>)>,
    links: Vec<(usize, String)>,
    ended: bool,
    failed: Option<String>,
    steps: Vec<ReceiveStep>,
}

struct MemoryHost {
    accept: bool,
    got: Arc<Mutex<Got>>,
    /// Every file of an accepted transfer is refused.
    refuse_files: bool,
}

struct MemoryTransfer {
    got: Arc<Mutex<Got>>,
    refuse_files: bool,
}

struct MemoryFile {
    name: String,
    folder: Option<String>,
    data: Vec<u8>,
    got: Arc<Mutex<Got>>,
}

impl Host for MemoryHost {
    type Accepted = MemoryTransfer;

    fn ask(&self, asked: Asked) -> impl Future<Output = Option<Arc<MemoryTransfer>>> + Send {
        let (got, accept, refuse_files) = (self.got.clone(), self.accept, self.refuse_files);
        async move {
            got.lock().unwrap().asked.push(asked);
            accept.then(|| Arc::new(MemoryTransfer { got, refuse_files }))
        }
    }

    fn step(&self, step: ReceiveStep) {
        self.got.lock().unwrap().steps.push(step);
    }
}

impl Accepted for MemoryTransfer {
    type File = MemoryFile;

    fn upload_started(&self) -> impl Future<Output = ()> + Send {
        self.got.lock().unwrap().started = true;
        async {}
    }

    fn link(&self, index: usize, url: String) -> impl Future<Output = Result<(), ()>> + Send {
        self.got.lock().unwrap().links.push((index, url));
        async { Ok(()) }
    }

    fn file(
        &self,
        name: &str,
        folder: Option<&str>,
        _modified: Option<std::time::SystemTime>,
    ) -> impl Future<Output = Result<MemoryFile, ()>> + Send {
        let file =
            MemoryFile { name: name.into(), folder: folder.map(String::from), data: Vec::new(), got: self.got.clone() };
        let refuse = self.refuse_files;
        async move {
            if refuse {
                Err(())
            } else {
                Ok(file)
            }
        }
    }

    fn end(&self) -> impl Future<Output = Result<(), String>> + Send {
        self.got.lock().unwrap().ended = true;
        async { Ok(()) }
    }

    fn fail(&self, reason: String) -> impl Future<Output = ()> + Send {
        self.got.lock().unwrap().failed = Some(reason);
        async {}
    }

    fn is_open(&self) -> bool {
        let got = self.got.lock().unwrap();
        !got.ended && got.failed.is_none()
    }

    fn data_timeout(&self) -> Duration {
        Duration::from_secs(30)
    }
}

impl IncomingFile for MemoryFile {
    fn write(&mut self, data: Vec<u8>) -> impl Future<Output = Result<(), ()>> + Send {
        self.data.extend(data);
        async { Ok(()) }
    }

    fn finish(self) -> impl Future<Output = Result<(), ()>> + Send {
        let got = self.got.clone();
        got.lock().unwrap().files.push((self.name, self.folder, self.data));
        async { Ok(()) }
    }
}

const FLAGS: u32 = RECEIVER_FLAGS | SUPPORTS_DVZIP;

const LIMITS: Limits = Limits { max_files: 100, max_total_bytes: 1 << 30 };

async fn receiver(accept: bool) -> (Receiving, Arc<Mutex<Got>>, tempfile::TempDir) {
    receiver_with(MemoryHost { accept, got: Arc::default(), refuse_files: false }).await
}

async fn receiver_with(host: MemoryHost) -> (Receiving, Arc<Mutex<Got>>, tempfile::TempDir) {
    let identity = tempfile::tempdir().unwrap();
    install_crypto();
    let got = host.got.clone();
    let setup = Setup {
        address: Ipv6Addr::LOCALHOST,
        scope: 0,
        port: 0,
        name: "Test PC".into(),
        identity: kept_identity(identity.path()).unwrap(),
        media: Default::default(),
    };
    (start(setup, Arc::new(host), LIMITS).await.unwrap(), got, identity)
}

fn sender(name: &str) -> AirSender {
    install_crypto();
    AirSender::new(SenderConfig::new(name, "0123456789ab")).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_photo_is_asked_for_and_handed_to_the_host() {
    let (receiving, got, _identity) = receiver(true).await;
    let source = tempfile::tempdir().unwrap();
    let photo = source.path().join("IMG_0001.JPG");
    std::fs::write(&photo, vec![7u8; 300_000]).unwrap();
    let outcome =
        sender("iPhone di Test").send(receiving.local, &Payload::Files(vec![photo]), FLAGS, None).await.unwrap();
    assert_eq!(outcome, Outcome::Delivered);
    let got = got.lock().unwrap();
    assert_eq!(got.asked[0].sender_name, "iPhone di Test");
    assert_eq!(got.asked[0].items[0].name, "IMG_0001.JPG");
    assert!(got.started && got.ended && got.failed.is_none());
    assert_eq!(got.files, vec![("IMG_0001.JPG".to_string(), None, vec![7u8; 300_000])]);
    // The steps, in order, and none of them names the sender.
    let steps = &got.steps;
    let at = |step: &ReceiveStep| {
        steps.iter().position(|s| s == step).unwrap_or_else(|| panic!("{step:?} not in {steps:?}"))
    };
    assert!(at(&ReceiveStep::Connected) < at(&ReceiveStep::Asked { items: 1, links: 0 }));
    assert!(at(&ReceiveStep::Asked { items: 1, links: 0 }) < at(&ReceiveStep::Accepted));
    assert!(at(&ReceiveStep::Accepted) < at(&ReceiveStep::UploadDone));
    assert!(steps.iter().all(|s| !s.to_string().contains("iPhone di Test")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_senders_certificate_comes_with_its_ask() {
    let (receiving, got, _identity) = receiver(false).await;
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("a.txt");
    std::fs::write(&file, b"a").unwrap();
    // A sender that shows its certificate, and one that shows none.
    install_crypto();
    let identity = Identity::generate().unwrap();
    let showing = AirSender::with_client_identity(SenderConfig::new("Mac", "0123456789ab"), Some(&identity)).unwrap();
    showing.send(receiving.local, &Payload::Files(vec![file.clone()]), FLAGS, None).await.unwrap();
    sender("Mac").send(receiving.local, &Payload::Files(vec![file]), FLAGS, None).await.unwrap();
    let got = got.lock().unwrap();
    assert_eq!(got.asked[0].sender_certificate.as_deref(), Some(identity.cert.as_ref()));
    assert_eq!(got.asked[1].sender_certificate, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_comes_with_its_folders() {
    let (receiving, got, _identity) = receiver(true).await;
    let source = tempfile::tempdir().unwrap();
    let album = source.path().join("Album");
    std::fs::create_dir_all(album.join("Day 2")).unwrap();
    std::fs::write(album.join("a.txt"), b"first").unwrap();
    std::fs::write(album.join("Day 2").join("b.txt"), b"second").unwrap();
    assert_eq!(
        sender("Mac").send(receiving.local, &Payload::Files(vec![album]), FLAGS, None).await.unwrap(),
        Outcome::Delivered
    );
    let mut files = got.lock().unwrap().files.clone();
    files.sort();
    assert_eq!(
        files,
        vec![
            ("a.txt".to_string(), Some("Album".to_string()), b"first".to_vec()),
            ("b.txt".to_string(), Some("Album/Day 2".to_string()), b"second".to_vec()),
        ]
    );
    assert!(got.lock().unwrap().asked[0].items[0].folder);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn as_many_files_as_the_host_takes_come_with_a_folder_each() {
    let (receiving, got, _identity) = receiver(true).await;
    let source = tempfile::tempdir().unwrap();
    let album = source.path().join("Album");
    for i in 0..LIMITS.max_files {
        std::fs::create_dir_all(album.join(i.to_string())).unwrap();
        std::fs::write(album.join(i.to_string()).join("a.txt"), b"a").unwrap();
    }
    let sent = sender("Mac").send(receiving.local, &Payload::Files(vec![album]), FLAGS, None).await.unwrap();
    assert_eq!(sent, Outcome::Delivered);
    assert_eq!(got.lock().unwrap().files.len(), LIMITS.max_files as usize);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_that_cannot_fit_is_declined_when_it_is_made() {
    let (receiving, got, _identity) = receiver(true).await;
    let source = tempfile::tempdir().unwrap();
    let files: Vec<_> = (0..=LIMITS.max_files).map(|i| source.path().join(format!("{i}.txt"))).collect();
    for file in &files {
        std::fs::write(file, b"a").unwrap();
    }
    let sent = sender("Mac").send(receiving.local, &Payload::Files(files), FLAGS, None).await.unwrap();
    assert_eq!(sent, Outcome::Declined);
    assert!(got.lock().unwrap().asked.is_empty(), "the user is not asked for what cannot come");
}

fn files(count: usize, size: u64) -> Vec<AskFile> {
    let file = |i| AskFile {
        name: format!("IMG_{i:05}.HEIC"),
        file_type: "public.heic".into(),
        size: Some(size),
        bom_path: format!("./IMG_{i:05}.HEIC"),
        is_directory: false,
    };
    (0..count).map(file).collect()
}

fn ask_for(files: Vec<AskFile>) -> AskRequest {
    let text = String::new;
    AskRequest {
        transfer_id: None,
        transfer_type: None,
        sender_computer_name: text(),
        sender_model_name: text(),
        sender_id: text(),
        bundle_id: text(),
        sender_record: None,
        file_icon: None,
        offer: AskOffer::Files(files),
    }
}

#[test]
fn the_largest_offer_there_may_be_is_read() {
    let ask = ask_for(files(MAX_ITEMS, 1)).to_plist();
    let limits = config("Test PC", &LIMITS, MediaFormats::Original).limits.plist;
    let read = AskRequest::from_plist(&plist::from_bytes(&plist::to_bytes(&ask), &limits).unwrap()).unwrap();
    assert_eq!(asked_of(&read, Ipv6Addr::LOCALHOST).unwrap().items.len(), MAX_ITEMS);
}

#[test]
fn the_sizes_an_offer_gives_are_held_to_the_limit() {
    let allowed = |count, size| LIMITS.allow(&asked_of(&ask_for(files(count, size)), Ipv6Addr::LOCALHOST).unwrap());
    assert!(allowed(4, LIMITS.max_total_bytes / 4));
    assert!(!allowed(5, LIMITS.max_total_bytes / 4));
    assert!(!allowed(2, u64::MAX));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declined_offer_brings_nothing() {
    let (receiving, got, _identity) = receiver(false).await;
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("secret.pdf");
    std::fs::write(&file, b"no").unwrap();
    assert_eq!(
        sender("Stranger").send(receiving.local, &Payload::Files(vec![file]), FLAGS, None).await.unwrap(),
        Outcome::Declined
    );
    assert!(got.lock().unwrap().files.is_empty());
    assert!(got
        .lock()
        .unwrap()
        .steps
        .contains(&ReceiveStep::Declined("the user declined, or did not answer in time".into())));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn links_come_as_links() {
    let (receiving, got, _identity) = receiver(true).await;
    let url = "https://example.com/a?b=c".to_string();
    assert_eq!(
        sender("iPhone").send(receiving.local, &Payload::Urls(vec![url.clone()]), FLAGS, None).await.unwrap(),
        Outcome::Delivered
    );
    let got = got.lock().unwrap();
    assert_eq!(got.asked[0].links, vec![url.clone()]);
    assert_eq!(got.links, vec![(0, url)]);
    assert!(got.ended);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn our_sender_finds_a_receiver_and_sends_to_it() {
    let (receiving, got, _identity) = receiver(true).await;
    let found = send::knock(&sender("x"), receiving.local).await.expect("listed");
    assert_eq!(found.name, "Test PC");
    assert!(got.lock().unwrap().steps.contains(&ReceiveStep::Discovered));
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("report.pdf");
    std::fs::write(&file, vec![1u8; 50_000]).unwrap();
    let to = Listed { flags: FLAGS, ..found };
    let (_cancel, cancelled) = tokio::sync::watch::channel(false);
    let mut steps = Vec::new();
    let ended = send::run(&sender("This PC"), &to, Content::Files(vec![file]), cancelled, |s| steps.push(s)).await;
    assert_eq!(ended, Ended::Delivered);
    assert_eq!(&steps[..2], &[Step::Connecting, Step::Waiting]);
    assert!(steps.contains(&Step::Sending));
    assert_eq!(got.lock().unwrap().files[0].2.len(), 50_000);
}

/// A port with nobody on it, which opens after `closed`: whoever connects to it is handed over.
async fn opens_after(closed: Duration) -> (SocketAddrV6, tokio::task::JoinHandle<TcpStream>) {
    let local = {
        let holder = TcpListener::bind("[::1]:0").await.unwrap();
        let std::net::SocketAddr::V6(local) = holder.local_addr().unwrap() else { unreachable!() };
        local
    };
    let opened = tokio::spawn(async move {
        tokio::time::sleep(closed).await;
        TcpListener::bind(local).await.unwrap().accept().await.unwrap().0
    });
    (local, opened)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receiver_that_refuses_at_first_is_tried_again() {
    let (local, opened) = opens_after(Duration::from_secs(4)).await;
    let to = Listed { id: "ad-1".into(), name: "iPad".into(), model: None, addr: local, flags: FLAGS };
    let (cancel, cancelled) = tokio::sync::watch::channel(false);
    let mut steps = Vec::new();
    let content = Content::Links(vec!["https://example.com/".into()]);
    let sender = send::sender("This PC", "0123456789ab", send::ANSWER_WAIT).unwrap();
    let sending = send::run(&sender, &to, content, cancelled, |s| steps.push(s));
    let reached = async {
        let reached = tokio::time::timeout(Duration::from_secs(20), opened).await;
        // Reached: that was the point.
        cancel.send(true).unwrap();
        reached.expect("tried again until it was open").unwrap()
    };
    let (ended, _connection) = tokio::join!(sending, reached);
    assert_eq!(ended, Ended::Cancelled);
    assert_eq!(steps, [Step::Connecting], "nobody was asked while it refused");
}

#[test]
fn the_archive_date_becomes_the_file_date_and_none_stays_none() {
    use std::time::{Duration, SystemTime};
    assert_eq!(super::modified_time(1_699_999_123), Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_699_999_123)));
    assert_eq!(super::modified_time(0), None);
    // A time no clock can hold is no time, as for Quick Share, rather than a panic.
    assert_eq!(super::modified_time(u64::MAX), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_upload_fails_the_transfer_with_its_reason() {
    let (receiving, got, _identity) =
        receiver_with(MemoryHost { accept: true, got: Arc::default(), refuse_files: true }).await;
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("a.txt");
    std::fs::write(&file, b"a").unwrap();
    let sent = sender("Mac").send(receiving.local, &Payload::Files(vec![file]), FLAGS, None).await;
    assert!(!matches!(sent, Ok(Outcome::Delivered)), "{sent:?}");
    let failed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(why) = got.lock().unwrap().failed.clone() {
                return why;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(failed.contains("a file of the upload was refused"), "{failed}");
}

/// A raw TCP connection that never speaks: it holds a place until it is closed or loses it.
async fn silent(to: SocketAddrV6) -> TcpStream {
    TcpStream::connect(to).await.unwrap()
}

/// Whether the receiver closed `stream` within `within`.
async fn closed(stream: &mut TcpStream, within: Duration) -> bool {
    let mut byte = [0u8; 1];
    matches!(timeout(within, stream.read(&mut byte)).await, Ok(Ok(0) | Err(_)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_without_an_ask_give_their_places_up_to_new_ones() {
    let (receiving, got, _identity) = receiver(true).await;
    // Four connections from the same address fill its own limit; a fifth takes the oldest one's place.
    let mut held = Vec::new();
    for _ in 0..MAX_PER_PEER {
        held.push(silent(receiving.local).await);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _newer = silent(receiving.local).await;
    assert!(closed(&mut held[0], Duration::from_secs(5)).await, "the oldest gave its place up");
    assert!(!closed(&mut held[1], Duration::from_millis(300)).await, "the others keep theirs");
    // A real sender still gets through while silent connections hold every place.
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("a.txt");
    std::fs::write(&file, b"a").unwrap();
    let outcome = sender("iPhone").send(receiving.local, &Payload::Files(vec![file]), FLAGS, None).await.unwrap();
    assert_eq!(outcome, Outcome::Delivered);
    assert_eq!(got.lock().unwrap().files.len(), 1);
}

/// A sender past its TLS handshake, which asks over and over and never reads an answer, until the receiver can write no
/// more to it.
async fn never_reading(to: SocketAddrV6) -> tokio_rustls::client::TlsStream<TcpStream> {
    let connector = tokio_rustls::TlsConnector::from(tls::client_config(None).unwrap());
    let mut tls = connector.connect(tls::server_name(), silent(to).await).await.unwrap();
    let asks = b"GET / HTTP/1.1\r\n\r\n".repeat(1000);
    while timeout(Duration::from_millis(500), async {
        tls.write_all(&asks).await?;
        tls.flush().await
    })
    .await
    .is_ok_and(|written| written.is_ok())
    {}
    tls
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sender_that_never_reads_gives_its_place_up_and_ends() {
    let (receiving, got, _identity) = receiver(true).await;
    let _stuck = never_reading(receiving.local).await;
    let closed = || got.lock().unwrap().steps.iter().filter(|s| **s == ReceiveStep::Closed).count();
    assert_eq!(closed(), 0, "it holds its place while there is room");
    // The newest of these finds the address's places full: the one stuck in a write is the oldest.
    let mut newer = Vec::new();
    for _ in 0..MAX_PER_PEER {
        newer.push(silent(receiving.local).await);
    }
    timeout(Duration::from_secs(5), async {
        while closed() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("its connection ended");
}

#[tokio::test(start_paused = true)]
async fn an_answer_nobody_reads_ends_the_connection_in_time() {
    // A pipe nobody reads: the write fills it, then waits.
    let (mut ours, _theirs) = tokio::io::duplex(1024);
    let started = Instant::now();
    let e = transmit(&mut ours, &[0; 4096], started + WRITE_TIMEOUT).await.unwrap_err();
    assert_eq!((e.kind(), started.elapsed()), (io::ErrorKind::TimedOut, WRITE_TIMEOUT));
    let refusing = Instant::now();
    assert!(refuse(&mut ours, "a test").await.is_err());
    assert_eq!(refusing.elapsed(), WRITE_TIMEOUT, "the answer and the goodbye together");
}

#[tokio::test]
async fn a_place_is_given_up_only_by_a_connection_without_an_ask() {
    let slots: Arc<Mutex<Slots>> = Arc::default();
    let a: Ipv6Addr = "fe80::1".parse().unwrap();
    let mut taken = Vec::new();
    for _ in 0..MAX_PER_PEER {
        taken.push(Slot::take(&slots, a).await.unwrap());
    }
    // One of them without an /Ask: the next connection has its place once it has ended, and not before.
    let leaving = taken.remove(0);
    assert!(taken.iter().all(Slot::asked));
    let next = Slot::take(&slots, a);
    tokio::pin!(next);
    assert!(timeout(Duration::from_millis(50), &mut next).await.is_err(), "the place is still held");
    timeout(Duration::from_secs(1), leaving.evicted()).await.expect("told to end");
    assert!(!leaving.asked(), "an /Ask comes too late once the place is promised");
    drop(leaving);
    let next = next.await.unwrap();
    assert!(next.asked());
    taken.push(next);
    assert_eq!(slots.lock().unwrap().held.len(), MAX_PER_PEER);
    // Every place of the address is a transfer's: none is given up.
    assert!(Slot::take(&slots, a).await.is_none());
    // Other addresses fill the rest; then the next one finds no connection to take the place of either.
    for i in 0..(MAX_CONNECTIONS - MAX_PER_PEER) {
        let slot = Slot::take(&slots, format!("fe80::{}", i + 2).parse().unwrap()).await.unwrap();
        assert!(slot.asked());
        taken.push(slot);
    }
    assert!(Slot::take(&slots, "fe80::99".parse().unwrap()).await.is_none());
    // A place given back is free again.
    taken.pop();
    assert!(Slot::take(&slots, "fe80::99".parse().unwrap()).await.is_some());
}

#[test]
fn both_settings_declare_the_version_only_until_the_original_shape_is_known() {
    use super::{media_capabilities, MediaFormats};
    // As Owly and OpenDrop, which iPhones send to.
    assert_eq!(media_capabilities(MediaFormats::Compatible), br#"{"Version":1}"#);
    assert_eq!(media_capabilities(MediaFormats::Original), br#"{"Version":1}"#);
    assert_eq!(MediaFormats::default(), MediaFormats::Original);
}
