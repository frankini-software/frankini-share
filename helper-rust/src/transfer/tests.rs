// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

use super::*;
use std::net::Ipv4Addr;

struct Fixture {
    coordinator: Arc<Coordinator>,
    offers: Option<mpsc::Receiver<OfferRequest>>,
    events: mpsc::Receiver<TransferEvent>,
    dir: tempfile::TempDir,
}

impl Fixture {
    fn take_offers(&mut self) -> mpsc::Receiver<OfferRequest> {
        self.offers.take().expect("the offer channel is still here")
    }
}

fn fixture_with(limits: Limits, timeouts: Timeouts) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let (coordinator, offers, events) = Coordinator::new(Inbox::new(dir.path().to_path_buf()), limits, timeouts);
    Fixture { coordinator, offers: Some(offers), events, dir }
}

fn fixture() -> Fixture {
    fixture_with(Limits::default(), Timeouts::default())
}

fn sender() -> Sender {
    Sender {
        name: "Phone".into(),
        model: Some("Galaxy".into()),
        kind: Some("phone"),
        id: "endpoint-1".into(),
        address: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
        bluetooth: None,
        key: None,
    }
}

fn file(id: &str, name: &str, data: &[u8]) -> FileSpec {
    FileSpec {
        id: id.into(),
        name: name.into(),
        size: data.len() as u64,
        mime: "text/plain".into(),
        sha256: Some(hex::encode_lower(&Sha256::digest(data))),
        folder: None,
    }
}

/// Plays the user: answers the next offer and hands the channel back with what was offered.
fn user_answers(
    mut offers: mpsc::Receiver<OfferRequest>,
    decision: Decision,
) -> tokio::task::JoinHandle<(Offer, mpsc::Receiver<OfferRequest>)> {
    tokio::spawn(async move {
        let request = offers.recv().await.expect("an offer");
        let _ = request.respond.send(decision);
        (request.offer, offers)
    })
}

/// Runs a transfer up to the point where the user accepted it.
async fn accepted(fx: &mut Fixture, files: Vec<FileSpec>) -> Arc<Transfer> {
    let user = user_answers(fx.take_offers(), Decision::Accept);
    let transfer = fx.coordinator.offer(sender(), files, None).await.expect("accepted");
    fx.offers = Some(user.await.unwrap().1);
    transfer
}

/// What an adapter does for one file: open a sink, feed it, finish it.
async fn receive(transfer: &Arc<Transfer>, file_id: &str, data: &[u8]) -> Result<(), TransferError> {
    let mut sink = transfer.file_sink(file_id).await?;
    for piece in data.chunks(8 * 1024) {
        sink.write(piece).await?;
    }
    sink.finish().await
}

async fn next_done(events: &mut mpsc::Receiver<TransferEvent>) -> Outcome {
    loop {
        match events.recv().await.expect("an event") {
            TransferEvent::Done { outcome, .. } => return outcome,
            TransferEvent::Progress { .. }
            | TransferEvent::Text { .. }
            | TransferEvent::AwaitingDestination { .. }
            | TransferEvent::Notice { .. }
            | TransferEvent::Medium { .. } => {}
        }
    }
}

fn staging_root(fx: &Fixture) -> PathBuf {
    fx.dir.path().join(".frankini-share-incoming")
}

fn leftovers(fx: &Fixture) -> usize {
    std::fs::read_dir(staging_root(fx)).map(|entries| entries.count()).unwrap_or(0)
}

// --- the happy path ---

#[tokio::test]
async fn an_accepted_transfer_stores_files_in_the_download_folder() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "hello.txt", b"hello world"), file("b", "empty.txt", b"")]).await;

    receive(&transfer, "a", b"hello world").await.unwrap();
    assert!(fx.coordinator.is_busy(), "one file is still missing");
    receive(&transfer, "b", b"").await.unwrap();

    let Outcome::Completed { saved } = next_done(&mut fx.events).await else { panic!("expected completion") };
    assert_eq!(saved.len(), 2);
    assert_eq!(std::fs::read(fx.dir.path().join("hello.txt")).unwrap(), b"hello world");
    assert_eq!(std::fs::read(fx.dir.path().join("empty.txt")).unwrap(), b"");
    assert!(!fx.coordinator.is_busy());
    assert!(!transfer.is_open());
    assert_eq!(leftovers(&fx), 0, "the staging folder is gone");
}

#[tokio::test]
async fn the_user_sees_who_sends_what_and_the_verification_code() {
    let mut fx = fixture();
    let user = user_answers(fx.take_offers(), Decision::Accept);
    fx.coordinator
        .offer(sender(), vec![file("a", "b.txt", b"12345"), file("c", "a.txt", b"12")], Some("1953".into()))
        .await
        .unwrap();
    let (offer, _) = user.await.unwrap();

    assert_eq!(offer.sender, sender());
    assert_eq!(offer.verification_code.as_deref(), Some("1953"));
    assert_eq!(offer.total_bytes, 7);
    let names: Vec<_> = offer.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["a.txt", "b.txt"], "sorted by name");
}

#[tokio::test]
async fn progress_is_reported_and_never_goes_backwards() {
    let mut fx = fixture();
    let data = vec![7u8; 100_000];
    let transfer = accepted(&mut fx, vec![file("a", "big.bin", &data)]).await;
    receive(&transfer, "a", &data).await.unwrap();

    let (mut last, mut seen, mut completed) = (0, 0, false);
    while let Some(event) = fx.events.recv().await {
        match event {
            TransferEvent::Progress { bytes_done, bytes_total, .. } => {
                assert_eq!(bytes_total, 100_000);
                assert!(bytes_done >= last);
                (last, seen) = (bytes_done, seen + 1);
            }
            TransferEvent::Text { .. }
            | TransferEvent::AwaitingDestination { .. }
            | TransferEvent::Notice { .. }
            | TransferEvent::Medium { .. } => {}
            TransferEvent::Done { outcome, .. } => {
                completed = matches!(outcome, Outcome::Completed { .. });
                break;
            }
        }
    }
    assert!(completed && seen > 0);
}

// --- the destination ---

/// Like `accepted`, with the user saying "accept now, I will say where the files go".
async fn accepted_choosing(fx: &mut Fixture, files: Vec<FileSpec>) -> Arc<Transfer> {
    let user = user_answers(fx.take_offers(), Decision::AcceptThenChoose);
    let transfer = fx.coordinator.offer(sender(), files, None).await.expect("accepted");
    fx.offers = Some(user.await.unwrap().1);
    transfer
}

async fn awaiting(events: &mut mpsc::Receiver<TransferEvent>) {
    loop {
        match events.recv().await.expect("an event") {
            TransferEvent::AwaitingDestination { .. } => return,
            TransferEvent::Done { outcome, .. } => panic!("ended without waiting: {outcome:?}"),
            _ => {}
        }
    }
}

#[tokio::test]
async fn files_go_to_the_folder_chosen_before_the_last_byte_arrives() {
    let mut fx = fixture();
    let elsewhere = tempfile::tempdir().unwrap();
    let transfer = accepted_choosing(&mut fx, vec![file("a", "hello.txt", b"hello")]).await;
    transfer.set_destination(elsewhere.path().to_path_buf()).unwrap();
    receive(&transfer, "a", b"hello").await.unwrap();

    let Outcome::Completed { saved } = next_done(&mut fx.events).await else { panic!("expected completion") };
    assert_eq!(saved, vec![SavedFile { path: elsewhere.path().join("hello.txt"), modified: None }]);
    assert_eq!(std::fs::read(&saved[0].path).unwrap(), b"hello");
    assert!(!fx.dir.path().join("hello.txt").exists(), "nothing reached the download folder");
    assert_eq!(leftovers(&fx), 0, "the private folder is gone");
    assert!(!fx.coordinator.is_busy());
}

#[tokio::test]
async fn everything_arrived_waits_for_the_choice_and_the_conversation_is_not_held_up() {
    let mut fx = fixture();
    let elsewhere = tempfile::tempdir().unwrap();
    let transfer = accepted_choosing(&mut fx, vec![file("a", "hello.txt", b"hello")]).await;
    // `receive` returns: the adapter is free to say goodbye to the phone while the files wait.
    receive(&transfer, "a", b"hello").await.unwrap();
    awaiting(&mut fx.events).await;
    assert!(fx.coordinator.is_busy(), "the transfer is still there");
    assert!(transfer.is_awaiting_destination());
    assert!(!fx.dir.path().join("hello.txt").exists(), "the files wait in the private folder");

    transfer.set_destination(elsewhere.path().to_path_buf()).unwrap();
    let Outcome::Completed { saved } = next_done(&mut fx.events).await else { panic!("expected completion") };
    assert_eq!(saved, vec![SavedFile { path: elsewhere.path().join("hello.txt"), modified: None }]);
    assert!(!fx.coordinator.is_busy());
    assert_eq!(leftovers(&fx), 0);
}

#[tokio::test(start_paused = true)]
async fn without_a_choice_the_files_go_to_the_download_folder_after_five_minutes() {
    let mut fx = fixture();
    let transfer = accepted_choosing(&mut fx, vec![file("a", "hello.txt", b"hello")]).await;
    receive(&transfer, "a", b"hello").await.unwrap();
    awaiting(&mut fx.events).await;

    tokio::time::advance(DESTINATION_WAIT - Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(fx.coordinator.is_busy(), "still waiting a second before the end");
    tokio::time::advance(Duration::from_secs(2)).await;
    let Outcome::Completed { saved } = next_done(&mut fx.events).await else { panic!("expected completion") };
    assert_eq!(saved, vec![SavedFile { path: fx.dir.path().join("hello.txt"), modified: None }]);
}

#[tokio::test]
async fn giving_the_choice_up_or_closing_the_application_sends_the_files_to_the_download_folder() {
    let mut fx = fixture();
    let transfer = accepted_choosing(&mut fx, vec![file("a", "hello.txt", b"hello")]).await;
    receive(&transfer, "a", b"hello").await.unwrap();
    awaiting(&mut fx.events).await;
    assert!(fx.coordinator.release_held());
    let Outcome::Completed { saved } = next_done(&mut fx.events).await else { panic!("expected completion") };
    assert_eq!(saved, vec![SavedFile { path: fx.dir.path().join("hello.txt"), modified: None }]);
    assert!(!fx.coordinator.release_held(), "nothing is held any more");
}

#[tokio::test]
async fn a_transfer_cancelled_while_it_waits_leaves_no_file_anywhere() {
    let mut fx = fixture();
    let elsewhere = tempfile::tempdir().unwrap();
    let transfer = accepted_choosing(&mut fx, vec![file("a", "hello.txt", b"hello")]).await;
    receive(&transfer, "a", b"hello").await.unwrap();
    awaiting(&mut fx.events).await;
    assert!(transfer.cancel().await);
    assert_eq!(next_done(&mut fx.events).await, Outcome::Cancelled);
    drop(transfer);
    tokio::task::yield_now().await;
    assert!(!fx.dir.path().join("hello.txt").exists());
    assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    assert_eq!(
        transfer_error(fx.coordinator.set_destination("gone", elsewhere.path().to_path_buf())),
        TransferError::UnknownFile
    );
}

fn transfer_error(result: Result<(), TransferError>) -> TransferError {
    result.unwrap_err()
}

#[tokio::test]
async fn a_destination_that_is_not_a_folder_is_refused_and_the_choice_stays_open() {
    let mut fx = fixture();
    let transfer = accepted_choosing(&mut fx, vec![file("a", "hello.txt", b"hello")]).await;
    let missing = fx.dir.path().join("no-such-folder");
    assert!(matches!(transfer.set_destination(missing), Err(TransferError::Invalid(_))));
    let a_file = fx.dir.path().join("plain.txt");
    std::fs::write(&a_file, b"x").unwrap();
    assert!(matches!(transfer.set_destination(a_file), Err(TransferError::Invalid(_))));
    receive(&transfer, "a", b"hello").await.unwrap();
    awaiting(&mut fx.events).await;
    assert!(transfer.cancel().await);
}

#[tokio::test]
async fn an_ordinary_accept_never_waits_and_a_text_only_transfer_never_does_either() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "hello.txt", b"hello")]).await;
    receive(&transfer, "a", b"hello").await.unwrap();
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Completed { .. }));

    let user = user_answers(fx.take_offers(), Decision::AcceptThenChoose);
    let texts = fx.coordinator.offer_with_texts(sender(), Vec::new(), vec![text("1", "hi")], None).await.unwrap();
    fx.offers = Some(user.await.unwrap().1);
    texts.text_received("1", b"hi".to_vec()).await.unwrap();
    loop {
        match fx.events.recv().await.unwrap() {
            TransferEvent::AwaitingDestination { .. } => panic!("a text has no destination"),
            TransferEvent::Done { outcome, .. } => {
                assert!(matches!(outcome, Outcome::Completed { .. }));
                break;
            }
            _ => {}
        }
    }
}

// --- texts ---

fn text(id: &str, content: &str) -> TextSpec {
    TextSpec {
        id: id.into(),
        kind: TextKind::Text,
        title: content.into(),
        size: content.len() as u64,
        sensitive: false,
    }
}

async fn accepted_texts(fx: &mut Fixture, files: Vec<FileSpec>, texts: Vec<TextSpec>) -> (Offer, Arc<Transfer>) {
    let user = user_answers(fx.take_offers(), Decision::Accept);
    let transfer = fx.coordinator.offer_with_texts(sender(), files, texts, None).await.expect("accepted");
    let (offer, offers) = user.await.unwrap();
    fx.offers = Some(offers);
    (offer, transfer)
}

async fn next_text(events: &mut mpsc::Receiver<TransferEvent>) -> ReceivedText {
    loop {
        match events.recv().await.expect("an event") {
            TransferEvent::Text { text, .. } => return text,
            TransferEvent::Done { outcome, .. } => panic!("ended before a text: {outcome:?}"),
            TransferEvent::Progress { .. }
            | TransferEvent::AwaitingDestination { .. }
            | TransferEvent::Notice { .. }
            | TransferEvent::Medium { .. } => {}
        }
    }
}

#[tokio::test]
async fn a_text_only_offer_is_shown_without_its_content_and_completes_with_nothing_on_disk() {
    let mut fx = fixture();
    let (offer, transfer) = accepted_texts(&mut fx, Vec::new(), vec![text("1", "hello")]).await;
    assert!(offer.files.is_empty());
    assert_eq!(offer.texts, vec![text("1", "hello")]);

    transfer.text_received("1", b"hello".to_vec()).await.unwrap();
    let received = next_text(&mut fx.events).await;
    assert_eq!((received.text.as_str(), received.spec.id.as_str()), ("hello", "1"));
    assert_eq!(next_done(&mut fx.events).await, Outcome::Completed { saved: Vec::new() });
    assert!(!fx.coordinator.is_busy());
    assert_eq!(leftovers(&fx), 0);
    assert_eq!(
        std::fs::read_dir(fx.dir.path())
            .unwrap()
            .filter(|entry| entry.as_ref().is_ok_and(|e| e.path().is_file()))
            .count(),
        0,
        "no file was written"
    );
}

#[tokio::test]
async fn a_transfer_with_files_and_texts_completes_when_the_last_of_them_arrives() {
    let mut fx = fixture();
    let (_, transfer) = accepted_texts(&mut fx, vec![file("a", "f.txt", b"data")], vec![text("1", "note")]).await;
    receive(&transfer, "a", b"data").await.unwrap();
    assert!(fx.coordinator.is_busy(), "the text is still missing");
    transfer.text_received("1", b"note".to_vec()).await.unwrap();
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Completed { saved } if saved.len() == 1));

    let mut fx = fixture();
    let (_, transfer) = accepted_texts(&mut fx, vec![file("a", "f.txt", b"data")], vec![text("1", "note")]).await;
    transfer.text_received("1", b"note".to_vec()).await.unwrap();
    assert!(fx.coordinator.is_busy(), "the file is still missing");
    receive(&transfer, "a", b"data").await.unwrap();
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Completed { .. }));
}

#[tokio::test]
async fn a_text_of_the_wrong_size_or_encoding_or_a_second_copy_fails_the_transfer() {
    for (bytes, expected) in [(b"hell".to_vec(), "another size"), (vec![0xff, 0xfe, 0xfd, 0xfc, 0xfb], "UTF-8")] {
        let mut fx = fixture();
        let (_, transfer) = accepted_texts(&mut fx, Vec::new(), vec![text("1", "hello")]).await;
        let error = transfer.text_received("1", bytes).await.unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
        assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(_)));
    }
    let mut fx = fixture();
    let (_, transfer) = accepted_texts(&mut fx, Vec::new(), vec![text("1", "hello"), text("2", "again")]).await;
    transfer.text_received("1", b"hello".to_vec()).await.unwrap();
    assert_eq!(transfer.text_received("1", b"hello".to_vec()).await, Err(TransferError::Conflict));
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(_)), "a second copy is a protocol break");

    let mut fx = fixture();
    let (_, transfer) = accepted_texts(&mut fx, Vec::new(), vec![text("1", "hello")]).await;
    assert_eq!(transfer.text_received("zz", b"hello".to_vec()).await.unwrap_err(), TransferError::UnknownFile);
}

#[tokio::test]
async fn an_offer_of_texts_is_checked_before_the_user_is_asked() {
    let fx = fixture();
    let nothing = fx.coordinator.offer_with_texts(sender(), Vec::new(), Vec::new(), None).await;
    assert_eq!(nothing.unwrap_err(), TransferError::NothingToTransfer);
    let empty =
        fx.coordinator.offer_with_texts(sender(), Vec::new(), vec![TextSpec { size: 0, ..text("1", "x") }], None).await;
    assert!(matches!(empty.unwrap_err(), TransferError::Invalid(_)));
    let huge = fx
        .coordinator
        .offer_with_texts(sender(), Vec::new(), vec![TextSpec { size: MAX_TEXT_BYTES + 1, ..text("1", "x") }], None)
        .await;
    assert!(matches!(huge.unwrap_err(), TransferError::TooLarge(_)));
    let twins = fx.coordinator.offer_with_texts(sender(), Vec::new(), vec![text("1", "a"), text("1", "b")], None).await;
    assert!(matches!(twins.unwrap_err(), TransferError::Invalid(_)));
    let many: Vec<TextSpec> = (0..=MAX_TEXTS).map(|n| text(&n.to_string(), "x")).collect();
    let too_many = fx.coordinator.offer_with_texts(sender(), Vec::new(), many, None).await;
    assert!(matches!(too_many.unwrap_err(), TransferError::TooLarge(_)));
    assert!(!fx.coordinator.is_busy(), "no refused offer keeps the slot");
}

#[test]
fn debug_output_never_shows_the_content_of_a_text() {
    let received = ReceivedText { spec: text("1", "title"), text: "hunter2".into() };
    let shown = format!("{received:?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("7 bytes"));
}

// --- hostile or careless senders ---

#[tokio::test]
async fn hostile_file_names_cannot_leave_the_download_folder() {
    let mut fx = fixture();
    let transfer =
        accepted(&mut fx, vec![file("a", "../../evil.txt", b"x"), file("b", "C:\\Windows\\cmd.exe", b"y")]).await;
    receive(&transfer, "a", b"x").await.unwrap();
    receive(&transfer, "b", b"y").await.unwrap();
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Completed { .. }));

    assert!(fx.dir.path().join("evil.txt").exists());
    assert!(fx.dir.path().join("cmd.exe").exists());
    assert!(!fx.dir.path().parent().unwrap().join("evil.txt").exists());
}

#[tokio::test]
async fn a_received_file_never_replaces_an_existing_one() {
    let mut fx = fixture();
    std::fs::write(fx.dir.path().join("note.txt"), b"mine").unwrap();
    let transfer = accepted(&mut fx, vec![file("a", "note.txt", b"theirs")]).await;
    receive(&transfer, "a", b"theirs").await.unwrap();
    next_done(&mut fx.events).await;

    assert_eq!(std::fs::read(fx.dir.path().join("note.txt")).unwrap(), b"mine");
    assert_eq!(std::fs::read(fx.dir.path().join("note (1).txt")).unwrap(), b"theirs");
}

#[tokio::test]
async fn a_wrong_checksum_fails_the_whole_transfer_and_stores_nothing() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "good.txt", b"good"), file("b", "bad.txt", b"expected")]).await;
    receive(&transfer, "a", b"good").await.unwrap();

    let error = receive(&transfer, "b", b"tampered").await.unwrap_err();

    assert_eq!(error, TransferError::ChecksumMismatch);
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(_)));
    assert!(!fx.coordinator.is_busy());
    assert!(!fx.dir.path().join("good.txt").exists(), "nothing lands from a failed transfer");
    assert!(!fx.dir.path().join("bad.txt").exists());
    drop(transfer);
    assert_eq!(leftovers(&fx), 0);
}

#[tokio::test]
async fn the_announced_size_is_enforced_in_both_directions() {
    for sent in [b"123456789".as_slice(), b"12".as_slice()] {
        let mut fx = fixture();
        let mut spec = file("a", "f.txt", b"12345");
        spec.sha256 = None; // so only the size can catch it
        let transfer = accepted(&mut fx, vec![spec]).await;

        let error = receive(&transfer, "a", sent).await.unwrap_err();

        assert!(matches!(error, TransferError::Invalid(_)), "{error:?}");
        assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(_)));
        assert!(!fx.dir.path().join("f.txt").exists());
    }
}

#[tokio::test]
async fn a_file_can_be_received_only_once_and_only_if_it_exists() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "a.txt", b"aa"), file("b", "b.txt", b"bb")]).await;

    assert!(matches!(transfer.file_sink("zzz").await, Err(TransferError::UnknownFile)));
    receive(&transfer, "a", b"aa").await.unwrap();
    assert!(matches!(transfer.file_sink("a").await, Err(TransferError::Conflict)));
    // Neither mistake disturbed the transfer.
    receive(&transfer, "b", b"bb").await.unwrap();
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Completed { .. }));
}

// --- refusals before anything is stored ---

#[tokio::test]
async fn rejecting_an_offer_stores_nothing_and_frees_the_slot() {
    let mut fx = fixture();
    let user = user_answers(fx.take_offers(), Decision::Reject);
    let result = fx.coordinator.offer(sender(), vec![file("a", "a.txt", b"aa")], None).await;
    user.await.unwrap();

    assert_eq!(result.unwrap_err(), TransferError::Rejected);
    assert_eq!(next_done(&mut fx.events).await, Outcome::Rejected);
    assert!(!fx.coordinator.is_busy());
    assert!(!staging_root(&fx).exists(), "no staging folder was even created");
}

#[tokio::test]
async fn an_unanswered_offer_is_rejected_after_the_timeout() {
    let timeouts = Timeouts { offer: Duration::from_millis(100), ..Timeouts::default() };
    let mut fx = fixture_with(Limits::default(), timeouts);
    // Keep the offer channel open but never answer.
    let result = fx.coordinator.offer(sender(), vec![file("a", "a.txt", b"aa")], None).await;
    assert_eq!(result.unwrap_err(), TransferError::Rejected);
    assert_eq!(next_done(&mut fx.events).await, Outcome::Rejected);
    assert!(!fx.coordinator.is_busy());
    drop(fx.offers);
}

#[tokio::test]
async fn without_anyone_listening_for_offers_everything_is_rejected() {
    let mut fx = fixture();
    drop(fx.take_offers());
    let result = fx.coordinator.offer(sender(), vec![file("a", "a.txt", b"aa")], None).await;
    assert_eq!(result.unwrap_err(), TransferError::Rejected);
    assert!(!fx.coordinator.is_busy());
}

#[tokio::test]
async fn a_second_transfer_is_refused_while_one_is_in_progress() {
    let mut fx = fixture();
    let _first = accepted(&mut fx, vec![file("a", "a.txt", b"aa")]).await;
    let second = fx.coordinator.offer(sender(), vec![file("x", "x.txt", b"xx")], None).await;
    assert_eq!(second.unwrap_err(), TransferError::Busy);
}

#[tokio::test]
async fn a_second_transfer_is_refused_while_the_user_is_still_deciding() {
    let mut fx = fixture();
    let first = {
        let coordinator = Arc::clone(&fx.coordinator);
        tokio::spawn(async move { coordinator.offer(sender(), vec![file("a", "a.txt", b"aa")], None).await })
    };
    let mut offers = fx.take_offers();
    let waiting = offers.recv().await.expect("the first offer");

    let second = fx.coordinator.offer(sender(), vec![file("x", "x.txt", b"xx")], None).await;
    assert_eq!(second.unwrap_err(), TransferError::Busy);

    let _ = waiting.respond.send(Decision::Reject);
    assert_eq!(first.await.unwrap().unwrap_err(), TransferError::Rejected);
}

/// Offers a file that the sender may withdraw, and waits until the offer is waiting for the user's answer.
type Withdrawable = (tokio::task::JoinHandle<Result<Arc<Transfer>, TransferError>>, OfferRequest, oneshot::Sender<()>);

async fn withdrawable(fx: &mut Fixture) -> Withdrawable {
    let mut offers = fx.take_offers();
    let (withdraw, withdrawn) = oneshot::channel();
    let coordinator = Arc::clone(&fx.coordinator);
    let offer = tokio::spawn(async move {
        coordinator.offer_withdrawable(sender(), vec![file("a", "a.txt", b"aa")], Vec::new(), None, withdrawn).await
    });
    // On this single-threaded runtime the offer task has reached its wait for the answer by the time it is asked.
    let request = offers.recv().await.expect("an offer");
    fx.offers = Some(offers);
    (offer, request, withdraw)
}

#[tokio::test]
async fn a_withdrawal_that_comes_with_the_answer_ends_the_offer_whatever_the_answer() {
    let mut fx = fixture();
    let (offer, request, withdraw) = withdrawable(&mut fx).await;
    // Both are there before the offer is looked at again.
    let _ = request.respond.send(Decision::Accept);
    withdraw.send(()).unwrap();
    assert_eq!(offer.await.unwrap().unwrap_err(), TransferError::Withdrawn);
    assert_eq!(next_done(&mut fx.events).await, Outcome::Cancelled);
    assert!(!fx.coordinator.is_busy());
}

#[tokio::test]
async fn once_the_answer_made_the_transfer_a_withdrawal_no_longer_reaches_the_offer() {
    let mut fx = fixture();
    let (offer, request, withdraw) = withdrawable(&mut fx).await;
    let _ = request.respond.send(Decision::Accept);
    let transfer = offer.await.unwrap().expect("accepted");
    // The sender's Cancel then goes to the transfer itself, as the conversation does.
    assert!(withdraw.send(()).is_err());
    assert!(transfer.cancel().await);
    assert_eq!(next_done(&mut fx.events).await, Outcome::Cancelled);
    assert!(!fx.coordinator.is_busy());
}

#[tokio::test]
async fn a_sender_that_hangs_up_while_the_user_decides_frees_the_slot() {
    let mut fx = fixture();
    let coordinator = Arc::clone(&fx.coordinator);
    let pending = tokio::spawn(async move { coordinator.offer(sender(), vec![file("a", "a.txt", b"aa")], None).await });
    let mut offers = fx.take_offers();
    let waiting = offers.recv().await.unwrap();
    assert!(fx.coordinator.is_busy());

    pending.abort();
    let _ = pending.await;

    assert!(!fx.coordinator.is_busy());
    assert!(waiting.respond.is_closed(), "the user's side can see the sender is gone");
    // The user saw the offer, so it ends for them too.
    let Outcome::Failed(reason) = next_done(&mut fx.events).await else { panic!("not failed") };
    assert!(reason.contains("went away"), "{reason}");
}

#[tokio::test]
async fn an_offer_the_disk_has_no_room_for_is_refused_after_the_accept_and_stores_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (coordinator, offers, mut events) = Coordinator::with_free_space(
        Inbox::new(dir.path().to_path_buf()),
        Limits::default(),
        Timeouts::default(),
        |_| Some(FREE_SPACE_MARGIN + 4),
    );
    let user = user_answers(offers, Decision::Accept);
    let result = coordinator.offer(sender(), vec![file("a", "big.bin", b"12345")], None).await;
    let (_, offers) = user.await.unwrap();

    assert_eq!(result.unwrap_err(), TransferError::NotEnoughSpace);
    assert_eq!(next_done(&mut events).await, Outcome::NotEnoughSpace);
    assert!(!coordinator.is_busy());
    assert!(!dir.path().join(".frankini-share-incoming").exists());
    // One byte less fits.
    let user = user_answers(offers, Decision::Accept);
    assert!(coordinator.offer(sender(), vec![file("a", "big.bin", b"1234")], None).await.is_ok());
    user.await.unwrap();
}

#[tokio::test]
async fn a_text_only_offer_needs_no_room_on_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let (coordinator, offers, _events) = Coordinator::with_free_space(
        Inbox::new(dir.path().to_path_buf()),
        Limits::default(),
        Timeouts::default(),
        |_| Some(0),
    );
    let user = user_answers(offers, Decision::Accept);
    assert!(coordinator.offer_with_texts(sender(), Vec::new(), vec![text("t", "hello")], None).await.is_ok());
    user.await.unwrap();
}

#[tokio::test]
async fn what_the_sender_says_is_shown_cleaned_of_invisible_characters() {
    let mut fx = fixture();
    let user = user_answers(fx.take_offers(), Decision::Reject);
    let spoofing = Sender {
        name: format!("Bank\u{202E}{}", "x".repeat(200)),
        model: Some("Gal\u{200B}axy".into()),
        kind: None,
        id: "Ab\u{2066}Cd".into(),
        address: None,
        bluetooth: None,
        key: None,
    };
    let title = TextSpec { title: "line\nbreak\u{202E}".into(), ..text("t", "hello") };
    let _ = fx
        .coordinator
        .offer_with_texts(
            spoofing,
            vec![file("a", "invoice\u{202E}fdp.exe", b"MZ"), file("b", "\u{200B}", b"")],
            vec![title],
            None,
        )
        .await;
    let (offer, _) = user.await.unwrap();

    assert!(offer.sender.name.starts_with("Bankx") && offer.sender.name.chars().count() == MAX_SENDER_NAME_CHARS);
    assert_eq!(offer.sender.model.as_deref(), Some("Galaxy"));
    assert_eq!(offer.sender.id, "AbCd");
    let names: Vec<&str> = offer.files.iter().map(|file| file.name.as_str()).collect();
    assert_eq!(names, ["file", "invoicefdp.exe"]);
    assert_eq!(offer.texts[0].title, "linebreak");
}

#[tokio::test]
async fn a_store_that_fails_half_way_takes_back_the_files_already_moved() {
    let mut fx = fixture();
    let transfer =
        accepted_choosing(&mut fx, vec![file("a", "first.txt", b"one"), file("b", "second.txt", b"two")]).await;
    receive(&transfer, "a", b"one").await.unwrap();
    receive(&transfer, "b", b"two").await.unwrap();
    awaiting(&mut fx.events).await;
    // The second staged file disappears before the move (the files are moved in the order of their ids).
    let staged = std::fs::read_dir(staging_root(&fx)).unwrap().next().unwrap().unwrap().path().join("second.txt");
    std::fs::remove_file(&staged).unwrap();

    transfer.use_default_destination();
    let Outcome::Failed(reason) = next_done(&mut fx.events).await else { panic!("not failed") };
    assert!(reason.contains("cannot store"), "{reason}");
    assert!(!fx.dir.path().join("first.txt").exists(), "the file already moved was taken back");
    assert!(!fx.coordinator.is_busy());
}

#[tokio::test]
async fn cancel_and_housekeeping_never_wait_for_the_files_being_moved() {
    let timeouts = Timeouts { session_idle: Duration::from_millis(1), ..Timeouts::default() };
    let mut fx = fixture_with(Limits::default(), timeouts);
    let transfer = accepted_choosing(&mut fx, vec![file("a", "a.txt", b"one")]).await;
    receive(&transfer, "a", b"one").await.unwrap();
    awaiting(&mut fx.events).await;

    // The files are taken out: from here until they are recorded, the move runs with no lock held.
    let pending = transfer.take_for_commit().expect("the transfer was open");
    assert!(transfer.inner.try_lock().is_ok(), "the move holds no lock");
    tokio::time::sleep(Duration::from_millis(5)).await;
    let quick = Duration::from_secs(1);
    assert!(!tokio::time::timeout(quick, fx.coordinator.cancel(transfer.id())).await.expect("Cancel returns at once"));
    tokio::time::timeout(quick, fx.coordinator.expire_idle()).await.expect("the housekeeping returns at once");
    assert!(!transfer.is_awaiting_destination());
    assert!(fx.events.try_recv().is_err(), "a transfer being moved is neither cancelled nor expired");

    let (commit, staging) = pending.place();
    assert!(staging.is_none());
    assert_eq!(commit.result.unwrap().len(), 1);
    assert_eq!(std::fs::read(fx.dir.path().join("a.txt")).unwrap(), b"one");
}

#[test]
fn a_commit_that_stops_half_way_takes_back_what_it_put_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("Photos");
    std::fs::create_dir(&folder).unwrap();
    let file = folder.join("a.jpg");
    std::fs::write(&file, b"a").unwrap();
    let undo = Undo { armed: true, stored: vec![file.clone()], created: vec![folder.clone()] };
    // A panic unwinds through it as a return does.
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held = undo;
        panic!("half way");
    }));
    assert!(unwound.is_err());
    assert!(!file.exists() && !folder.exists(), "nothing of the transfer is left in the destination");
    // Disarmed, as after a whole commit, it leaves everything.
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(&file, b"a").unwrap();
    drop(Undo { armed: false, stored: vec![file.clone()], created: vec![folder.clone()] });
    assert!(file.exists());
}

#[tokio::test]
async fn waiting_for_the_slot_to_be_free_ends_when_it_is_or_when_the_time_is_up() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "a.txt", b"aa")]).await;
    let started = std::time::Instant::now();
    fx.coordinator.wait_until_idle(Duration::from_millis(50)).await;
    assert!(started.elapsed() >= Duration::from_millis(50) && fx.coordinator.is_busy());

    let coordinator = Arc::clone(&fx.coordinator);
    let waiting = tokio::spawn(async move { coordinator.wait_until_idle(Duration::from_secs(60)).await });
    receive(&transfer, "a", b"aa").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), waiting).await.expect("woken when the slot was freed").unwrap();
    assert!(!fx.coordinator.is_busy());
}

#[tokio::test]
async fn offers_beyond_the_limits_or_malformed_never_reach_the_user() {
    let limits = Limits { max_files: 2, max_file_bytes: 4, max_total_bytes: 6 };
    let mut fx = fixture_with(limits, Timeouts::default());
    let offer = |files| {
        let coordinator = Arc::clone(&fx.coordinator);
        async move { coordinator.offer(sender(), files, None).await.unwrap_err() }
    };

    assert!(matches!(offer(vec![file("a", "a", b"12345")]).await, TransferError::TooLarge(_)));
    assert!(matches!(offer(vec![file("a", "a", b"1234"), file("b", "b", b"123")]).await, TransferError::TooLarge(_)));
    let three = vec![file("a", "a", b"1"), file("b", "b", b"1"), file("c", "c", b"1")];
    assert!(matches!(offer(three).await, TransferError::TooLarge(_)));
    assert_eq!(offer(vec![]).await, TransferError::NothingToTransfer);
    assert!(matches!(offer(vec![file("a", "a", b"1"), file("a", "b", b"1")]).await, TransferError::Invalid(_)));
    assert!(matches!(offer(vec![file("", "a", b"1")]).await, TransferError::Invalid(_)));
    assert!(matches!(offer(vec![file("a", "", b"1")]).await, TransferError::Invalid(_)));
    let mut bad_digest = file("a", "a", b"1");
    bad_digest.sha256 = Some("xyz".into());
    assert!(matches!(offer(vec![bad_digest]).await, TransferError::Invalid(_)));

    assert!(fx.take_offers().try_recv().is_err(), "the user was never asked");
    assert!(!fx.coordinator.is_busy());
}

#[tokio::test]
async fn sizes_chosen_to_overflow_do_not_panic_or_wrap() {
    let limits = Limits { max_files: 10, max_file_bytes: u64::MAX, max_total_bytes: u64::MAX };
    let fx = fixture_with(limits, Timeouts::default());
    let huge = |id: &str, size: u64| FileSpec { size, sha256: None, ..file(id, id, b"") };
    let files = vec![huge("a", u64::MAX), huge("b", u64::MAX), huge("c", 2)];
    let error = fx.coordinator.offer(sender(), files, None).await.unwrap_err();
    assert!(matches!(error, TransferError::TooLarge(_)));
}

// --- ending a transfer early ---

#[tokio::test]
async fn cancelling_cleans_everything_up_and_closes_the_transfer() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "a.txt", b"aa"), file("b", "b.txt", b"bb")]).await;
    receive(&transfer, "a", b"aa").await.unwrap();

    assert!(transfer.cancel().await);

    assert_eq!(next_done(&mut fx.events).await, Outcome::Cancelled);
    assert!(!fx.coordinator.is_busy());
    assert!(matches!(transfer.file_sink("b").await, Err(TransferError::Conflict)));
    assert!(!transfer.cancel().await, "it only ends once");
    assert!(!fx.dir.path().join("a.txt").exists());
    drop(transfer);
    assert_eq!(leftovers(&fx), 0);
}

#[tokio::test]
async fn the_coordinator_cancels_a_transfer_by_id_and_only_that_one() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "a.txt", b"aa")]).await;

    assert!(!fx.coordinator.cancel("not-this-one").await);
    assert!(fx.coordinator.is_busy(), "the wrong id leaves the transfer alone");

    assert!(fx.coordinator.cancel(transfer.id()).await);
    assert_eq!(next_done(&mut fx.events).await, Outcome::Cancelled);
    assert!(!fx.coordinator.is_busy());
    assert!(!fx.coordinator.cancel(transfer.id()).await, "nothing is left to cancel");
}

#[tokio::test]
async fn writing_after_the_transfer_was_cancelled_fails_and_stores_nothing() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "a.txt", b"aa")]).await;
    let mut sink = transfer.file_sink("a").await.unwrap();

    transfer.cancel().await;
    let error = sink.write(b"aa").await.unwrap_err();

    assert_eq!(error, TransferError::Conflict);
    assert_eq!(next_done(&mut fx.events).await, Outcome::Cancelled, "the outcome stays what it was");
    drop(sink);
    drop(transfer);
    assert_eq!(leftovers(&fx), 0);
}

#[tokio::test]
async fn a_transfer_with_no_activity_expires() {
    let timeouts = Timeouts { session_idle: Duration::from_millis(50), ..Timeouts::default() };
    let mut fx = fixture_with(Limits::default(), timeouts);
    let transfer = accepted(&mut fx, vec![file("a", "a.txt", b"aa")]).await;

    fx.coordinator.expire_idle().await;
    assert!(fx.coordinator.is_busy(), "not idle long enough yet");

    tokio::time::sleep(Duration::from_millis(80)).await;
    fx.coordinator.expire_idle().await;

    assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(_)));
    assert!(!fx.coordinator.is_busy());
    drop(transfer);
    assert_eq!(leftovers(&fx), 0);
}

/// The housekeeping asks every few seconds, all along the wait for the destination: a transfer that has arrived whole
/// has nothing left to be idle about, and the wait's own time ends it, in the download folder.
#[tokio::test(start_paused = true)]
async fn a_transfer_that_waits_for_its_destination_is_never_idle_and_ends_in_the_download_folder() {
    let timeouts = Timeouts { session_idle: Duration::ZERO, ..Timeouts::default() };
    let mut fx = fixture_with(Limits::default(), timeouts);
    let transfer = accepted_choosing(&mut fx, vec![file("a", "hello.txt", b"hello")]).await;
    receive(&transfer, "a", b"hello").await.unwrap();
    awaiting(&mut fx.events).await;

    let round = Duration::from_secs(5);
    for _ in 0..(DESTINATION_WAIT.as_secs() / round.as_secs() - 1) {
        fx.coordinator.expire_idle().await;
        assert!(transfer.is_awaiting_destination(), "still waiting");
        tokio::time::advance(round).await;
        tokio::task::yield_now().await;
    }
    tokio::time::advance(round * 2).await;
    fx.coordinator.expire_idle().await;
    let Outcome::Completed { saved } = next_done(&mut fx.events).await else { panic!("expected completion") };
    assert_eq!(saved, vec![SavedFile { path: fx.dir.path().join("hello.txt"), modified: None }]);
}

/// The choice made just before the housekeeping's round is followed: between the choice and the move the transfer is
/// not idle either.
#[tokio::test]
async fn a_destination_just_chosen_is_not_overtaken_by_the_housekeeping() {
    let timeouts = Timeouts { session_idle: Duration::ZERO, ..Timeouts::default() };
    let mut fx = fixture_with(Limits::default(), timeouts);
    let elsewhere = tempfile::tempdir().unwrap();
    let transfer = accepted_choosing(&mut fx, vec![file("a", "hello.txt", b"hello")]).await;
    receive(&transfer, "a", b"hello").await.unwrap();
    awaiting(&mut fx.events).await;
    transfer.set_destination(elsewhere.path().to_path_buf()).unwrap();
    fx.coordinator.expire_idle().await;
    let Outcome::Completed { saved } = next_done(&mut fx.events).await else { panic!("expected completion") };
    assert_eq!(saved, vec![SavedFile { path: elsewhere.path().join("hello.txt"), modified: None }]);
}

#[test]
fn a_failure_about_many_files_names_the_first_and_counts_the_rest() {
    let paths: Vec<String> = (0..10_000).map(|n| format!("C:/{n}")).collect();
    assert_eq!(first_named(&paths[..2]), "C:/0, C:/1");
    assert!(first_named(&paths[..MAX_NAMED_FILES]).ends_with("C:/9"));
    assert!(first_named(&paths).ends_with("C:/9 and 9990 more"));
}

#[tokio::test]
async fn a_sink_abandoned_halfway_fails_the_transfer() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "a.txt", b"aa")]).await;
    let mut sink = transfer.file_sink("a").await.unwrap();
    sink.write(b"a").await.unwrap();

    drop(sink);

    match next_done(&mut fx.events).await {
        Outcome::Failed(reason) => assert!(reason.contains("disconnected"), "{reason}"),
        other => panic!("expected a failure, got {other:?}"),
    }
    assert!(!fx.coordinator.is_busy());
}

#[tokio::test]
async fn an_adapter_can_abort_a_file_with_its_own_reason() {
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "a.txt", b"aa")]).await;
    let sink = transfer.file_sink("a").await.unwrap();

    let error = sink.abort(TransferError::Timeout).await;

    assert_eq!(error, TransferError::Timeout);
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(reason) if reason.contains("timed out")));
    assert!(!fx.coordinator.is_busy());
}

#[tokio::test]
async fn a_large_file_in_many_pieces_is_reassembled_and_checked() {
    const SIZE: usize = 8 * 1024 * 1024;
    // A pattern that repeats every 251 bytes, so a lost, duplicated or reordered piece changes
    // the checksum.
    let data: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
    let mut fx = fixture();
    let transfer = accepted(&mut fx, vec![file("a", "big.bin", &data)]).await;

    receive(&transfer, "a", &data).await.unwrap();

    assert!(matches!(next_done(&mut fx.events).await, Outcome::Completed { .. }));
    assert!(std::fs::read(fx.dir.path().join("big.bin")).unwrap() == data);
}

#[test]
fn default_limits_match_the_ipc_specification() {
    let limits = Limits::default();
    assert_eq!(limits.max_file_bytes, 64 * 1024 * 1024 * 1024);
    assert_eq!(limits.max_total_bytes, 128 * 1024 * 1024 * 1024);
    assert_eq!(limits.max_files, 10_000);
}

#[test]
fn random_ids_have_the_right_shape_and_differ() {
    let a = random_hex(16).unwrap();
    let b = random_hex(16).unwrap();
    assert_eq!(a.len(), 32);
    assert!(hex::is_hex_of_length(&a, 32));
    assert_ne!(a, b);
}

// --- streamed offers (AirDrop's archive) ---

/// What the user sees of a streamed offer: an item, its size unknown.
fn announced(name: &str) -> FileSpec {
    FileSpec { id: "item-0".into(), name: name.into(), size: 0, mime: String::new(), sha256: None, folder: None }
}

async fn accepted_stream(fx: &mut Fixture, items: Vec<FileSpec>) -> Arc<Transfer> {
    let user = user_answers(fx.take_offers(), Decision::Accept);
    let transfer = fx.coordinator.offer_stream(sender(), items, Vec::new(), None).await.expect("accepted");
    fx.offers = Some(user.await.unwrap().1);
    transfer
}

async fn stream(transfer: &Arc<Transfer>, name: &str, folder: Option<&str>, data: &[u8]) -> Result<(), TransferError> {
    let mut sink = transfer.stream_file(name, folder).await?;
    for piece in data.chunks(3) {
        sink.write(piece).await?;
    }
    sink.finish().await
}

#[tokio::test]
async fn a_streamed_offer_takes_its_files_as_they_come_and_completes_when_the_stream_ends() {
    let mut fx = fixture();
    let transfer = accepted_stream(&mut fx, vec![announced("Holiday")]).await;
    stream(&transfer, "a.jpg", Some("Holiday"), b"first").await.unwrap();
    stream(&transfer, "b.jpg", Some("Holiday/Day 2"), b"second one").await.unwrap();
    assert!(fx.coordinator.is_busy(), "more may come until the stream ends");
    transfer.end_stream().await.unwrap();
    let Outcome::Completed { saved } = next_done(&mut fx.events).await else { panic!("expected completion") };
    assert_eq!(saved.len(), 2);
    assert_eq!(std::fs::read(fx.dir.path().join("Holiday").join("a.jpg")).unwrap(), b"first");
    assert_eq!(std::fs::read(fx.dir.path().join("Holiday").join("Day 2").join("b.jpg")).unwrap(), b"second one");
    assert_eq!(leftovers(&fx), 0);
}

#[tokio::test]
async fn a_streamed_file_past_what_the_limits_leave_fails_the_transfer() {
    let limits = Limits { max_files: 10, max_file_bytes: 4, max_total_bytes: 6 };
    let mut fx = fixture_with(limits, Timeouts::default());
    let transfer = accepted_stream(&mut fx, vec![announced("x")]).await;
    stream(&transfer, "a", None, b"1234").await.unwrap();
    // Two bytes are left of the total.
    assert!(stream(&transfer, "b", None, b"123").await.is_err());
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(_)));
    // The staging folder goes with the last reference to the transfer.
    drop(transfer);
    assert_eq!(leftovers(&fx), 0, "nothing is kept");
    assert!(!fx.dir.path().join("a").exists());
}

#[tokio::test]
async fn a_stream_never_fills_the_disk_past_the_margin() {
    // A sender that announces no sizes passes the check made at the accept; each file is then held to what the
    // volume has left beyond the margin.
    fn three_bytes_left(_: &Path) -> Option<u64> {
        Some(FREE_SPACE_MARGIN + 3)
    }
    fn nothing_left(_: &Path) -> Option<u64> {
        Some(FREE_SPACE_MARGIN)
    }
    for (free_space, expected) in
        [(three_bytes_left as FreeSpace, "a file larger than the room"), (nothing_left, "no room")]
    {
        let dir = tempfile::tempdir().unwrap();
        let (coordinator, offers, events) = Coordinator::with_free_space(
            Inbox::new(dir.path().to_path_buf()),
            Limits::default(),
            Timeouts::default(),
            free_space,
        );
        let mut fx = Fixture { coordinator, offers: Some(offers), events, dir };
        let transfer = accepted_stream(&mut fx, vec![announced("x")]).await;
        assert!(stream(&transfer, "a", None, b"1234").await.is_err(), "{expected}");
        assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(_)), "{expected}");
    }
}

#[tokio::test]
async fn a_stream_with_too_many_files_fails() {
    let limits = Limits { max_files: 1, ..Limits::default() };
    let mut fx = fixture_with(limits, Timeouts::default());
    let transfer = accepted_stream(&mut fx, vec![announced("x")]).await;
    stream(&transfer, "a", None, b"1").await.unwrap();
    assert!(matches!(transfer.stream_file("b", None).await, Err(TransferError::TooLarge(_))));
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(_)));
}

#[tokio::test]
async fn a_stream_that_ends_in_the_middle_of_a_file_fails_and_nothing_comes_after_the_end() {
    let mut fx = fixture();
    let transfer = accepted_stream(&mut fx, vec![announced("x")]).await;
    let mut sink = transfer.stream_file("a", None).await.unwrap();
    sink.write(b"half").await.unwrap();
    assert!(transfer.end_stream().await.is_err());
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Failed(_)));
    drop(sink);

    let mut fx = fixture();
    let transfer = accepted_stream(&mut fx, vec![announced("x")]).await;
    stream(&transfer, "a", None, b"1").await.unwrap();
    // One file at a time, and none after the end.
    transfer.end_stream().await.unwrap();
    assert!(matches!(transfer.stream_file("late", None).await, Err(TransferError::Conflict)));
}

#[tokio::test]
async fn names_and_folders_a_stream_gives_never_leave_the_download_folder() {
    let mut fx = fixture();
    let transfer = accepted_stream(&mut fx, vec![announced("x")]).await;
    stream(&transfer, "..\\..\\evil.exe", Some("../../Windows/System32"), b"x").await.unwrap();
    stream(&transfer, "CON", Some("C:"), b"y").await.unwrap();
    transfer.end_stream().await.unwrap();
    let Outcome::Completed { saved } = next_done(&mut fx.events).await else { panic!("expected completion") };
    let root = fx.dir.path().canonicalize().unwrap();
    for file in saved {
        assert!(file.path.canonicalize().unwrap().starts_with(&root), "{}", file.path.display());
    }
}

#[tokio::test]
async fn a_streamed_offer_of_links_only_completes_with_its_texts() {
    let mut fx = fixture();
    let user = user_answers(fx.take_offers(), Decision::Accept);
    let link = TextSpec {
        id: "url-0".into(),
        kind: TextKind::Url,
        title: "https://example.com".into(),
        size: 19,
        sensitive: false,
    };
    let transfer = fx.coordinator.offer_stream(sender(), Vec::new(), vec![link], None).await.unwrap();
    user.await.unwrap();
    transfer.text_received("url-0", b"https://example.com".to_vec()).await.unwrap();
    transfer.end_stream().await.unwrap();
    assert!(matches!(next_done(&mut fx.events).await, Outcome::Completed { .. }));
}
