// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Receiving files, independent of the protocol that carries them.
//!
//! A protocol adapter (Quick Share, AirDrop) turns what a sender announces into an
//! [`Offer`], asks the [`Coordinator`] for permission, and then feeds the bytes of each file into a
//! [`FileSink`]. Everything that must be true however the bytes arrive lives here:
//!
//! - only one transfer exists at a time, and nothing is stored before the user says yes;
//! - what the sender says about itself and its files is shown only once cleaned of control and invisible
//!   characters (see [`crate::peer_text`]);
//! - an offer is refused when the download folder's volume has no room for it;
//! - every offer the user saw ends with exactly one [`TransferEvent::Done`], also when the sender goes away
//!   while the user is still deciding;
//! - data goes to the private staging folder of the `inbox` module, bounded by the size the sender
//!   announced, hashed as it arrives, and moved into the download folder only when every file
//!   arrived intact;
//! - any failure (wrong size, wrong checksum, silence, disconnection) fails the whole transfer and
//!   removes everything it stored;
//! - the user is never bypassed: each offer waits for an explicit answer, with a timeout.
//!
//! Adapters add what is specific to their protocol (tokens, addresses, encryption) around this.
//!
//! The parts: `model` (limits, what a sender announces, outcomes, errors and the checks of an announcement),
//! `events` (the offer request and the events up to `Done`), `adapters` (the [`FileSink`] an adapter feeds), and here
//! the [`Coordinator`] and the [`Transfer`] itself.

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use prost::bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time::timeout;

use crate::hex;
use crate::inbox::{self, Inbox, StagedFile, Staging};
use crate::netlink::Link;
use crate::peer_text;

/// Bytes of randomness in a transfer id.
const TRANSFER_ID_BYTES: usize = 16;
/// Backlog of unread events; progress is dropped when it is full, final results never are.
const EVENT_BACKLOG: usize = 256;
const OFFER_BACKLOG: usize = 4;
/// Progress is reported at most this often.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// The most texts one offer may hold, the longest text, and the longest title. A text is held in memory, so
/// the limit is small; a megabyte is far more than anyone types or copies by hand.
const MAX_TEXTS: usize = 100;
pub const MAX_TEXT_BYTES: u64 = 1 << 20;
const MAX_TEXT_TITLE_CHARS: usize = 1024;

/// How long the finished files wait for the user to say where they go, before they go to the download folder.
const DESTINATION_WAIT: Duration = Duration::from_secs(5 * 60);

const MAX_FILE_ID_CHARS: usize = 128;
const MAX_FILE_NAME_CHARS: usize = 1024;
/// The longest folder a sender may name for a file, as shown; what is created on disk is capped further by `inbox`.
const MAX_FOLDER_CHARS: usize = 1024;
const MAX_MIME_CHARS: usize = 255;
const SHA256_HEX_CHARS: usize = 64;

/// The longest sender name and model shown, as for this computer's own name.
const MAX_SENDER_NAME_CHARS: usize = 64;
/// The longest sender id passed on; ids are short (four characters for Quick Share).
const MAX_SENDER_ID_CHARS: usize = 128;
/// What a file is called on screen when the sender's name for it is nothing but invisible characters.
const UNNAMED_FILE: &str = "file";
/// The files named in a failure that is about many: the rest are counted.
const MAX_NAMED_FILES: usize = 10;

/// Room left on the download folder's volume beyond the offer itself, so that accepting a transfer never fills the
/// disk to the last byte.
const FREE_SPACE_MARGIN: u64 = 16 << 20;

/// Bytes gathered before a write reaches the file. File chunks are usually this size or larger and then go to the
/// file directly; smaller ones (from slow links) are gathered.
const WRITE_BUFFER_BYTES: usize = 64 * 1024;

mod adapters;
mod events;
mod model;

pub use adapters::*;
pub use events::*;
pub use model::*;

enum Slot {
    Idle,
    /// An offer is waiting for the user.
    Offering,
    Active(Arc<Transfer>),
}

/// The one transfer slot, and the signal that it became idle.
struct SlotCell {
    state: Mutex<Slot>,
    freed: Notify,
}

impl SlotCell {
    fn lock(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Marks the slot idle and wakes whoever waits for that.
    fn free(&self, slot: &mut Slot) {
        *slot = Slot::Idle;
        self.freed.notify_waiters();
    }
}

/// Tells how many bytes can still be written on the volume of a folder; none if it cannot be told.
type FreeSpace = fn(&Path) -> Option<u64>;

/// Decides whether a transfer may start, and owns the one transfer slot.
pub struct Coordinator {
    /// Where received files go and how: an offer accepted takes the inbox as it is then ([`Coordinator::set_inbox`]).
    inbox: Mutex<Inbox>,
    limits: Limits,
    timeouts: Timeouts,
    offers: mpsc::Sender<OfferRequest>,
    events: mpsc::Sender<TransferEvent>,
    slot: Arc<SlotCell>,
    free_space: FreeSpace,
}

impl Coordinator {
    /// Returns the coordinator together with the two channels its owner must read: offers waiting
    /// for the user's answer, and the events of transfers.
    pub fn new(
        inbox: Inbox,
        limits: Limits,
        timeouts: Timeouts,
    ) -> (Arc<Self>, mpsc::Receiver<OfferRequest>, mpsc::Receiver<TransferEvent>) {
        Self::with_free_space(inbox, limits, timeouts, inbox::available_space)
    }

    /// Like [`Coordinator::new`], with the way free space is measured given; tests pretend a full disk.
    pub(crate) fn with_free_space(
        inbox: Inbox,
        limits: Limits,
        timeouts: Timeouts,
        free_space: FreeSpace,
    ) -> (Arc<Self>, mpsc::Receiver<OfferRequest>, mpsc::Receiver<TransferEvent>) {
        let (offers, offer_requests) = mpsc::channel(OFFER_BACKLOG);
        let (events, event_stream) = mpsc::channel(EVENT_BACKLOG);
        let coordinator = Arc::new(Self {
            inbox: Mutex::new(inbox),
            limits,
            timeouts,
            offers,
            events,
            slot: Arc::new(SlotCell { state: Mutex::new(Slot::Idle), freed: Notify::new() }),
            free_space,
        });
        (coordinator, offer_requests, event_stream)
    }

    /// Checks the announcement against the limits, claims the transfer slot, asks the user, and
    /// on acceptance returns the transfer to feed files into.
    #[cfg(test)]
    pub async fn offer(
        &self,
        sender: Sender,
        files: Vec<FileSpec>,
        verification_code: Option<String>,
    ) -> Result<Arc<Transfer>, TransferError> {
        self.offer_with_texts(sender, files, Vec::new(), verification_code).await
    }

    /// Like [`Coordinator::offer`], for an offer that may also hold texts, or hold nothing else. The texts'
    /// content is fed to the transfer with [`Transfer::text_received`].
    pub async fn offer_with_texts(
        &self,
        sender: Sender,
        files: Vec<FileSpec>,
        texts: Vec<TextSpec>,
        verification_code: Option<String>,
    ) -> Result<Arc<Transfer>, TransferError> {
        self.offer_inner(sender, files, texts, verification_code, false, None).await
    }

    /// Like [`Coordinator::offer_with_texts`], for a sender that may withdraw the offer while the user decides: when
    /// `withdrawn` fires first, the offer ends as cancelled, the user interface is told, and the result is
    /// [`TransferError::Withdrawn`].
    pub async fn offer_withdrawable(
        &self,
        sender: Sender,
        files: Vec<FileSpec>,
        texts: Vec<TextSpec>,
        verification_code: Option<String>,
        withdrawn: oneshot::Receiver<()>,
    ) -> Result<Arc<Transfer>, TransferError> {
        self.offer_inner(sender, files, texts, verification_code, false, Some(withdrawn)).await
    }

    /// An offer whose files are known only as they arrive, as in an archive streamed after the accept (AirDrop): the
    /// user is shown `announced`, what the sender said it sends (sizes may be zero where it did not say), and the files
    /// are then taken one by one with [`Transfer::stream_file`] until [`Transfer::end_stream`]. Every limit still holds
    /// as they come: the number of files, each file's size and the total.
    pub async fn offer_stream(
        &self,
        sender: Sender,
        announced: Vec<FileSpec>,
        texts: Vec<TextSpec>,
        verification_code: Option<String>,
    ) -> Result<Arc<Transfer>, TransferError> {
        self.offer_inner(sender, announced, texts, verification_code, true, None).await
    }

    async fn offer_inner(
        &self,
        sender: Sender,
        files: Vec<FileSpec>,
        texts: Vec<TextSpec>,
        verification_code: Option<String>,
        streamed: bool,
        withdrawn: Option<oneshot::Receiver<()>>,
    ) -> Result<Arc<Transfer>, TransferError> {
        if files.is_empty() && texts.is_empty() {
            return Err(TransferError::NothingToTransfer);
        }
        let specs = if files.is_empty() { HashMap::new() } else { validate_files(files, &self.limits)? };
        let texts = validate_texts(texts)?;

        // Claimed before the user is asked, so a second sender cannot queue behind the first. The
        // claim is released by the guard however this function ends, including being dropped
        // because the sender hung up.
        let claim = Claim::acquire(&self.slot)?;

        let transfer_id = random_hex(TRANSFER_ID_BYTES)?;
        let offer = build_offer(&transfer_id, sender, &specs, &texts, verification_code);
        let total_bytes = offer.total_bytes;

        let (respond, decision) = oneshot::channel();
        if self.offers.try_send(OfferRequest { offer, respond }).is_err() {
            return Err(TransferError::Rejected);
        }
        // From here on the user has seen the offer, so it must end with a `Done` whatever happens, including
        // this future being dropped because the sender hung up.
        let asked = Asked { claim: Some(claim), transfer_id: transfer_id.clone(), events: self.events.clone() };
        // A sender that cannot withdraw never does; one whose means to went away has not withdrawn either.
        let withdrawal = async move {
            if let Some(withdrawn) = withdrawn {
                if withdrawn.await.is_ok() {
                    return;
                }
            }
            std::future::pending::<()>().await
        };
        // The withdrawal is looked at first: once the sender has withdrawn, an answer that came at the same time does not
        // make a transfer that would wait for files that never come.
        let decision = tokio::select! {
            biased;
            () = withdrawal => {
                asked.end(Outcome::Cancelled);
                return Err(TransferError::Withdrawn);
            }
            answered = timeout(self.timeouts.offer, decision) => match answered {
                Ok(Ok(decision)) => decision,
                // Timed out, or the answering side went away.
                _ => Decision::Reject,
            },
        };
        if decision == Decision::Reject {
            asked.end(Outcome::Rejected);
            return Err(TransferError::Rejected);
        }
        if !specs.is_empty() && !self.has_room_for(total_bytes) {
            asked.end(Outcome::NotEnoughSpace);
            return Err(TransferError::NotEnoughSpace);
        }

        let hold = decision == Decision::AcceptThenChoose;
        // The inbox as it is now: the transfer keeps it, whatever the inbox becomes after.
        let inbox = self.inbox();
        let staging = match inbox.begin(&transfer_id) {
            Ok(staging) => staging,
            Err(error) => {
                asked.end(Outcome::Failed(format!("cannot prepare the folder for the received files: {error}")));
                return Err(io_error(error));
            }
        };
        // A streamed offer's announced files were for the user to see: the real ones are taken as they arrive.
        let files = if streamed {
            HashMap::new()
        } else {
            specs.into_iter().map(|(id, spec)| (id, FileSlot { spec, state: FileState::Waiting })).collect()
        };
        let stream = streamed.then(|| Stream {
            ended: false,
            next: 0,
            bytes: 0,
            limits: self.limits,
            download_dir: inbox.download_dir().to_path_buf(),
            free_space: self.free_space,
        });
        let texts = texts.into_iter().map(|spec| (spec.id.clone(), TextSlot { spec, received: false })).collect();
        let inner = Inner { state: State::Open, files, texts, stream, hold, destination: None, staging: Some(staging) };
        let transfer = Arc::new(Transfer::new(
            transfer_id,
            total_bytes,
            inner,
            self.timeouts.chunk,
            self.events.clone(),
            Arc::clone(&self.slot),
        ));
        asked.activate(Arc::clone(&transfer));
        Ok(transfer)
    }

    /// Whether the download folder's volume can take `bytes` more and still keep [`FREE_SPACE_MARGIN`]. A volume
    /// whose free space cannot be told is given the benefit of the doubt; the writes then fail if it is full.
    fn has_room_for(&self, bytes: u64) -> bool {
        (self.free_space)(self.inbox().download_dir())
            .is_none_or(|available| available >= bytes.saturating_add(FREE_SPACE_MARGIN))
    }

    /// The inbox now.
    fn inbox(&self) -> Inbox {
        self.inbox.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Where received files go and how, from the next offer accepted on: a transfer accepted before keeps the inbox it
    /// was accepted with.
    pub fn set_inbox(&self, inbox: Inbox) {
        *self.inbox.lock().unwrap_or_else(PoisonError::into_inner) = inbox;
    }

    /// Says where the files of the accepted transfer with this id go. The folder must exist.
    pub fn set_destination(&self, transfer_id: &str, folder: PathBuf) -> Result<(), TransferError> {
        match &*self.slot.lock() {
            Slot::Active(transfer) if transfer.id() == transfer_id => transfer.set_destination(folder),
            _ => Err(TransferError::UnknownFile),
        }
    }

    /// The user gives the choice up: the files of the transfer with this id go to the download folder.
    pub fn use_default_destination(&self, transfer_id: &str) -> Result<(), TransferError> {
        match &*self.slot.lock() {
            Slot::Active(transfer) if transfer.id() == transfer_id => {
                transfer.use_default_destination();
                Ok(())
            }
            _ => Err(TransferError::UnknownFile),
        }
    }

    /// The application is going away: a transfer that waits for its destination sends its files to the download
    /// folder now. True if there was one.
    pub fn release_held(&self) -> bool {
        match &*self.slot.lock() {
            Slot::Active(transfer) if transfer.is_awaiting_destination() => {
                transfer.use_default_destination();
                true
            }
            _ => false,
        }
    }

    /// Ends an accepted transfer that has shown no activity for too long. Called periodically. One whose content has all
    /// arrived is not idle: it waits for its destination, which has a time of its own ([`DESTINATION_WAIT`]), or its
    /// files are being moved there.
    pub async fn expire_idle(&self) {
        let transfer = match &*self.slot.lock() {
            Slot::Active(transfer) => Arc::clone(transfer),
            _ => return,
        };
        if transfer.idle_for() > self.timeouts.session_idle && !transfer.has_arrived_whole() {
            transfer.fail("the transfer timed out").await;
        }
    }

    /// True while a transfer is being offered or received.
    pub fn is_busy(&self) -> bool {
        !matches!(&*self.slot.lock(), Slot::Idle)
    }

    /// Waits until no transfer is being offered or received, or `limit` has passed.
    pub async fn wait_until_idle(&self, limit: Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            // Registered before looking, so that a slot freed in between is not missed.
            let freed = self.slot.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if !self.is_busy() || tokio::time::timeout_at(deadline, freed).await.is_err() {
                return;
            }
        }
    }

    /// Cancels the accepted transfer with this id, for the user who changed their mind. False if there is
    /// no such transfer, or it is already ending. An offer still waiting for an answer is not a transfer
    /// yet: it is answered instead.
    pub async fn cancel(&self, transfer_id: &str) -> bool {
        let transfer = match &*self.slot.lock() {
            Slot::Active(transfer) if transfer.id() == transfer_id => Arc::clone(transfer),
            _ => return false,
        };
        transfer.cancel().await
    }
}

/// An offer the user has seen and that has not become a transfer. However it ends (refused, out of room, or
/// dropped half way because the sender went away while the user was deciding) the slot is freed first, then the
/// `Done` the user interface waits for is sent.
struct Asked {
    /// Taken when the offer became a transfer: the transfer reports its own end.
    claim: Option<Claim>,
    transfer_id: String,
    events: mpsc::Sender<TransferEvent>,
}

impl Asked {
    /// Ends the offer with `outcome`.
    fn end(mut self, outcome: Outcome) {
        self.finish(outcome);
    }

    /// The user accepted and the transfer exists: it takes the slot over.
    fn activate(mut self, transfer: Arc<Transfer>) {
        if let Some(claim) = self.claim.take() {
            claim.activate(transfer);
        }
    }

    fn finish(&mut self, outcome: Outcome) {
        if let Some(claim) = self.claim.take() {
            drop(claim);
            send_final(&self.events, TransferEvent::Done { transfer_id: self.transfer_id.clone(), outcome });
        }
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        self.finish(Outcome::Failed("the sender went away before the offer was answered".to_string()));
    }
}

/// Holds the "an offer is waiting" state and gives it back unless it was turned into a transfer.
struct Claim {
    slot: Arc<SlotCell>,
    armed: bool,
}

impl Claim {
    /// Moves the slot from idle to offering, or says it is busy.
    fn acquire(slot: &Arc<SlotCell>) -> Result<Self, TransferError> {
        let mut state = slot.lock();
        if !matches!(*state, Slot::Idle) {
            return Err(TransferError::Busy);
        }
        *state = Slot::Offering;
        drop(state);
        Ok(Self { slot: Arc::clone(slot), armed: true })
    }

    fn activate(mut self, transfer: Arc<Transfer>) {
        *self.slot.lock() = Slot::Active(transfer);
        self.armed = false;
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if self.armed {
            let mut slot = self.slot.lock();
            if matches!(*slot, Slot::Offering) {
                self.slot.free(&mut slot);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    /// All files arrived; they are being moved into place. Cannot be cancelled any more.
    Committing,
    Closed,
}

enum FileState {
    Waiting,
    Receiving,
    Received(StagedFile),
}

struct FileSlot {
    spec: FileSpec,
    state: FileState,
}

struct TextSlot {
    spec: TextSpec,
    received: bool,
}

/// The files of a streamed offer, taken as they arrive (see [`Coordinator::offer_stream`]).
struct Stream {
    /// The sender said the stream is over: no file comes any more.
    ended: bool,
    /// The number of the next file, for its id.
    next: u32,
    /// The bytes of the files received whole so far.
    bytes: u64,
    limits: Limits,
    /// The download folder's volume and how to tell its free space: a file's size must fit what is left there, since the
    /// sender may not have said how large the offer is.
    download_dir: PathBuf,
    free_space: FreeSpace,
}

struct Inner {
    state: State,
    files: HashMap<String, FileSlot>,
    texts: HashMap<String, TextSlot>,
    /// Some for a streamed offer.
    stream: Option<Stream>,
    /// The files wait, when everything has arrived, for the user to say where they go.
    hold: bool,
    /// Where the user said the files go; none means the download folder.
    destination: Option<PathBuf>,
    staging: Option<Staging>,
}

impl Inner {
    /// Every announced file is in, every announced text has arrived, and a stream has ended.
    fn everything_arrived(&self) -> bool {
        self.files.values().all(|slot| matches!(slot.state, FileState::Received(_)))
            && self.texts.values().all(|slot| slot.received)
            && self.stream.as_ref().is_none_or(|stream| stream.ended)
    }
}

/// One accepted transfer.
pub struct Transfer {
    id: String,
    total_bytes: u64,
    done_bytes: AtomicU64,
    /// Mirrors `inner.state == Open`, readable without the lock while data is streaming.
    open: AtomicBool,
    inner: Mutex<Inner>,
    /// Wakes the task that waits for a destination: one was chosen, the wait was given up, or the transfer ended.
    destination_signal: Notify,
    last_activity: Mutex<Instant>,
    last_progress: Mutex<Instant>,
    chunk_timeout: Duration,
    events: mpsc::Sender<TransferEvent>,
    slot: Arc<SlotCell>,
}

impl Transfer {
    fn new(
        id: String,
        total_bytes: u64,
        inner: Inner,
        chunk_timeout: Duration,
        events: mpsc::Sender<TransferEvent>,
        slot: Arc<SlotCell>,
    ) -> Self {
        let now = Instant::now();
        Self {
            id,
            total_bytes,
            done_bytes: AtomicU64::new(0),
            open: AtomicBool::new(true),
            inner: Mutex::new(inner),
            destination_signal: Notify::new(),
            last_activity: Mutex::new(now),
            // Back-dated, so the first chunk reports progress straight away.
            last_progress: Mutex::new(now.checked_sub(PROGRESS_INTERVAL).unwrap_or(now)),
            chunk_timeout,
            events,
            slot,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// False once the transfer completed, failed or was cancelled.
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    /// How long an adapter should wait for the next piece of data before giving up on a file.
    pub fn chunk_timeout(&self) -> Duration {
        self.chunk_timeout
    }

    /// Starts receiving one file. Fails if the transfer is closed, the file is unknown, or it was
    /// already started: each file is received once.
    pub async fn file_sink(self: &Arc<Self>, file_id: &str) -> Result<FileSink, TransferError> {
        let (spec, folder) = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.state != State::Open {
                return Err(TransferError::Conflict);
            }
            let folder = inner.staging.as_ref().ok_or(TransferError::Conflict)?.folder().to_path_buf();
            let slot = inner.files.get_mut(file_id).ok_or(TransferError::UnknownFile)?;
            if !matches!(slot.state, FileState::Waiting) {
                return Err(TransferError::Conflict);
            }
            // Taken now, so that the file cannot be started twice while it is being created.
            slot.state = FileState::Receiving;
            (slot.spec.clone(), folder)
        };
        match self.open_sink(spec, folder, true).await {
            Ok(sink) => Ok(sink),
            Err(error) => {
                if let Some(slot) = self.inner.lock().unwrap_or_else(PoisonError::into_inner).files.get_mut(file_id) {
                    slot.state = FileState::Waiting;
                }
                Err(error)
            }
        }
    }

    /// Starts receiving the next file of a streamed offer: its name and the folder it sits in are the sender's words,
    /// cleaned here and made safe by `inbox` as for any file. Its size is not known: it may be as large as the limits
    /// still allow (one file's maximum, and what is left of the total), and is checked as it arrives. One file at a time.
    pub async fn stream_file(self: &Arc<Self>, name: &str, folder: Option<&str>) -> Result<FileSink, TransferError> {
        let mut name = peer_text::clean(name, MAX_FILE_NAME_CHARS);
        if name.is_empty() {
            name = UNNAMED_FILE.to_string();
        }
        let folder_name = folder.map(|f| peer_text::clean(f, MAX_FOLDER_CHARS)).filter(|f| !f.is_empty());
        // The room left on the download folder's volume, beyond the margin kept free; asked without the lock.
        let volume = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.stream.as_ref().map(|s| (s.download_dir.clone(), s.free_space))
        };
        let room =
            volume.and_then(|(dir, free_space)| free_space(&dir)).map(|free| free.saturating_sub(FREE_SPACE_MARGIN));
        // Decided under the lock; a failure is acted on after it is released.
        let taken: Result<(String, FileSpec, PathBuf), TransferError> = (|| {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.state != State::Open {
                return Err(TransferError::Conflict);
            }
            let staging_folder = inner.staging.as_ref().ok_or(TransferError::Conflict)?.folder().to_path_buf();
            let receiving = inner.files.values().any(|slot| matches!(slot.state, FileState::Receiving));
            let count = inner.files.len();
            let Some(stream) = inner.stream.as_mut() else { return Err(TransferError::Conflict) };
            if stream.ended || receiving {
                return Err(TransferError::Conflict);
            }
            if count >= stream.limits.max_files {
                return Err(TransferError::TooLarge(format!("more than {} files", stream.limits.max_files)));
            }
            if room == Some(0) {
                return Err(TransferError::NotEnoughSpace);
            }
            let left = stream.limits.max_total_bytes.saturating_sub(stream.bytes);
            let size = stream.limits.max_file_bytes.min(left).min(room.unwrap_or(u64::MAX));
            let id = format!("stream-{}", stream.next);
            stream.next += 1;
            let spec = FileSpec { id: id.clone(), name, size, mime: String::new(), sha256: None, folder: folder_name };
            inner.files.insert(id.clone(), FileSlot { spec: spec.clone(), state: FileState::Receiving });
            Ok((id, spec, staging_folder))
        })();
        let (id, spec, staging_folder) = match taken {
            Ok(taken) => taken,
            // Past a limit the whole transfer fails, as for an offer above it; a conflict is the caller's mistake.
            Err(error @ (TransferError::TooLarge(_) | TransferError::NotEnoughSpace)) => {
                self.fail(error.to_string()).await;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        match self.open_sink(spec, staging_folder, false).await {
            Ok(sink) => Ok(sink),
            Err(error) => {
                self.inner.lock().unwrap_or_else(PoisonError::into_inner).files.remove(&id);
                self.fail(error.to_string()).await;
                Err(error)
            }
        }
    }

    /// The sender says a streamed offer has sent everything. The transfer completes when every file and text is in; a
    /// file still being received at this point never ends, and fails the transfer.
    pub async fn end_stream(self: &Arc<Self>) -> Result<(), TransferError> {
        let finished = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.state != State::Open {
                return Err(TransferError::Conflict);
            }
            let unfinished = inner.files.values().any(|slot| matches!(slot.state, FileState::Receiving));
            let Some(stream) = inner.stream.as_mut() else { return Err(TransferError::Conflict) };
            if unfinished {
                Err(TransferError::Invalid("the stream ended in the middle of a file".into()))
            } else {
                stream.ended = true;
                Ok(inner.everything_arrived())
            }
        };
        match finished {
            Ok(true) => {
                self.touch();
                self.complete().await;
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(error) => {
                self.fail(error.to_string()).await;
                Err(error)
            }
        }
    }

    /// Creates the staged file for `spec` and the sink that writes it. `exact`: the file must have exactly the size
    /// announced; otherwise the size is only a bound (a streamed file).
    async fn open_sink(
        self: &Arc<Self>,
        spec: FileSpec,
        folder: PathBuf,
        exact: bool,
    ) -> Result<FileSink, TransferError> {
        // Creating the file touches the disk: on a thread for it, and without the lock.
        let name = spec.name.clone();
        let subfolder = spec.folder.clone();
        let created = tokio::task::spawn_blocking(move || -> std::io::Result<(StagedFile, File)> {
            let mut staged = inbox::stage_file(&folder, &name)?;
            if let Some(subfolder) = &subfolder {
                staged.place_in(subfolder);
            }
            // Writes go through a duplicate handle of the staged file; both refer to the same file.
            let writer = staged.file.try_clone()?;
            Ok((staged, writer))
        })
        .await;
        let (staged, writer) = created.map_err(io_error).and_then(|created| created.map_err(io_error))?;
        self.touch();

        Ok(FileSink::new(Arc::clone(self), spec, staged, writer, exact))
    }

    /// Tells the application which medium carries the data now, and over the local network on which kind of adapter.
    /// Only while the transfer is open: once it has ended there is nothing to tell.
    pub async fn report_medium(&self, medium: Medium, link: Option<Link>) {
        if self.is_open() {
            let _ = self.events.send(TransferEvent::Medium { transfer_id: self.id.clone(), medium, link }).await;
        }
    }

    /// The sender gave up. False if the transfer had already ended or is being completed.
    pub async fn cancel(&self) -> bool {
        self.close(Outcome::Cancelled).await
    }

    /// Ends the transfer as failed. False if it had already ended or is being completed.
    pub async fn fail(&self, reason: impl Into<String>) -> bool {
        self.close(Outcome::Failed(reason.into())).await
    }

    fn idle_for(&self) -> Duration {
        self.last_activity.lock().unwrap_or_else(PoisonError::into_inner).elapsed()
    }

    fn touch(&self) {
        *self.last_activity.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// Open to Closed, once, then frees the slot and reports the outcome.
    async fn close(&self, outcome: Outcome) -> bool {
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.state != State::Open {
                return false;
            }
            inner.state = State::Closed;
            self.open.store(false, Ordering::Release);
        }
        // A task that waits for a destination has nothing left to wait for.
        self.destination_signal.notify_one();
        self.release();
        self.emit_done(outcome).await;
        true
    }

    /// Records a fully received file of `bytes` bytes. True when it was the last one.
    fn file_received(&self, file_id: &str, staged: StagedFile, bytes: u64) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = inner.files.get_mut(file_id) {
            slot.state = FileState::Received(staged);
        }
        if let Some(stream) = inner.stream.as_mut() {
            stream.bytes = stream.bytes.saturating_add(bytes);
        }
        self.touch();
        inner.everything_arrived()
    }

    /// Takes the content of a text. The size and the encoding are checked: a mismatch fails the whole
    /// transfer, like a file that does not match what was announced. Completes the transfer if it was the last
    /// thing missing.
    pub async fn text_received(self: &Arc<Self>, text_id: &str, bytes: Vec<u8>) -> Result<(), TransferError> {
        let checked = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.state != State::Open {
                return Err(TransferError::Conflict);
            }
            let checked = match inner.texts.get_mut(text_id) {
                None => Err(TransferError::UnknownFile),
                Some(slot) if slot.received => Err(TransferError::Conflict),
                Some(slot) if slot.spec.size != bytes.len() as u64 => {
                    Err(TransferError::Invalid("a text of another size than announced".into()))
                }
                Some(slot) => String::from_utf8(bytes)
                    .map(|text| {
                        slot.received = true;
                        ReceivedText { spec: slot.spec.clone(), text }
                    })
                    .map_err(|_| TransferError::Invalid("a text that is not valid UTF-8".into())),
            };
            checked.map(|received| (received, inner.everything_arrived()))
        };
        // The lock is not held while the transfer is failed or the event is sent.
        let (received, finished) = match checked {
            Ok(arrived) => arrived,
            Err(error) => {
                self.fail(error.to_string()).await;
                return Err(error);
            }
        };
        self.touch();
        let _ = self.events.send(TransferEvent::Text { transfer_id: self.id.clone(), text: received }).await;
        if finished {
            self.complete().await;
        }
        Ok(())
    }

    /// Everything has arrived: the files are moved in a task of their own, once the user has said where when the
    /// transfer waits for that. The conversation with the phone never waits for the move: it ends now. The move syncs
    /// each file to the disk first, which for a file of gigabytes takes longer than a sender waits for a silent
    /// receiver (35 s): waited for here, the sender would see the transfer fail although every byte arrived.
    async fn complete(self: &Arc<Self>) {
        let wait = self.must_wait_for_destination();
        if wait {
            let _ = self.events.send(TransferEvent::AwaitingDestination { transfer_id: self.id.clone() }).await;
        }
        let transfer = Arc::clone(self);
        tokio::spawn(async move {
            if wait {
                transfer.wait_for_destination().await;
            }
            transfer.commit_and_report().await;
        });
    }

    fn must_wait_for_destination(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.state == State::Open && inner.hold && inner.destination.is_none() && !inner.files.is_empty()
    }

    /// Waits until a destination is chosen, the user gives the choice up, the transfer is cancelled, or
    /// [`DESTINATION_WAIT`] has passed; in the last case the files go to the download folder.
    async fn wait_for_destination(&self) {
        let deadline = tokio::time::Instant::now() + DESTINATION_WAIT;
        loop {
            {
                let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if inner.state != State::Open || !inner.hold || inner.destination.is_some() {
                    return;
                }
            }
            if tokio::time::timeout_at(deadline, self.destination_signal.notified()).await.is_err() {
                return;
            }
        }
    }

    /// Says where the received files go. The folder must exist. Only while the transfer is open; before the
    /// last file has arrived is fine, the choice is kept.
    pub fn set_destination(&self, folder: PathBuf) -> Result<(), TransferError> {
        if !std::fs::metadata(&folder).map(|meta| meta.is_dir()).unwrap_or(false) {
            return Err(TransferError::Invalid("the destination is not a folder that exists".into()));
        }
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.state != State::Open {
                return Err(TransferError::Conflict);
            }
            inner.destination = Some(folder);
        }
        self.destination_signal.notify_one();
        Ok(())
    }

    /// The user gives the choice up, or the application goes away: the files go to the download folder at once.
    pub fn use_default_destination(&self) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).hold = false;
        self.destination_signal.notify_one();
    }

    /// Whether the transfer has arrived whole and waits for the user to say where it goes.
    pub fn is_awaiting_destination(&self) -> bool {
        self.must_wait_for_destination() && self.has_arrived_whole()
    }

    fn has_arrived_whole(&self) -> bool {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).everything_arrived()
    }

    /// Moves every received file into place, then ends the transfer. The move may copy, so it does not run on the
    /// thread that serves the network. However the move ends, even in a panic, the transfer is closed, its slot
    /// freed and its end reported.
    async fn commit_and_report(self: &Arc<Self>) {
        let transfer = Arc::clone(self);
        let outcome = match tokio::task::spawn_blocking(move || transfer.commit_all()).await {
            // Cancelled or failed first: that end was reported already.
            Ok(None) => return,
            Ok(Some(Commit { result, notices })) => {
                for message in notices {
                    let _ = self.events.send(TransferEvent::Notice { transfer_id: self.id.clone(), message }).await;
                }
                match result {
                    Ok(saved) => Outcome::Completed { saved },
                    Err(reason) => Outcome::Failed(reason),
                }
            }
            Err(error) => Outcome::Failed(format!("storing the received files failed: {error}")),
        };
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).state = State::Closed;
        self.open.store(false, Ordering::Release);
        self.release();
        self.emit_done(outcome).await;
    }

    /// Moves all received files into the download folder. `None` if the transfer is no longer
    /// open (it was cancelled or failed first); then nothing is moved.
    ///
    /// All or nothing: if one file cannot be stored, the ones already moved are removed again, so that a failed
    /// transfer leaves nothing behind. A file that cannot be removed is
    /// named in the reason.
    ///
    /// The lock is held only to take the staged files and to give the staging folder back: the move itself (a copy
    /// to another volume can take minutes) runs without it, so Cancel and the periodic housekeeping, which find the
    /// transfer Committing, return at once instead of waiting for the disk.
    fn commit_all(&self) -> Option<Commit> {
        let pending = self.take_for_commit()?;
        let (commit, staging) = pending.place();
        if let Some(staging) = staging {
            // Whatever is left in the staging folder is removed when the transfer is dropped.
            self.inner.lock().unwrap_or_else(PoisonError::into_inner).staging = Some(staging);
        }
        Some(commit)
    }

    /// Open to Committing, taking out the staged files and the staging folder; `None` if the transfer is no longer
    /// open.
    fn take_for_commit(&self) -> Option<PendingCommit> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.state != State::Open {
            return None;
        }
        inner.state = State::Committing;
        self.open.store(false, Ordering::Release);
        let destination = inner.destination.clone();
        let staging = inner.staging.take();
        // A stable order, so the saved paths are reported predictably.
        let mut ids: Vec<String> = inner.files.keys().cloned().collect();
        ids.sort();
        let files = ids
            .iter()
            .filter_map(|id| {
                let slot = inner.files.get_mut(id)?;
                Some(match std::mem::replace(&mut slot.state, FileState::Waiting) {
                    FileState::Received(staged) => Some(staged),
                    _ => None,
                })
            })
            .collect();
        Some(PendingCommit { destination, staging, files })
    }

    fn release(&self) {
        let mut slot = self.slot.lock();
        if matches!(&*slot, Slot::Active(active) if active.id == self.id) {
            self.slot.free(&mut slot);
        }
    }

    async fn emit_done(&self, outcome: Outcome) {
        let _ = self.events.send(TransferEvent::Done { transfer_id: self.id.clone(), outcome }).await;
    }

    fn note_progress(&self, bytes: u64, current_file: &str) {
        self.touch();
        let done = self.done_bytes.fetch_add(bytes, Ordering::AcqRel) + bytes;
        let mut last = self.last_progress.lock().unwrap_or_else(PoisonError::into_inner);
        if last.elapsed() < PROGRESS_INTERVAL {
            return;
        }
        *last = Instant::now();
        // Progress is allowed to be lost when nobody keeps up; the final result is not.
        let _ = self.events.try_send(TransferEvent::Progress {
            transfer_id: self.id.clone(),
            bytes_done: done,
            bytes_total: self.total_bytes,
            current_file: current_file.to_string(),
        });
    }
}

impl fmt::Debug for Transfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transfer")
            .field("id", &self.id)
            .field("total_bytes", &self.total_bytes)
            .field("open", &self.is_open())
            .finish()
    }
}

impl Drop for Transfer {
    /// The staging folder lives as long as any sink may still be writing into it, so it is removed
    /// here, when the last reference goes away. Files are closed first because Windows refuses to
    /// delete an open file.
    fn drop(&mut self) {
        let inner = self.inner.get_mut().unwrap_or_else(PoisonError::into_inner);
        inner.files.clear();
        if let Some(staging) = inner.staging.take() {
            let _ = staging.discard();
        }
    }
}

/// What [`Transfer::commit_all`] did: the final paths or why it failed, and what is worth telling either way.
struct Commit {
    result: Result<Vec<SavedFile>, String>,
    notices: Vec<String>,
}

/// The staged files taken out of a transfer to be moved into place, with no lock held. `None` stands for a file that
/// never arrived.
struct PendingCommit {
    destination: Option<PathBuf>,
    staging: Option<Staging>,
    files: Vec<Option<StagedFile>>,
}

impl PendingCommit {
    /// Moves the files. On a failure the staging folder is handed back so the transfer removes it, with whatever is
    /// left in it, when it is dropped; the staged files not moved are closed first, since Windows refuses to delete an
    /// open file.
    fn place(self) -> (Commit, Option<Staging>) {
        let PendingCommit { destination, staging, files } = self;
        let mut commit = Commit { result: Ok(Vec::new()), notices: Vec::new() };
        let Some(staging) = staging else {
            commit.result = Err("no staging folder".to_string());
            return (commit, None);
        };
        let mut saved: Vec<SavedFile> = Vec::with_capacity(files.len());
        // What was put in place so far, taken back on a failure, and also if this panics half way.
        let mut undo = Undo { armed: true, stored: Vec::new(), created: Vec::new() };
        let mut files = files.into_iter();
        for file in files.by_ref() {
            // Everything the move makes is in the guard before the file is there.
            let mut record = |made: inbox::Made| match made {
                inbox::Made::Folder(folder) => undo.created.push(folder),
                inbox::Made::File(path) => undo.stored.push(path),
                inbox::Made::Removed(path) => {
                    undo.stored.retain(|stored| *stored != path);
                    undo.created.retain(|created| *created != path);
                }
            };
            let placed = match file {
                Some(staged) => {
                    let folder = destination.clone().unwrap_or_else(|| staging.download_dir().to_path_buf());
                    staging.commit_recorded(staged, &folder, &mut record)
                }
                .map_err(|e| format!("cannot store a received file: {e}")),
                None => Err("a file is missing".to_string()),
            };
            match placed {
                Ok(placed) => {
                    if let Some(error) = placed.unmarked {
                        commit.notices.push(format!(
                            "{} could not be marked as downloaded from another device ({error}): Windows will not warn \
                             before it is opened",
                            placed.path.display()
                        ));
                    }
                    if let Some(error) = placed.undated {
                        commit.notices.push(format!(
                            "{} keeps the time it was received: the sender's date could not be set ({error})",
                            placed.path.display()
                        ));
                    }
                    saved.push(SavedFile { path: placed.path, modified: placed.modified });
                }
                Err(mut reason) => {
                    let kept = undo.take_back();
                    if !kept.is_empty() {
                        reason
                            .push_str(&format!("; files already stored could not be removed: {}", first_named(&kept)));
                    }
                    drop(files);
                    commit.result = Err(reason);
                    return (commit, Some(staging));
                }
            }
        }
        undo.armed = false;
        // The folder is empty now; a failure to remove it is not worth failing the transfer.
        let _ = staging.finish();
        commit.result = Ok(saved);
        (commit, None)
    }
}

/// The first of `paths`, and how many more there are: a transfer can hold thousands.
fn first_named(paths: &[String]) -> String {
    let named = paths[..paths.len().min(MAX_NAMED_FILES)].join(", ");
    match paths.len().saturating_sub(MAX_NAMED_FILES) {
        0 => named,
        more => format!("{named} and {more} more"),
    }
}

/// The files and folders a commit has put in place so far. While armed, dropping it takes them back: a commit that
/// panics half way leaves no part of the transfer in the destination (what is still staged is swept with the staging
/// folder's leftovers).
struct Undo {
    armed: bool,
    stored: Vec<PathBuf>,
    /// The folders made for the files, outermost first; taken away only while they are empty.
    created: Vec<PathBuf>,
}

impl Undo {
    /// Removes what was put in place, and disarms. Returns the files that could not be removed.
    fn take_back(&mut self) -> Vec<String> {
        self.armed = false;
        // A file the failed move already took back is gone: only one still there is reported.
        let kept = std::mem::take(&mut self.stored)
            .into_iter()
            .filter(|path| std::fs::remove_file(path).is_err_and(|error| error.kind() != std::io::ErrorKind::NotFound))
            .map(|path| path.display().to_string())
            .collect();
        // Innermost first; a folder that holds anything else stays.
        for folder in std::mem::take(&mut self.created).iter().rev() {
            let _ = std::fs::remove_dir(folder);
        }
        kept
    }
}

impl Drop for Undo {
    fn drop(&mut self) {
        if self.armed {
            self.take_back();
        }
    }
}

#[cfg(test)]
mod tests;
