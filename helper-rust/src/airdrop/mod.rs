// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! AirDrop beside Quick Share: the transport
//! `airdrop-awdl`, over the AWDL link the radio service runs on a USB stick.
//!
//! - [`radio`]: the link to the radio service: AWDL asked for while wanted, awdl0's address and the AWDL peers;
//! - [`host`]: receiving on awdl0 with frankini-airdrop's receiver, through the same coordinator and `inbox` rules as
//!   Quick Share;
//! - [`sending`]: the receivers frankini-airdrop finds among the AWDL peers and its sends to them, as the UI sees them.
//!
//! The AirDrop protocol work itself (the receiver, the sender, the BLE wake advertisement) is the MPL-2.0 crate
//! `crates/frankini-airdrop`, built here without its radio side.
//!
//! [`AirDrop`] ties them to the session: receiving follows the computer's visibility, discovery follows the device
//! list, sends are tasks of their own. Offers come as Quick Share's do, an [`Update::Offer`] with the transport
//! `airdrop-awdl` on the [`Updates`] channel; the receivers listed and the sends' steps come as [`Event`]s; answers,
//! cancels and destinations come back by transfer id.
//!
//! One coordinator serves the whole run: receiving that stops and starts again (the link went and came back, the
//! computer was hidden and shown, the identity renewed) keeps it, so an offer or a transfer that waits for its
//! destination can still be answered, and one transfer runs at a time. A new download folder or file-date choice is
//! given to it ([`Coordinator::set_inbox`]): the next offer accepted takes it, a transfer accepted before keeps its own.
//!
//! The TLS identity follows Quick Share's rule: kept on disk only when the identity is fixed, otherwise made in memory
//! once per run; `identity.renew` replaces it ([`AirDrop::renew_identity`]).

pub mod event;
#[cfg(test)]
mod fuzz;
pub mod host;
pub mod knocking;
pub mod radio;
pub mod sending;

pub use crate::quickshare::receiver::{Update, Updates};
pub use event::{Event, Events, Peer, SendError, SendState};
pub use frankini_airdrop::receive::MediaFormats;
pub use frankini_airdrop::send::{Content, Ended, ANSWER_WAIT};

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddrV6;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use frankini_airdrop::receive::Identity;
use owly_airdrop::driver::sender::Sender as AirSender;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::caps::Transport;
use crate::inbox::{FileDates, Inbox};
use crate::quickshare::receiver::{forward, Pending};
use crate::transfer::{random_hex, Coordinator, Decision, Limits, Offer, Timeouts, TransferError};
use frankini_airdrop::ble;
use frankini_airdrop::receive;
use frankini_airdrop::send::{self, Listed};
use host::CoreHost;
use knocking::Knocking;
use radio::{Link, RadioLink};

/// Sends that may run at once over AirDrop.
pub const MAX_SENDS: usize = 4;
/// How often discovery looks again at the AWDL peers while the device list is open ([`knocking`] says whom it asks).
const KNOCK_EVERY: Duration = Duration::from_secs(2);
/// The most receivers listed at once.
const MAX_LISTED: usize = 32;
/// The pause before receiving that failed to start is tried again, doubled after each failure up to the longest.
const RETRY_FIRST: Duration = Duration::from_secs(2);
const RETRY_LONGEST: Duration = Duration::from_secs(60);
/// What ending AirDrop may take, step by step: its own tasks ending, the announcement's goodbye, the sends cancelled.
/// Letting AWDL go waits for nothing (`RadioLink::release`).
const TASKS_END_WITHIN: Duration = Duration::from_secs(1);
const GOODBYE_WITHIN: Duration = Duration::from_secs(2);
const SENDS_END_WITHIN: Duration = Duration::from_secs(2);
/// The longest [`AirDrop::withdraw`] takes: the receiver's end and the announcement's goodbye.
pub const WITHDRAW_WITHIN: Duration = Duration::from_secs(TASKS_END_WITHIN.as_secs() + GOODBYE_WITHIN.as_secs());

/// The longest [`AirDrop::shutdown`] takes: the sum of its steps (the tasks' time counts twice: AirDrop's own, and
/// the receiver's listening task).
pub const SHUTDOWN_WITHIN: Duration =
    Duration::from_secs(2 * TASKS_END_WITHIN.as_secs() + GOODBYE_WITHIN.as_secs() + SENDS_END_WITHIN.as_secs());

/// What receiving needs: the name to show, where files go and where the identity is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveWant {
    pub name: String,
    pub download_dir: PathBuf,
    pub file_dates: FileDates,
    /// Photos and videos in their original formats or in compatible ones.
    pub media: MediaFormats,
    /// Where the TLS identity is kept between runs, when the identity is fixed; none keeps it in memory for this run.
    pub identity_dir: Option<PathBuf>,
}

fn airdrop_transport(_offer: &Offer) -> Transport {
    Transport::AirDropAwdl
}

/// A receiver announced on awdl0; dropping it withdraws the announcement, later, on the runtime.
pub trait Announced: Send + Sync {
    /// Withdraws the announcement and returns once the goodbye was sent.
    fn withdraw(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

impl Announced for owly_airdrop::driver::mdns::Registration {
    fn withdraw(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin((*self).withdraw())
    }
}

type Announce =
    Arc<dyn Fn(Link, u16, [u8; 6]) -> Pin<Box<dyn Future<Output = Option<Box<dyn Announced>>> + Send>> + Send + Sync>;
type Advertise = Arc<dyn Fn() -> io::Result<Box<dyn Send>> + Send + Sync>;

/// What AirDrop does on the air and the network beyond its sockets: the port it receives on, the mDNS announcement
/// and the Bluetooth wake advertisement. The real ones in the app; tests keep everything on the loopback interface.
#[derive(Clone)]
struct Air {
    port: u16,
    announce: Announce,
    advertise: Advertise,
}

impl Air {
    fn real() -> Air {
        Air {
            port: send::PORT,
            announce: Arc::new(|link, port, instance| {
                Box::pin(async move { announce(link, port, instance).await.map(|r| Box::new(r) as Box<dyn Announced>) })
            }),
            advertise: Arc::new(|| ble::advertise().map(|a| Box::new(a) as Box<dyn Send>)),
        }
    }
}

/// Receiving on awdl0 now.
struct Receiving {
    want: ReceiveWant,
    link: Link,
    /// The identity renewals there had been when it started.
    renewals: u64,
    receiver: receive::Receiving,
    announcement: Option<Box<dyn Announced>>,
}

/// The run's coordinator, its offers waiting for an answer, and the task that tells the UI about them.
struct Answers {
    coordinator: Arc<Coordinator>,
    pending: Pending,
    _forwarder: JoinHandle<()>,
}

#[derive(Default)]
struct Shared {
    receive: Option<ReceiveWant>,
    discover: bool,
    /// While true the device list wakes nobody: see [`AirDrop::rest`].
    resting: bool,
    receiving: Option<Receiving>,
    /// The run's coordinator, made when receiving first starts.
    answers: Option<Answers>,
    listed: HashMap<String, Listed>,
    sends: HashMap<String, watch::Sender<bool>>,
    /// The random id the receiver is announced under, made once for the run: receiving again (after the computer was
    /// hidden, or the link came back) announces the same instance, which an iPhone shows once, never twice.
    instance: Option<[u8; 6]>,
    /// The run's TLS identity, when none is kept on disk.
    identity: Option<Identity>,
    /// How many times the identity was renewed: receiving that started before the last renewal starts again.
    renewals: u64,
}

impl Shared {
    /// Whether AirDrop is wanted: receiving, the device list open, or a send running.
    fn wanted(&self) -> bool {
        self.receive.is_some() || self.discover || !self.sends.is_empty()
    }

    fn coordinator(&self) -> Option<Arc<Coordinator>> {
        self.answers.as_ref().map(|a| a.coordinator.clone())
    }
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Tells the radio link whether AirDrop is wanted now.
fn tell_radio(shared: &Mutex<Shared>, wants: &watch::Sender<bool>) {
    radio::want(wants, lock(shared).wanted());
}

pub struct AirDrop {
    handle: Handle,
    events: Events,
    radio: RadioLink,
    shared: Arc<Mutex<Shared>>,
    /// Changed whenever what AirDrop should do changed; each task follows it through its own receiver, so no change
    /// is lost to the other task.
    changed: watch::Sender<()>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The sends' tasks; the ones that ended are dropped at each new send.
    sending: Mutex<Vec<JoinHandle<()>>>,
    /// The log, for the sends' steps.
    updates: Updates,
}

impl AirDrop {
    /// Starts the link to the installed radio service and the tasks that follow it. Offers and the log go to `updates`
    /// ([`updates_channel`]), the receivers listed and the sends' steps to `events`.
    pub fn start(handle: &Handle, events: Events, updates: Updates) -> AirDrop {
        Self::start_with(handle, events, updates, radio::service())
    }

    /// The same, reaching the radio service through `connect`: [`radio::service_on`] for a service registered under
    /// another pipe name.
    pub fn start_with(handle: &Handle, events: Events, updates: Updates, connect: radio::Connect) -> AirDrop {
        let say = {
            let updates = updates.clone();
            Arc::new(move |line: String| say(&updates, line)) as radio::Say
        };
        let radio = RadioLink::start(handle, say, connect);
        Self::start_on(handle, events, updates, radio, Air::real())
    }

    fn start_on(handle: &Handle, events: Events, updates: Updates, radio: RadioLink, air: Air) -> AirDrop {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (changed, _) = watch::channel(());
        let tasks = vec![
            handle.spawn(follow_receiving(
                shared.clone(),
                radio.link.clone(),
                changed.subscribe(),
                updates.clone(),
                air.clone(),
            )),
            handle.spawn(follow_discovery(
                shared.clone(),
                radio.link.clone(),
                radio.peers.clone(),
                changed.subscribe(),
                events.clone(),
                updates.clone(),
                air.advertise,
            )),
        ];
        AirDrop {
            handle: handle.clone(),
            events,
            radio,
            shared,
            changed,
            tasks: Mutex::new(tasks),
            sending: Mutex::new(Vec::new()),
            updates,
        }
    }

    /// What AirDrop should do changed: the radio link and both tasks hear it.
    fn changed(&self) {
        self.radio.want(lock(&self.shared).wanted());
        self.changed.send_replace(());
    }

    /// Receive (Some) or not (None); a different want restarts receiving.
    pub fn receive(&self, want: Option<ReceiveWant>) {
        lock(&self.shared).receive = want;
        self.changed();
    }

    /// The device list is open (true) or not.
    pub fn discover(&self, on: bool) {
        lock(&self.shared).discover = on;
        self.changed();
    }

    /// While `on`, the device list sends no Bluetooth wake advertisement and asks no new receiver; what is listed stays.
    /// A phone that speaks both AirDrop and Quick Share leaves its Wi-Fi network while it speaks AWDL, and this
    /// advertisement may be what starts it: a Quick Share send to it would have nothing to run over. The sends and the
    /// receiving of AirDrop go on.
    pub fn rest(&self, on: bool) {
        lock(&self.shared).resting = on;
        self.changed();
    }

    /// Whether awdl0 is up now.
    pub fn link_up(&self) -> bool {
        self.radio.link.borrow().is_some()
    }

    /// True while a transfer is being offered or received.
    pub fn is_busy(&self) -> bool {
        lock(&self.shared).coordinator().is_some_and(|c| c.is_busy())
    }

    /// Gives AirDrop a new identity: a new TLS certificate and a new announced instance. The identity kept in
    /// `kept` is deleted first; receiving that runs starts again with the new one.
    pub fn renew_identity(&self, kept: Option<&Path>) -> io::Result<()> {
        if let Some(dir) = kept {
            receive::forget_identity(dir)?;
        }
        {
            let mut shared = lock(&self.shared);
            shared.identity = None;
            shared.instance = None;
            shared.renewals += 1;
        }
        self.changed();
        Ok(())
    }

    /// Sends `content` to a listed receiver as `name`, whose user has `answer_wait` to answer; returns the transfer id at
    /// once, the rest comes as [`Event`]s of that id.
    pub fn send(
        &self,
        name: String,
        peer_id: &str,
        content: Content,
        answer_wait: Duration,
    ) -> Result<String, SendError> {
        let (to, cancel, transfer_id) = {
            let mut shared = lock(&self.shared);
            let to = shared.listed.get(peer_id).cloned().ok_or(SendError::PeerGone)?;
            if shared.sends.len() >= MAX_SENDS {
                return Err(SendError::Busy);
            }
            let transfer_id = random_hex(16).map_err(|e| SendError::Internal(e.to_string()))?;
            let (cancel, cancelled) = watch::channel(false);
            shared.sends.insert(transfer_id.clone(), cancel);
            (to, cancelled, transfer_id)
        };
        self.radio.want(true);
        let peer = crate::peer_text::clean(&to.name, 64);
        let (files, links) = match &content {
            Content::Files(files) => (files.len(), 0),
            Content::Links(links) => (0, links.len()),
        };
        say(&self.updates, format!("AirDrop: sending {files} file(s) and {links} link(s) to {peer}"));
        let events = logged(self.events.clone(), self.updates.clone(), peer);
        let (shared, id) = (self.shared.clone(), transfer_id.clone());
        let wants = self.radio.wanter();
        let task = self.handle.spawn(async move {
            // The iPhone needs to hear us before it answers on AWDL: the advertisement runs during the send.
            let _advert = tokio::task::spawn_blocking(ble::advertise).await.ok().and_then(Result::ok);
            let sender = send::sender(name, random_hex(6).unwrap_or_default(), answer_wait);
            match sender {
                Ok(sender) => sending::run(&sender, to, content, id.clone(), events, cancel).await,
                Err(e) => events(sending::done(id.clone(), Ended::Failed(e.to_string()))),
            }
            lock(&shared).sends.remove(&id);
            tell_radio(&shared, &wants);
        });
        let mut sending = self.sending.lock().unwrap_or_else(PoisonError::into_inner);
        sending.retain(|task| !task.is_finished());
        sending.push(task);
        Ok(transfer_id)
    }

    /// Answers an offer. False if this transport has no such offer.
    pub fn respond(&self, transfer_id: &str, decision: Decision) -> bool {
        let pending = lock(&self.shared).answers.as_ref().map(|a| a.pending.clone());
        let entry = pending.and_then(|p| p.lock().unwrap_or_else(PoisonError::into_inner).remove(transfer_id));
        entry.is_some_and(|(respond, _)| respond.send(decision).is_ok())
    }

    fn coordinator(&self) -> Option<Arc<Coordinator>> {
        lock(&self.shared).coordinator()
    }

    /// Cancels an offer (rejected), a transfer being received, or a send. False if none has this id.
    pub async fn cancel(&self, transfer_id: &str) -> bool {
        if self.respond(transfer_id, Decision::Reject) {
            return true;
        }
        if let Some(cancel) = lock(&self.shared).sends.get(transfer_id) {
            return cancel.send(true).is_ok();
        }
        match self.coordinator() {
            Some(coordinator) => coordinator.cancel(transfer_id).await,
            None => false,
        }
    }

    pub fn set_destination(&self, transfer_id: &str, folder: PathBuf) -> Result<(), TransferError> {
        self.coordinator().ok_or(TransferError::UnknownFile)?.set_destination(transfer_id, folder)
    }

    pub fn use_default_destination(&self, transfer_id: &str) -> Result<(), TransferError> {
        self.coordinator().ok_or(TransferError::UnknownFile)?.use_default_destination(transfer_id)
    }

    /// Stops receiving and withdraws the announcement, with its goodbye, within [`WITHDRAW_WITHIN`]: no phone is
    /// offered this computer any more. Files received that wait for their destination stay, for
    /// [`AirDrop::finish_held`].
    pub async fn withdraw(&self) {
        // Taken with the want, so that the receiving task neither keeps nor starts it again.
        let receiving = {
            let mut shared = lock(&self.shared);
            shared.receive = None;
            shared.receiving.take()
        };
        self.changed();
        if let Some(Receiving { receiver, announcement, .. }) = receiving {
            let _ = tokio::time::timeout(TASKS_END_WITHIN, receiver.stop()).await;
            if let Some(announcement) = announcement {
                let _ = tokio::time::timeout(GOODBYE_WITHIN, announcement.withdraw()).await;
            }
        }
    }

    /// The application is going away: files that wait for a destination go to the download folder first.
    pub async fn finish_held(&self, limit: Duration) {
        if let Some(coordinator) = self.coordinator() {
            if coordinator.release_held() {
                coordinator.wait_until_idle(limit).await;
            }
        }
    }

    /// Ends AirDrop while the runtime still runs, each step within its own time ([`SHUTDOWN_WITHIN`] in all): the AWDL
    /// this run asked for is let go first (the link's connection closed, which the service stops it for), and nothing
    /// is asked for after it; then the tasks end, so nothing starts receiving again; then the announcement is
    /// withdrawn with its goodbye sent; then the sends are cancelled and their ends awaited.
    pub async fn shutdown(&self) {
        {
            let mut shared = lock(&self.shared);
            shared.receive = None;
            shared.discover = false;
        }
        self.radio.release();
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(PoisonError::into_inner));
        for task in &tasks {
            task.abort();
        }
        let _ = tokio::time::timeout(TASKS_END_WITHIN, join_all(tasks)).await;
        let receiving = lock(&self.shared).receiving.take();
        if let Some(Receiving { receiver, announcement, .. }) = receiving {
            let _ = tokio::time::timeout(TASKS_END_WITHIN, receiver.stop()).await;
            if let Some(announcement) = announcement {
                let _ = tokio::time::timeout(GOODBYE_WITHIN, announcement.withdraw()).await;
            }
        }
        for cancel in lock(&self.shared).sends.values() {
            let _ = cancel.send(true);
        }
        let sends = std::mem::take(&mut *self.sending.lock().unwrap_or_else(PoisonError::into_inner));
        let _ = tokio::time::timeout(SENDS_END_WITHIN, join_all(sends)).await;
    }
}

impl Drop for AirDrop {
    fn drop(&mut self) {
        for task in self.tasks.lock().unwrap_or_else(PoisonError::into_inner).iter() {
            task.abort();
        }
        let mut shared = lock(&self.shared);
        shared.receiving = None;
        for cancel in shared.sends.values() {
            let _ = cancel.send(true);
        }
    }
}

/// Stops receiving, if it runs, and returns once nothing listens any more, or after [`TASKS_END_WITHIN`]: a receiver
/// started next binds the same port, and one that finds it still held fails and is tried again later. The
/// announcement is withdrawn as it is dropped.
async fn stop_receiving(shared: &Mutex<Shared>) {
    let receiving = lock(shared).receiving.take();
    if let Some(Receiving { receiver, .. }) = receiving {
        let _ = tokio::time::timeout(TASKS_END_WITHIN, receiver.stop()).await;
    }
}

/// Waits for every task of `tasks` to end, whichever way.
async fn join_all(tasks: Vec<JoinHandle<()>>) {
    for task in tasks {
        let _ = task.await;
    }
}

/// A start of receiving: what was wanted, on which link, at which identity renewal.
type Attempt = (ReceiveWant, Link, u64);

/// Starts or stops receiving as the want, the link and the identity change. A start that failed is tried again after
/// a pause, longer each time, while the same want and link hold; any change tries at once.
async fn follow_receiving(
    shared: Arc<Mutex<Shared>>,
    mut link: watch::Receiver<Option<Link>>,
    mut changed: watch::Receiver<()>,
    updates: Updates,
    air: Air,
) {
    // The start that failed last, when to try it again, and the pause before that.
    let mut failed: Option<(Attempt, Instant, Duration)> = None;
    loop {
        changed.borrow_and_update();
        let current = *link.borrow_and_update();
        let (want, running, renewals) = {
            let shared = lock(&shared);
            let running = shared.receiving.as_ref().map(|r| (r.want.clone(), r.link, r.renewals));
            (shared.receive.clone(), running, shared.renewals)
        };
        let mut retry_at = None;
        match (want, current) {
            (Some(want), Some(link_now)) => {
                let attempt = (want.clone(), link_now, renewals);
                if running.as_ref() != Some(&attempt) {
                    stop_receiving(&shared).await;
                    let due = failed.as_ref().filter(|(tried, ..)| *tried == attempt).map(|(_, at, _)| *at);
                    match due.filter(|at| *at > Instant::now()) {
                        Some(at) => retry_at = Some(at),
                        None => match start_receiving(&shared, want, link_now, renewals, &updates, &air).await {
                            Some(receiving) => {
                                lock(&shared).receiving = Some(receiving);
                                failed = None;
                            }
                            None => {
                                let pause = match &failed {
                                    Some((tried, _, pause)) if *tried == attempt => (*pause * 2).min(RETRY_LONGEST),
                                    _ => RETRY_FIRST,
                                };
                                say(&updates, format!("AirDrop: receiving is tried again in {} s", pause.as_secs()));
                                let at = Instant::now() + pause;
                                failed = Some((attempt, at, pause));
                                retry_at = Some(at);
                            }
                        },
                    }
                }
            }
            _ => {
                if running.is_some() {
                    stop_receiving(&shared).await;
                }
                failed = None;
            }
        }
        tokio::select! {
            changed = link.changed() => if changed.is_err() { return },
            changed = changed.changed() => if changed.is_err() { return },
            () = tokio::time::sleep_until(retry_at.unwrap_or_else(Instant::now)), if retry_at.is_some() => {}
        }
    }
}

/// The run's coordinator, made the first time, given `want`'s inbox for the offers to come.
fn answers_for(shared: &Mutex<Shared>, want: &ReceiveWant, updates: &Updates) -> Arc<Coordinator> {
    let inbox = Inbox::new(want.download_dir.clone()).with_file_dates(want.file_dates);
    let mut shared = lock(shared);
    if let Some(answers) = &shared.answers {
        answers.coordinator.set_inbox(inbox);
        return answers.coordinator.clone();
    }
    let (coordinator, offers, events) = Coordinator::new(inbox, Limits::default(), Timeouts::default());
    let pending = Pending::default();
    let forwarder = tokio::spawn(forward(offers, events, pending.clone(), updates.clone(), airdrop_transport));
    shared.answers = Some(Answers { coordinator: coordinator.clone(), pending, _forwarder: forwarder });
    coordinator
}

/// The TLS identity to receive with: the one kept in `kept`, or the run's own, made once.
async fn identity(shared: &Mutex<Shared>, kept: Option<&Path>) -> io::Result<Identity> {
    if let Some(dir) = kept {
        let dir = dir.to_path_buf();
        return tokio::task::spawn_blocking(move || receive::kept_identity(&dir)).await.map_err(io::Error::other)?;
    }
    let mut shared = lock(shared);
    match &shared.identity {
        Some(identity) => Ok(identity.clone()),
        None => {
            receive::install_crypto();
            Ok(shared.identity.insert(Identity::generate()?).clone())
        }
    }
}

async fn start_receiving(
    shared: &Arc<Mutex<Shared>>,
    want: ReceiveWant,
    link: Link,
    renewals: u64,
    updates: &Updates,
    air: &Air,
) -> Option<Receiving> {
    let coordinator = answers_for(shared, &want, updates);
    let identity = match identity(shared, want.identity_dir.as_deref()).await {
        Ok(identity) => identity,
        Err(e) => {
            say(updates, format!("AirDrop: no TLS identity to receive with: {e}"));
            return None;
        }
    };
    let setup = receive::Setup {
        address: link.address,
        scope: link.index,
        port: air.port,
        name: want.name.clone(),
        identity,
        media: want.media,
    };
    let steps = {
        let updates = updates.clone();
        Arc::new(move |line: String| say(&updates, line)) as Arc<dyn Fn(String) + Send + Sync>
    };
    let host = Arc::new(CoreHost { coordinator, say: Some(steps) });
    let receiver = match receive::start(setup, host, host::limits(&Limits::default())).await {
        Ok(receiver) => receiver,
        Err(e) => {
            say(updates, format!("AirDrop: cannot receive on awdl0: {e}"));
            return None;
        }
    };
    let instance = {
        let mut shared = lock(shared);
        match shared.instance {
            Some(instance) => Some(instance),
            None => {
                let mut random = [0u8; 6];
                getrandom::fill(&mut random).ok().map(|()| *shared.instance.insert(random))
            }
        }
    };
    let announcement = match instance {
        Some(instance) => (air.announce)(link, receiver.local.port(), instance).await,
        None => None,
    };
    match &announcement {
        Some(_) => say(
            updates,
            format!("AirDrop: receiving on awdl0 (TCP port {}), announced over mDNS", receiver.local.port()),
        ),
        None => say(updates, "AirDrop: the receiver could not be announced on awdl0".into()),
    }
    Some(Receiving { want, link, renewals, receiver, announcement })
}

/// `_airdrop._tcp` on awdl0 only, in bursts (a fixed radio sees a phone's visit to its channel for a few slots). The
/// instance and host names come from `instance`, random: nothing in them says who or what this computer is. Dropping the
/// registration sends the goodbye.
async fn announce(link: Link, port: u16, instance: [u8; 6]) -> Option<owly_airdrop::driver::mdns::Registration> {
    use owly_airdrop::driver::mdns::Mdns;
    use owly_airdrop::proto::mdns::{self, Burst, Service, RECEIVER_FLAGS};
    let id = mdns::service_id(instance);
    let service = Service { instance: id.clone(), host: id, port, addr: link.address, flags: RECEIVER_FLAGS };
    let burst = Burst { count: 64, interval: Duration::from_micros(16_400), pause: Duration::from_secs(3) };
    Mdns::new(link.index).with_burst(Some(burst)).register(service).await.ok()
}

/// A line for the run's log (the session forwards it). Lines about AirDrop name no peer: no address, no name.
fn say(updates: &Updates, line: String) {
    let _ = updates.try_send(Update::Log(line));
}

/// A send's events, each step also said in the log as Quick Share's sends say theirs: asked, accepted, how it ended.
fn logged(events: Events, updates: Updates, peer: String) -> Events {
    Arc::new(move |event: Event| {
        let line = match &event {
            Event::State { state: SendState::Waiting, .. } => Some(format!("asked {peer}; waiting for the answer")),
            Event::State { state: SendState::Sending, .. } => Some(format!("{peer} accepted; the upload begins")),
            Event::Done { ended, .. } => Some(match ended {
                Ended::Delivered => format!("the send to {peer} is complete"),
                Ended::Declined => format!("{peer} did not take the send (declined or no answer in time)"),
                Ended::Cancelled => format!("the send to {peer} was cancelled here"),
                Ended::Failed(why) => format!("the send to {peer} failed: {why}"),
            }),
            _ => None,
        };
        if let Some(line) = line {
            say(&updates, format!("AirDrop: {line}"));
        }
        events(event)
    })
}

/// What discovery last told the log, so that each step is said once, when it changes.
#[derive(Default)]
struct Told {
    on: bool,
    link: Option<Option<u32>>,
    advert: Option<Result<(), String>>,
    sender: Option<String>,
    peers: Option<usize>,
    /// The last answer of each AWDL peer (by its session id, which is never logged).
    answers: HashMap<String, String>,
}

/// Lists the receivers among the AWDL peers while the device list is open: the peers are asked as [`knocking`] says,
/// each `/Discover` running beside the others for as long as it needs; a receiver whose peer left AWDL is lost. Each step goes to the log when it changes: on or off,
/// awdl0 up or not, the Bluetooth wake advertisement, how many AWDL peers there are, and what each answered.
async fn follow_discovery(
    shared: Arc<Mutex<Shared>>,
    mut link: watch::Receiver<Option<Link>>,
    mut peers: watch::Receiver<Vec<frankini_share_radio::protocol::AwdlPeer>>,
    mut changed: watch::Receiver<()>,
    events: Events,
    updates: Updates,
    advertise: Advertise,
) {
    let mut advert: Option<Box<dyn Send>> = None;
    let mut knocking = Knocking::default();
    // The `/Discover`s running, and their answers as they come, each with its `/Discover`'s number.
    let mut asking: knocking::Running<JoinHandle<()>> = knocking::Running::default();
    type Answer = ([u8; 6], u64, Result<Listed, send::NotListed>);
    let (answer_to, mut answers) = mpsc::channel::<Answer>(knocking::AT_ONCE);
    let mut answered: Vec<Answer> = Vec::new();
    // Made when first needed: a sender made earlier, before anything chose a TLS crypto provider, failed for good.
    let mut knocker: Option<Arc<AirSender>> = None;
    let mut told = Told::default();
    loop {
        changed.borrow_and_update();
        let (on, resting) = {
            let shared = lock(&shared);
            (shared.discover, shared.resting)
        };
        let current = *link.borrow_and_update();
        if on != told.on {
            told.on = on;
            say(
                &updates,
                if on {
                    "AirDrop: looking for receivers".into()
                } else {
                    "AirDrop: no longer looking for receivers".into()
                },
            );
            told.link = None;
            told.peers = None;
            told.answers.clear();
        }
        if on {
            let index = current.map(|l| l.index);
            if told.link != Some(index) {
                told.link = Some(index);
                say(
                    &updates,
                    match index {
                        Some(index) => format!("AirDrop: awdl0 is up (interface {index})"),
                        None => "AirDrop: waiting for awdl0 (the radio service runs AWDL on the stick)".into(),
                    },
                );
            }
            if knocker.is_none() {
                match send::sender("", random_hex(6).unwrap_or_default(), ANSWER_WAIT) {
                    Ok(sender) => knocker = Some(Arc::new(sender)),
                    Err(e) => {
                        let why = e.to_string();
                        if told.sender.as_ref() != Some(&why) {
                            say(&updates, format!("AirDrop: cannot ask receivers: {why}"));
                            told.sender = Some(why);
                        }
                    }
                }
            }
        }
        match (on, current, knocker.clone()) {
            (true, Some(link_now), Some(knocker)) => {
                if resting {
                    if advert.take().is_some() {
                        told.advert = None;
                        say(
                            &updates,
                            "AirDrop: the Bluetooth wake advertisement rests during a Quick Share send".into(),
                        );
                    }
                } else if advert.is_none() {
                    let advertise = advertise.clone();
                    let started = tokio::task::spawn_blocking(move || advertise())
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|r| r.map_err(|e| e.to_string()));
                    let result = started.as_ref().map(|_| ()).map_err(Clone::clone);
                    if told.advert.as_ref() != Some(&result) {
                        say(
                            &updates,
                            match &result {
                                Ok(()) => "AirDrop: the Bluetooth wake advertisement is on".into(),
                                Err(why) => format!("AirDrop: the Bluetooth wake advertisement did not start: {why}"),
                            },
                        );
                        told.advert = Some(result);
                    }
                    advert = started.ok();
                }
                let around: Vec<[u8; 6]> = peers.borrow().iter().filter_map(|p| send::parse_mac(&p.mac)).collect();
                if told.peers != Some(around.len()) {
                    told.peers = Some(around.len());
                    say(&updates, format!("AirDrop: {} AWDL peer(s) around", around.len()));
                }
                // Receivers whose AWDL peer is gone.
                let addresses: Vec<String> = around.iter().map(|mac| send::peer_id(&send::link_local(*mac))).collect();
                let gone: Vec<String> =
                    lock(&shared).listed.keys().filter(|id| !addresses.contains(id)).cloned().collect();
                for id in gone {
                    lock(&shared).listed.remove(&id);
                    events(Event::PeerLost { id });
                }
                // The /Discover of a peer that left AWDL is stopped.
                for (mac, task) in asking.stop_unless(|mac| around.contains(mac)) {
                    task.abort();
                    knocking.left(mac);
                }
                let due = if resting { Vec::new() } else { knocking.due(&around, Instant::now()) };
                for mac in due {
                    let addr = SocketAddrV6::new(send::link_local(mac), send::PORT, 0, link_now.index);
                    let (knocker, answer_to) = (knocker.clone(), answer_to.clone());
                    let number = asking.next_number();
                    let task = tokio::spawn(async move {
                        let _ = answer_to.send((mac, number, send::ask(&knocker, addr).await)).await;
                    });
                    asking.started(mac, number, task);
                }
                for (mac, number, answer) in answered.drain(..) {
                    if !asking.answered(mac, number) {
                        continue;
                    }
                    knocking.answered(mac, answer.is_ok(), Instant::now());
                    let outcome = match &answer {
                        Ok(_) => "listed".to_string(),
                        Err(why) => format!("not listed: {why}"),
                    };
                    let id = send::peer_id(&send::link_local(mac));
                    if told.answers.get(&id) != Some(&outcome) {
                        let which = around.iter().position(|m| *m == mac).map_or(0, |i| i + 1);
                        say(
                            &updates,
                            format!("AirDrop: AWDL peer {which} of {} asked (/Discover): {outcome}", around.len()),
                        );
                        told.answers.insert(id, outcome);
                    }
                    if let Some(listed) = answer.ok().and_then(sending::cleaned) {
                        let mut state = lock(&shared);
                        let known = state.listed.get(&listed.id).cloned();
                        if known.as_ref() != Some(&listed) && (known.is_some() || state.listed.len() < MAX_LISTED) {
                            state.listed.insert(listed.id.clone(), listed.clone());
                            drop(state);
                            let peer = Peer::from(&listed);
                            events(if known.is_some() { Event::PeerUpdated(peer) } else { Event::PeerFound(peer) });
                        }
                    }
                }
            }
            _ => {
                if advert.take().is_some() {
                    told.advert = None;
                }
                for (_, task) in asking.stop_unless(|_| false) {
                    task.abort();
                }
                knocking.clear();
                answered.clear();
                let gone: Vec<String> = lock(&shared).listed.drain().map(|(id, _)| id).collect();
                for id in gone {
                    events(Event::PeerLost { id });
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(KNOCK_EVERY), if on => {}
            Some(answer) = answers.recv() => answered.push(answer),
            changed = link.changed() => if changed.is_err() { return },
            changed = peers.changed() => if changed.is_err() { return },
            changed = changed.changed() => if changed.is_err() { return },
        }
    }
}

/// Where the events of AirDrop's offers go: the session forwards them as for Quick Share.
pub fn updates_channel() -> (Updates, mpsc::Receiver<Update>) {
    mpsc::channel(crate::quickshare::receiver::UPDATE_BACKLOG)
}

#[cfg(test)]
mod tests;
