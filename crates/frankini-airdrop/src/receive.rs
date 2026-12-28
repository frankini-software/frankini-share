// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Receiving with AirDrop: a TLS server on an interface (awdl0) running owly-airdrop's sans-IO receiver for each
//! connection, with the application deciding and storing through a [`Host`].
//!
//! An `/Ask` becomes an [`Asked`] for the host, which asks its user; nothing is stored before the yes. The upload is an
//! archive; owly-airdrop checks each entry (only what the `/Ask` listed, plain files and folders, no links, safe names,
//! its own count and size limits) and each file then goes to the host as an [`IncomingFile`], so that the host decides
//! the name on disk, where it waits, and what limits apply as it arrives. Links come as texts. Nothing the sender says
//! is logged here: names, records and links are personal data.
//!
//! Limits of the connections: at most [`MAX_CONNECTIONS`], [`MAX_PER_PEER`] from one address, a TLS handshake within
//! [`HANDSHAKE_TIMEOUT`], a connection with nothing going on closed after [`IDLE_TIMEOUT`], and an upload that stalls
//! for the host's data timeout failed. A connection that has not sent its `/Ask` yet is held to less: closed after
//! [`IDLE_BEFORE_ASK`] without data and [`ASK_WITHIN`] after it connected, and the first to give its place up when a
//! new connection finds no room. The sender's address is its own choice, so the limit per address alone keeps nobody
//! out; a sender that only holds connections open loses them to the next ones, while a transfer keeps its place. The
//! new connection is served once the one that gave its place up has ended, so no more than [`MAX_CONNECTIONS`] are ever
//! open. A sender that does not read what it is sent ends its connection after [`WRITE_TIMEOUT`].
//!
//! A transfer the host accepted ends with its connection: whatever ends the connection first (an error, a refusal,
//! the sender going away) fails the transfer with its reason, unless it had already ended or everything had arrived.

use std::future::Future;
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use owly_airdrop::driver::tls;
pub use owly_airdrop::driver::tls::Identity;
use owly_airdrop::proto::messages::{AskRequest, Offer as AskOffer};
use owly_airdrop::proto::receiver::{Answer, Config, Connection, Event};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, timeout, timeout_at, Instant};
use tokio_rustls::TlsAcceptor;

pub const MAX_CONNECTIONS: usize = 8;
pub const MAX_PER_PEER: usize = 4;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// A connection without an `/Ask` yet is closed after this long without data, and this long after it connected,
/// however it trickles. A sender may keep its `/Discover` connection open and idle and send the `/Ask` on it when its
/// user taps this computer; it resets the connection itself about 30 s later (Owly's SPEC, HTTP-1). Both times are
/// longer than that, so a tap on a reused connection is never cut.
pub const IDLE_BEFORE_ASK: Duration = Duration::from_secs(35);
pub const ASK_WITHIN: Duration = Duration::from_secs(60);
/// How long a sender may take to accept an answer, or the end of the connection (as long as owly-airdrop's own sender
/// gives a receiver).
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longer than a host's own time to answer (60 s in Fraŋkini Share): the user's answer, or its absence, decides first.
const ASK_TIMEOUT: Duration = Duration::from_secs(70);
/// The most items an `/Ask` may list, and links.
pub const MAX_ITEMS: usize = 10_000;
pub const MAX_LINKS: usize = 100;
/// The longest link.
pub const MAX_LINK_BYTES: usize = 1 << 20;

/// What an `/Ask` asks, for the host to show: every field is the sender's word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub sender_name: String,
    pub sender_model: Option<String>,
    /// The sender's AirDrop id: informational.
    pub sender_id: String,
    /// The certificate the sender showed in the TLS handshake, whose key it proved it holds (DER); none when it
    /// showed none. Not a proof of who the sender is (anyone can make a certificate), only that a later sender with
    /// the same certificate holds the same key.
    pub sender_certificate: Option<Vec<u8>>,
    pub peer: Ipv6Addr,
    /// What the sender lists: files and folders (a folder is one item). Empty for a share of links.
    pub items: Vec<Item>,
    pub links: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    /// The type the sender gives (a UTI such as `public.jpeg`).
    pub kind: String,
    /// The size, when the sender gave it; never for a folder.
    pub size: Option<u64>,
    pub folder: bool,
}

/// What happens on the receiver, for the host's log. Nothing in it says who the sender is: no address, name or id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveStep {
    /// A sender connected and the TLS handshake passed.
    Connected,
    /// A connection was dropped before TLS: too many at once, or from one address.
    TooMany,
    /// The TLS handshake failed (its error text) or took too long.
    TlsFailed(String),
    /// A sender looked (`/Discover`) and was answered.
    Discovered,
    /// An `/Ask` arrived, with this many items and links.
    Asked { items: usize, links: usize },
    /// The `/Ask` was declined, and why.
    Declined(String),
    /// The user accepted.
    Accepted,
    /// Everything arrived and the host took it.
    UploadDone,
    /// The upload failed, and why.
    UploadFailed(String),
    /// The connection ended.
    Closed,
}

impl std::fmt::Display for ReceiveStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReceiveStep::Connected => write!(f, "a sender connected (TLS done)"),
            ReceiveStep::TooMany => write!(f, "a connection was dropped: too many at once"),
            ReceiveStep::TlsFailed(why) => write!(f, "a sender's TLS handshake failed: {why}"),
            ReceiveStep::Discovered => write!(f, "a sender looked (/Discover) and was answered"),
            ReceiveStep::Asked { items, links } => write!(f, "an /Ask arrived: {items} item(s), {links} link(s)"),
            ReceiveStep::Declined(why) => write!(f, "the /Ask was declined: {why}"),
            ReceiveStep::Accepted => write!(f, "the /Ask was accepted"),
            ReceiveStep::UploadDone => write!(f, "the upload is complete"),
            ReceiveStep::UploadFailed(why) => write!(f, "the upload failed: {why}"),
            ReceiveStep::Closed => write!(f, "the connection ended"),
        }
    }
}

/// The application's side: it asks its user, and stores what an accepted offer brings.
pub trait Host: Send + Sync + 'static {
    type Accepted: Accepted;
    /// Asks the user; `None` declines (also when the user does not answer in time).
    fn ask(&self, asked: Asked) -> impl Future<Output = Option<Arc<Self::Accepted>>> + Send;
    /// Hears each step of the receiver, for a log. Nothing by default.
    fn step(&self, _step: ReceiveStep) {}
}

/// An accepted offer.
pub trait Accepted: Send + Sync + 'static {
    type File: IncomingFile;
    /// The upload began.
    fn upload_started(&self) -> impl Future<Output = ()> + Send;
    /// The link at `index` of the offer arrived.
    fn link(&self, index: usize, url: String) -> impl Future<Output = Result<(), ()>> + Send;
    /// The next file of the archive, with the folders it sits in (`a/b`), as the archive names them, and its
    /// modification time on the sender's side when the archive gives one (the saved file keeps it, as on a Mac).
    fn file(
        &self,
        name: &str,
        folder: Option<&str>,
        modified: Option<SystemTime>,
    ) -> impl Future<Output = Result<Self::File, ()>> + Send;
    /// Everything has come: the host completes the transfer (`Err` with a reason when it cannot).
    fn end(&self) -> impl Future<Output = Result<(), String>> + Send;
    /// The transfer failed for `reason`.
    fn fail(&self, reason: String) -> impl Future<Output = ()> + Send;
    fn is_open(&self) -> bool;
    /// How long the upload may stall before it fails.
    fn data_timeout(&self) -> Duration;
}

/// One file as it arrives; an error has already failed the transfer on the host's side.
pub trait IncomingFile: Send + 'static {
    fn write(&mut self, data: Vec<u8>) -> impl Future<Output = Result<(), ()>> + Send;
    fn finish(self) -> impl Future<Output = Result<(), ()>> + Send;
}

/// The archive's modification time of a file (seconds since the Unix epoch) as a time, when it gives one: 0 is none,
/// and so is a time too far ahead to be represented, as Quick Share's payload times.
pub fn modified_time(mtime: u64) -> Option<SystemTime> {
    (mtime > 0).then(|| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(mtime))).flatten()
}

/// The host's own limits, which are the archive's too: an offer that cannot come within them is declined when it is
/// made, and one that is accepted is not stopped by a smaller limit on the way.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_files: u32,
    pub max_total_bytes: u64,
}

impl Limits {
    /// Whether what `asked` lists can come within them: its items (a folder is one, whatever is in it) and the sizes it
    /// gives.
    fn allow(&self, asked: &Asked) -> bool {
        let sizes = asked.items.iter().filter_map(|i| i.size).fold(0, u64::saturating_add);
        asked.items.len() <= self.max_files as usize && sizes <= self.max_total_bytes
    }
}

/// The archive's entries for each file the host takes: the file, a folder around it, and the `._` sidecar each of the
/// two may have. The host counts the files themselves; this bounds what an archive adds to them.
const ENTRIES_PER_FILE: u32 = 4;
/// The values an item of an `/Ask` is written with: itself, and a key and a value for each thing it says of itself (six
/// or more).
const VALUES_PER_ITEM: usize = 24;

/// Where and as whom to receive.
pub struct Setup {
    /// The interface's link-local address and its scope (awdl0); any address in tests.
    pub address: Ipv6Addr,
    pub scope: u32,
    /// 8770 on awdl0; 0 (any) in tests.
    pub port: u16,
    /// The name the sender's share sheet shows.
    pub name: String,
    /// The TLS identity the receiver shows: [`kept_identity`] when it is kept between runs, [`Identity::generate`]
    /// for one that lives in memory only.
    pub identity: Identity,
    /// Photos and videos in the sender's own formats (HEIC, HEVC; a Live Photo as its photo and its video), or in
    /// widely supported ones (JPEG, H.264; a Live Photo as a photo only), which the sender converts to.
    pub media: MediaFormats,
}

/// Which formats photos and videos come in (the receiver's `ReceiverMediaCapabilities`, DISC-3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MediaFormats {
    /// As the sender has them (HEIC, HEVC, a Live Photo whole), once their declaration is known; until then as
    /// [`MediaFormats::Compatible`] (see [`media_capabilities`]).
    #[default]
    Original,
    /// Converted by the sender to widely supported formats: nothing is declared.
    Compatible,
}

/// The capabilities a receiver declares for `media`, as UTF-8 JSON: `{"Version":1}`, which declares no codec and no
/// container, so the sender converts photos and videos to widely supported formats. It is what Owly and OpenDrop
/// declare, and iPhones do send to them. The original formats need the declaration of HEVC and HEIF in the shape
/// Apple's own receivers use, which is not known yet: until a capture of one shows it, nothing more is declared, and
/// [`MediaFormats::Original`] receives as [`MediaFormats::Compatible`] does.
pub fn media_capabilities(_media: MediaFormats) -> Vec<u8> {
    br#"{"Version":1}"#.to_vec()
}

/// A running receiver; it stops when dropped (connections already open finish on their own).
pub struct Receiving {
    pub local: SocketAddrV6,
    accept: JoinHandle<()>,
}

impl Receiving {
    /// Stops receiving and returns once nothing listens any more (dropping it stops it too, a moment later, when the
    /// runtime ends the task that listens).
    pub async fn stop(mut self) {
        self.accept.abort();
        let _ = (&mut self.accept).await;
    }
}

impl Drop for Receiving {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

/// rustls needs a crypto provider chosen once per process: ring.
pub fn install_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// The identity kept in `dir`, made there on first use.
pub fn kept_identity(dir: &Path) -> io::Result<Identity> {
    std::fs::create_dir_all(dir)?;
    Identity::load_or_generate(dir)
}

/// Deletes the identity kept in `dir`, if there is one: the next [`kept_identity`] makes a new one.
pub fn forget_identity(dir: &Path) -> io::Result<()> {
    Identity::remove(dir)
}

/// What this receiver says it is (`ReceiverModelName`). A sender picks the receiver's icon from it (Owly's SPEC,
/// section 6.3); only Apple's model identifiers (`MacBookPro18,1`) are known to give a computer's icon, and one of
/// them would show this PC as a Mac. Like Owly (`Linux`) and OpenDrop (`OpenDrop`), it says what it is, and gets the
/// generic icon.
pub const MODEL_NAME: &str = "Windows";

/// owly-airdrop's receiver settings: the name, the model, the prompt left to the host, and archive limits.
fn config(name: &str, limits: &Limits, media: MediaFormats) -> Config {
    let mut config = Config::new(name);
    config.model_name = MODEL_NAME.into();
    config.media_capabilities = media_capabilities(media);
    config.ask_timeout = ASK_TIMEOUT;
    // With the archive's root entry.
    config.limits.extract.max_entries = limits.max_files.saturating_mul(ENTRIES_PER_FILE).saturating_add(1);
    config.limits.extract.max_total = limits.max_total_bytes;
    // What does not compress comes slightly larger than it is.
    config.limits.max_upload_body = limits.max_total_bytes.saturating_add(limits.max_total_bytes / 256);
    config.limits.plist.max_values = config.limits.plist.max_values.max(MAX_ITEMS * VALUES_PER_ITEM);
    config
}

/// What an `/Ask` asks; `None` for one that lists nothing usable, too much, or an empty or oversized link. The
/// sender's certificate is the connection's, given by `serve`.
pub fn asked_of(ask: &AskRequest, peer: Ipv6Addr) -> Option<Asked> {
    let (items, links) = match &ask.offer {
        AskOffer::Files(files) if !files.is_empty() && files.len() <= MAX_ITEMS => {
            let items = files
                .iter()
                .map(|f| Item {
                    name: f.name.clone(),
                    kind: f.file_type.clone(),
                    size: if f.is_directory { None } else { f.size },
                    folder: f.is_directory,
                })
                .collect();
            (items, Vec::new())
        }
        AskOffer::Urls(urls) if !urls.is_empty() && urls.len() <= MAX_LINKS => {
            if urls.iter().any(|u| u.is_empty() || u.len() > MAX_LINK_BYTES) {
                return None;
            }
            (Vec::new(), urls.clone())
        }
        _ => return None,
    };
    Some(Asked {
        sender_name: ask.sender_computer_name.clone(),
        sender_model: Some(ask.sender_model_name.clone()).filter(|m| !m.is_empty()),
        sender_id: ask.sender_id.clone(),
        sender_certificate: None,
        peer,
        items,
        links,
    })
}

/// Starts receiving. Each connection is served by a task of its own until the receiver is dropped.
pub async fn start<H: Host>(setup: Setup, host: Arc<H>, limits: Limits) -> io::Result<Receiving> {
    install_crypto();
    let acceptor = TlsAcceptor::from(tls::server_config(&setup.identity)?);
    let listener = TcpListener::bind(SocketAddrV6::new(setup.address, setup.port, 0, setup.scope)).await?;
    let local = match listener.local_addr()? {
        std::net::SocketAddr::V6(local) => local,
        std::net::SocketAddr::V4(_) => return Err(io::Error::other("not IPv6")),
    };
    let config = Arc::new(config(&setup.name, &limits, setup.media));
    let slots: Arc<Mutex<Slots>> = Arc::default();
    let accept = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let std::net::SocketAddr::V6(peer) = peer else { continue };
            let Some(slot) = Slot::take(&slots, *peer.ip()).await else {
                host.step(ReceiveStep::TooMany);
                continue;
            };
            let (acceptor, config, host) = (acceptor.clone(), config.clone(), host.clone());
            tokio::spawn(async move {
                let _ = serve(stream, peer, acceptor, config, limits, host.clone(), &slot).await;
                host.step(ReceiveStep::Closed);
            });
        }
    });
    Ok(Receiving { local, accept })
}

/// The connections being served, oldest first.
#[derive(Default)]
struct Slots {
    next: u64,
    held: Vec<Held>,
}

struct Held {
    id: u64,
    peer: Ipv6Addr,
    /// Its `/Ask` came: it keeps its place until it ends.
    asked: bool,
    /// Its place goes to a newer connection, once it has ended.
    leaving: bool,
    /// Told when its place goes to a newer connection.
    evict: Arc<Notify>,
    /// Told when it has ended.
    ended: Arc<Notify>,
}

/// A connection's place, given back when its task ends.
struct Slot {
    slots: Arc<Mutex<Slots>>,
    id: u64,
    evict: Arc<Notify>,
}

impl Slot {
    /// A place for a connection from `peer`. When the limits are reached, the oldest connection without an `/Ask`
    /// (from `peer` when its own limit is the one reached) is told to end, and its place is free once it has; without
    /// such a connection, there is no place.
    async fn take(slots: &Arc<Mutex<Slots>>, peer: Ipv6Addr) -> Option<Slot> {
        loop {
            let ended = {
                let mut s = slots.lock().unwrap_or_else(PoisonError::into_inner);
                let peer_full = s.held.iter().filter(|h| h.peer == peer).count() >= MAX_PER_PEER;
                if !peer_full && s.held.len() < MAX_CONNECTIONS {
                    let id = s.next;
                    s.next += 1;
                    let evict = Arc::new(Notify::new());
                    s.held.push(Held {
                        id,
                        peer,
                        asked: false,
                        leaving: false,
                        evict: evict.clone(),
                        ended: Arc::default(),
                    });
                    return Some(Slot { slots: slots.clone(), id, evict });
                }
                let oldest = s.held.iter_mut().find(|h| !h.asked && (!peer_full || h.peer == peer))?;
                oldest.leaving = true;
                oldest.evict.notify_one();
                oldest.ended.clone()
            };
            ended.notified().await;
        }
    }

    /// The connection's `/Ask` came: it keeps its place from now on. False when the place went to a newer connection
    /// already.
    fn asked(&self) -> bool {
        let mut s = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        match s.held.iter_mut().find(|h| h.id == self.id) {
            Some(held) if !held.leaving => {
                held.asked = true;
                true
            }
            _ => false,
        }
    }

    /// Ends when the place went to a newer connection.
    async fn evicted(&self) {
        self.evict.notified().await;
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut s = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = s.held.iter().position(|h| h.id == self.id) {
            s.held.remove(at).ended.notify_one();
        }
    }
}

type Deciding<A> = Pin<Box<dyn Future<Output = Option<Arc<A>>> + Send>>;

fn place_gone() -> io::Error {
    io::Error::other("its place went to a newer connection")
}

/// One connection, and its transfer failed with the reason when the connection ends before it does. It ends wherever
/// it is, in the middle of a write too, when its place goes to a newer connection: that is before its `/Ask`, so before
/// any transfer.
async fn serve<H: Host>(
    stream: TcpStream,
    peer: SocketAddrV6,
    acceptor: TlsAcceptor,
    config: Arc<Config>,
    limits: Limits,
    host: Arc<H>,
    slot: &Slot,
) -> io::Result<()> {
    let mut transfer: Option<Arc<H::Accepted>> = None;
    let mut handed_over = false;
    let result = tokio::select! {
        ended = converse(stream, peer, acceptor, config, limits, &host, slot, &mut transfer, &mut handed_over) => ended,
        () = slot.evicted() => Err(place_gone()),
    };
    if let Some(transfer) = transfer.filter(|t| !handed_over && t.is_open()) {
        let reason = match &result {
            Ok(()) => "the connection ended before the transfer did".to_string(),
            Err(e) => e.to_string().chars().filter(|c| !c.is_control()).take(200).collect(),
        };
        // Nothing happens to a transfer that ended meanwhile or is being completed.
        transfer.fail(reason).await;
    }
    result
}

/// What the connection does until it ends: owly-airdrop's receiver state machine, with the host deciding and storing.
/// `transfer` is the transfer the host accepted on it; `handed_over` turns true once everything arrived and the host
/// was told so ([`Accepted::end`]): from then on the transfer is the host's to finish (it may wait for the user to say
/// where its files go), whatever happens to the connection.
#[allow(clippy::too_many_arguments)]
async fn converse<H: Host>(
    stream: TcpStream,
    peer: SocketAddrV6,
    acceptor: TlsAcceptor,
    config: Arc<Config>,
    limits: Limits,
    host: &Arc<H>,
    slot: &Slot,
    transfer: &mut Option<Arc<H::Accepted>>,
    handed_over: &mut bool,
) -> io::Result<()> {
    let connected = Instant::now();
    stream.set_nodelay(true)?;
    let mut tls = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            host.step(ReceiveStep::TlsFailed(e.to_string().chars().filter(|c| !c.is_control()).take(200).collect()));
            return Err(e);
        }
        Err(_) => {
            host.step(ReceiveStep::TlsFailed(format!("no handshake within {} s", HANDSHAKE_TIMEOUT.as_secs())));
            return Err(io::ErrorKind::TimedOut.into());
        }
    };
    host.step(ReceiveStep::Connected);
    let certificate = tls.get_ref().1.peer_certificates().and_then(|chain| chain.first()).map(|c| c.to_vec());
    let mut conn = Connection::new(config);
    let mut buf = vec![0u8; 64 << 10];
    let mut timer: Option<Instant> = None;
    let mut idle = Instant::now() + IDLE_BEFORE_ASK;
    // Until the `/Ask`, the connection may be given up to a newer one, and has a time to send it in.
    let mut asked = false;
    let ask_by = connected + ASK_WITHIN;
    let mut deciding: Option<Deciding<H::Accepted>> = None;
    let mut sink: Option<<H::Accepted as Accepted>::File> = None;
    let mut eof = false;
    loop {
        while let Some(event) = conn.poll() {
            match event {
                Event::Transmit(bytes) => {
                    // Before the /Ask, no longer than the time to send it in.
                    let by = Instant::now() + WRITE_TIMEOUT;
                    transmit(&mut tls, &bytes, if asked { by } else { by.min(ask_by) }).await?;
                }
                Event::SetTimer(after) => timer = after.map(|d| Instant::now() + d),
                // A sender looked: nothing is kept or logged of what it sent about itself.
                Event::Discovered(_) => host.step(ReceiveStep::Discovered),
                Event::Ask(ask) => {
                    // One transfer per connection; a second /Ask meanwhile is declined.
                    if deciding.is_some() || transfer.is_some() {
                        host.step(ReceiveStep::Declined("a second /Ask on the same connection".into()));
                        conn.decline();
                        continue;
                    }
                    match asked_of(&ask, *peer.ip()).filter(|asked| limits.allow(asked)) {
                        Some(mut asked_now) => {
                            if !slot.asked() {
                                return Err(place_gone());
                            }
                            asked_now.sender_certificate = certificate.clone();
                            host.step(ReceiveStep::Asked {
                                items: asked_now.items.len(),
                                links: asked_now.links.len(),
                            });
                            asked = true;
                            let host = host.clone();
                            deciding = Some(Box::pin(async move { host.ask(asked_now).await }));
                        }
                        None => {
                            host.step(ReceiveStep::Declined(
                                "it lists nothing this receiver takes, or too much".into(),
                            ));
                            conn.decline();
                        }
                    }
                }
                // The sender gave up while the user was asked: dropping the question ends it on the host's side.
                Event::AskWithdrawn => deciding = None,
                Event::Urls(urls) => {
                    if let Some(transfer) = transfer.as_ref() {
                        for (i, url) in urls.into_iter().enumerate() {
                            if transfer.link(i, url).await.is_err() {
                                break;
                            }
                        }
                        // A share of links has no upload: it ends here.
                        let _ = transfer.end().await;
                        *handed_over = true;
                    }
                }
                Event::UploadStarted => {
                    if let Some(transfer) = transfer.as_ref() {
                        transfer.upload_started().await;
                    }
                }
                // Folders are made for the files in them; an empty folder is not kept.
                Event::CreateDir(_) => {}
                Event::CreateFile(path, mtime) => {
                    let Some(accepted) = transfer.as_ref() else {
                        return refuse(&mut tls, "a file came without an accepted transfer").await;
                    };
                    let parts = path.components();
                    let (name, folders) = parts.split_last().map_or(("", &[][..]), |(n, f)| (n.as_str(), f));
                    let folder = (!folders.is_empty()).then(|| folders.join("/"));
                    match accepted.file(name, folder.as_deref(), modified_time(mtime)).await {
                        Ok(opened) => sink = Some(opened),
                        Err(()) => return refuse(&mut tls, "a file of the upload was refused").await,
                    }
                }
                Event::Data(data) => {
                    let Some(open) = sink.as_mut() else {
                        return refuse(&mut tls, "data came outside a file").await;
                    };
                    if open.write(data).await.is_err() {
                        return refuse(&mut tls, "a file of the upload could not be written").await;
                    }
                }
                Event::EndFile => {
                    let Some(open) = sink.take() else {
                        return refuse(&mut tls, "a file ended that had not begun").await;
                    };
                    if open.finish().await.is_err() {
                        return refuse(&mut tls, "a file of the upload could not be kept").await;
                    }
                }
                Event::UploadComplete => {
                    let ended = match transfer.as_ref() {
                        Some(transfer) => transfer.end().await,
                        None => Err("no transfer".to_string()),
                    };
                    *handed_over = true;
                    host.step(match &ended {
                        Ok(()) => ReceiveStep::UploadDone,
                        Err(why) => ReceiveStep::UploadFailed(why.chars().take(200).collect()),
                    });
                    conn.finish_upload(ended);
                }
                Event::UploadFailed(reason) => {
                    host.step(ReceiveStep::UploadFailed(
                        reason.chars().filter(|c| !c.is_control()).take(200).collect(),
                    ));
                    sink = None;
                    if let Some(transfer) = transfer.as_ref() {
                        transfer
                            .fail(format!(
                                "the sender's upload failed: {}",
                                reason.chars().take(200).collect::<String>()
                            ))
                            .await;
                    }
                }
                Event::Close => {
                    let _ = timeout(WRITE_TIMEOUT, tls.shutdown()).await;
                    return Ok(());
                }
            }
        }
        // Before the /Ask the connection gets little time; while the user decides the idle clock stops; while a
        // transfer runs it is the host's data timeout.
        let limit = match transfer.as_ref() {
            Some(transfer) if transfer.is_open() => transfer.data_timeout(),
            _ if !asked => IDLE_BEFORE_ASK,
            _ => IDLE_TIMEOUT,
        };
        tokio::select! {
            read = tls.read(&mut buf), if !eof => match read {
                Ok(0) => {
                    eof = true;
                    conn.receive_eof();
                }
                Ok(n) => {
                    idle = Instant::now() + limit;
                    conn.receive(&buf[..n]);
                }
                Err(e) => return Err(io::Error::new(e.kind(), format!("the sender disconnected: {e}"))),
            },
            () = sleep_until(timer.unwrap_or(idle)), if timer.is_some() => {
                timer = None;
                conn.timeout();
            }
            () = sleep_until(idle), if deciding.is_none() && timer.is_none() => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "the sender went silent"));
            }
            () = sleep_until(ask_by), if !asked => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "no /Ask in time"));
            }
            decided = async { deciding.as_mut().expect("guarded").await }, if deciding.is_some() => {
                deciding = None;
                idle = Instant::now() + IDLE_TIMEOUT;
                match decided {
                    Some(accepted) => {
                        host.step(ReceiveStep::Accepted);
                        *transfer = Some(accepted);
                        conn.answer(Answer::Accept);
                    }
                    None => {
                        host.step(ReceiveStep::Declined("the user declined, or did not answer in time".into()));
                        conn.answer(Answer::Decline);
                    }
                }
            }
        }
    }
}

/// Writes and flushes `bytes`, failing if the sender has not taken them at `by`.
async fn transmit<S: AsyncWriteExt + Unpin>(tls: &mut S, bytes: &[u8], by: Instant) -> io::Result<()> {
    let written = async {
        tls.write_all(bytes).await?;
        tls.flush().await
    };
    timeout_at(by, written).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the sender stopped reading"))?
}

/// Ends a connection whose upload cannot go on, for `reason`: an error answer, then the connection closes.
async fn refuse<S: AsyncWriteExt + Unpin>(tls: &mut S, reason: &str) -> io::Result<()> {
    let answer = owly_airdrop::proto::http::response(500, &[("Connection", "close")], b"");
    let by = Instant::now() + WRITE_TIMEOUT;
    if transmit(tls, &answer, by).await.is_ok() {
        let _ = timeout_at(by, tls.shutdown()).await;
    }
    Err(io::Error::other(format!("the upload was refused: {reason}")))
}

#[cfg(test)]
mod tests;
