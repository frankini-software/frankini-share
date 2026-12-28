// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! One client's conversation with the service, over any byte stream (the named pipe in the service, an in-memory
//! pipe in the tests): `hello` first, then requests answered and the radio's events in between.
//!
//! The requests that change sticks, AWDL, the stick's Bluetooth and Wi-Fi or the hotspot's rule ([`waits_its_turn`])
//! wait for the changes before them, possibly long: they are not answered on the read loop but by this client's own
//! change task, one after the other in the order the client asked, so that the client's other requests (`ble.send`
//! above all) go on meanwhile. Their responses may therefore come after those of later requests; a client matches
//! responses by id. A change that takes longer than [`CHANGE_ANSWER`] is answered `stickTimeout` (it goes on, and
//! this client's next change waits for it); at most [`CHANGE_QUEUE`] wait, past that one is answered `busy`.
//!
//! Limits, so that one client cannot hold the service: lines of at most [`MAX_LINE`] bytes (a longer line, or one
//! that is not UTF-8, ends the connection); requests through a token bucket ([`BURST`] at once, [`PER_SECOND`]
//! after), with `rateLimited` answers past it and the connection closed after [`MAX_REFUSALS`] of them; the outgoing
//! queue bounded, where `log` and `awdl.peers` events are dropped when the client does not keep up (the next peers
//! event carries the whole list) and the other events wait. Those two events, like the requests `log.recent` and
//! `awdl.peers`, go only to clients of the console's session: the peers' addresses and the log are not for other
//! sessions.
//!
//! Weave packets (`ble.send`) have a bucket of their own ([`BLE_BURST`], [`BLE_PER_SECOND`]): each is answered only
//! once the phone took it, so a client sends them at the air's pace, which is above the general rate. Each client
//! has its own event stream besides the broadcast one: what the stick's Bluetooth hears for the client that owns it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc};

use crate::framing::read_line;
use crate::protocol::{self, parse_request, Call, ErrorCode, RpcError, MAX_LINE};
use crate::radio::{ClientHandle, Event, Radio};

/// Requests accepted at once.
pub const BURST: f64 = 20.0;
/// Requests accepted per second after the burst.
pub const PER_SECOND: f64 = 10.0;
/// `rateLimited` answers before the connection is closed.
pub const MAX_REFUSALS: u32 = 100;
/// Weave packets accepted at once, and per second after: above what BLE carries (about 300 packets of 509 bytes a
/// second on the 2M PHY).
pub const BLE_BURST: f64 = 200.0;
pub const BLE_PER_SECOND: f64 = 500.0;
/// Lines waiting to be written to one client.
const QUEUE: usize = 256;
/// Events of the stick's Bluetooth waiting for one client; past it sightings are dropped and links closed.
const OWN_QUEUE: usize = 256;
/// A client's changes waiting for their turn, at most.
pub const CHANGE_QUEUE: usize = 16;
/// How long a change may take before it is answered `stickTimeout`: its wait for the changes before it
/// ([`crate::radio::CHANGE_WAIT`]) and its own time on the machine.
pub const CHANGE_ANSWER: std::time::Duration = std::time::Duration::from_secs(2 * crate::radio::CHANGE_WAIT.as_secs());

/// Whether a request changes something under the radio's one-change-at-a-time rule, and so waits its turn.
pub fn waits_its_turn(call: &Call) -> bool {
    matches!(
        call,
        Call::AdaptersTake(_)
            | Call::AdaptersRelease(_)
            | Call::AwdlStart { .. }
            | Call::AwdlStop
            | Call::BleOpen { .. }
            | Call::BleClose
            | Call::WlanJoin(_)
            | Call::WlanStop
            | Call::HotspotOpen { .. }
            | Call::HotspotClose
    )
}

/// Client ids, unique in the service's life.
static NEXT_CLIENT: AtomicU64 = AtomicU64::new(1);

/// A token bucket.
pub struct Bucket {
    tokens: f64,
    last: Instant,
    burst: f64,
    per_second: f64,
}

impl Bucket {
    pub fn new() -> Self {
        Bucket::with(BURST, PER_SECOND)
    }

    pub fn with(burst: f64, per_second: f64) -> Self {
        Bucket { tokens: burst, last: Instant::now(), burst, per_second }
    }

    pub fn allow_at(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

impl Default for Bucket {
    fn default() -> Self {
        Bucket::new()
    }
}

/// Whether this client is in the console's session now, and so may change things and read the peers and the log: the
/// service asks each time, since the user at the console can change while a client stays connected (fast user
/// switching).
pub type MayChange = Box<dyn Fn() -> bool + Send + Sync>;

/// The core's program: the only client that joins networks with the stick's Wi-Fi.
pub const CORE_PROGRAM: &str = "frankini-share-core.exe";

/// Serves one client that is not the core until it hangs up, breaks the protocol, or the service stops (`stop`
/// resolves).
pub async fn serve<S>(stream: S, radio: Arc<Radio>, may_change: MayChange, stop: impl std::future::Future<Output = ()>)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    serve_client(stream, radio, may_change, false, stop).await
}

/// The same, saying whether the client is the core (its program, as the pipe's client check found it).
pub async fn serve_client<S>(
    stream: S,
    radio: Arc<Radio>,
    may_change: MayChange,
    core: bool,
    stop: impl std::future::Future<Output = ()>,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (read, mut write) = tokio::io::split(stream);
    let (out, mut lines) = mpsc::channel::<String>(QUEUE);
    let writer = tokio::spawn(async move {
        while let Some(mut line) = lines.recv().await {
            line.push('\n');
            if write.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
        let _ = write.shutdown().await;
    });
    let _ = out.send(protocol::hello(radio.backend())).await;
    let may_change: Arc<MayChange> = Arc::new(may_change);
    let forwarder = tokio::spawn(forward(radio.subscribe(), out.clone(), radio.clone(), may_change.clone()));
    let (own, mut own_events) = mpsc::channel::<Event>(OWN_QUEUE);
    let client = ClientHandle::new(NEXT_CLIENT.fetch_add(1, Ordering::Relaxed), own);
    let own_forwarder = {
        let out = out.clone();
        tokio::spawn(async move {
            while let Some(event) = own_events.recv().await {
                if out.send(protocol::event(event.name, &event.data)).await.is_err() {
                    return;
                }
            }
        })
    };

    // This client's changes, answered in the order asked, off the read loop.
    let (changes, mut queued) = mpsc::channel::<(u64, Call)>(CHANGE_QUEUE);
    let change_task = {
        let (radio, client, out) = (radio.clone(), client.clone(), out.clone());
        tokio::spawn(async move {
            while let Some((id, call)) = queued.recv().await {
                let (radio, client) = (radio.clone(), client.clone());
                let mut work = tokio::spawn(async move { answer(&radio, call, &client, core).await });
                let (reply, going_on) = match tokio::time::timeout(CHANGE_ANSWER, &mut work).await {
                    Ok(Ok(reply)) => (reply, false),
                    Ok(Err(_)) => (Err(RpcError::new(ErrorCode::Internal, "the change ended abnormally")), false),
                    Err(_) => {
                        (Err(RpcError::new(ErrorCode::StickTimeout, "the change is taking too long; it goes on")), true)
                    }
                };
                if out.send(protocol::response(id, reply)).await.is_err() {
                    return;
                }
                // The client's next change after this one is over.
                if going_on {
                    let _ = work.await;
                }
            }
        })
    };
    let mut reader = BufReader::with_capacity(8 * 1024, read);
    let mut bucket = Bucket::new();
    let mut weave_bucket = Bucket::with(BLE_BURST, BLE_PER_SECOND);
    let mut refusals = 0u32;
    tokio::pin!(stop);
    loop {
        let line = tokio::select! {
            line = read_line(&mut reader, MAX_LINE) => line,
            _ = &mut stop => break,
        };
        let line = match line {
            Ok(Some(line)) => line,
            // The end of the stream, or a line past the limit or not UTF-8: the conversation ends.
            Ok(None) | Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let parsed = parse_request(&line);
        let weave = matches!(&parsed, Ok(request) if matches!(request.call, Call::BleSend { .. }));
        let allowed = if weave { weave_bucket.allow_at(Instant::now()) } else { bucket.allow_at(Instant::now()) };
        if !allowed {
            refusals += 1;
            if refusals > MAX_REFUSALS {
                break;
            }
            if let Some(id) = parsed.ok().map(|r| r.id) {
                let error = RpcError::new(ErrorCode::RateLimited, "too many requests");
                if out.send(protocol::response(id, Err(error))).await.is_err() {
                    break;
                }
            }
            continue;
        }
        let reply = match parsed {
            Ok(request) if request.call.console_only() && !may_change() => {
                let error = if request.call.changes() {
                    RpcError::new(ErrorCode::Forbidden, "only the app of the user at the console can change this")
                } else {
                    RpcError::new(ErrorCode::Forbidden, "only the app of the user at the console can read this")
                };
                Some(protocol::response(request.id, Err(error)))
            }
            Ok(request) if waits_its_turn(&request.call) => {
                let id = request.id;
                match changes.try_send((id, request.call)) {
                    Ok(()) => None,
                    Err(_) => Some(protocol::response(
                        id,
                        Err(RpcError::new(ErrorCode::Busy, "too many changes are waiting on this connection")),
                    )),
                }
            }
            Ok(request) => Some(protocol::response(request.id, answer(&radio, request.call, &client, core).await)),
            Err(refused) => refused.id.map(|id| protocol::response(id, Err(refused.error))),
        };
        if let Some(reply) = reply {
            if out.send(reply).await.is_err() {
                break;
            }
        }
    }
    // The changes still waiting go; one under way finishes on its own, but records nothing for this client once it
    // has left, and what it recorded before is given up after it (client_gone waits for the change lock).
    client.leave();
    drop(changes);
    change_task.abort();
    radio.client_gone(client.id);
    forwarder.abort();
    own_forwarder.abort();
    drop(client);
    drop(out);
    let _ = writer.await;
}

/// The radio's events to the client; the log and the peers only while it is in the console's session.
async fn forward(
    mut events: broadcast::Receiver<crate::radio::Event>,
    out: mpsc::Sender<String>,
    radio: Arc<Radio>,
    at_console: Arc<MayChange>,
) {
    loop {
        match events.recv().await {
            Ok(event) => {
                let console_only = matches!(event.name, "log" | "awdl.peers");
                if console_only && !at_console() {
                    continue;
                }
                let line = protocol::event(event.name, &event.data);
                let sent = if console_only {
                    !matches!(out.try_send(line), Err(mpsc::error::TrySendError::Closed(_)))
                } else {
                    out.send(line).await.is_ok()
                };
                if !sent {
                    return;
                }
            }
            // Events were lost: the client gets the whole state again.
            Err(broadcast::error::RecvError::Lagged(_)) => {
                let adapters = protocol::event("adapters.changed", &json!({"adapters": radio.adapters()}));
                let awdl =
                    protocol::event("awdl.status", &serde_json::to_value(radio.awdl_status()).unwrap_or(Value::Null));
                let peers = at_console().then(|| protocol::event("awdl.peers", &json!({"peers": radio.awdl_peers()})));
                let ble =
                    protocol::event("ble.status", &serde_json::to_value(radio.ble_status()).unwrap_or(Value::Null));
                for line in [Some(adapters), Some(awdl), peers, Some(ble)].into_iter().flatten() {
                    if out.send(line).await.is_err() {
                        return;
                    }
                }
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

/// What a request does. `client` is the connection, which the stick's Bluetooth belongs to when it opens it.
pub async fn answer(radio: &Radio, call: Call, client: &ClientHandle, core: bool) -> Result<Value, RpcError> {
    let adapters = |list| json!({"adapters": list});
    let status = |s| serde_json::to_value(s).map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()));
    match call {
        Call::AdaptersList => Ok(adapters(radio.adapters())),
        Call::AdaptersTake(id) => radio.take(&id).await.map(adapters),
        Call::AdaptersRelease(id) => radio.release(&id).await.map(adapters),
        Call::AwdlStatus => status(radio.awdl_status()),
        Call::AwdlStart { channel } => status(radio.awdl_start(client, channel).await?),
        Call::AwdlStop => status(radio.awdl_stop(client).await?),
        Call::AwdlPeers => Ok(json!({"peers": radio.awdl_peers()})),
        Call::LogRecent => Ok(json!({"lines": radio.recent_logs()})),
        Call::DebugPlug(model) => radio.debug_plug(model).map(adapters),
        Call::DebugUnplug(id) => radio.debug_unplug(&id).map(adapters),
        Call::DebugPeers(count) => radio.debug_peers(count),
        Call::BleStatus => to_json(radio.ble_status()),
        Call::BleOpen { name, advertisement } => to_json(radio.ble_open(client, name, advertisement).await?),
        Call::BleClose => to_json(radio.ble_close(client).await?),
        Call::BleAdvertise(advertisement) => radio.ble_advertise(client, advertisement).await,
        Call::BleStopAdvertising { slot } => radio.ble_stop_advertising(client, slot).await,
        Call::BleScan { on } => radio.ble_scan(client, on).await,
        Call::BleConnect { address, random } => radio.ble_connect(client, address, random).await,
        Call::BleSend { link, packet } => radio.ble_send(client, link, packet).await,
        Call::BleCloseLink { link } => radio.ble_close_link(client, link).await,
        Call::WlanJoin(request) => radio.wlan_join(client, core, request).await,
        Call::WlanStop => radio.wlan_stop(client).await,
        Call::HotspotOpen { address } => radio.hotspot_open(client, core, address).await,
        Call::HotspotClose => radio.hotspot_close(client).await,
    }
}

fn to_json<T: serde::Serialize>(value: T) -> Result<Value, RpcError> {
    serde_json::to_value(value).map_err(|e| RpcError::new(ErrorCode::Internal, e.to_string()))
}

#[cfg(test)]
mod tests;
