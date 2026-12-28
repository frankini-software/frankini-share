// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The client end of the protocol, over any byte stream (the pipe from [`crate::pipe::connect`] in the app):
//! `hello` checked first, requests matched to their responses by id, events handed over on a channel. When the
//! connection ends, waiting requests fail with `unavailable` and the event channel closes, which is how the owner of
//! the client learns that the service went away.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, watch};

use crate::framing::read_line;
use crate::protocol::{
    bluetooth_address_text, encode_bytes, Adapter, AdapterId, AwdlPeer, AwdlStatus, BleAdvertisement, BleStatus,
    ErrorCode, LogLine, Model, RpcError, MAX_ID, MAX_LINE, PROTOCOL_VERSION,
};

/// How long the service has to say `hello`.
const HELLO_WAIT: Duration = Duration::from_secs(5);
/// Events waiting for the client's owner, at most; `log`, `awdl.peers` and `ble.sighting` are dropped past it.
const EVENTS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hello {
    pub protocol: u32,
    pub service_version: String,
    pub backend: String,
}

type Pending = Mutex<HashMap<u64, oneshot::Sender<Result<Value, RpcError>>>>;

struct Inner {
    out: mpsc::Sender<String>,
    pending: Pending,
    next: AtomicU64,
    /// The connection ended: nothing more will be answered.
    closed: AtomicBool,
    /// Set by [`Client::close`]: both halves of the stream are let go, which closes it.
    closing: watch::Sender<bool>,
}

/// A connection to the service.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

fn gone() -> RpcError {
    RpcError::new(ErrorCode::Unavailable, "the service connection ended")
}

impl Client {
    /// Reads `hello`, checks the protocol, and starts reading and writing. Returns the client, the service's
    /// greeting, and the events as (name, data).
    pub async fn start<S>(stream: S) -> io::Result<(Client, Hello, mpsc::Receiver<(String, Value)>)>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (read, mut write) = tokio::io::split(stream);
        let mut reader = BufReader::new(read);
        let first = tokio::time::timeout(HELLO_WAIT, read_line(&mut reader, MAX_LINE))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the service did not greet"))??
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the service closed the connection"))?;
        let message: Value = serde_json::from_str(&first).map_err(|_| io::Error::other("the greeting is not JSON"))?;
        if message["kind"] != "event" || message["event"] != "hello" {
            return Err(io::Error::other("the service did not start with hello"));
        }
        let hello: Hello =
            serde_json::from_value(message["data"].clone()).map_err(|e| io::Error::other(format!("hello: {e}")))?;
        if hello.protocol != PROTOCOL_VERSION {
            return Err(io::Error::other(format!(
                "the service speaks protocol {} instead of {PROTOCOL_VERSION}",
                hello.protocol
            )));
        }

        let (out, mut lines) = mpsc::channel::<String>(64);
        let (closing, mut close_writing) = watch::channel(false);
        let mut close_reading = closing.subscribe();
        tokio::spawn(async move {
            loop {
                let mut line = tokio::select! {
                    line = lines.recv() => match line {
                        Some(line) => line,
                        None => break,
                    },
                    _ = close_writing.wait_for(|c| *c) => break,
                };
                line.push('\n');
                if write.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
        let inner = Arc::new(Inner {
            out,
            pending: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            closing,
        });
        let (events, received) = mpsc::channel(EVENTS);
        let reading = inner.clone();
        tokio::spawn(async move {
            loop {
                let line = tokio::select! {
                    line = read_line(&mut reader, MAX_LINE) => match line {
                        Ok(Some(line)) => line,
                        _ => break,
                    },
                    _ = close_reading.wait_for(|c| *c) => break,
                };
                let Ok(message) = serde_json::from_str::<Value>(&line) else { continue };
                match message["kind"].as_str() {
                    Some("response") => {
                        let Some(id) = message["id"].as_u64() else { continue };
                        let waiting = reading.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                        if let Some(waiting) = waiting {
                            let result = if message["ok"] == true {
                                Ok(message["result"].clone())
                            } else {
                                Err(serde_json::from_value(message["error"].clone())
                                    .unwrap_or_else(|_| RpcError::new(ErrorCode::Internal, "an error without a code")))
                            };
                            let _ = waiting.send(result);
                        }
                    }
                    Some("event") => {
                        let Some(name) = message["event"].as_str() else { continue };
                        let item = (name.to_string(), message["data"].clone());
                        let delivered = if matches!(name, "log" | "awdl.peers" | "ble.sighting") {
                            !matches!(events.try_send(item), Err(mpsc::error::TrySendError::Closed(_)))
                        } else {
                            events.send(item).await.is_ok()
                        };
                        if !delivered {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            // Whoever still waits will never be answered.
            reading.closed.store(true, Ordering::SeqCst);
            reading.pending.lock().unwrap_or_else(|p| p.into_inner()).clear();
        });
        Ok((Client { inner }, hello, received))
    }

    /// Ends the connection without waiting for anything: the stream is closed, so the service sees this client go
    /// (and lets go of what it held for it); requests still waiting fail with `unavailable`, and the event channel
    /// closes. Every clone of this client is closed with it.
    pub fn close(&self) {
        self.inner.closing.send_replace(true);
    }

    /// Whether the connection has ended.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    /// One request; `timeout` bounds the wait for its answer (taking a stick can take tens of seconds).
    pub async fn request(&self, method: &str, params: Value, timeout: Duration) -> Result<Value, RpcError> {
        let id = self.inner.next.fetch_add(1, Ordering::Relaxed) % MAX_ID;
        let line = json!({"kind": "request", "id": id, "method": method, "params": params}).to_string();
        if line.len() > MAX_LINE {
            return Err(RpcError::new(ErrorCode::InvalidRequest, "the request is too large"));
        }
        let (sender, receiver) = oneshot::channel();
        self.inner.pending.lock().unwrap_or_else(|p| p.into_inner()).insert(id, sender);
        // Checked after the insertion: the reader clears the waiting requests after it sets the flag.
        if self.inner.closed.load(Ordering::SeqCst) || self.inner.out.send(line).await.is_err() {
            self.inner.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
            return Err(gone());
        }
        match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(gone()),
            Err(_) => {
                self.inner.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                Err(RpcError::new(ErrorCode::Unavailable, "the service did not answer in time"))
            }
        }
    }

    /// One request whose result is read as `T`; a result of another shape is an `internal` error.
    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value, timeout: Duration) -> Result<T, RpcError> {
        let result = self.request(method, params, timeout).await?;
        serde_json::from_value(result)
            .map_err(|e| RpcError::new(ErrorCode::Internal, format!("the answer to {method} is not understood: {e}")))
    }

    /// One request whose result says nothing beyond its success.
    async fn call_done(&self, method: &str, params: Value, timeout: Duration) -> Result<(), RpcError> {
        self.request(method, params, timeout).await.map(|_| ())
    }

    /// `adapters.list`: the sticks the service knows of.
    pub async fn adapters_list(&self, timeout: Duration) -> Result<Vec<Adapter>, RpcError> {
        self.call::<Adapters>("adapters.list", Value::Null, timeout).await.map(|a| a.adapters)
    }

    /// `adapters.take`: the service drives the stick from now on; the list afterwards.
    pub async fn adapters_take(&self, id: &AdapterId, timeout: Duration) -> Result<Vec<Adapter>, RpcError> {
        self.call::<Adapters>("adapters.take", json!({ "id": id.as_str() }), timeout).await.map(|a| a.adapters)
    }

    /// `adapters.release`: the stick goes back to Windows; the list afterwards.
    pub async fn adapters_release(&self, id: &AdapterId, timeout: Duration) -> Result<Vec<Adapter>, RpcError> {
        self.call::<Adapters>("adapters.release", json!({ "id": id.as_str() }), timeout).await.map(|a| a.adapters)
    }

    /// `awdl.status`.
    pub async fn awdl_status(&self, timeout: Duration) -> Result<AwdlStatus, RpcError> {
        self.call("awdl.status", Value::Null, timeout).await
    }

    /// `awdl.start` on `channel` (6, 44 or 149), or on the service's default channel.
    pub async fn awdl_start(&self, channel: Option<u8>, timeout: Duration) -> Result<AwdlStatus, RpcError> {
        let params = match channel {
            Some(channel) => json!({ "channel": channel }),
            None => json!({}),
        };
        self.call("awdl.start", params, timeout).await
    }

    /// `awdl.stop`: this client no longer wants AWDL.
    pub async fn awdl_stop(&self, timeout: Duration) -> Result<AwdlStatus, RpcError> {
        self.call("awdl.stop", Value::Null, timeout).await
    }

    /// `awdl.peers`: the devices heard on AWDL now.
    pub async fn awdl_peers(&self, timeout: Duration) -> Result<Vec<AwdlPeer>, RpcError> {
        self.call::<Peers>("awdl.peers", Value::Null, timeout).await.map(|p| p.peers)
    }

    /// `log.recent`: the service's recent log lines.
    pub async fn log_recent(&self, timeout: Duration) -> Result<Vec<LogLine>, RpcError> {
        self.call::<Lines>("log.recent", Value::Null, timeout).await.map(|l| l.lines)
    }

    /// `debug.plug` (the fake machine only): a stick of `model` plugged in; the list afterwards.
    pub async fn debug_plug(&self, model: Model, timeout: Duration) -> Result<Vec<Adapter>, RpcError> {
        self.call::<Adapters>("debug.plug", json!({ "model": model }), timeout).await.map(|a| a.adapters)
    }

    /// `debug.unplug` (the fake machine only); the list afterwards.
    pub async fn debug_unplug(&self, id: &AdapterId, timeout: Duration) -> Result<Vec<Adapter>, RpcError> {
        self.call::<Adapters>("debug.unplug", json!({ "id": id.as_str() }), timeout).await.map(|a| a.adapters)
    }

    /// `debug.peers` (the fake machine only): this many AWDL peers around; the peers afterwards.
    pub async fn debug_peers(&self, count: u8, timeout: Duration) -> Result<Vec<AwdlPeer>, RpcError> {
        self.call::<Peers>("debug.peers", json!({ "count": count }), timeout).await.map(|p| p.peers)
    }

    /// `ble.status`.
    pub async fn ble_status(&self, timeout: Duration) -> Result<BleStatus, RpcError> {
        self.call("ble.status", Value::Null, timeout).await
    }

    /// `ble.open`: the stick's Bluetooth for this client, with a GATT server named `name` and, when given, the value of
    /// its advertisement characteristic.
    pub async fn ble_open(
        &self,
        name: &str,
        advertisement: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<BleStatus, RpcError> {
        let mut params = json!({ "name": name });
        if let Some(advertisement) = advertisement {
            params["advertisement"] = json!(encode_bytes(advertisement));
        }
        self.call("ble.open", params, timeout).await
    }

    /// `ble.close`.
    pub async fn ble_close(&self, timeout: Duration) -> Result<BleStatus, RpcError> {
        self.call("ble.close", Value::Null, timeout).await
    }

    /// `ble.advertise`: one advertising slot.
    pub async fn ble_advertise(&self, advertisement: &BleAdvertisement, timeout: Duration) -> Result<(), RpcError> {
        let params = json!({
            "slot": advertisement.slot,
            "uuid": advertisement.uuid,
            "data": encode_bytes(&advertisement.data),
            "extended": advertisement.extended,
            "connectable": advertisement.connectable,
        });
        self.call_done("ble.advertise", params, timeout).await
    }

    /// `ble.stopAdvertising`.
    pub async fn ble_stop_advertising(&self, slot: u8, timeout: Duration) -> Result<(), RpcError> {
        self.call_done("ble.stopAdvertising", json!({ "slot": slot }), timeout).await
    }

    /// `ble.scan`: `ble.sighting` events while on.
    pub async fn ble_scan(&self, on: bool, timeout: Duration) -> Result<(), RpcError> {
        self.call_done("ble.scan", json!({ "on": on }), timeout).await
    }

    /// `ble.connect`: a Weave link to the GATT server at `address`; the link's id, then `ble.link` or
    /// `ble.linkClosed`.
    pub async fn ble_connect(&self, address: u64, random: bool, timeout: Duration) -> Result<u16, RpcError> {
        let params = json!({ "address": bluetooth_address_text(address), "random": random });
        let link = self.call::<Link>("ble.connect", params, timeout).await?.link;
        if link == 0 {
            return Err(RpcError::new(ErrorCode::Internal, "the answer to ble.connect has no link"));
        }
        Ok(link)
    }

    /// `ble.send`: one Weave packet, answered once the peer took it.
    pub async fn ble_send(&self, link: u16, packet: &[u8], timeout: Duration) -> Result<(), RpcError> {
        self.call_done("ble.send", json!({ "link": link, "data": encode_bytes(packet) }), timeout).await
    }

    /// `ble.closeLink`.
    pub async fn ble_close_link(&self, link: u16, timeout: Duration) -> Result<(), RpcError> {
        self.call_done("ble.closeLink", json!({ "link": link }), timeout).await
    }

    /// `wlan.join`: the stick's Wi-Fi joins a phone's hotspot (`frequency` in MHz); answered once asked, then
    /// `wlan.status`.
    pub async fn wlan_join(
        &self,
        ssid: &str,
        passphrase: &str,
        frequency: u32,
        gateway: Ipv4Addr,
        timeout: Duration,
    ) -> Result<(), RpcError> {
        let params =
            json!({ "ssid": ssid, "passphrase": passphrase, "frequency": frequency, "gateway": gateway.to_string() });
        self.call_done("wlan.join", params, timeout).await
    }

    /// `wlan.stop`.
    pub async fn wlan_stop(&self, timeout: Duration) -> Result<(), RpcError> {
        self.call_done("wlan.stop", Value::Null, timeout).await
    }

    /// `hotspot.open`: the hotspot this computer hosts is up, with `address` on it.
    pub async fn hotspot_open(&self, address: Ipv4Addr, timeout: Duration) -> Result<(), RpcError> {
        self.call_done("hotspot.open", json!({ "address": address.to_string() }), timeout).await
    }

    /// `hotspot.close`.
    pub async fn hotspot_close(&self, timeout: Duration) -> Result<(), RpcError> {
        self.call_done("hotspot.close", Value::Null, timeout).await
    }
}

#[derive(Deserialize)]
struct Adapters {
    adapters: Vec<Adapter>,
}

#[derive(Deserialize)]
struct Peers {
    peers: Vec<AwdlPeer>,
}

#[derive(Deserialize)]
struct Lines {
    lines: Vec<LogLine>,
}

#[derive(Deserialize)]
struct Link {
    link: u16,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeHardware;
    use crate::hardware::MemoryStore;
    use crate::radio::Radio;

    const WAIT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn the_client_talks_to_a_session() {
        let radio = Radio::new(Arc::new(FakeHardware::with_one_stick()), Box::new(MemoryStore::default()));
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(crate::session::serve(theirs, radio, Box::new(|| true), async move {
            let _ = stopped.await;
        }));
        let (client, hello, mut events) = Client::start(ours).await.unwrap();
        assert_eq!(hello.backend, "fake");

        let list = client.request("adapters.list", Value::Null, WAIT).await.unwrap();
        let id = list["adapters"][0]["id"].as_str().unwrap().to_string();
        let taken = client.request("adapters.take", json!({"id": id}), WAIT).await.unwrap();
        assert_eq!(taken["adapters"][0]["state"], "ours");
        let error = client.request("adapters.take", json!({"id": "a-0000000000000000"}), WAIT).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::UnknownAdapter);
        let plugged = client.request("debug.plug", json!({}), WAIT).await.unwrap();
        assert_eq!(plugged["adapters"].as_array().unwrap().len(), 2);
        // The plug-in was announced.
        let mut found = false;
        while let Ok(Some((name, _))) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await {
            found |= name == "adapter.found";
        }
        assert!(found);

        // The service goes away: requests fail cleanly and the events end.
        stop.send(()).unwrap();
        while tokio::time::timeout(WAIT, events.recv()).await.unwrap().is_some() {}
        let error = client.request("adapters.list", Value::Null, WAIT).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Unavailable);
    }

    #[tokio::test]
    async fn the_typed_requests_read_the_service_s_answers() {
        let radio = Radio::new(Arc::new(FakeHardware::with_one_stick()), Box::new(MemoryStore::default()));
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        tokio::spawn(crate::session::serve(theirs, radio, Box::new(|| true), std::future::pending::<()>()));
        let (client, _hello, _events) = Client::start(ours).await.unwrap();

        let list = client.adapters_list(WAIT).await.unwrap();
        assert_eq!(list.len(), 1);
        let id = AdapterId::parse(&list[0].id).unwrap();
        let taken = client.adapters_take(&id, WAIT).await.unwrap();
        assert_eq!(taken[0].state, crate::protocol::AdapterState::Ours);
        assert_eq!(client.awdl_status(WAIT).await.unwrap().state, crate::protocol::AwdlState::Off);
        let started = client.awdl_start(None, WAIT).await.unwrap();
        assert_ne!(started.state, crate::protocol::AwdlState::Off);
        assert_eq!(client.debug_peers(3, WAIT).await.unwrap().len(), 3);
        assert_eq!(client.awdl_peers(WAIT).await.unwrap().len(), 3);
        assert!(!client.log_recent(WAIT).await.unwrap().is_empty());
        assert_eq!(client.debug_plug(Model::T3u, WAIT).await.unwrap().len(), 2);
        // An error keeps its code.
        let unknown = AdapterId::parse("a-0000000000000000").unwrap();
        assert_eq!(client.adapters_take(&unknown, WAIT).await.unwrap_err().code, ErrorCode::UnknownAdapter);
        let released = client.adapters_release(&id, WAIT).await.unwrap();
        assert_ne!(released[0].state, crate::protocol::AdapterState::Ours);
    }

    #[tokio::test]
    async fn a_service_of_another_protocol_is_refused() {
        let (ours, mut theirs) = tokio::io::duplex(1024);
        theirs.write_all(b"{\"kind\":\"event\",\"event\":\"hello\",\"data\":{\"protocol\":2,\"serviceVersion\":\"9\",\"backend\":\"system\"}}\n").await.unwrap();
        assert!(Client::start(ours).await.is_err());
    }
}
