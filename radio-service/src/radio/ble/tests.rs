// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The stick's Bluetooth through real sessions and clients, on the fake machine: who owns it, where what it hears
//! goes, links and their limits, and how it ends.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use crate::client::Client;
use crate::fake::{FakeHardware, FAKE_PHONE_PACKET};
use crate::hardware::{BleSighting, Hardware, MemoryStore};
use crate::protocol::{decode_bytes, encode_bytes, BleState, ErrorCode, RpcError, MAX_BLE_LINKS};
use crate::radio::Radio;

const WAIT: Duration = Duration::from_secs(5);

struct Party {
    client: Client,
    events: mpsc::Receiver<(String, Value)>,
    _stop: oneshot::Sender<()>,
}

async fn join(radio: &Arc<Radio>) -> Party {
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(crate::session::serve(theirs, radio.clone(), Box::new(|| true), async move {
        let _ = stopped.await;
    }));
    let (client, _, events) = Client::start(ours).await.unwrap();
    Party { client, events, _stop: stop }
}

impl Party {
    async fn ask(&self, method: &str, params: Value) -> Result<Value, crate::protocol::RpcError> {
        self.client.request(method, params, WAIT).await
    }

    /// The next event called `name`, skipping the others.
    async fn until(&mut self, name: &str) -> Value {
        loop {
            let (event, data) =
                tokio::time::timeout(WAIT, self.events.recv()).await.expect("in time").expect("an event");
            if event == name {
                return data;
            }
        }
    }

    /// The next `ble.status` in `state`.
    async fn status(&mut self, state: &str) -> Value {
        loop {
            let status = self.until("ble.status").await;
            if status["state"] == state {
                return status;
            }
        }
    }

    /// Whether an event called `name` comes within a short while.
    async fn hears(&mut self, name: &str) -> bool {
        while let Ok(Some((event, _))) = tokio::time::timeout(Duration::from_millis(300), self.events.recv()).await {
            if event == name {
                return true;
            }
        }
        false
    }
}

/// A radio with one stick taken.
async fn taken(fake: &Arc<FakeHardware>) -> (Arc<Radio>, Party, String) {
    let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
    let app = join(&radio).await;
    let id = app.ask("adapters.list", Value::Null).await.unwrap()["adapters"][0]["id"].as_str().unwrap().to_string();
    let list = app.ask("adapters.take", json!({ "id": id })).await.unwrap();
    assert_eq!(list["adapters"][0]["bluetooth"], "ours");
    (radio, app, id)
}

fn open() -> Value {
    json!({ "name": "Frankini PC" })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stick_s_bluetooth_belongs_to_the_client_that_opens_it() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, mut app, _) = taken(&fake).await;
    let mut core = join(&radio).await;
    let status = core.ask("ble.open", open()).await.unwrap();
    assert_eq!(
        (status["state"].as_str(), status["slots"].as_u64(), status["antenna"].as_bool()),
        (Some("on"), Some(4), Some(true))
    );
    assert!(status["address"].as_str().is_some_and(|a| a.len() == 17));
    // Everyone sees the status; only the owner may use the medium.
    app.status("on").await;
    assert_eq!(app.ask("ble.scan", json!({ "on": true })).await.unwrap_err().code, ErrorCode::Busy);
    assert_eq!(app.ask("ble.open", open()).await.unwrap_err().code, ErrorCode::Busy);
    assert_eq!(app.ask("ble.close", Value::Null).await.unwrap_err().code, ErrorCode::Busy);
    // The adapter now shows its Bluetooth address.
    let adapters = app.ask("adapters.list", Value::Null).await.unwrap();
    assert_eq!(adapters["adapters"][0]["bluetoothAddress"], status["address"]);

    // What the stick hears goes to the owner alone.
    core.ask("ble.scan", json!({ "on": true })).await.unwrap();
    fake.hear(BleSighting {
        address: 0x4a2c_168e_d035,
        random: true,
        rssi: -48,
        connectable: true,
        extended: true,
        uuid: 0xfef3,
        data: vec![0x17, 1, 2],
    });
    let sighting = core.until("ble.sighting").await;
    assert_eq!(sighting["address"], "4A:2C:16:8E:D0:35");
    assert_eq!(decode_bytes(sighting["data"].as_str().unwrap(), 10), Some(vec![0x17, 1, 2]));
    assert!(!app.hears("ble.sighting").await);

    // An advertisement on a slot the stick has, and none past them.
    let wake = json!({ "slot": 1, "uuid": 0xfe2c, "data": encode_bytes(&[0xfc, 0x12]), "extended": false, "connectable": false });
    core.ask("ble.advertise", wake).await.unwrap();
    assert_eq!(fake.advertising()[&1].uuid, 0xfe2c);
    let past = json!({ "slot": 5, "uuid": 0xfef3, "data": "", "extended": false, "connectable": true });
    assert_eq!(core.ask("ble.advertise", past).await.unwrap_err().code, ErrorCode::InvalidRequest);

    // The owner goes away: the medium closes and the others hear it.
    drop(core);
    app.status("off").await;
    assert!(!fake.ble_is_open());
    // Another client may now open it.
    assert_eq!(app.ask("ble.open", open()).await.unwrap()["state"], "on");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_weave_link_carries_packets_both_ways() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, _app, _) = taken(&fake).await;
    let mut core = join(&radio).await;
    core.ask("ble.open", open()).await.unwrap();
    let link = core.ask("ble.connect", json!({ "address": "4A:2C:16:8E:D0:35", "random": true })).await.unwrap()
        ["link"]
        .as_u64()
        .unwrap();
    let opened = core.until("ble.link").await;
    assert_eq!(
        (opened["link"].as_u64(), opened["maxPacket"].as_u64()),
        (Some(link), Some(u64::from(FAKE_PHONE_PACKET)))
    );
    // The connection request goes out once the phone took it; its confirm comes back.
    let request = [0x80, 0, 1, 0, 1, 0x02, 0x05];
    core.ask("ble.send", json!({ "link": link, "data": encode_bytes(&request) })).await.unwrap();
    let confirm = core.until("ble.packet").await;
    assert_eq!(confirm["link"].as_u64(), Some(link));
    assert_eq!(decode_bytes(confirm["data"].as_str().unwrap(), 10), Some(vec![0x81, 0, 1, 0x01, 0xfd]));
    assert_eq!(fake.phone_received(link as u16), vec![request.to_vec()]);
    // Closed: its id is no longer usable.
    core.ask("ble.closeLink", json!({ "link": link })).await.unwrap();
    let late = core.ask("ble.send", json!({ "link": link, "data": encode_bytes(&[1]) })).await.unwrap_err();
    assert_eq!(late.code, ErrorCode::InvalidRequest);
    // A phone that does not answer.
    fake.refuse_connections(0x0102_0304_0506);
    let link = core.ask("ble.connect", json!({ "address": "01:02:03:04:05:06", "random": true })).await.unwrap()
        ["link"]
        .as_u64()
        .unwrap();
    let closed = core.until("ble.linkClosed").await;
    assert_eq!(closed["link"].as_u64(), Some(link));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_that_connects_to_us_is_handed_to_the_owner() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, mut app, _) = taken(&fake).await;
    let mut core = join(&radio).await;
    core.ask("ble.open", open()).await.unwrap();
    fake.phone_connects(0x8001, Some(0));
    let incoming = core.until("ble.incoming").await;
    assert_eq!((incoming["link"].as_u64(), incoming["slot"].as_u64()), (Some(0x8001), Some(0)));
    fake.phone_sends(0x8001, vec![0x80, 0, 1, 0, 1, 0x01, 0xf4]);
    assert_eq!(core.until("ble.packet").await["link"].as_u64(), Some(0x8001));
    fake.phone_leaves(0x8001);
    assert_eq!(core.until("ble.linkClosed").await["link"].as_u64(), Some(0x8001));
    assert!(!app.hears("ble.incoming").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn links_are_bounded() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, _app, _) = taken(&fake).await;
    let core = join(&radio).await;
    core.ask("ble.open", open()).await.unwrap();
    for _ in 0..MAX_BLE_LINKS {
        core.ask("ble.connect", json!({ "address": "4A:2C:16:8E:D0:35", "random": true })).await.unwrap();
    }
    let error = core.ask("ble.connect", json!({ "address": "4A:2C:16:8E:D0:35", "random": true })).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Busy);
    // A phone past the limit is not handed over.
    fake.phone_connects(0x8001, None);
    assert!(fake.phone_received(0x8001).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_medium_ends_with_its_stick() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, mut app, id) = taken(&fake).await;
    let core = join(&radio).await;
    core.ask("ble.open", open()).await.unwrap();
    app.ask("adapters.release", json!({ "id": id })).await.unwrap();
    let status = app.status("failed").await;
    assert_eq!(status["error"]["code"], "notTaken");
    assert!(!fake.ble_is_open());
    // Without a taken stick there is nothing to open.
    assert_eq!(core.ask("ble.open", open()).await.unwrap_err().code, ErrorCode::NotTaken);

    // Unplugged, and failing by itself.
    app.ask("adapters.take", json!({ "id": id })).await.unwrap();
    core.ask("ble.open", open()).await.unwrap();
    fake.fail_ble("the stick stopped answering");
    let status = app.status("failed").await;
    assert_eq!(status["error"]["message"], "the stick stopped answering");
    core.ask("ble.open", open()).await.unwrap();
    app.ask("debug.unplug", json!({ "id": id })).await.unwrap();
    assert_eq!(app.status("failed").await["error"]["code"], "unplugged");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stick_whose_bluetooth_stays_with_windows_has_none_to_open() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    fake.keep_bluetooth_with_windows();
    let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
    let app = join(&radio).await;
    let id = app.ask("adapters.list", Value::Null).await.unwrap()["adapters"][0]["id"].as_str().unwrap().to_string();
    let list = app.ask("adapters.take", json!({ "id": id })).await.unwrap();
    assert_eq!(
        (list["adapters"][0]["state"].as_str(), list["adapters"][0]["bluetooth"].as_str()),
        (Some("ours"), Some("windows"))
    );
    assert_eq!(app.ask("ble.open", open()).await.unwrap_err().code, ErrorCode::NotTaken);
    let logs = app.ask("log.recent", Value::Null).await.unwrap();
    assert!(logs["lines"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l["message"].as_str().is_some_and(|m| m.contains("Bluetooth stays with Windows"))));
}

/// The stick is lost while its Bluetooth opens: the medium is not said to be open, and what came up is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_medium_whose_stick_is_lost_while_it_opens_is_not_open() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
    let id = crate::protocol::AdapterId::parse(&radio.adapters()[0].id).unwrap();
    radio.take(&id).await.unwrap();
    fake.slow_ble(Duration::from_millis(300));
    let opening = {
        let radio = radio.clone();
        let client = crate::radio::ble::ClientHandle::new(1, mpsc::channel(16).0);
        tokio::spawn(async move { radio.ble_open(&client, "PC".into(), None).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let instance = fake.scan().unwrap()[0].instance.clone();
    radio.ble_lost(&instance, RpcError::new(ErrorCode::Unplugged, "the stick was unplugged"));
    assert_eq!(opening.await.unwrap().unwrap_err().code, ErrorCode::Unplugged);
    assert_eq!(radio.ble_status().state, BleState::Failed);
    assert!(!fake.ble_is_open());
}
