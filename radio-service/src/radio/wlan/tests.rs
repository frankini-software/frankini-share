// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The stick's Wi-Fi joins through real sessions and clients, on the fake machine: who may ask, who owns the join,
//! where its status goes, AWDL paused and back, and how it ends.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use crate::client::Client;
use crate::fake::FakeHardware;
use crate::hardware::{MemoryStore, WlanLink};
use crate::protocol::{AwdlState, ErrorCode};
use crate::radio::Radio;

const WAIT: Duration = Duration::from_secs(5);

struct Party {
    client: Client,
    events: mpsc::Receiver<(String, Value)>,
    stop: Option<oneshot::Sender<()>>,
}

async fn connect(radio: &Arc<Radio>, core: bool, at_console: bool) -> Party {
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(crate::session::serve_client(theirs, radio.clone(), Box::new(move || at_console), core, async move {
        let _ = stopped.await;
    }));
    let (client, _, events) = Client::start(ours).await.unwrap();
    Party { client, events, stop: Some(stop) }
}

impl Party {
    async fn ask(&self, method: &str, params: Value) -> Result<Value, crate::protocol::RpcError> {
        self.client.request(method, params, WAIT).await
    }

    /// The next `wlan.status` in `state`.
    async fn status(&mut self, state: &str) -> Value {
        loop {
            let (event, data) =
                tokio::time::timeout(WAIT, self.events.recv()).await.expect("in time").expect("an event");
            if event == "wlan.status" && data["state"] == state {
                return data;
            }
        }
    }

    async fn hears(&mut self, name: &str) -> bool {
        while let Ok(Some((event, _))) = tokio::time::timeout(Duration::from_millis(300), self.events.recv()).await {
            if event == name {
                return true;
            }
        }
        false
    }
}

fn hotspot() -> Value {
    json!({"ssid": "DIRECT-ab-Galaxy", "passphrase": "s3cret-pass", "frequency": 5745, "gateway": "192.168.49.1"})
}

fn link() -> WlanLink {
    WlanLink {
        interface_index: 31,
        address: Ipv4Addr::new(192, 168, 49, 23),
        prefix: 24,
        gateway: Ipv4Addr::new(192, 168, 49, 1),
        channel: 149,
    }
}

async fn until(what: impl Fn() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !what() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("in time");
}

/// A radio with one stick taken and AWDL on it, and the app that took it.
async fn with_awdl(fake: &Arc<FakeHardware>) -> (Arc<Radio>, Party) {
    let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
    let app = connect(&radio, false, true).await;
    let id = app.ask("adapters.list", Value::Null).await.unwrap()["adapters"][0]["id"].as_str().unwrap().to_string();
    app.ask("adapters.take", json!({ "id": id })).await.unwrap();
    app.ask("awdl.start", json!({"channel": 44})).await.unwrap();
    (radio, app)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_core_joins_awdl_pauses_and_comes_back_after() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, app) = with_awdl(&fake).await;
    let mut core = connect(&radio, true, true).await;
    assert_eq!(core.ask("wlan.join", hotspot()).await.unwrap()["state"], "joining");
    let (_, asked) = fake.wlan_join_asked().unwrap();
    assert_eq!(
        (asked.ssid.as_slice(), asked.passphrase.expose(), asked.channel),
        (&b"DIRECT-ab-Galaxy"[..], "s3cret-pass", Some(149))
    );
    assert_eq!(radio.awdl_status().state, AwdlState::Paused, "AWDL paused");
    // AWDL cannot start meanwhile.
    assert_eq!(app.ask("awdl.start", json!({"channel": 44})).await.unwrap_err().code, ErrorCode::Busy);
    fake.wlan_up(link());
    let up = core.status("up").await;
    assert_eq!(
        (up["ifIndex"].clone(), up["address"].clone(), up["prefix"].clone(), up["gateway"].clone()),
        (json!(31), json!("192.168.49.23"), json!(24), json!("192.168.49.1"))
    );
    // The log says the channel, never the network's name, the passphrase or the addresses.
    let log = serde_json::to_string(&radio.recent_logs()).unwrap();
    assert!(
        log.contains("channel 149") && !log.contains("DIRECT") && !log.contains("s3cret") && !log.contains("192.168"),
        "{log}"
    );
    core.ask("wlan.stop", Value::Null).await.unwrap();
    core.status("down").await;
    assert!(fake.wlan_join_asked().is_none());
    assert_eq!(radio.awdl_status().state, AwdlState::On, "AWDL back");
    assert_eq!(radio.awdl_status().channel, Some(44), "on its channel");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn awdl_looks_for_the_devices_again_after_a_join() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, app) = with_awdl(&fake).await;
    app.ask("awdl.stop", Value::Null).await.unwrap();
    app.ask("awdl.start", json!({})).await.unwrap();
    fake.move_awdl(149);
    radio.poll_peers();
    assert_eq!(radio.awdl_status().channel, Some(149));
    let core = connect(&radio, true, true).await;
    core.ask("wlan.join", hotspot()).await.unwrap();
    core.ask("wlan.stop", Value::Null).await.unwrap();
    assert_eq!(fake.awdl_asked(), Some(None), "no channel of its own");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_core_at_the_console_joins_and_one_owner_at_a_time() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, mut app) = with_awdl(&fake).await;
    assert_eq!(app.ask("wlan.join", hotspot()).await.unwrap_err().code, ErrorCode::Forbidden, "not the core");
    let away = connect(&radio, true, false).await;
    assert_eq!(away.ask("wlan.join", hotspot()).await.unwrap_err().code, ErrorCode::Forbidden, "not at the console");
    let core = connect(&radio, true, true).await;
    core.ask("wlan.join", hotspot()).await.unwrap();
    let other = connect(&radio, true, true).await;
    assert_eq!(other.ask("wlan.join", hotspot()).await.unwrap_err().code, ErrorCode::Busy);
    assert_eq!(other.ask("wlan.stop", Value::Null).await.unwrap_err().code, ErrorCode::Busy);
    // The status goes to the owner only.
    fake.wlan_up(link());
    assert!(!app.hears("wlan.status").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_join_ends_by_itself_and_with_its_owner() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, _app) = with_awdl(&fake).await;
    let mut core = connect(&radio, true, true).await;
    core.ask("wlan.join", hotspot()).await.unwrap();
    // By itself: the owner hears why, AWDL comes back.
    fake.wlan_down("BeaconLoss");
    assert_eq!(core.status("down").await["reason"], "BeaconLoss");
    until(|| radio.awdl_status().state == AwdlState::On).await;
    // With its owner: the client goes, the join ends.
    core.ask("wlan.join", hotspot()).await.unwrap();
    assert!(fake.wlan_join_asked().is_some());
    drop(core.stop.take());
    until(|| fake.wlan_join_asked().is_none() && radio.wlan_owner().is_none()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_needs_a_taken_stick() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
    let core = connect(&radio, true, true).await;
    assert_eq!(core.ask("wlan.join", hotspot()).await.unwrap_err().code, ErrorCode::NotTaken);
}

#[test]
fn join_requests_are_checked() {
    use crate::protocol::{parse_request, Call};
    let request = |params: Value| {
        parse_request(&json!({"kind": "request", "id": 1, "method": "wlan.join", "params": params}).to_string())
    };
    let Ok(parsed) = request(hotspot()) else { panic!("refused") };
    let Call::WlanJoin(join) = parsed.call else { panic!("not a join") };
    assert_eq!((join.channel, join.gateway), (Some(149), Ipv4Addr::new(192, 168, 49, 1)));
    assert!(!format!("{join:?}").contains("s3cret"), "the passphrase is never printed");
    let with = |key: &str, value: Value| {
        let mut params = hotspot();
        params[key] = value;
        request(params).map(|_| ()).map_err(|refused| refused.error.code)
    };
    let tab = format!("tab{}there!", '\t');
    for (key, value) in [
        ("ssid", json!("")),
        ("ssid", json!("x".repeat(33))),
        ("passphrase", json!("short")),
        ("passphrase", json!("a".repeat(64))),
        ("passphrase", json!(tab)),
        ("frequency", json!(2484)),
        ("frequency", json!(5955)),
        ("frequency", json!(2413)),
        ("gateway", json!("8.8.8.8")),
        ("gateway", json!("not an address")),
        ("gateway", json!(5)),
    ] {
        assert_eq!(with(key, value.clone()), Err(ErrorCode::InvalidRequest), "{key} {value}");
    }
    assert_eq!(with("frequency", json!(2437)), Ok(()));
    let mut extra = hotspot();
    extra["interface"] = json!("eth0");
    assert!(request(extra).is_err(), "unknown fields are refused");
}

#[tokio::test]
async fn the_core_s_hotspot_lets_it_in_until_it_closes_or_goes() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
    let address = json!({"address": "192.168.137.1"});
    // Only the core hosts a hotspot.
    let app = connect(&radio, false, true).await;
    assert_eq!(app.ask("hotspot.open", address.clone()).await.unwrap_err().code, ErrorCode::Forbidden);
    let core = connect(&radio, true, true).await;
    core.ask("hotspot.open", address.clone()).await.unwrap();
    assert_eq!(fake.hotspot(), Some(Ipv4Addr::new(192, 168, 137, 1)));
    // Another core's connection cannot take it over or close it.
    let other = connect(&radio, true, true).await;
    assert_eq!(other.ask("hotspot.open", address.clone()).await.unwrap_err().code, ErrorCode::Busy);
    assert_eq!(other.ask("hotspot.close", Value::Null).await.unwrap_err().code, ErrorCode::Busy);
    core.ask("hotspot.close", Value::Null).await.unwrap();
    assert_eq!(fake.hotspot(), None);
    // Open again, then the core goes without a word: the rule goes with it.
    core.ask("hotspot.open", address).await.unwrap();
    drop(core);
    until(|| fake.hotspot().is_none()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_s_end_reported_from_a_thread_of_the_machine_s_own_is_acted_on() {
    // The real machine reports from a join's consumer thread, outside the runtime: the owner still hears it, the join
    // is over, and AWDL comes back.
    let fake = Arc::new(FakeHardware::with_one_stick());
    let (radio, _app) = with_awdl(&fake).await;
    let mut core = connect(&radio, true, true).await;
    core.ask("wlan.join", hotspot()).await.unwrap();
    let machine = fake.clone();
    std::thread::spawn(move || {
        machine.wlan_up(link());
        machine.wlan_down("BeaconLoss");
    })
    .join()
    .unwrap();
    core.status("up").await;
    assert_eq!(core.status("down").await["reason"], "BeaconLoss");
    until(|| radio.wlan_owner().is_none() && radio.awdl_status().state == AwdlState::On).await;
}
