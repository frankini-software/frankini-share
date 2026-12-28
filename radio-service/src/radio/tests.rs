// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::fake::FakeHardware;
use crate::hardware::{Addresses, AwdlLink, DebugControls, MemoryStore};
use crate::protocol::Part;

fn radio_with(fake: Arc<FakeHardware>, store: Arc<MemoryStore>) -> Arc<Radio> {
    Radio::new(fake, Box::new(store))
}

fn one_stick() -> (Arc<FakeHardware>, Arc<MemoryStore>, Arc<Radio>) {
    let fake = Arc::new(FakeHardware::with_one_stick());
    let store = Arc::new(MemoryStore::default());
    let radio = radio_with(fake.clone(), store.clone());
    (fake, store, radio)
}

/// A client of the service, by its id; its own events go nowhere.
fn client(id: u64) -> ClientHandle {
    ClientHandle::new(id, tokio::sync::mpsc::channel(16).0)
}

fn id_of(adapter: &Adapter) -> AdapterId {
    AdapterId::parse(&adapter.id).unwrap()
}

/// The events received so far, by name.
fn drain(events: &mut broadcast::Receiver<Event>) -> Vec<Event> {
    let mut all = Vec::new();
    while let Ok(event) = events.try_recv() {
        all.push(event);
    }
    all
}

#[tokio::test]
async fn a_free_stick_is_taken_and_released() {
    let (_fake, store, radio) = one_stick();
    let list = radio.adapters();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].state, AdapterState::Free);
    assert_eq!(list[0].name, "TP-Link Archer TX10UB Nano");
    let id = id_of(&list[0]);

    let mut events = radio.subscribe();
    let list = radio.take(&id).await.unwrap();
    assert_eq!(list[0].state, AdapterState::Ours);
    assert_eq!(store.load().len(), 1);
    assert!(drain(&mut events).iter().any(|e| e.name == "adapters.changed"));
    // Taking it again changes nothing.
    assert_eq!(radio.take(&id).await.unwrap(), list);

    let list = radio.release(&id).await.unwrap();
    assert_eq!(list[0].state, AdapterState::Free);
    assert!(store.load().is_empty());
    assert_eq!(radio.release(&id).await.unwrap_err().code, ErrorCode::NotTaken);
}

#[tokio::test]
async fn a_stick_plugged_in_is_announced_once() {
    let (fake, _store, radio) = one_stick();
    let mut events = radio.subscribe();
    radio.debug_plug(Model::Ma60xnb).unwrap();
    let seen = drain(&mut events);
    let found: Vec<_> = seen.iter().filter(|e| e.name == "adapter.found").collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].data["model"], "ma60xnb");
    assert_eq!(found[0].data["state"], "free");
    // A refresh with nothing new announces nothing.
    radio.refresh();
    assert!(drain(&mut events).is_empty());
    assert_eq!(fake.scan().unwrap().len(), 2);
}

/// A stick is listed and announced with the radios its model has: a Wi-Fi-only one with no Bluetooth part.
#[tokio::test]
async fn sticks_are_listed_with_their_parts() {
    let (_fake, _store, radio) = one_stick();
    let mut events = radio.subscribe();
    radio.debug_plug(Model::T3u).unwrap();
    let found: Vec<_> = drain(&mut events).into_iter().filter(|e| e.name == "adapter.found").collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].data["model"], "t3u");
    assert_eq!(found[0].data["parts"], json!(["wifi"]));
    assert!(found[0].data.get("bluetooth").is_none());
    let list = radio.adapters();
    let both = list.iter().find(|a| a.model == Model::Tx10ub).unwrap();
    assert_eq!(both.parts, [Part::Wifi, Part::Bluetooth]);
    let wifi_only = list.iter().find(|a| a.model == Model::T3u).unwrap();
    assert_eq!(wifi_only.parts, [Part::Wifi]);
    assert_eq!(wifi_only.bluetooth, None);
}

/// Taking a stick says its Bluetooth stays with Windows only when it has a Bluetooth part.
#[tokio::test]
async fn only_a_stick_with_bluetooth_says_where_its_bluetooth_stays() {
    let (fake, _store, radio) = one_stick();
    // Windows keeps every Bluetooth part it is asked for.
    fake.keep_bluetooth_with_windows();
    radio.debug_plug(Model::T3u).unwrap();
    let of = |model: Model| id_of(&radio.adapters().into_iter().find(|a| a.model == model).unwrap());
    radio.take(&of(Model::T3u)).await.unwrap();
    let stays =
        |radio: &Radio| radio.recent_logs().into_iter().filter(|l| l.message.contains("its Bluetooth stays")).count();
    assert_eq!(stays(&radio), 0, "the T3U has no Bluetooth part");
    radio.take(&of(Model::Tx10ub)).await.unwrap();
    assert_eq!(stays(&radio), 1, "the TX10UB's Bluetooth part stays with Windows");
}

#[tokio::test]
async fn ids_that_name_nothing_are_refused() {
    let (_fake, _store, radio) = one_stick();
    let stranger = AdapterId::of_instance("USB\\VID_1234&PID_5678\\X");
    assert_eq!(radio.take(&stranger).await.unwrap_err().code, ErrorCode::UnknownAdapter);
    assert_eq!(radio.release(&stranger).await.unwrap_err().code, ErrorCode::UnknownAdapter);
}

#[tokio::test]
async fn awdl_needs_a_taken_stick_and_stops_when_it_goes() {
    let (fake, _store, radio) = one_stick();
    assert_eq!(radio.awdl_start(&client(1), Some(44)).await.unwrap_err().code, ErrorCode::NotTaken);
    let id = id_of(&radio.adapters()[0]);
    radio.take(&id).await.unwrap();

    let mut events = radio.subscribe();
    let status = radio.awdl_start(&client(1), Some(44)).await.unwrap();
    assert_eq!(status.state, AwdlState::On);
    assert_eq!(status.channel, Some(44));
    assert_eq!(status.interface_index, Some(99));
    assert!(status.address.as_deref().unwrap().starts_with("fe80::"));
    let names: Vec<_> = drain(&mut events).into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"awdl.status"));
    // Driven once, the stick's MAC is known.
    assert!(radio.adapters()[0].wifi_mac.is_some());

    radio.debug_peers(3).unwrap();
    assert_eq!(radio.awdl_peers().len(), 3);
    assert!(drain(&mut events)
        .iter()
        .any(|e| e.name == "awdl.peers" && e.data["peers"].as_array().unwrap().len() == 3));
    // The log says how many, and no address.
    let logged: Vec<String> = radio.recent_logs().into_iter().map(|l| l.message).collect();
    assert!(logged.iter().any(|m| m == "AWDL: 3 peer(s) in range"), "{logged:?}");
    assert!(logged.iter().all(|m| !m.contains("02:A1:D0")));
    // awdl0's traffic: logged as soon as peers are around (nothing yet), then at most once a period, when it changed.
    let traffic = |to: u64| crate::hardware::AwdlCounters {
        to_air: crate::link::Traffic {
            packets: to,
            mdns: 2,
            airdrop: 0,
            airdrop_bytes: 0,
            airdrop_syn: 0,
            airdrop_syn_ack: 1,
        },
        from_air: crate::link::Traffic {
            packets: 5,
            mdns: 3,
            airdrop: 1,
            airdrop_bytes: 1500 * to,
            airdrop_syn: 2,
            airdrop_syn_ack: 0,
        },
        dropped: 0,
        worker_dropped_to_air: 1,
        worker_dropped_from_air: 0,
    };
    let lines =
        |radio: &Radio| radio.recent_logs().into_iter().filter(|l| l.message.starts_with("awdl0 traffic")).count();
    assert_eq!(lines(&radio), 1, "the first, when the peers came");
    let start = std::time::Instant::now();
    fake.set_traffic(traffic(10));
    radio.report_traffic(start + Duration::from_secs(5));
    assert_eq!(lines(&radio), 1, "not before the period");
    radio.report_traffic(start + TRAFFIC_PERIOD);
    assert_eq!(lines(&radio), 2);
    assert!(radio.recent_logs().iter().any(|l| l.message
        == "awdl0 traffic: to AWDL 10 packet(s) (mDNS 2, AirDrop TCP 0), from AWDL 5 (mDNS 3, AirDrop TCP 1), dropped 0 (worker: 1 to AWDL, 0 from AWDL); AirDrop bytes to AWDL 0 (0.0 Mbit/s), from AWDL 15000 (0.0 Mbit/s); AirDrop connections asked from AWDL 2, accepted to AWDL 1"));
    radio.report_traffic(start + TRAFFIC_PERIOD * 3);
    assert_eq!(lines(&radio), 2, "nothing changed");
    fake.set_traffic(traffic(11));
    radio.report_traffic(start + TRAFFIC_PERIOD * 4);
    assert_eq!(lines(&radio), 3);

    radio.debug_unplug(&id).unwrap();
    let status = radio.awdl_status();
    assert_eq!(status.state, AwdlState::Failed);
    assert_eq!(status.error.unwrap().code, ErrorCode::Unplugged);
    assert!(radio.awdl_peers().is_empty());
    assert_eq!(radio.adapters()[0].state, AdapterState::Unplugged);
}

#[tokio::test]
async fn awdl_that_stops_by_itself_is_reported() {
    let (fake, _store, radio) = one_stick();
    let id = id_of(&radio.adapters()[0]);
    radio.take(&id).await.unwrap();
    radio.awdl_start(&client(1), Some(44)).await.unwrap();
    radio.debug_peers(2).unwrap();
    let mut events = radio.subscribe();
    fake.fail_awdl("the AWDL worker ended");
    radio.poll_peers();
    let status = radio.awdl_status();
    assert_eq!(status.state, AwdlState::Failed);
    assert_eq!(status.error.unwrap().message, "the AWDL worker ended");
    assert!(radio.awdl_peers().is_empty());
    let names: Vec<_> = drain(&mut events).into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"awdl.status") && names.contains(&"awdl.peers"));
    // It can be started again.
    assert_eq!(radio.awdl_start(&client(1), Some(44)).await.unwrap().state, AwdlState::On);
}

#[tokio::test]
async fn awdl_s_move_to_another_channel_is_told_once() {
    let (fake, _store, radio) = one_stick();
    let id = id_of(&radio.adapters()[0]);
    radio.take(&id).await.unwrap();
    let before = radio.awdl_start(&client(1), None).await.unwrap();
    assert_eq!(before.channel, Some(44), "it starts there");
    let mut events = radio.subscribe();
    fake.move_awdl(149);
    radio.poll_peers();
    radio.poll_peers();
    assert_eq!(radio.awdl_status(), AwdlStatus { channel: Some(149), ..before });
    let told = drain(&mut events).into_iter().filter(|e| e.name == "awdl.status").count();
    assert_eq!(told, 1);
    // Stopped and started again, it starts over.
    radio.awdl_stop(&client(1)).await.unwrap();
    assert_eq!(radio.awdl_start(&client(1), None).await.unwrap().channel, Some(44));
    radio.poll_peers();
    assert_eq!(radio.awdl_status().channel, Some(44));
}

#[tokio::test]
async fn releasing_the_awdl_stick_stops_awdl_first() {
    let (_fake, _store, radio) = one_stick();
    let id = id_of(&radio.adapters()[0]);
    radio.take(&id).await.unwrap();
    radio.awdl_start(&client(1), Some(6)).await.unwrap();
    radio.release(&id).await.unwrap();
    assert_eq!(radio.awdl_status().state, AwdlState::Off);
}

#[tokio::test]
async fn an_unplugged_stick_is_forgotten_on_release() {
    let (_fake, store, radio) = one_stick();
    let id = id_of(&radio.adapters()[0]);
    radio.take(&id).await.unwrap();
    radio.debug_unplug(&id).unwrap();
    assert_eq!(radio.adapters()[0].state, AdapterState::Unplugged);
    assert_eq!(radio.take(&id).await.unwrap_err().code, ErrorCode::Unplugged);
    assert!(radio.release(&id).await.unwrap().is_empty());
    assert!(store.load().is_empty());
}

#[tokio::test]
async fn a_failed_bind_is_shown_and_nothing_is_remembered() {
    let (fake, store, radio) = one_stick();
    let id = id_of(&radio.adapters()[0]);
    fake.fail_next_bind();
    assert_eq!(radio.take(&id).await.unwrap_err().code, ErrorCode::Failed);
    let shown = &radio.adapters()[0];
    assert_eq!(shown.state, AdapterState::Free);
    assert_eq!(shown.problem, Some(Problem::DriverFailed));
    assert!(store.load().is_empty());
    // The next try works and clears the problem.
    let list = radio.take(&id).await.unwrap();
    assert_eq!(list[0].problem, None);
}

#[tokio::test]
async fn taken_sticks_stay_taken_across_restarts() {
    let (fake, store, radio) = one_stick();
    let id = id_of(&radio.adapters()[0]);
    radio.take(&id).await.unwrap();
    drop(radio);
    let again = radio_with(fake, store);
    assert_eq!(again.adapters()[0].state, AdapterState::Ours);
}

/// A machine whose bind takes a while, to see a second change refused meanwhile.
struct Slow(FakeHardware);

impl Hardware for Slow {
    fn kind(&self) -> &'static str {
        "fake"
    }
    fn scan(&self) -> Result<Vec<Seen>, HwError> {
        self.0.scan()
    }
    fn bind(&self, instance: &str) -> Result<(), HwError> {
        std::thread::sleep(Duration::from_millis(300));
        self.0.bind(instance)
    }
    fn unbind(&self, instance: &str) -> Result<(), HwError> {
        self.0.unbind(instance)
    }
    fn awdl_start(&self, instance: &str, channel: Option<u8>) -> Result<AwdlLink, HwError> {
        self.0.awdl_start(instance, channel)
    }
    fn awdl_stop(&self) -> Result<(), HwError> {
        self.0.awdl_stop()
    }
    fn awdl_peers(&self) -> Vec<AwdlPeer> {
        self.0.awdl_peers()
    }
}

/// A machine whose sticks are always in use when their address is asked for, and whose next scan may answer late.
struct Awkward {
    fake: FakeHardware,
    late_scan: Mutex<Duration>,
    reads: AtomicUsize,
}

impl Awkward {
    fn with_one_stick() -> Arc<Awkward> {
        let (late_scan, reads) = (Mutex::new(Duration::ZERO), AtomicUsize::new(0));
        Arc::new(Awkward { fake: FakeHardware::with_one_stick(), late_scan, reads })
    }
}

impl Hardware for Awkward {
    fn kind(&self) -> &'static str {
        "fake"
    }
    fn scan(&self) -> Result<Vec<Seen>, HwError> {
        let seen = self.fake.scan();
        let late = std::mem::take(&mut *self.late_scan.lock().unwrap());
        std::thread::sleep(late);
        seen
    }
    fn bind(&self, instance: &str) -> Result<(), HwError> {
        self.fake.bind(instance)
    }
    fn unbind(&self, instance: &str) -> Result<(), HwError> {
        self.fake.unbind(instance)
    }
    fn read_mac(&self, _instance: &str) -> Result<[u8; 6], HwError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Err(HwError::new(ErrorCode::Busy, "the stick's Wi-Fi is in use"))
    }
    fn awdl_start(&self, instance: &str, channel: Option<u8>) -> Result<AwdlLink, HwError> {
        self.fake.awdl_start(instance, channel)
    }
    fn awdl_stop(&self) -> Result<(), HwError> {
        self.fake.awdl_stop()
    }
    fn awdl_peers(&self) -> Vec<AwdlPeer> {
        self.fake.awdl_peers()
    }
}

#[test]
fn a_late_scan_does_not_replace_a_newer_one() {
    let machine = Awkward::with_one_stick();
    let radio = Radio::new(machine.clone(), Box::new(MemoryStore::default()));
    *machine.late_scan.lock().unwrap() = Duration::from_millis(300);
    std::thread::scope(|scope| {
        scope.spawn(|| radio.refresh());
        std::thread::sleep(Duration::from_millis(100));
        // A stick arrives after the first scan looked, before its answer is used.
        machine.fake.plug(Model::T3u);
        radio.refresh();
    });
    assert_eq!(radio.adapters().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn sticks_in_use_are_asked_again_by_one_refresh_however_many_found_them_so() {
    let machine = Awkward::with_one_stick();
    let radio = Radio::new(machine.clone(), Box::new(MemoryStore::default()));
    radio.take(&id_of(&radio.adapters()[0])).await.unwrap();
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        radio.refresh();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let asked = machine.reads.load(Ordering::SeqCst);
    assert!(asked >= 4, "{asked}");
    tokio::time::sleep(MAC_RETRY).await;
    assert_eq!(machine.reads.load(Ordering::SeqCst), asked + 1);
}

/// The service's stop, given `limit` and timed; it comes while the change started by `change` runs.
async fn stop_during<T: Send + 'static>(
    radio: &Arc<Radio>,
    limit: Duration,
    change: impl std::future::Future<Output = T> + Send + 'static,
) -> (Duration, tokio::task::JoinHandle<T>) {
    let changing = tokio::spawn(change);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    radio.shut_down(limit).await;
    (started.elapsed(), changing)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_gives_up_a_stick_being_brought_up() {
    let (fake, _store, radio) = one_stick();
    radio.take(&id_of(&radio.adapters()[0])).await.unwrap();
    fake.slow_awdl(Duration::from_secs(60));
    let starting = radio.clone();
    let (took, start) =
        stop_during(&radio, STOP_TIME, async move { starting.awdl_start(&client(1), Some(44)).await }).await;
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_eq!(start.await.unwrap().unwrap_err().code, ErrorCode::Unavailable);
    assert_eq!(radio.awdl_status().state, AwdlState::Off);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_does_not_wait_for_a_change_that_cannot_be_given_up() {
    let (fake, _store, radio) = one_stick();
    fake.slow_binds(Duration::from_secs(4));
    let limit = Duration::from_secs(1);
    let (id, taking) = (id_of(&radio.adapters()[0]), radio.clone());
    let (took, _take) = stop_during(&radio, limit, async move { taking.take(&id).await }).await;
    assert!(took >= limit && took < limit * 2, "{took:?}");
}

#[tokio::test]
async fn a_stop_ends_a_join_without_bringing_awdl_back() {
    let (fake, _store, radio) = one_stick();
    radio.take(&id_of(&radio.adapters()[0])).await.unwrap();
    radio.awdl_start(&client(1), Some(44)).await.unwrap();
    let request = crate::hardware::WlanRequest {
        ssid: b"net".to_vec(),
        passphrase: crate::link::Passphrase::new("12345678".into()),
        channel: Some(149),
        gateway: std::net::Ipv4Addr::new(192, 168, 49, 1),
    };
    radio.wlan_join(&client(1), true, request).await.unwrap();
    assert!(fake.wlan_join_asked().is_some());
    radio.shut_down(STOP_TIME).await;
    assert!(fake.wlan_join_asked().is_none());
    assert_eq!((radio.wlan_owner(), radio.awdl_status().state), (None, AwdlState::Off));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_asked_meanwhile_wait_their_turn_and_run_in_order() {
    let radio = Radio::new(Arc::new(Slow(FakeHardware::with_one_stick())), Box::new(MemoryStore::default()));
    let id = id_of(&radio.adapters()[0]);
    let spawn_take = |radio: Arc<Radio>, id: AdapterId| tokio::spawn(async move { radio.take(&id).await });
    let first = spawn_take(radio.clone(), id.clone());
    // While the first take runs, a second take, an AWDL start and a release are asked, in this order.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let second = spawn_take(radio.clone(), id.clone());
    tokio::time::sleep(Duration::from_millis(20)).await;
    let awdl = {
        let radio = radio.clone();
        tokio::spawn(async move { radio.awdl_start(&client(1), Some(44)).await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    let release = {
        let radio = radio.clone();
        let id = id.clone();
        tokio::spawn(async move { radio.release(&id).await })
    };
    // None of them is refused: each runs after the one before.
    assert_eq!(first.await.unwrap().unwrap()[0].state, AdapterState::Ours);
    assert_eq!(second.await.unwrap().unwrap()[0].state, AdapterState::Ours, "taken already: nothing more");
    assert_eq!(awdl.await.unwrap().unwrap().state, AwdlState::On, "on the stick the takes left taken");
    assert_eq!(release.await.unwrap().unwrap()[0].state, AdapterState::Free, "after AWDL, which it stopped");
    assert_eq!(radio.awdl_status().state, AwdlState::Off);
}

#[tokio::test]
async fn a_stick_seen_late_is_looked_for_again_before_it_is_called_absent() {
    let (fake, _store, radio) = one_stick();
    // The machine has the stick, the list read before does not (it was listed again after a driver change).
    let id = id_of(&radio.adapters()[0]);
    radio.lock().seen.clear();
    assert!(!radio.is_plugged(&radio.resolve(&id).unwrap()));
    assert_eq!(radio.take(&id).await.unwrap()[0].state, AdapterState::Ours);
    drop(fake);
}

#[tokio::test]
async fn awdl_runs_on_the_most_capable_stick_and_does_not_move() {
    let fake = Arc::new(FakeHardware::default());
    let radio = radio_with(fake.clone(), Arc::new(MemoryStore::default()));
    radio.debug_plug(Model::Esp32).unwrap();
    radio.debug_plug(Model::Tx10ub).unwrap();
    for adapter in radio.adapters() {
        radio.take(&id_of(&adapter)).await.unwrap();
    }
    radio.awdl_start(&client(1), Some(44)).await.unwrap();
    let on = fake.awdl_instance().unwrap();
    assert_eq!(Model::of_instance(&on), Some(Model::Tx10ub), "the TX10UB before the ESP32 board");
    // A more capable stick taken later: AWDL stays where it runs, and a start changes nothing.
    radio.debug_plug(Model::T3u).unwrap();
    let t3u = radio.adapters().into_iter().find(|a| a.model == Model::T3u).unwrap();
    radio.take(&id_of(&t3u)).await.unwrap();
    radio.awdl_start(&client(2), Some(44)).await.unwrap();
    assert_eq!(fake.awdl_instance().unwrap(), on, "no silent move");
    // Started again, it goes to the most capable one.
    radio.awdl_stop(&client(1)).await.unwrap();
    radio.awdl_stop(&client(2)).await.unwrap();
    radio.awdl_start(&client(1), Some(44)).await.unwrap();
    assert_eq!(Model::of_instance(&fake.awdl_instance().unwrap()), Some(Model::T3u));
    assert!(radio.recent_logs().iter().any(|l| l.message.starts_with("AWDL on channel 44, on TP-Link Archer T3U")));
}

#[tokio::test]
async fn a_stick_that_cannot_start_awdl_leaves_it_to_the_next() {
    let fake = Arc::new(FakeHardware::default());
    let radio = radio_with(fake.clone(), Arc::new(MemoryStore::default()));
    radio.debug_plug(Model::Esp32).unwrap();
    radio.debug_plug(Model::T3u).unwrap();
    for adapter in radio.adapters() {
        radio.take(&id_of(&adapter)).await.unwrap();
    }
    fake.refuse_awdl_on(Model::T3u);
    let status = radio.awdl_start(&client(1), Some(44)).await.unwrap();
    assert_eq!(status.state, AwdlState::On);
    assert_eq!(Model::of_instance(&fake.awdl_instance().unwrap()), Some(Model::Esp32));
    let logged: Vec<String> = radio.recent_logs().into_iter().map(|l| l.message).collect();
    assert!(
        logged
            .iter()
            .any(|m| m.starts_with("AWDL did not start on TP-Link Archer T3U") && m.ends_with("trying ESP32 radio")),
        "{logged:?}"
    );
    // On both: the first failure is the answer, with its code.
    fake.refuse_awdl_on(Model::Esp32);
    radio.awdl_stop(&client(1)).await.unwrap();
    let error = radio.awdl_start(&client(1), Some(44)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StickTimeout);
    assert_eq!(radio.awdl_status().state, AwdlState::Failed);
}

#[tokio::test]
async fn awdl_stops_when_the_last_client_that_wants_it_stops_or_goes() {
    let (_fake, _store, radio) = one_stick();
    let id = id_of(&radio.adapters()[0]);
    radio.take(&id).await.unwrap();
    radio.awdl_start(&client(1), Some(44)).await.unwrap();
    radio.awdl_start(&client(2), Some(44)).await.unwrap();
    // One stops: the other still wants it.
    assert_eq!(radio.awdl_stop(&client(1)).await.unwrap().state, AwdlState::On);
    // A stop from a client that never asked changes nothing either.
    assert_eq!(radio.awdl_stop(&client(9)).await.unwrap().state, AwdlState::On);
    // The last one goes away without a word: AWDL stops.
    radio.client_gone(2);
    for _ in 0..100 {
        if radio.awdl_status().state == AwdlState::Off {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(radio.awdl_status().state, AwdlState::Off);
    assert!(radio.recent_logs().iter().any(|l| l.message == "AWDL stopped (no client wants it any more)"));
}

#[test]
fn the_log_keeps_the_latest_lines_only() {
    let (_fake, _store, radio) = one_stick();
    for i in 0..(LOG_KEPT + 10) {
        radio.log(Level::Info, format!("line {i}"));
    }
    let logs = radio.recent_logs();
    assert_eq!(logs.len(), LOG_KEPT);
    assert_eq!(logs.last().unwrap().message, format!("line {}", LOG_KEPT + 9));
}

#[test]
fn the_system_machine_has_no_debug_controls() {
    let radio = Radio::new(Arc::new(Slow(FakeHardware::with_one_stick())), Box::new(MemoryStore::default()));
    assert_eq!(radio.debug_plug(Model::Tx10ub).unwrap_err().code, ErrorCode::UnknownMethod);
}

/// A machine that tells what it did by itself (the system one: a stick switched out of its driver-CD mode).
struct Telling(FakeHardware, std::sync::Mutex<Option<crate::hardware::Notices>>);

impl Hardware for Telling {
    fn kind(&self) -> &'static str {
        "fake"
    }
    fn scan(&self) -> Result<Vec<Seen>, HwError> {
        self.0.scan()
    }
    fn bind(&self, instance: &str) -> Result<(), HwError> {
        self.0.bind(instance)
    }
    fn unbind(&self, instance: &str) -> Result<(), HwError> {
        self.0.unbind(instance)
    }
    fn awdl_start(&self, instance: &str, channel: Option<u8>) -> Result<AwdlLink, HwError> {
        self.0.awdl_start(instance, channel)
    }
    fn awdl_stop(&self) -> Result<(), HwError> {
        self.0.awdl_stop()
    }
    fn awdl_peers(&self) -> Vec<AwdlPeer> {
        self.0.awdl_peers()
    }
    fn set_notices(&self, notices: crate::hardware::Notices) {
        *self.1.lock().unwrap() = Some(notices);
    }
}

#[test]
fn what_the_machine_does_by_itself_goes_into_the_log() {
    let machine = Arc::new(Telling(FakeHardware::with_one_stick(), std::sync::Mutex::new(None)));
    let radio = Radio::new(machine.clone(), Box::new(MemoryStore::default()));
    let notices = machine.1.lock().unwrap().clone().expect("the radio gave the machine its log");
    notices(Level::Warn, "a stick in its driver-CD mode could not be switched: why".into());
    assert_eq!(radio.recent_logs().last().unwrap().message, "a stick in its driver-CD mode could not be switched: why");
    // Once the radio is gone, a late notice goes nowhere.
    drop(radio);
    notices(Level::Info, "late".into());
}

#[tokio::test]
async fn a_stick_taken_shows_its_address_without_running_awdl() {
    let (_fake, _store, radio) = one_stick();
    let id = id_of(&radio.adapters()[0]);
    assert!(radio.adapters()[0].wifi_mac.is_none());
    radio.take(&id).await.unwrap();
    // The read runs off the async threads; the list shows the address once it is done.
    for _ in 0..50 {
        if radio.adapters()[0].wifi_mac.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(radio.adapters()[0].wifi_mac.is_some(), "{:?}", radio.adapters()[0]);
    assert_eq!(radio.awdl_status().state, AwdlState::Off);
}

/// Waits, up to a second, until `done` holds.
async fn until(mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    done()
}

/// The only stick taken, with the addresses it is known by.
fn only_taken(store: &MemoryStore) -> Option<(String, Addresses)> {
    let taken = store.load();
    (taken.len() == 1).then(|| taken.into_iter().next()).flatten()
}

/// One stick taken, its Wi-Fi address learnt: its instance.
async fn taken_and_known(store: &MemoryStore, radio: &Radio) -> String {
    let id = id_of(&radio.adapters()[0]);
    radio.take(&id).await.unwrap();
    assert!(until(|| only_taken(store).is_some_and(|(_, a)| a.wifi_mac.is_some())).await, "{:?}", store.load());
    only_taken(store).unwrap().0
}

#[tokio::test]
async fn a_taken_stick_plugged_into_another_port_stays_taken() {
    let (fake, store, radio) = one_stick();
    let old = taken_and_known(&store, &radio).await;
    let known = store.load()[&old];
    let mut events = radio.subscribe();
    let moved = fake.move_to_another_port(&old, true).unwrap();
    radio.refresh();
    assert!(until(|| only_taken(&store).is_some_and(|(i, _)| i == moved)).await, "{:?}", store.load());
    assert_eq!(store.load()[&moved].wifi_mac, known.wifi_mac);
    // The old instance is forgotten: one stick, in use here.
    assert!(until(|| radio.adapters().len() == 1 && radio.adapters()[0].state == AdapterState::Ours).await);
    assert_eq!(radio.adapters()[0].id, AdapterId::of_instance(&moved).as_str());
    let events = drain(&mut events);
    assert!(!events.iter().any(|e| e.name == "adapter.found"), "{events:?}");
}

#[tokio::test]
async fn a_moved_stick_is_found_by_its_bluetooth_address_too() {
    let (fake, store, radio) = one_stick();
    // Its Bluetooth part stays on Windows' driver, which knows its address.
    fake.keep_bluetooth_with_windows();
    let old = taken_and_known(&store, &radio).await;
    assert!(store.load()[&old].bluetooth.is_some());
    // Plugged into another port, its Wi-Fi part gets no driver: only Windows' Bluetooth address tells it.
    let moved = fake.move_to_another_port(&old, false).unwrap();
    radio.refresh();
    assert!(until(|| only_taken(&store).is_some_and(|(i, _)| i == moved)).await, "{:?}", store.load());
    assert!(until(|| radio.adapters()[0].state == AdapterState::Ours).await);
}

#[tokio::test]
async fn a_moved_stick_is_found_after_a_restart() {
    let (fake, store, radio) = one_stick();
    let old = taken_and_known(&store, &radio).await;
    drop(radio);
    let moved = fake.move_to_another_port(&old, true).unwrap();
    let again = radio_with(fake, store.clone());
    assert!(until(|| only_taken(&store).is_some_and(|(i, _)| i == moved)).await, "{:?}", store.load());
    assert!(until(|| again.adapters().len() == 1 && again.adapters()[0].state == AdapterState::Ours).await);
}

#[tokio::test]
async fn a_released_stick_stays_released_wherever_it_is_plugged_in() {
    let (fake, store, radio) = one_stick();
    let old = taken_and_known(&store, &radio).await;
    radio.release(&AdapterId::of_instance(&old)).await.unwrap();
    assert!(store.load().is_empty());
    let mut events = radio.subscribe();
    fake.move_to_another_port(&old, true).unwrap();
    radio.refresh();
    // Its address is read (it is on our driver), and nothing is taken for it.
    assert!(until(|| radio.adapters().iter().any(|a| a.wifi_mac.is_some())).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(store.load().is_empty());
    assert!(radio.adapters().iter().all(|a| a.state == AdapterState::Free));
    assert!(drain(&mut events).iter().any(|e| e.name == "adapter.found"));
}

#[tokio::test]
async fn two_sticks_with_a_taken_stick_s_address_are_neither_taken() {
    let (fake, store, radio) = one_stick();
    let old = taken_and_known(&store, &radio).await;
    let first = fake.move_to_another_port(&old, true).unwrap();
    fake.plug_twin(&first).unwrap();
    radio.refresh();
    let said = |radio: &Radio| radio.recent_logs().iter().any(|l| l.message.contains("more than one stick"));
    assert!(until(|| said(&radio)).await, "{:?}", radio.recent_logs());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(store.load().keys().collect::<Vec<_>>(), [&old]);
    let shown = radio.adapters();
    assert_eq!(shown.iter().filter(|a| a.state == AdapterState::Free).count(), 2, "{shown:?}");
    // Said once, not at every refresh.
    radio.refresh();
    let count = radio.recent_logs().iter().filter(|l| l.message.contains("more than one stick")).count();
    assert_eq!(count, 1);
    // The log names the model, never the address.
    let mac = mac_text(store.load()[&old].wifi_mac.unwrap());
    assert!(radio.recent_logs().iter().all(|l| !l.message.contains(&mac)));
}

#[tokio::test]
async fn a_moved_stick_taken_by_hand_replaces_its_old_instance() {
    let (fake, store, radio) = one_stick();
    let old = taken_and_known(&store, &radio).await;
    // No driver on either part at the new port: nothing tells it is the same stick until it is taken.
    let moved = fake.move_to_another_port(&old, false).unwrap();
    fake.bluetooth_without_driver(&moved);
    radio.refresh();
    assert_eq!(radio.adapters().len(), 2);
    radio.take(&AdapterId::of_instance(&moved)).await.unwrap();
    assert!(until(|| only_taken(&store).is_some_and(|(i, _)| i == moved)).await, "{:?}", store.load());
    assert!(until(|| radio.adapters().len() == 1).await, "{:?}", radio.adapters());
}

/// Sticks that keep the chip maker's default serial number share one name in Windows: another one plugged in under a
/// taken stick's name is not taken (it is announced and waits for a choice), and taking it keeps its own address.
#[tokio::test]
async fn another_stick_under_a_taken_sticks_name_is_not_taken() {
    let (fake, store, radio) = one_stick();
    let name = taken_and_known(&store, &radio).await;
    let first = store.load()[&name].wifi_mac;
    let id = AdapterId::of_instance(&name);
    let debug: &dyn DebugControls = fake.as_ref();
    assert!(debug.unplug(&name));
    radio.refresh();
    let mut events = radio.subscribe();
    assert!(fake.plug_another_under(&name));
    radio.refresh();
    assert!(until(|| radio.adapters().iter().any(|a| a.state == AdapterState::Free)).await, "{:?}", radio.adapters());
    assert_eq!(radio.awdl_start(&client(1), Some(44)).await.unwrap_err().code, ErrorCode::NotTaken);
    assert_eq!(radio.release(&id).await.unwrap_err().code, ErrorCode::NotTaken);
    assert!(until(|| drain(&mut events).iter().any(|e| e.name == "adapter.found")).await);
    // The taken stick is still known by its own address until the other is taken.
    assert_eq!(store.load()[&name].wifi_mac, first);
    radio.take(&id).await.unwrap();
    assert!(until(|| store.load()[&name].wifi_mac.is_some_and(|mac| Some(mac) != first)).await, "{:?}", store.load());
    assert_eq!(radio.adapters()[0].state, AdapterState::Ours);
}

/// The taken stick itself, plugged in again, is taken as before once its address is read, without being announced.
#[tokio::test]
async fn a_taken_stick_plugged_in_again_is_still_taken() {
    let (fake, store, radio) = one_stick();
    let name = taken_and_known(&store, &radio).await;
    let debug: &dyn DebugControls = fake.as_ref();
    assert!(debug.unplug(&name));
    radio.refresh();
    let mut events = radio.subscribe();
    assert!(fake.plug_back(&name));
    radio.refresh();
    let status = radio.awdl_start(&client(1), Some(44)).await.unwrap();
    assert_eq!(status.state, AwdlState::On);
    assert_eq!(radio.adapters()[0].state, AdapterState::Ours);
    let events = drain(&mut events);
    assert!(!events.iter().any(|e| e.name == "adapter.found"), "{events:?}");
}
