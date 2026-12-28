// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The service's state: which sticks it has taken, what the clients are shown, and AWDL. Every rule about what may
//! be done lives here, above the [`Hardware`], so that the fake machine and the real one follow the same ones:
//!
//! - one change at a time (take, release, AWDL start or stop, the stick's Bluetooth and Wi-Fi joins): a change asked
//!   meanwhile waits for the ones before it and runs after them, in the order asked;
//! - only a plugged stick can be taken; taking a stick already taken changes nothing;
//! - a taken stick is known by its instance and by its addresses (its Wi-Fi MAC, its Bluetooth address) once learnt:
//!   a taken stick plugged into another USB port, which Windows lists as another instance, is taken again through
//!   [`Radio::take`]'s path when one plugged stick alone has its address, and its old instance is forgotten. Never by
//!   USB id; when two sticks have that address, neither is taken. A released stick is forgotten with its addresses,
//!   so it stays released wherever it is plugged in;
//! - releasing a stick that runs AWDL stops AWDL first; releasing an unplugged stick forgets it (Windows keeps the
//!   binding of an absent device, which then shows as free when it comes back);
//! - AWDL runs on one taken, plugged stick: the most capable one ([`Model::awdl_preference`]), the next one when it
//!   cannot start there, each failure said in the log; once on, it stays on its stick (no silent move to another),
//!   and a start asked while it runs changes nothing. Unplugging its stick stops AWDL with a reason;
//! - AWDL is wanted by clients, each counted ([`Radio::awdl_start`], [`Radio::awdl_stop`]): it stops when the last
//!   client that wants it says so or goes away;
//! - the stick's Bluetooth belongs to one client at a time ([`ble`]).
//!
//! Clients hear about changes as events on a broadcast channel: `adapters.changed`, `adapter.found` (a supported
//! stick plugged in that is not taken), `awdl.status`, `awdl.peers`, `ble.status` and `log`. What the stick's
//! Bluetooth hears goes to its owner alone.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::hardware::{mac_text, Addresses, AwdlCounters, Binding, Hardware, HwError, Seen, Store, Taken};
use crate::protocol::{
    bluetooth_address_text, Adapter, AdapterId, AdapterState, AwdlPeer, AwdlState, AwdlStatus, BleStatus, ErrorCode,
    Level, LogLine, Model, Problem, RpcError, DEFAULT_AWDL_CHANNEL, MAX_PEERS,
};

mod ble;
pub mod wlan;

pub use ble::ClientHandle;

/// Log lines kept for `log.recent`.
const LOG_KEPT: usize = 200;
/// How often the AWDL peers are read while AWDL runs.
pub const PEER_PERIOD: Duration = Duration::from_secs(1);
/// How long a change waits for the ones asked before it: longer than the longest a change may take on the machine
/// (the worker's start, then the stick's).
pub const CHANGE_WAIT: Duration = Duration::from_secs(120);
/// How long the service's stop waits, at most, for what runs on the machine to stop ([`Radio::shut_down`]): well below
/// the time an installer gives it.
pub const STOP_TIME: Duration = Duration::from_secs(12);
/// How often awdl0's traffic goes to the log, at most: while AWDL runs, peers are around, and it changed.
pub const TRAFFIC_PERIOD: Duration = Duration::from_secs(30);
/// While nothing comes from the air and AirDrop moves nothing (only our own announcements go out), awdl0's traffic
/// is logged this rarely: the log then keeps days instead of hours.
pub const QUIET_TRAFFIC_PERIOD: Duration = Duration::from_secs(600);
/// How long after a stick's address could not be read, its stick being in use, the machine is read again.
pub const MAC_RETRY: Duration = Duration::from_secs(30);

/// How long AWDL waits, at most, for the address of a taken stick's name just plugged in (an efuse read takes about
/// a second and a half).
const ADDRESS_WAIT: Duration = Duration::from_secs(6);

/// An event for the clients: its name and data.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub name: &'static str,
    pub data: Value,
}

/// What a refresh finds of a taken stick that is not plugged in, by its addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Moved {
    /// The taken stick `from` is plugged in as `to`, which is not taken: `to` is taken in its place.
    To { from: String, to: String },
    /// The taken stick `from` was taken again by hand as `to`: `from` is forgotten.
    TakenAgain { from: String, to: String },
    /// More than one stick has the address of the taken stick `from`: none is taken.
    Twins { from: String },
}

#[derive(Default)]
struct State {
    /// The taken sticks, with the addresses they are known by.
    taken: Taken,
    /// The sticks plugged in at the last scan.
    seen: Vec<Seen>,
    /// Instances whose last take or release failed.
    failed: HashSet<String>,
    /// Every instance shown, by id, so that a client's id can be resolved.
    ids: BTreeMap<AdapterId, String>,
    shown: Vec<Adapter>,
    /// The MAC of every stick driven, by instance (only the stick's, never a peer's).
    macs: BTreeMap<String, [u8; 6]>,
    /// The model of every stick seen or taken, by instance: a taken stick that is not plugged in is shown as itself.
    models: BTreeMap<String, Model>,
    /// The sticks whose address is being read, or could not be read for good, so that a refresh does not ask again.
    mac_asked: HashSet<String>,
    /// The sticks whose address is being read now: a taken stick's name with one of these plugged in is not used until
    /// the address tells whether it is that stick (`holds_taken`).
    mac_reading: HashSet<String>,
    /// Sticks being taken in place of a taken stick they are, plugged into another port.
    moving: HashSet<String>,
    /// Free sticks just plugged in, not announced until their address is read: they may be a taken stick plugged into
    /// another port.
    unannounced: HashSet<String>,
    /// A refresh is due in [`MAC_RETRY`] to read the addresses of the sticks that were in use.
    mac_retry: bool,
    /// Sticks to announce at the next refresh, their address having been found unreadable.
    announce: Vec<String>,
    /// Taken sticks whose address more than one stick has, already said in the log.
    twins_said: HashSet<String>,
    awdl: AwdlStatus,
    /// The instance AWDL runs on.
    awdl_on: Option<String>,
    /// The channel AWDL was asked to stay on, if any.
    awdl_asked: Option<u8>,
    /// The clients that want AWDL: it stops when none does.
    awdl_wanted: BTreeSet<u64>,
    peers: Vec<AwdlPeer>,
    ble: BleStatus,
    /// The Bluetooth address of every stick whose Bluetooth was opened, by instance.
    bluetooth_addresses: BTreeMap<String, u64>,
    /// awdl0's traffic as last logged, and when.
    traffic_logged: Option<(std::time::Instant, AwdlCounters)>,
    /// Joins of the stick's Wi-Fi so far, to tell one's reports from the next one's.
    wlan_rounds: u64,
    /// The client whose hotspot the core's TCP is let in on.
    hotspot_owner: Option<u64>,
}

pub struct Radio {
    /// This radio, for what the machine reports later.
    me: Weak<Radio>,
    hw: Arc<dyn Hardware>,
    store: Box<dyn Store>,
    state: Mutex<State>,
    /// Held from a scan to what it changes: an older scan never replaces a newer one's list.
    scanning: Mutex<()>,
    change: tokio::sync::Mutex<()>,
    events: broadcast::Sender<Event>,
    logs: Mutex<VecDeque<LogLine>>,
    ble: Mutex<Option<ble::BleRun>>,
    wlan: Mutex<Option<wlan::WlanRun>>,
    /// The runtime the radio was made in: what the machine reports from threads of its own (a join's consumer, the
    /// worker's relay) is acted on there.
    runtime: Option<tokio::runtime::Handle>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl Radio {
    pub fn new(hw: Arc<dyn Hardware>, store: Box<dyn Store>) -> Arc<Radio> {
        let (events, _) = broadcast::channel(256);
        let taken = store.load();
        let radio = Arc::new_cyclic(|me| Radio {
            me: me.clone(),
            hw,
            store,
            state: Mutex::new(State { taken, awdl: AwdlStatus::off(), ble: BleStatus::off(), ..State::default() }),
            scanning: Mutex::new(()),
            change: tokio::sync::Mutex::new(()),
            events,
            logs: Mutex::new(VecDeque::new()),
            ble: Mutex::new(None),
            wlan: Mutex::new(None),
            runtime: tokio::runtime::Handle::try_current().ok(),
        });
        let me = radio.me.clone();
        radio.hw.set_notices(Arc::new(move |level, message| {
            if let Some(radio) = me.upgrade() {
                radio.log(level, message);
            }
        }));
        radio.refresh();
        radio
    }

    /// This request's turn to change something, after the changes asked before it. A change that waits longer than
    /// [`CHANGE_WAIT`] (one before it is stuck on the machine) is answered `busy` rather than kept waiting.
    async fn change_turn(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, RpcError> {
        tokio::time::timeout(CHANGE_WAIT, self.change.lock())
            .await
            .map_err(|_| RpcError::new(ErrorCode::Busy, "an earlier change is still being made"))
    }

    /// The runtime to spawn on: the caller's, or else the one the radio was made in; none in a test without one.
    fn runtime(&self) -> Result<tokio::runtime::Handle, ()> {
        tokio::runtime::Handle::try_current().ok().or_else(|| self.runtime.clone()).ok_or(())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn backend(&self) -> &'static str {
        self.hw.kind()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    fn emit(&self, name: &'static str, data: Value) {
        let _ = self.events.send(Event { name, data });
    }

    /// Keeps a line for `log.recent` and tells the clients. Lines name sticks by model and say what happened; they
    /// never carry a peer's address or anything a nearby device sent.
    pub fn log(&self, level: Level, message: impl Into<String>) {
        let line = LogLine { at: now_ms(), level, message: message.into() };
        {
            let mut logs = self.logs.lock().unwrap_or_else(|p| p.into_inner());
            if logs.len() >= LOG_KEPT {
                logs.pop_front();
            }
            logs.push_back(line.clone());
        }
        self.emit("log", serde_json::to_value(&line).unwrap_or(Value::Null));
    }

    pub fn recent_logs(&self) -> Vec<LogLine> {
        self.logs.lock().unwrap_or_else(|p| p.into_inner()).iter().cloned().collect()
    }

    pub fn adapters(&self) -> Vec<Adapter> {
        self.lock().shown.clone()
    }

    pub fn awdl_status(&self) -> AwdlStatus {
        self.lock().awdl.clone()
    }

    pub fn awdl_peers(&self) -> Vec<AwdlPeer> {
        self.lock().peers.clone()
    }

    /// Reads the machine again and tells the clients what changed. Called after every change, when Windows reports
    /// a device arriving or leaving, and by the fake controls.
    pub fn refresh(&self) {
        let scanning = self.scanning.lock().unwrap_or_else(|p| p.into_inner());
        let seen = match self.hw.scan() {
            Ok(seen) => seen,
            Err(e) => {
                self.log(Level::Warn, format!("the sticks could not be listed: {}", e.message));
                return;
            }
        };
        let mut found = Vec::new();
        let mut to_read = Vec::new();
        let mut awdl_lost = false;
        let mut learnt = false;
        let mut follow = Vec::new();
        let mut twins = Vec::new();
        let ble_on = self.ble.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(ble::BleRun::instance);
        let (changed, shown) = {
            let mut state = self.lock();
            let before: HashSet<String> = state.seen.iter().map(|s| s.instance.clone()).collect();
            // What was learnt of a stick that left goes with it: the next stick under its name may be another one
            // (sticks that keep the chip maker's default serial number share one name), so its address is read anew.
            let now: HashSet<&String> = seen.iter().map(|s| &s.instance).collect();
            let gone: Vec<String> = before.iter().filter(|i| !now.contains(i)).cloned().collect();
            for instance in &gone {
                state.macs.remove(instance);
                state.mac_asked.remove(instance);
                state.mac_reading.remove(instance);
                state.bluetooth_addresses.remove(instance);
            }
            for s in &seen {
                state.models.insert(s.instance.clone(), s.model);
            }
            let unseen: Vec<String> = state.taken.keys().filter(|i| !state.models.contains_key(*i)).cloned().collect();
            for instance in unseen {
                if let Some(model) = self.hw.model_of(&instance) {
                    state.models.insert(instance, model);
                }
            }
            for s in &seen {
                if let Some(mac) = s.wifi_mac {
                    state.macs.insert(s.instance.clone(), mac);
                }
            }
            // A stick on our driver whose address is not known yet (taken and not run yet, or bound by Plug and Play
            // and free): read it now, once. The efuse read powers its Wi-Fi on and off, with no firmware.
            let unknown: Vec<String> = seen
                .iter()
                .filter(|s| s.binding == Binding::Ours && !state.macs.contains_key(&s.instance))
                .map(|s| s.instance.clone())
                .collect();
            for instance in unknown {
                if state.mac_asked.insert(instance.clone()) {
                    state.mac_reading.insert(instance.clone());
                    to_read.push(instance);
                }
            }
            state.seen = seen;
            // A free stick just plugged in that may be a taken one plugged into another port is announced once its
            // address is read: it is not, if it is that stick.
            let waiting: Vec<String> = state
                .seen
                .iter()
                .filter(|s| {
                    !before.contains(&s.instance)
                        && to_read.contains(&s.instance)
                        && match state.taken.get(&s.instance) {
                            // A taken stick's name: announced, if it is another stick, once its address says so.
                            Some(known) => known.wifi_mac.is_some(),
                            None => state.may_have_moved(s.model),
                        }
                })
                .map(|s| s.instance.clone())
                .collect();
            state.unannounced.extend(waiting);
            learnt |= state.learn_taken_addresses();
            let moved = state.moved();
            state.twins_said.retain(|f| moved.contains(&Moved::Twins { from: f.clone() }));
            for m in moved {
                match m {
                    Moved::To { from, to } => {
                        if state.moving.insert(to.clone()) {
                            follow.push((from, to));
                        }
                    }
                    Moved::TakenAgain { from, to } => {
                        if let Some(known) = state.taken.remove(&from) {
                            state.taken.entry(to).or_default().learn(known);
                        }
                        learnt = true;
                    }
                    Moved::Twins { from } => {
                        if state.twins_said.insert(from.clone()) {
                            let model = state.models.get(&from).map_or("A taken stick", |m| m.name());
                            twins.push(model);
                        }
                    }
                }
            }
            let done: Vec<String> = state
                .unannounced
                .iter()
                .filter(|i| {
                    !state.is_plugged(i)
                        || state.macs.contains_key(*i)
                        || (state.taken.contains_key(*i) && !state.mac_reading.contains(*i))
                })
                .cloned()
                .collect();
            let mut announce = std::mem::take(&mut state.announce);
            for instance in done {
                state.unannounced.remove(&instance);
                if state.is_plugged(&instance) && !state.moving.contains(&instance) {
                    announce.push(instance);
                }
            }
            state.rebuild_ids();
            let shown = build(&state);
            let new = state.seen.iter().map(|s| &s.instance).filter(|i| !before.contains(*i));
            let new = new.filter(|i| !state.unannounced.contains(*i)).cloned().collect::<Vec<_>>();
            for instance in new.iter().chain(&announce) {
                let id = AdapterId::of_instance(instance);
                if let Some(adapter) = shown.iter().find(|a| a.id == id.as_str()) {
                    if matches!(adapter.state, AdapterState::Windows | AdapterState::Free) {
                        found.push(adapter.clone());
                    }
                }
            }
            if let Some(on) = state.awdl_on.clone() {
                if !state.seen.iter().any(|s| s.instance == on) {
                    state.awdl_on = None;
                    state.peers.clear();
                    state.awdl = AwdlStatus {
                        state: AwdlState::Failed,
                        error: Some(RpcError::new(ErrorCode::Unplugged, "the stick was unplugged")),
                        ..AwdlStatus::off()
                    };
                    awdl_lost = true;
                }
            }
            let changed = shown != state.shown;
            state.shown = shown.clone();
            (changed, shown)
        };
        if changed {
            self.emit("adapters.changed", json!({"adapters": shown}));
        }
        drop(scanning);
        if let Some(instance) = ble_on.filter(|i| !self.is_plugged(i)) {
            self.ble_lost(&instance, RpcError::new(ErrorCode::Unplugged, "the stick was unplugged"));
        }
        self.wlan_unplugged();
        if awdl_lost {
            self.stop_hw_awdl();
            self.log(Level::Warn, "AWDL stopped: its stick was unplugged");
            self.emit("awdl.status", serde_json::to_value(self.awdl_status()).unwrap_or(Value::Null));
            self.emit("awdl.peers", json!({"peers": []}));
        }
        if learnt {
            if let Err(e) = self.save_taken() {
                self.log(Level::Warn, e.message);
            }
        }
        for model in twins {
            self.log(
                Level::Warn,
                format!("{model}: more than one stick has its address, so none is taken in its place"),
            );
        }
        self.read_macs(to_read);
        self.follow_moves(follow);
        for adapter in found {
            self.log(Level::Info, format!("{} plugged in", adapter.name));
            self.emit("adapter.found", serde_json::to_value(&adapter).unwrap_or(Value::Null));
        }
    }

    fn resolve(&self, id: &AdapterId) -> Result<String, RpcError> {
        self.lock()
            .ids
            .get(id)
            .cloned()
            .ok_or_else(|| RpcError::new(ErrorCode::UnknownAdapter, "no adapter has that id"))
    }

    fn is_plugged(&self, instance: &str) -> bool {
        self.lock().seen.iter().any(|s| s.instance == instance)
    }

    fn model_name(&self, instance: &str) -> &'static str {
        self.lock().seen.iter().find(|s| s.instance == instance).map_or("The stick", |s| s.model.name())
    }

    /// Runs a blocking machine call off the async threads.
    async fn blocking<T: Send + 'static>(
        &self,
        call: impl FnOnce(&dyn Hardware) -> Result<T, HwError> + Send + 'static,
    ) -> Result<T, RpcError> {
        let hw = self.hw.clone();
        tokio::task::spawn_blocking(move || call(hw.as_ref()))
            .await
            .map_err(|_| RpcError::new(ErrorCode::Internal, "the machine call ended abnormally"))?
            .map_err(RpcError::from)
    }

    /// Reads the Wi-Fi addresses of sticks taken here that have not shown one, off the async threads, and shows them.
    /// A stick in use (busy) is asked again at a later refresh, one of them made for that after [`MAC_RETRY`]; one that
    /// cannot be read is left without an address.
    fn read_macs(&self, instances: Vec<String>) {
        if instances.is_empty() {
            return;
        }
        let (Ok(runtime), Some(me)) = (self.runtime(), self.me.upgrade()) else {
            // No runtime (a test without one): the next refresh asks again.
            let mut state = self.lock();
            for instance in &instances {
                state.mac_asked.remove(instance);
                state.mac_reading.remove(instance);
            }
            return;
        };
        runtime.spawn(async move {
            let mut read = false;
            let mut busy = false;
            for instance in instances {
                let target = instance.clone();
                let result = me.blocking(move |hw| hw.read_mac(&target)).await;
                me.lock().mac_reading.remove(&instance);
                match result {
                    Ok(mac) => {
                        me.lock().macs.insert(instance, mac);
                        read = true;
                    }
                    Err(e) if e.code == ErrorCode::Busy => {
                        me.lock().mac_asked.remove(&instance);
                        busy = true;
                    }
                    Err(e) => {
                        // A taken stick's name waiting for its address: without one it counts as that stick.
                        read = true;
                        me.log(
                            Level::Info,
                            format!("{}: its address could not be read: {}", me.model_name(&instance), e.message),
                        );
                        let mut state = me.lock();
                        if state.unannounced.remove(&instance) {
                            state.announce.push(instance);
                        }
                    }
                }
            }
            if read {
                me.refresh();
            }
            // Nothing else may read the machine again soon: a stick moved meanwhile would wait for it. One such refresh
            // is due at a time, however many found a stick in use.
            if busy && !std::mem::replace(&mut me.lock().mac_retry, true) {
                tokio::time::sleep(MAC_RETRY).await;
                me.lock().mac_retry = false;
                me.refresh();
            }
        });
    }

    /// Takes each stick `to` in place of the taken stick `from` it is, plugged into another port, one after the other
    /// and each in its turn among the changes.
    fn follow_moves(&self, moves: Vec<(String, String)>) {
        if moves.is_empty() {
            return;
        }
        let (Ok(runtime), Some(me)) = (self.runtime(), self.me.upgrade()) else {
            // No runtime (a test without one): the next refresh finds them again.
            let mut state = self.lock();
            for (_, to) in &moves {
                state.moving.remove(to);
            }
            return;
        };
        runtime.spawn(async move {
            for (from, to) in moves {
                me.follow_move(&from, &to).await;
            }
        });
    }

    async fn follow_move(&self, from: &str, to: &str) {
        if let Ok(_change) = self.change_turn().await {
            // Checked again in this change's turn: a change before it may have released `from` or taken `to`.
            let still = self.lock().moved().contains(&Moved::To { from: from.to_string(), to: to.to_string() });
            if still {
                let name = self.model_name(to);
                self.log(Level::Info, format!("{name}: a taken stick, plugged into another USB port; taken again"));
                let _ = self.take_locked(to, Some(from)).await;
            }
        }
        self.lock().moving.remove(to);
    }

    fn save_taken(&self) -> Result<(), RpcError> {
        let taken = self.lock().taken.clone();
        self.store
            .save(&taken)
            .map_err(|e| RpcError::new(ErrorCode::Internal, format!("the taken sticks could not be kept: {e}")))
    }

    /// Takes a stick: binds its Wi-Fi part to our driver and remembers it.
    pub async fn take(&self, id: &AdapterId) -> Result<Vec<Adapter>, RpcError> {
        let _change = self.change_turn().await?;
        let instance = self.resolve(id)?;
        self.take_locked(&instance, None).await
    }

    /// Takes the stick `instance`, in its change's turn; in place of the taken stick `replaces`, which it is, plugged
    /// into another port: that one is forgotten and its addresses are kept for `instance`.
    async fn take_locked(&self, instance: &str, replaces: Option<&str>) -> Result<Vec<Adapter>, RpcError> {
        let instance = instance.to_string();
        // The list may be older than the stick's last arrival (Windows lists it again after each driver change): the
        // machine is read again before a stick is said to be absent.
        if !self.is_plugged(&instance) {
            self.refresh();
        }
        if !self.is_plugged(&instance) {
            return Err(RpcError::new(ErrorCode::Unplugged, "the stick is not plugged in"));
        }
        let (already, another) = {
            let state = self.lock();
            let holds = state.holds_taken(&instance);
            let ours = state.seen.iter().any(|s| s.instance == instance && s.binding == Binding::Ours);
            (holds && ours, state.taken.contains_key(&instance) && !holds)
        };
        if !already {
            let name = self.model_name(&instance);
            let target = instance.clone();
            let started = Instant::now();
            match self.blocking(move |hw| hw.bind(&target)).await {
                Ok(()) => {
                    let mut state = self.lock();
                    state.failed.remove(&instance);
                    let known = replaces.and_then(|from| state.taken.remove(from)).unwrap_or_default();
                    // Another stick under a taken one's name takes its place: the addresses kept are this one's.
                    if another {
                        state.taken.remove(&instance);
                    }
                    state.taken.entry(instance.clone()).or_default().learn(known);
                }
                Err(e) => {
                    self.lock().failed.insert(instance.clone());
                    self.log(Level::Warn, format!("{name} could not be taken: {}", e.message));
                    self.refresh();
                    return Err(e);
                }
            }
            self.save_taken()?;
            let bound = started.elapsed();
            self.refresh();
            self.log(
                Level::Info,
                format!(
                    "{name} taken (driver {} ms, list {} ms)",
                    bound.as_millis(),
                    (started.elapsed() - bound).as_millis()
                ),
            );
            // Only a stick that has a Bluetooth part can leave it with Windows.
            let bluetooth = self
                .lock()
                .seen
                .iter()
                .find(|s| s.instance == instance)
                .filter(|s| s.model.has_bluetooth())
                .map(|s| s.bluetooth);
            if bluetooth.is_some_and(|b| b != Binding::Ours) {
                self.log(Level::Info, format!("{name}: its Bluetooth stays with Windows"));
            }
        }
        Ok(self.adapters())
    }

    /// Releases a stick: AWDL stops if it runs there, the Wi-Fi part goes back to Windows, the stick is forgotten.
    pub async fn release(&self, id: &AdapterId) -> Result<Vec<Adapter>, RpcError> {
        let _change = self.change_turn().await?;
        let instance = self.resolve(id)?;
        if !self.lock().holds_taken(&instance) {
            return Err(RpcError::new(ErrorCode::NotTaken, "the stick is not in use here"));
        }
        let started = Instant::now();
        if self.lock().awdl_on.as_deref() == Some(instance.as_str()) {
            self.stop_awdl_locked("its stick was released").await;
        }
        self.ble_released(&instance).await;
        self.wlan_released_locked(&instance).await;
        let stopped = started.elapsed();
        let name = self.model_name(&instance);
        if self.is_plugged(&instance) {
            let target = instance.clone();
            if let Err(e) = self.blocking(move |hw| hw.unbind(&target)).await {
                self.lock().failed.insert(instance.clone());
                self.log(Level::Warn, format!("{name} could not be released: {}", e.message));
                self.refresh();
                return Err(e);
            }
        }
        {
            let mut state = self.lock();
            state.taken.remove(&instance);
            state.failed.remove(&instance);
        }
        self.save_taken()?;
        let unbound = started.elapsed();
        self.refresh();
        self.log(
            Level::Info,
            format!(
                "{name} released (its radios stopped {} ms, driver {} ms, list {} ms)",
                stopped.as_millis(),
                (unbound - stopped).as_millis(),
                (started.elapsed() - unbound).as_millis()
            ),
        );
        Ok(self.adapters())
    }

    /// `client` wants AWDL: started on the most capable taken, plugged stick, unless it runs already.
    /// On `channel` when one is asked for; otherwise on the channel where the Apple devices are, wherever that goes.
    pub async fn awdl_start(&self, client: &ClientHandle, channel: Option<u8>) -> Result<AwdlStatus, RpcError> {
        let _change = self.change_turn().await?;
        client.still_there()?;
        // One radio, one channel: while the stick's Wi-Fi is joined for a transfer, AWDL waits (it comes back after).
        if self.wlan_run().is_some() {
            return Err(RpcError::new(ErrorCode::Busy, "the stick's Wi-Fi is joined to a network for a transfer"));
        }
        let started = self.start_awdl_locked(channel).await;
        if started.is_ok() {
            self.lock().awdl_wanted.insert(client.id);
        }
        started
    }

    /// Whether a taken stick's name is plugged in with its address still being read.
    fn address_awaited(&self) -> bool {
        let state = self.lock();
        state.seen.iter().any(|s| state.taken.contains_key(&s.instance) && state.mac_reading.contains(&s.instance))
    }

    /// The taken, plugged sticks AWDL may run on, the most capable first.
    fn awdl_candidates(&self) -> Vec<String> {
        let state = self.lock();
        let mut usable: Vec<&Seen> =
            state.seen.iter().filter(|s| state.holds_taken(&s.instance) && s.binding == Binding::Ours).collect();
        usable.sort_by(|a, b| {
            a.model.awdl_preference().cmp(&b.model.awdl_preference()).then_with(|| a.instance.cmp(&b.instance))
        });
        usable.into_iter().map(|s| s.instance.clone()).collect()
    }

    /// Starts AWDL (the change lock held): on the first candidate that comes up, each failure logged.
    async fn start_awdl_locked(&self, asked: Option<u8>) -> Result<AwdlStatus, RpcError> {
        {
            let state = self.lock();
            if state.awdl.state == AwdlState::On {
                return Ok(state.awdl.clone());
            }
        }
        let mut candidates = self.awdl_candidates();
        // A taken stick just plugged in is used once its address says it is that stick, within a few seconds.
        let waited = Instant::now();
        while candidates.is_empty() && waited.elapsed() < ADDRESS_WAIT && self.address_awaited() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            candidates = self.awdl_candidates();
        }
        if candidates.is_empty() {
            return Err(RpcError::new(ErrorCode::NotTaken, "no stick is in use here"));
        }
        let mut first_error = None;
        let channel = asked.unwrap_or(DEFAULT_AWDL_CHANNEL);
        for (index, instance) in candidates.iter().enumerate() {
            let id = AdapterId::of_instance(instance);
            let name = self.model_name(instance);
            self.set_awdl(AwdlStatus {
                state: AwdlState::Starting,
                adapter_id: Some(id.as_str().to_string()),
                channel: Some(channel),
                ..AwdlStatus::off()
            });
            let target = instance.clone();
            let started = Instant::now();
            match self.blocking(move |hw| hw.awdl_start(&target, asked)).await {
                Ok(link) => {
                    {
                        let mut state = self.lock();
                        state.awdl_on = Some(instance.clone());
                        state.awdl_asked = asked;
                    }
                    let status = AwdlStatus {
                        state: AwdlState::On,
                        adapter_id: Some(id.as_str().to_string()),
                        channel: Some(channel),
                        interface_index: Some(link.interface_index),
                        address: Some(link.address.to_string()),
                        error: None,
                    };
                    self.set_awdl(status.clone());
                    self.log(
                        Level::Info,
                        format!("AWDL on channel {channel}, on {name} ({} ms)", started.elapsed().as_millis()),
                    );
                    // The stick's MAC is known once it has been driven.
                    self.refresh();
                    return Ok(status);
                }
                Err(e) => {
                    let next = candidates.get(index + 1).map(|next| self.model_name(next));
                    match next {
                        Some(next) => {
                            self.log(Level::Warn, format!("AWDL did not start on {name}: {}; trying {next}", e.message))
                        }
                        None => self.log(Level::Warn, format!("AWDL did not start on {name}: {}", e.message)),
                    }
                    first_error.get_or_insert(e);
                }
            }
        }
        let error = first_error.unwrap_or_else(|| RpcError::new(ErrorCode::Internal, "no stick was tried"));
        self.set_awdl(AwdlStatus { state: AwdlState::Failed, error: Some(error.clone()), ..AwdlStatus::off() });
        Err(error)
    }

    /// `client` no longer wants AWDL: it stops when no other client does.
    pub async fn awdl_stop(&self, client: &ClientHandle) -> Result<AwdlStatus, RpcError> {
        let _change = self.change_turn().await?;
        let last = {
            let mut state = self.lock();
            state.awdl_wanted.remove(&client.id);
            state.awdl_wanted.is_empty()
        };
        if last {
            self.stop_awdl_locked("asked").await;
        }
        Ok(self.awdl_status())
    }

    /// The core's hotspot is up at `address`: its TCP is let in there (the core only; one hotspot at a time, a new one
    /// replacing the last of the same core).
    pub async fn hotspot_open(
        &self,
        client: &ClientHandle,
        core: bool,
        address: std::net::Ipv4Addr,
    ) -> Result<Value, RpcError> {
        if !core {
            return Err(RpcError::new(ErrorCode::Forbidden, "only Fraŋkini Share's core hosts a hotspot"));
        }
        let _change = self.change_turn().await?;
        client.still_there()?;
        if self.lock().hotspot_owner.is_some_and(|owner| owner != client.id) {
            return Err(RpcError::new(ErrorCode::Busy, "another connection's hotspot is open"));
        }
        self.blocking(move |hw| hw.hotspot_allow(address)).await?;
        self.lock().hotspot_owner = Some(client.id);
        self.log(Level::Info, "the hotspot this computer hosts lets the core in");
        Ok(json!({}))
    }

    /// The core's hotspot is down.
    pub async fn hotspot_close(&self, client: &ClientHandle) -> Result<Value, RpcError> {
        let _change = self.change_turn().await?;
        if self.lock().hotspot_owner.is_some_and(|owner| owner != client.id) {
            return Err(RpcError::new(ErrorCode::Busy, "another connection's hotspot is open"));
        }
        self.close_hotspot_locked().await;
        Ok(json!({}))
    }

    async fn close_hotspot_locked(&self) {
        if self.lock().hotspot_owner.take().is_none() {
            return;
        }
        if let Err(e) = self.blocking(|hw| hw.hotspot_close()).await {
            self.log(Level::Warn, format!("the hotspot's rule could not be removed: {}", e.message));
        }
    }

    /// A client went away: its hotspot's rule goes (the change lock held).
    pub(super) async fn hotspot_client_gone_locked(&self, client: u64) {
        if self.lock().hotspot_owner == Some(client) {
            self.close_hotspot_locked().await;
        }
    }

    /// A client went away: AWDL stops if it was the last that wanted it (the change lock held).
    pub(super) async fn awdl_client_gone_locked(&self, client: u64) {
        let last = {
            let mut state = self.lock();
            state.awdl_wanted.remove(&client) && state.awdl_wanted.is_empty()
        };
        if last {
            self.stop_awdl_locked("no client wants it any more").await;
        }
    }

    async fn stop_awdl_locked(&self, why: &str) {
        self.halt_awdl_locked(why, AwdlStatus::off()).await;
    }

    /// Stops AWDL (the change lock held) and tells `then` as its new status. Paused, AWDL no longer runs on the stick,
    /// whose radio carries the join: nothing is stopped there.
    async fn halt_awdl_locked(&self, why: &str, then: AwdlStatus) {
        let (was_on, paused) = {
            let state = self.lock();
            (state.awdl.state != AwdlState::Off, state.awdl.state == AwdlState::Paused)
        };
        if !paused {
            if let Err(e) = self.blocking(|hw| hw.awdl_stop()).await {
                self.log(Level::Warn, format!("AWDL did not stop cleanly: {}", e.message));
            }
        }
        {
            let mut state = self.lock();
            state.awdl_on = None;
            state.peers.clear();
            state.traffic_logged = None;
        }
        self.set_awdl(then);
        if was_on && !paused {
            self.log(Level::Info, format!("AWDL stopped ({why})"));
            self.emit("awdl.peers", json!({"peers": []}));
        }
    }

    fn set_awdl(&self, status: AwdlStatus) {
        let changed = {
            let mut state = self.lock();
            let changed = state.awdl != status;
            state.awdl = status.clone();
            changed
        };
        if changed {
            self.emit("awdl.status", serde_json::to_value(status).unwrap_or(Value::Null));
        }
    }

    /// Stops AWDL on the machine without holding up the caller: off the async threads when there are some.
    fn stop_hw_awdl(&self) {
        let hw = self.hw.clone();
        match self.runtime() {
            Ok(runtime) => {
                runtime.spawn_blocking(move || {
                    let _ = hw.awdl_stop();
                });
            }
            Err(_) => {
                let _ = hw.awdl_stop();
            }
        }
    }

    /// AWDL stopped by itself (the worker ended, the stick failed): the clients are told why.
    fn awdl_failed(&self, error: HwError) {
        {
            let mut state = self.lock();
            state.awdl_on = None;
            state.peers.clear();
        }
        self.stop_hw_awdl();
        self.log(Level::Warn, format!("AWDL stopped: {}", error.message));
        self.set_awdl(AwdlStatus { state: AwdlState::Failed, error: Some(error.into()), ..AwdlStatus::off() });
        self.emit("awdl.peers", json!({"peers": []}));
    }

    /// Tells the clients when AWDL moved to another channel.
    fn follow_channel(&self) {
        let Some(channel) = self.hw.awdl_channel() else { return };
        let moved = {
            let state = self.lock();
            // Stopped meanwhile: the channel is no longer anybody's.
            (state.awdl.state == AwdlState::On && state.awdl.channel != Some(channel))
                .then(|| AwdlStatus { channel: Some(channel), ..state.awdl.clone() })
        };
        if let Some(status) = moved {
            self.log(Level::Info, format!("AWDL moved to channel {channel}, where the Apple devices are"));
            self.set_awdl(status);
        }
    }

    /// Reads the AWDL peers once and tells the clients when the list changed.
    pub fn poll_peers(&self) {
        if self.lock().awdl.state != AwdlState::On {
            return;
        }
        if let Err(error) = self.hw.awdl_check() {
            self.awdl_failed(error);
            return;
        }
        self.follow_channel();
        let mut peers = self.hw.awdl_peers();
        peers.truncate(MAX_PEERS);
        let (changed, before) = {
            let mut state = self.lock();
            let changed = state.peers != peers;
            let before = state.peers.len();
            state.peers = peers.clone();
            (changed, before)
        };
        if changed {
            // How many, never who: AWDL addresses are not logged.
            if peers.len() != before {
                self.log(Level::Info, format!("AWDL: {} peer(s) in range", peers.len()));
            }
            self.emit("awdl.peers", json!({"peers": peers}));
        }
        self.report_traffic(std::time::Instant::now());
    }

    /// Logs awdl0's traffic at most every [`TRAFFIC_PERIOD`], while peers are around and when it changed beyond our
    /// own announcements (otherwise every [`QUIET_TRAFFIC_PERIOD`]): what goes to the air and comes from it, mDNS and
    /// AirDrop's TCP among it, and drops; and AirDrop's bytes each way with their rate since the line before (a
    /// transfer's speed). Counts only.
    fn report_traffic(&self, now: std::time::Instant) {
        let Some(counters) = self.hw.awdl_counters() else { return };
        let (due, before) = {
            let mut state = self.lock();
            if state.awdl.state != AwdlState::On || state.peers.is_empty() {
                return;
            }
            let before = state.traffic_logged;
            let due = match state.traffic_logged {
                Some((at, last)) => {
                    let since = now.saturating_duration_since(at);
                    // Our own announcements always go out: alone, they are no news.
                    let news = |mut c: AwdlCounters| {
                        c.to_air.packets = 0;
                        c.to_air.mdns = 0;
                        c
                    };
                    (since >= TRAFFIC_PERIOD && news(last) != news(counters))
                        || (since >= QUIET_TRAFFIC_PERIOD && last != counters)
                }
                None => true,
            };
            if due {
                state.traffic_logged = Some((now, counters));
            }
            (due, before)
        };
        if due {
            let (to, from) = (counters.to_air, counters.from_air);
            // Mbit/s since the line before, from AirDrop's bytes.
            let rate = |now_bytes: u64, then: Option<u64>| match (before, then) {
                (Some((at, _)), Some(then)) if now > at => {
                    let seconds = now.saturating_duration_since(at).as_secs_f64();
                    format!("{:.1} Mbit/s", now_bytes.saturating_sub(then) as f64 * 8.0 / seconds / 1e6)
                }
                _ => "-".to_string(),
            };
            let then = before.map(|(_, c)| c);
            self.log(
                Level::Info,
                format!(
                    "awdl0 traffic: to AWDL {} packet(s) (mDNS {}, AirDrop TCP {}), from AWDL {} (mDNS {}, AirDrop TCP {}), dropped {} (worker: {} to AWDL, {} from AWDL); AirDrop bytes to AWDL {} ({}), from AWDL {} ({}); AirDrop connections asked from AWDL {}, accepted to AWDL {}",
                    to.packets,
                    to.mdns,
                    to.airdrop,
                    from.packets,
                    from.mdns,
                    from.airdrop,
                    counters.dropped,
                    counters.worker_dropped_to_air,
                    counters.worker_dropped_from_air,
                    to.airdrop_bytes,
                    rate(to.airdrop_bytes, then.map(|c| c.to_air.airdrop_bytes)),
                    from.airdrop_bytes,
                    rate(from.airdrop_bytes, then.map(|c| c.from_air.airdrop_bytes)),
                    from.airdrop_syn,
                    to.airdrop_syn_ack,
                ),
            );
        }
    }

    /// Reads the AWDL peers every [`PEER_PERIOD`] until the radio is dropped.
    pub fn spawn_peer_watch(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(PEER_PERIOD);
            loop {
                tick.tick().await;
                let Some(radio) = weak.upgrade() else { return };
                radio.poll_peers();
            }
        });
    }

    /// Stops what runs on the stick before the service ends (it is powered off; the bindings stay), and returns after
    /// `limit` at most. A stick being brought up is given up at once. A change that cannot be given up (Windows binding
    /// a driver) is left to end with the process when it takes longer: the next start finds the machine as it is then,
    /// and stops a worker left running before it starts its own.
    pub async fn shut_down(&self, limit: Duration) {
        const WHY: &str = "the service is stopping";
        self.hw.interrupt();
        let stopped = tokio::time::timeout(limit, async {
            let _change = self.change.lock().await;
            // Nothing brings AWDL back after a join.
            self.lock().awdl_wanted.clear();
            self.end_wlan_locked(WHY).await;
            self.stop_awdl_locked(WHY).await;
            self.close_ble(None).await;
            self.close_hotspot_locked().await;
        });
        if stopped.await.is_err() {
            self.log(Level::Warn, "the service stops with a change still being made on the machine");
        }
    }

    /// The fake machine's controls, then a refresh.
    pub fn debug_plug(&self, model: Model) -> Result<Vec<Adapter>, RpcError> {
        let debug = self.hw.debug().ok_or_else(debug_unavailable)?;
        debug.plug(model);
        self.refresh();
        Ok(self.adapters())
    }

    pub fn debug_unplug(&self, id: &AdapterId) -> Result<Vec<Adapter>, RpcError> {
        let debug = self.hw.debug().ok_or_else(debug_unavailable)?;
        let instance = self.resolve(id)?;
        if !debug.unplug(&instance) {
            return Err(RpcError::new(ErrorCode::Unplugged, "the stick is not plugged in"));
        }
        self.refresh();
        Ok(self.adapters())
    }

    pub fn debug_peers(&self, count: u8) -> Result<Value, RpcError> {
        let debug = self.hw.debug().ok_or_else(debug_unavailable)?;
        debug.set_peers(count);
        self.poll_peers();
        Ok(json!({"peers": self.awdl_peers()}))
    }
}

fn debug_unavailable() -> RpcError {
    RpcError::new(ErrorCode::UnknownMethod, "unknown method")
}

/// The list clients see: the sticks plugged in, then the taken ones that are not.
fn build(state: &State) -> Vec<Adapter> {
    let mut shown = Vec::new();
    let mut plugged = HashSet::new();
    for s in &state.seen {
        plugged.insert(s.instance.clone());
        // Shown as in use while its address is read; not, once it shows another stick's.
        let taken = state.taken.contains_key(&s.instance) && !state.is_another(&s.instance);
        let adapter_state = match (taken, s.binding) {
            (true, Binding::Ours) => AdapterState::Ours,
            (_, Binding::Other) => AdapterState::Windows,
            _ => AdapterState::Free,
        };
        let problem = if s.cd_mode {
            Some(Problem::CdMode)
        } else if state.failed.contains(&s.instance) {
            Some(Problem::DriverFailed)
        } else if taken && s.binding != Binding::Ours {
            // Taken, but Windows bound something else meanwhile (a vendor driver installed later).
            Some(Problem::DriverFailed)
        } else if state.awdl_on.is_none()
            && state.awdl.state == AwdlState::Failed
            && state.awdl.adapter_id.as_deref() == Some(AdapterId::of_instance(&s.instance).as_str())
        {
            Some(Problem::RadioFailed)
        } else {
            None
        };
        let id = AdapterId::of_instance(&s.instance);
        shown.push(Adapter {
            id: id.as_str().to_string(),
            name: s.model.name().to_string(),
            model: s.model,
            parts: s.model.parts().to_vec(),
            state: adapter_state,
            wifi_mac: state.macs.get(&s.instance).map(|m| mac_text(*m)),
            bluetooth_address: state.bluetooth_addresses.get(&s.instance).map(|a| bluetooth_address_text(*a)),
            // A model without Bluetooth has no Bluetooth part to show.
            bluetooth: s.model.has_bluetooth().then_some(match (taken, s.bluetooth) {
                (true, Binding::Ours) => AdapterState::Ours,
                (_, Binding::Other) => AdapterState::Windows,
                _ => AdapterState::Free,
            }),
            problem,
        });
    }
    for (instance, known) in state.taken.iter().filter(|(i, _)| !plugged.contains(*i)) {
        let id = AdapterId::of_instance(instance);
        // The model of an absent stick: as last seen, else from its USB id in the instance id.
        let model =
            state.models.get(instance).copied().or_else(|| Model::of_instance(instance)).unwrap_or(Model::Tx10ub);
        shown.push(Adapter {
            id: id.as_str().to_string(),
            name: model.name().to_string(),
            model,
            parts: model.parts().to_vec(),
            state: AdapterState::Unplugged,
            wifi_mac: state.macs.get(instance).copied().or(known.wifi_mac).map(mac_text),
            bluetooth_address: state
                .bluetooth_addresses
                .get(instance)
                .copied()
                .or(known.bluetooth)
                .map(bluetooth_address_text),
            bluetooth: None,
            problem: None,
        });
    }
    shown
}

impl State {
    /// Every instance shown or taken, by its id: what a client's id resolves to.
    fn rebuild_ids(&mut self) {
        let mut ids = BTreeMap::new();
        for s in &self.seen {
            ids.insert(AdapterId::of_instance(&s.instance), s.instance.clone());
        }
        for i in self.taken.keys() {
            ids.insert(AdapterId::of_instance(i), i.clone());
        }
        self.ids = ids;
    }

    /// The addresses the plugged stick `s` is known by now: read from its efuse, from its Bluetooth when the service
    /// opened it, or from Windows while its Bluetooth part is on Windows' driver.
    fn addresses_of(&self, s: &Seen) -> Addresses {
        Addresses {
            wifi_mac: self.macs.get(&s.instance).copied(),
            bluetooth: self.bluetooth_addresses.get(&s.instance).copied().or(s.bluetooth_address),
        }
    }

    /// Keeps, for each taken stick plugged in, the addresses learnt of it; whether anything new was learnt.
    fn learn_taken_addresses(&mut self) -> bool {
        let learnt: Vec<(String, Addresses)> = self
            .seen
            .iter()
            .filter(|s| self.holds_taken(&s.instance))
            .map(|s| (s.instance.clone(), self.addresses_of(s)))
            .collect();
        let mut changed = false;
        for (instance, addresses) in learnt {
            if let Some(known) = self.taken.get_mut(&instance) {
                changed |= known.learn(addresses);
            }
        }
        changed
    }

    fn is_plugged(&self, instance: &str) -> bool {
        self.seen.iter().any(|s| s.instance == instance)
    }

    /// Whether the stick plugged in under a taken stick's name is another stick: an address of each is known for the
    /// same radio and they differ, and none is shared. Windows names a stick by its USB id and serial number, and
    /// sticks that keep the chip maker's default serial number (Realtek's generic RTL8851BU sticks) share one name.
    fn is_another(&self, instance: &str) -> bool {
        let (Some(known), Some(s)) = (self.taken.get(instance), self.seen.iter().find(|s| s.instance == instance))
        else {
            return false;
        };
        let plugged = self.addresses_of(s);
        if known.shares_with(&plugged) {
            return false;
        }
        let wifi = known.wifi_mac.is_some() && plugged.wifi_mac.is_some();
        let bluetooth = known.bluetooth.is_some() && plugged.bluetooth.is_some();
        wifi || bluetooth
    }

    /// Whether the stick plugged in under a taken stick's name is that stick (or the name is not plugged in): not
    /// another one, and not one whose Wi-Fi address is still being read when the taken stick's is known.
    fn holds_taken(&self, instance: &str) -> bool {
        let Some(known) = self.taken.get(instance) else { return false };
        if self.is_another(instance) {
            return false;
        }
        let plugged = self.seen.iter().find(|s| s.instance == instance).map(|s| self.addresses_of(s));
        let confirmed = plugged.is_some_and(|plugged| known.shares_with(&plugged));
        confirmed || !(known.wifi_mac.is_some() && self.mac_reading.contains(instance))
    }

    /// Whether a taken stick of `model` that is not plugged in has a known Wi-Fi address, which a free stick of that
    /// model could be found to have.
    fn may_have_moved(&self, model: Model) -> bool {
        self.taken.iter().any(|(instance, known)| {
            known.wifi_mac.is_some()
                && !self.is_plugged(instance)
                && self.models.get(instance).copied().or_else(|| Model::of_instance(instance)) == Some(model)
        })
    }

    /// The taken sticks not plugged in that a plugged stick is, by their addresses. A stick is never found by its USB
    /// id: only an address it shares with the taken one counts.
    fn moved(&self) -> Vec<Moved> {
        let plugged: Vec<(&Seen, Addresses)> = self.seen.iter().map(|s| (s, self.addresses_of(s))).collect();
        let mut found = Vec::new();
        for (from, known) in &self.taken {
            if known.is_empty() || self.is_plugged(from) {
                continue;
            }
            let holders: Vec<&Seen> = plugged.iter().filter(|(_, a)| known.shares_with(a)).map(|(s, _)| *s).collect();
            let others: Vec<&String> =
                self.taken.iter().filter(|(other, a)| *other != from && known.shares_with(a)).map(|(i, _)| i).collect();
            match holders.as_slice() {
                [] => {}
                [one] if others.is_empty() && !self.taken.contains_key(&one.instance) => {
                    if !self.failed.contains(&one.instance) {
                        found.push(Moved::To { from: from.clone(), to: one.instance.clone() });
                    }
                }
                [one] if others == [&one.instance] => {
                    found.push(Moved::TakenAgain { from: from.clone(), to: one.instance.clone() });
                }
                _ => found.push(Moved::Twins { from: from.clone() }),
            }
        }
        // A stick that two taken sticks' addresses lead to is neither's.
        let targets: Vec<String> = found
            .iter()
            .filter_map(|m| match m {
                Moved::To { to, .. } | Moved::TakenAgain { to, .. } => Some(to.clone()),
                Moved::Twins { .. } => None,
            })
            .collect();
        found
            .into_iter()
            .map(|m| match m {
                Moved::To { from, to } | Moved::TakenAgain { from, to }
                    if targets.iter().filter(|t| **t == to).count() > 1 =>
                {
                    Moved::Twins { from }
                }
                m => m,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
