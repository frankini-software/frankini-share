// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Capability probing: what can this machine do, per transport tier.

use std::net::UdpSocket;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use frankini_share_radio::protocol::{Adapter, AdapterState};
use serde::{Deserialize, Serialize};

use crate::quickshare::ble::{self, Radio};

/// Transport tiers, best first. The order of [`Transport::ALL`] is the fallback order.
///
/// The serialized ids are part of the helper's public output and of the IPC protocol, so they
/// are pinned with explicit renames instead of relying on a naming convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transport {
    /// AirDrop over AWDL, through a USB stick the radio service drives.
    #[serde(rename = "airdrop-awdl")]
    AirDropAwdl,
    #[serde(rename = "airdrop-wifi-aware")]
    AirDropWifiAware,
    #[serde(rename = "quickshare-wifi-direct")]
    QuickShareWifiDirect,
    #[serde(rename = "quickshare-lan")]
    QuickShareLan,
    #[serde(rename = "bluetooth")]
    Bluetooth,
}

impl Transport {
    pub const ALL: [Transport; 5] = [
        Transport::AirDropAwdl,
        Transport::AirDropWifiAware,
        Transport::QuickShareWifiDirect,
        Transport::QuickShareLan,
        Transport::Bluetooth,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Available,
    Unavailable,
    /// The tier has no probe yet, so nothing is known about it.
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Capability {
    pub transport: Transport,
    pub status: Status,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub capabilities: Vec<Capability>,
}

/// How long the look at the radio service may take, all of it: reaching it, its greeting and its list of sticks.
pub const SERVICE_LOOK: Duration = Duration::from_millis(1500);
/// Added to [`SERVICE_LOOK`] for an ask's wait: the look's own thread and runtime.
const LOOK_MARGIN: Duration = Duration::from_millis(250);
/// How long a [`Prober`] keeps the radio service's answer before it looks again.
pub const SERVICE_KEPT: Duration = Duration::from_secs(3);

/// What this computer can do, AirDrop through the installed radio service: one look at it.
pub fn probe() -> Report {
    probe_on(frankini_share_radio::protocol::PIPE_NAME, None)
}

/// The same, AirDrop through the radio service registered with the pipe `pipe`, and what a session knows of AirDrop's
/// link: whether awdl0 is up, or `None` before AirDrop started.
pub fn probe_on(pipe: &str, awdl_up: Option<bool>) -> Report {
    Prober::on(pipe).probe(awdl_up)
}

/// Probes again and again for one owner (a session that answers the app's asks): the radio service's answer is kept
/// for [`SERVICE_KEPT`], and one look at it runs at a time. A look that runs past [`SERVICE_LOOK`] is said late and
/// left to end on its own; the asks meanwhile wait for that same look, and none starts another.
pub struct Prober {
    look: Arc<Look>,
}

impl Default for Prober {
    fn default() -> Self {
        Prober::new()
    }
}

impl Prober {
    /// AirDrop through this build's radio service.
    pub fn new() -> Prober {
        Prober::on(frankini_share_radio::protocol::PIPE_NAME)
    }

    /// AirDrop through the radio service registered with the pipe `pipe`.
    pub fn on(pipe: &str) -> Prober {
        let pipe = pipe.to_string();
        let look = Look::new(Box::new(move || look_at_service(&pipe)), SERVICE_LOOK + LOOK_MARGIN, SERVICE_KEPT);
        Prober { look: Arc::new(look) }
    }

    /// What this computer can do; `awdl_up` as in [`probe_on`].
    pub fn probe(&self, awdl_up: Option<bool>) -> Report {
        report(awdl_up, || self.look.sticks())
    }
}

/// The capabilities, the radio service's sticks from `sticks` when AirDrop's answer needs them.
fn report(awdl_up: Option<bool>, sticks: impl Fn() -> Result<Vec<Adapter>, String>) -> Report {
    let capabilities = Transport::ALL
        .iter()
        .map(|&transport| {
            let (status, reason) = match transport {
                Transport::QuickShareLan => probe_lan(),
                Transport::Bluetooth => bluetooth(&ble::radio()),
                Transport::AirDropAwdl if awdl_up == Some(true) => (Status::Available, "awdl0 is up".to_string()),
                Transport::AirDropAwdl => airdrop_awdl(sticks()),
                _ => (Status::Unknown, "probe not implemented yet".to_string()),
            };
            Capability { transport, status, reason }
        })
        .collect();
    Report { capabilities }
}

/// AirDrop over AWDL, from the radio service's sticks: available when one in use can run AWDL (AWDL itself runs only
/// while AirDrop is wanted), unavailable without one or without the service.
fn airdrop_awdl(sticks: Result<Vec<Adapter>, String>) -> (Status, String) {
    match sticks {
        Ok(sticks) if sticks.iter().any(runs_awdl) => {
            (Status::Available, "the radio service has a stick in use that can run AWDL".to_string())
        }
        Ok(_) => (Status::Unavailable, "no stick in use in the radio service can run AWDL".to_string()),
        Err(why) => (Status::Unavailable, format!("the radio service is not reachable: {why}")),
    }
}

/// A stick taken, plugged in, with a Wi-Fi part and no problem.
fn runs_awdl(stick: &Adapter) -> bool {
    stick.state == AdapterState::Ours && stick.model.has_wifi() && stick.problem.is_none()
}

/// The radio service's sticks, or why there are none.
type Sticks = Result<Vec<Adapter>, String>;

fn late() -> String {
    "it did not answer in time".to_string()
}

/// The looks at the radio service of one [`Prober`]: the last answer and when it came, and whether a look runs.
struct Look {
    /// One look, run on a thread of the look's own.
    look: Box<dyn Fn() -> Sticks + Send + Sync>,
    /// How long an ask waits for a look.
    cap: Duration,
    /// How long an answer is kept.
    kept: Duration,
    state: Mutex<LookState>,
    answered: Condvar,
}

#[derive(Default)]
struct LookState {
    last: Option<(Instant, Sticks)>,
    running: bool,
}

impl Look {
    fn new(look: Box<dyn Fn() -> Sticks + Send + Sync>, cap: Duration, kept: Duration) -> Look {
        Look { look, cap, kept, state: Mutex::new(LookState::default()), answered: Condvar::new() }
    }

    /// The last answer while it is kept; otherwise the answer of the look that runs, started here when none does,
    /// waited for at most `cap`.
    fn sticks(self: &Arc<Self>) -> Sticks {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, sticks)) = &state.last {
            if at.elapsed() < self.kept {
                return sticks.clone();
            }
        }
        if !state.running {
            let look = Arc::clone(self);
            let started = std::thread::Builder::new().name("radio service look".into()).spawn(move || {
                let mut answer = Answer { look, sticks: None };
                answer.sticks = Some((answer.look.look)());
            });
            if let Err(e) = started {
                return Err(e.to_string());
            }
            state.running = true;
        }
        let (state, _) = self
            .answered
            .wait_timeout_while(state, self.cap, |state| state.running)
            .unwrap_or_else(PoisonError::into_inner);
        match &state.last {
            Some((_, sticks)) if !state.running => sticks.clone(),
            _ => Err(late()),
        }
    }
}

/// A look's answer, given as it is dropped: the sticks, or a failure when the look panicked. The look then no longer
/// runs, and the asks that wait for it are told, whichever way it ended.
struct Answer {
    look: Arc<Look>,
    sticks: Option<Sticks>,
}

impl Drop for Answer {
    fn drop(&mut self) {
        let sticks = self.sticks.take().unwrap_or_else(|| Err("the look at the radio service failed".to_string()));
        let mut state = self.look.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.last = Some((Instant::now(), sticks));
        state.running = false;
        self.look.answered.notify_all();
    }
}

/// The sticks of the radio service on `pipe`, within [`SERVICE_LOOK`], on a runtime of its own, so that it works the
/// same from any thread; its connection is bounded by the same time.
fn look_at_service(pipe: &str) -> Sticks {
    match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime.block_on(async {
            tokio::time::timeout(SERVICE_LOOK, sticks_of(pipe)).await.unwrap_or_else(|_| Err(late()))
        }),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(windows)]
async fn sticks_of(pipe: &str) -> Result<Vec<Adapter>, String> {
    use frankini_share_radio::pipe::{connect, ServerCheck};
    let stream = connect(pipe, ServerCheck::for_this_build()).map_err(|e| e.to_string())?;
    let (client, _hello, _events) =
        frankini_share_radio::client::Client::start(stream).await.map_err(|e| e.to_string())?;
    client.adapters_list(SERVICE_LOOK).await.map_err(|e| e.message)
}

#[cfg(not(windows))]
async fn sticks_of(_pipe: &str) -> Result<Vec<Adapter>, String> {
    Err("the radio service runs on Windows only".to_string())
}

/// What the Bluetooth radio's state means for the Bluetooth tier. Only a radio known to be on, off or missing is a
/// certain answer; anything else stays unknown, so the app never says Bluetooth is off when it cannot tell.
fn bluetooth(radio: &Radio) -> (Status, String) {
    match radio {
        Radio::On => (Status::Available, "Bluetooth is on".to_string()),
        Radio::Off => (Status::Unavailable, "Bluetooth is off".to_string()),
        Radio::Disabled => {
            (Status::Unavailable, "Bluetooth is disabled by the adapter's firmware or a hardware switch".to_string())
        }
        Radio::NoAdapter => (Status::Unavailable, "no Bluetooth adapter".to_string()),
        Radio::Unknown(why) => (Status::Unknown, format!("the Bluetooth radio could not be read: {why}")),
    }
}

/// Checks that the OS has a route to a local network.
///
/// Connecting a UDP socket sends no packet: it only makes the OS choose a route and a source
/// address. 192.0.2.1 is a documentation address (RFC 5737), so nothing real is contacted.
fn probe_lan() -> (Status, String) {
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(socket) => socket,
        Err(e) => return (Status::Unavailable, format!("cannot open socket: {e}")),
    };
    if socket.connect("192.0.2.1:9").is_err() {
        return (Status::Unavailable, "no route to a local network".to_string());
    }
    match socket.local_addr() {
        Ok(addr) if !addr.ip().is_loopback() && !addr.ip().is_unspecified() => {
            (Status::Available, format!("local address {}", addr.ip()))
        }
        _ => (Status::Unavailable, "no non-loopback address".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bluetooth_tier_follows_the_radio() {
        assert_eq!(bluetooth(&Radio::On).0, Status::Available);
        assert_eq!(bluetooth(&Radio::Off), (Status::Unavailable, "Bluetooth is off".to_string()));
        assert_eq!(bluetooth(&Radio::NoAdapter), (Status::Unavailable, "no Bluetooth adapter".to_string()));
        let (status, reason) = bluetooth(&Radio::Disabled);
        assert_eq!(status, Status::Unavailable);
        assert!(reason.contains("hardware switch"));
    }

    #[test]
    fn airdrop_is_available_with_a_stick_that_can_run_awdl() {
        use frankini_share_radio::protocol::{Model, Problem};
        let stick = |model, state, problem| Adapter {
            id: "a-1".into(),
            name: "x".into(),
            model,
            parts: Vec::new(),
            state,
            wifi_mac: None,
            bluetooth_address: None,
            bluetooth: None,
            problem,
        };
        assert_eq!(airdrop_awdl(Ok(vec![stick(Model::Tx10ub, AdapterState::Ours, None)])).0, Status::Available);
        assert_eq!(airdrop_awdl(Ok(vec![stick(Model::Esp32, AdapterState::Ours, None)])).0, Status::Available);
        // Not taken, unplugged, or with a problem: no AWDL.
        for other in [
            stick(Model::Tx10ub, AdapterState::Windows, None),
            stick(Model::Tx10ub, AdapterState::Unplugged, None),
            stick(Model::Tx10ub, AdapterState::Ours, Some(Problem::RadioFailed)),
        ] {
            assert_eq!(airdrop_awdl(Ok(vec![other])).0, Status::Unavailable);
        }
        assert_eq!(airdrop_awdl(Ok(Vec::new())).0, Status::Unavailable);
        let (status, reason) = airdrop_awdl(Err("no pipe".into()));
        assert_eq!(status, Status::Unavailable);
        assert!(reason.contains("no pipe"));
    }

    /// A service that is not there is said quickly, as unavailable; awdl0 up says it without asking.
    #[test]
    fn without_the_service_airdrop_is_unavailable_at_once() {
        let nobody = r"\\.\pipe\frankini-share-radio-nobody-here";
        let airdrop = |report: Report| {
            report.capabilities.into_iter().find(|c| c.transport == Transport::AirDropAwdl).unwrap().status
        };
        let started = std::time::Instant::now();
        assert_eq!(airdrop(probe_on(nobody, None)), Status::Unavailable);
        assert!(started.elapsed() < SERVICE_LOOK + Duration::from_secs(1));
        assert_eq!(airdrop(probe_on(nobody, Some(true))), Status::Available);
    }

    /// The radio service on its fake machine: a stick taken makes AirDrop available.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_service_s_sticks_decide() {
        use std::sync::Arc;

        use frankini_share_radio::client::Client;
        use frankini_share_radio::fake::FakeHardware;
        use frankini_share_radio::hardware::MemoryStore;
        use frankini_share_radio::protocol::AdapterId;
        use frankini_share_radio::radio::Radio;

        let radio = Radio::new(Arc::new(FakeHardware::with_one_stick()), Box::new(MemoryStore::default()));
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let session = frankini_share_radio::session::serve(theirs, radio, Box::new(|| true), std::future::pending());
        tokio::spawn(session);
        let (client, _, _events) = Client::start(ours).await.unwrap();
        let wait = Duration::from_secs(5);
        let sticks = client.adapters_list(wait).await.unwrap();
        assert_eq!(airdrop_awdl(Ok(sticks.clone())).0, Status::Unavailable, "not taken yet");
        let id = AdapterId::parse(&sticks[0].id).unwrap();
        assert_eq!(airdrop_awdl(Ok(client.adapters_take(&id, wait).await.unwrap())).0, Status::Available);
    }

    /// An answer is kept for its time; a look past the cap is said late, and the asks meanwhile wait for that same
    /// look instead of starting others.
    #[test]
    fn one_look_runs_at_a_time_and_its_answer_is_kept() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let looks = Arc::new(AtomicUsize::new(0));
        let slow = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let look = {
            let (looks, slow) = (looks.clone(), slow.clone());
            Arc::new(Look::new(
                Box::new(move || {
                    looks.fetch_add(1, Ordering::SeqCst);
                    if slow.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1200));
                    }
                    Ok(Vec::new())
                }),
                Duration::from_millis(100),
                Duration::from_secs(1),
            ))
        };
        // Past the cap: late, and every ask while it runs waits for it alone.
        for _ in 0..5 {
            assert_eq!(look.sticks(), Err(late()));
        }
        assert_eq!(looks.load(Ordering::SeqCst), 1, "no look piled up");
        slow.store(false, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(5);
        while look.state.lock().unwrap().running && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        // Its answer came, and is kept.
        assert_eq!(look.sticks(), Ok(Vec::new()));
        assert_eq!(look.sticks(), Ok(Vec::new()));
        assert_eq!(looks.load(Ordering::SeqCst), 1, "the kept answer, no new look");
        // Once it is old, one new look. Its answer may come past the cap on a busy machine: it is waited for, then
        // kept like the first.
        std::thread::sleep(Duration::from_millis(1100));
        let _ = look.sticks();
        let deadline = Instant::now() + Duration::from_secs(5);
        while look.state.lock().unwrap().running && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(looks.load(Ordering::SeqCst), 2);
        assert_eq!(look.sticks(), Ok(Vec::new()));
    }

    /// A look that panics is a failed look: the asks are answered, and the next look runs.
    #[test]
    fn a_look_that_panics_leaves_nothing_stuck() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let looks = Arc::new(AtomicUsize::new(0));
        let look = {
            let looks = looks.clone();
            Arc::new(Look::new(
                Box::new(move || {
                    if looks.fetch_add(1, Ordering::SeqCst) == 0 {
                        panic!("a look that fails");
                    }
                    Ok(Vec::new())
                }),
                Duration::from_secs(5),
                Duration::ZERO,
            ))
        };
        let started = Instant::now();
        assert_eq!(look.sticks(), Err("the look at the radio service failed".to_string()));
        assert!(started.elapsed() < Duration::from_secs(5), "answered at once, not at the cap");
        assert_eq!(look.sticks(), Ok(Vec::new()));
        assert_eq!(looks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_radio_that_cannot_be_read_is_unknown_not_off() {
        let (status, reason) = bluetooth(&Radio::Unknown("access denied".into()));
        assert_eq!(status, Status::Unknown);
        assert!(reason.contains("access denied"));
    }

    /// The shape the app reads (`transport` and `status`), with the reason beside them.
    #[test]
    fn an_unavailable_bluetooth_is_reported_in_the_protocol_shape() {
        let (status, reason) = bluetooth(&Radio::Off);
        let capability = Capability { transport: Transport::Bluetooth, status, reason };
        assert_eq!(
            serde_json::to_value(&capability).unwrap(),
            serde_json::json!({"transport": "bluetooth", "status": "unavailable", "reason": "Bluetooth is off"})
        );
    }
}
