// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The core's link to the radio service: AWDL is asked for while AirDrop
//! is wanted (receiving visible to everyone, or the device list open, or a send running) and let go 30 s after it is
//! not; what the service says about it comes back as awdl0's address and the AWDL peers.
//!
//! The service is optional: without it (not installed, stopped, or this is not Windows) the link stays empty and AirDrop
//! is simply not there. The link connects again whenever the service comes back, asks again after a failure, and
//! follows the sticks in use (`adapters.changed`): with no stick it waits, and a stick taken, plugged in or taken back
//! later starts AWDL while it is wanted ([`Plan`]).
//!
//! The log hears each change: the service reached or not, the sticks in use that can run AWDL, AWDL asked for or let
//! go, and AWDL's state with its reason.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use frankini_share_radio::protocol::{Adapter, AdapterState, AwdlPeer, AwdlState, AwdlStatus, ErrorCode, RpcError};
use serde_json::Value;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// How long AWDL stays up once nothing wants it: a user who hides and shows again does not pay the stick's bring-up.
const LET_GO_AFTER: Duration = Duration::from_secs(30);
/// How long after a failure AWDL is asked for again, while it is still wanted.
const RETRY_AFTER: Duration = Duration::from_secs(10);
const ASK_TIMEOUT: Duration = Duration::from_secs(90);

/// Where the link's lines for the run's log go.
pub type Say = Arc<dyn Fn(String) + Send + Sync>;

/// A connection to the service: its client and its events.
pub type Connection = (frankini_share_radio::client::Client, tokio::sync::mpsc::Receiver<(String, Value)>);

/// How the link reaches the service: [`service`] or [`service_on`], something else in tests (no test depends on whether
/// the machine running it has the service). The same as the Quick Share stick's.
pub type Connect = crate::quickshare::stick_ble::Connect;

/// The installed service, over its pipe ([`frankini_share_radio::protocol::PIPE_NAME`]).
pub fn service() -> Connect {
    service_on(frankini_share_radio::protocol::PIPE_NAME)
}

/// The service registered with the pipe `name` (`\\.\pipe\...`).
pub fn service_on(name: &str) -> Connect {
    crate::quickshare::stick_ble::connect_to(name)
}

/// awdl0 as the service reports it: what the AirDrop sockets bind to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub address: Ipv6Addr,
}

/// The link; the task ends when it is dropped.
pub struct RadioLink {
    wants: Arc<watch::Sender<bool>>,
    pub link: watch::Receiver<Option<Link>>,
    pub peers: watch::Receiver<Vec<AwdlPeer>>,
    current: Arc<std::sync::Mutex<Current>>,
    task: JoinHandle<()>,
}

/// The connection to the service now, whether this link asked it for AWDL since it last let AWDL go, and whether the
/// link was released for good (nothing is asked for any more).
#[derive(Default)]
struct Current {
    client: Option<frankini_share_radio::client::Client>,
    asked: bool,
    released: bool,
}

fn current(current: &std::sync::Mutex<Current>) -> std::sync::MutexGuard<'_, Current> {
    current.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl RadioLink {
    pub fn start(handle: &Handle, say: Say, connect: Connect) -> RadioLink {
        let (wants, wanted) = watch::channel(false);
        let (link_tx, link) = watch::channel(None);
        let (peers_tx, peers) = watch::channel(Vec::new());
        let current: Arc<std::sync::Mutex<Current>> = Arc::default();
        let task = handle.spawn(run(wanted, link_tx, peers_tx, current.clone(), say, connect));
        RadioLink { wants: Arc::new(wants), link, peers, current, task }
    }

    /// A link that only reports `link` and `peers` as given, with no service behind it.
    #[cfg(test)]
    pub fn fixed(
        handle: &Handle,
        link: watch::Receiver<Option<Link>>,
        peers: watch::Receiver<Vec<AwdlPeer>>,
    ) -> RadioLink {
        let (wants, _) = watch::channel(false);
        let task = handle.spawn(std::future::pending());
        RadioLink { wants: Arc::new(wants), link, peers, current: Arc::default(), task }
    }

    /// Whether AirDrop is wanted now; nothing once the link was released.
    pub fn want(&self, on: bool) {
        if !current(&self.current).released {
            want(&self.wants, on);
        }
    }

    /// The same, for tasks that end on their own.
    pub fn wanter(&self) -> Arc<watch::Sender<bool>> {
        self.wants.clone()
    }

    /// AirDrop is no longer wanted, for good: from now on the link asks for nothing (a start it was about to send is
    /// not sent), its task ends, and its connection to the service is closed without waiting for an answer. The
    /// service stops the AWDL a client asked for when that client goes, as `awdl.stop` would, so nothing is left
    /// running; stopping the stick takes the service seconds, which the end of the run does not wait for.
    pub fn release(&self) {
        let client = {
            let mut current = current(&self.current);
            current.released = true;
            current.asked = false;
            current.client.take()
        };
        want(&self.wants, false);
        // The task first, so that it does not connect again when the connection ends.
        self.task.abort();
        if let Some(client) = client {
            client.close();
        }
    }
}

/// Says whether AirDrop is wanted; a change only when it is one.
pub fn want(wants: &watch::Sender<bool>, on: bool) {
    wants.send_if_modified(|current| std::mem::replace(current, on) != on);
}

impl Drop for RadioLink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// awdl0 from a status, when AWDL is on.
pub fn link_of(status: &AwdlStatus) -> Option<Link> {
    if status.state != AwdlState::On {
        return None;
    }
    let address: Ipv6Addr = status.address.as_deref()?.parse().ok()?;
    // Only a link-local address is awdl0's.
    (address.segments()[0] & 0xffc0 == 0xfe80).then_some(Link { index: status.interface_index?, address })
}

async fn run(
    mut wanted: watch::Receiver<bool>,
    link: watch::Sender<Option<Link>>,
    peers: watch::Sender<Vec<AwdlPeer>>,
    now: Arc<std::sync::Mutex<Current>>,
    say: Say,
    connect: Connect,
) {
    let mut pause = Duration::from_secs(2);
    // What was said last about reaching the service, so that a retry loop says it once.
    let mut told: Option<String> = None;
    loop {
        match connect().await {
            Ok((client, events)) => {
                pause = Duration::from_secs(2);
                say("AirDrop: connected to the radio service".into());
                told = None;
                current(&now).client = Some(client.clone());
                serve(&client, events, &mut wanted, &link, &peers, &now, &say).await;
                *current(&now) = Current::default();
                say("AirDrop: the radio service went away".into());
            }
            Err(e) => {
                let why = e.to_string();
                if told.as_ref() != Some(&why) {
                    say(format!("AirDrop: the radio service is not reachable: {why}"));
                    told = Some(why);
                }
            }
        }
        let _ = link.send(None);
        let _ = peers.send(Vec::new());
        pause_before_retry(pause, &mut wanted).await;
        pause = (pause * 2).min(Duration::from_secs(30));
    }
}

/// The pause between two attempts. It ends early when AirDrop becomes wanted during it (try at once rather than at
/// its end), never because AirDrop already is: a service that refuses at once would otherwise be asked again without
/// any pause, hundreds of times a second.
async fn pause_before_retry(pause: Duration, wanted: &mut watch::Receiver<bool>) {
    wanted.borrow_and_update();
    let becomes_wanted = async {
        while wanted.changed().await.is_ok() {
            if *wanted.borrow_and_update() {
                return;
            }
        }
        // Nobody can want it any more: only the pause ends the wait.
        std::future::pending::<()>().await
    };
    tokio::select! {
        _ = tokio::time::sleep(pause) => {}
        _ = becomes_wanted => {}
    }
}

/// The sticks in use here that can run AWDL (taken, plugged, with a Wi-Fi part), by id.
fn awdl_sticks(adapters: Vec<Adapter>) -> BTreeSet<String> {
    adapters.into_iter().filter(|a| a.state == AdapterState::Ours && a.model.has_wifi()).map(|a| a.id).collect()
}

/// The adapters of an `adapters.changed` event; none when its data is not a list of adapters.
fn adapters_of(data: &Value) -> Option<Vec<Adapter>> {
    serde_json::from_value(data.get("adapters")?.clone()).ok()
}

/// What the link does when its plan is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Ask the service to start AWDL.
    Ask,
    /// Ask the service to stop AWDL.
    LetGo,
    Wait,
}

/// What follows an `awdl.start` that was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    Nothing,
    /// No stick can run AWDL: asked again when one is taken or plugged in.
    WaitForStick,
    /// The service refuses this client: asked again when AirDrop is wanted anew or the sticks change.
    WaitForChange,
    RetryIn(Duration),
}

/// When AWDL is asked for and let go, on one connection to the service. Every input is an event: AirDrop wanted or
/// not, AWDL's state, the sticks in use, an `awdl.start` answered. The plan says when it is due next; then [`Plan::step`]
/// says what to do. One `awdl.start` at a time; a start that found no stick waits for the sticks to change, never for a
/// time.
#[derive(Debug)]
struct Plan {
    wanted: bool,
    state: AwdlState,
    /// The sticks in use that can run AWDL; none until the service said.
    sticks: Option<BTreeSet<String>>,
    /// An `awdl.start` is waiting for its answer.
    asking: bool,
    /// An `awdl.stop` is waiting for its answer.
    letting_go: bool,
    /// When AWDL is to be let go, while it is not wanted.
    let_go_at: Option<Instant>,
    /// The last `awdl.start` was refused for a reason only an event can change.
    held: bool,
    due: Option<Instant>,
}

impl Plan {
    fn new(wanted: bool, state: AwdlState, now: Instant) -> Plan {
        let let_go_at = (!wanted).then_some(now);
        Plan { wanted, state, sticks: None, asking: false, letting_go: false, held: false, due: Some(now), let_go_at }
    }

    fn want(&mut self, on: bool, now: Instant) {
        self.wanted = on;
        if on {
            self.held = false;
            self.let_go_at = None;
            self.due = Some(now);
        } else {
            self.let_go_at = Some(now + LET_GO_AFTER);
            self.due = self.let_go_at;
        }
    }

    /// Due at `at` at the latest: a time already set that comes sooner stays, so that a repeated event never puts
    /// off what is due.
    fn due_by(&mut self, at: Instant) {
        self.due = Some(self.due.map_or(at, |due| due.min(at)));
    }

    /// AWDL runs, or may soon, while nothing wants it: let go when the time set for it comes (or now, if it passed).
    fn let_go_when_due(&mut self, now: Instant) {
        if !self.wanted {
            self.due_by(self.let_go_at.unwrap_or(now).max(now));
        }
    }

    fn state(&mut self, state: AwdlState, now: Instant) {
        self.state = state;
        match state {
            // Paused, the service brings it back by itself when the stick's Wi-Fi leaves its transfer's network.
            AwdlState::On | AwdlState::Starting | AwdlState::Paused => {
                self.held = false;
                self.let_go_when_due(now);
            }
            AwdlState::Failed if self.wanted => self.due_by(now + RETRY_AFTER),
            // Stopped while wanted: asked for again after a pause, not at once. A stick taken back or unplugged says
            // so by its own event (`adapters.changed`, which the service sends after this state), and that event
            // decides: no stick left asks nothing, a stick back asks at once. Without one (the service stopped AWDL
            // for its own reasons), the pause ends in a new start.
            AwdlState::Off if self.wanted => self.due_by(now + RETRY_AFTER),
            AwdlState::Failed | AwdlState::Off => {}
        }
    }

    /// The sticks in use as the service lists them now; the line for the log when they changed.
    fn sticks(&mut self, sticks: Option<BTreeSet<String>>, now: Instant) -> Option<String> {
        let sticks = sticks?;
        if self.sticks.as_ref() == Some(&sticks) {
            return None;
        }
        let count = sticks.len();
        self.sticks = Some(sticks);
        if count == 0 {
            return Some("AirDrop: no stick in use can run AWDL".into());
        }
        self.held = false;
        if self.wanted {
            self.due = Some(now);
        }
        Some(format!("AirDrop: {count} stick(s) in use can run AWDL"))
    }

    fn answered(&mut self, result: Result<(), ErrorCode>, now: Instant) -> After {
        self.asking = false;
        match result {
            Ok(()) => {
                // A start answered after AirDrop stopped being wanted is let go all the same.
                self.let_go_when_due(now);
                After::Nothing
            }
            Err(ErrorCode::NotTaken | ErrorCode::Unplugged) => {
                self.held = true;
                After::WaitForStick
            }
            Err(ErrorCode::Forbidden) => {
                self.held = true;
                After::WaitForChange
            }
            Err(_) if self.wanted => {
                self.due = Some(now + RETRY_AFTER);
                After::RetryIn(RETRY_AFTER)
            }
            Err(_) => After::Nothing,
        }
    }

    /// An `awdl.stop` was answered: refused while AWDL still runs and is not wanted, it is asked again after a
    /// pause, which is returned.
    fn let_go_answered(&mut self, result: Result<(), ErrorCode>, now: Instant) -> Option<Duration> {
        self.letting_go = false;
        let running = matches!(self.state, AwdlState::On | AwdlState::Starting | AwdlState::Paused);
        match result {
            Err(_) if !self.wanted && running => {
                self.due_by(now + RETRY_AFTER);
                Some(RETRY_AFTER)
            }
            _ => None,
        }
    }

    /// What to do now that the plan is due.
    fn step(&mut self) -> Step {
        self.due = None;
        let running = matches!(self.state, AwdlState::On | AwdlState::Starting | AwdlState::Paused);
        let a_stick = self.sticks.as_ref().is_none_or(|s| !s.is_empty());
        if self.wanted && !running && !self.asking && !self.held && a_stick {
            self.asking = true;
            Step::Ask
        } else if !self.wanted && running && !self.letting_go {
            self.letting_go = true;
            Step::LetGo
        } else {
            Step::Wait
        }
    }
}

/// One connection: keeps AWDL as wanted and reports it, until the service goes away. The sticks in use are followed
/// through `adapters.changed`, so that a stick taken, plugged in or taken back later starts AWDL while it is wanted.
async fn serve(
    client: &frankini_share_radio::client::Client,
    mut events: tokio::sync::mpsc::Receiver<(String, Value)>,
    wanted: &mut watch::Receiver<bool>,
    link: &watch::Sender<Option<Link>>,
    peers: &watch::Sender<Vec<AwdlPeer>>,
    now: &std::sync::Mutex<Current>,
    say: &Say,
) {
    let mut status = client.awdl_status(ASK_TIMEOUT).await.unwrap_or_default();
    let _ = link.send(link_of(&status));
    say(format!("AirDrop: AWDL is {}", state_text(&status)));
    let mut plan = Plan::new(*wanted.borrow_and_update(), status.state, Instant::now());
    if let Ok(list) = client.adapters_list(ASK_TIMEOUT).await {
        if let Some(line) = plan.sticks(Some(awdl_sticks(list)), Instant::now()) {
            say(line);
        }
    }
    let (answer, mut answers) = tokio::sync::mpsc::channel::<Result<(), RpcError>>(1);
    let (let_go, mut let_go_answers) = tokio::sync::mpsc::channel::<Result<(), RpcError>>(1);
    loop {
        tokio::select! {
            event = events.recv() => match event {
                None => return,
                Some((name, data)) if name == "awdl.status" => {
                    if let Ok(new) = serde_json::from_value::<AwdlStatus>(data) {
                        if (new.state, new.channel) != (status.state, status.channel) {
                            say(format!("AirDrop: AWDL is {}", state_text(&new)));
                        }
                        status = new;
                        let _ = link.send(link_of(&status));
                        plan.state(status.state, Instant::now());
                    }
                }
                Some((name, data)) if name == "awdl.peers" => {
                    if let Ok(list) = serde_json::from_value::<Vec<AwdlPeer>>(data["peers"].clone()) {
                        let _ = peers.send(list);
                    }
                }
                Some((name, data)) if name == "adapters.changed" => {
                    if let Some(line) = plan.sticks(adapters_of(&data).map(awdl_sticks), Instant::now()) {
                        say(line);
                    }
                }
                Some(_) => {}
            },
            changed = wanted.changed() => {
                if changed.is_err() {
                    return;
                }
                plan.want(*wanted.borrow_and_update(), Instant::now());
            }
            Some(result) = let_go_answers.recv() => {
                let code = result.as_ref().map(|_| ()).map_err(|e| e.code);
                match (plan.let_go_answered(code, Instant::now()), result) {
                    (_, Ok(())) => current(now).asked = false,
                    (Some(pause), Err(e)) => say(format!(
                        "AirDrop: AWDL was not let go: {}; asking again in {} s",
                        e.message,
                        pause.as_secs()
                    )),
                    (None, Err(e)) => say(format!("AirDrop: AWDL was not let go: {}", e.message)),
                }
            }
            Some(result) = answers.recv() => {
                let code = result.as_ref().map(|_| ()).map_err(|e| e.code);
                match (plan.answered(code, Instant::now()), result) {
                    (_, Ok(())) => {}
                    (After::WaitForStick, Err(e)) => {
                        say(format!("AirDrop: AWDL was not started: {}; it starts when a stick is in use", e.message));
                    }
                    (After::WaitForChange, Err(e)) => say(format!("AirDrop: AWDL was not started: {}", e.message)),
                    (After::RetryIn(pause), Err(e)) => say(format!(
                        "AirDrop: AWDL was not started: {}; asking again in {} s",
                        e.message,
                        pause.as_secs()
                    )),
                    (After::Nothing, Err(e)) => say(format!("AirDrop: AWDL was not started: {}", e.message)),
                }
            }
            () = async { tokio::time::sleep_until(plan.due.expect("the branch runs only while `due` is set (its `if`)")).await }, if plan.due.is_some() => {
                match plan.step() {
                    // Asked off the event loop: starting takes seconds, and events must keep flowing meanwhile.
                    // Released: the run is ending, nothing more is asked for.
                    Step::Ask if current(now).released => {}
                    Step::Ask => {
                        say("AirDrop: asking the radio service for AWDL".into());
                        current(now).asked = true;
                        let (client, answer) = (client.clone(), answer.clone());
                        tokio::spawn(async move {
                            let result = client.awdl_start(None, ASK_TIMEOUT).await.map(|_| ());
                            let _ = answer.send(result).await;
                        });
                    }
                    Step::LetGo => {
                        say("AirDrop: letting AWDL go (nothing wants it)".into());
                        let (client, let_go) = (client.clone(), let_go.clone());
                        tokio::spawn(async move {
                            let result = client.awdl_stop(ASK_TIMEOUT).await.map(|_| ());
                            let _ = let_go.send(result).await;
                        });
                    }
                    Step::Wait => {}
                }
            }
        }
    }
}

/// AWDL's state as the log says it: on (with awdl0's interface and channel), starting, off, or failed with the reason.
fn state_text(status: &AwdlStatus) -> String {
    match status.state {
        AwdlState::On => format!(
            "on (channel {}, awdl0 interface {})",
            status.channel.map_or("?".into(), |c| c.to_string()),
            status.interface_index.map_or("?".into(), |i| i.to_string())
        ),
        AwdlState::Starting => "starting".into(),
        AwdlState::Off => "off".into(),
        AwdlState::Paused => "paused while the stick's Wi-Fi carries a transfer".into(),
        AwdlState::Failed => {
            format!("failed: {}", status.error.as_ref().map_or("no reason given", |e| e.message.as_str()))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn awdl_states_are_said_without_addresses() {
        let on = AwdlStatus { channel: Some(44), ..status(AwdlState::On, Some("fe80::81b:2cff:fe3d:4e78"), Some(64)) };
        assert_eq!(state_text(&on), "on (channel 44, awdl0 interface 64)");
        let failed = AwdlStatus {
            error: Some(frankini_share_radio::protocol::RpcError::new(
                frankini_share_radio::protocol::ErrorCode::Unplugged,
                "the stick was unplugged",
            )),
            ..status(AwdlState::Failed, None, None)
        };
        assert_eq!(state_text(&failed), "failed: the stick was unplugged");
    }

    fn status(state: AwdlState, address: Option<&str>, index: Option<u32>) -> AwdlStatus {
        AwdlStatus { state, address: address.map(String::from), interface_index: index, ..AwdlStatus::off() }
    }

    #[tokio::test]
    async fn a_retry_waits_its_pause_while_airdrop_stays_wanted() {
        let (wants, mut wanted) = watch::channel(true);
        let started = std::time::Instant::now();
        pause_before_retry(Duration::from_millis(300), &mut wanted).await;
        assert!(started.elapsed() >= Duration::from_millis(300), "already wanted is no reason to try at once");
        // Becoming wanted during the pause ends it.
        wants.send_replace(false);
        let started = std::time::Instant::now();
        let waiting = tokio::spawn(async move { pause_before_retry(Duration::from_secs(30), &mut wanted).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        wants.send_replace(true);
        waiting.await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    fn ids(list: &[&str]) -> Option<BTreeSet<String>> {
        Some(list.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn a_stick_taken_after_a_refused_start_starts_awdl_once() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::Off, now);
        // The sticks are not known yet: AWDL is asked for at once.
        assert_eq!(plan.step(), Step::Ask);
        assert_eq!(plan.answered(Err(ErrorCode::NotTaken), now), After::WaitForStick);
        assert_eq!(plan.due, None, "no stick: nothing is due, nothing is polled");
        // The service lists no stick in use, then the stick is taken.
        assert_eq!(plan.sticks(ids(&[]), now).as_deref(), Some("AirDrop: no stick in use can run AWDL"));
        assert_eq!(plan.due, None);
        assert_eq!(plan.sticks(ids(&["a-1"]), now).as_deref(), Some("AirDrop: 1 stick(s) in use can run AWDL"));
        assert_eq!(plan.due, Some(now));
        assert_eq!(plan.step(), Step::Ask);
        // The same list again (an address read, a refresh) asks nothing more, nor does a due plan while asking.
        assert_eq!(plan.sticks(ids(&["a-1"]), now), None);
        plan.want(true, now);
        assert_eq!(plan.step(), Step::Wait, "one start at a time");
        assert_eq!(plan.answered(Ok(()), now), After::Nothing);
        plan.state(AwdlState::Starting, now);
        plan.state(AwdlState::On, now);
        assert_eq!(plan.step(), Step::Wait);
    }

    #[test]
    fn a_paused_awdl_is_not_asked_for_and_is_let_go_when_no_longer_wanted() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::On, now);
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Wait);
        // The stick's Wi-Fi joins a network for a Quick Share send: the service brings AWDL back by itself.
        plan.state(AwdlState::Paused, now);
        assert_eq!(plan.step(), Step::Wait, "no start asked while paused");
        plan.want(false, now);
        assert_eq!(plan.step(), Step::LetGo, "a pause is let go like a running AWDL");
    }

    #[test]
    fn without_a_stick_nothing_is_asked() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::Off, now);
        plan.sticks(ids(&[]), now);
        assert_eq!(plan.step(), Step::Wait);
        // Wanted again, still no stick.
        plan.want(false, now);
        plan.want(true, now);
        assert_eq!(plan.step(), Step::Wait);
    }

    #[test]
    fn a_stick_that_goes_stops_the_retries_until_it_comes_back() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::On, now);
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Wait);
        // Unplugged: AWDL failed, the retry finds no stick.
        plan.state(AwdlState::Failed, now);
        assert_eq!(plan.due, Some(now + RETRY_AFTER));
        assert!(plan.sticks(ids(&[]), now).is_some());
        assert_eq!(plan.step(), Step::Wait);
        assert_eq!(plan.due, None);
        // Plugged back in (still taken): asked at once.
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Ask);
    }

    #[test]
    fn a_busy_service_is_asked_again_after_a_pause() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::Off, now);
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Ask);
        assert_eq!(plan.answered(Err(ErrorCode::Busy), now), After::RetryIn(RETRY_AFTER));
        assert_eq!(plan.due, Some(now + RETRY_AFTER));
        assert_eq!(plan.step(), Step::Ask);
        // Not wanted any more: a refusal schedules nothing.
        plan.want(false, now);
        assert_eq!(plan.answered(Err(ErrorCode::Busy), now), After::Nothing);
    }

    #[test]
    fn a_refused_client_waits_for_a_new_want() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::Off, now);
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Ask);
        assert_eq!(plan.answered(Err(ErrorCode::Forbidden), now), After::WaitForChange);
        plan.due = Some(now);
        assert_eq!(plan.step(), Step::Wait);
        plan.want(true, now);
        assert_eq!(plan.step(), Step::Ask);
    }

    #[test]
    fn awdl_is_let_go_only_when_not_wanted() {
        let now = Instant::now();
        let mut plan = Plan::new(false, AwdlState::Off, now);
        // A stick taken while nothing wants AirDrop starts nothing.
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Wait);
        plan.want(true, now);
        assert_eq!(plan.step(), Step::Ask);
        plan.answered(Ok(()), now);
        plan.state(AwdlState::On, now);
        plan.want(false, now);
        assert_eq!(plan.due, Some(now + LET_GO_AFTER));
        assert_eq!(plan.step(), Step::LetGo);
    }

    #[test]
    fn a_start_answered_after_the_release_time_is_let_go() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::Off, now);
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Ask);
        plan.want(false, now);
        // The release time comes while the start is still asked for: nothing runs yet.
        let late = now + LET_GO_AFTER + Duration::from_secs(5);
        assert_eq!(plan.step(), Step::Wait);
        // The answer, then the state: due at once, since the release time passed.
        assert_eq!(plan.answered(Ok(()), late), After::Nothing);
        plan.state(AwdlState::On, late);
        assert_eq!(plan.due, Some(late));
        assert_eq!(plan.step(), Step::LetGo);
    }

    #[test]
    fn a_start_running_before_its_answer_is_let_go_too() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::Off, now);
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Ask);
        plan.want(false, now);
        assert_eq!(plan.step(), Step::Wait);
        // The state first, then the answer.
        let late = now + LET_GO_AFTER + Duration::from_secs(5);
        plan.state(AwdlState::Starting, late);
        plan.state(AwdlState::On, late);
        assert_eq!(plan.answered(Ok(()), late), After::Nothing);
        assert_eq!(plan.due, Some(late));
        assert_eq!(plan.step(), Step::LetGo);
        // Before the release time the release time holds, and a repeated state does not put it off.
        let mut plan = Plan::new(false, AwdlState::Off, now);
        plan.want(true, now);
        plan.step();
        plan.want(false, now);
        plan.state(AwdlState::On, now + Duration::from_secs(1));
        plan.state(AwdlState::On, now + Duration::from_secs(2));
        assert_eq!(plan.due, Some(now + LET_GO_AFTER));
    }

    #[test]
    fn awdl_stopped_while_wanted_is_asked_for_again_after_a_pause() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::On, now);
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Wait);
        plan.state(AwdlState::Off, now);
        assert_eq!(plan.due, Some(now + RETRY_AFTER), "not at once");
        assert_eq!(plan.step(), Step::Ask);
    }

    #[test]
    fn awdl_stopped_by_a_stick_released_waits_for_the_stick() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::On, now);
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.step(), Step::Wait);
        // The release: Off first, then the sticks without it.
        plan.state(AwdlState::Off, now);
        plan.sticks(ids(&[]), now);
        assert_eq!(plan.step(), Step::Wait, "no stick: nothing is asked");
        // Taken back: asked once, at once.
        plan.sticks(ids(&["a-1"]), now);
        assert_eq!(plan.due, Some(now));
        assert_eq!(plan.step(), Step::Ask);
    }

    #[test]
    fn a_refused_let_go_is_asked_again_after_a_pause() {
        let now = Instant::now();
        let mut plan = Plan::new(true, AwdlState::On, now);
        plan.want(false, now);
        assert_eq!(plan.step(), Step::LetGo);
        // One stop at a time.
        plan.due = Some(now);
        assert_eq!(plan.step(), Step::Wait);
        assert_eq!(plan.let_go_answered(Err(ErrorCode::Busy), now), Some(RETRY_AFTER));
        assert_eq!(plan.due, Some(now + RETRY_AFTER));
        assert_eq!(plan.step(), Step::LetGo);
        assert_eq!(plan.let_go_answered(Ok(()), now), None);
        plan.state(AwdlState::Off, now);
        assert_eq!(plan.step(), Step::Wait);
    }

    #[test]
    fn only_taken_sticks_with_wifi_run_awdl() {
        let adapter = |id: &str, state: &str| json!({ "id": id, "name": "x", "model": "tx10ub", "parts": ["wifi", "bluetooth"], "state": state });
        let list =
            json!({ "adapters": [adapter("a-1", "ours"), adapter("a-2", "windows"), adapter("a-3", "unplugged")] });
        assert_eq!(adapters_of(&list).map(awdl_sticks), ids(&["a-1"]));
        assert_eq!(adapters_of(&json!({ "adapters": [] })).map(awdl_sticks), ids(&[]));
        assert_eq!(adapters_of(&json!({ "other": 1 })), None);
    }

    /// The radio service in memory over the fake machine, as the core reaches it.
    mod with_the_service_parts {
        use super::*;
        pub use frankini_share_radio::client::Client;
        pub use frankini_share_radio::fake::FakeHardware;
        pub use frankini_share_radio::hardware::MemoryStore;
        pub use frankini_share_radio::radio::Radio;

        pub const WAIT: Duration = Duration::from_secs(10);

        pub fn to(radio: &Arc<frankini_share_radio::radio::Radio>) -> Connect {
            let radio = radio.clone();
            Arc::new(move || {
                let radio = radio.clone();
                Box::pin(async move {
                    let (ours, theirs) = tokio::io::duplex(256 * 1024);
                    tokio::spawn(frankini_share_radio::session::serve_client(
                        theirs,
                        radio,
                        Box::new(|| true),
                        true,
                        std::future::pending(),
                    ));
                    let (client, _, events) = Client::start(ours).await?;
                    Ok((client, events))
                })
            })
        }

        /// The app's side: a client whose events are read and dropped.
        pub async fn app(radio: &Arc<Radio>) -> Client {
            let (client, mut events) = (to(radio))().await.unwrap();
            tokio::spawn(async move { while events.recv().await.is_some() {} });
            client
        }

        pub async fn until(what: &str, mut done: impl FnMut() -> bool) {
            tokio::time::timeout(WAIT, async {
                while !done() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{what}"));
        }
    }

    mod with_the_service {
        use super::with_the_service_parts::*;
        use super::*;
        use std::sync::Mutex;

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn awdl_follows_the_stick_taken_released_and_taken_again() {
            let radio = Radio::new(Arc::new(FakeHardware::with_one_stick()), Box::new(MemoryStore::default()));
            let lines: Arc<Mutex<Vec<String>>> = Arc::default();
            let say: Say = {
                let lines = lines.clone();
                Arc::new(move |line| lines.lock().unwrap().push(line))
            };
            let said = |prefix: &str| lines.lock().unwrap().iter().filter(|l| l.starts_with(prefix)).count();
            let link = RadioLink::start(&Handle::current(), say, to(&radio));
            link.want(true);
            until("the stick in use is reported missing", || said("AirDrop: no stick in use can run AWDL") == 1).await;
            assert!(link.link.borrow().is_none());

            let app = app(&radio).await;
            let list = app.request("adapters.list", Value::Null, WAIT).await.unwrap();
            let id = list["adapters"][0]["id"].as_str().unwrap().to_string();
            app.request("adapters.take", json!({ "id": id }), WAIT).await.unwrap();
            until("AWDL starts on the stick taken later", || link.link.borrow().is_some_and(|l| l.index == 99)).await;
            assert_eq!(said("AirDrop: asking the radio service for AWDL"), 1, "{:?}", lines.lock().unwrap());

            app.request("adapters.release", json!({ "id": id }), WAIT).await.unwrap();
            until("awdl0 is forgotten with its stick", || link.link.borrow().is_none()).await;
            until("the stick is reported gone", || said("AirDrop: no stick in use can run AWDL") == 2).await;

            app.request("adapters.take", json!({ "id": id }), WAIT).await.unwrap();
            until("AWDL starts on the stick taken back", || link.link.borrow().is_some()).await;
            // Some time for a duplicate to show.
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(said("AirDrop: asking the radio service for AWDL"), 2, "{:?}", lines.lock().unwrap());
            assert_eq!(said("AirDrop: AWDL was not started"), 0, "{:?}", lines.lock().unwrap());
        }
    }

    mod released {
        use super::with_the_service_parts::*;
        use super::*;

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_released_link_leaves_awdl_off_and_asks_nothing_more() {
            let radio = Radio::new(Arc::new(FakeHardware::with_one_stick()), Box::new(MemoryStore::default()));
            let say: Say = Arc::new(|_| {});
            let link = RadioLink::start(&Handle::current(), say, to(&radio));
            let app = app(&radio).await;
            let list = app.request("adapters.list", Value::Null, WAIT).await.unwrap();
            let id = list["adapters"][0]["id"].as_str().unwrap().to_string();
            app.request("adapters.take", json!({ "id": id }), WAIT).await.unwrap();
            link.want(true);
            until("AWDL runs for the link", || link.link.borrow().is_some()).await;
            link.release();
            let off = || async {
                let status = app.request("awdl.status", Value::Null, WAIT).await.unwrap();
                serde_json::from_value::<AwdlStatus>(status).unwrap().state == AwdlState::Off
            };
            // The service saw the link's connection go, and stopped the AWDL it had asked for.
            let deadline = Instant::now() + WAIT;
            while !off().await {
                assert!(Instant::now() < deadline, "AWDL is off soon after the release");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // Wanted again after the release: nothing is asked.
            link.want(true);
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(off().await);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn airdrop_shut_down_leaves_awdl_off() {
            use crate::airdrop::{updates_channel, Air, AirDrop};
            let radio = Radio::new(Arc::new(FakeHardware::with_one_stick()), Box::new(MemoryStore::default()));
            let app = app(&radio).await;
            let list = app.request("adapters.list", Value::Null, WAIT).await.unwrap();
            let id = list["adapters"][0]["id"].as_str().unwrap().to_string();
            app.request("adapters.take", json!({ "id": id }), WAIT).await.unwrap();
            let link = RadioLink::start(&Handle::current(), Arc::new(|_| {}), to(&radio));
            let (updates, _received) = updates_channel();
            // No announcement and no Bluetooth: only AWDL matters here.
            let air = Air {
                port: 0,
                announce: Arc::new(|_, _, _| Box::pin(async { None })),
                advertise: Arc::new(|| Ok(Box::new(()) as Box<dyn Send>)),
            };
            let airdrop = AirDrop::start_on(&Handle::current(), Arc::new(|_| {}), updates, link, air);
            airdrop.discover(true);
            until("AWDL runs for AirDrop", || airdrop.link_up()).await;
            airdrop.shutdown().await;
            let deadline = Instant::now() + WAIT;
            loop {
                let status = app.request("awdl.status", Value::Null, WAIT).await.unwrap();
                if serde_json::from_value::<AwdlStatus>(status).unwrap().state == AwdlState::Off {
                    break;
                }
                assert!(Instant::now() < deadline, "AWDL is off soon after AirDrop ends");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    #[test]
    fn only_a_running_awdl_with_a_link_local_address_is_a_link() {
        assert_eq!(
            link_of(&status(AwdlState::On, Some("fe80::81b:2cff:fe3d:4e78"), Some(12))),
            Some(Link { index: 12, address: "fe80::81b:2cff:fe3d:4e78".parse().unwrap() })
        );
        assert_eq!(link_of(&status(AwdlState::Starting, Some("fe80::1"), Some(12))), None);
        assert_eq!(link_of(&status(AwdlState::On, Some("2001:db8::1"), Some(12))), None);
        assert_eq!(link_of(&status(AwdlState::On, Some("not an address"), Some(12))), None);
        assert_eq!(link_of(&status(AwdlState::On, Some("fe80::1"), None)), None);
    }
}
