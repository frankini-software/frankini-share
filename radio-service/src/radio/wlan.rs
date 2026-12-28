// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The stick's Wi-Fi joined to a phone's hotspot for one transfer, and its
//! rules:
//!
//! - only the core asks (`wlan.join` from another program is `forbidden`), and only from the console's session (as
//!   every change);
//! - one client owns the join, the one that asked; another's `wlan.*` is `busy`; the join ends when its owner goes
//!   away, on `wlan.stop`, after [`MAX_JOIN`], or when its stick is released or unplugged;
//! - it runs on the stick AWDL runs on, or on the first taken, plugged stick whose Wi-Fi is ours. One radio, one
//!   channel: AWDL pauses for the join (`awdl.start` meanwhile is `busy`) and starts again on its channel after;
//! - `wlan.status` goes to the owner alone. The log says what happened and on which channel, never the network's name,
//!   its passphrase or the addresses.

use std::sync::{Arc, MutexGuard};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::mpsc;

use super::{Event, Radio};
use crate::hardware::{Binding, WlanLink, WlanReport, WlanRequest, WlanSink};
use crate::protocol::{AdapterId, AwdlState, AwdlStatus, ErrorCode, Level, RpcError, WlanState, WlanStatus};

pub use super::ble::ClientHandle;

/// The longest a join lasts: a transfer's upgrade, never a standing connection.
pub const MAX_JOIN: Duration = Duration::from_secs(10 * 60);

/// The join while a client owns it.
pub(super) struct WlanRun {
    owner: u64,
    events: mpsc::Sender<Event>,
    instance: String,
    /// The join paused AWDL, which starts again after it: on the channel it was asked to stay on, if any.
    resume_awdl: Option<Option<u8>>,
    /// Distinguishes this join's reports and timer from a later one's.
    round: u64,
}

fn not_yours() -> RpcError {
    RpcError::new(ErrorCode::Busy, "another client uses the stick's Wi-Fi")
}

impl Radio {
    pub(super) fn wlan_run(&self) -> MutexGuard<'_, Option<WlanRun>> {
        self.wlan.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether a join holds the stick `instance`'s Wi-Fi (AWDL cannot start there meanwhile).
    pub(super) fn wlan_holds(&self, instance: &str) -> bool {
        self.wlan_run().as_ref().is_some_and(|run| run.instance == instance)
    }

    /// The stick a join runs on: AWDL's, otherwise the first taken, plugged stick whose Wi-Fi is ours.
    fn wlan_stick(&self) -> Option<String> {
        let state = self.lock();
        let usable = |instance: &str| {
            state.holds_taken(instance)
                && state.seen.iter().any(|s| s.instance == instance && s.binding == Binding::Ours)
        };
        match &state.awdl_on {
            Some(instance) if usable(instance) => Some(instance.clone()),
            _ => state.seen.iter().map(|s| s.instance.clone()).find(|i| usable(i)),
        }
    }

    fn tell_owner(&self, status: &WlanStatus) {
        if let Some(run) = &*self.wlan_run() {
            let data = serde_json::to_value(status).unwrap_or(Value::Null);
            // An owner that does not keep up misses a status; the next one, or its end, follows.
            let _ = run.events.try_send(Event { name: "wlan.status", data });
        }
    }

    fn wlan_sink(&self, round: u64) -> WlanSink {
        let me = self.me.clone();
        Arc::new(move |report| {
            if let Some(radio) = me.upgrade() {
                radio.wlan_report(round, report);
            }
        })
    }

    /// Joins the network of `request` for `client` (the core).
    pub async fn wlan_join(&self, client: &ClientHandle, core: bool, request: WlanRequest) -> Result<Value, RpcError> {
        if !core {
            return Err(RpcError::new(ErrorCode::Forbidden, "only Fraŋkini Share's core joins networks"));
        }
        let _change = self.change_turn().await?;
        client.still_there()?;
        if let Some(run) = &*self.wlan_run() {
            if run.owner != client.id {
                return Err(not_yours());
            }
        }
        // A join already running for this client is replaced by the new one.
        self.end_wlan_locked("replaced by another join").await;
        let instance = self
            .wlan_stick()
            .ok_or_else(|| RpcError::new(ErrorCode::NotTaken, "no stick in use here has its Wi-Fi in use here"))?;
        // AWDL pauses on that stick: one radio, one channel.
        let resume_awdl = {
            let state = self.lock();
            (state.awdl_on.as_deref() == Some(instance.as_str()) && state.awdl.state == AwdlState::On)
                .then_some(state.awdl_asked)
        };
        if resume_awdl.is_some() {
            let paused = AwdlStatus {
                state: AwdlState::Paused,
                adapter_id: Some(AdapterId::of_instance(&instance).as_str().to_string()),
                ..AwdlStatus::off()
            };
            self.halt_awdl_locked("the stick's Wi-Fi joins a network for a transfer", paused).await;
        }
        let round = self.next_round();
        let channel = request.channel;
        *self.wlan_run() = Some(WlanRun {
            owner: client.id,
            events: client.events.clone(),
            instance: instance.clone(),
            resume_awdl,
            round,
        });
        let sink = self.wlan_sink(round);
        let target = instance.clone();
        if let Err(e) = self.blocking(move |hw| hw.wlan_join(&target, request, sink)).await {
            self.log(Level::Warn, format!("the stick's Wi-Fi could not join: {}", e.message));
            self.finish_wlan(round, &e.message).await;
            return Err(e);
        }
        match channel {
            Some(channel) => {
                self.log(Level::Info, format!("the stick's Wi-Fi is joining a network on channel {channel}"))
            }
            None => self.log(Level::Info, "the stick's Wi-Fi is joining a network"),
        }
        self.tell_owner(&WlanStatus::joining());
        // The join's longest life.
        let me = self.me.clone();
        if let Ok(runtime) = self.runtime() {
            runtime.spawn(async move {
                tokio::time::sleep(MAX_JOIN).await;
                if let Some(radio) = me.upgrade() {
                    radio.wlan_ended(round, "the join's time is up").await;
                }
            });
        }
        Ok(json!({ "state": "joining" }))
    }

    pub async fn wlan_stop(&self, client: &ClientHandle) -> Result<Value, RpcError> {
        let _change = self.change_turn().await?;
        match &*self.wlan_run() {
            Some(run) if run.owner != client.id => return Err(not_yours()),
            None => return Ok(json!({})),
            Some(_) => {}
        }
        self.end_wlan_locked("stopped").await;
        Ok(json!({}))
    }

    fn next_round(&self) -> u64 {
        let mut state = self.lock();
        state.wlan_rounds += 1;
        state.wlan_rounds
    }

    /// What the machine reports about join `round`.
    fn wlan_report(&self, round: u64, report: WlanReport) {
        if self.wlan_run().as_ref().map(|run| run.round) != Some(round) {
            return;
        }
        match report {
            WlanReport::Up(WlanLink { interface_index, address, prefix, gateway, channel }) => {
                self.log(Level::Info, format!("the stick's Wi-Fi joined a network on channel {channel}: fsq0 is up"));
                self.tell_owner(&WlanStatus {
                    state: WlanState::Up,
                    if_index: Some(interface_index),
                    address: Some(address.to_string()),
                    prefix: Some(prefix),
                    gateway: Some(gateway.to_string()),
                    reason: None,
                });
            }
            WlanReport::Down(why) => {
                let me = self.me.clone();
                let ending = async move {
                    if let Some(radio) = me.upgrade() {
                        radio.wlan_ended(round, &why).await;
                    }
                };
                // The machine's reports come from the service's runtime (the worker's relay task).
                if let Ok(runtime) = self.runtime() {
                    runtime.spawn(ending);
                }
            }
        }
    }

    /// Join `round` ended by itself or by its time: the machine leaves the network, AWDL comes back.
    async fn wlan_ended(&self, round: u64, why: &str) {
        let _change = self.change.lock().await;
        if self.wlan_run().as_ref().map(|run| run.round) != Some(round) {
            return;
        }
        self.end_wlan_locked(why).await;
    }

    /// Ends the join, if any (the change lock held).
    pub(super) async fn end_wlan_locked(&self, why: &str) {
        let Some(round) = self.wlan_run().as_ref().map(|run| run.round) else { return };
        if let Err(e) = self.blocking(|hw| hw.wlan_stop()).await {
            self.log(Level::Warn, format!("the stick's Wi-Fi did not leave the network cleanly: {}", e.message));
        }
        self.finish_wlan(round, why).await;
    }

    async fn finish_wlan(&self, round: u64, why: &str) {
        self.tell_owner(&WlanStatus::down(why));
        let run = {
            let mut slot = self.wlan_run();
            if slot.as_ref().map(|run| run.round) != Some(round) {
                return;
            }
            slot.take()
        };
        self.log(Level::Info, format!("the stick's Wi-Fi left the network ({why})"));
        // AWDL comes back if a client still wants it.
        let wanted = !self.lock().awdl_wanted.is_empty();
        if let Some(asked) = run.and_then(|run| run.resume_awdl).filter(|_| wanted) {
            if let Err(e) = self.start_awdl_locked(asked).await {
                self.log(Level::Warn, format!("AWDL did not come back after the join: {}", e.message));
            }
        }
        // Not brought back (no client wants it, no stick to run it on): the pause is over all the same.
        if self.lock().awdl.state == AwdlState::Paused {
            self.set_awdl(AwdlStatus::off());
        }
    }

    /// The join's owner, if one runs (for tests and the log).
    pub fn wlan_owner(&self) -> Option<u64> {
        self.wlan_run().as_ref().map(|run| run.owner)
    }

    /// The join's stick was released (the change lock held).
    pub(super) async fn wlan_released_locked(&self, instance: &str) {
        if self.wlan_holds(instance) {
            self.end_wlan_locked("its stick was released").await;
        }
    }

    /// The join's stick was unplugged: the join ends, off the caller.
    pub(super) fn wlan_unplugged(&self) {
        let round = {
            let run = self.wlan_run();
            let Some(run) = run.as_ref() else { return };
            if self.is_plugged(&run.instance) {
                return;
            }
            run.round
        };
        let me = self.me.clone();
        if let Ok(runtime) = self.runtime() {
            runtime.spawn(async move {
                if let Some(radio) = me.upgrade() {
                    radio.wlan_ended(round, "its stick was unplugged").await;
                }
            });
        }
    }
}

#[cfg(test)]
mod tests;
