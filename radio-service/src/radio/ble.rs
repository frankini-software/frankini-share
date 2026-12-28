// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The stick's Bluetooth as Quick Share's second BLE medium, and its rules:
//!
//! - one client owns the medium at a time, the one that opened it; every other `ble.*` call of another client is
//!   `busy`, and the medium closes when its owner goes away;
//! - it runs on the stick AWDL runs on, or, without AWDL, on the first taken, plugged stick whose Bluetooth is ours;
//!   releasing or unplugging that stick closes it;
//! - at most [`MAX_BLE_LINKS`] Weave links at once; a link is used only by the owner and only while it is open;
//! - what the air brings (sightings, links, Weave packets) goes to the owner alone, never to the other clients and
//!   never into the log. Sightings are dropped when the owner does not keep up; a link whose packets the owner does
//!   not take in time is closed, so that the service never waits on a client.
//!
//! The medium's status (`ble.status`: the stick's own address, its slots, whether it has the antenna) goes to every
//! client, as AWDL's does.

use std::collections::BTreeSet;
use std::sync::{Arc, MutexGuard};

use serde_json::{json, Value};
use tokio::sync::mpsc;

use super::{Event, Radio};
use crate::hardware::{Binding, BleCommand, BleReport, BleSink};
use crate::link::LAST_BROKER_LINK;
use crate::protocol::{
    bluetooth_address_text, encode_bytes, AdapterId, BleAdvertisement, BleState, BleStatus, ErrorCode, Level, RpcError,
    MAX_BLE_LINKS,
};

/// A client as the radio knows it: an id unique in this service's life, where its own events go, and whether its
/// connection has ended (a change of its still under way then records nothing for it).
#[derive(Clone)]
pub struct ClientHandle {
    pub id: u64,
    pub events: mpsc::Sender<Event>,
    gone: Arc<std::sync::atomic::AtomicBool>,
}

impl ClientHandle {
    pub fn new(id: u64, events: mpsc::Sender<Event>) -> ClientHandle {
        ClientHandle { id, events, gone: Arc::default() }
    }

    /// The connection ended: from now on nothing is recorded for this client.
    pub fn leave(&self) {
        self.gone.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Fails when the connection has ended. Checked under the change lock before anything is recorded for the
    /// client: the cleanup after its end takes the same lock, so a change either ran before it (and the cleanup
    /// undoes it) or comes after and does nothing.
    pub fn still_there(&self) -> Result<(), RpcError> {
        if self.gone.load(std::sync::atomic::Ordering::SeqCst) {
            Err(RpcError::new(ErrorCode::Unavailable, "the connection has ended"))
        } else {
            Ok(())
        }
    }
}

/// The medium while a client owns it.
pub(super) struct BleRun {
    owner: u64,
    events: mpsc::Sender<Event>,
    instance: String,
    /// Open links, and links asked for that are not open yet.
    links: BTreeSet<u16>,
    next_link: u16,
}

impl BleRun {
    pub(super) fn instance(&self) -> String {
        self.instance.clone()
    }
}

fn not_open() -> RpcError {
    RpcError::new(ErrorCode::Unavailable, "the stick's Bluetooth is not open")
}

fn not_yours() -> RpcError {
    RpcError::new(ErrorCode::Busy, "another client uses the stick's Bluetooth")
}

impl Radio {
    fn ble_run(&self) -> MutexGuard<'_, Option<BleRun>> {
        self.ble.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn ble_status(&self) -> BleStatus {
        self.lock().ble.clone()
    }

    fn set_ble(&self, status: BleStatus) {
        let changed = {
            let mut state = self.lock();
            let changed = state.ble != status;
            state.ble = status.clone();
            changed
        };
        if changed {
            self.emit("ble.status", serde_json::to_value(status).unwrap_or(Value::Null));
        }
    }

    /// Checks that `client` owns the medium.
    fn owner(&self, client: &ClientHandle) -> Result<(), RpcError> {
        match &*self.ble_run() {
            Some(run) if run.owner == client.id => Ok(()),
            Some(_) => Err(not_yours()),
            None => Err(not_open()),
        }
    }

    /// The stick the medium runs on: AWDL's, otherwise the first taken, plugged stick whose Bluetooth is ours.
    fn ble_stick(&self) -> Option<String> {
        let state = self.lock();
        let usable = |instance: &str| {
            state.holds_taken(instance)
                && state
                    .seen
                    .iter()
                    .any(|s| s.instance == instance && s.binding == Binding::Ours && s.bluetooth == Binding::Ours)
        };
        match &state.awdl_on {
            Some(instance) => usable(instance).then(|| instance.clone()),
            None => state.seen.iter().map(|s| s.instance.clone()).find(|i| usable(i)),
        }
    }

    fn ble_sink(&self) -> BleSink {
        let me = self.me.clone();
        std::sync::Arc::new(move |report| {
            if let Some(radio) = me.upgrade() {
                radio.ble_report(report);
            }
        })
    }

    /// Opens the medium for `client`.
    pub async fn ble_open(
        &self,
        client: &ClientHandle,
        name: String,
        advertisement: Option<Vec<u8>>,
    ) -> Result<BleStatus, RpcError> {
        let _change = self.change_turn().await?;
        client.still_there()?;
        if let Some(run) = &*self.ble_run() {
            if run.owner != client.id {
                return Err(not_yours());
            }
        }
        if self.lock().ble.state == BleState::On {
            return Ok(self.ble_status());
        }
        let instance = self.ble_stick().ok_or_else(|| {
            let message = if self.lock().awdl_on.is_some() {
                "the Bluetooth of the stick AWDL runs on is not in use here"
            } else {
                "no stick in use here has its Bluetooth in use here"
            };
            RpcError::new(ErrorCode::NotTaken, message)
        })?;
        let adapter_id = AdapterId::of_instance(&instance).as_str().to_string();
        *self.ble_run() = Some(BleRun {
            owner: client.id,
            events: client.events.clone(),
            instance: instance.clone(),
            links: BTreeSet::new(),
            next_link: 1,
        });
        self.set_ble(BleStatus { state: BleState::Starting, adapter_id: Some(adapter_id.clone()), ..BleStatus::off() });
        let sink = self.ble_sink();
        let target = instance.clone();
        match self.blocking(move |hw| hw.ble_open(&target, &name, advertisement.as_deref(), sink)).await {
            Ok(up) => {
                let status = BleStatus {
                    state: BleState::On,
                    adapter_id: Some(adapter_id),
                    address: Some(bluetooth_address_text(up.address)),
                    slots: Some(up.slots),
                    antenna: up.antenna,
                    error: None,
                };
                let still_wanted = {
                    let run = self.ble_run();
                    if run.is_some() {
                        self.set_ble(status.clone());
                    }
                    run.is_some()
                };
                if !still_wanted {
                    // Its stick was lost while it came up (`ble_lost`): the status says so, and what came up is closed.
                    let _ = self.blocking(|hw| hw.ble_close()).await;
                    return Err(self.ble_status().error.unwrap_or_else(not_open));
                }
                self.lock().bluetooth_addresses.insert(instance.clone(), up.address);
                self.log(Level::Info, format!("{}: Bluetooth open for Quick Share", self.model_name(&instance)));
                self.refresh();
                Ok(status)
            }
            Err(e) => {
                *self.ble_run() = None;
                self.set_ble(BleStatus {
                    state: BleState::Failed,
                    adapter_id: Some(adapter_id),
                    error: Some(e.clone()),
                    ..BleStatus::off()
                });
                self.log(Level::Warn, format!("the stick's Bluetooth did not open: {}", e.message));
                Err(e)
            }
        }
    }

    /// Closes the medium, asked by its owner.
    pub async fn ble_close(&self, client: &ClientHandle) -> Result<BleStatus, RpcError> {
        let _change = self.change_turn().await?;
        match &*self.ble_run() {
            Some(run) if run.owner != client.id => return Err(not_yours()),
            None => return Ok(self.ble_status()),
            Some(_) => {}
        }
        self.close_ble(None).await;
        Ok(self.ble_status())
    }

    /// Ends the medium: `why`, when it ended against its owner's will (the stick released or unplugged).
    pub(super) async fn close_ble(&self, why: Option<RpcError>) {
        if self.ble_run().take().is_none() {
            return;
        }
        if let Err(e) = self.blocking(|hw| hw.ble_close()).await {
            self.log(Level::Warn, format!("the stick's Bluetooth did not close cleanly: {}", e.message));
        }
        self.after_close(why);
    }

    /// The same without waiting, for callers that cannot (a refresh, a client that left).
    pub(super) fn close_ble_soon(&self, why: Option<RpcError>) {
        if self.ble_run().take().is_none() {
            return;
        }
        let hw = self.hw.clone();
        match self.runtime() {
            Ok(runtime) => {
                runtime.spawn_blocking(move || {
                    let _ = hw.ble_close();
                });
            }
            Err(_) => {
                let _ = hw.ble_close();
            }
        }
        self.after_close(why);
    }

    fn after_close(&self, why: Option<RpcError>) {
        match why {
            Some(error) => {
                self.log(Level::Warn, format!("the stick's Bluetooth closed: {}", error.message));
                self.set_ble(BleStatus { state: BleState::Failed, error: Some(error), ..BleStatus::off() });
            }
            None => {
                self.log(Level::Info, "the stick's Bluetooth closed");
                self.set_ble(BleStatus::off());
            }
        }
    }

    /// A client went away (its handle has left): what it owns is given up, under the change lock, so after a change
    /// of its own that was under way: the stick's Bluetooth, its join of the stick's Wi-Fi, its hotspot's rule, and
    /// AWDL if it was the last client that wanted it.
    pub fn client_gone(&self, client: u64) {
        let me = self.me.clone();
        let released = async move {
            let Some(radio) = me.upgrade() else { return };
            let _change = radio.change.lock().await;
            radio.release_client_locked(client).await;
        };
        if let Ok(runtime) = self.runtime() {
            runtime.spawn(released);
        }
    }

    /// Gives up what `client` owns (the change lock held).
    async fn release_client_locked(&self, client: u64) {
        if self.ble_run().as_ref().is_some_and(|run| run.owner == client) {
            self.close_ble(None).await;
        }
        if self.wlan_owner() == Some(client) {
            self.end_wlan_locked("its client went away").await;
        }
        self.awdl_client_gone_locked(client).await;
        self.hotspot_client_gone_locked(client).await;
    }

    /// Closes the medium if it runs on `instance` (released or unplugged).
    pub(super) fn ble_lost(&self, instance: &str, error: RpcError) {
        let on_it = self.ble_run().as_ref().is_some_and(|run| run.instance == instance);
        if on_it {
            self.close_ble_soon(Some(error));
        }
    }

    pub(super) async fn ble_released(&self, instance: &str) {
        let on_it = self.ble_run().as_ref().is_some_and(|run| run.instance == instance);
        if on_it {
            self.close_ble(Some(RpcError::new(ErrorCode::NotTaken, "its stick was released"))).await;
        }
    }

    pub async fn ble_advertise(
        &self,
        client: &ClientHandle,
        advertisement: BleAdvertisement,
    ) -> Result<Value, RpcError> {
        self.owner(client)?;
        self.ble_slot_check(advertisement.slot)?;
        self.blocking(move |hw| hw.ble_command(BleCommand::Advertise(advertisement))).await.map(|()| json!({}))
    }

    pub async fn ble_stop_advertising(&self, client: &ClientHandle, slot: u8) -> Result<Value, RpcError> {
        self.owner(client)?;
        self.ble_slot_check(slot)?;
        self.blocking(move |hw| hw.ble_command(BleCommand::StopAdvertising(slot))).await.map(|()| json!({}))
    }

    fn ble_slot_check(&self, slot: u8) -> Result<(), RpcError> {
        match self.lock().ble.slots {
            Some(slots) if slot < slots => Ok(()),
            _ => Err(RpcError::new(ErrorCode::InvalidRequest, "the stick has no such advertising slot")),
        }
    }

    pub async fn ble_scan(&self, client: &ClientHandle, on: bool) -> Result<Value, RpcError> {
        self.owner(client)?;
        self.blocking(move |hw| hw.ble_command(BleCommand::Scan(on))).await.map(|()| json!({}))
    }

    /// Asks for a Weave link; answers with its id at once.
    pub async fn ble_connect(&self, client: &ClientHandle, address: u64, random: bool) -> Result<Value, RpcError> {
        let link = {
            let mut run = self.ble_run();
            let run = match &mut *run {
                Some(run) if run.owner == client.id => run,
                Some(_) => return Err(not_yours()),
                None => return Err(not_open()),
            };
            if run.links.len() >= MAX_BLE_LINKS {
                return Err(RpcError::new(
                    ErrorCode::Busy,
                    format!("{MAX_BLE_LINKS} Bluetooth links are open already"),
                ));
            }
            let mut link = run.next_link;
            while run.links.contains(&link) {
                link = if link >= LAST_BROKER_LINK { 1 } else { link + 1 };
            }
            run.next_link = if link >= LAST_BROKER_LINK { 1 } else { link + 1 };
            run.links.insert(link);
            link
        };
        let asked = self.blocking(move |hw| hw.ble_command(BleCommand::Connect { link, address, random })).await;
        if let Err(e) = asked {
            self.forget_link(link);
            return Err(e);
        }
        Ok(json!({ "link": link }))
    }

    fn has_link(&self, client: &ClientHandle, link: u16) -> Result<(), RpcError> {
        match &*self.ble_run() {
            Some(run) if run.owner == client.id && run.links.contains(&link) => Ok(()),
            Some(run) if run.owner == client.id => Err(RpcError::new(ErrorCode::InvalidRequest, "no such link")),
            Some(_) => Err(not_yours()),
            None => Err(not_open()),
        }
    }

    fn forget_link(&self, link: u16) -> bool {
        self.ble_run().as_mut().is_some_and(|run| run.links.remove(&link))
    }

    /// One Weave packet on `link`; answered once the peer took it.
    pub async fn ble_send(&self, client: &ClientHandle, link: u16, packet: Vec<u8>) -> Result<Value, RpcError> {
        self.has_link(client, link)?;
        self.blocking(move |hw| hw.ble_send(link, &packet)).await.map(|()| json!({}))
    }

    pub async fn ble_close_link(&self, client: &ClientHandle, link: u16) -> Result<Value, RpcError> {
        self.has_link(client, link)?;
        self.forget_link(link);
        self.blocking(move |hw| hw.ble_command(BleCommand::CloseLink(link))).await.map(|()| json!({}))
    }

    /// What the stick's Bluetooth tells, routed: the status to everyone, the rest to the owner.
    pub fn ble_report(&self, report: BleReport) {
        let to_owner = |name: &'static str, data: Value, may_drop: bool| -> bool {
            let Some(events) = self.ble_run().as_ref().map(|run| run.events.clone()) else { return true };
            let sent = events.try_send(Event { name, data });
            sent.is_ok() || may_drop
        };
        match report {
            BleReport::Antenna(on) => {
                let mut status = self.ble_status();
                if status.state == BleState::On && status.antenna != on {
                    status.antenna = on;
                    self.set_ble(status);
                }
            }
            BleReport::Sighting(s) => {
                let data = json!({
                    "address": bluetooth_address_text(s.address),
                    "random": s.random,
                    "rssi": s.rssi,
                    "connectable": s.connectable,
                    "extended": s.extended,
                    "uuid": s.uuid,
                    "data": encode_bytes(&s.data),
                });
                to_owner("ble.sighting", data, true);
            }
            BleReport::Incoming { link, slot, max_packet } => {
                let admitted = self
                    .ble_run()
                    .as_mut()
                    .is_some_and(|run| run.links.len() < MAX_BLE_LINKS && run.links.insert(link));
                if !admitted
                    || !to_owner("ble.incoming", json!({ "link": link, "slot": slot, "maxPacket": max_packet }), false)
                {
                    self.forget_link(link);
                    self.command_soon(BleCommand::CloseLink(link));
                }
            }
            BleReport::Link { link, max_packet } => {
                let known = self.ble_run().as_ref().is_some_and(|run| run.links.contains(&link));
                if known && !to_owner("ble.link", json!({ "link": link, "maxPacket": max_packet }), false) {
                    self.forget_link(link);
                    self.command_soon(BleCommand::CloseLink(link));
                }
            }
            BleReport::LinkClosed { link, reason } => {
                if self.forget_link(link) {
                    self.tell_owner_later("ble.linkClosed", json!({ "link": link, "reason": reason }));
                }
            }
            BleReport::Packet { link, packet } => {
                let known = self.ble_run().as_ref().is_some_and(|run| run.links.contains(&link));
                if known && !to_owner("ble.packet", json!({ "link": link, "data": encode_bytes(&packet) }), false) {
                    // The owner does not keep up: the link closes rather than the service waiting for it.
                    self.forget_link(link);
                    self.command_soon(BleCommand::CloseLink(link));
                    self.tell_owner_later(
                        "ble.linkClosed",
                        json!({ "link": link, "reason": "the client did not keep up" }),
                    );
                }
            }
            BleReport::Failed(reason) => {
                self.close_ble_soon(Some(RpcError::new(ErrorCode::Failed, reason)));
            }
        }
    }

    /// An event the owner must get, sent when its queue has room.
    fn tell_owner_later(&self, name: &'static str, data: Value) {
        let Some(events) = self.ble_run().as_ref().map(|run| run.events.clone()) else { return };
        if let Err(mpsc::error::TrySendError::Full(event)) = events.try_send(Event { name, data }) {
            if let Ok(runtime) = self.runtime() {
                runtime.spawn(async move {
                    let _ = events.send(event).await;
                });
            }
        }
    }

    pub(super) fn command_soon(&self, command: BleCommand) {
        let hw = self.hw.clone();
        match self.runtime() {
            Ok(runtime) => {
                runtime.spawn_blocking(move || {
                    let _ = hw.ble_command(command);
                });
            }
            Err(_) => {
                let _ = hw.ble_command(command);
            }
        }
    }
}

#[cfg(test)]
mod tests;
