// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The RTL8851B stick's Wi-Fi part as a raw 802.11 radio, behind [`super::Stick`]: opened, brought up in the
//! monitor role on a channel, receiving on a thread of its own and sending from another, powered off when dropped.
//!
//! Received frames come without their FCS, with the RSSI of their PPDU (when its status report arrived in the
//! same USB transfer), the rate, the channel, the chip's free-running microsecond counter latched at reception
//! and the host time the transfer completed. Frames to send are queued without waiting; the sending thread keeps
//! several bulk OUT transfers in flight. Each frame asks for a TX report, kept with the time it was handed to
//! USB, to measure the send path.
//!
//! Frames go through the management queue unless they name a data queue ([`Queue::Data`]); on a data queue the
//! hardware aggregates QoS data of a block-ack session into A-MPDUs. A peer added with [`super::Stick::add_peer`] gets
//! a MAC ID of its own: frames to it carry that MAC ID, and its receive block-ack sessions
//! ([`super::Stick::set_rx_block_ack`]) have the hardware answer its A-MPDUs with block acks.
//!
//! A third thread runs the chip's dynamic gain control ([`dig`]) every 2 s, as Linux's track work does, from the
//! false alarms of the period and the signal of the link the user names with [`super::Stick::set_link_rssi`] (for
//! AWDL, the weakest valid peer).
//!
//! The bring-up, the receive and send paths (descriptors, TX reports, zero-length packets), the peers' MAC IDs and
//! block-ack entries, and the periodic tracking follow Realtek's rtw89 driver for Linux (core.c, mac.c, fw.c, phy.c,
//! usb.c; Copyright (c) 2019-2020 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause,
//! `third_party/rtw89/LICENSE-BSD-3-Clause.txt`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nusb::transfer::{Buffer, Bulk, In, Out};
use nusb::{Device, Endpoint};

use crate::cfo::CfoTrack;
use crate::dig::{self, Dig};
use crate::mac::AntennaSharing;
use crate::monitor::{self, Prepared};
use crate::wifi::Chip;
use crate::{rx, tx, vif};

use super::{Event, Incoming, Outgoing, Queue, Rate, Stats, TxReport, MAX_PEERS};

const RX_ENDPOINT: u8 = 0x84;
const RX_BUFFER: usize = 20480;
const RX_BUFFERS: usize = 8;
/// Frames received and not yet taken, at most; more are dropped and counted.
const RX_QUEUE: usize = 4096;
/// Frames waiting to be sent, at most; more are refused at once.
const TX_QUEUE: usize = 64;
/// Bulk OUT transfers in flight, at most.
const TX_IN_FLIGHT: usize = 8;
/// How long a frame waits for the report of the frame before it under the same report number.
const REPORT_WAIT: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(50);
/// The period of the dynamic gain control (Linux's track work).
const DIG_PERIOD: Duration = Duration::from_secs(2);

/// The port-0 TSF registers (low and high words).
const TSFTR_LOW_P0: u32 = 0xc438;
const TSFTR_HIGH_P0: u32 = 0xc43c;

/// What the sending thread remembers of a frame by its report number.
#[derive(Debug, Clone, Copy)]
struct Sent {
    at: Instant,
    to: [u8; 6],
    rate: Rate,
    seq: u16,
    /// Its attempt limit ([`tx::attempt_limit`]).
    limit: u8,
}

/// The CFO tracking shared by the receive thread (samples) and the tracking thread (periods).
struct CfoState {
    peer: Option<[u8; 6]>,
    track: CfoTrack,
    /// The last period's crystal setting and average offset (quarter kHz).
    last: Option<(u8, Option<i32>)>,
}

impl Default for CfoState {
    fn default() -> Self {
        CfoState { peer: None, track: CfoTrack::new(0), last: None }
    }
}

/// Events being kept: from when, and our address.
struct Recording {
    epoch: Instant,
    address: [u8; 6],
    events: Vec<Event>,
}

#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    powered_off: AtomicBool,
    rx_transfers: AtomicU64,
    rx_frames: AtomicU64,
    rx_dropped: AtomicU64,
    rx_without_rssi: AtomicU64,
    tx_submitted: AtomicU64,
    tx_failed: AtomicU64,
    tx_reports_missing: AtomicU64,
    /// The signal of the link the gain control follows, in dBm; `None` without a link.
    link_rssi: Mutex<Option<i8>>,
    /// The width tuned to, for the gain control; `None` is 20 MHz.
    width: Mutex<Option<crate::phy::Bandwidth>>,
    /// The CFO tracking: the station followed and the state.
    cfo: Mutex<CfoState>,
    /// The gain control's last setting and noise level.
    dig: Mutex<Option<(dig::Setting, u8)>>,
    /// The frame waiting for its outcome under each report number; cleared by its outcome report.
    submitted: Mutex<[Option<Sent>; 16]>,
    /// Signalled when a report number is free again.
    report_freed: Condvar,
    /// The peers with a MAC ID of their own: address and MAC ID.
    peers: Mutex<Vec<([u8; 6], u8)>>,
    reports: Mutex<VecDeque<TxReport>>,
    /// Firmware messages other than TX reports (their first bytes), latest 256.
    c2h: Mutex<VecDeque<Vec<u8>>>,
    /// Aborted detections and TX reports, when recording (`super::Stick::record_events`).
    events: Mutex<Option<Recording>>,
    last_error: Mutex<Option<String>>,
}

impl Shared {
    /// Keeps why the receive side ended, for [`Rtw8851b::recv`]; the first reason stays.
    fn ended(&self, reason: String) {
        if let Ok(mut last) = self.last_error.lock() {
            last.get_or_insert(reason);
        }
    }

    /// The radio is tuned `width` wide.
    fn tuned(&self, width: crate::phy::Bandwidth) {
        if let Ok(mut current) = self.width.lock() {
            *current = Some(width);
        }
    }
}

/// The stick's Wi-Fi part, up as a raw radio.
pub struct Rtw8851b {
    chip: Arc<Mutex<Chip>>,
    prepared: Mutex<Prepared>,
    /// The role's BSSID, which every address CAM entry repeats.
    bssid: Mutex<[u8; 6]>,
    /// Whether the stick's Bluetooth may use the antenna beside Wi-Fi ([`super::Stick::share_antenna`]).
    bluetooth_shares: AtomicBool,
    /// The static BA CAM entries: the peer's MAC ID and the TID of each receive session.
    ba_entries: Mutex<[Option<(u8, u8)>; vif::BA_CAM_ENTRIES as usize]>,
    channel: Arc<AtomicU8>,
    /// The channel the radio was last calibrated on, while it is still tuned there (0 after a scan's switch).
    calibrated: AtomicU8,
    /// The channel the calibrations in the chip are of: a scan's switches leave them as they are.
    settled: AtomicU8,
    /// As wide as the radio was opened, the most it is tuned to.
    width: crate::phy::Bandwidth,
    address: [u8; 6],
    rx: Mutex<Receiver<Incoming>>,
    tx: Option<SyncSender<Outgoing>>,
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
    _device: Device,
}

impl Rtw8851b {
    /// Powers the stick's Wi-Fi part on, brings it up in the monitor role on `chan` and starts receiving. The
    /// firmware comes from `firmware` and must be the file this driver was built for ([`crate::firmware`]).
    pub(super) fn start(
        device: Device,
        chan: crate::phy::Chan,
        firmware: &std::path::Path,
    ) -> Result<Rtw8851b, String> {
        let started = Instant::now();
        let channel = chan.channel;
        let file = crate::firmware::read(firmware, crate::firmware::WIFI)?;
        let chip = Chip::claim(&device)?;
        // The firmware download tries again by itself, as rtw89's does (`Chip::download`); any other failure of
        // the bring-up is the stick's answer, and the chip is powered off.
        let step = Instant::now();
        let powered = chip.power_on().inspect(|_| monitor::step_done("power-on", step));
        let prepared = match powered.and_then(|cut| monitor::bring_up(&chip, &file, cut, chan)) {
            Ok(prepared) => prepared,
            Err(e) => {
                monitor::step_done("failed", started);
                let _ = chip.power_off();
                return Err(e);
            }
        };
        let address = prepared.mac;
        let shared = Arc::new(Shared::default());
        let channel_now = Arc::new(AtomicU8::new(channel));
        let rx_endpoint = chip
            .interface
            .endpoint::<Bulk, In>(RX_ENDPOINT)
            .map_err(|e| format!("cannot open endpoint {RX_ENDPOINT:02x}: {e}"));
        let tx_injector = tx::Injector::open(&chip);
        let data_endpoints: Result<Vec<_>, String> = [0x09u8, 0x0a, 0x0b, 0x0c]
            .into_iter()
            .map(|a| {
                chip.interface
                    .endpoint::<Bulk, Out>(a)
                    .map(|e| (a, e))
                    .map_err(|e| format!("cannot open endpoint {a:02x}: {e}"))
            })
            .collect();
        let (rx_endpoint, injector, data_endpoints) = match (rx_endpoint, tx_injector, data_endpoints) {
            (Ok(r), Ok(t), Ok(d)) => (r, t, d),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                monitor::step_done("failed", started);
                let _ = chip.power_off();
                return Err(e);
            }
        };
        let mut tx_endpoints = vec![(tx::endpoint_of(Queue::Management), injector.into_endpoint())];
        tx_endpoints.extend(data_endpoints);
        let (rx_send, rx_recv) = mpsc::sync_channel(RX_QUEUE);
        let (tx_send, tx_recv) = mpsc::sync_channel(TX_QUEUE);
        shared.tuned(chan.bw);
        if let Ok(mut cfo) = shared.cfo.lock() {
            cfo.track = CfoTrack::new(prepared.phy.board.xtal_cap);
        }
        let chip = Arc::new(Mutex::new(chip));
        let mut threads = Vec::new();
        {
            let shared = shared.clone();
            let channel_now = channel_now.clone();
            let chip = chip.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("stick-dig".into())
                    .spawn(move || track(&chip, &shared, &channel_now))
                    .map_err(|e| e.to_string())?,
            );
        }
        {
            let shared = shared.clone();
            let channel_now = channel_now.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("stick-rx".into())
                    .spawn(move || {
                        // A fault in the thread ends it like an error: its message is kept as the reason.
                        let run = std::panic::AssertUnwindSafe(|| receive(rx_endpoint, rx_send, &shared, &channel_now));
                        if let Err(fault) = std::panic::catch_unwind(run) {
                            let text = fault
                                .downcast_ref::<&str>()
                                .map(|s| s.to_string())
                                .or_else(|| fault.downcast_ref::<String>().cloned())
                                .unwrap_or_default();
                            shared.ended(format!("the receive thread stopped on a fault: {text}"));
                        }
                    })
                    .map_err(|e| e.to_string())?,
            );
        }
        {
            let shared = shared.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("stick-tx".into())
                    .spawn(move || transmit(tx_endpoints, tx_recv, &shared))
                    .map_err(|e| e.to_string())?,
            );
        }
        monitor::step_done("done", started);
        Ok(Rtw8851b {
            chip,
            prepared: Mutex::new(prepared),
            bssid: Mutex::new([0; 6]),
            bluetooth_shares: AtomicBool::new(false),
            ba_entries: Mutex::new([None; vif::BA_CAM_ENTRIES as usize]),
            channel: channel_now,
            calibrated: AtomicU8::new(channel),
            settled: AtomicU8::new(channel),
            width: chan.bw,
            address,
            rx: Mutex::new(rx_recv),
            tx: Some(tx_send),
            shared,
            threads,
            _device: device,
        })
    }

    /// The stick's address, the one its monitor role answers to.
    pub fn address(&self) -> [u8; 6] {
        self.address
    }

    pub fn channel(&self) -> u8 {
        self.channel.load(Ordering::Relaxed)
    }

    /// Tunes to `channel` with its calibrations, at 5 GHz as wide as the radio was opened. Frames in flight may go out on
    /// either channel.
    pub fn set_channel(&self, channel: u8) -> Result<(), String> {
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        let chan = crate::phy::Chan::at_most(channel, self.width)?;
        self.calibrated.store(0, Ordering::Relaxed);
        self.settled.store(0, Ordering::Relaxed);
        monitor::tune(&chip, &mut prepared, chan)?;
        self.channel.store(channel, Ordering::Relaxed);
        self.shared.tuned(chan.bw);
        self.settled.store(channel, Ordering::Relaxed);
        self.calibrated.store(channel, Ordering::Relaxed);
        chip.share_antenna(self.sharing())
    }

    /// Back on `channel` after visits ([`super::Stick::scan_channel`]): the calibrations in the chip are still that
    /// channel's, so it is only tuned; with another's, it is calibrated.
    pub fn return_channel(&self, channel: u8) -> Result<(), String> {
        if self.settled.load(Ordering::Relaxed) != channel {
            return self.set_channel(channel);
        }
        self.tune_light(channel)?;
        self.calibrated.store(channel, Ordering::Relaxed);
        Ok(())
    }

    /// Switches to `channel` for a scan's visit, without calibrating (`monitor::tune_light`, as rtw89 switches
    /// channels): a few milliseconds instead of the calibrations' 160-440. Receiving works; a role that stays on
    /// a channel tunes there with [`super::Stick::set_channel`] first.
    pub fn scan_channel(&self, channel: u8) -> Result<(), String> {
        if self.channel.load(Ordering::Relaxed) == channel {
            return Ok(());
        }
        self.tune_light(channel)
    }

    fn tune_light(&self, channel: u8) -> Result<(), String> {
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        let chan = crate::phy::Chan::at_most(channel, self.width)?;
        self.calibrated.store(0, Ordering::Relaxed);
        monitor::tune_light(&chip, &mut prepared, chan)?;
        self.channel.store(channel, Ordering::Relaxed);
        self.shared.tuned(chan.bw);
        chip.share_antenna(self.sharing())
    }

    /// Whether the radio is tuned to `channel` with that channel's calibrations (not just visiting it).
    pub fn is_calibrated_on(&self, channel: u8) -> bool {
        self.channel.load(Ordering::Relaxed) == channel && self.calibrated.load(Ordering::Relaxed) == channel
    }

    /// Whether later tunings print what they set and measured (TX power, synthesizer, calibrations, AFE).
    pub fn set_verbose(&self, verbose: bool) {
        if let Ok(mut prepared) = self.prepared.lock() {
            prepared.verbose = verbose;
        }
    }

    /// Lets the stick's Bluetooth use the antenna beside Wi-Fi, or not (the default: Wi-Fi alone). The sharing
    /// holds only while Wi-Fi is on a 5 GHz channel (Bluetooth then gets the 2.4 GHz side from the hardware
    /// arbiter, [`AntennaSharing::Fdd`]); on a 2.4 GHz channel Wi-Fi keeps the antenna and Bluetooth is silent
    /// until Wi-Fi tunes to 5 GHz again. Returns whether Bluetooth has the antenna now.
    pub fn share_antenna(&self, with_bluetooth: bool) -> Result<bool, String> {
        self.bluetooth_shares.store(with_bluetooth, Ordering::Relaxed);
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let sharing = self.sharing();
        chip.share_antenna(sharing)?;
        Ok(sharing == AntennaSharing::Fdd)
    }

    fn sharing(&self) -> AntennaSharing {
        if self.bluetooth_shares.load(Ordering::Relaxed) && self.channel.load(Ordering::Relaxed) > 14 {
            AntennaSharing::Fdd
        } else {
            AntennaSharing::WifiOnly
        }
    }

    /// Sets the BSSID of the role's address CAM entry (AWDL's is 00:25:00:ff:94:73). The chip acknowledges unicast
    /// frames to our address either way.
    pub fn set_bssid(&self, bssid: [u8; 6]) -> Result<(), String> {
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        let mut current = self.bssid.lock().map_err(|_| "the BSSID lock is poisoned")?;
        let mac = prepared.mac;
        chip.set_addr_cam(&mut prepared.h2c, mac, bssid)?;
        *current = bssid;
        Ok(())
    }

    /// Runs `change` on the chip with the firmware command channel, and records the role's BSSID it leaves.
    fn change_role(
        &self,
        bssid: [u8; 6],
        change: impl FnOnce(&Chip, &mut crate::mac::H2c, [u8; 6]) -> Result<(), String>,
    ) -> Result<(), String> {
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        let mut current = self.bssid.lock().map_err(|_| "the BSSID lock is poisoned")?;
        let mac = prepared.mac;
        change(&chip, &mut prepared.h2c, mac)?;
        *current = bssid;
        Ok(())
    }

    /// Replaces the monitor role of the bring-up by a station role, not connected (`vif::station_vif`). The
    /// receive filter stays open; frames to the AP keep the role's MAC ID 0, as rtw89 gives a station's AP.
    pub fn role_station(&self) -> Result<(), String> {
        self.change_role([0; 6], |chip, h2c, mac| chip.station_vif(h2c, mac))
    }

    /// The station role associated with `bssid`: the address CAM entry, the join information and the port for an
    /// infrastructure network with that beacon interval (TU) and DTIM period.
    pub fn station_associated(&self, bssid: [u8; 6], beacon_interval: u16, dtim_period: u8) -> Result<(), String> {
        self.change_role(bssid, |chip, h2c, mac| chip.station_associated(h2c, mac, bssid, beacon_interval, dtim_period))
    }

    /// The station role no longer associated.
    pub fn station_left(&self) -> Result<(), String> {
        self.change_role([0; 6], |chip, h2c, mac| chip.station_left(h2c, mac))
    }

    /// The station role replaced by the monitor role of the bring-up again.
    pub fn role_monitor(&self) -> Result<(), String> {
        self.change_role([0; 6], |chip, h2c, mac| chip.monitor_again(h2c, mac))
    }

    /// Gives `peer` a MAC ID of its own (or its existing one): its tables, its address CAM entry. Frames to it
    /// then carry that MAC ID, and receive block-ack sessions can be set for it.
    pub fn add_peer(&self, peer: [u8; 6]) -> Result<u8, String> {
        if let Some(id) = self.peer_mac_id(peer) {
            return Ok(id);
        }
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        let bssid = *self.bssid.lock().map_err(|_| "the BSSID lock is poisoned")?;
        let mut peers = self.shared.peers.lock().map_err(|_| "the peer lock is poisoned")?;
        let id =
            (1..=MAX_PEERS).find(|id| peers.iter().all(|(_, used)| used != id)).ok_or("no MAC ID left for a peer")?;
        let mac = prepared.mac;
        chip.add_peer(&mut prepared.h2c, id, mac, peer, bssid)?;
        peers.push((peer, id));
        Ok(id)
    }

    /// Takes `peer`'s MAC ID back: its block-ack sessions and its address CAM entry removed.
    pub fn remove_peer(&self, peer: [u8; 6]) -> Result<(), String> {
        let Some(id) = self.peer_mac_id(peer) else { return Ok(()) };
        for tid in 0..8 {
            self.clear_rx_block_ack(peer, tid)?;
        }
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        let bssid = *self.bssid.lock().map_err(|_| "the BSSID lock is poisoned")?;
        let mac = prepared.mac;
        chip.remove_peer(&mut prepared.h2c, id, mac, peer, bssid)?;
        if let Ok(mut peers) = self.shared.peers.lock() {
            peers.retain(|(a, _)| *a != peer);
        }
        Ok(())
    }

    /// The MAC ID of a peer added with [`super::Stick::add_peer`].
    pub fn peer_mac_id(&self, peer: [u8; 6]) -> Option<u8> {
        self.shared.peers.lock().ok()?.iter().find(|(a, _)| *a == peer).map(|(_, id)| *id)
    }

    /// A receive block-ack session from `peer` (added with [`super::Stick::add_peer`]) for `tid`, from sequence number
    /// `ssn`: one of the chip's two static BA CAM entries, so that the hardware answers the peer's A-MPDUs with
    /// block acks. False when both entries are taken (Linux then counts on the hardware's dynamic entries).
    pub fn set_rx_block_ack(&self, peer: [u8; 6], tid: u8, ssn: u16) -> Result<bool, String> {
        let id = self.peer_mac_id(peer).ok_or("the peer has no MAC ID: add_peer first")?;
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        let mut entries = self.ba_entries.lock().map_err(|_| "the BA CAM lock is poisoned")?;
        let entry = match entries.iter().position(|e| *e == Some((id, tid))) {
            Some(entry) => entry,
            None => match entries.iter().position(Option::is_none) {
                Some(entry) => entry,
                None => return Ok(false),
            },
        };
        chip.set_ba_cam(&mut prepared.h2c, entry as u8, true, id, tid, ssn)?;
        entries[entry] = Some((id, tid));
        Ok(true)
    }

    /// Ends `peer`'s receive block-ack session for `tid`, if it has one.
    pub fn clear_rx_block_ack(&self, peer: [u8; 6], tid: u8) -> Result<(), String> {
        let Some(id) = self.peer_mac_id(peer) else { return Ok(()) };
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        let mut entries = self.ba_entries.lock().map_err(|_| "the BA CAM lock is poisoned")?;
        if let Some(entry) = entries.iter().position(|e| *e == Some((id, tid))) {
            chip.set_ba_cam(&mut prepared.h2c, entry as u8, false, id, tid, 0)?;
            entries[entry] = None;
        }
        Ok(())
    }

    /// Queues `frame` for sending; gives it back at once when the queue is full.
    pub fn send(&self, frame: Outgoing) -> Result<(), Outgoing> {
        match self.tx.as_ref() {
            Some(tx) => tx.try_send(frame).map_err(|e| match e {
                TrySendError::Full(f) | TrySendError::Disconnected(f) => f,
            }),
            None => Err(frame),
        }
    }

    /// The next frame heard, waiting at most `timeout`.
    pub fn recv(&self, timeout: Duration) -> Result<Option<Incoming>, String> {
        if let Some(e) = self.shared.last_error.lock().map_err(|_| "poisoned")?.clone() {
            return Err(e);
        }
        let rx = self.rx.lock().map_err(|_| "the receive lock is poisoned")?;
        match rx.recv_timeout(timeout) {
            Ok(frame) => Ok(Some(frame)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            // The thread may have ended, with its reason, while this waited.
            Err(RecvTimeoutError::Disconnected) => Err(self
                .shared
                .last_error
                .lock()
                .map_err(|_| "poisoned")?
                .clone()
                .unwrap_or_else(|| "the receive thread ended".into())),
        }
    }

    /// The port-0 TSF of the chip, in microseconds.
    pub fn tsf(&self) -> Result<u64, String> {
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let high = chip.read32(TSFTR_HIGH_P0)?;
        let low = chip.read32(TSFTR_LOW_P0)?;
        let high_again = chip.read32(TSFTR_HIGH_P0)?;
        let low = if high_again != high { chip.read32(TSFTR_LOW_P0)? } else { low };
        Ok(u64::from(high_again) << 32 | u64::from(low))
    }

    /// Reads a 32-bit MAC register (for measurements).
    pub fn read32(&self, address: u32) -> Result<u32, String> {
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.read32(address)
    }

    /// The PHY's TX counters: CCK and OFDM PPDUs transmitted (16-bit, wrapping). With the frames we queued
    /// they tell how many the chip sent by itself (acknowledgements and other responses).
    pub fn phy_tx_counts(&self) -> Result<(u32, u32), String> {
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        Ok((chip.phy_read32(0x1704)? & 0xffff, chip.phy_read32(0x1a40)? & 0xffff))
    }

    /// Starts keeping aborted detections and TX reports with the chip's times.
    pub fn record_events(&self) {
        if let Ok(mut events) = self.shared.events.lock() {
            *events = Some(Recording { epoch: Instant::now(), address: self.address, events: Vec::new() });
        }
    }

    /// The events kept since `record_events`, and recording stops.
    pub fn take_events(&self) -> Vec<Event> {
        self.shared.events.lock().ok().and_then(|mut e| e.take()).map(|r| r.events).unwrap_or_default()
    }

    /// The PHY's receive counters (cumulative, 16-bit).
    pub fn phy_counters(&self) -> Result<crate::phy::Counters, String> {
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.counters()
    }

    /// Changes the `mask` bits of a 32-bit MAC register to `value` (shifted into the mask), for experiments.
    pub fn write32_mask(&self, address: u32, mask: u32, value: u32) -> Result<(), String> {
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.write32_mask(address, mask, value)
    }

    /// The TX reports received since the last call.
    pub fn take_tx_reports(&self) -> Vec<TxReport> {
        self.shared.reports.lock().map(|mut r| r.drain(..).collect()).unwrap_or_default()
    }

    /// Stops receiving and sending and powers the chip off now (dropping the stick does it too).
    pub fn power_off(&self) -> Result<(), String> {
        self.shared.stop.store(true, Ordering::Relaxed);
        if self.shared.powered_off.swap(true, Ordering::Relaxed) {
            return Ok(());
        }
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.power_off()
    }

    /// The firmware messages (C2H) other than TX reports since the last call, as `rx::c2h_text` shows them.
    pub fn take_c2h(&self) -> Vec<String> {
        self.shared.c2h.lock().map(|mut c| c.drain(..).map(|p| rx::c2h_text(&p)).collect()).unwrap_or_default()
    }

    /// Whether the stick still answers: the receive path's last error (bulk IN failing, as after an unplug), else
    /// a register read over USB. After an error the stick is dropped (its power-off may then fail harmlessly)
    /// and opened again once it is back.
    pub fn alive(&self) -> Result<(), String> {
        if let Some(e) = self.shared.last_error.lock().map_err(|_| "poisoned")?.clone() {
            return Err(e);
        }
        self.read32(0x0000).map(|_| ())
    }

    /// The signal of the link the gain control follows (dBm), or `None` for none.
    /// The station whose frequency the crystal follows (CFO tracking), or `None` to return to the efuse value.
    pub fn set_cfo_peer(&self, peer: Option<[u8; 6]>) {
        if let Ok(mut cfo) = self.shared.cfo.lock() {
            cfo.peer = peer;
        }
    }

    /// The CFO tracking's crystal setting and last average offset in kHz, once it has run.
    pub fn cfo(&self) -> Option<(u8, Option<f32>)> {
        let cfo = self.shared.cfo.lock().ok()?;
        cfo.last.map(|(cap, avg)| (cap, avg.map(|a| a as f32 / 4.0)))
    }

    pub fn set_link_rssi(&self, rssi: Option<i8>) {
        if let Ok(mut link) = self.shared.link_rssi.lock() {
            *link = rssi;
        }
    }

    /// The gain control's last setting and noise level (0-4), once it has run.
    pub fn dig(&self) -> Option<(dig::Setting, u8)> {
        self.shared.dig.lock().ok().and_then(|d| *d)
    }

    pub fn stats(&self) -> Stats {
        let s = &self.shared;
        Stats {
            rx_transfers: s.rx_transfers.load(Ordering::Relaxed),
            rx_frames: s.rx_frames.load(Ordering::Relaxed),
            rx_dropped: s.rx_dropped.load(Ordering::Relaxed),
            rx_without_rssi: s.rx_without_rssi.load(Ordering::Relaxed),
            tx_submitted: s.tx_submitted.load(Ordering::Relaxed),
            tx_reports_missing: s.tx_reports_missing.load(Ordering::Relaxed),
            tx_failed: s.tx_failed.load(Ordering::Relaxed),
        }
    }
}

impl Drop for Rtw8851b {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.report_freed.notify_all();
        self.tx = None;
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        let _ = self.power_off();
    }
}

/// The tracking thread: every [`DIG_PERIOD`], the false alarms since the last period and the link signal set
/// the packet-detection thresholds and the segment AGC, and the tracked station's frequency offset trims the
/// crystal.
fn track(chip: &Mutex<Chip>, shared: &Shared, channel: &AtomicU8) {
    let mut dig = Dig::default();
    let mut before: Option<(crate::phy::Counters, Instant)> = None;
    let mut next = Instant::now() + DIG_PERIOD;
    while !shared.stop.load(Ordering::Relaxed) {
        if Instant::now() < next {
            std::thread::sleep(POLL);
            continue;
        }
        next += DIG_PERIOD;
        let Ok(chip) = chip.lock() else { return };
        if shared.powered_off.load(Ordering::Relaxed) {
            return;
        }
        let Ok(now) = chip.counters() else { continue };
        let at = Instant::now();
        let Some((last, last_at)) = before.replace((now, at)) else { continue };
        let fa = dig::false_alarms(&last, &now);
        let permil = dig::fa_permil(fa, at.duration_since(last_at).as_millis() as u32);
        let link = shared.link_rssi.lock().ok().and_then(|l| *l);
        let is_5g = channel.load(Ordering::Relaxed) > 14;
        let width = shared.width.lock().ok().and_then(|w| *w).unwrap_or(crate::phy::Bandwidth::Mhz20);
        let setting = dig.update(link, permil, is_5g, width);
        if chip.set_dig(setting).is_ok() {
            if let Ok(mut d) = shared.dig.lock() {
                *d = Some((setting, dig.noisy_level));
            }
        }
        // CFO tracking (`rtw89_phy_cfo_track` without a throughput-driven fast mode: every period).
        if let Ok(mut cfo) = shared.cfo.lock() {
            let linked = cfo.peer.is_some();
            let step = cfo.track.period(linked);
            if let Some(cap) = step.crystal_cap {
                let _ = chip.set_crystal_cap(cap);
            }
            if let (true, Some(dcfo)) = (linked, step.dcfo) {
                let _ = chip.set_dcfo(dcfo);
            }
            cfo.last = Some((cfo.track.crystal_cap, step.average));
        }
    }
}

/// Whether a TX report is a frame's outcome: the firmware reports every failed attempt, and the outcome is the
/// report of a success or of the attempt that reaches the frame's limit (as Linux keeps them). Without the
/// limit (a frame not ours), every report counts.
fn is_outcome(result: u8, attempts: u8, limit: Option<u8>) -> bool {
    result == 0 || limit.is_none_or(|limit| attempts >= limit)
}

/// Keeps the event `make` builds from the host time and our address, when recording.
fn record(shared: &Shared, at: Instant, make: impl FnOnce(u64, [u8; 6]) -> Option<Event>) {
    if let Ok(mut recording) = shared.events.lock() {
        if let Some(r) = recording.as_mut() {
            if r.events.len() < 200_000 {
                let host_us = at.saturating_duration_since(r.epoch).as_micros() as u64;
                if let Some(event) = make(host_us, r.address) {
                    r.events.push(event);
                }
            }
        }
    }
}

/// The receiving thread: keeps bulk IN transfers in flight and turns each into frames.
fn receive(mut endpoint: Endpoint<Bulk, In>, out: SyncSender<Incoming>, shared: &Shared, channel: &AtomicU8) {
    for _ in 0..RX_BUFFERS {
        endpoint.submit(Buffer::new(RX_BUFFER));
    }
    let mut errors = 0;
    // The first error of the current run of errors, and when the last transfer came whole.
    let mut first_error = String::new();
    let mut last_good = Instant::now();
    while !shared.stop.load(Ordering::Relaxed) {
        let Some(done) = endpoint.wait_next_complete(POLL) else { continue };
        let host_time = Instant::now();
        match done.status {
            Ok(()) => {
                errors = 0;
                last_good = host_time;
                shared.rx_transfers.fetch_add(1, Ordering::Relaxed);
                let frames =
                    frames_of(&done.buffer[..done.actual_len], host_time, channel.load(Ordering::Relaxed), shared);
                for frame in frames {
                    shared.rx_frames.fetch_add(1, Ordering::Relaxed);
                    if frame.rssi.is_none() {
                        shared.rx_without_rssi.fetch_add(1, Ordering::Relaxed);
                    }
                    match out.try_send(frame) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            shared.rx_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(TrySendError::Disconnected(_)) => {
                            shared.ended("the receive thread ended: nothing reads the frames any more".into());
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                if errors == 0 {
                    first_error = e.to_string();
                }
                errors += 1;
                if errors > 20 {
                    shared.ended(format!(
                        "bulk IN keeps failing: {errors} errors in a row, the first {first_error:?}, the last {:?}; \
                         the last whole transfer {} ms before, {} transfers in all",
                        e.to_string(),
                        host_time.duration_since(last_good).as_millis(),
                        shared.rx_transfers.load(Ordering::Relaxed),
                    ));
                    break;
                }
            }
        }
        let mut buffer = done.buffer;
        buffer.clear();
        buffer.set_requested_len(RX_BUFFER);
        endpoint.submit(buffer);
    }
    endpoint.cancel_all();
    while endpoint.pending() > 0 {
        if endpoint.wait_next_complete(Duration::from_millis(500)).is_none() {
            break;
        }
    }
}

/// The frames of one bulk IN transfer, with the RSSI of the PPDU status reports in the same transfer; TX
/// reports are recorded on the way.
fn frames_of(transfer: &[u8], host_time: Instant, channel: u8, shared: &Shared) -> Vec<Incoming> {
    let (packets, _) = rx::walk(transfer);
    let mut frames: Vec<(u8, Incoming)> = Vec::new();
    for packet in packets {
        match packet.desc.kind {
            rx::TYPE_WIFI => {
                if packet.desc.crc_error || packet.payload.len() < 14 {
                    continue;
                }
                let bytes = packet.payload[..packet.payload.len() - 4].to_vec();
                let (desc, frame) = (packet.desc, &bytes);
                record(shared, host_time, |host_us, us| {
                    (frame.get(4..10) == Some(&us[..])).then(|| Event::ToUs {
                        host_us,
                        chip_us: desc.free_run,
                        frame_control: u16::from_le_bytes([frame[0], frame[1]]),
                        sender: frame.get(10..16).and_then(|a| a.try_into().ok()).unwrap_or([0; 6]),
                        seq: frame.get(22..24).map_or(0, |q| u16::from_le_bytes([q[0], q[1]]) >> 4),
                        retry: frame[1] & 0x08 != 0,
                        rate: desc.rate,
                    })
                });
                frames.push((
                    packet.desc.ppdu_count,
                    Incoming {
                        bytes,
                        rssi: None,
                        rate: packet.desc.rate,
                        channel,
                        chip_us: packet.desc.free_run,
                        host_time,
                        ampdu: packet.desc.ampdu,
                        cfo: None,
                    },
                ));
            }
            rx::TYPE_PPDU_STATUS => {
                if let Some(status) = rx::phy_status(packet.payload, packet.desc.mac_info_valid) {
                    if let Some((_, data_khz)) = status.cfo_khz {
                        for (count, frame) in frames.iter_mut() {
                            if *count == packet.desc.ppdu_count && frame.cfo.is_none() {
                                frame.cfo = Some((data_khz * 4.0) as i16);
                            }
                        }
                    }
                    if matches!(status.ie_map, 0 | 3 | 4) {
                        record(shared, host_time, |host_us, _| {
                            Some(Event::Aborted { host_us, ie_map: status.ie_map, rssi: status.rssi })
                        });
                    }
                }
                if let Some(rssi) = rx::ppdu_rssi(packet.payload, packet.desc.mac_info_valid) {
                    for (count, frame) in frames.iter_mut() {
                        if *count == packet.desc.ppdu_count && frame.rssi.is_none() {
                            frame.rssi = Some(rssi.clamp(-128, 127) as i8);
                        }
                    }
                }
            }
            rx::TYPE_C2H => {
                if rx::tx_report(packet.payload).is_none() {
                    if let Ok(mut c2h) = shared.c2h.lock() {
                        if c2h.len() >= 256 {
                            c2h.pop_front();
                        }
                        c2h.push_back(packet.payload[..packet.payload.len().min(32)].to_vec());
                    }
                }
                if let Some((sn, result, attempts)) = rx::tx_report(packet.payload) {
                    record(shared, host_time, |host_us, _| Some(Event::TxReport { host_us, sn, result, attempts }));
                    let sent = shared.submitted.lock().ok().and_then(|s| s[usize::from(sn & 0xf)]);
                    if !is_outcome(result, attempts, sent.map(|s| s.limit)) {
                        continue;
                    }
                    free_report_number(shared, sn);
                    if let Ok(mut reports) = shared.reports.lock() {
                        if reports.len() >= 1024 {
                            reports.pop_front();
                        }
                        reports.push_back(TxReport {
                            sn,
                            result,
                            attempts,
                            submitted: sent.map(|s| s.at),
                            reported: host_time,
                            to: sent.map(|s| s.to),
                            rate: sent.map(|s| s.rate),
                            seq: sent.map(|s| s.seq),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    // The tracked station's OFDM frames feed the CFO tracking.
    if let Ok(mut cfo) = shared.cfo.lock() {
        if let Some(peer) = cfo.peer {
            for (_, f) in &frames {
                if let (Some(offset), true, Some(sender)) = (f.cfo, f.rate >= 4, f.bytes.get(10..16)) {
                    if sender == peer {
                        cfo.track.sample(i32::from(offset));
                    }
                }
            }
        }
    }
    frames.into_iter().map(|(_, f)| f).collect()
}

/// The sending thread: takes frames from the queue and keeps up to [`TX_IN_FLIGHT`] bulk OUT transfers going on
/// each queue's endpoint.
///
/// The chip takes frames well ahead of the air (over 60 waiting for their reports in a burst), and a TX report
/// names its frame only by a 4-bit number: a frame goes out only once its number's previous frame has had its
/// outcome, so that every report is credited to the right frame ([`REPORT_WAIT`] at most).
fn transmit(endpoints: Vec<(u8, Endpoint<Bulk, Out>)>, queue: Receiver<Outgoing>, shared: &Shared) {
    /// An endpoint and the report number of each transfer in flight on it, in order (none for a zero-length
    /// packet).
    struct Lane {
        address: u8,
        endpoint: Endpoint<Bulk, Out>,
        in_flight: VecDeque<Option<u8>>,
    }
    let complete = |done: nusb::transfer::Completion, in_flight: &mut VecDeque<Option<u8>>| {
        let number = in_flight.pop_front().flatten();
        if done.status.is_err() {
            shared.tx_failed.fetch_add(1, Ordering::Relaxed);
            // The chip never had the frame: no report will come for it.
            if let Some(number) = number {
                free_report_number(shared, number);
            }
        }
    };
    let mut lanes: Vec<Lane> = endpoints
        .into_iter()
        .map(|(address, endpoint)| Lane { address, endpoint, in_flight: VecDeque::new() })
        .collect();
    let mut sn: u8 = 0;
    loop {
        // Collect what finished.
        for lane in lanes.iter_mut() {
            while lane.endpoint.pending() > 0 {
                match lane.endpoint.wait_next_complete(Duration::ZERO) {
                    Some(done) => complete(done, &mut lane.in_flight),
                    None => break,
                }
            }
        }
        let frame = match queue.recv_timeout(POLL) {
            Ok(frame) => frame,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let address = tx::endpoint_of(frame.queue);
        let (Some(fields), Some(lane)) = (frame.rate.fields(), lanes.iter_mut().find(|l| l.address == address)) else {
            shared.tx_failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        while lane.endpoint.pending() >= TX_IN_FLIGHT && !shared.stop.load(Ordering::Relaxed) {
            if let Some(done) = lane.endpoint.wait_next_complete(POLL) {
                complete(done, &mut lane.in_flight);
            }
        }
        let to: [u8; 6] = frame.bytes.get(4..10).and_then(|a| a.try_into().ok()).unwrap_or([0; 6]);
        let mac_id = shared
            .peers
            .lock()
            .ok()
            .and_then(|peers| peers.iter().find(|(a, _)| *a == to).map(|(_, id)| *id))
            .unwrap_or(vif::MAC_ID);
        let aggregated = matches!(frame.queue, Queue::Data { ampdu: Some(_), .. });
        let seq = frame.bytes.get(22..24).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) >> 4);
        let sent = Sent { at: Instant::now(), to, rate: frame.rate, seq, limit: tx::attempt_limit(frame.no_ack) };
        // A frame that may go in an A-MPDU takes a free report number if there is one and otherwise goes without
        // a report: waiting for a number would hold the queue to 15 frames, under the A-MPDU's size.
        let number = if aggregated {
            free_report_number_for(shared, sent).unwrap_or(0)
        } else {
            sn = if sn >= 15 { 1 } else { sn + 1 };
            if !take_report_number(shared, sn, sent) {
                shared.tx_reports_missing.fetch_add(1, Ordering::Relaxed);
            }
            sn
        };
        let packet = tx::raw_packet(&frame.bytes, mac_id, fields, frame.no_ack, number, frame.queue);
        let whole_packets = packet.len().is_multiple_of(tx::USB_PACKET);
        record(shared, Instant::now(), |host_us, _| Some(Event::Submitted { host_us, sn: number }));
        lane.endpoint.submit(packet.into());
        lane.in_flight.push_back(if number != 0 { Some(number) } else { None });
        if whole_packets {
            // A transfer of whole USB packets ends with a zero-length packet (Linux: URB_ZERO_PACKET).
            lane.endpoint.submit(Vec::<u8>::new().into());
            lane.in_flight.push_back(None);
        }
        shared.tx_submitted.fetch_add(1, Ordering::Relaxed);
    }
    for lane in lanes.iter_mut() {
        lane.endpoint.cancel_all();
        while lane.endpoint.pending() > 0 {
            if lane.endpoint.wait_next_complete(Duration::from_millis(500)).is_none() {
                break;
            }
        }
    }
}

/// Gives report number `sn` to the frame `sent`, once the frame before it under that number has had its outcome,
/// or after [`REPORT_WAIT`] (its report lost: then false).
fn take_report_number(shared: &Shared, sn: u8, sent: Sent) -> bool {
    let Ok(numbers) = shared.submitted.lock() else { return false };
    let Ok((mut numbers, waited)) = shared.report_freed.wait_timeout_while(numbers, REPORT_WAIT, |n| {
        n[usize::from(sn)].is_some() && !shared.stop.load(Ordering::Relaxed)
    }) else {
        return false;
    };
    numbers[usize::from(sn)] = Some(Sent { at: Instant::now(), ..sent });
    !waited.timed_out()
}

/// Any free report number (1-15), given to `sent` at once; none when all are waiting for their reports. A number
/// whose frame has waited over [`REPORT_WAIT`] counts as free (its report lost).
fn free_report_number_for(shared: &Shared, sent: Sent) -> Option<u8> {
    let mut numbers = shared.submitted.lock().ok()?;
    let free = (1..16u8).find(|n| numbers[usize::from(*n)].is_none_or(|s| s.at.elapsed() > REPORT_WAIT))?;
    if numbers[usize::from(free)].is_some() {
        shared.tx_reports_missing.fetch_add(1, Ordering::Relaxed);
    }
    numbers[usize::from(free)] = Some(sent);
    Some(free)
}

/// Report number `sn` is free: its frame has had its outcome (or never reached the chip).
fn free_report_number(shared: &Shared, sn: u8) {
    if let Ok(mut numbers) = shared.submitted.lock() {
        numbers[usize::from(sn & 0xf)] = None;
        shared.report_freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_last_report_of_a_frame_is_its_outcome() {
        // A frame acknowledged at its third attempt: two failed attempts, then the success.
        assert!(!is_outcome(1, 1, Some(8)));
        assert!(!is_outcome(1, 2, Some(8)));
        assert!(is_outcome(0, 3, Some(8)));
        // Never acknowledged: the eighth attempt ends it.
        assert!(is_outcome(1, 8, Some(8)));
        // Without ACK, the one attempt is the outcome.
        assert!(is_outcome(0, 1, Some(1)));
        assert!(is_outcome(1, 3, None));
    }

    #[test]
    fn rates_map_to_the_chip_codes() {
        assert_eq!(Rate::Legacy(2).code(), Some((0, 0)));
        assert_eq!(Rate::Legacy(12).code(), Some((4, 0)));
        assert_eq!(Rate::Legacy(24).code(), Some((6, 0)));
        assert_eq!(Rate::Legacy(108).code(), Some((11, 0)));
        assert_eq!(Rate::Legacy(13).code(), None);
        assert_eq!(Rate::Ht { mcs: 7, sgi: true }.code(), Some((0x87, 1)));
        assert_eq!(Rate::Ht { mcs: 8, sgi: false }.code(), None);
        let vht = Rate::Vht { mcs: 9, sgi: false, bw: crate::phy::Bandwidth::Mhz80 };
        assert_eq!(vht.code(), Some((0x109, 0)));
        assert_eq!(vht.fields(), Some(tx::TxRateFields { rate: 0x109, gi: 0, bw: 2, fallback: false }));
        assert_eq!(Rate::Ht { mcs: 7, sgi: false }.fields().map(|f| (f.bw, f.fallback)), Some((0, false)));
    }
}
