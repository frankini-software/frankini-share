// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The RTL8822B brought up in rtw88's order and run as a raw radio: monitor receive on one thread, injection
//! from another, TX reports matched to the frames that asked for them.
//!
//! The bring-up is split into stages a test bench can run one at a time ([`probe`], [`start`], [`tune`]); each
//! needs the ones before it. The order follows Realtek's rtw88 driver for Linux (main.c `rtw_chip_info_setup`,
//! `rtw_power_on`, `rtw_core_start`, `rtw_set_channel`, `rtw_chip_prepare_tx`; usb.c `rtw_usb_probe`; Copyright (c)
//! 2018-2019 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause). Unlike rtw88, the
//! bus is never switched to USB 3 mode (the stick stays in the mode it enumerated in).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nusb::transfer::{Buffer, Bulk, In, Out};
use nusb::{Device, Endpoint};

use super::calibration::{need_iqk, Thermal, NO_THERMAL};
use super::desc::{self, RxPacket, TxInfo, QSEL_MGMT, TX_DESC_SIZE};
use super::efuse::{Efuse, HwFeature, C2H_HW_FEATURE_DUMP};
use super::fw::{self, Header};
use super::mac::{Coex, Fifo, QueueMap};
use super::phy::Phy;
use super::power::Version;
use super::reg::REG_C2HEVT;
use super::usb::OutJob;
use super::Chip;
use crate::phy::{Bandwidth, Chan};
use crate::stick::{Incoming, Outgoing, Queue, Rate, Stats, TxReport};

/// The bulk IN transfers kept submitted, and their size: rtw88's `RTW_USB_RXCB_NUM` and `RTW_USB_MAX_RECVBUF_SZ`.
const RX_BUFFER: usize = 32768;
const RX_BUFFERS: usize = 4;
const RX_QUEUE: usize = 4096;
const TX_QUEUE: usize = 64;
const TX_IN_FLIGHT: usize = 8;
const POLL: Duration = Duration::from_millis(50);
/// TX report numbers: 1 to 63 (the descriptor's SW_DEFINE bits 7-2).
const REPORT_NUMBERS: usize = 64;
/// rtw88's rate ID of a frame sent to no station (`rtw_tx_data_pkt_info_update`'s default).
const RATE_ID: u8 = 6;
/// The period of the thermal meter's readings (rtw88's watchdog).
const THERMAL_PERIOD: Duration = Duration::from_secs(2);
/// The thermal periods that may fail one after the other before the radio is taken for broken. A stick that is gone is
/// noticed sooner, by its receive thread.
const THERMAL_FAILURES: u32 = 5;

/// What the probe stage reads with the firmware running once: the chip, its efuse, its feature report.
#[derive(Debug, Clone)]
pub struct Probed {
    pub version: Version,
    pub efuse: Efuse,
    pub hw_feature: Result<HwFeature, String>,
    pub firmware: Header,
    /// How long each part of the stage took.
    pub timings: Timings,
}

/// The time of each part of a stage, in order.
pub type Timings = Vec<(&'static str, Duration)>;

/// Runs `part` and records its time under `name`.
fn timed<T>(timings: &mut Timings, name: &'static str, part: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let begin = Instant::now();
    let out = part();
    timings.push((name, begin.elapsed()));
    out
}

impl Probed {
    /// Two RF paths: the chip's version, unless the feature report says one antenna.
    pub fn two_paths(&self) -> bool {
        self.version.two_paths && !matches!(self.hw_feature, Ok(HwFeature { antennas: 1, .. }))
    }
}

/// What a started chip keeps.
pub struct Prepared {
    pub probed: Probed,
    pub phy: Phy,
    pub queues: QueueMap,
    pub fifo: Fifo,
    pub h2c_seq: u16,
    /// Our address: the efuse's, or a random locally administered one when the efuse has none.
    pub mac: [u8; 6],
    /// The table lines written: MAC, BB, AGC, RF A, RF B.
    pub table_lines: [usize; 5],
    /// The last IQ calibration: fail mask and whether results were reloaded.
    pub iqk: Option<(u8, bool)>,
    /// The channel tuned.
    pub chan: Option<Chan>,
    /// A channel set for a stay asks for a calibration, run when a role starts sending ([`Radio::prepare_tx`]):
    /// rtw88's `need_rfk`.
    pub need_rfk: bool,
    /// The channel tuned is a scan's visit: no calibration, and no power tracking (rtw88's `RTW_FLAG_SCANNING`).
    pub scanning: bool,
    /// The thermal meter's average, and the reading of the last calibration the drift asked for (rtw88's
    /// `thermal_meter_k`; the efuse's to begin with, `None` when the efuse has none).
    pub thermal: Thermal,
    pub thermal_k: Option<u8>,
    /// How long each part of the start stage took.
    pub timings: Timings,
}

/// An IQ calibration: the fail mask (bit per path and direction), whether the firmware reloaded a stored result,
/// and its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Iqk {
    pub fail: u8,
    pub reloaded: bool,
    /// The part of `took` spent sending the request.
    pub h2c: Duration,
    pub took: Duration,
}

/// What a tuning did: the channel set's time, its slowest USB request, and the calibration's measurement or
/// restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuned {
    pub took: Duration,
    /// The USB control requests the channel set made.
    pub requests: u64,
    /// The channel set's slowest request: its register and time.
    pub slowest: Option<(u32, Duration)>,
    /// How the channel set's time divides between its USB requests and the waits between them.
    pub trace: TraceSummary,
    pub iqk: Option<Iqk>,
}

/// A trace of control requests summed up: their number, the time spent in them, their times by bucket (under
/// 100 us, 250 us, 500 us, 1 ms, 5 ms, 20 ms, and longer), the slowest, and the longest wait between two of them
/// (time the driver's thread spent elsewhere: its own work, the spinning delays, or not running at all).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TraceSummary {
    pub count: usize,
    pub in_requests: Duration,
    pub buckets: [usize; 7],
    pub slowest: Option<(u32, Duration)>,
    /// The longest wait between two requests: the register of the request before it, and the wait.
    pub longest_gap: Option<(u32, Duration)>,
}

/// The upper ends of [`TraceSummary::buckets`] but the last, in microseconds.
pub const TRACE_BUCKETS_US: [u64; 6] = [100, 250, 500, 1000, 5000, 20000];

impl TraceSummary {
    pub fn of(trace: &[super::usb::Request]) -> TraceSummary {
        let mut s = TraceSummary { count: trace.len(), ..Default::default() };
        for (i, r) in trace.iter().enumerate() {
            s.in_requests += r.took;
            let us = r.took.as_micros() as u64;
            let bucket = TRACE_BUCKETS_US.iter().position(|b| us < *b).unwrap_or(TRACE_BUCKETS_US.len());
            s.buckets[bucket] += 1;
            if s.slowest.is_none_or(|(_, t)| r.took > t) {
                s.slowest = Some((r.address, r.took));
            }
            if let Some(next) = trace.get(i + 1) {
                let gap = next.began.saturating_duration_since(r.began + r.took);
                if s.longest_gap.is_none_or(|(_, g)| gap > g) {
                    s.longest_gap = Some((r.address, gap));
                }
            }
        }
        s
    }
}

/// What a tuning does about the IQ calibration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Calibration {
    /// Nothing: the registers keep what they hold (rtw88's channel sets while scanning).
    None,
    /// The firmware's calibration, which reloads a result it still holds for the channel (`rtw8822b_do_iqk`).
    Measure,
}

/// Why a channel is set, for the calibration state it leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// A stay: a calibration pending (rtw88's `rtw_set_channel` outside a scan sets `need_rfk`).
    Stay,
    /// A scan's visit: no new calibration pending, no power tracking (rtw88's `RTW_FLAG_SCANNING`).
    Visit,
    /// Back from visits to the channel of the last stay, as rtw88 after a scan: no new calibration pending, power
    /// tracking again.
    Return,
}

impl Purpose {
    /// `need_rfk` and `scanning` after the channel set, from `need_rfk` before it.
    fn after_set(self, need_rfk: bool) -> (bool, bool) {
        match self {
            Purpose::Stay => (true, false),
            Purpose::Visit => (need_rfk, true),
            Purpose::Return => (need_rfk, false),
        }
    }
}

/// Stage 1, as rtw88 probes: power on, the firmware once (so that it leaves its feature report), the efuse, power
/// off again. The USB PHY parameters of the bus speed are set here too.
pub fn probe(chip: &Chip, image: &[u8]) -> Result<Probed, String> {
    let queues = QueueMap::new(&chip.endpoints.bulk_out)?;
    let mut timings = Timings::new();
    let version = timed(&mut timings, "power-on", || chip.power_on())?;
    let result = (|| {
        chip.write8(REG_C2HEVT, C2H_HW_FEATURE_DUMP)?;
        let firmware = timed(&mut timings, "firmware", || chip.download_firmware(&queues, image))?;
        let efuse = timed(&mut timings, "efuse", || chip.efuse())?;
        let hw_feature = chip.hw_feature();
        Ok::<_, String>((efuse, hw_feature, firmware))
    })();
    let off = timed(&mut timings, "power-off", || chip.power_off());
    let (efuse, hw_feature, firmware) = result?;
    off?;
    chip.usb_phy_cfg(chip.speed, version.cut)?;
    Ok(Probed { version, efuse, hw_feature, firmware, timings })
}

/// The MAC address in the efuse of an RTL8822B stick: powered on, the efuse read, powered off.
pub fn read_mac(device: &Device) -> Result<[u8; 6], String> {
    let chip = Chip::claim(device)?;
    chip.power_on()?;
    let efuse = chip.efuse();
    let _ = chip.power_off();
    let efuse = efuse?;
    if !efuse.mac_is_valid() {
        return Err("the stick's efuse has no MAC address".into());
    }
    Ok(efuse.mac)
}

fn random_mac() -> Result<[u8; 6], String> {
    let mut mac = [0u8; 6];
    getrandom::fill(&mut mac).map_err(|e| format!("no random address: {e}"))?;
    mac[0] = (mac[0] & 0xfc) | 0x02;
    Ok(mac)
}

/// Stage 2, rtw88's `rtw_power_on` and `rtw_core_start`: power on, the firmware, the MAC, the PHY tables, the
/// antenna for Wi-Fi alone, the firmware's information; then the receive filter of a monitor and port 0 with our
/// address.
pub fn start(chip: &Chip, image: &[u8], probed: Probed) -> Result<Prepared, String> {
    let queues = QueueMap::new(&chip.endpoints.bulk_out)?;
    let fifo = Fifo::layout();
    let phy = Phy::new(&probed.efuse, probed.version.cut, probed.two_paths())?;
    let mac = if probed.efuse.mac_is_valid() { probed.efuse.mac } else { random_mac()? };
    let mut timings = Timings::new();
    timed(&mut timings, "power-on", || chip.power_on())?;
    let result = (|| {
        timed(&mut timings, "firmware", || chip.download_firmware(&queues, image))?;
        timed(&mut timings, "MAC", || {
            chip.init_trx(&queues, &fifo)?;
            chip.mac_init(chip.speed)
        })?;
        let table_lines = timed(&mut timings, "tables", || chip.phy_set_param(&phy))?;
        let begin = Instant::now();
        let mut h2c_seq = 0;
        fw::send_info(
            chip,
            &queues,
            &mut h2c_seq,
            fifo.fw_tx_boundary(),
            phy.rfe,
            phy.paths.count() > 1,
            probed.version.cut,
        )?;
        // After the information, as rtw88: the coexistence settings, for Wi-Fi alone.
        if probed.efuse.btcoex {
            return Err("this board has Bluetooth coexistence, which this driver does not set up".into());
        }
        let mut coex = Coex::new();
        coex.power_on(chip, phy.rfe)?;
        coex.wifi_only(chip, phy.rfe)?;
        chip.monitor_filter()?;
        chip.set_port(mac, [0; 6])?;
        chip.set_rx_aggregation(false)?;
        timings.push(("information, antenna, filter", begin.elapsed()));
        Ok::<_, String>((table_lines, h2c_seq))
    })();
    let thermal_k = Some(probed.efuse.thermal_meter).filter(|t| *t != NO_THERMAL);
    match result {
        Ok((table_lines, h2c_seq)) => Ok(Prepared {
            probed,
            phy,
            queues,
            fifo,
            h2c_seq,
            mac,
            table_lines,
            iqk: None,
            chan: None,
            need_rfk: false,
            scanning: false,
            thermal: Thermal::default(),
            thermal_k,
            timings,
        }),
        Err(e) => {
            let _ = chip.power_off();
            Err(e)
        }
    }
}

/// Stage 3: `chan` (20, 40 or 80 MHz) with its TX power, then its IQ calibration as `calibration` says. A
/// calibration that fails leaves the channel set (`prepared.chan`) and returns its error.
pub fn tune(chip: &Chip, prepared: &mut Prepared, chan: Chan, calibration: Calibration) -> Result<Tuned, String> {
    let begin = Instant::now();
    let before = chip.requests();
    chip.start_trace();
    let set = chip.set_channel(&prepared.phy, chan);
    let trace = TraceSummary::of(&chip.take_trace());
    set?;
    let requests = chip.requests() - before;
    let slowest = trace.slowest;
    prepared.chan = Some(chan);
    let took = begin.elapsed();
    let mut tuned = Tuned { took, requests, slowest, trace, iqk: None };
    if calibration == Calibration::Measure {
        tuned.iqk = Some(calibrate(chip, prepared)?);
    }
    Ok(tuned)
}

/// The firmware's IQ calibration on the channel tuned (`rtw8822b_do_iqk`).
fn calibrate(chip: &Chip, prepared: &mut Prepared) -> Result<Iqk, String> {
    let begin = Instant::now();
    let (fail, reloaded, h2c) = chip.iqk(&prepared.queues, &mut prepared.h2c_seq)?;
    prepared.iqk = Some((fail, reloaded));
    Ok(Iqk { fail, reloaded, h2c, took: begin.elapsed() })
}

/// All stages, the chip left running on `chan`, its calibration pending until a role starts sending
/// ([`Radio::prepare_tx`]), as after rtw88's first `rtw_set_channel`.
pub fn bring_up(chip: &Chip, image: &[u8], chan: Chan) -> Result<Prepared, String> {
    let probed = probe(chip, image)?;
    let mut prepared = start(chip, image, probed)?;
    match tune(chip, &mut prepared, chan, Calibration::None) {
        Ok(tuned) => {
            prepared.timings.push(("channel", tuned.took));
            prepared.need_rfk = true;
        }
        Err(e) => {
            let _ = chip.power_off();
            return Err(e);
        }
    }
    Ok(prepared)
}

/// The descriptor rate, short guard interval and bandwidth code of a rate, or `None` for one this driver does
/// not send; VHT may be as wide as the channel tuned (`tuned`), the other rates go 20 MHz wide on the primary.
pub fn desc_rate(rate: Rate, tuned: Bandwidth) -> Option<(u8, bool, u8)> {
    match rate {
        Rate::Legacy(r) => {
            let i = [2u8, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108].iter().position(|x| *x == r)?;
            Some((i as u8, false, 0))
        }
        Rate::Ht { mcs, sgi } if mcs < 8 => Some((0x0c + mcs, sgi, 0)),
        Rate::Vht { mcs, sgi, bw } if mcs < 10 && bw <= tuned => Some((0x2c + mcs, sgi, super::phy::bw_code(bw))),
        _ => None,
    }
}

/// The TX descriptor of `frame` with report number `sn` (0 for none), on a channel `tuned` wide.
pub fn tx_info(frame: &Outgoing, sn: u8, tuned: Bandwidth) -> Option<TxInfo> {
    let (rate, short_gi, bw) = desc_rate(frame.rate, tuned)?;
    let to_group = frame.bytes.get(4).is_some_and(|b| b & 1 != 0);
    let seq = frame.bytes.get(22..24).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) >> 4);
    let (qsel, ampdu) = match frame.queue {
        Queue::Management => (QSEL_MGMT, None),
        Queue::Data { tid, ampdu } => (tid & 7, ampdu),
    };
    Some(TxInfo {
        size: frame.bytes.len() as u16,
        offset: TX_DESC_SIZE as u8,
        bmc: to_group,
        ls: true,
        qsel,
        rate_id: RATE_ID,
        ampdu: ampdu.is_some(),
        ampdu_density: ampdu.map_or(0, |a| a.density),
        ampdu_factor: ampdu.map_or(0, |a| (a.max_frames / 2).saturating_sub(1)),
        report: sn != 0,
        use_rate: true,
        dis_rate_fallback: true,
        rate,
        short_gi,
        bw,
        sn: u16::from(sn) << 2,
        seq,
        ..Default::default()
    })
}

#[derive(Debug, Clone, Copy)]
struct Sent {
    at: Instant,
    to: [u8; 6],
    rate: Rate,
    seq: u16,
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
    submitted: Mutex<Vec<Option<Sent>>>,
    reports: Mutex<VecDeque<TxReport>>,
    c2h: Mutex<VecDeque<Vec<u8>>>,
    last_error: Mutex<Option<String>>,
}

/// An RTL8822B up as a raw radio.
pub struct Radio {
    chip: Arc<Mutex<Chip>>,
    prepared: Arc<Mutex<Prepared>>,
    channel: Arc<AtomicU8>,
    /// The tuned width's code, for the sending thread.
    tuned_width: Arc<AtomicU8>,
    /// The width 5 GHz channels are tuned to (the one the radio was opened with).
    width: Bandwidth,
    address: [u8; 6],
    rx: Mutex<Receiver<Incoming>>,
    tx: Option<SyncSender<OutJob>>,
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
    _device: Device,
}

impl Radio {
    /// Claims the stick's Wi-Fi interface, brings it up on `chan` and starts receiving and sending; later 5 GHz
    /// channels are tuned as wide as `chan`. `image` is the firmware file, already checked
    /// ([`crate::firmware::WIFI_RTW8822B`]).
    pub fn start(device: Device, image: &[u8], chan: Chan) -> Result<Radio, String> {
        let channel = chan.channel;
        let chip = Chip::claim(&device)?;
        let prepared = bring_up(&chip, image, chan)?;
        let opened = (|| {
            let rx = chip
                .interface
                .endpoint::<Bulk, In>(chip.endpoints.bulk_in)
                .map_err(|e| format!("cannot open endpoint {:02x}: {e}", chip.endpoints.bulk_in))?;
            let tx: Result<Vec<_>, String> =
                chip.endpoints.bulk_out.iter().map(|a| chip.bulk_out(*a).map(|e| (*a, e))).collect();
            Ok::<_, String>((rx, tx?))
        })();
        let (rx_endpoint, tx_endpoints) = match opened {
            Ok(e) => e,
            Err(e) => {
                let _ = chip.power_off();
                return Err(e);
            }
        };
        let address = prepared.mac;
        let queues = prepared.queues.clone();
        let paths = prepared.phy.paths.count();
        let shared = Arc::new(Shared { submitted: Mutex::new(vec![None; REPORT_NUMBERS]), ..Default::default() });
        let channel_now = Arc::new(AtomicU8::new(channel));
        let tuned_width = Arc::new(AtomicU8::new(super::phy::bw_code(chan.bw)));
        let (rx_send, rx_recv) = mpsc::sync_channel(RX_QUEUE);
        let (tx_send, tx_recv) = mpsc::sync_channel(TX_QUEUE);
        let mut threads = Vec::new();
        {
            let shared = shared.clone();
            let channel_now = channel_now.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("stick-ac-rx".into())
                    .spawn(move || receive(rx_endpoint, rx_send, &shared, &channel_now, paths))
                    .map_err(|e| e.to_string())?,
            );
        }
        {
            let shared = shared.clone();
            let tuned_width = tuned_width.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("stick-ac-tx".into())
                    .spawn(move || transmit(tx_endpoints, &queues, tx_recv, &shared, &tuned_width))
                    .map_err(|e| e.to_string())?,
            );
        }
        // From here the sending thread owns the bulk OUT endpoints: the chip's own packets go through it.
        chip.route_out(Some(tx_send.clone()));
        let chip = Arc::new(Mutex::new(chip));
        let prepared = Arc::new(Mutex::new(prepared));
        {
            let (chip, prepared, shared) = (chip.clone(), prepared.clone(), shared.clone());
            threads.push(
                std::thread::Builder::new()
                    .name("stick-ac-thermal".into())
                    .spawn(move || track_thermal(&chip, &prepared, &shared))
                    .map_err(|e| e.to_string())?,
            );
        }
        Ok(Radio {
            chip,
            prepared,
            channel: channel_now,
            tuned_width,
            width: chan.bw,
            address,
            rx: Mutex::new(rx_recv),
            tx: Some(tx_send),
            shared,
            threads,
            _device: device,
        })
    }

    pub fn address(&self) -> [u8; 6] {
        self.address
    }

    pub fn channel(&self) -> u8 {
        self.channel.load(Ordering::Relaxed)
    }

    /// Tunes to `channel` (at 5 GHz as wide as the radio was opened), with the IQ calibration as `calibration`
    /// says, the calibration state left as it was. The channel is recorded once set, even when its calibration then
    /// fails (whose error is returned).
    pub fn tune(&self, channel: u8, calibration: Calibration) -> Result<Tuned, String> {
        self.tune_for(channel, calibration, None)
    }

    /// Tunes to `channel` for a stay, its calibration left pending until a role starts sending
    /// ([`Radio::prepare_tx`]): rtw88's `rtw_set_channel` outside a scan, which only sets `need_rfk`.
    pub fn set_channel(&self, channel: u8) -> Result<Tuned, String> {
        self.tune_for(channel, Calibration::None, Some(Purpose::Stay))
    }

    /// Tunes to `channel` for a short visit (a scan): no calibration asked for, and no power tracking while there,
    /// as rtw88 while scanning.
    pub fn visit(&self, channel: u8) -> Result<Tuned, String> {
        self.tune_for(channel, Calibration::None, Some(Purpose::Visit))
    }

    /// Tunes back to `channel`, the one of the last stay, after visits.
    pub fn return_channel(&self, channel: u8) -> Result<Tuned, String> {
        self.tune_for(channel, Calibration::None, Some(Purpose::Return))
    }

    /// The channel set, and the calibration state it leaves for `purpose`, under the chip and state locks held
    /// together, so that power tracking and [`Radio::prepare_tx`] never see the new channel with the old state.
    fn tune_for(&self, channel: u8, calibration: Calibration, purpose: Option<Purpose>) -> Result<Tuned, String> {
        let chan = Chan::at_most(channel, self.width)?;
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        let mut tuned = tune(&chip, &mut prepared, chan, Calibration::None)?;
        self.channel.store(channel, Ordering::Relaxed);
        self.tuned_width.store(super::phy::bw_code(chan.bw), Ordering::Relaxed);
        if let Some(purpose) = purpose {
            (prepared.need_rfk, prepared.scanning) = purpose.after_set(prepared.need_rfk);
        }
        if calibration == Calibration::Measure {
            tuned.iqk = Some(calibrate(&chip, &mut prepared)?);
        }
        Ok(tuned)
    }

    /// A role starts sending on the channel tuned (a station's join, an access point's or AWDL's start): the
    /// calibration a channel set left pending runs now, once (rtw88's `rtw_chip_prepare_tx` from
    /// `rtw_ops_mgd_prepare_tx`, and `rtw_ops_start_ap`'s calibration). Nothing is pending after a scan's visit.
    pub fn prepare_tx(&self) -> Result<Option<Iqk>, String> {
        let chip = self.chip.lock().map_err(|_| "the chip lock is poisoned")?;
        let mut prepared = self.prepared.lock().map_err(|_| "the radio state lock is poisoned")?;
        if !prepared.need_rfk || prepared.scanning {
            return Ok(None);
        }
        prepared.need_rfk = false;
        calibrate(&chip, &mut prepared).map(Some)
    }

    /// The thermal meter's average, once it has been read.
    pub fn thermal(&self) -> Option<u8> {
        self.prepared.lock().ok()?.thermal.average()
    }

    /// Whether the radio stays on `channel` (tuned for a stay, not a scan's visit) with no calibration pending.
    pub fn is_calibrated_on(&self, channel: u8) -> bool {
        self.channel.load(Ordering::Relaxed) == channel
            && self.prepared.lock().is_ok_and(|p| {
                !p.need_rfk && !p.scanning && p.iqk.is_some() && p.chan.is_some_and(|c| c.channel == channel)
            })
    }

    /// The width tuned now.
    pub fn tuned(&self) -> Option<Chan> {
        self.prepared.lock().ok()?.chan
    }

    /// How long each part of the bring-up took: the probe stage's parts, then the start stage's.
    pub fn timings(&self) -> Timings {
        self.prepared.lock().map(|p| p.probed.timings.iter().chain(&p.timings).copied().collect()).unwrap_or_default()
    }

    /// The last IQ calibration's fail mask and reload flag.
    pub fn iqk(&self) -> Option<(u8, bool)> {
        self.prepared.lock().ok()?.iqk
    }

    /// Sets the port's BSSID (the address stays ours).
    pub fn set_bssid(&self, bssid: [u8; 6]) -> Result<(), String> {
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.set_port(self.address, bssid)
    }

    pub fn send(&self, frame: Outgoing) -> Result<(), Outgoing> {
        let Some(tx) = self.tx.as_ref() else { return Err(frame) };
        match tx.try_send(OutJob::Frame(frame)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) => match job {
                OutJob::Frame(frame) => Err(frame),
                OutJob::Raw { .. } => Ok(()),
            },
        }
    }

    pub fn recv(&self, timeout: Duration) -> Result<Option<Incoming>, String> {
        if let Some(e) = self.shared.last_error.lock().map_err(|_| "poisoned")?.clone() {
            return Err(e);
        }
        let rx = self.rx.lock().map_err(|_| "the receive lock is poisoned")?;
        match rx.recv_timeout(timeout) {
            Ok(frame) => Ok(Some(frame)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err("the receive thread ended".into()),
        }
    }

    pub fn tsf(&self) -> Result<u64, String> {
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.tsf()
    }

    pub fn read32(&self, address: u32) -> Result<u32, String> {
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.read32(address)
    }

    pub fn write32_mask(&self, address: u32, mask: u32, value: u32) -> Result<(), String> {
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.write32_mask(address, mask, value)
    }

    /// The PHY's receive counters (see [`Chip::counters`]).
    pub fn counters(&self) -> Result<[u32; 10], String> {
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.counters()
    }

    pub fn take_tx_reports(&self) -> Vec<TxReport> {
        self.shared.reports.lock().map(|mut r| r.drain(..).collect()).unwrap_or_default()
    }

    /// The firmware messages other than TX reports: id, sequence and the first payload bytes, in hex.
    pub fn take_c2h(&self) -> Vec<String> {
        self.shared
            .c2h
            .lock()
            .map(|mut c| {
                c.drain(..).map(|p| p.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")).collect()
            })
            .unwrap_or_default()
    }

    pub fn power_off(&self) -> Result<(), String> {
        self.shared.stop.store(true, Ordering::Relaxed);
        if self.shared.powered_off.swap(true, Ordering::Relaxed) {
            return Ok(());
        }
        self.chip.lock().map_err(|_| "the chip lock is poisoned")?.power_off()
    }

    pub fn alive(&self) -> Result<(), String> {
        if let Some(e) = self.shared.last_error.lock().map_err(|_| "poisoned")?.clone() {
            return Err(e);
        }
        self.read32(0x0000).map(|_| ())
    }

    pub fn stats(&self) -> Stats {
        let s = &self.shared;
        Stats {
            rx_transfers: s.rx_transfers.load(Ordering::Relaxed),
            rx_frames: s.rx_frames.load(Ordering::Relaxed),
            rx_dropped: s.rx_dropped.load(Ordering::Relaxed),
            rx_without_rssi: s.rx_without_rssi.load(Ordering::Relaxed),
            tx_submitted: s.tx_submitted.load(Ordering::Relaxed),
            tx_failed: s.tx_failed.load(Ordering::Relaxed),
            tx_reports_missing: s.tx_reports_missing.load(Ordering::Relaxed),
        }
    }
}

impl Drop for Radio {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        // The chip's route holds the sending thread's queue too: taken back first, so that the thread ends.
        if let Ok(chip) = self.chip.lock() {
            chip.route_out(None);
        }
        self.tx = None;
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        let _ = self.power_off();
    }
}

/// Reads the thermal meter every two seconds, as rtw88's watchdog does, until the radio stops.
fn track_thermal(chip: &Mutex<Chip>, prepared: &Mutex<Prepared>, shared: &Shared) {
    let mut next = Instant::now() + THERMAL_PERIOD;
    let mut failures = 0;
    while !shared.stop.load(Ordering::Relaxed) {
        if Instant::now() < next {
            std::thread::sleep(POLL);
            continue;
        }
        next += THERMAL_PERIOD;
        let (Ok(chip), Ok(mut prepared)) = (chip.lock(), prepared.lock()) else { return };
        if let Some(e) = keeps_failing(&mut failures, track_once(&chip, &mut prepared)) {
            if let Ok(mut last) = shared.last_error.lock() {
                last.get_or_insert(format!("the thermal meter keeps failing: {e}"));
            }
        }
    }
}

/// Counts in `failures` the periods that failed since the last good one: the error, once they are
/// [`THERMAL_FAILURES`]. A single failed request to the chip is made up for by the next period.
fn keeps_failing(failures: &mut u32, period: Result<(), String>) -> Option<String> {
    match period {
        Ok(()) => {
            *failures = 0;
            None
        }
        Err(e) => {
            *failures += 1;
            (*failures >= THERMAL_FAILURES).then_some(e)
        }
    }
}

/// One period of rtw88's power tracking as far as the calibration goes (`rtw8822b_pwr_track`,
/// `rtw8822b_phy_pwrtrack`): a thermal reading started or taken, and with a reading taken, the calibration run again
/// on the channel tuned when the average has drifted by the threshold. The watchdog skips it during a scan
/// (`rtw_watch_dog_work`), and there is no tracking without the efuse's thermal meter. rtw88 also returns when the
/// efuse's `power_track_type` is not 0; for the 8822B it never reads that field (`rtw8822b_read_efuse` leaves it 0,
/// only rtw8822c.c parses it), so the tracking always runs here as there.
fn track_once(chip: &Chip, prepared: &mut Prepared) -> Result<(), String> {
    if prepared.scanning {
        return Ok(());
    }
    let Some(mut k) = prepared.thermal_k else { return Ok(()) };
    if !prepared.thermal.step(chip)? {
        return Ok(());
    }
    let Some(now) = prepared.thermal.average() else { return Ok(()) };
    if need_iqk(&mut k, now) {
        calibrate(chip, prepared)?;
        // Only now: a calibration that failed is still due at the next reading.
        prepared.thermal_k = Some(k);
    }
    Ok(())
}

/// The frames and reports of one bulk IN transfer.
fn handle_transfer(transfer: &[u8], host_time: Instant, channel: u8, paths: usize, shared: &Shared) -> Vec<Incoming> {
    let mut frames = Vec::new();
    for packet in desc::walk(transfer) {
        match packet {
            RxPacket::Frame { desc, phy_status, bytes } => {
                if desc.crc_err || desc.icv_err || bytes.len() < 4 {
                    continue;
                }
                let rssi = phy_status.and_then(desc::PhyStatus::parse).map(|p| p.signal(paths));
                frames.push(Incoming {
                    bytes: bytes[..bytes.len() - 4].to_vec(),
                    rssi,
                    rate: desc::common_rate(desc.rate),
                    channel,
                    chip_us: desc.tsf_low,
                    host_time,
                    ampdu: false,
                    cfo: None,
                });
            }
            RxPacket::C2h { id, payload, seq } => {
                if let Some(report) = desc::CcxReport::of_message(id, payload) {
                    let sent = shared.submitted.lock().ok().and_then(|mut s| s.get_mut(usize::from(report.sn))?.take());
                    if let Ok(mut reports) = shared.reports.lock() {
                        if reports.len() >= 1024 {
                            reports.pop_front();
                        }
                        reports.push_back(TxReport {
                            sn: report.sn,
                            result: if report.ok { 0 } else { 1 },
                            attempts: 0,
                            submitted: sent.map(|s| s.at),
                            reported: host_time,
                            to: sent.map(|s| s.to),
                            rate: sent.map(|s| s.rate),
                            seq: sent.map(|s| s.seq),
                        });
                    }
                } else if let Ok(mut c2h) = shared.c2h.lock() {
                    if c2h.len() >= 256 {
                        c2h.pop_front();
                    }
                    let mut message = vec![id, seq];
                    message.extend_from_slice(&payload[..payload.len().min(16)]);
                    c2h.push_back(message);
                }
            }
        }
    }
    frames
}

/// Sends one of the chip's own packets on the lane of `address`, after what is in flight there, and waits for it.
fn send_raw(
    lanes: &mut [(u8, Endpoint<Bulk, Out>)],
    address: u8,
    packet: Vec<u8>,
    complete: &impl Fn(nusb::transfer::Completion),
) -> Result<(), String> {
    let (_, endpoint) =
        lanes.iter_mut().find(|(a, _)| *a == address).ok_or_else(|| format!("no lane for endpoint {address:02x}"))?;
    while endpoint.pending() > 0 {
        match endpoint.wait_next_complete(Duration::from_secs(2)) {
            Some(done) => complete(done),
            None => return Err("the frames before a packet were not taken in 2 s".into()),
        }
    }
    let whole = packet.len().is_multiple_of(endpoint.max_packet_size());
    endpoint.submit(packet.into());
    if whole {
        endpoint.submit(Vec::<u8>::new().into());
    }
    let mut outcome = Ok(());
    while endpoint.pending() > 0 {
        let done = endpoint.wait_next_complete(Duration::from_secs(2)).ok_or("a packet was not taken in 2 s")?;
        if let Err(e) = done.status {
            outcome = Err(format!("a packet failed: {e}"));
        }
    }
    outcome
}

fn receive(
    mut endpoint: Endpoint<Bulk, In>,
    out: SyncSender<Incoming>,
    shared: &Shared,
    channel: &AtomicU8,
    paths: usize,
) {
    for _ in 0..RX_BUFFERS {
        endpoint.submit(Buffer::new(RX_BUFFER));
    }
    let mut errors = 0;
    while !shared.stop.load(Ordering::Relaxed) {
        let Some(done) = endpoint.wait_next_complete(POLL) else { continue };
        let host_time = Instant::now();
        match done.status {
            Ok(()) => {
                errors = 0;
                shared.rx_transfers.fetch_add(1, Ordering::Relaxed);
                let frames = handle_transfer(
                    &done.buffer[..done.actual_len],
                    host_time,
                    channel.load(Ordering::Relaxed),
                    paths,
                    shared,
                );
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
                        Err(TrySendError::Disconnected(_)) => return,
                    }
                }
            }
            Err(e) => {
                errors += 1;
                if errors > 20 {
                    if let Ok(mut last) = shared.last_error.lock() {
                        *last = Some(format!("bulk IN keeps failing: {e}"));
                    }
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

fn transmit(
    endpoints: Vec<(u8, Endpoint<Bulk, Out>)>,
    queues: &QueueMap,
    queue: Receiver<OutJob>,
    shared: &Shared,
    tuned_width: &AtomicU8,
) {
    let mut lanes = endpoints;
    let mut sn: u8 = 0;
    let complete = |done: nusb::transfer::Completion| {
        if done.status.is_err() {
            shared.tx_failed.fetch_add(1, Ordering::Relaxed);
        }
    };
    loop {
        for (_, endpoint) in lanes.iter_mut() {
            while endpoint.pending() > 0 {
                match endpoint.wait_next_complete(Duration::ZERO) {
                    Some(done) => complete(done),
                    None => break,
                }
            }
        }
        let frame = match queue.recv_timeout(POLL) {
            Ok(OutJob::Frame(frame)) => frame,
            Ok(OutJob::Raw { address, packet, done }) => {
                let _ = done.send(send_raw(&mut lanes, address, packet, &complete));
                continue;
            }
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        sn = if usize::from(sn) + 1 >= REPORT_NUMBERS { 1 } else { sn + 1 };
        let tuned = match tuned_width.load(Ordering::Relaxed) {
            0 => Bandwidth::Mhz20,
            1 => Bandwidth::Mhz40,
            _ => Bandwidth::Mhz80,
        };
        let Some(info) = tx_info(&frame, sn, tuned) else {
            shared.tx_failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let Ok(address) = queues.endpoint(info.qsel) else {
            shared.tx_failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let Some((_, endpoint)) = lanes.iter_mut().find(|(a, _)| *a == address) else {
            shared.tx_failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        while endpoint.pending() >= TX_IN_FLIGHT && !shared.stop.load(Ordering::Relaxed) {
            if let Some(done) = endpoint.wait_next_complete(POLL) {
                complete(done);
            }
        }
        let now = Instant::now();
        if let Ok(mut submitted) = shared.submitted.lock() {
            // The frame that had this number 63 frames ago never got its report.
            if submitted[usize::from(sn)].is_some() {
                shared.tx_reports_missing.fetch_add(1, Ordering::Relaxed);
            }
            submitted[usize::from(sn)] = Some(Sent {
                at: now,
                to: frame.bytes.get(4..10).and_then(|a| a.try_into().ok()).unwrap_or([0; 6]),
                rate: frame.rate,
                seq: info.seq,
            });
        }
        let mut packet = desc::tx_desc(&info).to_vec();
        packet.extend_from_slice(&frame.bytes);
        let whole = packet.len().is_multiple_of(endpoint.max_packet_size());
        endpoint.submit(packet.into());
        if whole {
            endpoint.submit(Vec::<u8>::new().into());
        }
        shared.tx_submitted.fetch_add(1, Ordering::Relaxed);
    }
    for (_, endpoint) in lanes.iter_mut() {
        endpoint.cancel_all();
        while endpoint.pending() > 0 {
            if endpoint.wait_next_complete(Duration::from_millis(500)).is_none() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_to_the_descriptor() {
        let (b20, b80) = (Bandwidth::Mhz20, Bandwidth::Mhz80);
        assert_eq!(desc_rate(Rate::Legacy(12), b80), Some((0x04, false, 0)));
        assert_eq!(desc_rate(Rate::Legacy(2), b20), Some((0x00, false, 0)));
        assert_eq!(desc_rate(Rate::Ht { mcs: 7, sgi: true }, b80), Some((0x13, true, 0)));
        assert_eq!(desc_rate(Rate::Vht { mcs: 9, sgi: false, bw: b20 }, b20), Some((0x35, false, 0)));
        assert_eq!(desc_rate(Rate::Vht { mcs: 7, sgi: false, bw: b80 }, b80), Some((0x33, false, 2)));
        assert_eq!(desc_rate(Rate::Vht { mcs: 9, sgi: false, bw: b80 }, b20), None, "wider than the channel");
        assert_eq!(desc_rate(Rate::Legacy(13), b20), None);
    }

    #[test]
    fn a_failed_thermal_period_is_not_the_radio_s_end_but_failing_ones_are() {
        let mut failures = 0;
        let failed = || Err("control transfer: stall".to_string());
        for _ in 0..3 {
            for _ in 1..THERMAL_FAILURES {
                assert_eq!(keeps_failing(&mut failures, failed()), None);
            }
            assert_eq!(keeps_failing(&mut failures, Ok(())), None);
        }
        for _ in 1..THERMAL_FAILURES {
            assert_eq!(keeps_failing(&mut failures, failed()), None);
        }
        assert_eq!(keeps_failing(&mut failures, failed()), failed().err());
    }

    #[test]
    fn a_frame_s_descriptor_keeps_its_sequence_number() {
        let mut bytes = vec![0u8; 24];
        bytes[0] = 0xd0;
        bytes[4] = 0xff;
        bytes[22..24].copy_from_slice(&(0x456u16 << 4).to_le_bytes());
        let frame = Outgoing { bytes, rate: Rate::Legacy(12), no_ack: false, queue: Queue::Management };
        let info = tx_info(&frame, 5, Bandwidth::Mhz80).unwrap();
        assert_eq!((info.seq, info.sn, info.qsel, info.bmc, info.report), (0x456, 20, QSEL_MGMT, true, true));
        assert!(info.use_rate && info.dis_rate_fallback && !info.en_hwseq);
        let data = Outgoing {
            queue: Queue::Data { tid: 6, ampdu: Some(crate::stick::Ampdu { max_frames: 64, density: 5 }) },
            ..frame
        };
        let info = tx_info(&data, 0, Bandwidth::Mhz80).unwrap();
        assert_eq!(
            (info.qsel, info.ampdu, info.ampdu_factor, info.ampdu_density, info.report),
            (6, true, 31, 5, false)
        );
    }

    #[test]
    fn a_report_finds_its_frame() {
        let shared = Shared { submitted: Mutex::new(vec![None; REPORT_NUMBERS]), ..Default::default() };
        let at = Instant::now();
        shared.submitted.lock().unwrap()[7] = Some(Sent { at, to: [1; 6], rate: Rate::Legacy(12), seq: 9 });
        // A C2H descriptor and a CCX report for number 7, not acknowledged.
        let payload = [desc::C2H_CCX_TX_RPT, 0, 0x40, 0, 0, 0, 0, 0, 7 << 2];
        let mut t = Vec::new();
        for w in [payload.len() as u32, 0, 1 << 28, 0, 0, 0] {
            t.extend_from_slice(&w.to_le_bytes());
        }
        t.extend_from_slice(&payload);
        assert!(handle_transfer(&t, at, 44, 1, &shared).is_empty());
        let reports: Vec<_> = shared.reports.lock().unwrap().drain(..).collect();
        assert_eq!(reports.len(), 1);
        assert_eq!((reports[0].sn, reports[0].result, reports[0].seq), (7, 1, Some(9)));
        assert!(shared.submitted.lock().unwrap()[7].is_none());
    }

    #[test]
    fn a_stay_asks_for_a_calibration_and_a_scan_s_visit_keeps_what_was_asked() {
        // A stay: pending, tracking on, whatever was before.
        assert_eq!(Purpose::Stay.after_set(false), (true, false));
        assert_eq!(Purpose::Stay.after_set(true), (true, false));
        // A visit asks for nothing new and keeps a stay's request for when the scan ends.
        assert_eq!(Purpose::Visit.after_set(false), (false, true));
        assert_eq!(Purpose::Visit.after_set(true), (true, true));
    }
}
