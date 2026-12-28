// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! A stick's Wi-Fi part as a raw 802.11 radio, whatever its chip: opened, brought up in the monitor role on a
//! channel, receiving on a thread of its own and sending from another, powered off when dropped.
//!
//! [`Stick`] is one radio over the chip families this driver knows ([`crate::Family`]): the RTL8851B
//! ([`rtw8851b`], with Bluetooth on the same stick, block-ack sessions, peers with MAC IDs of their own, a station
//! role, gain and CFO tracking) and the RTL8822B ([`crate::rtw88`]: monitor receive, injection, TX reports and the
//! TSF at 20, 40 or 80 MHz) and the ESP32 radio board ([`crate::esp32`]: management and data frames heard, frames
//! sent at CCK, OFDM or HT rates, 20 MHz only, without TX reports). The AIC8800D80 ([`crate::aic8800`], with Bluetooth
//! on the same stick) tunes 20, 40 or 80 MHz and sends at legacy, HT or VHT rates, with TX reports that do not count
//! attempts. What a chip's layer does not have answers with an error naming the chip, or with nothing for the
//! measurements.
//!
//! Received frames come without their FCS, with the RSSI of their PPDU, the rate (in the RTL8851B's code, see
//! [`crate::rx::rate_name`]), the channel, the chip's microsecond counter latched at reception and the host time
//! the transfer completed. Frames to send are queued without waiting.

use std::time::{Duration, Instant};

use nusb::MaybeFuture;

use crate::{dig, tx, Family};

mod rtw8851b;

/// The rate to send a frame at, fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rate {
    /// CCK or OFDM, in units of 500 kbit/s (2 = 1 Mb/s, 12 = 6 Mb/s, 24 = 12 Mb/s).
    Legacy(u8),
    /// HT MCS 0-7 (one stream), with a short guard interval or not, 20 MHz wide.
    Ht { mcs: u8, sgi: bool },
    /// VHT MCS 0-9 (one stream) at `bw` (within the width the stick is tuned to), with a short guard interval or
    /// not; retries stay at this rate (adapt it from the TX reports).
    Vht { mcs: u8, sgi: bool, bw: crate::phy::Bandwidth },
}

impl Rate {
    /// The WD's rate code and guard interval, or `None` for a rate the chip does not send.
    pub fn code(self) -> Option<(u32, u32)> {
        match self {
            Rate::Legacy(r) => {
                let code = [2u8, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108].iter().position(|x| *x == r)?;
                Some((code as u32, 0))
            }
            Rate::Ht { mcs, sgi } if mcs < 8 => Some((0x80 + u32::from(mcs), u32::from(sgi))),
            Rate::Ht { .. } => None,
            Rate::Vht { mcs, sgi, .. } if mcs < 10 => Some((0x100 + u32::from(mcs), u32::from(sgi))),
            Rate::Vht { .. } => None,
        }
    }

    /// The WD's rate fields: rate code, guard interval, data bandwidth and fallback (VHT only).
    pub fn fields(self) -> Option<tx::TxRateFields> {
        let (rate, gi) = self.code()?;
        let (bw, fallback) = match self {
            Rate::Vht { bw, .. } => (
                match bw {
                    crate::phy::Bandwidth::Mhz20 => 0,
                    crate::phy::Bandwidth::Mhz40 => 1,
                    crate::phy::Bandwidth::Mhz80 => 2,
                },
                // No hardware rate fallback: its fallback rates come from a station's rate-adaptation entry, which
                // this driver does not set up (Linux has the firmware do it per associated station); the rate is
                // adapted in software from the TX reports instead.
                false,
            ),
            _ => (0, false),
        };
        Some(tx::TxRateFields { rate, gi, bw, fallback })
    }
}

pub use crate::tx::{Ampdu, Queue};

/// A frame to send: 802.11 from the MAC header on, without FCS; its sequence number is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub bytes: Vec<u8>,
    pub rate: Rate,
    /// Sent once, without retries.
    pub no_ack: bool,
    /// The hardware queue: management (the default) or a TID's data queue.
    pub queue: Queue,
}

/// The most peers with a MAC ID of their own (MAC IDs 1 to this).
pub const MAX_PEERS: u8 = 16;

/// A frame heard.
#[derive(Debug, Clone)]
pub struct Incoming {
    /// 802.11 from the MAC header on, FCS removed; only frames with a good FCS.
    pub bytes: Vec<u8>,
    pub rssi: Option<i8>,
    /// The rate code of the RX descriptor (see [`rx::rate_name`]).
    pub rate: u16,
    pub channel: u8,
    /// The chip's free-running microsecond counter when the frame was received.
    pub chip_us: u32,
    /// When the USB transfer that carried it completed.
    pub host_time: Instant,
    /// It came in an A-MPDU (the RX descriptor's flag).
    pub ampdu: bool,
    /// The PPDU's carrier frequency offset against our crystal, in quarter kHz (OFDM frames, when the status
    /// report arrived in the same transfer).
    pub cfo: Option<i16>,
}

/// The outcome of a frame sent, from the firmware's TX reports: one per frame (the reports of failed attempts
/// before the last are left out).
#[derive(Debug, Clone, Copy)]
pub struct TxReport {
    /// The report number of the frame (1-15 on the RTL8851B, 1-63 on the RTL8822B, 0-63 on the AIC8800D80, wrapping).
    pub sn: u8,
    /// 0 sent, 1 retry limit reached (the RTL8822B and the AIC8800D80: not acknowledged), 2 lifetime over, 3 MAC ID dropped.
    pub result: u8,
    /// How many times it went on air; 0 when the chip does not say (the RTL8822B's and the AIC8800D80's reports give
    /// only the outcome).
    pub attempts: u8,
    /// When the frame's bulk OUT transfer was submitted.
    pub submitted: Option<Instant>,
    /// When the report's USB transfer completed.
    pub reported: Instant,
    /// The frame's receiver address, rate and sequence number.
    pub to: Option<[u8; 6]>,
    pub rate: Option<Rate>,
    pub seq: Option<u16>,
}

/// What happened on the radio, at host times in microseconds since recording started (the chip stamps only
/// received frames; status reports and TX reports carry no time of their own), for timing analysis.
#[derive(Debug, Clone, Copy)]
pub enum Event {
    /// A PPDU status report without a frame: a detection that ended before a frame (IE map 0 search failed, 3 OFDM
    /// break, 4 CCK break), with its signal.
    Aborted { host_us: u64, ie_map: u8, rssi: i32 },
    /// A frame of ours handed to USB, with its report number.
    Submitted { host_us: u64, sn: u8 },
    /// The firmware's TX report of a frame of ours.
    TxReport { host_us: u64, sn: u8, result: u8, attempts: u8 },
    /// A frame addressed to us: the chip's time, frame control, sender, sequence number, Retry, rate code.
    ToUs { host_us: u64, chip_us: u32, frame_control: u16, sender: [u8; 6], seq: u16, retry: bool, rate: u16 },
}

/// Counters of the radio.
#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub rx_transfers: u64,
    pub rx_frames: u64,
    pub rx_dropped: u64,
    pub rx_without_rssi: u64,
    pub tx_submitted: u64,
    pub tx_failed: u64,
    /// Frames whose TX report never came (their report number was given to a later frame after
    /// 1 s).
    pub tx_reports_missing: u64,
}

/// The chip layer behind a [`Stick`]. The RTL8851B's layer is boxed: it is several times the size of the others.
enum Chip {
    Rtw8851b(Box<rtw8851b::Rtw8851b>),
    Rtw8822b(crate::rtw88::Radio),
    #[cfg(windows)]
    Esp32(crate::esp32::Radio),
    Aic8800d80(crate::aic8800::Radio),
}

/// A stick's Wi-Fi part, up as a raw radio.
pub struct Stick {
    chip: Chip,
}

/// The error of a call the chip's layer does not have.
fn not_on(chip: &str, what: &str) -> String {
    format!("{what} is not available on {chip}")
}

const ESP32: &str = "the ESP32 radio";
const AIC8800D80: &str = "the AIC8800D80";

impl Stick {
    /// Finds the first stick, powers its Wi-Fi part on, brings it up in the monitor role on `channel` and starts
    /// receiving, with the repository's firmware.
    pub fn open(channel: u8) -> Result<Stick, String> {
        Stick::open_with(crate::phy::Chan::new(channel)?)
    }

    /// As [`Stick::open`], on `chan` at its width (20, 40 or 80 MHz around the primary channel).
    pub fn open_with(chan: crate::phy::Chan) -> Result<Stick, String> {
        let (device, model) = crate::open_model()?;
        Stick::start(device, model.family, chan, &crate::firmware::repository())
    }

    /// As [`Stick::open_with`], on a given stick: one of [`crate::sticks`] (with two plugged in, chosen by its
    /// Windows instance id). A stick in its driver-CD mode is not among them: see [`crate::cdmode`].
    /// The firmware comes from `firmware` and must be the file this driver was built for ([`crate::firmware`]); the
    /// ESP32 board has its own, recognised by its answer, and tunes 20 MHz channels only.
    pub fn open_device(
        stick: &nusb::DeviceInfo,
        chan: crate::phy::Chan,
        firmware: &std::path::Path,
    ) -> Result<Stick, String> {
        let model = crate::model_of(stick).ok_or("not a stick this driver knows")?;
        #[cfg(windows)]
        if model.family == Family::Esp32 {
            if chan.bw != crate::phy::Bandwidth::Mhz20 {
                return Err(format!("{ESP32} tunes 20 MHz channels only"));
            }
            let instance = stick.instance_id().to_string_lossy().into_owned();
            return Ok(Stick { chip: Chip::Esp32(crate::esp32::Radio::start(&instance, chan.channel)?) });
        }
        if model.family == Family::Aic8800d80 {
            // Its firmware runs already: without it the stick has another id (`aic8800::State`).
            return Ok(Stick { chip: Chip::Aic8800d80(crate::aic8800::Radio::open(stick, chan)?) });
        }
        let device = stick.open().wait().map_err(|e| format!("cannot open the stick: {e}"))?;
        Stick::start(device, model.family, chan, firmware)
    }

    /// The ESP32 radio board on a serial port another process opened ([`crate::esp32::open_serial`]) and handed
    /// over with read and write access, on `chan` (20 MHz only): no port is opened by its name here.
    #[cfg(windows)]
    pub fn open_esp32(port: std::os::windows::io::OwnedHandle, chan: crate::phy::Chan) -> Result<Stick, String> {
        if chan.bw != crate::phy::Bandwidth::Mhz20 {
            return Err(format!("{ESP32} tunes 20 MHz channels only"));
        }
        Ok(Stick { chip: Chip::Esp32(crate::esp32::Radio::start_with(port, chan.channel)?) })
    }

    fn start(
        device: nusb::Device,
        family: Family,
        chan: crate::phy::Chan,
        firmware: &std::path::Path,
    ) -> Result<Stick, String> {
        let chip = match family {
            Family::Rtl8851b => Chip::Rtw8851b(Box::new(rtw8851b::Rtw8851b::start(device, chan, firmware)?)),
            Family::Rtl8822b => {
                let image = crate::firmware::read(firmware, crate::firmware::WIFI_RTW8822B)?;
                Chip::Rtw8822b(crate::rtw88::Radio::start(device, &image, chan)?)
            }
            Family::Esp32 => return Err(format!("{ESP32} is opened by its instance (Stick::open_device)")),
            Family::Aic8800d80 => return Err(format!("{AIC8800D80} is opened by its device (Stick::open_device)")),
        };
        Ok(Stick { chip })
    }

    /// The chip family of the stick.
    pub fn family(&self) -> Family {
        match self.chip {
            Chip::Rtw8851b(_) => Family::Rtl8851b,
            Chip::Rtw8822b(_) => Family::Rtl8822b,
            #[cfg(windows)]
            Chip::Esp32(_) => Family::Esp32,
            Chip::Aic8800d80(_) => Family::Aic8800d80,
        }
    }

    /// The RTL8822B layer, for its own measurements (IQ calibration, counters).
    pub fn rtw8822b(&self) -> Option<&crate::rtw88::Radio> {
        match &self.chip {
            Chip::Rtw8822b(r) => Some(r),
            _ => None,
        }
    }

    /// The ESP32 board's layer, for its own measurements (where the time goes, the board's counters).
    #[cfg(windows)]
    pub fn esp32(&self) -> Option<&crate::esp32::Radio> {
        match &self.chip {
            Chip::Esp32(r) => Some(r),
            _ => None,
        }
    }

    /// The AIC8800D80's layer, for its own measurements (what it received, what its firmware said of frames sent).
    pub fn aic8800d80(&self) -> Option<&crate::aic8800::Radio> {
        match &self.chip {
            Chip::Aic8800d80(r) => Some(r),
            _ => None,
        }
    }

    /// The stick's address, the one its monitor role answers to.
    pub fn address(&self) -> [u8; 6] {
        match &self.chip {
            Chip::Rtw8851b(s) => s.address(),
            Chip::Rtw8822b(r) => r.address(),
            #[cfg(windows)]
            Chip::Esp32(r) => r.address(),
            Chip::Aic8800d80(r) => r.address(),
        }
    }

    pub fn channel(&self) -> u8 {
        match &self.chip {
            Chip::Rtw8851b(s) => s.channel(),
            Chip::Rtw8822b(r) => r.channel(),
            #[cfg(windows)]
            Chip::Esp32(r) => r.channel(),
            Chip::Aic8800d80(r) => r.channel(),
        }
    }

    /// Tunes to `channel` for a stay. Frames in flight may go out on either channel. The RTL8851B calibrates here;
    /// the RTL8822B tunes 5 GHz channels as wide as it was opened and leaves its firmware's IQ calibration pending
    /// until a role starts sending ([`Stick::prepare_tx`], as rtw88 does).
    pub fn set_channel(&self, channel: u8) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.set_channel(channel),
            Chip::Rtw8822b(r) => r.set_channel(channel).map(|_| ()),
            #[cfg(windows)]
            Chip::Esp32(r) => r.set_channel(channel),
            Chip::Aic8800d80(r) => r.set_channel(channel),
        }
    }

    /// A role starts sending on the channel tuned (a station's join, an access point's or AWDL's start): the
    /// RTL8822B runs the calibration its last [`Stick::set_channel`] left pending, once (rtw88's
    /// `rtw_chip_prepare_tx`); channel sets after that, an AWDL hop's included, ask for none until the next role
    /// starts. The RTL8851B, the ESP32 board and the AIC8800D80 have nothing pending.
    pub fn prepare_tx(&self) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(_) => Ok(()),
            Chip::Rtw8822b(r) => r.prepare_tx().map(|_| ()),
            #[cfg(windows)]
            Chip::Esp32(_) => Ok(()),
            Chip::Aic8800d80(_) => Ok(()),
        }
    }

    /// Switches to `channel` for a scan's visit, without calibrating. A role that stays on a channel tunes there
    /// with [`Stick::set_channel`] first.
    pub fn scan_channel(&self, channel: u8) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.scan_channel(channel),
            Chip::Rtw8822b(r) if r.channel() == channel => Ok(()),
            Chip::Rtw8822b(r) => r.visit(channel).map(|_| ()),
            #[cfg(windows)]
            Chip::Esp32(r) if r.channel() == channel => Ok(()),
            #[cfg(windows)]
            Chip::Esp32(r) => r.set_channel(channel),
            Chip::Aic8800d80(r) if r.channel() == channel => Ok(()),
            Chip::Aic8800d80(r) => r.set_channel(channel),
        }
    }

    /// Back on `channel` after visits ([`Stick::scan_channel`]), the channel [`Stick::set_channel`] tuned last: ready to
    /// send there again, without calibrating again where the chip kept the channel's calibrations.
    pub fn return_channel(&self, channel: u8) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.return_channel(channel),
            Chip::Rtw8822b(r) => r.return_channel(channel).map(|_| ()),
            #[cfg(windows)]
            Chip::Esp32(r) => r.set_channel(channel),
            Chip::Aic8800d80(r) => r.set_channel(channel),
        }
    }

    /// Whether the radio is tuned to `channel` with that channel's calibrations (not just visiting it).
    pub fn is_calibrated_on(&self, channel: u8) -> bool {
        match &self.chip {
            Chip::Rtw8851b(s) => s.is_calibrated_on(channel),
            Chip::Rtw8822b(r) => r.is_calibrated_on(channel),
            #[cfg(windows)]
            Chip::Esp32(r) => r.channel() == channel,
            Chip::Aic8800d80(r) => r.channel() == channel,
        }
    }

    /// Whether later tunings print what they set and measured (the RTL8851B).
    pub fn set_verbose(&self, verbose: bool) {
        if let Chip::Rtw8851b(s) = &self.chip {
            s.set_verbose(verbose)
        }
    }

    /// Lets the stick's Bluetooth use the antenna beside Wi-Fi, or not (see the RTL8851B's layer), and says whether it
    /// has it. A stick without Bluetooth says no; the AIC8800D80 has nothing to set, its firmware sharing the antenna by
    /// itself.
    pub fn share_antenna(&self, with_bluetooth: bool) -> Result<bool, String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.share_antenna(with_bluetooth),
            Chip::Rtw8822b(_) => Ok(false),
            #[cfg(windows)]
            Chip::Esp32(_) => Ok(false),
            Chip::Aic8800d80(_) => Ok(with_bluetooth),
        }
    }

    /// Sets the BSSID of the role (AWDL's is 00:25:00:ff:94:73). The chip acknowledges unicast frames to our
    /// address either way.
    pub fn set_bssid(&self, bssid: [u8; 6]) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.set_bssid(bssid),
            Chip::Rtw8822b(r) => r.set_bssid(bssid),
            #[cfg(windows)]
            Chip::Esp32(_) => Ok(()),
            Chip::Aic8800d80(_) => Ok(()),
        }
    }

    /// Whether the chip's layer has the station role ([`Stick::role_station`]).
    pub fn has_station_role(&self) -> bool {
        matches!(self.chip, Chip::Rtw8851b(_))
    }

    /// Replaces the monitor role by a station role, not connected (the RTL8851B).
    pub fn role_station(&self) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.role_station(),
            Chip::Rtw8822b(_) => Err(not_on("the RTL8822B", "the station role")),
            #[cfg(windows)]
            Chip::Esp32(_) => Err(not_on(ESP32, "the station role")),
            Chip::Aic8800d80(_) => Err(not_on(AIC8800D80, "the station role")),
        }
    }

    /// The station role associated with `bssid` (the RTL8851B).
    pub fn station_associated(&self, bssid: [u8; 6], beacon_interval: u16, dtim_period: u8) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.station_associated(bssid, beacon_interval, dtim_period),
            Chip::Rtw8822b(_) => Err(not_on("the RTL8822B", "the station role")),
            #[cfg(windows)]
            Chip::Esp32(_) => Err(not_on(ESP32, "the station role")),
            Chip::Aic8800d80(_) => Err(not_on(AIC8800D80, "the station role")),
        }
    }

    /// The station role no longer associated (the RTL8851B).
    pub fn station_left(&self) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.station_left(),
            Chip::Rtw8822b(_) => Err(not_on("the RTL8822B", "the station role")),
            #[cfg(windows)]
            Chip::Esp32(_) => Err(not_on(ESP32, "the station role")),
            Chip::Aic8800d80(_) => Err(not_on(AIC8800D80, "the station role")),
        }
    }

    /// The station role replaced by the monitor role again (the RTL8822B is always a monitor).
    pub fn role_monitor(&self) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.role_monitor(),
            Chip::Rtw8822b(_) => Ok(()),
            #[cfg(windows)]
            Chip::Esp32(_) => Ok(()),
            Chip::Aic8800d80(_) => Ok(()),
        }
    }

    /// Gives `peer` a MAC ID of its own (the RTL8851B).
    pub fn add_peer(&self, peer: [u8; 6]) -> Result<u8, String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.add_peer(peer),
            Chip::Rtw8822b(_) => Err(not_on("the RTL8822B", "a peer's own MAC ID")),
            #[cfg(windows)]
            Chip::Esp32(_) => Err(not_on(ESP32, "a peer's own MAC ID")),
            Chip::Aic8800d80(_) => Err(not_on(AIC8800D80, "a peer's own MAC ID")),
        }
    }

    /// Takes `peer`'s MAC ID back.
    pub fn remove_peer(&self, peer: [u8; 6]) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.remove_peer(peer),
            Chip::Rtw8822b(_) => Ok(()),
            #[cfg(windows)]
            Chip::Esp32(_) => Ok(()),
            Chip::Aic8800d80(_) => Ok(()),
        }
    }

    /// The MAC ID of a peer added with [`Stick::add_peer`].
    pub fn peer_mac_id(&self, peer: [u8; 6]) -> Option<u8> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.peer_mac_id(peer),
            Chip::Rtw8822b(_) => None,
            #[cfg(windows)]
            Chip::Esp32(_) => None,
            Chip::Aic8800d80(_) => None,
        }
    }

    /// A receive block-ack session from `peer` for `tid` (0 to 7) from `ssn` (the RTL8851B; false when no entry is
    /// free).
    pub fn set_rx_block_ack(&self, peer: [u8; 6], tid: u8, ssn: u16) -> Result<bool, String> {
        if tid > 7 {
            return Err(format!("TID {tid}: a block-ack session is for TIDs 0 to 7"));
        }
        match &self.chip {
            Chip::Rtw8851b(s) => s.set_rx_block_ack(peer, tid, ssn),
            Chip::Rtw8822b(_) => Err(not_on("the RTL8822B", "a receive block-ack session")),
            #[cfg(windows)]
            Chip::Esp32(_) => Err(not_on(ESP32, "a receive block-ack session")),
            Chip::Aic8800d80(_) => Err(not_on(AIC8800D80, "a receive block-ack session")),
        }
    }

    /// Ends `peer`'s receive block-ack session for `tid`, if it has one.
    pub fn clear_rx_block_ack(&self, peer: [u8; 6], tid: u8) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.clear_rx_block_ack(peer, tid),
            Chip::Rtw8822b(_) => Ok(()),
            #[cfg(windows)]
            Chip::Esp32(_) => Ok(()),
            Chip::Aic8800d80(_) => Ok(()),
        }
    }

    /// Queues `frame` for sending; gives it back at once when the queue is full.
    pub fn send(&self, frame: Outgoing) -> Result<(), Outgoing> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.send(frame),
            Chip::Rtw8822b(r) => r.send(frame),
            #[cfg(windows)]
            Chip::Esp32(r) => r.send(frame),
            Chip::Aic8800d80(r) => r.send(frame),
        }
    }

    /// The next frame heard, waiting at most `timeout`.
    pub fn recv(&self, timeout: Duration) -> Result<Option<Incoming>, String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.recv(timeout),
            Chip::Rtw8822b(r) => r.recv(timeout),
            #[cfg(windows)]
            Chip::Esp32(r) => r.recv(timeout),
            Chip::Aic8800d80(r) => r.recv(timeout),
        }
    }

    /// The port-0 TSF of the chip, in microseconds.
    pub fn tsf(&self) -> Result<u64, String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.tsf(),
            Chip::Rtw8822b(r) => r.tsf(),
            #[cfg(windows)]
            Chip::Esp32(r) => r.tsf(),
            Chip::Aic8800d80(r) => r.tsf(),
        }
    }

    /// Reads a 32-bit MAC register (for measurements).
    pub fn read32(&self, address: u32) -> Result<u32, String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.read32(address),
            Chip::Rtw8822b(r) => r.read32(address),
            #[cfg(windows)]
            Chip::Esp32(_) => Err(not_on(ESP32, "a MAC register")),
            Chip::Aic8800d80(_) => Err(not_on(AIC8800D80, "a MAC register")),
        }
    }

    /// The PHY's TX counters: CCK and OFDM PPDUs transmitted (the RTL8851B).
    pub fn phy_tx_counts(&self) -> Result<(u32, u32), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.phy_tx_counts(),
            Chip::Rtw8822b(_) => Err(not_on("the RTL8822B", "the PHY's TX counters")),
            #[cfg(windows)]
            Chip::Esp32(_) => Err(not_on(ESP32, "the PHY's TX counters")),
            Chip::Aic8800d80(_) => Err(not_on(AIC8800D80, "the PHY's TX counters")),
        }
    }

    /// Starts keeping aborted detections and TX reports with the chip's times (the RTL8851B).
    pub fn record_events(&self) {
        if let Chip::Rtw8851b(s) = &self.chip {
            s.record_events()
        }
    }

    /// The events kept since `record_events`, and recording stops.
    pub fn take_events(&self) -> Vec<Event> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.take_events(),
            Chip::Rtw8822b(_) => Vec::new(),
            #[cfg(windows)]
            Chip::Esp32(_) => Vec::new(),
            Chip::Aic8800d80(_) => Vec::new(),
        }
    }

    /// The PHY's receive counters (the RTL8851B; the RTL8822B's are [`crate::rtw88::Radio::counters`]).
    pub fn phy_counters(&self) -> Result<crate::phy::Counters, String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.phy_counters(),
            Chip::Rtw8822b(_) => Err(not_on("the RTL8822B", "the RTL8851B's PHY counters")),
            #[cfg(windows)]
            Chip::Esp32(_) => Err(not_on(ESP32, "the RTL8851B's PHY counters")),
            Chip::Aic8800d80(_) => Err(not_on(AIC8800D80, "the RTL8851B's PHY counters")),
        }
    }

    /// Changes the `mask` bits of a 32-bit MAC register to `value` (shifted into the mask), for experiments.
    pub fn write32_mask(&self, address: u32, mask: u32, value: u32) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.write32_mask(address, mask, value),
            Chip::Rtw8822b(r) => r.write32_mask(address, mask, value),
            #[cfg(windows)]
            Chip::Esp32(_) => Err(not_on(ESP32, "a MAC register")),
            Chip::Aic8800d80(_) => Err(not_on(AIC8800D80, "a MAC register")),
        }
    }

    /// The TX reports received since the last call.
    pub fn take_tx_reports(&self) -> Vec<TxReport> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.take_tx_reports(),
            Chip::Rtw8822b(r) => r.take_tx_reports(),
            #[cfg(windows)]
            Chip::Esp32(_) => Vec::new(),
            Chip::Aic8800d80(r) => r.take_tx_reports(),
        }
    }

    /// Stops receiving and sending and powers the chip off now (dropping the stick does it too).
    pub fn power_off(&self) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.power_off(),
            Chip::Rtw8822b(r) => r.power_off(),
            #[cfg(windows)]
            Chip::Esp32(r) => r.power_off(),
            Chip::Aic8800d80(r) => r.power_off(),
        }
    }

    /// The firmware messages (C2H) other than TX reports since the last call.
    pub fn take_c2h(&self) -> Vec<String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.take_c2h(),
            Chip::Rtw8822b(r) => r.take_c2h(),
            #[cfg(windows)]
            Chip::Esp32(_) => Vec::new(),
            Chip::Aic8800d80(r) => r.take_log(),
        }
    }

    /// Whether the stick still answers: the receive path's last error, else a register read over USB.
    pub fn alive(&self) -> Result<(), String> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.alive(),
            Chip::Rtw8822b(r) => r.alive(),
            #[cfg(windows)]
            Chip::Esp32(r) => r.alive(),
            Chip::Aic8800d80(r) => r.alive(),
        }
    }

    /// The station whose frequency the crystal follows (CFO tracking, the RTL8851B), or `None`.
    pub fn set_cfo_peer(&self, peer: Option<[u8; 6]>) {
        if let Chip::Rtw8851b(s) = &self.chip {
            s.set_cfo_peer(peer)
        }
    }

    /// The CFO tracking's crystal setting and last average offset in kHz, once it has run.
    pub fn cfo(&self) -> Option<(u8, Option<f32>)> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.cfo(),
            Chip::Rtw8822b(_) => None,
            #[cfg(windows)]
            Chip::Esp32(_) => None,
            Chip::Aic8800d80(_) => None,
        }
    }

    /// The signal of the link the gain control follows (dBm), or `None` for none (the RTL8851B's gain control).
    pub fn set_link_rssi(&self, rssi: Option<i8>) {
        if let Chip::Rtw8851b(s) = &self.chip {
            s.set_link_rssi(rssi)
        }
    }

    /// The gain control's last setting and noise level (0-4), once it has run.
    pub fn dig(&self) -> Option<(dig::Setting, u8)> {
        match &self.chip {
            Chip::Rtw8851b(s) => s.dig(),
            Chip::Rtw8822b(_) => None,
            #[cfg(windows)]
            Chip::Esp32(_) => None,
            Chip::Aic8800d80(_) => None,
        }
    }

    pub fn stats(&self) -> Stats {
        match &self.chip {
            Chip::Rtw8851b(s) => s.stats(),
            Chip::Rtw8822b(r) => r.stats(),
            #[cfg(windows)]
            Chip::Esp32(r) => r.stats(),
            Chip::Aic8800d80(r) => r.stats(),
        }
    }
}
