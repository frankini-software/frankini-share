// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The contract between a raw 802.11 radio and AWDL: what the RTL8851BU driver (and the fake radio) implement.
//!
//! Frames cross it as 802.11 frames from the MAC header on, without FCS and without any radiotap or RX/TX
//! descriptor: the driver adds and strips its own headers. A received frame comes with what the chip measured
//! (signal, rate, channel, its own timestamp) and when the host got it.

use std::fmt;
use std::time::{Duration, Instant};

pub use owly_awdl::{Channel, MacAddr, TxRate};

/// A frame heard on the air.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RxFrame {
    /// From the 802.11 MAC header on, FCS removed. Only frames whose FCS was good.
    pub bytes: Vec<u8>,
    /// Signal strength in dBm, from the PPDU status.
    pub rssi: Option<i8>,
    /// The channel the radio was on when it heard the frame.
    pub channel: Channel,
    /// The rate the frame was sent at.
    pub rate: Option<RxRate>,
    /// The chip's 32-bit microsecond receive counter latched for the frame, if the RX descriptor carries one: the
    /// RTL8851B's free-running counter, the low half of the RTL8822B's TSF, the ESP32 board's receive clock. It
    /// wraps every 2^32 µs (about 71 minutes) and is for ordering and spacing frames heard by the same radio; it is
    /// not the clock of [`Radio::tsf`].
    pub tsf: Option<u64>,
    /// Whether it came in an A-MPDU, when the radio tells.
    pub aggregated: Option<bool>,
    /// When the host took the frame off the bus.
    pub host_time: Instant,
}

/// The rate of a received frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxRate {
    /// CCK or OFDM, in units of 500 kbit/s.
    Legacy(u8),
    Ht {
        mcs: u8,
    },
    Vht {
        mcs: u8,
        nss: u8,
    },
    He {
        mcs: u8,
        nss: u8,
    },
}

impl fmt::Display for RxRate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            RxRate::Legacy(r) if r % 2 == 0 => write!(f, "{} Mb/s", r / 2),
            RxRate::Legacy(r) => write!(f, "{}.5 Mb/s", r / 2),
            RxRate::Ht { mcs } => write!(f, "HT MCS{mcs}"),
            RxRate::Vht { mcs, nss } => write!(f, "VHT MCS{mcs} x{nss}"),
            RxRate::He { mcs, nss } => write!(f, "HE MCS{mcs} x{nss}"),
        }
    }
}

/// A frame to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxFrame {
    /// From the 802.11 MAC header on, without FCS: the chip appends it. The sequence number in the header is
    /// the one to send (the chip must not overwrite it).
    pub bytes: Vec<u8>,
    /// The rate to send at, fixed: no rate adaptation.
    pub rate: TxRate,
    /// Sent once, without waiting for an ACK and without retries. Otherwise the chip retries unicast until it
    /// is ACKed or its retry limit is reached; broadcast and multicast are never retried.
    pub no_ack: bool,
}

impl From<owly_awdl::frame::Frame> for TxFrame {
    fn from(f: owly_awdl::frame::Frame) -> TxFrame {
        TxFrame { bytes: f.bytes, rate: f.rate, no_ack: f.no_ack }
    }
}

impl TxFrame {
    /// Back into Owly's frame, addressed to `to`.
    pub fn into_owly(self, to: MacAddr) -> owly_awdl::frame::Frame {
        owly_awdl::frame::Frame { bytes: self.bytes, to, rate: self.rate, no_ack: self.no_ack }
    }

    /// The receiver address (address 1), or broadcast if the frame is too short to have one.
    pub fn receiver(&self) -> MacAddr {
        self.bytes.get(4..10).and_then(|a| a.try_into().ok()).map(MacAddr).unwrap_or(MacAddr::BROADCAST)
    }
}

/// Why a frame was not sent.
#[derive(Debug)]
pub enum SendError {
    /// Every transmit buffer is busy: the frame is given back, to be tried again shortly.
    Full(TxFrame),
    /// The radio refused the frame for another reason; it is dropped.
    Failed(RadioError),
}

/// A radio that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioError(pub String);

impl fmt::Display for RadioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RadioError {}

/// A raw 802.11 radio: monitor receive with injection, on one channel at a time.
///
/// The radio must already be up (firmware running, calibrated) when it is handed over. AWDL calls `recv_raw`
/// from one thread and `send_raw`, `set_channel` and `tsf` from another, at the same time: an implementation
/// keeps its receive and transmit paths independent (on USB: bulk IN and bulk OUT endpoints, each with its own
/// transfers in flight) and serialises register access itself.
///
/// What AWDL needs from the hardware beyond these calls:
/// - the receive filter open to every management and data frame on the channel, including unicast to other
///   addresses, with frames that failed their FCS dropped;
/// - the chip ACKing, by itself and within SIFS, unicast frames addressed to [`Radio::address`] (address
///   register of the port set to it, BSSID `00:25:00:ff:94:73`): an iPhone retries an un-ACKed frame and soon
///   gives up on the link;
/// - frames we send are not received back by `recv_raw`.
pub trait Radio: Send + Sync + 'static {
    /// The address the chip ACKs for and that AWDL sends from (AWDL-2): the AWDL address.
    fn address(&self) -> MacAddr;

    /// Tunes to `channel` (20 MHz wide), 6, 44 or 149 for AWDL. Returns once the radio receives and transmits
    /// there. Frames queued for transmission before the call may go out on either channel.
    fn set_channel(&self, channel: Channel) -> Result<(), RadioError>;

    /// Tunes to `channel` for a short visit, to hear only: quicker than [`Radio::set_channel`] where the radio
    /// calibrates a channel it stays on.
    fn visit(&self, channel: Channel) -> Result<(), RadioError> {
        self.set_channel(channel)
    }

    /// Tunes back to `channel`, the last one [`Radio::set_channel`] gave, after visits or a change that failed.
    fn go_back(&self, channel: Channel) -> Result<(), RadioError> {
        self.set_channel(channel)
    }

    /// The channel the radio is on.
    fn channel(&self) -> Channel;

    /// Queues a frame for transmission without waiting for it to be sent: it should be on the air within a few
    /// hundred microseconds. Returns [`SendError::Full`] at once, with the frame, when the transmit buffers
    /// are all busy.
    fn send_raw(&self, frame: TxFrame) -> Result<(), SendError>;

    /// The next frame heard, waiting at most `timeout`: `Ok(None)` when none came.
    fn recv_raw(&self, timeout: Duration) -> Result<Option<RxFrame>, RadioError>;

    /// The radio's own time now, in microseconds: the chip's TSF where it has one (RTL8851B, RTL8822B), the ESP32
    /// board's receive clock carried on from its last frame. For measurements; AWDL keeps its own time and compares
    /// neither this nor [`RxFrame::tsf`] with anything, and the two need not be the same clock.
    fn tsf(&self) -> Result<u64, RadioError>;

    /// The AWDL node's valid peers, each time they change (a peer that leaves or expires is no longer among them):
    /// whatever the radio keeps per peer is for these only, and given back for the others. Nothing by default.
    fn peers(&self, _valid: &[MacAddr]) {}

    /// What the radio did, in lines for the log, said every 30 s while AWDL runs (counts since it started, and the
    /// peers' state: rates, channel sequences). A peer is named by its number in the run (`peer 1`), never by its
    /// address or name. Nothing by default.
    fn summary(&self) -> Vec<String> {
        Vec::new()
    }
}
