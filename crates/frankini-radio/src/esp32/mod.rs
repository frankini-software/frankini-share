// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! An ESP32 board with Fraŋkini's radio firmware (`firmware/esp32`) as a raw 802.11 radio: its USB Serial/JTAG
//! (303a:1001) carries a framed protocol ([`link`]) over the serial interface Windows binds by itself, so the board
//! needs no driver package. The board is recognised by its USB id and then by the firmware's answer
//! ([`handshake`]): a ping echoed and an INFO reply in this driver's protocol version, with the Wi-Fi started. It
//! tunes 20 MHz channels only, hears management and data frames with good FCS, and sends each frame at its own rate
//! (carried with the frame; a frame whose rate the board refuses is not sent, and is counted).

pub mod link;
#[cfg(windows)]
mod port;
#[cfg(windows)]
mod radio;

#[cfg(windows)]
pub use port::open_serial;
#[cfg(windows)]
pub use radio::{handshake, Radio, Spread, Timings};

/// The access a handed serial port needs (`FILE_READ_DATA | FILE_WRITE_DATA`): reads and writes of data, nothing of
/// the port's settings, its security or its other rights. A process that opened the port with [`open_serial`] hands
/// it to one that drives it ([`Radio::start_with`]) with this access only.
pub const HANDED_ACCESS: u32 = 0x0001 | 0x0002;
