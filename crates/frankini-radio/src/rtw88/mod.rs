// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Realtek 802.11ac USB chips of the RTL8822B family (RTL8812BU, RTL8822BU) from user space, through WinUSB:
//! the Wi-Fi part brought up as a raw 802.11 radio, as [`crate::stick::Stick`] drives it.
//!
//! The bring-up is the order of Realtek's rtw88 driver for Linux (drivers/net/wireless/realtek/rtw88: main.c,
//! mac.c, fw.c, phy.c, efuse.c, coex.c, usb.c, tx.c, rx.c, rtw8822b.c, rtw8822b_table.c and their headers;
//! Copyright (c) 2018-2019 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause,
//! third_party/rtw88/LICENSE-BSD-3-Clause.txt):
//!
//! 1. [`usb`]: the interface and its endpoints, read from the USB descriptors; register access.
//! 2. [`power`]: the chip's version and RF paths, the power-on sequence.
//! 3. [`fw`]: the firmware image, downloaded through the reserved pages and the DDMA; [`efuse`]: the address,
//!    the board type and the TX power indexes.
//! 4. [`mac`]: the queues, the MAC settings, the H2C queue, the receive filter, the antenna for Wi-Fi alone.
//! 5. [`phy`]: the BB, AGC and RF tables ([`table`]), the TX/RX paths, a channel at 20 MHz, TX power, the
//!    firmware's IQ calibration.
//! 6. [`desc`]: the RX descriptor with its PHY status and the firmware's reports; the TX descriptor.
//! 7. [`radio`]: all of it in order, and the running radio with its receive and send threads.

pub mod calibration;
pub mod desc;
pub mod efuse;
pub mod fw;
pub mod mac;
pub mod phy;
pub mod power;
pub mod radio;
pub mod reg;
#[rustfmt::skip]
mod table;
pub mod usb;

pub use radio::{bring_up, Prepared, Radio};
pub use usb::Chip;
