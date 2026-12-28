// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The AIC8800D80 (Tenda U11 and other AX900 sticks) from user space, through WinUSB: its Wi-Fi part as a raw 802.11
//! radio, as [`crate::stick::Stick`] drives it.
//!
//! The chip has no firmware of its own beyond a loader. Plugged in it is a disk with the maker's Windows setup;
//! ejected, it comes back as the loader (a69c:8d80), which takes messages to read and write its memory. With the
//! firmware in memory and started, it leaves the bus and comes back as the radio (8d81, or the brand's own id), whose
//! firmware does most of the MAC and takes messages for its tasks ([`State`]).
//!
//! - [`wire`]: what travels on the bulk endpoints: messages, frames to send, what the chip says and hears;
//! - `link`: the endpoints read by threads of their own, a message sent and its answer waited for;
//! - [`table`]: the patch table that comes with the firmware;
//! - [`loader`]: the firmware given to the loader and started, and the radio sent back to it;
//! - `radio`: the started firmware set up as a monitor that hears and sends ([`Radio`]).
//!
//! What was seen on a stick (Tenda U11, chip revision 7): the firmware started, channels 6, 44 and 149 heard (5 GHz at
//! 80 MHz), AWDL's frames among them; on channel 44 at 20 MHz the frames sent to the chip's address acknowledged by the
//! chip itself, up to VHT MCS 9, and the frames it sent heard by another stick at the rate given, its TX reports
//! ([`Radio::take_tx_reports`]) agreeing. Not seen: sending at 40 and 80 MHz.
//!
//! The firmware that starts runs the Bluetooth part too, a USB controller as the specification has it, on interface 0:
//! [`crate::ble::BleRadio`] drives it with nothing of its own to send first.

mod link;
pub mod loader;
mod radio;
pub mod table;
pub mod wire;

pub use radio::{Info, Radio, Reception};

use nusb::descriptors::TransferType;
use nusb::transfer::Direction;
use nusb::{Device, DeviceInfo, MaybeFuture};

/// What a plugged-in stick is at the moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// A disk with the maker's setup: ejected, it becomes the loader.
    Disk,
    /// The loader, waiting for the firmware ([`loader::start`]).
    Loader,
    /// The radio, its firmware running.
    Radio,
}

impl State {
    /// The state of a stick with this USB id, if it is one of this chip. The radio takes its ids from the stick: the
    /// chip maker's own, or the brand's (2604:001f is Tenda's U11).
    pub fn of(vendor: u16, product: u16) -> Option<State> {
        match (vendor, product) {
            (0xa69c, 0x5721 | 0x5723) => Some(State::Disk),
            (0xa69c, 0x8d80) => Some(State::Loader),
            (0xa69c | 0x368b, 0x8d81) | (0x2604, 0x001f) => Some(State::Radio),
            _ => None,
        }
    }
}

/// The sticks of this chip plugged in, each with its state.
pub fn plugged() -> Result<Vec<(DeviceInfo, State)>, String> {
    let devices = nusb::list_devices().wait().map_err(|e| format!("cannot list USB devices: {e}"))?;
    Ok(devices.filter_map(|d| State::of(d.vendor_id(), d.product_id()).map(|state| (d, state))).collect())
}

/// The loader with this device instance id, plugged in.
#[cfg(windows)]
pub fn loader_by_instance(instance: &str) -> Result<DeviceInfo, String> {
    plugged()?
        .into_iter()
        .find(|(info, state)| {
            *state == State::Loader && info.instance_id().to_string_lossy().eq_ignore_ascii_case(instance)
        })
        .map(|(info, _)| info)
        .ok_or_else(|| "the loader is not plugged in".into())
}

/// The one stick plugged in as `state`.
fn only(state: State) -> Result<DeviceInfo, String> {
    let mut found = plugged()?.into_iter().filter(|(_, s)| *s == state).map(|(info, _)| info);
    let what = match state {
        State::Disk => "the disk",
        State::Loader => "the loader",
        State::Radio => "the radio",
    };
    let info = found.next().ok_or_else(|| format!("no AIC8800D80 stick is there as {what}"))?;
    if found.next().is_some() {
        return Err(format!("more than one AIC8800D80 stick is there as {what}: leave one"));
    }
    Ok(info)
}

/// The Wi-Fi interface of a stick: its number and its bulk endpoints, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub number: u8,
    pub into: Vec<u8>,
    pub out: Vec<u8>,
}

impl Interface {
    pub fn of(device: &Device) -> Result<Interface, String> {
        let configuration =
            device.active_configuration().map_err(|e| format!("cannot read the USB configuration: {e}"))?;
        for interface in configuration.interfaces() {
            let Some(setting) = interface.alt_settings().find(|s| s.alternate_setting() == 0) else { continue };
            if (setting.class(), setting.subclass(), setting.protocol()) != (0xff, 0xff, 0xff) {
                continue;
            }
            let bulk = |direction| {
                let of = setting
                    .endpoints()
                    .filter(move |e| e.transfer_type() == TransferType::Bulk && e.direction() == direction);
                of.map(|e| e.address()).collect::<Vec<u8>>()
            };
            let (into, out) = (bulk(Direction::In), bulk(Direction::Out));
            if !into.is_empty() && !out.is_empty() {
                return Ok(Interface { number: interface.interface_number(), into, out });
            }
        }
        Err("the stick has no Wi-Fi interface".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stick_s_id_says_its_state() {
        assert_eq!(State::of(0xa69c, 0x5723), Some(State::Disk));
        assert_eq!(State::of(0xa69c, 0x8d80), Some(State::Loader));
        assert_eq!(State::of(0x2604, 0x001f), Some(State::Radio));
        assert_eq!(State::of(0x368b, 0x8d81), Some(State::Radio));
        assert_eq!(State::of(0x368b, 0x8d80), None);
    }

    #[test]
    fn the_sticks_listed_are_radios() {
        for model in crate::known() {
            let radio = (model.family == crate::Family::Aic8800d80).then_some(State::Radio);
            assert_eq!(State::of(model.vendor, model.product), radio, "{}", model.name);
        }
    }
}
