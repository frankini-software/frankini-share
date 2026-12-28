// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! USB sticks from user space, through WinUSB ([`STICKS`]: RTL8851BU, RTL8812BU and AIC8800D80 models), and an ESP32
//! board with Fraŋkini's radio firmware over its serial link ([`esp32`]): the Wi-Fi part brought up as a raw 802.11
//! radio ([`stick::Stick`]: monitor receive and injection on a 2.4 or 5 GHz channel, over the chip family's layer,
//! [`rtw88`] for the RTL8822B, [`esp32`] for the board, [`aic8800`] for an AIC8800D80 stick), and the Bluetooth part of
//! an RTL8851BU or AIC8800D80 stick as a Low Energy radio ([`ble::BleRadio`]: advertising, scanning, connections, a GATT
//! server and client; [`hci`] and [`att`] hold the bytes). The two share one antenna: [`stick::Stick::share_antenna`].
//! On top of the Bluetooth: [`qsble`], Quick Share's BLE medium for the core (advertising slots, sightings, Weave
//! links), and [`weave`], Weave's packets and socket messages.
//!
//! A stick is opened by its device instance ([`stick_by_instance`], [`stick::Stick::open_device`]); the firmware
//! comes from a folder the caller gives, and each file is checked against its SHA-256 before the chip gets it
//! ([`firmware`]). [`cdmode`] switches a stick out of its driver-CD mode; an AIC8800D80 is then a loader, which
//! [`aic8800::loader`] gives its firmware, and only after that the stick in the lists.
//!
//! The Wi-Fi interface (2 on an RTL8851BU or AIC8800D80 stick, the device itself on an RTL8812BU one) and the Bluetooth
//! one (0, with 1) must be on WinUSB first: the product's driver package, or any WinUSB binding on a test machine. The
//! ESP32 board's serial interface is on Windows' own serial driver.

pub mod aic8800;
pub mod att;
pub mod ble;
pub mod bt;
pub mod btfw;
pub mod cdmode;
pub mod cfo;
pub mod dig;
pub mod esp32;
pub mod firmware;
pub mod fwdl;
pub mod fwelem;
pub mod hci;
pub mod mac;
pub mod monitor;
pub mod pcap;
pub mod phy;
pub mod qsble;
pub mod rfk;
pub mod rfk_table;
pub mod rtw88;
pub mod rx;
pub mod stick;
pub mod tx;
pub mod txpwr;
pub mod vif;
pub mod weave;
pub mod wifi;
pub mod wlan;

use nusb::{Device, DeviceInfo, MaybeFuture};

/// The Wi-Fi chip families the driver has a layer for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// RTL8851BU: Wi-Fi 6 with Bluetooth on the same stick (rtw89's 8851B).
    Rtl8851b,
    /// RTL8812BU / RTL8822BU: 802.11ac (rtw88's 8822B).
    Rtl8822b,
    /// An ESP32 board with Fraŋkini's radio firmware, over its USB serial link ([`esp32`]).
    Esp32,
    /// AIC8800D80: Wi-Fi 6 with Bluetooth on the same stick ([`aic8800`]).
    Aic8800d80,
}

impl Family {
    /// The widest channel the family's layer tunes to.
    pub fn max_bandwidth(self) -> phy::Bandwidth {
        match self {
            Family::Rtl8851b | Family::Rtl8822b | Family::Aic8800d80 => phy::Bandwidth::Mhz80,
            Family::Esp32 => phy::Bandwidth::Mhz20,
        }
    }

    /// Whether the chip's firmware goes on running from one opening of the stick to the next. A firmware that has
    /// stopped then stays so, answering nothing, until the stick is reset on its port; the others are powered off and on
    /// each time they are opened.
    pub fn keeps_running(self) -> bool {
        matches!(self, Family::Aic8800d80)
    }

    /// A Realtek stick, driven over WinUSB (the ESP32 board is driven over its serial port).
    pub fn is_realtek(self) -> bool {
        matches!(self, Family::Rtl8851b | Family::Rtl8822b)
    }
}

/// A stick model: its USB id in Wi-Fi mode, its name, its chip and what else it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Model {
    pub vendor: u16,
    pub product: u16,
    pub name: &'static str,
    pub family: Family,
    /// The stick has a Bluetooth part the driver drives (an LE radio beside Wi-Fi).
    pub bluetooth: bool,
    /// The stick was tried with the driver ([`STICKS`]); one of [`SAME_CHIP`] has the chip of a tried one but was
    /// not tried itself, and may not work fully yet.
    pub tried: bool,
    /// The device revisions (bcdDevice) of the units tried; empty while none is recorded. A stick with another
    /// revision is a variant of the model.
    pub revisions: &'static [u16],
}

impl Model {
    const fn tried(vendor: u16, product: u16, name: &'static str, family: Family, bluetooth: bool) -> Model {
        Model { vendor, product, name, family, bluetooth, tried: true, revisions: &[] }
    }

    /// A stick of [`SAME_CHIP`]: its Bluetooth is driven only on an RTL8851BU.
    const fn same_chip(vendor: u16, product: u16, name: &'static str, family: Family) -> Model {
        let bluetooth = matches!(family, Family::Rtl8851b);
        Model { vendor, product, name, family, bluetooth, tried: false, revisions: &[] }
    }

    /// The USB interfaces the driver expects, by number with their class: the Bluetooth part (wireless controller,
    /// 0xe0, interfaces 0 and 1) and Wi-Fi part (vendor-specific, 0xff, interface 2) of an RTL8851BU stick, and of an
    /// AIC8800D80 one whose firmware runs; an RTL8812BU/RTL8822BU stick's Wi-Fi part alone, as the whole device. `None`
    /// for the ESP32 board, whose interfaces depend on its chip.
    pub fn interfaces(&self) -> Option<&'static [(u8, u8)]> {
        match self.family {
            Family::Rtl8851b | Family::Aic8800d80 => Some(&[(0, 0xe0), (1, 0xe0), (2, 0xff)]),
            Family::Rtl8822b => Some(&[(0, 0xff)]),
            Family::Esp32 => None,
        }
    }
}

/// The sticks tried with the driver: TP-Link Archer TX10UB Nano and Mercusys MA60XNB (RTL8851BU), TP-Link Archer
/// T3U (v1, RTL8812BU, Wi-Fi only), Tenda U11 (AIC8800D80, by its id once its firmware runs), and an ESP32 board's USB
/// Serial/JTAG (Espressif's id for every such board: which one carries Fraŋkini's firmware only its answer tells,
/// [`esp32::handshake`]).
pub const STICKS: &[Model] = &[
    Model::tried(0x3625, 0x010b, "TP-Link Archer TX10UB Nano", Family::Rtl8851b, true),
    Model::tried(0x2c4e, 0x0128, "Mercusys MA60XNB", Family::Rtl8851b, true),
    Model::tried(0x2357, 0x012d, "TP-Link Archer T3U", Family::Rtl8822b, false),
    Model::tried(0x2604, 0x001f, "Tenda U11", Family::Aic8800d80, true),
    Model::tried(0x303a, 0x1001, "ESP32 radio", Family::Esp32, false),
];

/// Sticks with the chip of a tried one, not tried themselves: the USB ids Linux's drivers list for the chip, less
/// the ones in [`STICKS`]. Source: Linux's `drivers/net/wireless/realtek/rtw89/rtw8851bu.c` (`rtw_8851bu_id_table`)
/// for the RTL8851BU, and `drivers/net/wireless/realtek/rtw88/rtw8822bu.c` (`rtw_8822bu_id_table`, which serves the
/// RTL8812BU and the RTL8822BU) for the RTL8822B family, as torvalds/linux master has them; the names are those
/// files' comments, the chip's name where they have none. Not in Linux's table: the COMFAST CF-943AX, an RTL8851BU stick
/// by TechInfoDepot's entry (USB id 3574:6121).
pub const SAME_CHIP: &[Model] = &[
    Model::same_chip(0x0bda, 0xb831, "Realtek RTL8851BU", Family::Rtl8851b),
    Model::same_chip(0x0bda, 0xb851, "Realtek RTL8851BU", Family::Rtl8851b),
    Model::same_chip(0x2001, 0x332a, "D-Link AX9U rev. A1", Family::Rtl8851b),
    Model::same_chip(0x7392, 0xe611, "Edimax EW-7611UXB", Family::Rtl8851b),
    Model::same_chip(0x3574, 0x6121, "COMFAST CF-943AX", Family::Rtl8851b),
    Model::same_chip(0x0bda, 0xb812, "Realtek RTL8812BU/RTL8822BU", Family::Rtl8822b),
    Model::same_chip(0x0bda, 0xb82c, "Realtek RTL8812BU/RTL8822BU", Family::Rtl8822b),
    Model::same_chip(0x0bda, 0x2102, "CCNC", Family::Rtl8822b),
    Model::same_chip(0x7392, 0xb822, "Edimax EW-7822ULC", Family::Rtl8822b),
    Model::same_chip(0x7392, 0xc822, "Edimax EW-7822UTC", Family::Rtl8822b),
    Model::same_chip(0x7392, 0xd822, "Edimax", Family::Rtl8822b),
    Model::same_chip(0x7392, 0xe822, "Edimax", Family::Rtl8822b),
    Model::same_chip(0x7392, 0xf822, "Edimax EW-7822UAD", Family::Rtl8822b),
    Model::same_chip(0x0bda, 0xb81a, "Realtek RTL8812BU/RTL8822BU", Family::Rtl8822b),
    Model::same_chip(0x0b05, 0x1841, "ASUS AC1300 USB-AC55 B1", Family::Rtl8822b),
    Model::same_chip(0x0b05, 0x184c, "ASUS U2", Family::Rtl8822b),
    Model::same_chip(0x0b05, 0x19aa, "ASUS USB-AC58 rev A1", Family::Rtl8822b),
    Model::same_chip(0x0b05, 0x1870, "ASUS", Family::Rtl8822b),
    Model::same_chip(0x0b05, 0x1874, "ASUS", Family::Rtl8822b),
    Model::same_chip(0x2001, 0x331e, "D-Link DWA-181", Family::Rtl8822b),
    Model::same_chip(0x2001, 0x331c, "D-Link DWA-182 D1", Family::Rtl8822b),
    Model::same_chip(0x2001, 0x331f, "D-Link DWA-183 D Ver", Family::Rtl8822b),
    Model::same_chip(0x13b1, 0x0043, "Linksys WUSB6400M", Family::Rtl8822b),
    Model::same_chip(0x13b1, 0x0045, "Linksys WUSB3600 v2", Family::Rtl8822b),
    Model::same_chip(0x2357, 0x0138, "TP-Link Archer T3U Plus v1", Family::Rtl8822b),
    Model::same_chip(0x2357, 0x0115, "TP-Link Archer T4U V3", Family::Rtl8822b),
    Model::same_chip(0x2357, 0x012e, "TP-Link", Family::Rtl8822b),
    Model::same_chip(0x2357, 0x0116, "TP-Link", Family::Rtl8822b),
    Model::same_chip(0x2357, 0x0117, "TP-Link", Family::Rtl8822b),
    Model::same_chip(0x0846, 0x9055, "Netgear A6150", Family::Rtl8822b),
    Model::same_chip(0x0e66, 0x0025, "Hawking HW12ACU", Family::Rtl8822b),
    Model::same_chip(0x04ca, 0x8602, "LiteOn", Family::Rtl8822b),
    Model::same_chip(0x20f4, 0x808a, "TRENDnet TEW-808UBM", Family::Rtl8822b),
    Model::same_chip(0x20f4, 0x805a, "TRENDnet TEW-805UBH", Family::Rtl8822b),
    Model::same_chip(0x056e, 0x4011, "ELECOM WDB-867DU3S", Family::Rtl8822b),
    Model::same_chip(0x2c4e, 0x0107, "Mercusys MA30H", Family::Rtl8822b),
    Model::same_chip(0x2c4e, 0x010a, "Mercusys MA30N", Family::Rtl8822b),
    Model::same_chip(0x2001, 0x3322, "D-Link DWA-T185 rev. A1", Family::Rtl8822b),
    Model::same_chip(0x0411, 0x03d1, "BUFFALO WI-U2-866DM", Family::Rtl8822b),
    Model::same_chip(0x0411, 0x03d0, "BUFFALO WI-U3-866DHP", Family::Rtl8822b),
];

/// Every stick model the driver opens: the tried ones, then the same-chip ones.
pub fn known() -> impl Iterator<Item = &'static Model> {
    STICKS.iter().chain(SAME_CHIP)
}

/// The model with this USB id in Wi-Fi mode, tried or of the same chip.
pub fn model_by_id(vendor: u16, product: u16) -> Option<&'static Model> {
    known().find(|m| m.vendor == vendor && m.product == product)
}

/// The model of a USB device, if it is a known stick in Wi-Fi mode (tried or of the same chip).
pub fn model_of(info: &DeviceInfo) -> Option<&'static Model> {
    model_by_id(info.vendor_id(), info.product_id())
}

/// Every stick plugged in as its Wi-Fi device, with its model. To tell two apart on Windows: `instance_id()`, the
/// device's instance id (a composite stick's Wi-Fi part is that device's `MI_02` child).
pub fn sticks() -> Result<Vec<(DeviceInfo, &'static Model)>, String> {
    let devices = nusb::list_devices().wait().map_err(|e| format!("cannot list USB devices: {e}"))?;
    Ok(devices.filter_map(|info| model_of(&info).map(|model| (info, model))).collect())
}

/// The first stick plugged in as its Wi-Fi device that `wanted` accepts.
fn find_where(wanted: impl Fn(&Model) -> bool) -> Result<(DeviceInfo, &'static Model), String> {
    sticks()?
        .into_iter()
        .find(|(_, model)| wanted(model))
        .ok_or_else(|| "no stick found (a stick still in its driver-CD mode shows as 0bda:1a2b)".into())
}

/// The first stick plugged in as its Wi-Fi device.
pub fn find() -> Result<(DeviceInfo, &'static Model), String> {
    find_where(|_| true)
}

/// The first stick of the chip `family` plugged in as its Wi-Fi device.
pub fn find_family(family: Family) -> Result<(DeviceInfo, &'static Model), String> {
    find_where(|model| model.family == family)
}

/// Opens the first Realtek stick `wanted` accepts; one still in its driver-CD mode is switched over first (its disc
/// ejected, up to 15 s for the Wi-Fi device to appear).
fn open_where(wanted: impl Fn(&Model) -> bool) -> Result<(Device, &'static Model), String> {
    let wanted = |model: &Model| model.family.is_realtek() && wanted(model);
    let (info, model) = match find_where(wanted) {
        Ok(found) => found,
        Err(e) => match cdmode::leave_cd_mode(std::time::Duration::from_secs(15)) {
            Ok(cdmode::Outcome::Switched { drives, waited, .. }) => {
                println!(
                    "the stick was in its driver-CD mode: drives {drives:?} ejected, Wi-Fi device after {} ms",
                    waited.as_millis()
                );
                find_where(wanted)?
            }
            Ok(cdmode::Outcome::NotInCdMode) => return Err(e),
            Err(why) => return Err(format!("{e}; {why}")),
        },
    };
    println!("{} {:04x}:{:04x}", model.name, info.vendor_id(), info.product_id());
    let device = info.open().wait().map_err(|e| format!("cannot open the stick: {e}"))?;
    Ok((device, model))
}

/// Opens the first Realtek stick, with its model.
pub fn open_model() -> Result<(Device, &'static Model), String> {
    open_where(|_| true)
}

/// Opens the first stick (the test bench's way).
pub fn open() -> Result<Device, String> {
    open_model().map(|(device, _)| device)
}

/// Opens the first stick that has Bluetooth.
pub fn open_with_bluetooth() -> Result<Device, String> {
    open_where(|m| m.bluetooth).map(|(device, _)| device)
}

/// The Wi-Fi MAC address of the stick with this device instance id, read from its efuse (the ESP32 board's from
/// its firmware; an AIC8800D80's from its firmware too, which says it as the radio is set up).
#[cfg(windows)]
pub fn read_mac_by_instance(instance: &str) -> Result<[u8; 6], String> {
    let (info, model) = stick_by_instance(instance)?;
    let open = || info.open().wait().map_err(|e| format!("cannot open the stick: {e}"));
    match model.family {
        Family::Rtl8851b => wifi::read_mac(&open()?),
        Family::Rtl8822b => rtw88::radio::read_mac(&open()?),
        Family::Esp32 => esp32::handshake(instance).map(|info| info.mac),
        Family::Aic8800d80 => aic8800::Radio::open(&info, phy::Chan::new(1)?).map(|radio| radio.address()),
    }
}

/// The stick whose device has the Windows instance id `instance` (as the radio service remembers a taken stick):
/// with several plugged in, the one asked for and no other.
pub fn stick_by_instance(instance: &str) -> Result<(DeviceInfo, &'static Model), String> {
    sticks()?
        .into_iter()
        .find(|(info, _)| info.instance_id().to_string_lossy().eq_ignore_ascii_case(instance))
        .ok_or_else(|| "that stick is not plugged in".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_usb_id_names_one_model() {
        let mut ids: Vec<(u16, u16)> = known().map(|m| (m.vendor, m.product)).collect();
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count, "an id listed twice");
        assert!(!ids.iter().any(|&(v, p)| cdmode::is_cd_mode(v, p)), "a stick in its driver-CD mode is no model");
    }

    #[test]
    fn the_same_chip_sticks_are_untried_realtek_sticks() {
        assert!(STICKS.iter().all(|m| m.tried));
        assert!(SAME_CHIP.iter().all(|m| !m.tried && m.family.is_realtek()));
        // Bluetooth is driven on the RTL8851BU only.
        assert!(SAME_CHIP.iter().all(|m| m.bluetooth == (m.family == Family::Rtl8851b)));
        assert_eq!(SAME_CHIP.iter().filter(|m| m.family == Family::Rtl8851b).count(), 5);
        assert_eq!(SAME_CHIP.iter().filter(|m| m.family == Family::Rtl8822b).count(), 35);
        assert_eq!(model_by_id(0x2001, 0x332a).map(|m| m.name), Some("D-Link AX9U rev. A1"));
        assert_eq!(model_by_id(0x2357, 0x012d).map(|m| m.tried), Some(true));
        assert_eq!(model_by_id(0x046d, 0xc52b), None);
    }

    #[test]
    fn the_expected_interfaces_follow_the_chip() {
        let tx10ub = model_by_id(0x3625, 0x010b).unwrap();
        assert_eq!(tx10ub.interfaces(), Some(&[(0, 0xe0), (1, 0xe0), (2, 0xff)][..]));
        assert_eq!(model_by_id(0x2604, 0x001f).unwrap().interfaces(), tx10ub.interfaces());
        assert_eq!(model_by_id(0x2357, 0x012d).unwrap().interfaces(), Some(&[(0, 0xff)][..]));
        assert_eq!(model_by_id(0x303a, 0x1001).unwrap().interfaces(), None);
    }
}
