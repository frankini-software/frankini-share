// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The supported sticks Windows sees, read from the Configuration Manager: present USB devices, the stick's
//! composite parent, its Wi-Fi interface (`MI_02`) and its Bluetooth function (`MI_00`), and how each is bound.
//! Read-only: nothing here talks to the stick. The one address read here, a Bluetooth part's, is what Windows'
//! Bluetooth stack already has for a radio it runs.
//!
//! Instance ids look like `USB\VID_3625&PID_010B\00E04C000001` (the stick) and
//! `USB\VID_3625&PID_010B&MI_02\7&2B1C3A&0&0002` (its Wi-Fi interface). Parsing them and deciding the binding are
//! plain functions, tested without a stick.

use windows::core::PCWSTR;
use windows::Win32::Devices::Bluetooth::{BluetoothGetRadioInfo, BLUETOOTH_RADIO_INFO, GUID_BTHPORT_DEVICE_INTERFACE};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_PropertyW, CM_Get_Device_IDW, CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW,
    CM_Get_Device_Interface_ListW, CM_Get_Device_Interface_List_SizeW, CM_Get_Parent, CM_Locate_DevNodeW,
    CM_GETIDLIST_FILTER_ENUMERATOR, CM_GETIDLIST_FILTER_PRESENT, CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
    CM_LOCATE_DEVNODE_NORMAL, CR_SUCCESS,
};
use windows::Win32::Devices::Properties::{
    DEVPKEY_Device_DriverInfPath, DEVPKEY_Device_DriverProvider, DEVPKEY_Device_Service, DEVPROPTYPE,
};
use windows::Win32::Foundation::{CloseHandle, DEVPROPKEY, ERROR_SUCCESS, GENERIC_READ};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

use crate::hardware::{Binding, HwError};
use crate::protocol::{ErrorCode, Model};

/// Our driver package's provider, as the INF names it.
pub const PROVIDER: &str = "Frankini";

/// The parts of a USB instance id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbId {
    pub vendor: u16,
    pub product: u16,
    /// The interface number of a function of a composite device.
    pub interface: Option<u8>,
}

/// Reads `USB\VID_xxxx&PID_xxxx[&MI_xx]\...`.
pub fn parse_usb_id(instance: &str) -> Option<UsbId> {
    let upper = instance.to_ascii_uppercase();
    let mut parts = upper.split('\\');
    if parts.next()? != "USB" {
        return None;
    }
    let ids = parts.next()?;
    parts.next()?;
    let mut vendor = None;
    let mut product = None;
    let mut interface = None;
    for field in ids.split('&') {
        if let Some(v) = field.strip_prefix("VID_") {
            vendor = Some(u16::from_str_radix(v, 16).ok()?);
        } else if let Some(p) = field.strip_prefix("PID_") {
            product = Some(u16::from_str_radix(p, 16).ok()?);
        } else if let Some(m) = field.strip_prefix("MI_") {
            interface = Some(u8::from_str_radix(m, 16).ok()?);
        }
    }
    Some(UsbId { vendor: vendor?, product: product?, interface })
}

/// The model of a USB id: a tried stick's own, else the same-chip model of its chip (frankini-radio's `SAME_CHIP`).
pub fn model_of(id: UsbId) -> Option<Model> {
    Model::ALL.into_iter().find(|m| m.usb_id() == Some((id.vendor, id.product))).or_else(|| {
        let same_chip = frankini_radio::SAME_CHIP.iter().find(|m| (m.vendor, m.product) == (id.vendor, id.product))?;
        match same_chip.family {
            frankini_radio::Family::Rtl8851b => Some(Model::Rtl8851bu),
            frankini_radio::Family::Rtl8822b => Some(Model::Rtl8822bu),
            frankini_radio::Family::Esp32 | frankini_radio::Family::Aic8800d80 => None,
        }
    })
}

/// The model of a device instance id, plugged in or not.
pub fn model_of_instance(instance: &str) -> Option<Model> {
    parse_usb_id(instance).and_then(model_of)
}

/// Whether the stick `instance` has a chip whose firmware goes on running between two openings.
pub fn keeps_running(instance: &str) -> bool {
    parse_usb_id(instance)
        .and_then(|id| frankini_radio::model_by_id(id.vendor, id.product))
        .is_some_and(|model| model.family.keeps_running())
}

/// Whether the USB device `instance` is plugged in now.
pub fn is_present(instance: &str) -> bool {
    present_usb_devices().is_ok_and(|all| all.iter().any(|there| there.eq_ignore_ascii_case(instance)))
}

/// A stick still in its driver-CD mode.
pub fn is_cd_mode(id: UsbId) -> bool {
    id.interface.is_none() && frankini_radio::cdmode::is_cd_mode(id.vendor, id.product)
}

/// An AIC8800D80 waiting for its firmware.
pub fn is_loader(id: UsbId) -> bool {
    use frankini_radio::aic8800::State;
    id.interface.is_none() && State::of(id.vendor, id.product) == Some(State::Loader)
}

/// How a board that needs no driver package is bound: usable by the service (`Ours`) once Windows has a driver on
/// its serial interface, which is Windows' own (`usbser`); none before.
pub fn classify_serial(inf: Option<&str>) -> Binding {
    if inf.is_some_and(|i| !i.is_empty()) {
        Binding::Ours
    } else {
        Binding::None
    }
}

/// How an interface is bound: no driver; ours (our provider, or the very INF we staged); another.
pub fn classify(inf: Option<&str>, provider: Option<&str>, staged: Option<&str>) -> Binding {
    let Some(inf) = inf.filter(|i| !i.is_empty()) else { return Binding::None };
    let ours_by_inf = staged.is_some_and(|s| s.eq_ignore_ascii_case(inf));
    let ours_by_provider = provider.is_some_and(|p| p == PROVIDER);
    if ours_by_inf || ours_by_provider {
        Binding::Ours
    } else {
        Binding::Other
    }
}

/// A stick as Windows sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub instance: String,
    pub model: Model,
    /// The Wi-Fi interface's instance id, when Windows has enumerated it.
    pub wifi: Option<String>,
    pub binding: Binding,
    /// The Bluetooth function's instance id (`MI_00`, interfaces 0 and 1), when Windows has enumerated it.
    pub bluetooth: Option<String>,
    pub bluetooth_binding: Binding,
}

/// The stick's Wi-Fi interface and its Bluetooth function, as the composite device numbers them.
pub const WIFI_INTERFACE: u8 = 2;
pub const BLUETOOTH_INTERFACE: u8 = 0;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn cm_error(what: &str, code: u32) -> HwError {
    HwError::new(ErrorCode::Failed, format!("{what}: Configuration Manager error {code}"))
}

/// Every present USB device's instance id.
pub fn present_usb_devices() -> Result<Vec<String>, HwError> {
    let filter = wide("USB");
    let flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;
    // The list can grow between the size and the read: a few tries.
    for _ in 0..4 {
        let mut size = 0u32;
        // SAFETY: `filter` is NUL-terminated; `size` receives the length in UTF-16 units.
        let status = unsafe { CM_Get_Device_ID_List_SizeW(&mut size, PCWSTR(filter.as_ptr()), flags) };
        if status != CR_SUCCESS {
            return Err(cm_error("listing USB devices", status.0));
        }
        let mut buffer = vec![0u16; size as usize + 1];
        // SAFETY: the buffer is as long as the size asked for, plus one.
        let status = unsafe { CM_Get_Device_ID_ListW(PCWSTR(filter.as_ptr()), &mut buffer, flags) };
        if status == CR_SUCCESS {
            return Ok(split_multi_sz(&buffer));
        }
    }
    Err(HwError::new(ErrorCode::Failed, "the USB device list kept changing"))
}

/// A list of NUL-terminated strings ending with an empty one.
pub fn split_multi_sz(buffer: &[u16]) -> Vec<String> {
    buffer.split(|&c| c == 0).take_while(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

fn devnode(instance: &str) -> Result<u32, HwError> {
    let id = wide(instance);
    let mut node = 0u32;
    // SAFETY: `id` is NUL-terminated; `node` receives the devnode handle.
    let status = unsafe { CM_Locate_DevNodeW(&mut node, PCWSTR(id.as_ptr()), CM_LOCATE_DEVNODE_NORMAL) };
    if status != CR_SUCCESS {
        return Err(cm_error("finding the device", status.0));
    }
    Ok(node)
}

fn parent_id(node: u32) -> Option<String> {
    let mut parent = 0u32;
    // SAFETY: `node` is a devnode from CM_Locate_DevNodeW.
    if unsafe { CM_Get_Parent(&mut parent, node, 0) } != CR_SUCCESS {
        return None;
    }
    let mut buffer = vec![0u16; 201];
    // SAFETY: the buffer holds a maximum-length device id and its NUL.
    if unsafe { CM_Get_Device_IDW(parent, &mut buffer, 0) } != CR_SUCCESS {
        return None;
    }
    split_multi_sz(&buffer).into_iter().next()
}

/// A string property of a devnode; `None` when it has none.
fn string_property(node: u32, key: &DEVPROPKEY) -> Option<String> {
    let mut kind = DEVPROPTYPE::default();
    let mut size = 0u32;
    // SAFETY: a size query with no buffer.
    let _ = unsafe { CM_Get_DevNode_PropertyW(node, key, &mut kind, None, &mut size, 0) };
    if size == 0 || size > 4096 {
        return None;
    }
    let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
    // SAFETY: the buffer holds `size` bytes.
    let status =
        unsafe { CM_Get_DevNode_PropertyW(node, key, &mut kind, Some(buffer.as_mut_ptr() as *mut u8), &mut size, 0) };
    (status == CR_SUCCESS).then(|| split_multi_sz(&buffer).into_iter().next()).flatten()
}

/// The address Windows' Bluetooth stack has for the radio of the Bluetooth part `instance` (`MI_00` on Windows'
/// Bluetooth driver), from the radio's own interface; none when Windows runs no radio there (Windows runs one
/// Bluetooth radio at a time: a stick's may be left stopped beside the computer's own).
pub fn windows_bluetooth_address(instance: &str) -> Option<u64> {
    let id = wide(instance);
    let flags = CM_GET_DEVICE_INTERFACE_LIST_PRESENT;
    let mut size = 0u32;
    // SAFETY: `id` is NUL-terminated; `size` receives the length in UTF-16 units.
    let status = unsafe {
        CM_Get_Device_Interface_List_SizeW(&mut size, &GUID_BTHPORT_DEVICE_INTERFACE, PCWSTR(id.as_ptr()), flags)
    };
    if status != CR_SUCCESS || size <= 1 || size > 4096 {
        return None;
    }
    let mut buffer = vec![0u16; size as usize + 1];
    // SAFETY: the buffer is as long as the size asked for, plus one.
    let status = unsafe {
        CM_Get_Device_Interface_ListW(&GUID_BTHPORT_DEVICE_INTERFACE, PCWSTR(id.as_ptr()), &mut buffer, flags)
    };
    if status != CR_SUCCESS {
        return None;
    }
    let path = wide(split_multi_sz(&buffer).first()?);
    // SAFETY: `path` is a NUL-terminated interface path; the handle is closed below.
    let radio = unsafe {
        CreateFileW(
            PCWSTR(path.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()?;
    let mut info =
        BLUETOOTH_RADIO_INFO { dwSize: std::mem::size_of::<BLUETOOTH_RADIO_INFO>() as u32, ..Default::default() };
    // SAFETY: `radio` is an open radio handle and `info` carries its size.
    let status = unsafe { BluetoothGetRadioInfo(radio, &mut info) };
    // SAFETY: `radio` was opened above and is not used after this.
    let _ = unsafe { CloseHandle(radio) };
    // SAFETY: the address union is read as the number it holds.
    let address = unsafe { info.address.Anonymous.ullLong } & 0xffff_ffff_ffff;
    (status == ERROR_SUCCESS.0 && address != 0).then_some(address)
}

/// An AIC8800D80 waiting for its firmware, and how it is bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loader {
    pub instance: String,
    pub binding: Binding,
}

/// What is plugged in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scan {
    pub sticks: Vec<Found>,
    /// The sticks still in their driver-CD mode, by instance.
    pub cd_mode: Vec<String>,
    pub loaders: Vec<Loader>,
}

/// The service that drives the present device `instance`; none while it has no driver.
pub fn service(instance: &str) -> Result<Option<String>, HwError> {
    Ok(string_property(devnode(instance)?, &DEVPKEY_Device_Service).filter(|s| !s.is_empty()))
}

/// The supported sticks present, with their Wi-Fi interface and its binding, and those that are not themselves yet.
/// `staged` is the name Windows gave our INF in the driver store (`oemNN.inf`).
pub fn scan(staged: Option<&str>) -> Result<Scan, HwError> {
    let devices = present_usb_devices()?;
    let binding_by_package = |node: u32| {
        let inf = string_property(node, &DEVPKEY_Device_DriverInfPath);
        let provider = string_property(node, &DEVPKEY_Device_DriverProvider);
        classify(inf.as_deref(), provider.as_deref(), staged)
    };
    let of = |wanted: fn(UsbId) -> bool| devices.iter().filter(move |d| parse_usb_id(d).is_some_and(wanted));
    let cd_mode = of(is_cd_mode).cloned().collect();
    // One that leaves meanwhile, as a loader does once started, is not there.
    let loaders = of(is_loader)
        .filter_map(|instance| {
            let binding = binding_by_package(devnode(instance).ok()?);
            Some(Loader { instance: instance.clone(), binding })
        })
        .collect();
    let mut found = Vec::new();
    for instance in &devices {
        let Some(id) = parse_usb_id(instance) else { continue };
        let Some(model) = model_of(id) else { continue };
        if id.interface.is_some() {
            continue;
        }
        // Its parts: the MI_02 (Wi-Fi) and MI_00 (Bluetooth) functions whose parent is this stick.
        let child = |interface: u8| {
            devices.iter().find(|d| {
                parse_usb_id(d)
                    .is_some_and(|c| c.vendor == id.vendor && c.product == id.product && c.interface == Some(interface))
                    && devnode(d).ok().and_then(parent_id).is_some_and(|p| p.eq_ignore_ascii_case(instance))
            })
        };
        let binding_of = |child: Option<&String>| -> Result<Binding, HwError> {
            Ok(match child {
                Some(child) => {
                    let node = devnode(child)?;
                    if !model.needs_driver_package() {
                        return Ok(classify_serial(string_property(node, &DEVPKEY_Device_DriverInfPath).as_deref()));
                    }
                    binding_by_package(node)
                }
                None => Binding::None,
            })
        };
        // A stick with one function is its own Wi-Fi part and has no Bluetooth one. One with that id that Windows
        // splits into functions is laid out otherwise: taking it whole would take Windows' composite driver off it,
        // so it is not listed.
        let (wifi, bluetooth) = match model.wifi_interface() {
            Some(_) => (child(WIFI_INTERFACE), child(BLUETOOTH_INTERFACE).filter(|_| model.has_bluetooth())),
            None if has_functions(&devices, instance, id) => continue,
            None => (Some(instance), None),
        };
        found.push(Found {
            instance: instance.clone(),
            model,
            binding: binding_of(wifi)?,
            bluetooth_binding: binding_of(bluetooth)?,
            wifi: wifi.cloned(),
            bluetooth: bluetooth.cloned(),
        });
    }
    Ok(Scan { sticks: found, cd_mode, loaders })
}

/// Whether the device `instance` (USB id `id`) has functions of its own among `devices` (`MI_xx` children).
fn has_functions(devices: &[String], instance: &str, id: UsbId) -> bool {
    devices.iter().any(|d| {
        parse_usb_id(d).is_some_and(|c| c.vendor == id.vendor && c.product == id.product && c.interface.is_some())
            && devnode(d).ok().and_then(parent_id).is_some_and(|p| p.eq_ignore_ascii_case(instance))
    })
}

/// The Wi-Fi interface of a stick that is present.
pub fn wifi_interface(instance: &str) -> Result<String, HwError> {
    stick(instance)?
        .wifi
        .ok_or_else(|| HwError::new(ErrorCode::StickNotReady, "Windows has not listed the stick's Wi-Fi part"))
}

/// The stick `instance` as the scan finds it.
pub fn stick(instance: &str) -> Result<Found, HwError> {
    scan(None)?
        .sticks
        .into_iter()
        .find(|f| f.instance.eq_ignore_ascii_case(instance))
        .ok_or_else(|| HwError::new(ErrorCode::Unplugged, "the stick is not plugged in"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_ids_are_read() {
        assert_eq!(
            parse_usb_id(r"USB\VID_3625&PID_010B\00E04C000001"),
            Some(UsbId { vendor: 0x3625, product: 0x010b, interface: None })
        );
        assert_eq!(
            parse_usb_id(r"usb\vid_3625&pid_010b&mi_02\7&2b1c3a&0&0002"),
            Some(UsbId { vendor: 0x3625, product: 0x010b, interface: Some(2) })
        );
        assert_eq!(parse_usb_id(r"USB\ROOT_HUB30\4&1"), None);
        assert_eq!(parse_usb_id(r"PCI\VEN_8086&DEV_1234\3"), None);
        assert_eq!(parse_usb_id(r"USB\VID_ZZZZ&PID_010B\1"), None);
        assert_eq!(parse_usb_id(r"USB\VID_3625&PID_010B"), None);
    }

    #[test]
    fn models_and_cd_mode_are_told_apart() {
        let id = |v, p| UsbId { vendor: v, product: p, interface: None };
        assert_eq!(model_of(id(0x3625, 0x010b)), Some(Model::Tx10ub));
        assert_eq!(model_of(id(0x2c4e, 0x0128)), Some(Model::Ma60xnb));
        assert_eq!(model_of(id(0x2357, 0x012d)), Some(Model::T3u));
        assert_eq!(model_of(id(0x2604, 0x001f)), Some(Model::U11));
        assert_eq!(model_of(id(0x303a, 0x1001)), Some(Model::Esp32));
        assert_eq!(model_of(id(0x0bda, 0x1a2b)), None);
        // Sticks of a tried chip, from the driver's table.
        assert_eq!(model_of(id(0x2001, 0x332a)), Some(Model::Rtl8851bu));
        assert_eq!(model_of(id(0x2357, 0x0138)), Some(Model::Rtl8822bu));
        assert_eq!(model_of(id(0x046d, 0xc52b)), None);
        assert_eq!(model_of_instance(r"USB\VID_7392&PID_E611\1"), Some(Model::Rtl8851bu));
        assert!(is_cd_mode(id(0x0bda, 0x1a2b)));
        // The Tenda U11 before its firmware: the disk with the maker's setup, then the loader.
        assert_eq!((model_of(id(0xa69c, 0x5723)), model_of(id(0xa69c, 0x8d80))), (None, None));
        assert!(is_cd_mode(id(0xa69c, 0x5723)) && !is_loader(id(0xa69c, 0x5723)));
        assert!(is_loader(id(0xa69c, 0x8d80)) && !is_cd_mode(id(0xa69c, 0x8d80)));
        assert!(!is_loader(id(0x2604, 0x001f)));
    }

    #[test]
    fn bindings_are_classified() {
        assert_eq!(classify(None, None, Some("oem12.inf")), Binding::None);
        assert_eq!(classify(Some(""), None, None), Binding::None);
        assert_eq!(classify(Some("oem12.inf"), Some("Microsoft"), Some("OEM12.INF")), Binding::Ours);
        assert_eq!(classify(Some("oem40.inf"), Some("Frankini"), None), Binding::Ours);
        assert_eq!(classify(Some("oem7.inf"), Some("TP-Link"), Some("oem12.inf")), Binding::Other);
        assert_eq!(classify(Some("winusb.inf"), Some("Microsoft"), Some("oem12.inf")), Binding::Other);
        // The ESP32 board's serial link: usable once Windows' serial driver is on it.
        assert_eq!(classify_serial(Some("mdmcpq.inf")), Binding::Ours);
        assert_eq!(classify_serial(Some("")), Binding::None);
        assert_eq!(classify_serial(None), Binding::None);
    }

    #[test]
    fn multi_strings_are_split() {
        let buffer: Vec<u16> = "a\0bc\0\0".encode_utf16().collect();
        assert_eq!(split_multi_sz(&buffer), ["a", "bc"]);
        assert!(split_multi_sz(&[0, 0]).is_empty());
    }

    #[test]
    fn the_usb_list_can_be_read_without_rights() {
        // Read-only: lists what is plugged in, and never fails for lack of rights.
        let devices = present_usb_devices().unwrap();
        assert!(devices.iter().all(|d| d.to_ascii_uppercase().starts_with("USB\\")));
        assert!(scan(None).is_ok());
    }
}
