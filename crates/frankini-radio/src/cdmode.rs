// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Leaving the stick's driver-CD mode. Plugged in (or back from a suspend), a Realtek stick may present itself as
//! a USB CD-ROM with Realtek's Windows driver on it (0bda:1a2b) instead of the Wi-Fi/Bluetooth device, and an AIC8800D80
//! one always does as a USB disk with its maker's setup (a69c:5723); ejecting that disc makes the stick switch over (on
//! Linux, usb_modeswitch does the same). The eject is the storage class's own request (`IOCTL_STORAGE_EJECT_MEDIA`, a
//! SCSI START STOP UNIT with the eject bit), sent to the volume, which an ordinary user may open; afterwards the stick
//! re-enumerates as its Wi-Fi device (3625:010b, 2c4e:0128), or as the loader waiting for the firmware
//! ([`crate::aic8800::loader`]).
//!
//! Another stick may already be plugged in as its Wi-Fi device: what counts is whether a stick is in the driver-CD
//! mode, and whether, after the eject, one more Wi-Fi device is there than before.
//!
//! The volume is recognised by its strings on the USB bus: a CD-ROM whose vendor or product names Realtek (or the
//! stick's brands), or a disk that names itself as AIC's. Any other is listed in the error, never ejected.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nusb::MaybeFuture;

use crate::aic8800;

/// A Realtek stick in its driver-CD mode.
const REALTEK_DISC: (u16, u16) = (0x0bda, 0x1a2b);
/// How often the devices and the drives are looked at while waiting.
const LOOK: Duration = Duration::from_millis(200);

/// How long after a disc's answer to the eject it is ejected again, when no stick has switched: one that was reset, as
/// after a suspend, only says so in answer to the first command.
const AGAIN: Duration = Duration::from_secs(3);

/// Whether these USB ids are those of a stick in its driver-CD mode.
pub fn is_cd_mode(vendor: u16, product: u16) -> bool {
    (vendor, product) == REALTEK_DISC || aic8800::State::of(vendor, product) == Some(aic8800::State::Disk)
}

/// What `leave_cd_mode` found or did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// No stick is in its driver-CD mode.
    NotInCdMode,
    /// The discs of `drives` were ejected and at least one more stick was there as its Wi-Fi device after `waited`;
    /// `left` are still in their driver-CD mode.
    Switched { drives: Vec<char>, waited: Duration, left: usize },
}

/// The USB devices plugged in now: sticks as their Wi-Fi device (or as the loader that becomes one), and sticks in
/// their driver-CD mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Count {
    pub wifi: usize,
    pub cd_mode: usize,
}

impl Count {
    pub fn of(ids: impl IntoIterator<Item = (u16, u16)>) -> Count {
        let mut count = Count::default();
        for (vendor, product) in ids {
            if is_cd_mode(vendor, product) {
                count.cd_mode += 1;
            } else if aic8800::State::of(vendor, product).is_some()
                || crate::model_by_id(vendor, product).is_some_and(|m| m.family.is_realtek())
            {
                count.wifi += 1;
            }
        }
        count
    }

    /// Whether `self`, read after an eject, shows a switch done: one more Wi-Fi device than `before`.
    pub fn switched_from(self, before: Count) -> bool {
        self.wifi > before.wifi
    }
}

fn count() -> Count {
    nusb::list_devices().wait().map(|list| Count::of(list.map(|d| (d.vendor_id(), d.product_id())))).unwrap_or_default()
}

/// Whether a drive's descriptor strings name a stick's disc. A CD-ROM: Realtek's driver disc of the TX10UB Nano
/// reports the vendor "RTK" and the product "Driver Storage"; a bare "RTK" vendor counts only with that product, as the
/// three letters alone are too short to be sure. Any other disk (`cdrom` false) only with the two strings of AIC's,
/// "AIC" and "flash": Realtek's name is on card readers too.
pub fn names_the_stick(cdrom: bool, vendor: &str, product: &str) -> bool {
    if !cdrom {
        return vendor.trim().eq_ignore_ascii_case("aic") && product.trim().to_lowercase().starts_with("flash");
    }
    let text = format!("{vendor} {product}").to_lowercase();
    let realtek_disc = vendor.trim().eq_ignore_ascii_case("rtk") && product.to_lowercase().contains("driver storage");
    realtek_disc || ["realtek", "tp-link", "tplink", "mercusys"].iter().any(|n| text.contains(n))
}

/// Where the eject of a drive is.
enum Eject {
    Sent,
    Answered(Result<(), String>, Instant),
}

impl Eject {
    /// Whether it is time to eject the drive again.
    fn is_due(&self) -> bool {
        matches!(self, Eject::Answered(_, at) if at.elapsed() >= AGAIN)
    }
}

/// Ejects the discs of the sticks in that mode, then waits up to `wait` for them to appear as Wi-Fi devices. A disc just
/// plugged in may take a moment to have its drive. An eject runs on its own thread, as a disk can hold its caller, and one
/// that fails does not end the wait: AIC's disk answers an error and switches all the same. Until one more stick is there
/// a disc that has answered is ejected again.
pub fn leave_cd_mode(wait: Duration) -> Result<Outcome, String> {
    let before = count();
    if before.cd_mode == 0 {
        return Ok(Outcome::NotInCdMode);
    }
    let started = Instant::now();
    let (told, answers) = mpsc::channel();
    let mut ejected: BTreeMap<char, Eject> = BTreeMap::new();
    let mut others: Vec<String> = Vec::new();
    loop {
        let drives = sys::usb_drives()?;
        others.clear();
        for drive in drives {
            if !names_the_stick(drive.cdrom, &drive.vendor, &drive.product) {
                others.push(format!("{}: {:?} {:?}", drive.letter, drive.vendor, drive.product));
            } else if ejected.get(&drive.letter).is_none_or(Eject::is_due) {
                let (letter, told) = (drive.letter, told.clone());
                std::thread::Builder::new()
                    .name("eject".into())
                    .spawn(move || {
                        let _ = told.send((letter, sys::eject(letter)));
                    })
                    .map_err(|e| format!("cannot start the eject of {letter}: {e}"))?;
                ejected.insert(letter, Eject::Sent);
            }
        }
        std::thread::sleep(LOOK);
        for (letter, answer) in answers.try_iter() {
            ejected.insert(letter, Eject::Answered(answer, Instant::now()));
        }
        let (now, waited) = (count(), started.elapsed());
        let switched = now.switched_from(before);
        if switched && (now.cd_mode == 0 || waited >= wait) {
            return Ok(Outcome::Switched { drives: ejected.into_keys().collect(), waited, left: now.cd_mode });
        }
        if waited >= wait {
            break;
        }
    }
    if ejected.is_empty() {
        return Err(format!(
            "the stick is in its driver-CD mode, but no USB drive names it (seen: {})",
            others.join("; ")
        ));
    }
    let told = |(letter, eject)| match eject {
        Eject::Sent => format!("drive {letter}: no answer to the eject"),
        Eject::Answered(Ok(()), _) => format!("drive {letter}: ejected"),
        Eject::Answered(Err(why), _) => why,
    };
    let ejected: Vec<String> = ejected.into_iter().map(told).collect();
    Err(format!("no new Wi-Fi device appeared within {} s ({})", wait.as_secs(), ejected.join("; ")))
}

/// A drive on the USB bus, with its descriptor strings.
#[derive(Debug, Clone)]
pub struct Drive {
    pub letter: char,
    pub cdrom: bool,
    pub vendor: String,
    pub product: String,
}

#[cfg(windows)]
mod sys {
    use super::Drive;
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BusTypeUsb, CreateFileW, GetDriveTypeW, GetLogicalDrives, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_EJECT_MEDIA, IOCTL_STORAGE_QUERY_PROPERTY,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_CDROM: u32 = 5;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// An open volume, closed on drop.
    struct Volume(windows_sys::Win32::Foundation::HANDLE);

    impl Drop for Volume {
        fn drop(&mut self) {
            // SAFETY: the handle came from CreateFileW and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Opens a volume with `access`; none is enough to ask what the drive is.
    fn open(letter: char, access: u32) -> Result<Volume, String> {
        let path = wide(&format!("\\\\.\\{letter}:"));
        // SAFETY: a valid, NUL-terminated path; no security attributes or template.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!("{letter}: cannot be opened: {}", std::io::Error::last_os_error()));
        }
        Ok(Volume(handle))
    }

    fn string_at(buffer: &[u8], offset: u32) -> String {
        let start = offset as usize;
        if start == 0 || start >= buffer.len() {
            return String::new();
        }
        let end = buffer[start..].iter().position(|b| *b == 0).map_or(buffer.len(), |n| start + n);
        String::from_utf8_lossy(&buffer[start..end]).trim().to_string()
    }

    pub fn usb_drives() -> Result<Vec<Drive>, String> {
        // SAFETY: no arguments.
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for (i, letter) in ('A'..='Z').enumerate() {
            if mask & (1 << i) == 0 {
                continue;
            }
            let root = wide(&format!("{letter}:\\"));
            // SAFETY: a valid, NUL-terminated root path.
            let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
            if ![DRIVE_REMOVABLE, DRIVE_FIXED, DRIVE_CDROM].contains(&kind) {
                continue;
            }
            let Ok(volume) = open(letter, 0) else { continue };
            let query = STORAGE_PROPERTY_QUERY {
                PropertyId: StorageDeviceProperty,
                QueryType: PropertyStandardQuery,
                AdditionalParameters: [0],
            };
            let mut buffer = vec![0u8; 1024];
            let mut returned = 0u32;
            // SAFETY: input and output buffers of the sizes given; the handle is open.
            let ok = unsafe {
                DeviceIoControl(
                    volume.0,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    &query as *const _ as *const _,
                    std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                    buffer.as_mut_ptr() as *mut _,
                    buffer.len() as u32,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || (returned as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
                continue;
            }
            // SAFETY: the buffer holds at least one descriptor; read unaligned.
            let d: STORAGE_DEVICE_DESCRIPTOR = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const _) };
            if d.BusType != BusTypeUsb {
                continue;
            }
            out.push(Drive {
                letter,
                cdrom: kind == DRIVE_CDROM,
                vendor: string_at(&buffer, d.VendorIdOffset),
                product: string_at(&buffer, d.ProductIdOffset),
            });
        }
        Ok(out)
    }

    pub fn eject(letter: char) -> Result<(), String> {
        let volume = open(letter, GENERIC_READ)?;
        let mut returned = 0u32;
        // SAFETY: no buffers; the handle is open.
        let ok = unsafe {
            DeviceIoControl(
                volume.0,
                IOCTL_STORAGE_EJECT_MEDIA,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!("{letter}: eject refused: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod sys {
    use super::Drive;

    pub fn usb_drives() -> Result<Vec<Drive>, String> {
        Err("leaving the driver-CD mode is implemented on Windows only".into())
    }

    pub fn eject(_letter: char) -> Result<(), String> {
        Err("leaving the driver-CD mode is implemented on Windows only".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stick_s_disc_is_recognised_by_its_strings() {
        assert!(names_the_stick(true, "Realtek", "USB Disk autorun"));
        assert!(names_the_stick(true, "", "TP-LINK Wireless"));
        assert!(!names_the_stick(true, "HL-DT-ST", "DVDRAM GP65NB60"));
        assert!(names_the_stick(true, "RTK", "Driver Storage"));
        assert!(!names_the_stick(true, "RTK", "DVD Writer"));
    }

    #[test]
    fn a_disk_is_ejected_only_as_aic_s() {
        assert!(names_the_stick(false, "AIC", "flash"));
        assert!(names_the_stick(false, "AIC     ", "flash           "));
        assert!(!names_the_stick(false, "AIC", "Disk"));
        assert!(!names_the_stick(false, "Realtek", "USB3.0 Card Reader"));
        assert!(!names_the_stick(false, "SanDisk", "Ultra Flash"));
        assert!(!names_the_stick(false, "", ""));
    }

    #[test]
    fn a_stick_already_switched_does_not_hide_one_in_cd_mode() {
        let (tx10ub, ma60xnb, disk) = ((0x3625, 0x010b), (0x2c4e, 0x0128), (0x0781, 0x5581));
        // The TX10UB as its Wi-Fi device, the MA60XNB still a CD-ROM: one to switch.
        let before = Count::of([tx10ub, REALTEK_DISC, disk]);
        assert_eq!(before, Count { wifi: 1, cd_mode: 1 });
        // The TX10UB alone is not the switch done; the MA60XNB appearing is.
        assert!(!Count::of([tx10ub, disk]).switched_from(before));
        assert!(Count::of([tx10ub, ma60xnb]).switched_from(before));
        assert_eq!(Count::of([tx10ub, ma60xnb]), Count { wifi: 2, cd_mode: 0 });
    }

    #[test]
    fn an_aic_stick_has_switched_once_it_is_the_loader() {
        let (disk, loader, radio) = ((0xa69c, 0x5723), (0xa69c, 0x8d80), (0x2604, 0x001f));
        assert!(is_cd_mode(disk.0, disk.1) && !is_cd_mode(loader.0, loader.1) && !is_cd_mode(radio.0, radio.1));
        let before = Count::of([disk]);
        assert_eq!(before, Count { wifi: 0, cd_mode: 1 });
        assert!(Count::of([loader]).switched_from(before));
        assert!(Count::of([radio]).switched_from(before));
    }
}
