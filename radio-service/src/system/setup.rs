// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Taking and releasing one stick's Wi-Fi interface with SetupAPI, and restarting a stick. Only that
//! device instance changes: `UpdateDriverForPlugAndPlayDevices` is never used, as it would bind every stick with the
//! same hardware id. Both need administrator rights (the broker has them) and never show any interface.
//!
//! - Take: the driver list built from our staged INF alone (`DI_ENUMSINGLEINF`), our node chosen, `DiInstallDevice`.
//! - Release: the driver list built from the whole driver store; the best-ranked node that is not ours, or else the
//!   null driver (no function driver, as Windows had it, and Plug and Play does not search again for that instance).
//! - Restart: the device stopped and started again with its drivers as they are, which resets it on its port.

use std::path::Path;

use windows::core::PCWSTR;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DiInstallDevice, SetupDiBuildDriverInfoList, SetupDiCallClassInstaller, SetupDiCreateDeviceInfoList,
    SetupDiDestroyDeviceInfoList, SetupDiEnumDriverInfoW, SetupDiGetDeviceInstallParamsW,
    SetupDiGetDriverInstallParamsW, SetupDiOpenDeviceInfoW, SetupDiSetClassInstallParamsW,
    SetupDiSetDeviceInstallParamsW, DICS_FLAG_CONFIGSPECIFIC, DICS_PROPCHANGE, DIF_PROPERTYCHANGE,
    DIIDFLAG_INSTALLNULLDRIVER, DIIDFLAG_NOFINISHINSTALLUI, DI_ENUMSINGLEINF, DI_FLAGSEX_ALLOWEXCLUDEDDRVS,
    DI_NEEDREBOOT, DI_NEEDRESTART, HDEVINFO, SPDIT_COMPATDRIVER, SP_CLASSINSTALL_HEADER, SP_DEVINFO_DATA,
    SP_DEVINSTALL_PARAMS_W, SP_DRVINFO_DATA_V2_W, SP_DRVINSTALL_PARAMS, SP_PROPCHANGE_PARAMS,
};

use crate::hardware::HwError;
use crate::protocol::ErrorCode;
use crate::system::pnp::PROVIDER;

/// A driver Windows offers for the interface: who provides it and its rank (lower is better).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub provider: String,
    pub rank: u32,
}

/// Our node among the candidates.
pub fn pick_ours(candidates: &[Candidate]) -> Option<usize> {
    candidates.iter().position(|c| c.provider == PROVIDER)
}

/// The best other node: the lowest rank among those that are not ours; `None` means the null driver.
pub fn pick_other(candidates: &[Candidate]) -> Option<usize> {
    candidates.iter().enumerate().filter(|(_, c)| c.provider != PROVIDER).min_by_key(|(_, c)| c.rank).map(|(i, _)| i)
}

fn failed(what: &str, error: windows::core::Error) -> HwError {
    HwError::new(ErrorCode::Failed, format!("{what}: {}", error.message()))
}

/// A device information set holding one device, destroyed (with its driver lists) when dropped.
struct OneDevice {
    set: HDEVINFO,
    data: SP_DEVINFO_DATA,
}

impl OneDevice {
    fn open(instance: &str) -> Result<OneDevice, HwError> {
        // SAFETY: an empty set with no class and no window.
        let set = unsafe { SetupDiCreateDeviceInfoList(None, None) }.map_err(|e| failed("SetupAPI", e))?;
        let mut device = OneDevice {
            set,
            data: SP_DEVINFO_DATA { cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32, ..Default::default() },
        };
        let id: Vec<u16> = instance.encode_utf16().chain(Some(0)).collect();
        // SAFETY: `id` is NUL-terminated; `data` has its size set and receives the device.
        unsafe { SetupDiOpenDeviceInfoW(device.set, PCWSTR(id.as_ptr()), None, 0, Some(&mut device.data)) }
            .map_err(|e| failed("opening the device", e))?;
        Ok(device)
    }

    fn params(&self) -> Result<SP_DEVINSTALL_PARAMS_W, HwError> {
        let mut params = SP_DEVINSTALL_PARAMS_W {
            cbSize: std::mem::size_of::<SP_DEVINSTALL_PARAMS_W>() as u32,
            ..Default::default()
        };
        // SAFETY: the set and the device are open; `params` has its size set.
        unsafe { SetupDiGetDeviceInstallParamsW(self.set, Some(&self.data), &mut params) }
            .map_err(|e| failed("install parameters", e))?;
        Ok(params)
    }

    fn set_params(&self, params: &SP_DEVINSTALL_PARAMS_W) -> Result<(), HwError> {
        // SAFETY: as above.
        unsafe { SetupDiSetDeviceInstallParamsW(self.set, Some(&self.data), params) }
            .map_err(|e| failed("install parameters", e))
    }

    /// The compatible drivers, with their providers and ranks.
    fn candidates(&mut self) -> Result<Vec<(SP_DRVINFO_DATA_V2_W, Candidate)>, HwError> {
        // SAFETY: the set and the device are open.
        unsafe { SetupDiBuildDriverInfoList(self.set, Some(&mut self.data), SPDIT_COMPATDRIVER) }
            .map_err(|e| failed("listing drivers", e))?;
        let mut list = Vec::new();
        for index in 0..256u32 {
            let mut info = SP_DRVINFO_DATA_V2_W {
                cbSize: std::mem::size_of::<SP_DRVINFO_DATA_V2_W>() as u32,
                ..Default::default()
            };
            // SAFETY: `info` has its size set; enumeration ends with an error past the last one.
            if unsafe { SetupDiEnumDriverInfoW(self.set, Some(&self.data), SPDIT_COMPATDRIVER, index, &mut info) }
                .is_err()
            {
                break;
            }
            let mut install = SP_DRVINSTALL_PARAMS {
                cbSize: std::mem::size_of::<SP_DRVINSTALL_PARAMS>() as u32,
                ..Default::default()
            };
            // SAFETY: `info` was filled by the enumeration of this list.
            let rank = match unsafe { SetupDiGetDriverInstallParamsW(self.set, Some(&self.data), &info, &mut install) }
            {
                Ok(()) => install.Rank,
                Err(_) => u32::MAX,
            };
            let end = info.ProviderName.iter().position(|&c| c == 0).unwrap_or(info.ProviderName.len());
            let provider = String::from_utf16_lossy(&info.ProviderName[..end]);
            list.push((info, Candidate { provider, rank }));
        }
        Ok(list)
    }

    fn install(&self, driver: Option<&SP_DRVINFO_DATA_V2_W>) -> Result<(), HwError> {
        let flags = match driver {
            Some(_) => DIIDFLAG_NOFINISHINSTALLUI,
            None => DIIDFLAG_NOFINISHINSTALLUI | DIIDFLAG_INSTALLNULLDRIVER,
        };
        let mut reboot = windows::core::BOOL(0);
        // SAFETY: the set, the device and the driver node all belong to this set.
        unsafe { DiInstallDevice(None, self.set, &self.data, driver.map(|d| d as *const _), flags, Some(&mut reboot)) }
            .map_err(|e| failed("installing the driver", e))
    }
}

impl Drop for OneDevice {
    fn drop(&mut self) {
        // SAFETY: the set was created by SetupDiCreateDeviceInfoList and is destroyed once.
        let _ = unsafe { SetupDiDestroyDeviceInfoList(self.set) };
    }
}

/// Binds the Wi-Fi interface `instance` to our INF, staged in the driver store at `inf`.
pub fn take(instance: &str, inf: &Path) -> Result<(), HwError> {
    let mut device = OneDevice::open(instance)?;
    let mut params = device.params()?;
    let path: Vec<u16> = inf.as_os_str().to_string_lossy().encode_utf16().collect();
    if path.len() >= params.DriverPath.len() {
        return Err(HwError::new(ErrorCode::Failed, "the driver package's path is too long"));
    }
    params.DriverPath = [0; 260];
    params.DriverPath[..path.len()].copy_from_slice(&path);
    params.Flags |= DI_ENUMSINGLEINF;
    params.FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS;
    device.set_params(&params)?;
    let candidates = device.candidates()?;
    let plain: Vec<Candidate> = candidates.iter().map(|(_, c)| c.clone()).collect();
    let index = pick_ours(&plain)
        .ok_or_else(|| HwError::new(ErrorCode::Failed, "our driver package does not match this stick"))?;
    device.install(Some(&candidates[index].0))
}

/// Gives the Wi-Fi interface `instance` back: the best other driver, or none.
pub fn release(instance: &str) -> Result<(), HwError> {
    let mut device = OneDevice::open(instance)?;
    let candidates = device.candidates()?;
    let plain: Vec<Candidate> = candidates.iter().map(|(_, c)| c.clone()).collect();
    match pick_other(&plain) {
        Some(index) => device.install(Some(&candidates[index].0)),
        None => device.install(None),
    }
}

/// Restarts the USB device `instance`, all its parts with it: Windows stops it and starts it again, resetting it on its
/// port. An error when a program that has it open keeps it from stopping.
pub fn restart(instance: &str) -> Result<(), HwError> {
    let device = OneDevice::open(instance)?;
    let change = SP_PROPCHANGE_PARAMS {
        ClassInstallHeader: SP_CLASSINSTALL_HEADER {
            cbSize: std::mem::size_of::<SP_CLASSINSTALL_HEADER>() as u32,
            InstallFunction: DIF_PROPERTYCHANGE,
        },
        StateChange: DICS_PROPCHANGE,
        Scope: DICS_FLAG_CONFIGSPECIFIC,
        HwProfile: 0,
    };
    // SAFETY: the set and the device are open; the parameters, which begin with their header, are whole, and the size
    // is theirs.
    unsafe {
        SetupDiSetClassInstallParamsW(
            device.set,
            Some(&device.data),
            Some((&raw const change).cast()),
            std::mem::size_of::<SP_PROPCHANGE_PARAMS>() as u32,
        )
        .and_then(|()| SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, device.set, Some(&device.data)))
    }
    .map_err(|e| failed("restarting the device", e))?;
    // Windows says so when it could not stop the device now.
    let flags = device.params()?.Flags;
    if flags.contains(DI_NEEDREBOOT) || flags.contains(DI_NEEDRESTART) {
        return Err(HwError::new(ErrorCode::Failed, "restarting the device: a program has it open"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(provider: &str, rank: u32) -> Candidate {
        Candidate { provider: provider.into(), rank }
    }

    #[test]
    fn our_node_is_found_among_others() {
        assert_eq!(pick_ours(&[c("TP-Link", 0x0000_2001), c("Frankini", 0x0d00_0001)]), Some(1));
        assert_eq!(pick_ours(&[c("TP-Link", 1)]), None);
        assert_eq!(pick_ours(&[]), None);
    }

    #[test]
    fn release_picks_the_best_other_driver_or_none() {
        assert_eq!(pick_other(&[c("Frankini", 0), c("TP-Link", 0x2001), c("Realtek", 0x1001)]), Some(2));
        assert_eq!(pick_other(&[c("Frankini", 0)]), None);
        assert_eq!(pick_other(&[]), None);
    }
}
