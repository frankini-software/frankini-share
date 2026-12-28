// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Handing the ESP32 board's serial port to the worker. The worker's account has no right to the port (Windows' own
//! serial driver keeps its default device security, which is not changed); the broker, as SYSTEM, recognises the
//! firmware, opens and sets up the port, and duplicates the handle into the worker's process with read and write
//! access to data only ([`frankini_radio::esp32::HANDED_ACCESS`]). Its own handle is closed in the same call
//! (`DUPLICATE_CLOSE_SOURCE`): the broker keeps none, and the port closes when the worker's handle does (or with the
//! worker's process).
//!
//! Putting a handle into another process takes `PROCESS_DUP_HANDLE` on it. The Service Control Manager gives a service
//! process a security descriptor of its own, from the service's token, and the worker's (a restricted service SID)
//! does not grant SYSTEM that right; the broker has no `SeDebugPrivilege` to pass over it (its `sc privs` keep three
//! privileges, on purpose). Seen on a machine: the broker's `OpenProcess(PROCESS_DUP_HANDLE)` on the worker was
//! denied, while `PROCESS_QUERY_LIMITED_INFORMATION` on the same process id (the pipe's client check, which also
//! proved the id is the worker's) was granted. An ordinary process's DACL grants SYSTEM everything (0x1fffff). So the
//! worker, at its start, adds one entry to its own process's DACL ([`admit_broker`]): SYSTEM gets `PROCESS_DUP_HANDLE`
//! ([`BROKER_ACE`]) and no other right. That right works both ways: it puts handles into the worker, and it also lets
//! SYSTEM copy the worker's own handles out (the stick's, the pipe's, a handle to the worker itself). It gives
//! nothing to anyone but SYSTEM, which the broker already is and which is above the worker in every way.
//! The broker opens the worker's process only when it has a handle to hand, so the sticks on our driver never
//! depend on it.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    DuplicateHandle, LocalFree, DUPLICATE_CLOSE_SOURCE, DUPLICATE_HANDLE_OPTIONS, HANDLE, HLOCAL,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetSecurityInfo, SetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE};

use crate::hardware::HwError;
use crate::protocol::ErrorCode;

fn failed(message: String) -> HwError {
    HwError::new(ErrorCode::Failed, message)
}

/// The entry the worker adds to its process's DACL: SYSTEM (the broker) gets `PROCESS_DUP_HANDLE` (0x40) on it, to put
/// handles into it (and, with the same right, to copy its handles out), and no other right from it. SDDL writes the bit 0x40 as `DT` (its name among
/// directory rights), and Windows reads a DACL back that way.
pub const BROKER_ACE: &str = "(A;;DT;;;SY)";
const BROKER_ACE_HEX: &str = "(A;;0x40;;;SY)";

/// A DACL in SDDL (`D:` and its entries) with [`BROKER_ACE`] added, once.
pub fn with_broker_ace(dacl: &str) -> Result<String, String> {
    if !dacl.starts_with("D:") || dacl.contains("S:") || dacl.contains("O:") || dacl.contains("G:") {
        return Err(format!("not a DACL alone: {dacl}"));
    }
    if dacl.contains(BROKER_ACE) || dacl.contains(BROKER_ACE_HEX) {
        return Ok(dacl.to_string());
    }
    Ok(format!("{dacl}{BROKER_ACE}"))
}

/// The worker's side: adds [`BROKER_ACE`] to this process's DACL. Called once at the worker's start; the pseudo
/// handle of the current process carries every right, `WRITE_DAC` among them.
pub fn admit_broker() -> Result<(), String> {
    let wanted: Vec<u16> = with_broker_ace(&own_dacl()?)?.encode_utf16().chain(Some(0)).collect();
    // SAFETY: the descriptor is LocalAlloc'd by the call and freed here once; the DACL pointer points into it, alive
    // for SetSecurityInfo.
    unsafe {
        let process = GetCurrentProcess();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wanted.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
        .map_err(|e| format!("the new DACL: {e}"))?;
        let mut present = windows::core::BOOL::default();
        let mut defaulted = windows::core::BOOL::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let set = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
            .map_err(|e| format!("the new DACL: {e}"))
            .and_then(|()| {
                SetSecurityInfo(process, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(dacl), None)
                    .ok()
                    .map_err(|e| format!("setting the process's DACL: {e}"))
            });
        LocalFree(Some(HLOCAL(descriptor.0)));
        set
    }
}

/// This process's DACL in SDDL.
fn own_dacl() -> Result<String, String> {
    // SAFETY: the descriptor and the text are LocalAlloc'd by the calls and freed here once.
    unsafe {
        let process = GetCurrentProcess();
        let mut current = PSECURITY_DESCRIPTOR::default();
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut current),
        )
        .ok()
        .map_err(|e| format!("reading the process's DACL: {e}"))?;
        let mut text = PWSTR::null();
        let converted = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            current,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        );
        LocalFree(Some(HLOCAL(current.0)));
        converted.map_err(|e| format!("the process's DACL as SDDL: {e}"))?;
        let sddl = text.to_string().map_err(|e| e.to_string());
        LocalFree(Some(HLOCAL(text.0.cast())));
        sddl
    }
}

/// The worker's process, opened to put handles in it (and take them back): `pid` is the one the worker's pipe was
/// checked to come from.
pub fn worker_process(pid: u32) -> Result<OwnedHandle, HwError> {
    // SAFETY: OpenProcess returns a new handle that is owned from here on.
    let handle = unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) }
        .map_err(|e| failed(format!("the worker's process does not take the board's serial port: {e}")))?;
    // SAFETY: the handle is valid and not owned elsewhere.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}

/// Recognises the firmware on the board `instance`, opens its serial port and puts the handle into `worker` with
/// read and write access only; the handle's value in the worker.
pub fn hand_serial_port(instance: &str, worker: &OwnedHandle) -> Result<u64, HwError> {
    frankini_radio::esp32::handshake(instance).map_err(failed)?;
    let port = frankini_radio::esp32::open_serial(instance).map_err(failed)?;
    let mut target = HANDLE::default();
    // SAFETY: both process handles and the port's handle are valid for the call; `target` receives a handle that
    // lives in the worker's process.
    unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            HANDLE(port.as_raw_handle()),
            HANDLE(worker.as_raw_handle()),
            &mut target,
            frankini_radio::esp32::HANDED_ACCESS,
            false,
            DUPLICATE_HANDLE_OPTIONS(0),
        )
    }
    .map_err(|e| failed(format!("the board's serial port could not be handed to the worker: {e}")))?;
    Ok(target.0 as usize as u64)
}

/// Closes a handle put into `worker` that the worker never took (its start message did not reach it).
pub fn take_back(worker: &OwnedHandle, value: u64) {
    // SAFETY: closes the handle `value` in the worker's process; no handle is made here.
    let _ = unsafe {
        DuplicateHandle(
            HANDLE(worker.as_raw_handle()),
            HANDLE(value as usize as *mut core::ffi::c_void),
            HANDLE::default(),
            std::ptr::null_mut(),
            0,
            false,
            DUPLICATE_CLOSE_SOURCE,
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SYSTEM gets the right to put handles into the worker, once, and the DACL keeps what it had.
    #[test]
    fn the_worker_admits_the_broker_to_hand_it_handles_and_nothing_more() {
        let service =
            "D:(A;;0x1fffff;;;S-1-5-80-2653509313-2312729037-4270826946-3343770406-3348131118)(A;;0x1400;;;SY)";
        let admitted = with_broker_ace(service).unwrap();
        assert_eq!(admitted, format!("{service}(A;;DT;;;SY)"));
        let hex = format!("{service}(A;;0x40;;;SY)");
        assert_eq!(with_broker_ace(&hex).unwrap(), hex, "the same entry in hexadecimal");
        assert_eq!(with_broker_ace(&admitted).unwrap(), admitted, "added once");
        assert_eq!(with_broker_ace("D:").unwrap(), "D:(A;;DT;;;SY)");
        assert!(with_broker_ace("O:SYD:(A;;GA;;;SY)").is_err(), "a whole descriptor is not a DACL");
        assert!(with_broker_ace("(A;;GA;;;SY)").is_err());
        // On this process: added, and added once.
        admit_broker().unwrap();
        admit_broker().unwrap();
        let dacl = own_dacl().unwrap();
        assert_eq!(dacl.matches(BROKER_ACE).count(), 1, "{dacl}");
        // PROCESS_DUP_HANDLE alone.
        assert_eq!(windows::Win32::System::Threading::PROCESS_DUP_HANDLE.0, 0x40);
    }

    /// The handed port carries reading and writing data and nothing else: no change of the port's settings (its
    /// attributes), its security, its owner, and no generic right that would include them.
    #[test]
    fn the_worker_gets_read_and_write_access_only() {
        use windows::Win32::Storage::FileSystem::{
            FILE_APPEND_DATA, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
        };
        let access = frankini_radio::esp32::HANDED_ACCESS;
        assert_eq!(access, FILE_READ_DATA.0 | FILE_WRITE_DATA.0);
        let not = FILE_APPEND_DATA.0 | FILE_WRITE_ATTRIBUTES.0 | FILE_WRITE_EA.0;
        // DELETE, READ_CONTROL, WRITE_DAC, WRITE_OWNER, SYNCHRONIZE, and the generic rights.
        let rights = 0x0001_0000 | 0x0002_0000 | 0x0004_0000 | 0x0008_0000 | 0x0010_0000 | 0xf000_0000;
        assert_eq!(access & (not | rights), 0);
    }
}
