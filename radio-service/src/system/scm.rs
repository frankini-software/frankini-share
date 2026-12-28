// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Starting and stopping the AWDL worker's service from the broker. The worker is a service of its own so that the
//! Service Control Manager gives it its virtual account (`NT SERVICE\FrankiniShareAwdl`) and restricted token; the
//! broker never creates a process itself.
//!
//! And making, setting up and removing both services for `setup register`, `setup configure` and `setup unregister`,
//! by their [`ServiceSpec`].

use std::time::{Duration, Instant};

use std::path::Path;

use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatus, StartServiceW, QUERY_SERVICE_CONFIGW,
    SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_STOP, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DEMAND_START,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_SID_INFO,
    SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS,
};

use crate::hardware::HwError;
use crate::protocol::ErrorCode;
use crate::registration::{ServiceSpec, SidType, Start, RESET_AFTER_SECONDS};

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenSCManagerW or OpenServiceW and is closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn open(name: &str, access: u32) -> Result<Handle, HwError> {
    let failed =
        |e: windows::core::Error| HwError::new(ErrorCode::Failed, format!("the {name} service: {}", e.message()));
    // SAFETY: the local SCM, connect access only.
    let manager =
        Handle(unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.map_err(failed)?);
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated.
    Ok(Handle(unsafe { OpenServiceW(manager.0, PCWSTR(wide.as_ptr()), access) }.map_err(failed)?))
}

fn state(service: &Handle) -> Option<u32> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: the handle has SERVICE_QUERY_STATUS.
    unsafe { QueryServiceStatus(service.0, &mut status) }.ok().map(|_| status.dwCurrentState.0)
}

/// Starts the service `name` (already running is fine).
pub fn start(name: &str) -> Result<(), HwError> {
    let service = open(name, SERVICE_START | SERVICE_QUERY_STATUS)?;
    // SAFETY: the handle has SERVICE_START; no arguments.
    match unsafe { StartServiceW(service.0, None) } {
        Ok(()) => Ok(()),
        // ERROR_SERVICE_ALREADY_RUNNING
        Err(e) if e.code().0 as u32 == 0x8007_0420 => Ok(()),
        Err(e) => Err(HwError::new(ErrorCode::Failed, format!("starting {name}: {}", e.message()))),
    }
}

/// As [`stop`], for a service that may not be installed: then there is nothing to stop.
pub fn stop_if_present(name: &str, wait: Duration) -> Result<(), HwError> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: the local SCM, connect access only; both handles are closed on drop.
    let present = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .ok()
        .map(Handle)
        .is_some_and(|manager| {
            unsafe { OpenServiceW(manager.0, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) }.map(Handle).is_ok()
        });
    if present {
        stop(name, wait)
    } else {
        Ok(())
    }
}

/// Stops the service `name` and waits up to `wait` for it to have stopped.
pub fn stop(name: &str, wait: Duration) -> Result<(), HwError> {
    let service = open(name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    let mut status = SERVICE_STATUS::default();
    // SAFETY: the handle has SERVICE_STOP. A service already stopped answers with an error that changes nothing.
    let _ = unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if state(&service) == Some(SERVICE_STOPPED.0) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(HwError::new(ErrorCode::Failed, format!("{name} did not stop")))
}

/// `DELETE`, the standard right to remove an object.
const DELETE: u32 = 0x0001_0000;
/// `SERVICE_SID_TYPE_RESTRICTED`: unrestricted, and the token write-restricted to the service's SID.
const SID_TYPE_RESTRICTED: u32 = 3;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn manager(access: u32) -> Result<Handle, HwError> {
    // SAFETY: the local SCM with the access asked for; closed on drop.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map(Handle)
        .map_err(|e| HwError::new(ErrorCode::Failed, format!("the Service Control Manager: {}", e.message())))
}

/// Whether the service `name` exists.
pub fn exists(name: &str) -> Result<bool, HwError> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    let wide = wide(name);
    // SAFETY: `wide` is NUL-terminated; the handle is closed on drop.
    match unsafe { OpenServiceW(manager.0, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) } {
        Ok(service) => {
            drop(Handle(service));
            Ok(true)
        }
        // ERROR_SERVICE_DOES_NOT_EXIST
        Err(e) if e.code().0 as u32 == 0x8007_0424 => Ok(false),
        Err(e) => Err(HwError::new(ErrorCode::Failed, format!("the {name} service: {}", e.message()))),
    }
}

/// The command line the service `name` runs (its `ImagePath`); nothing when there is no such service.
pub fn command_line(name: &str) -> Result<Option<String>, HwError> {
    let failed =
        |e: windows::core::Error| HwError::new(ErrorCode::Failed, format!("the {name} service: {}", e.message()));
    let manager = manager(SC_MANAGER_CONNECT)?;
    let wide = wide(name);
    // SAFETY: `wide` is NUL-terminated; the handle is closed on drop.
    let service = match unsafe { OpenServiceW(manager.0, PCWSTR(wide.as_ptr()), SERVICE_QUERY_CONFIG) } {
        Ok(service) => Handle(service),
        // ERROR_SERVICE_DOES_NOT_EXIST
        Err(e) if e.code().0 as u32 == 0x8007_0424 => return Ok(None),
        Err(e) => return Err(failed(e)),
    };
    let mut needed = 0u32;
    // SAFETY: a size query: no buffer; the call fails with ERROR_INSUFFICIENT_BUFFER and sets `needed`.
    let _ = unsafe { QueryServiceConfigW(service.0, None, 0, &mut needed) };
    if needed == 0 || needed > 64 * 1024 {
        return Err(HwError::new(ErrorCode::Failed, format!("the {name} service's settings could not be read")));
    }
    // 8-aligned for the structure, which its strings follow.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    let config = buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
    // SAFETY: the buffer holds `needed` bytes, aligned for QUERY_SERVICE_CONFIGW.
    unsafe { QueryServiceConfigW(service.0, Some(config), needed, &mut needed) }.map_err(failed)?;
    // SAFETY: the structure was written by the call; its command line points into the buffer, NUL-terminated, or is
    // null.
    let line = unsafe { (*config).lpBinaryPathName };
    if line.is_null() {
        return Ok(Some(String::new()));
    }
    // SAFETY: as above.
    Ok(Some(unsafe { line.to_string() }.unwrap_or_default()))
}

/// Makes the service of `spec` running `program`, or sets an existing one to it (its program, start, account and
/// display name). Returns whether it was made.
pub fn create_or_update(spec: &ServiceSpec, program: &Path) -> Result<bool, HwError> {
    let failed = |what: &str, e: windows::core::Error| {
        HwError::new(ErrorCode::Failed, format!("{what} the {} service: {}", spec.name, e.message()))
    };
    let start = match spec.start {
        Start::Automatic => SERVICE_AUTO_START,
        Start::OnDemand => SERVICE_DEMAND_START,
    };
    let (name, display, command, account) =
        (wide(&spec.name), wide(&spec.display), wide(&spec.command_line(program)), wide(&spec.account));
    if exists(&spec.name)? {
        let service = open(&spec.name, SERVICE_CHANGE_CONFIG)?;
        // SAFETY: an open service with SERVICE_CHANGE_CONFIG; NUL-terminated strings alive for the call; no password
        // (LocalSystem and virtual accounts have none).
        unsafe {
            ChangeServiceConfigW(
                service.0,
                SERVICE_WIN32_OWN_PROCESS,
                start,
                SERVICE_ERROR_NORMAL,
                PCWSTR(command.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR(account.as_ptr()),
                PCWSTR::null(),
                PCWSTR(display.as_ptr()),
            )
        }
        .map_err(|e| failed("setting", e))?;
        return Ok(false);
    }
    let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    // SAFETY: the SCM opened with SC_MANAGER_CREATE_SERVICE; NUL-terminated strings alive for the call; no password.
    let service = unsafe {
        CreateServiceW(
            manager.0,
            PCWSTR(name.as_ptr()),
            PCWSTR(display.as_ptr()),
            SERVICE_QUERY_STATUS,
            SERVICE_WIN32_OWN_PROCESS,
            start,
            SERVICE_ERROR_NORMAL,
            PCWSTR(command.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR(account.as_ptr()),
            PCWSTR::null(),
        )
    }
    .map_err(|e| failed("making", e))?;
    drop(Handle(service));
    Ok(true)
}

/// Sets what an installer's service table does not: the description, the delayed start, the SID type, the
/// privileges its token keeps, and the restarts after a failure (also after it stops with an error of its own).
pub fn configure(spec: &ServiceSpec) -> Result<(), HwError> {
    // SERVICE_START too: setting restart actions needs it.
    let service = open(&spec.name, SERVICE_CHANGE_CONFIG | SERVICE_START)?;
    let set = |level: SERVICE_CONFIG, info: *const std::ffi::c_void, what: &str| {
        // SAFETY: an open service with SERVICE_CHANGE_CONFIG and SERVICE_START; `info` points to the structure of
        // `level`, alive for the call, as are the strings it points to.
        unsafe { ChangeServiceConfig2W(service.0, level, Some(info)) }.map_err(|e| {
            HwError::new(ErrorCode::Failed, format!("setting {what} of the {} service: {}", spec.name, e.message()))
        })
    };
    let mut description = wide(&spec.description);
    let text = SERVICE_DESCRIPTIONW { lpDescription: PWSTR(description.as_mut_ptr()) };
    set(SERVICE_CONFIG_DESCRIPTION, (&text as *const SERVICE_DESCRIPTIONW).cast(), "the description")?;
    let delayed = SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart: BOOL::from(spec.delayed) };
    if spec.start == Start::Automatic {
        set(
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            (&delayed as *const SERVICE_DELAYED_AUTO_START_INFO).cast(),
            "the delayed start",
        )?;
    }
    let sid = SERVICE_SID_INFO {
        dwServiceSidType: match spec.sid {
            SidType::Unrestricted => SERVICE_SID_TYPE_UNRESTRICTED,
            SidType::Restricted => SID_TYPE_RESTRICTED,
        },
    };
    set(SERVICE_CONFIG_SERVICE_SID_INFO, (&sid as *const SERVICE_SID_INFO).cast(), "the SID type")?;
    // A list of strings, each ended by a NUL, the list by one more.
    let mut privileges: Vec<u16> =
        spec.privileges.iter().flat_map(|p| p.encode_utf16().chain(Some(0))).chain(Some(0)).collect();
    let required = SERVICE_REQUIRED_PRIVILEGES_INFOW { pmszRequiredPrivileges: PWSTR(privileges.as_mut_ptr()) };
    set(
        SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
        (&required as *const SERVICE_REQUIRED_PRIVILEGES_INFOW).cast(),
        "the privileges",
    )?;
    let mut actions: Vec<SC_ACTION> =
        spec.restarts.iter().map(|&delay| SC_ACTION { Type: SC_ACTION_RESTART, Delay: delay }).collect();
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: RESET_AFTER_SECONDS,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: actions.len() as u32,
        lpsaActions: if actions.is_empty() { std::ptr::null_mut() } else { actions.as_mut_ptr() },
    };
    set(SERVICE_CONFIG_FAILURE_ACTIONS, (&failure as *const SERVICE_FAILURE_ACTIONSW).cast(), "the restarts")?;
    let flag =
        SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: BOOL::from(!spec.restarts.is_empty()) };
    set(
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        (&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast(),
        "the restarts after an error",
    )
}

/// Removes the service `name` (one that is not there is removed already). The Service Control Manager removes its key
/// with what is stored under it once the service has stopped.
pub fn delete(name: &str) -> Result<(), HwError> {
    if !exists(name)? {
        return Ok(());
    }
    let service = open(name, DELETE)?;
    // SAFETY: an open service with DELETE.
    unsafe { DeleteService(service.0) }
        .map_err(|e| HwError::new(ErrorCode::Failed, format!("removing the {name} service: {}", e.message())))
}
