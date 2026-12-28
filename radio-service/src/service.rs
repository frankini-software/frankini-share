// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The two Windows services of this program: the broker (`FrankiniShareRadio`, LocalSystem, the pipe server) and the
//! AWDL worker (`FrankiniShareAwdl`, its own virtual account), each registered with the Service Control Manager, stopped
//! by it (stop and system shutdown), reporting its state. The installer creates the service;
//! the recovery options it sets make the SCM start it again after a crash.
//!
//! Each learns who it is from the name the Service Control Manager started it under (the first argument of its main
//! function), and reads its registration by that name (`system::registration`): another product's services, registered
//! under their own names, run this same program.

use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use tokio::sync::watch;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

use crate::Backend;

/// How long a stop waits for work still running on the blocking threads.
const LEFTOVERS: std::time::Duration = std::time::Duration::from_secs(1);
/// How long the Service Control Manager is told a stop may take, in milliseconds.
const STOP_HINT: u32 = frankini_share_radio::radio::STOP_TIME.as_millis() as u32 + 3_000;

/// Which service this process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Broker(Backend),
    Worker,
}

impl Role {
    /// This build's own name for the role. The Service Control Manager does not check the name a service of its own
    /// process gives it; the name the service runs under comes to `service_main`.
    fn name(self) -> &'static str {
        match self {
            Role::Broker(_) => frankini_share_radio::flavor::BROKER_SERVICE,
            Role::Worker => frankini_share_radio::sid::WORKER_SERVICE,
        }
    }
}

/// The name the service was started under: the first argument of its main function.
///
/// # Safety
/// `argv` holds `argc` NUL-terminated strings, as the Service Control Manager passes them.
unsafe fn started_as(argc: u32, argv: *mut PWSTR) -> Option<String> {
    if argc == 0 || argv.is_null() {
        return None;
    }
    // SAFETY: the first of `argc` valid strings.
    unsafe { (*argv).to_string() }.ok()
}

/// What the dispatcher's thread needs: the role chosen on the command line, the stop signal, the status handle.
struct Shared {
    role: Role,
    stop: watch::Sender<bool>,
    status: Mutex<Option<isize>>,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

fn report(state: SERVICE_STATUS_CURRENT_STATE, exit: u32, wait_ms: u32) {
    let Some(shared) = SHARED.get() else { return };
    let Some(handle) = *shared.status.lock().unwrap_or_else(|p| p.into_inner()) else { return };
    let accepted = if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_ms,
    };
    // SAFETY: the handle came from RegisterServiceCtrlHandlerExW and stays valid for the life of the service.
    let _ = unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(handle as *mut c_void), &status) };
}

unsafe extern "system" fn control(code: u32, _kind: u32, _data: *mut c_void, _context: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report(SERVICE_STOP_PENDING, 0, STOP_HINT);
            if let Some(shared) = SHARED.get() {
                let _ = shared.stop.send(true);
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => ERROR_CALL_NOT_IMPLEMENTED.0,
    }
}

unsafe extern "system" fn service_main(argc: u32, argv: *mut PWSTR) {
    let Some(shared) = SHARED.get() else { return };
    // SAFETY: the arguments as the Service Control Manager passes them.
    let started = unsafe { started_as(argc, argv) }.unwrap_or_else(|| shared.role.name().to_string());
    let name: Vec<u16> = started.encode_utf16().chain(Some(0)).collect();
    // SAFETY: `name` is NUL-terminated and alive for the call; `control` has the handler signature.
    let Ok(handle) = (unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(control), None) }) else {
        return;
    };
    *shared.status.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle.0 as isize);
    report(SERVICE_START_PENDING, 0, 5_000);
    let exit = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
        Ok(runtime) => {
            let stop = shared.stop.subscribe();
            let result = runtime.block_on(async {
                let folder = crate::program_folder()?;
                match shared.role {
                    Role::Broker(backend) => {
                        let registration = frankini_share_radio::system::registration::load(&started, &folder)?;
                        let radio = crate::make_radio(backend, &registration)?;
                        report(SERVICE_RUNNING, 0, 0);
                        let served = crate::serve(radio.clone(), true, stop, &registration).await;
                        radio.shut_down(frankini_share_radio::radio::STOP_TIME).await;
                        served
                    }
                    Role::Worker => {
                        let names = frankini_share_radio::system::registration::load_for_worker(&started, &folder)?;
                        report(SERVICE_RUNNING, 0, 0);
                        crate::run_worker(&names, stop).await
                    }
                }
            });
            // The worker's parts end inside its session. What may still run on the blocking threads is stick work
            // the session no longer waits for, such as a bring-up the broker gave up on: it cannot be cancelled and
            // may take a minute, and a stop that waited for it would keep the service stopping all that while, so the
            // broker could not start the next worker. It is left to end with the process, which closes the stick;
            // the next bring-up powers off a chip it finds on before powering it on. The broker leaves there what its
            // own stop did not wait for either (`Radio::shut_down`), so that an installer never waits for it.
            runtime.shutdown_timeout(LEFTOVERS);
            match result {
                Ok(()) => 0,
                // ERROR_SERVICE_SPECIFIC_ERROR: the SCM counts it as a failure and applies the recovery actions.
                Err(_) => 1066,
            }
        }
        Err(_) => 1066,
    };
    report(SERVICE_STOPPED, exit, 0);
}

/// Hands this thread to the Service Control Manager until the service stops.
pub fn run(role: Role) -> std::io::Result<()> {
    let (stop, _) = watch::channel(false);
    let _ = SHARED.set(Shared { role, stop, status: Mutex::new(None) });
    let mut name: Vec<u16> = role.name().encode_utf16().chain(Some(0)).collect();
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(name.as_mut_ptr()), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR::null(), lpServiceProc: None },
    ];
    // SAFETY: the table is NUL-terminated and, with `name`, outlives the call, which returns when the service stops.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(std::io::Error::other)
}
