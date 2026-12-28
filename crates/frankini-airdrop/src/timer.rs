// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Timer resolution for this process. Windows wakes sleeping threads on its clock tick, 15.6 ms unless a process
//! asks for finer; AWDL's timers (a MIF in the middle of every 64 TU slot, data only inside shared slots) need
//! about a millisecond. Since Windows 10 version 2004 the request applies to the calling process only, and it
//! ends with [`FineTimer`] or with the process. Since Windows 11 the system may ignore it while the process has
//! no visible window (minimized or covered console): the process opts out of that power throttling
//! (`PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION`), for itself only.

/// A 1 ms timer resolution for this process while it lives.
pub struct FineTimer {
    #[cfg(windows)]
    active: bool,
    /// Whether the process opted out of Windows 11 ignoring the request while it is not visible.
    #[cfg(windows)]
    kept_unthrottled: bool,
}

#[cfg(windows)]
#[link(name = "winmm")]
extern "system" {
    fn timeBeginPeriod(period: u32) -> u32;
    fn timeEndPeriod(period: u32) -> u32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn SetProcessInformation(process: isize, class: i32, information: *const core::ffi::c_void, size: u32) -> i32;
}

/// `PROCESS_POWER_THROTTLING_STATE` and its constants (processthreadsapi.h).
#[cfg(windows)]
#[repr(C)]
struct PowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}
#[cfg(windows)]
const PROCESS_POWER_THROTTLING: i32 = 4;
#[cfg(windows)]
const POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
#[cfg(windows)]
const POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: u32 = 0x4;

/// Keeps this process's timer resolution request honoured while it has no visible window: the throttling
/// controlled, and off. Returns whether Windows took it.
#[cfg(windows)]
fn keep_timer_resolution() -> bool {
    let state = PowerThrottlingState {
        version: POWER_THROTTLING_CURRENT_VERSION,
        control_mask: POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
        state_mask: 0,
    };
    // SAFETY: passes a pointer to a local structure of the documented size for this class.
    unsafe {
        SetProcessInformation(
            GetCurrentProcess(),
            PROCESS_POWER_THROTTLING,
            &state as *const PowerThrottlingState as *const core::ffi::c_void,
            std::mem::size_of::<PowerThrottlingState>() as u32,
        ) != 0
    }
}

impl FineTimer {
    /// Asks for 1 ms. Whether Windows granted it is in [`FineTimer::active`].
    pub fn request() -> FineTimer {
        #[cfg(windows)]
        {
            let kept = keep_timer_resolution();
            // SAFETY: takes a number and returns a status; no memory is shared.
            let status = unsafe { timeBeginPeriod(1) };
            FineTimer { active: status == 0, kept_unthrottled: kept }
        }
        #[cfg(not(windows))]
        FineTimer {}
    }

    /// Whether the request stays honoured while the process has no visible window.
    pub fn unthrottled(&self) -> bool {
        #[cfg(windows)]
        return self.kept_unthrottled;
        #[cfg(not(windows))]
        false
    }

    pub fn active(&self) -> bool {
        #[cfg(windows)]
        return self.active;
        #[cfg(not(windows))]
        false
    }
}

impl Drop for FineTimer {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.active {
            // SAFETY: as in `request`; ends the period it began.
            unsafe {
                timeEndPeriod(1);
            }
        }
    }
}
