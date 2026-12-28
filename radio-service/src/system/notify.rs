// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! USB arrivals and removals, from the Configuration Manager (`CM_Register_Notification`, the service-friendly form
//! of device notifications: no window needed). Every arrival or removal of a USB device calls `changed`; the radio
//! then reads the sticks again, which is cheap and keeps one way of knowing the truth.
//!
//! Windows calls the callback on its own thread pool; `changed` must return quickly (it only wakes a task).

use std::ffi::c_void;

use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Register_Notification, CM_Unregister_Notification, CM_NOTIFY_ACTION, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL,
    CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL, CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER, CM_NOTIFY_FILTER_0,
    CM_NOTIFY_FILTER_0_0, CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CR_SUCCESS, HCMNOTIFICATION,
};
use windows::Win32::Devices::Usb::GUID_DEVINTERFACE_USB_DEVICE;

use crate::hardware::HwError;
use crate::protocol::ErrorCode;

type Changed = Box<dyn Fn() + Send + Sync>;

/// A registration; it ends when dropped.
pub struct Watch {
    handle: HCMNOTIFICATION,
    /// Kept alive for the callback, which receives its address.
    _changed: Box<Changed>,
}

// SAFETY: the notification handle is an opaque registration usable from any thread; the closure is Send + Sync.
unsafe impl Send for Watch {}
unsafe impl Sync for Watch {}

unsafe extern "system" fn callback(
    _handle: HCMNOTIFICATION,
    context: *const c_void,
    action: CM_NOTIFY_ACTION,
    _data: *const CM_NOTIFY_EVENT_DATA,
    _size: u32,
) -> u32 {
    if action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL || action == CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL {
        // SAFETY: `context` is the address of the boxed closure owned by the Watch, which unregisters before it is
        // dropped (CM_Unregister_Notification waits for callbacks in progress).
        let changed = unsafe { &*(context as *const Changed) };
        changed();
    }
    0
}

/// Calls `changed` on every USB arrival and removal until the watch is dropped.
pub fn watch(changed: impl Fn() + Send + Sync + 'static) -> Result<Watch, HwError> {
    let changed: Box<Changed> = Box::new(Box::new(changed));
    let filter = CM_NOTIFY_FILTER {
        cbSize: std::mem::size_of::<CM_NOTIFY_FILTER>() as u32,
        Flags: 0,
        FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
        Reserved: 0,
        u: CM_NOTIFY_FILTER_0 { DeviceInterface: CM_NOTIFY_FILTER_0_0 { ClassGuid: GUID_DEVINTERFACE_USB_DEVICE } },
    };
    let mut handle = HCMNOTIFICATION::default();
    let context = &*changed as *const Changed as *const c_void;
    // SAFETY: the filter is complete; the context outlives the registration (see `callback`).
    let status = unsafe { CM_Register_Notification(&filter, Some(context), Some(callback), &mut handle) };
    if status != CR_SUCCESS {
        return Err(HwError::new(
            ErrorCode::Failed,
            format!("device notifications: Configuration Manager error {}", status.0),
        ));
    }
    Ok(Watch { handle, _changed: changed })
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: the handle came from CM_Register_Notification; this waits for running callbacks, so the closure is
        // not used after it is freed.
        let _ = unsafe { CM_Unregister_Notification(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_watch_registers_without_rights_and_ends_cleanly() {
        let watch = watch(|| {}).unwrap();
        drop(watch);
    }
}
