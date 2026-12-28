// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The board's serial port on Windows: the USB Serial/JTAG's CDC interface (`MI_00`, on Windows' own usbser
//! driver), found by the board's device instance and opened by its interface path, binary, without flow control
//! and without raising DTR or RTS (the chip resets, or enters its download mode, on their changes).
//!
//! Opening and setting up the port ([`open_serial`]) is apart from driving it ([`Port::from_handle`]): a process
//! that may not open the port by its name (the radio service's worker) drives a handle another one opened and handed
//! to it with read and write access only.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Mutex;

use windows_sys::core::GUID;
use windows_sys::Win32::Devices::Communication::{
    GetCommState, PurgeComm, SetCommState, SetCommTimeouts, SetupComm, COMMTIMEOUTS, DCB, PURGE_RXCLEAR, PURGE_TXCLEAR,
};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Device_IDW, CM_Get_Parent, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
    SetupDiGetDeviceInterfaceDetailW, CR_SUCCESS, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_IO_PENDING, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

const GUID_DEVINTERFACE_COMPORT: GUID = GUID::from_u128(0x86e0d1e0_8089_11d0_9ce4_08003e301f73);

/// How long a read waits for the first byte.
pub const READ_WAIT_MS: u32 = 20;

pub struct Port {
    handle: OwnedHandle,
    read_event: HANDLE,
    write_event: HANDLE,
    reading: Mutex<()>,
    writing: Mutex<()>,
}

// The handles are used through the Win32 calls only, each direction under its own lock.
unsafe impl Send for Port {}
unsafe impl Sync for Port {}

fn text(buf: &[u16]) -> String {
    String::from_utf16_lossy(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(buf.len())])
}

/// The device instance id of a device node.
fn instance_of(node: u32) -> Option<String> {
    let mut id = [0u16; 512];
    // SAFETY: the buffer is as long as said.
    let status = unsafe { CM_Get_Device_IDW(node, id.as_mut_ptr(), id.len() as u32, 0) };
    (status == CR_SUCCESS).then(|| text(&id))
}

/// The interface path of the serial port of the device `instance` (the board's composite device, or its serial
/// interface itself).
fn path_of(instance: &str) -> Result<Vec<u16>, String> {
    // SAFETY: SetupAPI enumeration; every buffer passed is sized as said and the list is destroyed at the end.
    unsafe {
        let set = SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_COMPORT,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        );
        if set == INVALID_HANDLE_VALUE as isize {
            return Err(format!("cannot list serial ports (error {})", GetLastError()));
        }
        let mut found = None;
        for index in 0.. {
            let mut interface: SP_DEVICE_INTERFACE_DATA = std::mem::zeroed();
            interface.cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
            if SetupDiEnumDeviceInterfaces(set, std::ptr::null(), &GUID_DEVINTERFACE_COMPORT, index, &mut interface)
                == 0
            {
                break;
            }
            // The detail: a u32-aligned buffer holding the cbSize field and the path after it.
            let mut detail = vec![0u32; 1024];
            let head = detail.as_mut_ptr().cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
            (*head).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            let mut device: SP_DEVINFO_DATA = std::mem::zeroed();
            device.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
            let size = (detail.len() * 4) as u32;
            if SetupDiGetDeviceInterfaceDetailW(set, &interface, head, size, std::ptr::null_mut(), &mut device) == 0 {
                continue;
            }
            let mut parent = 0u32;
            let parent = (CM_Get_Parent(&mut parent, device.DevInst, 0) == CR_SUCCESS).then_some(parent);
            let ours = [Some(device.DevInst), parent]
                .into_iter()
                .flatten()
                .filter_map(instance_of)
                .any(|id| id.eq_ignore_ascii_case(instance));
            if ours {
                let offset = std::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
                let start = detail.as_ptr().cast::<u8>().add(offset).cast::<u16>();
                let units = std::slice::from_raw_parts(start, (size as usize - offset) / 2);
                let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
                found = Some(units[..end].to_vec());
                break;
            }
        }
        SetupDiDestroyDeviceInfoList(set);
        found
            .ok_or_else(|| "the board's serial port is not there (is it plugged in, on Windows' serial driver?)".into())
    }
}

/// Opens the serial port of the board whose device instance is `instance`, for overlapped reads and writes, and
/// sets it up: binary, no flow control, DTR and RTS low, reads that return what is there after [`READ_WAIT_MS`],
/// both buffers emptied.
pub fn open_serial(instance: &str) -> Result<OwnedHandle, String> {
    let mut path = path_of(instance)?;
    path.push(0);
    // SAFETY: the path is NUL-terminated; the handle created is owned from here on; the structures passed are
    // sized as the calls want.
    unsafe {
        let raw = CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        );
        if raw == INVALID_HANDLE_VALUE {
            return Err(match GetLastError() {
                5 => "the board's serial port is open elsewhere, or not allowed to this account".to_string(),
                e => format!("cannot open the board's serial port (error {e})"),
            });
        }
        let owned = OwnedHandle::from_raw_handle(raw);
        let handle = owned.as_raw_handle() as HANDLE;
        SetupComm(handle, 1 << 20, 1 << 16);
        let mut dcb: DCB = std::mem::zeroed();
        dcb.DCBlength = std::mem::size_of::<DCB>() as u32;
        if GetCommState(handle, &mut dcb) == 0 {
            return Err(format!("cannot read the serial port's settings (error {})", GetLastError()));
        }
        // fBinary only: no parity check, no flow control, DTR and RTS held low. The baud rate means nothing on a USB
        // link.
        dcb.BaudRate = 115_200;
        dcb._bitfield = 1;
        dcb.ByteSize = 8;
        dcb.Parity = 0;
        dcb.StopBits = 0;
        if SetCommState(handle, &dcb) == 0 {
            return Err(format!("cannot set the serial port's settings (error {})", GetLastError()));
        }
        // A read returns as soon as bytes are there, or after READ_WAIT_MS with none.
        let timeouts = COMMTIMEOUTS {
            ReadIntervalTimeout: u32::MAX,
            ReadTotalTimeoutMultiplier: u32::MAX,
            ReadTotalTimeoutConstant: READ_WAIT_MS,
            WriteTotalTimeoutMultiplier: 0,
            WriteTotalTimeoutConstant: 5000,
        };
        if SetCommTimeouts(handle, &timeouts) == 0 {
            return Err(format!("cannot set the serial port's timeouts (error {})", GetLastError()));
        }
        PurgeComm(handle, PURGE_RXCLEAR | PURGE_TXCLEAR);
        Ok(owned)
    }
}

impl Port {
    /// Opens and sets up the serial port of the board whose device instance is `instance`.
    pub fn open(instance: &str) -> Result<Port, String> {
        Port::from_handle(open_serial(instance)?)
    }

    /// Drives a port [`open_serial`] opened and set up, possibly in another process: only reads and writes.
    pub fn from_handle(handle: OwnedHandle) -> Result<Port, String> {
        // SAFETY: the events created here are owned by the Port and closed in Drop.
        let (read_event, write_event) = unsafe {
            (
                CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()),
                CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()),
            )
        };
        let port = Port { handle, read_event, write_event, reading: Mutex::new(()), writing: Mutex::new(()) };
        if port.read_event.is_null() || port.write_event.is_null() {
            return Err("cannot create the serial port's I/O events".into());
        }
        Ok(port)
    }

    fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle() as HANDLE
    }

    /// Up to `buf.len()` bytes; 0 when none came within [`READ_WAIT_MS`].
    pub fn read_some(&self, buf: &mut [u8]) -> Result<usize, String> {
        let _guard = self.reading.lock().map_err(|_| "the serial reader failed before")?;
        // SAFETY: the OVERLAPPED and the buffer outlive the operation, which is waited for before returning.
        unsafe {
            let mut overlapped: OVERLAPPED = std::mem::zeroed();
            overlapped.hEvent = self.read_event;
            let mut n = 0u32;
            if ReadFile(self.raw(), buf.as_mut_ptr(), buf.len() as u32, &mut n, &mut overlapped) == 0 {
                let error = GetLastError();
                if error != ERROR_IO_PENDING {
                    return Err(format!("reading from the board failed (error {error})"));
                }
                if GetOverlappedResult(self.raw(), &overlapped, &mut n, 1) == 0 {
                    return Err(format!("reading from the board failed (error {})", GetLastError()));
                }
            }
            Ok(n as usize)
        }
    }

    /// Writes all of `data`, one message or several, without another write in between.
    pub fn write_all(&self, mut data: &[u8]) -> Result<(), String> {
        let _guard = self.writing.lock().map_err(|_| "the serial writer failed before")?;
        while !data.is_empty() {
            // SAFETY: as in read_some.
            let n = unsafe {
                let mut overlapped: OVERLAPPED = std::mem::zeroed();
                overlapped.hEvent = self.write_event;
                let mut n = 0u32;
                if WriteFile(self.raw(), data.as_ptr(), data.len() as u32, &mut n, &mut overlapped) == 0 {
                    let error = GetLastError();
                    if error != ERROR_IO_PENDING {
                        return Err(format!("writing to the board failed (error {error})"));
                    }
                    if GetOverlappedResult(self.raw(), &overlapped, &mut n, 1) == 0 {
                        return Err(format!("writing to the board failed (error {})", GetLastError()));
                    }
                }
                n as usize
            };
            if n == 0 {
                return Err("writing to the board timed out".into());
            }
            data = &data[n..];
        }
        Ok(())
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        // SAFETY: the events were created in from_handle() and are closed once; the port's handle closes itself.
        unsafe {
            if !self.read_event.is_null() {
                CloseHandle(self.read_event);
            }
            if !self.write_event.is_null() {
                CloseHandle(self.write_event);
            }
        }
    }
}
