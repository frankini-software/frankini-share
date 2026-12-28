// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The chip on USB: its Wi-Fi interface and endpoints, found in the USB descriptors as rtw88's `rtw_usb_parse`
//! finds them (no fixed interface or endpoint numbers), and register access through Realtek's vendor request
//! (`0x05`: the address in `wValue`, the value little-endian).
//!
//! The access follows Realtek's rtw88 driver for Linux (usb.c, usb.h; Copyright (c) 2018-2019 Realtek
//! Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause), with its quirk for the 8822B: after
//! an access to the always-on section (0x00-0xff, 0x1000-0x10ff) the access's first byte is written to 0x4e0.

use std::time::Duration;

use nusb::descriptors::TransferType;
use nusb::transfer::{Bulk, ControlIn, ControlOut, ControlType, Direction, Out, Recipient};
use std::sync::mpsc::SyncSender;

use nusb::{Device, Interface, MaybeFuture, Speed};

use super::reg;

const REGISTER_REQUEST: u8 = 0x05;
const READ_TIMEOUT: Duration = Duration::from_millis(1000);
const WRITE_TIMEOUT: Duration = Duration::from_millis(500);
/// The most bulk OUT endpoints rtw88 maps queues to.
const MAX_OUT: usize = 4;
/// How many reads [`Chip::poll`] makes at most (rtw88's `check_hw_ready`: 1000 tries).
const POLL_TRIES: u32 = 1000;

/// What an endpoint of the interface is, as far as the driver cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    BulkIn,
    BulkOut,
    InterruptIn,
    Other,
}

/// The endpoints of the Wi-Fi interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub interface: u8,
    /// Where the chip sends received frames and its reports.
    pub bulk_in: u8,
    pub interrupt_in: Option<u8>,
    /// The bulk OUT endpoints in descriptor order: rtw88's `out_ep[]`, which the queue mapping indexes.
    pub bulk_out: Vec<u8>,
}

impl Endpoints {
    /// The endpoints of one interface (its address and kind each), as rtw88 reads them: one bulk IN, at most one
    /// interrupt IN, one to four bulk OUT.
    pub fn parse(interface: u8, endpoints: &[(u8, Kind)]) -> Result<Endpoints, String> {
        let mut bulk_in = None;
        let mut interrupt_in = None;
        let mut bulk_out = Vec::new();
        for &(address, kind) in endpoints {
            match kind {
                Kind::BulkIn if bulk_in.is_some() => {
                    return Err("the interface has more than one bulk IN endpoint".into())
                }
                Kind::BulkIn => bulk_in = Some(address),
                Kind::InterruptIn if interrupt_in.is_some() => {
                    return Err("the interface has more than one interrupt IN endpoint".into())
                }
                Kind::InterruptIn => interrupt_in = Some(address),
                Kind::BulkOut if bulk_out.len() >= MAX_OUT => {
                    return Err("the interface has more than four bulk OUT endpoints".into())
                }
                Kind::BulkOut => bulk_out.push(address),
                Kind::Other => {}
            }
        }
        let bulk_in = bulk_in.ok_or("the interface has no bulk IN endpoint")?;
        if bulk_out.is_empty() {
            return Err("the interface has no bulk OUT endpoint".into());
        }
        Ok(Endpoints { interface, bulk_in, interrupt_in, bulk_out })
    }

    /// The vendor-specific interface of `device` with bulk endpoints both ways (the Wi-Fi function), from the
    /// active configuration's first alternate settings.
    pub fn of_device(device: &Device) -> Result<Endpoints, String> {
        let configuration =
            device.active_configuration().map_err(|e| format!("cannot read the USB configuration: {e}"))?;
        let mut last_error = String::from("no vendor-specific interface");
        for interface in configuration.interfaces() {
            let Some(setting) = interface.alt_settings().find(|s| s.alternate_setting() == 0) else { continue };
            if setting.class() != 0xff {
                continue;
            }
            let endpoints: Vec<(u8, Kind)> = setting
                .endpoints()
                .map(|e| {
                    let kind = match (e.transfer_type(), e.direction()) {
                        (TransferType::Bulk, Direction::In) => Kind::BulkIn,
                        (TransferType::Bulk, Direction::Out) => Kind::BulkOut,
                        (TransferType::Interrupt, Direction::In) => Kind::InterruptIn,
                        _ => Kind::Other,
                    };
                    (e.address(), kind)
                })
                .collect();
            match Endpoints::parse(interface.interface_number(), &endpoints) {
                Ok(found) => return Ok(found),
                Err(e) => last_error = format!("interface {}: {e}", interface.interface_number()),
            }
        }
        Err(format!("the stick has no Wi-Fi interface ({last_error})"))
    }
}

/// The bus speed, which sets the RX DMA burst and the USB PHY parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbSpeed {
    High,
    Super,
    /// Full speed or unknown.
    Other,
}

/// The Wi-Fi part of an RTL8822B stick.
pub struct Chip {
    pub(crate) interface: Interface,
    pub endpoints: Endpoints,
    pub speed: UsbSpeed,
    /// The sending thread that owns the bulk OUT endpoints once a radio runs; the chip's own packets (H2C) then go
    /// through it.
    route: std::sync::Mutex<Option<SyncSender<OutJob>>>,
    /// Control requests sent so far (register reads and writes), to count what a step costs.
    requests: std::sync::atomic::AtomicU64,
    /// The control requests since [`Chip::start_trace`], while tracing.
    trace: std::sync::Mutex<Option<Vec<Request>>>,
}

/// One control request as traced: its register, when it started and how long it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub address: u32,
    pub began: std::time::Instant,
    pub took: Duration,
}

/// What the thread that owns the bulk OUT endpoints sends: a frame, or a packet of the chip's own with the
/// channel its outcome goes back on.
pub enum OutJob {
    Frame(crate::stick::Outgoing),
    Raw { address: u8, packet: Vec<u8>, done: SyncSender<Result<(), String>> },
}

/// Waits `time`. Below 2 ms the wait spins on the clock: rtw88's `udelay`s are microseconds long, and a thread's
/// sleep on Windows lasts until the next timer tick (up to 15.6 ms) however short it was asked to be.
pub fn delay(time: Duration) {
    if time >= Duration::from_millis(2) {
        std::thread::sleep(time);
        return;
    }
    let until = std::time::Instant::now() + time;
    while std::time::Instant::now() < until {
        std::hint::spin_loop();
    }
}

/// Whether rtw88 follows an access to `address` with the write to 0x4e0.
pub fn in_on_section(address: u32) -> bool {
    address <= 0xff || (0x1000..=0x10ff).contains(&address)
}

impl Chip {
    /// Finds the Wi-Fi interface in the descriptors and claims it (it must be on WinUSB).
    pub fn claim(device: &Device) -> Result<Chip, String> {
        let endpoints = Endpoints::of_device(device)?;
        let interface = device
            .claim_interface(endpoints.interface)
            .wait()
            .map_err(|e| format!("cannot claim the Wi-Fi interface {} (is it on WinUSB?): {e}", endpoints.interface))?;
        let speed = match device.speed() {
            Some(Speed::High) => UsbSpeed::High,
            Some(Speed::Super) | Some(Speed::SuperPlus) => UsbSpeed::Super,
            _ => UsbSpeed::Other,
        };
        Ok(Chip {
            interface,
            endpoints,
            speed,
            route: std::sync::Mutex::new(None),
            requests: Default::default(),
            trace: Default::default(),
        })
    }

    fn on_section_sync(&self, address: u32, first_byte: u8) -> Result<(), String> {
        if !in_on_section(address) {
            return Ok(());
        }
        self.raw_write(reg::REG_ON_SECTION_SYNC, &[first_byte])
    }

    /// Starts recording every control request.
    pub fn start_trace(&self) {
        if let Ok(mut trace) = self.trace.lock() {
            *trace = Some(Vec::with_capacity(256));
        }
    }

    /// The requests recorded since [`Chip::start_trace`], and recording stops.
    pub fn take_trace(&self) -> Vec<Request> {
        self.trace.lock().ok().and_then(|mut t| t.take()).unwrap_or_default()
    }

    fn note(&self, address: u32, began: std::time::Instant) {
        let took = began.elapsed();
        if let Ok(mut trace) = self.trace.lock() {
            if let Some(trace) = trace.as_mut() {
                trace.push(Request { address, began, took });
            }
        }
    }

    /// The control requests sent so far.
    pub fn requests(&self) -> u64 {
        self.requests.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn raw_write(&self, address: u32, data: &[u8]) -> Result<(), String> {
        self.requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let request = ControlOut {
            control_type: ControlType::Vendor,
            recipient: Recipient::Device,
            request: REGISTER_REQUEST,
            value: (address & 0xffff) as u16,
            index: 0,
            data,
        };
        let began = std::time::Instant::now();
        let done =
            self.interface.control_out(request, WRITE_TIMEOUT).wait().map_err(|e| format!("write {address:04x}: {e}"));
        self.note(address, began);
        done
    }

    pub fn read(&self, address: u32, length: u16) -> Result<Vec<u8>, String> {
        self.requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let request = ControlIn {
            control_type: ControlType::Vendor,
            recipient: Recipient::Device,
            request: REGISTER_REQUEST,
            value: (address & 0xffff) as u16,
            index: 0,
            length,
        };
        let began = std::time::Instant::now();
        let bytes =
            self.interface.control_in(request, READ_TIMEOUT).wait().map_err(|e| format!("read {address:04x}: {e}"));
        self.note(address, began);
        let bytes = bytes?;
        if bytes.len() != usize::from(length) {
            return Err(format!("read {address:04x}: {} bytes instead of {length}", bytes.len()));
        }
        self.on_section_sync(address, bytes[0])?;
        Ok(bytes)
    }

    pub fn write(&self, address: u32, data: &[u8]) -> Result<(), String> {
        self.raw_write(address, data)?;
        self.on_section_sync(address, data.first().copied().unwrap_or(0))
    }

    pub fn read8(&self, address: u32) -> Result<u8, String> {
        Ok(self.read(address, 1)?[0])
    }

    pub fn read16(&self, address: u32) -> Result<u16, String> {
        let b = self.read(address, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn read32(&self, address: u32) -> Result<u32, String> {
        let b = self.read(address, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn write8(&self, address: u32, value: u8) -> Result<(), String> {
        self.write(address, &[value])
    }

    pub fn write16(&self, address: u32, value: u16) -> Result<(), String> {
        self.write(address, &value.to_le_bytes())
    }

    pub fn write32(&self, address: u32, value: u32) -> Result<(), String> {
        self.write(address, &value.to_le_bytes())
    }

    /// The `mask` bits of a 32-bit register, shifted down.
    pub fn read32_mask(&self, address: u32, mask: u32) -> Result<u32, String> {
        Ok((self.read32(address)? & mask) >> mask.trailing_zeros())
    }

    /// Sets the `mask` bits of a 32-bit register to `value` (shifted into the mask); a whole-word mask writes
    /// without reading.
    pub fn write32_mask(&self, address: u32, mask: u32, value: u32) -> Result<(), String> {
        if mask == 0xffff_ffff {
            return self.write32(address, value);
        }
        let old = self.read32(address)?;
        self.write32(address, (old & !mask) | ((value << mask.trailing_zeros()) & mask))
    }

    pub fn write8_mask(&self, address: u32, mask: u8, value: u8) -> Result<(), String> {
        let old = self.read8(address)?;
        self.write8(address, (old & !mask) | ((value << mask.trailing_zeros()) & mask))
    }

    pub fn set8(&self, address: u32, bits: u8) -> Result<(), String> {
        let v = self.read8(address)?;
        self.write8(address, v | bits)
    }

    pub fn clear8(&self, address: u32, bits: u8) -> Result<(), String> {
        let v = self.read8(address)?;
        self.write8(address, v & !bits)
    }

    pub fn set16(&self, address: u32, bits: u16) -> Result<(), String> {
        let v = self.read16(address)?;
        self.write16(address, v | bits)
    }

    pub fn set32(&self, address: u32, bits: u32) -> Result<(), String> {
        let v = self.read32(address)?;
        self.write32(address, v | bits)
    }

    pub fn clear32(&self, address: u32, bits: u32) -> Result<(), String> {
        let v = self.read32(address)?;
        self.write32(address, v & !bits)
    }

    /// Waits until the `mask` bits of a 32-bit register (shifted down) equal `target` (rtw88's `check_hw_ready`).
    pub fn poll(&self, address: u32, mask: u32, target: u32) -> Result<bool, String> {
        for _ in 0..POLL_TRIES {
            if self.read32_mask(address, mask)? == target {
                return Ok(true);
            }
            delay(Duration::from_micros(10));
        }
        Ok(false)
    }

    /// A bulk OUT endpoint of the interface.
    pub fn bulk_out(&self, address: u8) -> Result<nusb::Endpoint<Bulk, Out>, String> {
        self.interface.endpoint::<Bulk, Out>(address).map_err(|e| format!("cannot open endpoint {address:02x}: {e}"))
    }

    /// Sends `packet` on bulk OUT `address` and waits for it, ending a transfer of whole USB packets with a
    /// zero-length packet (rtw88's `URB_ZERO_PACKET`).
    pub fn send_bulk(&self, address: u8, packet: Vec<u8>) -> Result<(), String> {
        let route = self.route.lock().map_err(|_| "the route lock is poisoned")?.clone();
        if let Some(route) = route {
            let (done, outcome) = std::sync::mpsc::sync_channel(1);
            route.send(OutJob::Raw { address, packet, done }).map_err(|_| "the sending thread has ended")?;
            return outcome.recv_timeout(Duration::from_secs(5)).map_err(|_| "the sending thread did not send")?;
        }
        let mut endpoint = self.bulk_out(address)?;
        let whole = packet.len().is_multiple_of(endpoint.max_packet_size());
        endpoint.submit(packet.into());
        let done = endpoint.wait_next_complete(Duration::from_secs(2)).ok_or("a bulk transfer was not taken in 2 s")?;
        done.status.map_err(|e| format!("a bulk transfer failed: {e}"))?;
        if whole {
            endpoint.submit(Vec::<u8>::new().into());
            let done = endpoint
                .wait_next_complete(Duration::from_secs(2))
                .ok_or("the end of a bulk transfer was not taken in 2 s")?;
            done.status.map_err(|e| format!("the end of a bulk transfer failed: {e}"))?;
        }
        Ok(())
    }

    /// Hands the bulk OUT endpoints' packets to the thread that owns them (`Some`), or takes them back (`None`).
    pub fn route_out(&self, route: Option<SyncSender<OutJob>>) {
        if let Ok(mut current) = self.route.lock() {
            *current = route;
        }
    }

    /// Writes a USB 3 PHY register (rtw88's `rtw_usb_phy_write` at super speed).
    pub fn usb3_phy_write(&self, address: u8, data: u16) -> Result<(), String> {
        self.write8(reg::REG_USB3_PHY_DAT_L, (data & 0xff) as u8)?;
        self.write8(reg::REG_USB3_PHY_DAT_H, (data >> 8) as u8)?;
        self.write8(reg::REG_USB3_PHY_ADR, address | reg::BIT_USB3_PHY_ADR_WR)
    }

    /// Reads the LTE coexistence block's indirect register `offset`.
    pub fn ltecoex_read(&self, offset: u16) -> Result<u32, String> {
        if !self.poll(reg::LTECOEX_ACCESS_CTRL, reg::LTECOEX_READY, 1)? {
            return Err("the LTE coexistence registers are not ready".into());
        }
        self.write32(reg::LTECOEX_ACCESS_CTRL, 0x800f_0000 | u32::from(offset))?;
        self.read32(reg::LTECOEX_READ_DATA)
    }

    pub fn ltecoex_write(&self, offset: u16, value: u32) -> Result<(), String> {
        if !self.poll(reg::LTECOEX_ACCESS_CTRL, reg::LTECOEX_READY, 1)? {
            return Err("the LTE coexistence registers are not ready".into());
        }
        self.write32(reg::LTECOEX_WRITE_DATA, value)?;
        self.write32(reg::LTECOEX_ACCESS_CTRL, 0xc00f_0000 | u32::from(offset))
    }

    /// Sets the `mask` bits of an indirect LTE coexistence register (rtw88's `rtw_coex_write_indirect_reg`).
    pub fn ltecoex_write_mask(&self, offset: u16, mask: u32, value: u32) -> Result<(), String> {
        let old = self.ltecoex_read(offset)?;
        self.ltecoex_write(offset, (old & !mask) | ((value << mask.trailing_zeros()) & mask))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_come_from_the_descriptors_in_their_order() {
        // An RTL8812BU as Linux lists it: bulk IN 0x84, OUT 0x05, 0x06, 0x07, 0x09, interrupt IN 0x88.
        let found = Endpoints::parse(
            0,
            &[
                (0x84, Kind::BulkIn),
                (0x05, Kind::BulkOut),
                (0x06, Kind::BulkOut),
                (0x07, Kind::BulkOut),
                (0x88, Kind::InterruptIn),
                (0x09, Kind::BulkOut),
            ],
        )
        .unwrap();
        assert_eq!(found.bulk_in, 0x84);
        assert_eq!(found.interrupt_in, Some(0x88));
        assert_eq!(found.bulk_out, vec![0x05, 0x06, 0x07, 0x09]);
    }

    #[test]
    fn interfaces_rtw88_refuses_are_refused() {
        assert!(Endpoints::parse(0, &[(0x05, Kind::BulkOut)]).is_err(), "no bulk IN");
        assert!(Endpoints::parse(0, &[(0x81, Kind::BulkIn)]).is_err(), "no bulk OUT");
        assert!(Endpoints::parse(0, &[(0x81, Kind::BulkIn), (0x82, Kind::BulkIn), (0x02, Kind::BulkOut)]).is_err());
        let five: Vec<_> = (1..=5).map(|a| (a, Kind::BulkOut)).chain([(0x81, Kind::BulkIn)]).collect();
        assert!(Endpoints::parse(0, &five).is_err(), "more than four bulk OUT");
    }

    #[test]
    fn the_always_on_section() {
        assert!(in_on_section(0x00) && in_on_section(0xff) && in_on_section(0x1000) && in_on_section(0x10ff));
        assert!(!in_on_section(0x100) && !in_on_section(0x0fff) && !in_on_section(0x1100));
    }
}
