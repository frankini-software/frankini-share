// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Bluetooth part of the stick, spoken to as the Bluetooth specification's USB transport says: an HCI command
//! is a class request ([`Commands`]), events come back on the interrupt IN endpoint, in packets of at most its
//! maximum size, which are put back together here.

use std::time::{Duration, Instant};

use nusb::descriptors::TransferType;
use nusb::transfer::{ControlOut, ControlType, Direction, In, Interrupt, Recipient};
use nusb::{Endpoint, Interface, MaybeFuture};

use crate::hci::op;
use crate::Family;

/// The interface with the HCI commands, events and ACL data.
pub const HCI_INTERFACE: u8 = 0;

/// Where a controller's events arrive and its ACL data goes and comes. The specification's transport suggests 0x81, 0x02
/// and 0x82, as an RTL8851BU has them; an AIC8800D80 has others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoints {
    pub events: u8,
    pub acl_in: u8,
    pub acl_out: u8,
}

impl Endpoints {
    /// Those of the claimed interface: its interrupt endpoint and its two bulk ones.
    pub fn of(interface: &Interface) -> Result<Endpoints, String> {
        let setting = interface.descriptor().ok_or("the Bluetooth interface has no description")?;
        let endpoints = setting.endpoints().map(|e| (e.address(), e.transfer_type(), e.direction()));
        Self::among(&endpoints.collect::<Vec<_>>())
    }

    fn among(endpoints: &[(u8, TransferType, Direction)]) -> Result<Endpoints, String> {
        let first = |kind, direction, what| {
            let of = endpoints.iter().find(|&&(_, k, d)| k == kind && d == direction);
            of.map(|&(address, ..)| address).ok_or(format!("the Bluetooth interface has no {what} endpoint"))
        };
        Ok(Endpoints {
            events: first(TransferType::Interrupt, Direction::In, "event")?,
            acl_in: first(TransferType::Bulk, Direction::In, "ACL in")?,
            acl_out: first(TransferType::Bulk, Direction::Out, "ACL out")?,
        })
    }
}

const COMMAND_COMPLETE: u8 = 0x0e;
const COMMAND_STATUS: u8 = 0x0f;

/// The way HCI commands go to a controller: class requests on its control endpoint, named to interface 0 or to the
/// whole device. The specification has the first for a device with other functions beside Bluetooth, and an RTL8851BU
/// takes it; an AIC8800D80 is one too, and refuses it for the second.
#[derive(Clone)]
pub struct Commands {
    interface: Interface,
    recipient: Recipient,
}

impl Commands {
    pub fn new(interface: Interface, family: Family) -> Commands {
        let recipient = match family {
            Family::Aic8800d80 => Recipient::Device,
            _ => Recipient::Interface,
        };
        Commands { interface, recipient }
    }

    /// Sends the command `opcode`; its answer is an event.
    pub fn send(&self, opcode: u16, parameters: &[u8], timeout: Duration) -> Result<(), String> {
        let mut packet = Vec::with_capacity(3 + parameters.len());
        packet.extend_from_slice(&opcode.to_le_bytes());
        packet.push(u8::try_from(parameters.len()).map_err(|_| "parameters longer than 255 bytes".to_string())?);
        packet.extend_from_slice(parameters);
        let request = ControlOut {
            control_type: ControlType::Class,
            recipient: self.recipient,
            request: 0,
            value: 0,
            index: u16::from(HCI_INTERFACE),
            data: &packet,
        };
        self.interface.control_out(request, timeout).wait().map_err(|e| format!("command {opcode:04x} not sent: {e}"))
    }
}

/// The HCI side of the stick: commands out, events in.
pub struct Hci {
    commands: Commands,
    events: Endpoint<Interrupt, In>,
}

/// An HCI event: its code and its parameters.
#[derive(Debug, Clone)]
pub struct Event {
    pub code: u8,
    pub parameters: Vec<u8>,
}

impl Hci {
    pub fn new(interface: Interface, family: Family) -> Result<Self, String> {
        let events = interface
            .endpoint::<Interrupt, In>(Endpoints::of(&interface)?.events)
            .map_err(|e| format!("cannot open the event endpoint: {e}"))?;
        Ok(Hci { commands: Commands::new(interface, family), events })
    }

    /// Sends the command `opcode` with `parameters` and waits for its Command Complete; returns the return
    /// parameters (status first). A Command Status with an error ends it too.
    pub fn command(&mut self, opcode: u16, parameters: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        self.send(opcode, parameters)?;
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("no answer to command {opcode:04x}"));
            }
            let event = self.event(left)?;
            match event.code {
                COMMAND_COMPLETE
                    if event.parameters.len() >= 3
                        && u16::from_le_bytes([event.parameters[1], event.parameters[2]]) == opcode =>
                {
                    return Ok(event.parameters[3..].to_vec());
                }
                COMMAND_STATUS
                    if event.parameters.len() >= 4
                        && u16::from_le_bytes([event.parameters[2], event.parameters[3]]) == opcode
                        && event.parameters[0] != 0 =>
                {
                    return Err(format!("command {opcode:04x} refused, status {:02x}", event.parameters[0]));
                }
                _ => {}
            }
        }
    }

    /// Sends a command that gets no answer.
    pub fn send(&mut self, opcode: u16, parameters: &[u8]) -> Result<(), String> {
        self.commands.send(opcode, parameters, Duration::from_millis(1000))
    }

    /// The next event, put together from as many interrupt packets as it takes.
    pub fn event(&mut self, timeout: Duration) -> Result<Event, String> {
        let deadline = Instant::now() + timeout;
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            if self.events.pending() == 0 {
                let buffer = self.events.allocate(self.events.max_packet_size());
                self.events.submit(buffer);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let Some(completion) = self.events.wait_next_complete(left) else {
                return Err("no event".into());
            };
            completion.status.map_err(|e| format!("event not read: {e}"))?;
            bytes.extend_from_slice(&completion.buffer[..completion.actual_len]);
            if bytes.len() >= 2 && bytes.len() >= 2 + usize::from(bytes[1]) {
                let length = usize::from(bytes[1]);
                return Ok(Event { code: bytes[0], parameters: bytes[2..2 + length].to_vec() });
            }
        }
    }
}

/// What HCI Read Local Version Information says.
#[derive(Debug)]
pub struct Version {
    pub hci_version: u8,
    pub hci_revision: u16,
    pub lmp_version: u8,
    pub manufacturer: u16,
    pub lmp_subversion: u16,
}

pub fn read_version(hci: &mut Hci) -> Result<Version, String> {
    let r = hci.command(0x1001, &[], Duration::from_secs(1))?;
    if r.len() < 9 || r[0] != 0 {
        return Err(format!("Read Local Version failed: {r:02x?}"));
    }
    Ok(Version {
        hci_version: r[1],
        hci_revision: u16::from_le_bytes([r[2], r[3]]),
        lmp_version: r[4],
        manufacturer: u16::from_le_bytes([r[5], r[6]]),
        lmp_subversion: u16::from_le_bytes([r[7], r[8]]),
    })
}

/// The controller's Bluetooth address, as it is usually written (most significant byte first).
pub fn read_address(hci: &mut Hci) -> Result<String, String> {
    let r = hci.command(0x1009, &[], Duration::from_secs(1))?;
    if r.len() < 7 || r[0] != 0 {
        return Err(format!("Read BD_ADDR failed: {r:02x?}"));
    }
    Ok(r[1..7].iter().rev().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

pub fn reset(hci: &mut Hci) -> Result<(), String> {
    let r = hci.command(0x0c03, &[], Duration::from_secs(3))?;
    match r.first() {
        Some(0) => Ok(()),
        other => Err(format!("Reset failed: {other:02x?}")),
    }
}

/// One device heard while scanning: its address, its strongest signal and what its advertisements say.
#[derive(Debug, Default)]
pub struct Heard {
    pub rssi: i8,
    pub reports: u32,
    pub name: Option<String>,
    /// Service data for 0xFEF3, the UUID Quick Share (Nearby) advertises with.
    pub nearby: bool,
    /// Manufacturer data of Apple (company 0x004C).
    pub apple: bool,
}

/// Listens for LE advertisements for `time` and returns who was heard, by address.
pub fn scan(hci: &mut Hci, time: Duration) -> Result<std::collections::BTreeMap<String, Heard>, String> {
    // The LE events (bit 61) on top of the default mask.
    let mask: u64 = 0x2000_1fff_ffff_ffff;
    hci.command(op::SET_EVENT_MASK, &mask.to_le_bytes(), Duration::from_secs(1))?;
    // Passive, every 60 ms for 30 ms, public address, everything.
    hci.command(op::LE_SET_SCAN_PARAMETERS, &[0x00, 0x60, 0x00, 0x30, 0x00, 0x00, 0x00], Duration::from_secs(1))?;
    hci.command(op::LE_SET_SCAN_ENABLE, &[0x01, 0x00], Duration::from_secs(1))?;
    let mut heard = std::collections::BTreeMap::<String, Heard>::new();
    let deadline = Instant::now() + time;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        let Ok(event) = hci.event(left) else { break };
        let crate::hci::Event::Reports(reports) = crate::hci::parse_event(event.code, &event.parameters) else {
            continue;
        };
        for report in reports {
            let entry = heard
                .entry(crate::hci::address_text(&report.address))
                .or_insert(Heard { rssi: -127, ..Heard::default() });
            entry.reports += 1;
            entry.rssi = entry.rssi.max(report.rssi);
            for (kind, value) in crate::hci::ad_fields(&report.data) {
                match kind {
                    crate::hci::AD_SHORT_NAME | crate::hci::AD_COMPLETE_NAME => {
                        entry.name = Some(String::from_utf8_lossy(value).into_owned())
                    }
                    crate::hci::AD_SERVICE_DATA16 if value.starts_with(&[0xf3, 0xfe]) => entry.nearby = true,
                    crate::hci::AD_MANUFACTURER if value.starts_with(&[0x4c, 0x00]) => entry.apple = true,
                    _ => {}
                }
            }
        }
    }
    hci.command(op::LE_SET_SCAN_ENABLE, &[0x00, 0x00], Duration::from_secs(1))?;
    Ok(heard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_endpoints_are_told_by_kind_and_direction() {
        use Direction::{In, Out};
        use TransferType::{Bulk, Interrupt};
        let realtek = [(0x81, Interrupt, In), (0x02, Bulk, Out), (0x82, Bulk, In)];
        assert_eq!(Endpoints::among(&realtek), Ok(Endpoints { events: 0x81, acl_in: 0x82, acl_out: 0x02 }));
        let others = [(0x03, Bulk, Out), (0x83, Bulk, In), (0x84, Interrupt, In)];
        assert_eq!(Endpoints::among(&others), Ok(Endpoints { events: 0x84, acl_in: 0x83, acl_out: 0x03 }));
        assert!(Endpoints::among(&realtek[..2]).unwrap_err().contains("ACL in"));
    }
}
