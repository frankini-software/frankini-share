// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The IPv4 side of the stick's Wi-Fi in the worker: what sits between the station
//! of `frankini-radio` (Ethernet payloads, decrypted) and the broker (IPv4 packets, link kind 4).
//!
//! - [`arp`]: ARP packets, read and written, and a bounded table of neighbours;
//! - [`dhcp`]: a DHCP client's messages (RFC 2131/2132), read and written;
//! - [`ipv4`]: the checks an IPv4 packet passes before it crosses, and the headers the client writes;
//! - [`lan`]: the joined network as one piece of logic: the lease (DHCP client), ARP, and the relay of unicast IPv4
//!   packets within the leased subnet, both ways, with bounded queues and no clock of its own;
//! - [`join`]: one join, the station and the network together, as the worker reports it to the broker.
//!
//! Everything here reads bytes from the air: every length is checked before it is used, and nothing grows without a
//! bound. Pure logic, without I/O, so that it is tested and fuzzed on any system.

pub mod arp;
pub mod dhcp;
pub mod ipv4;
pub mod join;
pub mod lan;

/// An IEEE 802 MAC address.
pub type Mac = [u8; 6];
pub const BROADCAST_MAC: Mac = [0xff; 6];
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
