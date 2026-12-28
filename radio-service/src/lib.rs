// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Fraŋkini Share's radio service and its protocol.
//!
//! The service is the only privileged part of Fraŋkini Share. It binds the USB sticks to our driver package, drives
//! the taken ones, runs AWDL on one of them and creates awdl0, and tells the signed-in user's app and core about it
//! over a local named pipe. AirDrop itself (mDNS, TLS, HTTP, the files) runs in the user's core, unprivileged.
//!
//! - [`protocol`]: messages, types and the strict request parser;
//! - [`framing`]: bounded lines;
//! - [`hardware`]: what the service asks of the machine, and where it keeps the taken sticks;
//! - `fake`: a machine without a stick, for developing and testing the app (feature `fake`, development builds only);
//! - [`radio`]: the rules and the state;
//! - [`session`]: one client's conversation, rate-limited;
//! - [`client`]: the other end, used by the app;
//! - [`pipe`], [`server`]: the named pipe, its security and the accept loop (Windows);
//! - [`link`], [`sid`]: the broker's private link to the AWDL worker, and service SIDs;
//! - [`registration`]: who an installed service is and whom it serves, as registered;
//! - [`secure_dir`]: the service's folders under `%ProgramData%`, out of every user's reach (Windows);
//! - [`hardening`]: the process-wide mitigations a service's program takes first (Windows);
//! - [`system`]: the real machine: SetupAPI, device notifications, Wintun, the worker, the driver package (Windows);
//! - [`wlan`]: the IPv4 side of the stick's Wi-Fi in the worker: DHCP client, ARP and the relay.

pub mod client;
// The machine without a stick: in the tests, and in a development build that asks for it (`console --fake`). Never in a
// release build, so a shipped service cannot be pointed at it.
#[cfg(any(test, feature = "fake"))]
pub mod fake;
#[cfg(all(feature = "fake", not(debug_assertions)))]
compile_error!("the `fake` feature is for development builds only: a release build never carries the fake machine");
// The product's names: src/flavor.rs, or another flavour's, which build.rs declares.
#[cfg(not(frankini_share_flavor))]
pub mod flavor;
#[cfg(frankini_share_flavor)]
include!(concat!(env!("OUT_DIR"), "/flavor.rs"));
pub mod framing;
#[cfg(windows)]
pub mod hardening;
pub mod hardware;
pub mod link;
#[cfg(windows)]
pub mod pipe;
pub mod protocol;
pub mod radio;
pub mod registration;
#[cfg(windows)]
pub mod secure_dir;
#[cfg(windows)]
pub mod server;
pub mod session;
pub mod sid;
#[cfg(all(windows, feature = "system"))]
pub mod system;
pub mod wlan;
