// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Quick Share's BLE media: the computer's own Bluetooth adapter (through Windows) and the USB stick's Bluetooth
//! (through the radio service, [`super::stick_ble`]). Both do the same three things for a sender: hear advertisements,
//! send the wake beacon, and open a BLE socket (Weave) to a phone; above them the Weave logic and the Nearby
//! conversation are the same.
//!
//! Which one a send uses ([`order`]): the stick when the computer has no adapter of its own, or when that adapter is busy
//! carrying a Bluetooth classic send (a BLE send on the same radio would share its airtime); otherwise the computer's
//! adapter. The other one, when there is one, is tried after it.

use tokio::io::DuplexStream;

use super::ble::{self, FastInitKind};
use super::log_budget::within_budget;
use super::stick_ble::StickBle;
use crate::BoxError;

/// A BLE medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// The computer's own adapter.
    Adapter,
    /// The stick's Bluetooth.
    Stick,
}

impl Which {
    /// How the log names it.
    pub fn name(self) -> &'static str {
        match self {
            Which::Adapter => "this computer's Bluetooth",
            Which::Stick => "the stick's Bluetooth",
        }
    }
}

/// The media to try for a BLE send, in order: `adapter`, whether the computer has an adapter of its own; `classic_busy`,
/// whether it carries a Bluetooth classic send now; `stick`, whether the stick's Bluetooth is usable.
pub fn order(adapter: bool, classic_busy: bool, stick: bool) -> Vec<Which> {
    match (adapter, stick) {
        (true, true) if classic_busy => vec![Which::Stick, Which::Adapter],
        (true, true) => vec![Which::Adapter, Which::Stick],
        (true, false) => vec![Which::Adapter],
        (false, true) => vec![Which::Stick],
        (false, false) => Vec::new(),
    }
}

/// Whether the computer has a Bluetooth adapter of its own that can do LE.
pub async fn has_adapter() -> bool {
    ble::adapter_info().await.is_ok()
}

/// The wake beacon while it runs, on either medium: it stops when this is dropped.
pub struct Wake {
    _running: Box<dyn Send>,
}

/// Starts sending the fast-initiation beacon of `kind`, with a fresh random tail; it stops when the advertiser is
/// dropped. A phone on its receiving screen that hears it becomes connectable over Bluetooth LE.
pub async fn adapter_beacon(kind: FastInitKind) -> Result<ble::Advertiser, BoxError> {
    let beacon = ble::fast_init_beacon(kind, super::crypto::random::<10>()?);
    ble::advertise(ble::FAST_INIT_UUID, &beacon, false).await
}

/// Sends the wake beacon `kind` on `which` until the returned value is dropped.
pub async fn wake(which: Which, stick: Option<&StickBle>, kind: FastInitKind) -> Result<Wake, BoxError> {
    match which {
        Which::Adapter => Ok(Wake { _running: Box::new(adapter_beacon(kind).await?) }),
        Which::Stick => Ok(Wake { _running: Box::new(stick.ok_or("no stick")?.wake(kind).await?) }),
    }
}

/// Opens a BLE socket to the phone whose GATT server is at `address`, over `which`. The socket's lines, which the phone
/// can cause, go to `log` within a budget.
pub async fn connect(
    which: Which,
    stick: Option<&StickBle>,
    address: u64,
    log: impl Fn(String) + Send + Sync + 'static,
) -> Result<DuplexStream, BoxError> {
    let log = within_budget(log);
    match which {
        Which::Adapter => super::gatt_client::connect(address, log).await,
        Which::Stick => stick.ok_or("no stick")?.connect(address, log).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stick_takes_over_when_the_computer_s_bluetooth_is_absent_or_busy() {
        assert_eq!(order(false, false, true), [Which::Stick]);
        assert_eq!(order(true, true, true), [Which::Stick, Which::Adapter]);
        assert_eq!(order(true, false, true), [Which::Adapter, Which::Stick]);
        assert_eq!(order(true, true, false), [Which::Adapter]);
        assert_eq!(order(true, false, false), [Which::Adapter]);
        assert!(order(false, true, false).is_empty());
    }
}
