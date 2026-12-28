// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Pairing this computer with a phone over Bluetooth, when the user asks for it. No transfer needs it: a paired phone is
//! found by its address (`rfcomm::paired_phones`) without being heard first.
//!
//! Both devices show the same code, and the pairing holds once the users of both said so. The code is always given to
//! the caller and its answer waited for: nothing here accepts by itself, and a phone that offers a pairing without a code
//! is not paired.

use std::sync::mpsc::Receiver;

/// How a pairing did not come about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairError {
    /// The user of this computer said that the code is another one.
    Declined,
    /// Anything else, in the system's words: the phone's user said no, it is not in range, nobody answered.
    Failed(String),
}

impl std::fmt::Display for PairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declined => f.write_str("the code was not confirmed on this computer"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for PairError {}

/// How long the code waits for the answer here. The phone gives up sooner.
#[cfg(any(windows, test))]
const ANSWER_TIME: std::time::Duration = std::time::Duration::from_secs(60);

/// What was said about the code here. An answer that can no longer come is a no.
#[cfg(any(windows, test))]
fn answered(answer: &Receiver<bool>, time: std::time::Duration) -> Result<(), PairError> {
    use std::sync::mpsc::RecvTimeoutError;
    match answer.recv_timeout(time) {
        Ok(true) => Ok(()),
        Ok(false) | Err(RecvTimeoutError::Disconnected) => Err(PairError::Declined),
        Err(RecvTimeoutError::Timeout) => {
            Err(PairError::Failed("the code was not answered on this computer in time".to_string()))
        }
    }
}

/// Whether this computer is paired with the device at the Bluetooth address `address`; none when the system cannot say.
#[cfg(windows)]
pub async fn is_paired(address: u64) -> Option<bool> {
    tokio::task::spawn_blocking(move || -> windows::core::Result<bool> {
        crate::winrt::enter();
        windows::Devices::Bluetooth::BluetoothDevice::FromBluetoothAddressAsync(address)?
            .join()?
            .DeviceInformation()?
            .Pairing()?
            .IsPaired()
    })
    .await
    .ok()?
    .ok()
}

/// Pairs this computer with the phone at the Bluetooth address `address`. The code both show is given to `code`, and the
/// user's answer comes in `answer`: true when the phone shows the same one.
#[cfg(windows)]
pub async fn pair(
    address: u64,
    code: impl Fn(String) + Send + Sync + 'static,
    answer: Receiver<bool>,
) -> Result<(), PairError> {
    tokio::task::spawn_blocking(move || pair_now(address, code, answer))
        .await
        .map_err(|error| PairError::Failed(error.to_string()))?
}

#[cfg(windows)]
fn pair_now(
    address: u64,
    code: impl Fn(String) + Send + Sync + 'static,
    answer: Receiver<bool>,
) -> Result<(), PairError> {
    use std::sync::{Arc, Mutex, PoisonError};
    use windows::Devices::Bluetooth::BluetoothDevice;
    use windows::Devices::Enumeration::{
        DeviceInformationCustomPairing, DevicePairingKinds, DevicePairingRequestedEventArgs, DevicePairingResultStatus,
    };
    use windows::Foundation::TypedEventHandler;

    crate::winrt::enter();
    // Why the code was not confirmed here, which the system reports as one refusal like the others.
    let refused = Arc::new(Mutex::new(None));
    let said = Arc::clone(&refused);
    let answer = Mutex::new(answer);
    let handler =
        TypedEventHandler::<DeviceInformationCustomPairing, DevicePairingRequestedEventArgs>::new(move |_, args| {
            let args = args.ok()?;
            if args.PairingKind()? != DevicePairingKinds::ConfirmPinMatch {
                return Ok(());
            }
            code(args.Pin()?.to_string());
            // The system waits for this handler, on a thread of its own.
            match answered(&answer.lock().unwrap_or_else(PoisonError::into_inner), ANSWER_TIME) {
                Ok(()) => args.Accept()?,
                Err(why) => *said.lock().unwrap_or_else(PoisonError::into_inner) = Some(why),
            }
            Ok(())
        });
    let run = || -> windows::core::Result<DevicePairingResultStatus> {
        let device = BluetoothDevice::FromBluetoothAddressAsync(address)?.join()?;
        let pairing = device.DeviceInformation()?.Pairing()?.Custom()?;
        let token = pairing.PairingRequested(&handler)?;
        let result = pairing.PairAsync(DevicePairingKinds::ConfirmPinMatch).and_then(|pairing| pairing.join());
        // The handler goes with `pairing` anyway.
        let _ = pairing.RemovePairingRequested(token);
        result?.Status()
    };
    let status = run().map_err(|error| PairError::Failed(error.to_string()))?;
    if matches!(status, DevicePairingResultStatus::Paired | DevicePairingResultStatus::AlreadyPaired) {
        return Ok(());
    }
    let here = refused.lock().unwrap_or_else(PoisonError::into_inner).take();
    Err(here.unwrap_or_else(|| PairError::Failed(refusal(status))))
}

/// What the system says of a pairing that did not come about.
#[cfg(windows)]
fn refusal(status: windows::Devices::Enumeration::DevicePairingResultStatus) -> String {
    use windows::Devices::Enumeration::DevicePairingResultStatus as Said;
    match status {
        Said::NotReadyToPair => "the phone is not ready to pair".to_string(),
        Said::ConnectionRejected => "the phone refused the connection".to_string(),
        Said::AuthenticationTimeout => "the code was not confirmed in time".to_string(),
        Said::AuthenticationFailure => "the code was not confirmed on the phone".to_string(),
        Said::NoSupportedProfiles => "the phone offers nothing to pair for".to_string(),
        Said::OperationAlreadyInProgress => "another pairing is under way".to_string(),
        Said::RequiredHandlerNotRegistered => "the phone wants to pair without a code to compare".to_string(),
        other => format!("Windows could not pair the phone (status {})", other.0),
    }
}

#[cfg(not(windows))]
pub async fn is_paired(_address: u64) -> Option<bool> {
    None
}

#[cfg(not(windows))]
pub async fn pair(
    _address: u64,
    _code: impl Fn(String) + Send + Sync + 'static,
    _answer: Receiver<bool>,
) -> Result<(), PairError> {
    Err(PairError::Failed("pairing is only implemented on Windows".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    #[test]
    fn only_a_yes_said_in_time_confirms_the_code() {
        let after = |said: Option<bool>| {
            let (say, answer) = channel();
            if let Some(said) = said {
                say.send(said).unwrap();
            }
            answered(&answer, Duration::from_millis(10))
        };
        assert_eq!(after(Some(true)), Ok(()));
        assert_eq!(after(Some(false)), Err(PairError::Declined));
        assert!(matches!(after(None), Err(PairError::Failed(_))), "nobody answered");
        let (say, answer) = channel::<bool>();
        drop(say);
        assert_eq!(answered(&answer, ANSWER_TIME), Err(PairError::Declined), "nobody is left to answer");
    }
}
