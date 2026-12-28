// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Windows Runtime's apartment, kept for the whole process.
//!
//! The windows crate keeps the activation factory of each Windows Runtime class it has made in a static (its
//! `FactoryCache`), for the life of the process. The factory is an object of the class's DLL, and COM unloads those
//! DLLs when the multithreaded apartment ends, which happens when the last thread in it leaves. The threads that
//! touch the Windows Runtime come and go (tokio's blocking threads; in the tests, each test's runtime), so the apartment
//! can end and begin again, and the cached factory then points into a DLL that is no longer there: an access
//! violation the next time the class is made (in `BluetoothLEAdvertisementWatcher::new`, for example, under
//! AddressSanitizer or when the tests run under load).
//!
//! [`enter`] keeps the apartment for the whole process (`CoIncrementMTAUsage`, once, never given back), so the DLLs
//! stay and the cache stays true, and puts the calling thread in it. Every place that uses the Windows Runtime calls it
//! first.

use std::sync::OnceLock;

/// Keeps the multithreaded apartment for the process (the first time) and puts this thread in it. If the thread has
/// already joined another kind of apartment, that one is used, which is good enough for what the core does.
pub fn enter() {
    use windows::Win32::System::Com::CoIncrementMTAUsage;
    use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};

    static KEPT: OnceLock<bool> = OnceLock::new();
    // SAFETY: no arguments; the cookie it returns is kept on purpose (the apartment is never given back).
    KEPT.get_or_init(|| unsafe { CoIncrementMTAUsage() }.is_ok());
    // SAFETY: no arguments; a thread already in an apartment gets an error, which is ignored.
    let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
}

#[cfg(test)]
mod tests {
    use windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementWatcher;

    /// Threads that make a Windows Runtime object one after the other, each leaving the apartment as it ends, as the
    /// threads of the tests' runtimes do. Without the apartment kept for the process, the factory the windows crate
    /// cached pointed into an unloaded DLL by the second round, and the process crashed.
    #[test]
    fn a_class_is_made_again_after_every_thread_that_used_it_has_gone() {
        for round in 0..20 {
            let made = std::thread::spawn(|| {
                super::enter();
                let made = BluetoothLEAdvertisementWatcher::new().map(drop);
                // SAFETY: this thread entered the apartment above; it leaves it before it ends.
                unsafe { windows::Win32::System::WinRT::RoUninitialize() };
                made
            })
            .join()
            .expect("the thread ended normally");
            // A Windows without the Bluetooth classes (a server, a build machine) has no class to make again.
            if round == 0
                && made.as_ref().is_err_and(|error| error.code() == windows::Win32::Foundation::REGDB_E_CLASSNOTREG)
            {
                return;
            }
            made.expect("a watcher");
        }
    }
}
