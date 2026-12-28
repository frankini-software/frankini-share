// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The AirDrop wake advertisement through the computer's own Bluetooth (Windows' `BluetoothLEAdvertisementPublisher`,
//! which needs a process in the user's session). An iPhone that is not browsing brings AWDL up for a
//! sender only after it hears it. The payload is owly-airdrop's anonymous advert (Apple's company id, AirDrop type 5,
//! a random tag, no contact hashes): it wakes iPhones in "Everyone for 10 minutes" and tells nothing about this
//! computer. It runs while the device list is open or a send looks for its receiver, and stops when dropped.

use std::io;

/// A running advertisement.
pub struct Advertiser {
    #[cfg(windows)]
    publisher: windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher,
}

impl Advertiser {
    /// Whether Windows still sends it.
    pub fn is_running(&self) -> bool {
        #[cfg(windows)]
        {
            use windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisherStatus as Status;
            self.publisher.Status().map(|s| s == Status::Started).unwrap_or(false)
        }
        #[cfg(not(windows))]
        false
    }
}

#[cfg(windows)]
impl Drop for Advertiser {
    fn drop(&mut self) {
        let _ = self.publisher.Stop();
    }
}

/// The manufacturer data of an anonymous advert with a fresh random tag.
pub fn payload() -> io::Result<Vec<u8>> {
    let mut tag = [0u8; 3];
    getrandom::fill(&mut tag).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(owly_airdrop::proto::ble::Advert::anonymous(tag).manufacturer_data())
}

/// Starts advertising; Windows says within a moment whether it started.
#[cfg(windows)]
pub fn advertise() -> io::Result<Advertiser> {
    use std::time::{Duration, Instant};
    use windows::Devices::Bluetooth::Advertisement::{
        BluetoothLEAdvertisement, BluetoothLEAdvertisementPublisher, BluetoothLEAdvertisementPublisherStatus as Status,
        BluetoothLEManufacturerData,
    };
    use windows::Storage::Streams::DataWriter;
    let w = |e: windows::core::Error| io::Error::other(e.message());
    let data = payload()?;
    let writer = DataWriter::new().map_err(w)?;
    writer.WriteBytes(&data).map_err(w)?;
    let manufacturer = BluetoothLEManufacturerData::Create(
        owly_airdrop::proto::ble::APPLE_COMPANY_ID,
        &writer.DetachBuffer().map_err(w)?,
    )
    .map_err(w)?;
    let advertisement = BluetoothLEAdvertisement::new().map_err(w)?;
    advertisement.ManufacturerData().map_err(w)?.Append(&manufacturer).map_err(w)?;
    let publisher = BluetoothLEAdvertisementPublisher::Create(&advertisement).map_err(w)?;
    publisher.Start().map_err(w)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match publisher.Status().map_err(w)? {
            Status::Started => return Ok(Advertiser { publisher }),
            Status::Aborted => return Err(io::Error::other("Windows refused the advertisement; is Bluetooth on?")),
            _ if Instant::now() > deadline => {
                let _ = publisher.Stop();
                return Err(io::Error::other("the advertisement did not start"));
            }
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

#[cfg(not(windows))]
pub fn advertise() -> io::Result<Advertiser> {
    Err(io::Error::other("the AirDrop advertisement is made on Windows only"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_advert_is_anonymous_and_fresh_each_time() {
        let a = payload().unwrap();
        let b = payload().unwrap();
        // AirDrop's type, then a length, then the tag and zeroed contact hashes.
        assert_eq!(a[0], 0x05);
        assert_eq!(a.len(), b.len());
        assert_ne!(a, b, "the random tag differs");
    }
}
