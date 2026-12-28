// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The GATT client with which a sender reaches a phone over Bluetooth LE alone.
//!
//! A phone on its receiving screen that has heard a sender's fast-initiation beacon is connectable, and its `FEF3`
//! GATT service holds the two Weave characteristics: `...1A11000101`, which the client writes, and `...1A11000102`,
//! which the server indicates. This module connects to the phone by the address
//! of its advertisement (a random one, as phones use), subscribes to the second characteristic, and hands both to
//! [`super::weave::connect_client`], which turns them into the byte stream of a Nearby conversation.

use tokio::io::DuplexStream;
#[cfg(windows)]
use tokio::sync::mpsc;

#[cfg(windows)]
use super::weave;

use crate::BoxError;

/// How long Windows has to raise the link's packet size above the default after the connection: it asks for a larger
/// one on its own, and the phone answers within a few connection intervals.
#[cfg(windows)]
const MTU_WAIT: std::time::Duration = std::time::Duration::from_millis(1500);

/// The packet size of a link on which nothing was negotiated (ATT_MTU 23, less the three bytes of the ATT header).
#[cfg(windows)]
const DEFAULT_VALUE_BYTES: usize = 20;

/// A Windows Runtime object that may be moved to another thread: the GATT objects of a device are agile.
#[cfg(windows)]
struct Agile<T>(T);

// SAFETY: only used for the device, session and characteristics of a `BluetoothLEDevice`, agile Windows Runtime objects.
#[cfg(windows)]
unsafe impl<T> Send for Agile<T> {}

/// The open GATT link to a phone: writes go to its Weave write characteristic. Dropping it unsubscribes and lets the
/// connection go.
#[cfg(windows)]
struct Link {
    device: Agile<windows::Devices::Bluetooth::BluetoothLEDevice>,
    session: Agile<windows::Devices::Bluetooth::GenericAttributeProfile::GattSession>,
    write: Agile<windows::Devices::Bluetooth::GenericAttributeProfile::GattCharacteristic>,
    option: windows::Devices::Bluetooth::GenericAttributeProfile::GattWriteOption,
    indicate: Agile<windows::Devices::Bluetooth::GenericAttributeProfile::GattCharacteristic>,
    token: i64,
    /// The request for a connection made for throughput; it holds while it is open.
    fast: Option<Agile<windows::Devices::Bluetooth::BluetoothLEPreferredConnectionParametersRequest>>,
}

#[cfg(windows)]
impl weave::PacketSink for Link {
    fn send(&self, packet: &[u8]) -> Result<(), BoxError> {
        use windows::Devices::Bluetooth::GenericAttributeProfile::GattCommunicationStatus;
        use windows::Storage::Streams::DataWriter;

        let writer = DataWriter::new()?;
        writer.WriteBytes(packet)?;
        let result = self.write.0.WriteValueWithResultAndOptionAsync(&writer.DetachBuffer()?, self.option)?.join()?;
        let status = result.Status()?;
        if status != GattCommunicationStatus::Success {
            return Err(std::io::Error::other(format!("the phone did not take a Weave packet: {status:?}")).into());
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for Link {
    fn drop(&mut self) {
        use windows::Devices::Bluetooth::GenericAttributeProfile::GattClientCharacteristicConfigurationDescriptorValue as Cccd;
        // The link is going away; what cannot be undone goes with it.
        if let Some(fast) = self.fast.take() {
            let _ = fast.0.Close();
        }
        let _ = self.indicate.0.RemoveValueChanged(self.token);
        let _ = self
            .indicate
            .0
            .WriteClientCharacteristicConfigurationDescriptorAsync(Cccd::None)
            .and_then(|operation| operation.join());
        let _ = self.session.0.SetMaintainConnection(false);
        let _ = self.session.0.Close();
        let _ = self.device.0.Close();
    }
}

/// Whether `properties` has `flag`.
#[cfg(windows)]
fn has(
    properties: windows::Devices::Bluetooth::GenericAttributeProfile::GattCharacteristicProperties,
    flag: windows::Devices::Bluetooth::GenericAttributeProfile::GattCharacteristicProperties,
) -> bool {
    properties.0 & flag.0 != 0
}

/// Connects to the phone at `address` and opens its Weave characteristics. Returns the link, what the phone sends,
/// and the most one write may carry. Blocks: the Windows calls are waited for on the calling thread.
#[cfg(windows)]
fn open(address: u64, log: &dyn Fn(String)) -> Result<(Link, mpsc::Receiver<Vec<u8>>, usize), BoxError> {
    use windows::core::GUID;
    use windows::Devices::Bluetooth::GenericAttributeProfile::{
        GattCharacteristic, GattCharacteristicProperties as Properties,
        GattClientCharacteristicConfigurationDescriptorValue as Cccd, GattCommunicationStatus, GattSession,
        GattValueChangedEventArgs, GattWriteOption,
    };
    use windows::Devices::Bluetooth::{
        BluetoothAddressType, BluetoothCacheMode, BluetoothLEDevice, BluetoothLEPreferredConnectionParameters,
    };
    use windows::Foundation::TypedEventHandler;
    use windows::Storage::Streams::DataReader;

    use super::ble::{SERVICE_UUID, WEAVE_INDICATE_UUID, WEAVE_WRITE_UUID};

    crate::winrt::enter();
    // The address of a phone's advertisement is a random one; a public one is tried after it.
    let device = [BluetoothAddressType::Random, BluetoothAddressType::Public]
        .into_iter()
        .find_map(|kind| {
            BluetoothLEDevice::FromBluetoothAddressWithBluetoothAddressTypeAsync(address, kind)
                .and_then(|o| o.join())
                .ok()
        })
        .ok_or_else(|| format!("no Bluetooth LE device at {address:012x}"))?;
    let session = GattSession::FromDeviceIdAsync(&device.BluetoothDeviceId()?)?.join()?;
    session.SetMaintainConnection(true)?;

    // A 16-bit UUID stands for this 128-bit one on the Bluetooth base. All the services are asked for and the Quick Share
    // one is picked: asking for it by its UUID answered with none on a phone that has it. Uncached: the phone builds its
    // service only after the wake beacon.
    let wanted =
        GUID::from_values(u32::from(SERVICE_UUID), 0x0000, 0x1000, [0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb]);
    let services = device.GetGattServicesWithCacheModeAsync(BluetoothCacheMode::Uncached)?.join()?;
    if services.Status()? != GattCommunicationStatus::Success {
        return Err(format!("the phone's GATT services could not be read: {:?}", services.Status()?).into());
    }
    let service = services
        .Services()?
        .into_iter()
        .find(|service| service.Uuid().is_ok_and(|uuid| uuid == wanted))
        .ok_or("the phone has no Quick Share GATT service (is it on its receiving screen?)")?;
    let found = service.GetCharacteristicsWithCacheModeAsync(BluetoothCacheMode::Uncached)?.join()?;
    let characteristics: Vec<GattCharacteristic> = found.Characteristics()?.into_iter().collect();
    let pick = |uuid: u128| {
        characteristics.iter().find(|c| c.Uuid().is_ok_and(|found| found == GUID::from_u128(uuid))).cloned()
    };
    let (Some(write), Some(indicate)) = (pick(WEAVE_WRITE_UUID), pick(WEAVE_INDICATE_UUID)) else {
        let listed: Vec<String> =
            characteristics.iter().filter_map(|c| c.Uuid().ok()).map(|uuid| format!("{uuid:?}")).collect();
        return Err(format!("the phone's Quick Share service has no Weave characteristics; it has {listed:?}").into());
    };

    // A write that the phone acknowledges, as long as the characteristic takes one: the packets then arrive in order and
    // none is lost while the phone is busy.
    let write_properties = write.CharacteristicProperties()?;
    let option = if has(write_properties, Properties::Write) {
        GattWriteOption::WriteWithResponse
    } else {
        GattWriteOption::WriteWithoutResponse
    };
    let indicate_properties = indicate.CharacteristicProperties()?;
    let subscription = if has(indicate_properties, Properties::Indicate) {
        Cccd::Indicate
    } else if has(indicate_properties, Properties::Notify) {
        Cccd::Notify
    } else {
        return Err("the phone's Weave characteristic can neither indicate nor notify".into());
    };

    let (values, incoming) = mpsc::channel(super::ble::GATT_EVENT_BACKLOG);
    let token = indicate.ValueChanged(&TypedEventHandler::<GattCharacteristic, GattValueChangedEventArgs>::new(
        move |_, args| {
            let Some(args) = args.as_ref() else { return Ok(()) };
            let buffer = args.CharacteristicValue()?;
            let mut bytes = vec![0u8; buffer.Length()? as usize];
            DataReader::FromBuffer(&buffer)?.ReadBytes(&mut bytes)?;
            // Nobody listening any more means the socket is closing.
            super::ble::hand_over(&values, bytes);
            Ok(())
        },
    ))?;
    // Built at once, so that every early return below unsubscribes and lets the connection go.
    let mut link = Link {
        device: Agile(device),
        session: Agile(session),
        write: Agile(write),
        option,
        indicate: Agile(indicate),
        token,
        fast: None,
    };
    let subscribed =
        link.indicate.0.WriteClientCharacteristicConfigurationDescriptorWithResultAsync(subscription)?.join()?;
    if subscribed.Status()? != GattCommunicationStatus::Success {
        return Err(format!(
            "the phone refused the subscription to its Weave characteristic: {:?}",
            subscribed.Status()?
        )
        .into());
    }

    // Windows raises the packet size on its own after connecting; it is read once it has, or after a short wait.
    let started = std::time::Instant::now();
    let mut pdu = link.session.0.MaxPduSize()?;
    while usize::from(pdu) <= DEFAULT_VALUE_BYTES + 3 && started.elapsed() < MTU_WAIT {
        std::thread::sleep(std::time::Duration::from_millis(50));
        pdu = link.session.0.MaxPduSize()?;
    }
    // A write carries the link's PDU less the three bytes of the ATT header.
    let max_value = usize::from(pdu).saturating_sub(3).max(DEFAULT_VALUE_BYTES);

    // Each acknowledged write takes a connection event to go and one to be answered, so the interval sets the speed: a
    // phone left to itself moves to a slow one (60 ms, a few KB/s). Windows 11 asks the phone for a short one and keeps
    // asking while the request is open; older Windows has no such request and the link stays as the phone sets it.
    let fast = BluetoothLEPreferredConnectionParameters::ThroughputOptimized()
        .and_then(|preferred| link.device.0.RequestPreferredConnectionParameters(&preferred));
    let interval = |link: &Link| {
        link.device
            .0
            .GetConnectionParameters()
            .and_then(|parameters| parameters.ConnectionInterval())
            .map_or_else(|_| "unknown".to_string(), |units| format!("{} ms", f64::from(units) * 1.25))
    };
    let speed = match fast {
        Ok(request) => {
            let status = request.Status().map_or_else(|error| error.to_string(), |status| format!("{status:?}"));
            link.fast = Some(Agile(request));
            format!("throughput connection asked ({status}), interval {}", interval(&link))
        }
        Err(error) => format!("no throughput connection on this Windows ({error}), interval {}", interval(&link)),
    };
    log(format!(
        "GATT link to {address:012x}: PDU {pdu}, writes {}, the phone {}, {speed}",
        if option == GattWriteOption::WriteWithResponse { "acknowledged" } else { "unacknowledged" },
        if subscription == Cccd::Indicate { "indicates" } else { "notifies" },
    ));
    Ok((link, incoming, max_value))
}

/// Connects to the phone whose Bluetooth LE advertisement came from `address` and opens the BLE socket of Quick Share
/// on it: the returned stream carries the Nearby conversation, as a TCP or RFCOMM connection does. `log` receives a line
/// for each step.
#[cfg(windows)]
pub async fn connect(address: u64, log: impl Fn(String) + Send + Sync + 'static) -> Result<DuplexStream, BoxError> {
    let log = std::sync::Arc::new(log);
    let opening = std::sync::Arc::clone(&log);
    let (link, incoming, max_value) =
        tokio::task::spawn_blocking(move || open(address, &*opening).map_err(|e| e.to_string())).await??;
    weave::connect_client(link, incoming, max_value, move |line| log(line)).await
}

#[cfg(not(windows))]
pub async fn connect(_address: u64, _log: impl Fn(String) + Send + Sync + 'static) -> Result<DuplexStream, BoxError> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Bluetooth LE sending is only implemented on Windows")
        .into())
}
