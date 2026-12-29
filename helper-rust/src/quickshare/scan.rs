// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Listening to Bluetooth LE advertisements: which phones are waiting to receive, and which devices are
//! Apple's.
//!
//! A phone in Quick Share's receive mode advertises under the 16-bit UUID `FEF3` (see [`super::ble`], which
//! builds the same advertisements for this computer). This module reads them: it cuts an advertisement into
//! its AD structures, finds the service data and takes the envelope, the endpoint id, the endpoint info and,
//! in the long form, the Bluetooth address apart. What a phone says is parsed defensively: it is bytes
//! from the air, written by whoever stands nearby.

use tokio::sync::mpsc;

use super::ble::{
    BLUETOOTH_ADDRESS_LEN, DEVICE_TOKEN_LEN, ENDPOINT_ID_LEN, SERVICE_ID_HASH, SERVICE_UUID, VERSION_AND_PCP,
};

use crate::BoxError;

/// The AD structure types this module reads.
const SERVICE_DATA_16: u8 = 0x16;
const MANUFACTURER_DATA: u8 = 0xff;

/// The company identifier Apple's devices put in their manufacturer data.
pub const APPLE_COMPANY_ID: u16 = 0x004c;

/// One AD structure of an advertisement: its type and its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub kind: u8,
    pub data: Vec<u8>,
}

/// One advertisement heard on the air, as Windows reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    /// The sender's Bluetooth address (48 bits). Phones change it from time to time (a random address).
    pub address: u64,
    pub rssi: i16,
    pub connectable: bool,
    pub name: Option<String>,
    pub sections: Vec<Section>,
}

impl Sighting {
    /// The data after the UUID of the service data structure for `uuid`, if there is one.
    pub fn service_data(&self, uuid: u16) -> Option<&[u8]> {
        self.sections
            .iter()
            .filter(|section| section.kind == SERVICE_DATA_16)
            .find_map(|section| section.data.strip_prefix(uuid.to_le_bytes().as_slice()))
    }

    /// The manufacturer data structures: the company identifier and what follows it.
    pub fn manufacturer_data(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.sections.iter().filter(|section| section.kind == MANUFACTURER_DATA).filter_map(|section| {
            let (id, rest) = section.data.split_first_chunk::<2>()?;
            Some((u16::from_le_bytes(*id), rest))
        })
    }

    /// Whether this is an Apple device, by its manufacturer data. A phone or a watch that is not an iPhone
    /// is Apple's too, so this says "Apple", not "iPhone".
    pub fn is_apple(&self) -> bool {
        self.manufacturer_data().any(|(company, _)| company == APPLE_COMPANY_ID)
    }

    /// Whether this is an Apple phone, tablet, computer or watch that someone uses: one of its Continuity messages is
    /// in [`APPLE_IN_USE`]. An idle iPhone, also one in "Everyone for 10 minutes", sends Nearby Info all the time;
    /// AirDrop's own message comes only while its share sheet is open.
    pub fn is_apple_in_use(&self) -> bool {
        self.manufacturer_data()
            .filter(|(company, _)| *company == APPLE_COMPANY_ID)
            .any(|(_, data)| continuity_types(data).iter().any(|kind| APPLE_IN_USE.contains(kind)))
    }

    /// What a Quick Share receiver says in this advertisement, if it says anything.
    pub fn quick_share(&self) -> Option<Advert> {
        parse_on_air(self.service_data(SERVICE_UUID)?)
    }
}

/// The Continuity messages of Apple's manufacturer data that come from a device someone uses: AirDrop (0x05, its
/// share sheet open), Handoff (0x0C), Nearby Action (0x0F) and Nearby Info (0x10). Not AirPods (0x07), AirPlay
/// targets (0x09), Find My (0x12) and the others: they are no device to AirDrop to.
pub const APPLE_IN_USE: [u8; 4] = [0x05, 0x0c, 0x0f, 0x10];

/// The types of the Continuity messages in Apple's manufacturer data (after the company id): one after another, each
/// a type, a length and that many bytes. Read up to the first message that does not fit: bytes from the air.
pub fn continuity_types(data: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    let mut rest = data;
    while let [kind, length, tail @ ..] = rest {
        let length = usize::from(*length);
        if length > tail.len() {
            break;
        }
        types.push(*kind);
        rest = &tail[length..];
    }
    types
}

/// What a Quick Share advertisement says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advert {
    /// The four characters the endpoint is known by (they match the mDNS instance name).
    pub endpoint_id: String,
    /// The endpoint info: device type and a name when the device is visible, nothing readable otherwise.
    pub info: Vec<u8>,
    /// The Bluetooth address to connect to, only in the long form.
    pub bluetooth_address: Option<[u8; BLUETOOTH_ADDRESS_LEN]>,
    /// Whether this is the short form (a hidden device, no address) or the long one.
    pub fast: bool,
}

/// Reads the service data of a `FEF3` advertisement: the envelope, then the advertisement itself. Anything
/// that does not look right, or comes from a version this code does not know, is nothing.
pub fn parse_on_air(data: &[u8]) -> Option<Advert> {
    let (&first, rest) = data.split_first()?;
    // The version is in the top three bits; the socket version and the fast flag follow.
    if first >> 5 != 2 {
        return None;
    }
    let fast = first & 0b10 != 0;
    if fast {
        let (&length, rest) = rest.split_first()?;
        let payload = rest.get(..usize::from(length))?;
        parse_fast_payload(payload)
    } else {
        let rest = rest.strip_prefix(SERVICE_ID_HASH.as_slice())?;
        let (length, rest) = rest.split_first_chunk::<4>()?;
        let payload = rest.get(..usize::try_from(u32::from_be_bytes(*length)).ok()?)?;
        // The device token follows; an extended advertisement carries more after it (hashes of the other endpoints it
        // announces as gone), which is not read.
        (rest.len() - payload.len() >= DEVICE_TOKEN_LEN).then_some(())?;
        parse_long_payload(payload)
    }
}

/// `[version and strategy][endpoint id][info length][info]`.
fn parse_fast_payload(payload: &[u8]) -> Option<Advert> {
    let rest = payload.strip_prefix(&[VERSION_AND_PCP])?;
    let (id, rest) = rest.split_first_chunk::<ENDPOINT_ID_LEN>()?;
    let (&length, rest) = rest.split_first()?;
    let info = rest.get(..usize::from(length))?;
    Some(Advert { endpoint_id: endpoint_id_text(id)?, info: info.to_vec(), bluetooth_address: None, fast: true })
}

/// `[version and strategy][service id][endpoint id][info length][info][Bluetooth address][UWB length][flags]`.
fn parse_long_payload(payload: &[u8]) -> Option<Advert> {
    let rest = payload.strip_prefix(&[VERSION_AND_PCP])?.strip_prefix(SERVICE_ID_HASH.as_slice())?;
    let (id, rest) = rest.split_first_chunk::<ENDPOINT_ID_LEN>()?;
    let (&length, rest) = rest.split_first()?;
    let info = rest.get(..usize::from(length))?;
    let rest = &rest[usize::from(length)..];
    let (address, _uwb_and_flags) = rest.split_first_chunk::<BLUETOOTH_ADDRESS_LEN>()?;
    Some(Advert {
        endpoint_id: endpoint_id_text(id)?,
        info: info.to_vec(),
        bluetooth_address: Some(*address),
        fast: false,
    })
}

/// The endpoint id as text, if it is the four letters and digits that Quick Share uses.
fn endpoint_id_text(id: &[u8; ENDPOINT_ID_LEN]) -> Option<String> {
    id.iter().all(u8::is_ascii_alphanumeric).then(|| String::from_utf8_lossy(id).into_owned())
}

/// The characteristic of the `FEF3` service that holds the whole advertisement (name, address and all) of a receiver
/// that advertises only a short header on the air (Google's `ble_gatt_server.cc`).
pub const ADVERTISEMENT_CHARACTERISTIC: u128 = 0x00000000_0000_3000_8000_000000000000;

/// Connects to a phone that advertises a connectable Quick Share header, and reads the whole advertisement from its
/// GATT service: the way to learn the name and the Bluetooth address of a phone that does not broadcast them. The
/// address is the one of the advertisement heard on the air (`random` if it was a random one, as phones use).
#[cfg(windows)]
pub async fn read_advertisement(address: u64, random: bool) -> Result<Advert, BoxError> {
    use windows::core::GUID;
    use windows::Devices::Bluetooth::{BluetoothAddressType, BluetoothCacheMode, BluetoothLEDevice};
    use windows::Storage::Streams::DataReader;

    let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let kind = if random { BluetoothAddressType::Random } else { BluetoothAddressType::Public };
        let device = BluetoothLEDevice::FromBluetoothAddressWithBluetoothAddressTypeAsync(address, kind)
            .and_then(|operation| operation.join())
            .map_err(|e| e.to_string())?;
        // All the services, and the Quick Share one among them (asking for it by its UUID answered with none, though it is there).
        let all = device.GetGattServicesAsync().and_then(|operation| operation.join()).map_err(|e| e.to_string())?;
        let status = all.Status().map_err(|e| e.to_string())?;
        let wanted = GUID::from_u128(0x0000fef3_0000_1000_8000_00805f9b34fb);
        let service = all
            .Services()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|service| service.Uuid().is_ok_and(|uuid| uuid == wanted))
            .ok_or_else(|| format!("the device has no Quick Share GATT service (status {})", status.0))?;
        let found =
            service.GetCharacteristicsAsync().and_then(|operation| operation.join()).map_err(|e| e.to_string())?;
        let listed: Vec<String> = found
            .Characteristics()
            .map(|list| list.into_iter().filter_map(|c| c.Uuid().ok()).map(|uuid| format!("{uuid:?}")).collect())
            .unwrap_or_default();
        let target = GUID::from_u128(ADVERTISEMENT_CHARACTERISTIC);
        let characteristic = found
            .Characteristics()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|c| c.Uuid().is_ok_and(|uuid| uuid == target))
            .ok_or_else(|| format!("no advertisement characteristic; the service has {listed:?}"))?;
        let read = characteristic
            .ReadValueWithCacheModeAsync(BluetoothCacheMode::Uncached)
            .and_then(|operation| operation.join())
            .map_err(|e| e.to_string())?;
        let buffer = read.Value().map_err(|e| e.to_string())?;
        let mut data = vec![0u8; buffer.Length().map_err(|e| e.to_string())? as usize];
        DataReader::FromBuffer(&buffer).and_then(|reader| reader.ReadBytes(&mut data)).map_err(|e| e.to_string())?;
        Ok(data)
    })
    .await
    .map_err(|e| e.to_string())??;
    parse_on_air(&bytes).ok_or_else(|| format!("the advertisement is not a Quick Share one: {}", hex(&bytes)).into())
}

#[cfg(not(windows))]
pub async fn read_advertisement(_address: u64, _random: bool) -> Result<Advert, BoxError> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "reading a phone's GATT advertisement is only implemented on Windows",
    )
    .into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
/// A running scan; it stops when this is dropped.
pub struct Scanner {
    #[cfg(windows)]
    watcher: windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementWatcher,
}

impl Scanner {
    /// Whether it has ended by itself, as when the radio was switched off or its adapter reset: it does not come back
    /// with the radio, a new one is to be started.
    pub fn ended(&self) -> bool {
        #[cfg(windows)]
        {
            use windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementWatcherStatus as Status;
            self.watcher.Status().map_or(true, |status| status == Status::Aborted || status == Status::Stopped)
        }
        #[cfg(not(windows))]
        {
            true
        }
    }
}

#[cfg(windows)]
impl Drop for Scanner {
    fn drop(&mut self) {
        // Nothing useful can be done if stopping fails while shutting down.
        let _ = self.watcher.Stop();
    }
}

/// Starts listening. Every advertisement that is heard, including the answers to scan requests, goes to the
/// returned channel; the scan ends when the [`Scanner`] is dropped.
#[cfg(windows)]
pub fn start() -> Result<(Scanner, mpsc::UnboundedReceiver<Sighting>), BoxError> {
    use windows::Devices::Bluetooth::Advertisement::{
        BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher, BluetoothLEScanningMode,
    };
    use windows::Foundation::TypedEventHandler;
    use windows::Storage::Streams::DataReader;

    // Windows Runtime wants the multithreaded apartment, kept for the process (crate::winrt).
    crate::winrt::enter();

    let (found, heard) = mpsc::unbounded_channel();
    let watcher = BluetoothLEAdvertisementWatcher::new()?;
    // Active: the devices that answer scan requests (a name, more data) are heard in full.
    watcher.SetScanningMode(BluetoothLEScanningMode::Active)?;
    // Extended advertisements (up to 254 bytes) carry the long form of a Quick Share advertisement, with the name and the
    // Bluetooth address of the phone; without this Windows hands over only the legacy ones.
    watcher.SetAllowExtendedAdvertisements(true)?;
    watcher.Received(
        &TypedEventHandler::<BluetoothLEAdvertisementWatcher, BluetoothLEAdvertisementReceivedEventArgs>::new(
            move |_, args| {
                let Some(args) = args.as_ref() else { return Ok(()) };
                let advertisement = args.Advertisement()?;
                let mut sections = Vec::new();
                for section in advertisement.DataSections()? {
                    let buffer = section.Data()?;
                    let mut data = vec![0u8; buffer.Length()? as usize];
                    DataReader::FromBuffer(&buffer)?.ReadBytes(&mut data)?;
                    sections.push(Section { kind: section.DataType()?, data });
                }
                let name = advertisement.LocalName()?.to_string();
                let sighting = Sighting {
                    address: args.BluetoothAddress()?,
                    rssi: args.RawSignalStrengthInDBm()?,
                    connectable: args.IsConnectable()?,
                    name: (!name.is_empty()).then_some(name),
                    sections,
                };
                // Nobody listening any more means the scan is being stopped.
                let _ = found.send(sighting);
                Ok(())
            },
        ),
    )?;
    watcher.Start()?;
    Ok((Scanner { watcher }, heard))
}

#[cfg(not(windows))]
pub fn start() -> Result<(Scanner, mpsc::UnboundedReceiver<Sighting>), BoxError> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Bluetooth scanning is only implemented on Windows")
        .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
    }

    /// What a Galaxy phone on the foreground receiving screen broadcasts (an extended advertisement): the long
    /// form, the device token, and after it hashes that are not read.
    #[test]
    fn the_long_advertisement_of_a_phone_with_trailing_data_gives_its_name_and_address() {
        let data = from_hex(
            "48fc9f5e0000003723fc9f5e4f4147532622b612f94fd94181b9972018680988622211416e6e6127732070686f6e652030303031020101\
             0e1f2a3b4c5d00004368023fa0179f1583a02e27ff83025be5a9d237022013023f7bac5c72053cd516cca9c1175f841505101f00841506\
             601f00841504701f00841507601f00831501ffff",
        );
        let advert = parse_on_air(&data).expect("a long advertisement");
        assert!(!advert.fast);
        assert_eq!(advert.endpoint_id, "OAGS");
        assert_eq!(advert.bluetooth_address, Some([0x0e, 0x1f, 0x2a, 0x3b, 0x4c, 0x5d]));
        assert!(String::from_utf8_lossy(&advert.info).contains("Anna's phone 0001"));
    }
    use crate::quickshare::ble;

    fn sighting(sections: Vec<Section>) -> Sighting {
        Sighting { address: 0xaabbccddeeff, rssi: -60, connectable: true, name: None, sections }
    }

    fn service_section(uuid: u16, data: &[u8]) -> Section {
        let mut bytes = uuid.to_le_bytes().to_vec();
        bytes.extend_from_slice(data);
        Section { kind: SERVICE_DATA_16, data: bytes }
    }

    #[test]
    fn a_fast_advertisement_that_we_build_is_read_back() {
        let payload = ble::fast_advertisement(b"AbCd", &[1, 2, 3]).unwrap();
        let on_air = ble::fast_on_air(&payload, [9, 9]).unwrap();
        let advert = parse_on_air(&on_air).unwrap();
        assert_eq!(
            advert,
            Advert { endpoint_id: "AbCd".into(), info: vec![1, 2, 3], bluetooth_address: None, fast: true }
        );
    }

    #[test]
    fn a_long_advertisement_that_we_build_is_read_back_with_its_address() {
        let payload = ble::long_advertisement(b"Wxyz", b"a name", [1, 2, 3, 4, 5, 6]).unwrap();
        let on_air = ble::long_on_air(&payload, [7, 7]).unwrap();
        let advert = parse_on_air(&on_air).unwrap();
        assert_eq!(advert.endpoint_id, "Wxyz");
        assert_eq!(advert.info, b"a name");
        assert_eq!(advert.bluetooth_address, Some([1, 2, 3, 4, 5, 6]));
        assert!(!advert.fast);
    }

    #[test]
    fn a_real_advertisement_seen_on_the_air_is_read() {
        // Captured from a nearby Windows Quick Share app (see ble.rs): envelope 0x4a, 23-byte payload, token.
        let mut on_air = vec![0x4a, 0x17];
        on_air.extend_from_slice(&[
            0x23, 0x4d, 0x35, 0x44, 0x4a, 0x11, 0x16, 0x01, 0xbf, 0x25, 0x14, 0x02, 0x4c, 0xc9, 0x38, 0x2f, 0x38, 0xec,
            0x67, 0x90, 0xba, 0x19, 0x41,
        ]);
        on_air.extend_from_slice(&[0x01, 0x02]);
        let advert = parse_on_air(&on_air).unwrap();
        assert_eq!(advert.endpoint_id, "M5DJ");
        assert_eq!(advert.info.len(), 0x11);
    }

    #[test]
    fn what_is_not_a_quick_share_advertisement_is_nothing() {
        assert_eq!(parse_on_air(&[]), None);
        // Another version of the envelope.
        assert_eq!(parse_on_air(&[0x2a, 0x00]), None);
        // A length that runs past the end.
        assert_eq!(parse_on_air(&[0x4a, 0x20, 0x23, b'A', b'b', b'C', b'd', 0]), None);
        // An endpoint id that is not letters and digits.
        let payload = [0x23, b'A', b'b', 0xff, b'd', 0];
        let mut on_air = vec![0x4a, payload.len() as u8];
        on_air.extend_from_slice(&payload);
        assert_eq!(parse_on_air(&on_air), None);
        // A long form of another service.
        let mut other = vec![0x48, 1, 2, 3, 0, 0, 0, 0];
        assert_eq!(parse_on_air(&other), None);
        other.truncate(3);
        assert_eq!(parse_on_air(&other), None);
    }

    #[test]
    fn a_long_form_whose_length_lies_is_nothing_and_never_panics() {
        let mut on_air = vec![0x48];
        on_air.extend_from_slice(&SERVICE_ID_HASH);
        on_air.extend_from_slice(&u32::MAX.to_be_bytes());
        on_air.extend_from_slice(&[0x23; 10]);
        assert_eq!(parse_on_air(&on_air), None);
        // Every prefix of a good advertisement is either read or refused, never a panic.
        let payload = ble::long_advertisement(b"Wxyz", b"a name", [1, 2, 3, 4, 5, 6]).unwrap();
        let good = ble::long_on_air(&payload, [7, 7]).unwrap();
        for cut in 0..good.len() {
            let _ = parse_on_air(&good[..cut]);
        }
    }

    #[test]
    fn service_data_is_found_by_its_uuid_and_apple_by_its_company_id() {
        let phone = sighting(vec![service_section(SERVICE_UUID, &[1, 2]), service_section(0xfe2c, &[3])]);
        assert_eq!(phone.service_data(SERVICE_UUID), Some([1, 2].as_slice()));
        assert_eq!(phone.service_data(0xfe2c), Some([3].as_slice()));
        assert_eq!(phone.service_data(0x1234), None);
        assert!(!phone.is_apple());

        let apple = sighting(vec![Section { kind: MANUFACTURER_DATA, data: vec![0x4c, 0x00, 0x10, 0x05] }]);
        assert!(apple.is_apple());
        assert_eq!(apple.manufacturer_data().next(), Some((0x004c, [0x10, 0x05].as_slice())));
        let other = sighting(vec![Section { kind: MANUFACTURER_DATA, data: vec![0x75, 0x00, 0x42] }]);
        assert!(!other.is_apple(), "0x0075 is Samsung's");
        // A manufacturer structure too short to hold a company id is ignored.
        assert!(!sighting(vec![Section { kind: MANUFACTURER_DATA, data: vec![0x4c] }]).is_apple());
    }

    #[test]
    fn an_apple_device_in_use_is_told_by_its_continuity_messages() {
        let apple = |continuity: &[u8]| {
            let mut data = vec![0x4c, 0x00];
            data.extend_from_slice(continuity);
            sighting(vec![Section { kind: MANUFACTURER_DATA, data }])
        };
        // An idle iPhone: Nearby Info only (with the screen on, in "Everyone for 10 minutes" as well).
        assert!(apple(&[0x10, 0x05, 0x01, 0x18, 0x4a, 0x3b, 0x2c]).is_apple_in_use());
        // Its share sheet open: AirDrop, after Nearby Info.
        assert!(apple(&[
            0x10, 0x02, 0x0b, 0x00, 0x05, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x00
        ])
        .is_apple_in_use());
        // Handoff, and a Nearby Action.
        assert!(apple(&[0x0c, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_apple_in_use());
        assert!(apple(&[0x0f, 0x05, 0x90, 0x00, 0x1f, 0x1e, 0x1d]).is_apple_in_use());
        // AirPods, an AirPlay target, a Find My tag: Apple's, but nothing to send to.
        assert!(!apple(&[0x07, 0x03, 0x01, 0x0e, 0x20]).is_apple_in_use());
        assert!(!apple(&[0x09, 0x02, 0x13, 0x04]).is_apple_in_use());
        assert!(!apple(&[0x12, 0x02, 0x00, 0x03]).is_apple_in_use());
        // A message longer than what is there ends the reading: what came before it still counts.
        assert_eq!(continuity_types(&[0x07, 0x01, 0x00, 0x10, 0x09, 0x01]), vec![0x07]);
        assert!(!apple(&[0x10, 0x09, 0x01]).is_apple_in_use());
        assert!(continuity_types(&[]).is_empty());
        // Someone else's manufacturer data with the same bytes is not Apple's.
        let samsung = sighting(vec![Section { kind: MANUFACTURER_DATA, data: vec![0x75, 0x00, 0x10, 0x01, 0x00] }]);
        assert!(!samsung.is_apple_in_use());
    }
}
