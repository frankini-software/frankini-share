// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Bluetooth LE advertisement with which a receiver tells phones that it is there.
//!
//! Google's Quick Share receivers advertise on BLE as well as on the local network, and a phone that is
//! not on a shared Wi-Fi finds them this way. This
//! module builds the "fast" form, which carries the endpoint id and a short endpoint info as service
//! data under the 16-bit UUID `FEF3`, the long form, which carries the name and the Bluetooth address,
//! and the GATT form with which Google's own receivers deliver the long form to every phone: a short
//! header in a connectable legacy advertisement, and the long form in a characteristic that the phone
//! reads after connecting (`StartGattAdvertisingLocked` in Google's `ble.cc`).

use crate::BoxError;

/// The 16-bit service UUID of Nearby Connections ("copresence"): `0000FEF3-0000-1000-8000-00805F9B34FB`.
pub const SERVICE_UUID: u16 = 0xfef3;

/// The 16-bit service UUID of the "fast initiation" beacon that a sender uses to wake receivers up.
pub const FAST_INIT_UUID: u16 = 0xfe2c;

/// The AD structure type of service data with a 16-bit UUID.
#[cfg_attr(not(windows), allow(dead_code))]
const SERVICE_DATA_16: u8 = 0x16;

/// The longest endpoint info a fast advertisement may carry. A visible device name does not fit.
pub const MAX_FAST_INFO_BYTES: usize = 17;

/// The first byte: the version of the advertisement format (1) in the top three bits, the strategy in
/// the low five (3 is point to point, the one Quick Share uses).
pub const VERSION_AND_PCP: u8 = 0x23;

pub const ENDPOINT_ID_LEN: usize = 4;

/// The longest endpoint info a long advertisement may carry.
pub const MAX_LONG_INFO_BYTES: usize = 131;

/// The first three bytes of SHA-256("NearbySharing"): the service id as it appears on the air.
pub const SERVICE_ID_HASH: [u8; 3] = [0xfc, 0x9f, 0x5e];

pub const BLUETOOTH_ADDRESS_LEN: usize = 6;

/// The data of a fast advertisement: `[version and strategy][endpoint id][info length][info]`, or
/// nothing if the info is too long for it.
pub fn fast_advertisement(endpoint_id: &[u8; ENDPOINT_ID_LEN], info: &[u8]) -> Option<Vec<u8>> {
    if info.len() > MAX_FAST_INFO_BYTES {
        return None;
    }
    let mut data = vec![VERSION_AND_PCP];
    data.extend_from_slice(endpoint_id);
    data.push(info.len() as u8);
    data.extend_from_slice(info);
    Some(data)
}

/// The data of a long advertisement, which a visible device name needs. It adds the service id and the
/// Bluetooth address (the phone connects to it), and ends with an empty UWB address and a flags byte
/// whose only bit says that WebRTC is available, which it is not here. It does not fit a legacy
/// advertisement: it goes out as an extended one.
///
/// `[version and strategy][service id][endpoint id][info length][info][Bluetooth address][UWB length 0][flags]`
pub fn long_advertisement(
    endpoint_id: &[u8; ENDPOINT_ID_LEN],
    info: &[u8],
    bluetooth_address: [u8; BLUETOOTH_ADDRESS_LEN],
) -> Option<Vec<u8>> {
    if info.len() > MAX_LONG_INFO_BYTES {
        return None;
    }
    let mut data = vec![VERSION_AND_PCP];
    data.extend_from_slice(&SERVICE_ID_HASH);
    data.extend_from_slice(endpoint_id);
    data.push(info.len() as u8);
    data.extend_from_slice(info);
    data.extend_from_slice(&bluetooth_address);
    data.extend_from_slice(&[0, 0]);
    Some(data)
}

/// The version of the advertisement format that goes over the air. The advertisements above are its
/// payload; phones refuse a payload that comes without this envelope (the byte `0x23` that starts them
/// would be read as version 1, which they do not accept).
const ON_AIR_VERSION: u8 = 2;
/// The version of the socket protocol the advertiser speaks, also carried in the envelope.
const ON_AIR_SOCKET_VERSION: u8 = 2;

/// The random bytes with which a device tells its own advertisements apart.
pub const DEVICE_TOKEN_LEN: usize = 2;

/// The longest service data a legacy advertisement can hold, after the UUID.
const MAX_LEGACY_SERVICE_DATA: usize = 27;

/// The first byte of the envelope: the version in the top three bits, the socket version in the next
/// three, the fast flag, and a last bit for a second profile that is not used here.
fn envelope_first_byte(fast: bool) -> u8 {
    (ON_AIR_VERSION << 5) | (ON_AIR_SOCKET_VERSION << 2) | (u8::from(fast) << 1)
}

/// The service data of a fast advertisement as it goes over the air: `[0x4a][payload length][payload][device
/// token]`, or nothing if it does not fit a legacy advertisement (27 bytes).
pub fn fast_on_air(payload: &[u8], device_token: [u8; DEVICE_TOKEN_LEN]) -> Option<Vec<u8>> {
    let mut data = vec![envelope_first_byte(true), u8::try_from(payload.len()).ok()?];
    data.extend_from_slice(payload);
    data.extend_from_slice(&device_token);
    (data.len() <= MAX_LEGACY_SERVICE_DATA).then_some(data)
}

/// The service data of a long advertisement as it goes over the air: `[0x48][service id][payload length,
/// four bytes, big-endian][payload][device token]`. It needs an extended advertisement.
pub fn long_on_air(payload: &[u8], device_token: [u8; DEVICE_TOKEN_LEN]) -> Option<Vec<u8>> {
    let mut data = vec![envelope_first_byte(false)];
    data.extend_from_slice(&SERVICE_ID_HASH);
    data.extend_from_slice(&u32::try_from(payload.len()).ok()?.to_be_bytes());
    data.extend_from_slice(payload);
    data.extend_from_slice(&device_token);
    Some(data)
}

/// The length of the service id Bloom filter in an advertisement header.
const BLOOM_FILTER_BYTES: usize = 10;

/// How many bit positions the Bloom filter sets for each service id.
const BLOOM_FILTER_HASHES: i32 = 5;

/// The length of the hash with which an advertisement header names the advertisements behind it.
const ADVERTISEMENT_HASH_BYTES: usize = 4;

/// The length of the random service id that Google mixes into every header, so that a header does not
/// tell which services a device offers.
pub const DUMMY_SERVICE_ID_BYTES: usize = 128;

/// The service id of Quick Share, as the Bloom filter of a header holds it.
pub const SERVICE_ID: &str = "NearbySharing";

/// The UUID of the characteristic that holds the advertisement of `slot`: the all-zero name-based UUID
/// `00000000-0000-3000-8000-000000000000` with the slot in its last bits (`GenerateAdvertisementUuid`).
pub fn slot_uuid(slot: u8) -> u128 {
    0x0000_0000_0000_3000_8000_0000_0000_0000 | u128::from(slot)
}

/// MurmurHash3, x64 128-bit variant (Austin Appleby's reference code), which Google's Bloom filter uses.
fn murmur3_x64_128(data: &[u8], seed: u32) -> (u64, u64) {
    const C1: u64 = 0x87c3_7b91_1142_53d5;
    const C2: u64 = 0x4cf5_ad43_2745_937f;
    let fmix = |mut k: u64| {
        k ^= k >> 33;
        k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
        k ^= k >> 33;
        k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        k ^ (k >> 33)
    };
    let mut h1 = u64::from(seed);
    let mut h2 = u64::from(seed);
    let (blocks, tail) = data.as_chunks::<16>();
    for block in blocks {
        let k1 = u64::from_le_bytes(block[..8].try_into().unwrap_or_default());
        let k2 = u64::from_le_bytes(block[8..].try_into().unwrap_or_default());
        h1 ^= k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 = h1.rotate_left(27).wrapping_add(h2).wrapping_mul(5).wrapping_add(0x52dc_e729);
        h2 ^= k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 = h2.rotate_left(31).wrapping_add(h1).wrapping_mul(5).wrapping_add(0x3849_5ab5);
    }
    let word = |bytes: &[u8]| bytes.iter().rev().fold(0u64, |word, byte| word << 8 | u64::from(*byte));
    if tail.len() > 8 {
        h2 ^= word(&tail[8..]).wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
    }
    if !tail.is_empty() {
        h1 ^= word(&tail[..tail.len().min(8)]).wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
    }
    let length = data.len() as u64;
    h1 ^= length;
    h2 ^= length;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix(h1);
    h2 = fmix(h2);
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    (h1, h2)
}

/// Adds `item` to an 80-bit Bloom filter as Google's `BloomFilter::Add` does: five positions from the low
/// 64 bits of the hash, bit `n` of the filter being bit `n % 8` of byte `n / 8`.
fn bloom_add(filter: &mut [u8; BLOOM_FILTER_BYTES], item: &[u8]) {
    let (low, _) = murmur3_x64_128(item, 0);
    let first = low as u32 as i32;
    let second = (low >> 32) as u32 as i32;
    let bits = (BLOOM_FILTER_BYTES * 8) as u32;
    for round in 1..=BLOOM_FILTER_HASHES {
        let mut combined = first.wrapping_add(round.wrapping_mul(second));
        if combined < 0 {
            combined = !combined;
        }
        let position = combined as u32 % bits;
        filter[(position / 8) as usize] |= 1 << (position % 8);
    }
}

/// The first four bytes of SHA-256, Google's `GenerateAdvertisementHash`.
fn advertisement_hash(bytes: &[u8]) -> [u8; ADVERTISEMENT_HASH_BYTES] {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    [digest[0], digest[1], digest[2], digest[3]]
}

/// The header of a GATT advertisement, which says that `slots` advertisements of [`SERVICE_ID`] wait in
/// the characteristics of the `FEF3` service (`Ble::CreateAdvertisementHeader`):
/// `[version 2, extended flag, number of slots][Bloom filter of the service ids, 10 bytes][hash of the
/// advertisements, 4 bytes][L2CAP PSM, 2 bytes, 0 for none]`, 17 bytes, which fit a legacy advertisement.
/// `dummy` is a random service id: it goes into the filter and starts the chain of hashes.
/// `extended` says that the same advertisements also go out as extended ones; a phone that can read those
/// then waits 3 seconds for them before it connects.
pub fn advertisement_header(slots: &[Vec<u8>], dummy: &[u8], extended: bool) -> Option<Vec<u8>> {
    const VERSION: u8 = 2;
    const MAX_SLOTS: usize = 0x0f;
    if slots.is_empty() || slots.len() > MAX_SLOTS {
        return None;
    }
    let mut filter = [0u8; BLOOM_FILTER_BYTES];
    bloom_add(&mut filter, dummy);
    let mut hash = advertisement_hash(dummy);
    for slot in slots {
        bloom_add(&mut filter, SERVICE_ID.as_bytes());
        let mut chained = hash.to_vec();
        chained.extend_from_slice(slot);
        hash = advertisement_hash(&chained);
    }
    let mut header = vec![VERSION << 5 | u8::from(extended) << 4 | slots.len() as u8];
    header.extend_from_slice(&filter);
    header.extend_from_slice(&hash);
    header.extend_from_slice(&[0, 0]);
    Some(header)
}

/// What the probe needs to know about the Bluetooth adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterInfo {
    /// The adapter's own address, most significant byte first, as it is written in an advertisement.
    pub address: [u8; BLUETOOTH_ADDRESS_LEN],
    /// Whether the adapter can send extended advertisements, which a long one needs.
    pub extended_advertising: bool,
}

/// How a sender's fast-initiation beacon asks the receiver to react.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastInitKind {
    /// Show a notification on nearby receivers.
    Notify,
    /// Wake receivers up without a notification, as a phone does while its share sheet is open.
    Silent,
}

/// The data of the beacon with which a sender wakes receivers up, so that they start announcing
/// themselves. A receiver ignores it unless the model id and the layout match, so the random tail is
/// the only free part. Layout (from `fast_init_ble_beacon.h` and NearDrop's notes):
/// `[model id fc 12 8e][flags][transmit power][9 zeros][10 random bytes]`, 24 bytes in all.
///
/// The flags byte is the version in the top three bits, the kind in the next three, then one bit each
/// for UWB and sender certificates; the beacons seen on the air carry the certificate bit.
pub fn fast_init_beacon(kind: FastInitKind, random: [u8; 10]) -> Vec<u8> {
    const MODEL_ID: [u8; 3] = [0xfc, 0x12, 0x8e];
    const SENDER_CERT_BIT: u8 = 0b01;
    const KIND_SHIFT: u8 = 2;
    // The value NearDrop documents; its meaning (an adjusted transmit power) is not important here.
    const TRANSMIT_POWER: u8 = 0x42;
    let flags = (match kind {
        FastInitKind::Notify => 0,
        FastInitKind::Silent => 1,
    } << KIND_SHIFT)
        | SENDER_CERT_BIT;
    let mut data = MODEL_ID.to_vec();
    data.push(flags);
    data.push(TRANSMIT_POWER);
    data.extend_from_slice(&[0; 9]);
    data.extend_from_slice(&random);
    data
}

/// The content of the service data structure: the UUID, little-endian, then the data.
fn service_data(uuid: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = uuid.to_le_bytes().to_vec();
    bytes.extend_from_slice(data);
    bytes
}

/// Whether an advertisement that was started is still on the air.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnAir {
    Yes,
    /// Off the air, with what Windows said about it, for the log. `radio_gone`: because the radio went away (switched
    /// off, or its adapter reset or taken out), and with it everything else that was running on it.
    No {
        why: String,
        radio_gone: bool,
    },
}

/// What Windows says about a started advertisement, from its status now, read from the object (whether that status
/// means it is on the air, and its name; `Err` when it could not be read), and the last status change Windows reported
/// with its event, if any. The status decides: the event is delivered on another thread, so the one from a start
/// (Aborted and then Started again, seen with the GATT form) can arrive after the status already moved on. Only the
/// event carries the error, so it says why.
pub fn judge(status: Result<(bool, String), String>, last_change: Option<&Change>) -> OnAir {
    let changed =
        last_change.map_or_else(|| "no change reported".to_string(), |change| format!("last change {}", change.said));
    let radio_gone = last_change.is_some_and(|change| change.radio_gone);
    match status {
        Ok((true, _)) => OnAir::Yes,
        Ok((false, status)) => OnAir::No { why: format!("status {status}; {changed}"), radio_gone },
        Err(why) => OnAir::No { why: format!("the status could not be read: {why}; {changed}"), radio_gone },
    }
}

/// A status change of an advertisement as Windows reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The status and the error, for the log.
    pub said: String,
    /// Whether the error is that the radio is not available.
    pub radio_gone: bool,
}

/// The last status change Windows reported for an advertisement, kept by its status-changed handler.
#[cfg(windows)]
#[derive(Clone, Default)]
struct LastChange(std::sync::Arc<std::sync::Mutex<Option<Change>>>);

#[cfg(windows)]
impl LastChange {
    fn record(&self, status: impl std::fmt::Debug, error: windows::Devices::Bluetooth::BluetoothError) {
        let radio_gone = error == windows::Devices::Bluetooth::BluetoothError::RadioNotAvailable;
        let change = Change { said: format!("{status:?}, error {error:?}"), radio_gone };
        *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(change);
    }

    fn get(&self) -> Option<Change> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

/// A running advertisement; it stops when this is dropped.
pub struct Advertiser {
    #[cfg(windows)]
    publisher: windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher,
    #[cfg(windows)]
    last_change: LastChange,
    /// The status-changed handler's token, removed when the advertiser goes away.
    #[cfg(windows)]
    status_token: i64,
}

impl Advertiser {
    /// Whether the radio is still advertising. Windows can stop a publisher on its own, for instance when
    /// the radio is busy with a connection or another application takes over.
    pub fn on_air(&self) -> OnAir {
        #[cfg(windows)]
        {
            use windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisherStatus as Status;
            let status = self
                .publisher
                .Status()
                .map(|status| (status == Status::Started, format!("{status:?}")))
                .map_err(|error| error.to_string());
            judge(status, self.last_change.get().as_ref())
        }
        #[cfg(not(windows))]
        {
            OnAir::No { why: "Bluetooth is only implemented on Windows".into(), radio_gone: false }
        }
    }
}

#[cfg(windows)]
impl Drop for Advertiser {
    fn drop(&mut self) {
        // Nothing useful can be done if stopping fails while we are shutting down.
        let _ = self.publisher.Stop();
        let _ = self.publisher.RemoveStatusChanged(self.status_token);
    }
}

/// Windows Runtime wants the thread in the multithreaded apartment, kept for the process ([`crate::winrt`]).
#[cfg(windows)]
fn join_apartment() {
    crate::winrt::enter();
}

/// What the query for the computer's own Bluetooth adapter found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Adapter {
    Present(AdapterInfo),
    /// Windows has no default adapter: there is none, or it is being reset and comes back by itself.
    Absent,
    /// The query failed for another reason: it says nothing about the adapter.
    Unknown(String),
}

/// Whether an error of `BluetoothAdapter::GetDefaultAsync` is its empty answer: Windows answered, with no adapter.
/// windows-rs reports an empty (null) result as an error that carries S_OK ("The operation completed
/// successfully"), which is not a failure of the query.
pub fn is_empty_answer(hresult: i32) -> bool {
    hresult == 0
}

/// Asks Windows for the default Bluetooth adapter: its address and whether it can advertise in the extended form.
#[cfg(windows)]
pub async fn adapter() -> Adapter {
    use windows::Devices::Bluetooth::BluetoothAdapter;

    join_apartment();
    let operation = match BluetoothAdapter::GetDefaultAsync() {
        Ok(operation) => operation,
        Err(error) => return Adapter::Unknown(error.to_string()),
    };
    let adapter = match operation.await {
        Ok(adapter) => adapter,
        Err(error) if is_empty_answer(error.code().0) => return Adapter::Absent,
        Err(error) => return Adapter::Unknown(error.to_string()),
    };
    let read = || -> windows::core::Result<AdapterInfo> {
        let address = adapter.BluetoothAddress()?.to_be_bytes();
        // The address is 48 bits wide, so the two leading bytes of the 64-bit value are zero.
        let mut six = [0u8; BLUETOOTH_ADDRESS_LEN];
        six.copy_from_slice(&address[2..]);
        Ok(AdapterInfo { address: six, extended_advertising: adapter.IsExtendedAdvertisingSupported()? })
    };
    match read() {
        Ok(info) => Adapter::Present(info),
        Err(error) => Adapter::Unknown(error.to_string()),
    }
}

#[cfg(not(windows))]
pub async fn adapter() -> Adapter {
    Adapter::Unknown("Bluetooth is only implemented on Windows".into())
}

/// The state of the default Bluetooth adapter's radio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Radio {
    On,
    /// Powered off, as by the Bluetooth switch in Windows.
    Off,
    /// Powered off and held off by the adapter's firmware or a hardware switch.
    Disabled,
    /// Windows has no default adapter: there is none, or it is disabled in Windows.
    NoAdapter,
    /// The query failed or Windows does not know the state: it says nothing about the radio.
    Unknown(String),
}

/// Reads the state of the default Bluetooth adapter's radio. It only reads: the radio is left as it is.
///
/// It waits for the answers on the calling thread, which may be a runtime's thread: Windows answers both queries
/// from what it already holds.
#[cfg(windows)]
pub fn radio() -> Radio {
    use windows::Devices::Bluetooth::BluetoothAdapter;
    use windows::Devices::Radios::RadioState;

    join_apartment();
    let adapter = match BluetoothAdapter::GetDefaultAsync().and_then(|operation| operation.join()) {
        Ok(adapter) => adapter,
        Err(error) if is_empty_answer(error.code().0) => return Radio::NoAdapter,
        Err(error) => return Radio::Unknown(error.to_string()),
    };
    let state = match adapter.GetRadioAsync().and_then(|operation| operation.join()).and_then(|radio| radio.State()) {
        Ok(state) => state,
        Err(error) if is_empty_answer(error.code().0) => return Radio::Unknown("the adapter has no radio".into()),
        Err(error) => return Radio::Unknown(error.to_string()),
    };
    match state {
        RadioState::On => Radio::On,
        RadioState::Off => Radio::Off,
        RadioState::Disabled => Radio::Disabled,
        _ => Radio::Unknown("Windows does not know the radio's state".into()),
    }
}

#[cfg(not(windows))]
pub fn radio() -> Radio {
    Radio::Unknown("Bluetooth is only implemented on Windows".into())
}

/// The default Bluetooth adapter's address and extended advertising, or why there is none to use.
pub async fn adapter_info() -> Result<AdapterInfo, BoxError> {
    match adapter().await {
        Adapter::Present(info) => Ok(info),
        Adapter::Absent => {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "this computer has no Bluetooth adapter").into())
        }
        Adapter::Unknown(why) => {
            Err(std::io::Error::other(format!("the Bluetooth adapter could not be read: {why}")).into())
        }
    }
}

/// Starts advertising `data` (the content of a fast or long advertisement) as service data. The long
/// form must go out as an extended advertisement; the fast form fits a legacy one.
#[cfg(windows)]
pub async fn advertise(uuid: u16, data: &[u8], extended: bool) -> Result<Advertiser, BoxError> {
    use std::io;
    use std::time::Duration;

    use windows::Devices::Bluetooth::Advertisement::{
        BluetoothLEAdvertisement, BluetoothLEAdvertisementDataSection, BluetoothLEAdvertisementPublisher,
        BluetoothLEAdvertisementPublisherStatus, BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
    };
    use windows::Foundation::TypedEventHandler;
    use windows::Storage::Streams::DataWriter;

    const START_TIMEOUT: Duration = Duration::from_secs(3);
    const POLL: Duration = Duration::from_millis(50);

    join_apartment();

    let writer = DataWriter::new()?;
    writer.WriteBytes(&service_data(uuid, data))?;
    let section = BluetoothLEAdvertisementDataSection::Create(SERVICE_DATA_16, &writer.DetachBuffer()?)?;
    let advertisement = BluetoothLEAdvertisement::new()?;
    advertisement.DataSections()?.Append(&section)?;

    let publisher = BluetoothLEAdvertisementPublisher::Create(&advertisement)?;
    publisher.SetUseExtendedAdvertisement(extended)?;
    let last_change = LastChange::default();
    let recorder = last_change.clone();
    let status_token = publisher.StatusChanged(&TypedEventHandler::new(
        move |_, args: windows::core::Ref<BluetoothLEAdvertisementPublisherStatusChangedEventArgs>| {
            if let Some(args) = args.as_ref() {
                recorder.record(args.Status()?, args.Error()?);
            }
            Ok(())
        },
    ))?;
    // Built at once, so that every early return below drops it: that stops the publisher and removes the handler.
    let advertiser = Advertiser { publisher, last_change, status_token };
    advertiser.publisher.Start()?;

    let started = tokio::time::timeout(START_TIMEOUT, async {
        loop {
            match advertiser.publisher.Status()? {
                BluetoothLEAdvertisementPublisherStatus::Started => return Ok(()),
                BluetoothLEAdvertisementPublisherStatus::Aborted => {
                    return Err(io::Error::other("the Bluetooth radio refused to advertise (is Bluetooth on?)").into())
                }
                _ => tokio::time::sleep(POLL).await,
            }
        }
    })
    .await;
    match started {
        Ok(Ok(())) => Ok(advertiser),
        Ok(Err::<(), BoxError>(error)) => Err(error),
        Err(_) => Err(io::Error::other("the Bluetooth advertisement did not start in time").into()),
    }
}

#[cfg(not(windows))]
pub async fn advertise(_uuid: u16, _data: &[u8], _extended: bool) -> Result<Advertiser, BoxError> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Bluetooth advertising is only implemented on Windows")
        .into())
}

/// A running connectable advertisement, sent by a GATT service; it stops when this is dropped.
pub struct ConnectableAdvertiser {
    #[cfg(windows)]
    provider: windows::Devices::Bluetooth::GenericAttributeProfile::GattServiceProvider,
    /// The characteristics whose events we handle; kept so that their handlers live as long as the service.
    #[cfg(windows)]
    characteristics: Vec<windows::Devices::Bluetooth::GenericAttributeProfile::GattLocalCharacteristic>,
    /// The event handlers registered on the service and its characteristics. They are removed when the advertiser
    /// goes away, so that what they hold (the channel to the Weave server, which then ends) is let go even if Windows
    /// keeps the objects a while longer.
    #[cfg(windows)]
    registrations: Vec<Registration>,
    #[cfg(windows)]
    last_change: LastChange,
}

impl ConnectableAdvertiser {
    /// Whether the service is still advertising. Windows can abort its advertisement on its own, for instance
    /// around a Bluetooth connection.
    pub fn on_air(&self) -> OnAir {
        #[cfg(windows)]
        {
            use windows::Devices::Bluetooth::GenericAttributeProfile::GattServiceProviderAdvertisementStatus as Status;
            let status = self
                .provider
                .AdvertisementStatus()
                .map(|status| {
                    let on_air = status == Status::Started || status == Status::StartedWithoutAllAdvertisementData;
                    (on_air, format!("{status:?}"))
                })
                .map_err(|error| error.to_string());
            judge(status, self.last_change.get().as_ref())
        }
        #[cfg(not(windows))]
        {
            OnAir::No { why: "Bluetooth is only implemented on Windows".into(), radio_gone: false }
        }
    }
}

/// An event handler registered with Windows, with what it is registered on and its token.
#[cfg(windows)]
enum Registration {
    Write(windows::Devices::Bluetooth::GenericAttributeProfile::GattLocalCharacteristic, i64),
    Subscribers(windows::Devices::Bluetooth::GenericAttributeProfile::GattLocalCharacteristic, i64),
    Status(i64),
}

/// The characteristic a phone writes its Weave packets to (the client-to-server direction of the BLE socket).
pub const WEAVE_WRITE_UUID: u128 = 0x0000_0100_0004_1000_8000_001a_1100_0101;
/// The characteristic a phone subscribes to for the server's Weave packets.
pub const WEAVE_INDICATE_UUID: u128 = 0x0000_0100_0004_1000_8000_001a_1100_0102;

#[cfg(windows)]
impl Drop for ConnectableAdvertiser {
    fn drop(&mut self) {
        let _ = self.provider.StopAdvertising();
        for registration in self.registrations.drain(..) {
            // The service is going away; a handler that cannot be removed goes with it.
            let _ = match registration {
                Registration::Write(characteristic, token) => characteristic.RemoveWriteRequested(token),
                Registration::Subscribers(characteristic, token) => {
                    characteristic.RemoveSubscribedClientsChanged(token)
                }
                Registration::Status(token) => self.provider.RemoveAdvertisementStatusChanged(token),
            };
        }
    }
}

/// Starts a legacy advertisement that phones can connect to over BLE, with `data` as the service data
/// of `uuid`. A `BluetoothLEAdvertisementPublisher` advertisement cannot be connected to: with one, the
/// phone's GATT connection times out at the link layer. Windows only sends a connectable
/// advertisement on behalf of a GATT service, which is also how Google's Windows app does it
/// (`ble_gatt_server.cc`: connectable, discoverable, service data without the UUID). Such an
/// advertisement is legacy, so `data` must fit 27 bytes.
pub async fn advertise_connectable(uuid: u16, data: &[u8]) -> Result<ConnectableAdvertiser, BoxError> {
    advertise_service(uuid, data, &[], false, None).await
}

/// Starts the GATT form of an advertisement: `header` (see [`advertisement_header`]) in a connectable
/// advertisement of the `FEF3` service, and each of `slots` in the readable characteristic of its slot.
pub async fn advertise_gatt(header: &[u8], slots: &[Vec<u8>]) -> Result<ConnectableAdvertiser, BoxError> {
    let characteristics: Vec<(u128, Vec<u8>)> =
        slots.iter().enumerate().map(|(slot, data)| (slot_uuid(slot as u8), data.clone())).collect();
    advertise_service(SERVICE_UUID, header, &characteristics, false, None).await
}

/// The device on the other end of a GATT session: the session's device id on Windows, the link on a stick. Every
/// write to the Weave characteristic says which device made it, so that a Weave socket belongs to one device.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Central(pub String);

/// What a phone does on the Weave characteristics.
#[derive(Debug)]
pub enum GattEvent {
    /// `central` wrote these bytes; `max_value` is the most one notification can carry to it on this link.
    Write { central: Central, bytes: Vec<u8>, max_value: usize },
    /// The devices subscribed to the indicate characteristic changed: these are subscribed now.
    Subscribers(Vec<Central>),
}

/// How many GATT events may wait for the Weave server, and packets for the Weave client. The handlers wait for room, which
/// holds the phone's write back until the previous ones were taken: a phone cannot queue more than this in memory.
pub const GATT_EVENT_BACKLOG: usize = 64;

/// The channel that carries the GATT events of the Weave characteristics to the Weave server.
pub fn gatt_events() -> (tokio::sync::mpsc::Sender<GattEvent>, tokio::sync::mpsc::Receiver<GattEvent>) {
    tokio::sync::mpsc::channel(GATT_EVENT_BACKLOG)
}

/// Sends values to one device subscribed to the indicate characteristic.
#[derive(Clone)]
pub struct Notifier {
    #[cfg(windows)]
    characteristic: windows::Devices::Bluetooth::GenericAttributeProfile::GattLocalCharacteristic,
    /// The subscription of the device last notified, kept while its socket lasts: looked up once, not per packet.
    #[cfg(windows)]
    subscription: std::sync::Arc<
        std::sync::Mutex<Option<(Central, windows::Devices::Bluetooth::GenericAttributeProfile::GattSubscribedClient)>>,
    >,
}

impl Notifier {
    /// Sends `value` to `central` alone and waits until it was delivered, which with an indication means acknowledged.
    /// An error if that device is not subscribed (any more). Blocks: call it from a blocking thread.
    #[cfg(windows)]
    pub fn send_to(&self, central: &Central, value: &[u8]) -> Result<(), BoxError> {
        use windows::Devices::Bluetooth::GenericAttributeProfile::GattCommunicationStatus;
        use windows::Storage::Streams::DataWriter;

        let mut kept = self.subscription.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let client = match kept.as_ref() {
            Some((device, client)) if device == central => client.clone(),
            _ => {
                let mut found = None;
                for subscribed in self.characteristic.SubscribedClients()? {
                    if central_of(&subscribed.Session()?)? == *central {
                        found = Some(subscribed);
                        break;
                    }
                }
                let client = found.ok_or_else(|| std::io::Error::other("the device is no longer subscribed"))?;
                *kept = Some((central.clone(), client.clone()));
                client
            }
        };
        drop(kept);
        let delivered = (|| -> Result<(), BoxError> {
            let writer = DataWriter::new()?;
            writer.WriteBytes(value)?;
            let result =
                self.characteristic.NotifyValueForSubscribedClientAsync(&writer.DetachBuffer()?, &client)?.join()?;
            let status = result.Status()?;
            if status != GattCommunicationStatus::Success {
                return Err(std::io::Error::other(format!("the notification was not delivered: {status:?}")).into());
            }
            Ok(())
        })();
        if delivered.is_err() {
            // The subscription may be gone: it is looked up again for the next packet.
            *self.subscription.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
        delivered
    }

    #[cfg(not(windows))]
    pub fn send_to(&self, _central: &Central, _value: &[u8]) -> Result<(), BoxError> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Bluetooth is only implemented on Windows").into())
    }
}

/// Hands what a GATT handler heard to the Weave server or client. The handlers run on Windows' threads, where waiting for
/// room holds the phone back; should one ever run on a thread of the runtime, where waiting would panic, it is given
/// only if there is room, and dropped otherwise: a dropped packet breaks that phone's socket, never the handler.
#[cfg(windows)]
pub(super) fn hand_over<T>(events: &tokio::sync::mpsc::Sender<T>, event: T) {
    if tokio::runtime::Handle::try_current().is_ok() {
        let _ = events.try_send(event);
    } else {
        let _ = events.blocking_send(event);
    }
}

/// The device of a GATT session.
#[cfg(windows)]
fn central_of(
    session: &windows::Devices::Bluetooth::GenericAttributeProfile::GattSession,
) -> windows::core::Result<Central> {
    Ok(Central(session.DeviceId()?.Id()?.to_string()))
}

/// Starts a connectable advertisement with `data` as the service data of `uuid`, with the two Weave characteristics a
/// phone uses for a BLE socket. With `extended` it is an extended advertisement, so that it can carry a long form with a
/// name: Windows sends a GATT service's advertisement as an extended one when it is given a secondary PHY (Windows 11
/// 24H2 and later); Google's receivers send their long form connectable too. Without it, it is a legacy one (the short
/// form fits). What the phone does on the characteristics goes to `events`; the returned [`Notifier`] answers it.
pub async fn advertise_weave(
    uuid: u16,
    data: &[u8],
    extended: bool,
    events: tokio::sync::mpsc::Sender<GattEvent>,
) -> Result<(ConnectableAdvertiser, Notifier), BoxError> {
    let advertiser = advertise_service(uuid, data, &[], extended, Some(events)).await?;
    #[cfg(windows)]
    {
        let characteristic = advertiser
            .characteristics
            .get(1)
            .cloned()
            .ok_or_else(|| std::io::Error::other("the indicate characteristic is missing"))?;
        Ok((advertiser, Notifier { characteristic, subscription: Default::default() }))
    }
    #[cfg(not(windows))]
    {
        Ok((advertiser, Notifier {}))
    }
}

/// Starts a GATT service for `uuid` with `characteristics` (UUID and value, read-only, answered by Windows
/// without us), advertising `data` as its connectable service data.
#[cfg(windows)]
async fn advertise_service(
    uuid: u16,
    data: &[u8],
    characteristics: &[(u128, Vec<u8>)],
    extended: bool,
    weave: Option<tokio::sync::mpsc::Sender<GattEvent>>,
) -> Result<ConnectableAdvertiser, BoxError> {
    use std::io;
    use std::time::Duration;

    use windows::core::GUID;
    use windows::Devices::Bluetooth::BluetoothError;
    use windows::Devices::Bluetooth::GenericAttributeProfile::{
        GattCharacteristicProperties, GattLocalCharacteristic, GattLocalCharacteristicParameters, GattProtectionLevel,
        GattServiceProvider, GattServiceProviderAdvertisementStatus as Status,
        GattServiceProviderAdvertisementStatusChangedEventArgs, GattServiceProviderAdvertisingParameters,
        GattWriteOption, GattWriteRequestedEventArgs,
    };
    use windows::Foundation::TypedEventHandler;
    use windows::Storage::Streams::DataWriter;

    const START_TIMEOUT: Duration = Duration::from_secs(3);
    const POLL: Duration = Duration::from_millis(50);
    // A 16-bit UUID stands for this 128-bit one on the Bluetooth base (Core specification, vol. 3, part B, 2.5.1).
    let service = GUID::from_values(u32::from(uuid), 0x0000, 0x1000, [0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb]);

    join_apartment();
    let result = GattServiceProvider::CreateAsync(service)?.await?;
    let error = result.Error()?;
    if error != BluetoothError::Success {
        return Err(io::Error::other(format!("the GATT service was refused: {error:?}")).into());
    }
    // Built at once, so that every early return below drops it: that stops the advertisement and removes the handlers.
    let mut advertiser = ConnectableAdvertiser {
        provider: result.ServiceProvider()?,
        characteristics: Vec::new(),
        registrations: Vec::new(),
        last_change: LastChange::default(),
    };
    for (characteristic, value) in characteristics {
        let writer = DataWriter::new()?;
        writer.WriteBytes(value)?;
        let parameters = GattLocalCharacteristicParameters::new()?;
        parameters.SetCharacteristicProperties(GattCharacteristicProperties::Read)?;
        parameters.SetReadProtectionLevel(GattProtectionLevel::Plain)?;
        parameters.SetStaticValue(&writer.DetachBuffer()?)?;
        let created = advertiser
            .provider
            .Service()?
            .CreateCharacteristicAsync(GUID::from_u128(*characteristic), &parameters)?
            .await?;
        let error = created.Error()?;
        if error != BluetoothError::Success {
            return Err(io::Error::other(format!(
                "the GATT characteristic {characteristic:032x} was refused: {error:?}"
            ))
            .into());
        }
    }
    if let Some(log) = weave {
        let parameters = GattLocalCharacteristicParameters::new()?;
        parameters.SetCharacteristicProperties(
            GattCharacteristicProperties::Write | GattCharacteristicProperties::WriteWithoutResponse,
        )?;
        parameters.SetWriteProtectionLevel(GattProtectionLevel::Plain)?;
        let created = advertiser
            .provider
            .Service()?
            .CreateCharacteristicAsync(GUID::from_u128(WEAVE_WRITE_UUID), &parameters)?
            .await?;
        let write = created.Characteristic()?;
        let writes = log.clone();
        let token = write.WriteRequested(&TypedEventHandler::new(
            move |_, args: windows::core::Ref<GattWriteRequestedEventArgs>| {
                let Some(args) = args.as_ref() else { return Ok(()) };
                let deferral = args.GetDeferral()?;
                let handled = (|| -> windows::core::Result<()> {
                    let request = args.GetRequestAsync()?.join()?;
                    let value = request.Value()?;
                    let reader = windows::Storage::Streams::DataReader::FromBuffer(&value)?;
                    let mut bytes = vec![0u8; value.Length()? as usize];
                    reader.ReadBytes(&mut bytes)?;
                    // A notification carries at most the link's PDU less the three bytes of its own header.
                    let session = args.Session()?;
                    let max_value = usize::from(session.MaxPduSize()?).saturating_sub(3);
                    let central = central_of(&session)?;
                    // Waits for room: the phone's write is held back until the server has taken the earlier ones.
                    hand_over(&writes, GattEvent::Write { central, bytes, max_value });
                    if request.Option()? == GattWriteOption::WriteWithResponse {
                        request.Respond()?;
                    }
                    Ok(())
                })();
                // Completed however the request went: until then Windows holds the phone's write back.
                let completed = deferral.Complete();
                handled.and(completed)
            },
        ))?;
        advertiser.registrations.push(Registration::Write(write.clone(), token));
        advertiser.characteristics.push(write);

        let parameters = GattLocalCharacteristicParameters::new()?;
        parameters.SetCharacteristicProperties(
            GattCharacteristicProperties::Read
                | GattCharacteristicProperties::Notify
                | GattCharacteristicProperties::Indicate,
        )?;
        parameters.SetReadProtectionLevel(GattProtectionLevel::Plain)?;
        let created = advertiser
            .provider
            .Service()?
            .CreateCharacteristicAsync(GUID::from_u128(WEAVE_INDICATE_UUID), &parameters)?
            .await?;
        let indicate = created.Characteristic()?;
        let subscriptions = log;
        let token = indicate.SubscribedClientsChanged(&TypedEventHandler::new(
            move |characteristic: windows::core::Ref<GattLocalCharacteristic>, _| {
                if let Some(characteristic) = characteristic.as_ref() {
                    let mut centrals = Vec::new();
                    for client in characteristic.SubscribedClients()? {
                        centrals.push(central_of(&client.Session()?)?);
                    }
                    hand_over(&subscriptions, GattEvent::Subscribers(centrals));
                }
                Ok(())
            },
        ))?;
        advertiser.registrations.push(Registration::Subscribers(indicate.clone(), token));
        advertiser.characteristics.push(indicate);
    }
    // The status alone does not say why an advertisement was aborted; the event carries the reason. The changes
    // during the start go into the error if it does not start; the last one is kept for `on_air`.
    let (reasons, mut reason) = tokio::sync::mpsc::unbounded_channel();
    let recorder = advertiser.last_change.clone();
    let token = advertiser.provider.AdvertisementStatusChanged(&TypedEventHandler::new(
        move |_, args: windows::core::Ref<GattServiceProviderAdvertisementStatusChangedEventArgs>| {
            if let Some(args) = args.as_ref() {
                let (status, error) = (args.Status()?, args.Error()?);
                recorder.record(status, error);
                let _ = reasons.send((status, error));
            }
            Ok(())
        },
    ))?;
    advertiser.registrations.push(Registration::Status(token));

    let writer = DataWriter::new()?;
    writer.WriteBytes(data)?;
    let parameters = GattServiceProviderAdvertisingParameters::new()?;
    parameters.SetIsConnectable(true)?;
    parameters.SetIsDiscoverable(true)?;
    parameters.SetServiceData(&writer.DetachBuffer()?)?;
    if extended {
        parameters.SetUseLowEnergyUncoded1MPhyAsSecondaryPhy(true)?;
    }
    advertiser.provider.StartAdvertisingWithParameters(&parameters)?;

    let started = tokio::time::timeout(START_TIMEOUT, async {
        loop {
            match advertiser.provider.AdvertisementStatus()? {
                Status::Started => return Ok(()),
                // Windows did not fit everything we asked for and does not say what is missing. A phone
                // still finds the endpoint with it, so this counts as started. Nothing is
                // printed here: when the helper serves, its standard output is the IPC channel.
                Status::StartedWithoutAllAdvertisementData => return Ok(()),
                // Aborted with no error is not final: Google's app logs "status=Aborted, error=0" and then
                // StartedWithoutAllAdvertisementData for its own GATT advertisement, and so does ours.
                // Only the timeout below gives up.
                _ => tokio::time::sleep(POLL).await,
            }
        }
    })
    .await;
    match started {
        Ok(Ok(())) => Ok(advertiser),
        Ok(Err::<(), BoxError>(error)) => Err(error),
        Err(_) => {
            let mut seen = Vec::new();
            while let Ok((status, error)) = reason.try_recv() {
                seen.push(format!("{status:?} ({error:?})"));
            }
            Err(io::Error::other(format!(
                "the connectable advertisement did not start in time; status changes: {}",
                seen.join(", ")
            ))
            .into())
        }
    }
}

#[cfg(not(windows))]
async fn advertise_service(
    _uuid: u16,
    _data: &[u8],
    _characteristics: &[(u128, Vec<u8>)],
    _extended: bool,
    _weave: Option<tokio::sync::mpsc::Sender<GattEvent>>,
) -> Result<ConnectableAdvertiser, BoxError> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Bluetooth advertising is only implemented on Windows")
        .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_decides_and_the_event_says_why() {
        // A late event from the start does not take a started advertisement off the air.
        let change = |said: &str, radio_gone| Change { said: said.into(), radio_gone };
        assert_eq!(judge(Ok((true, "Started".into())), Some(&change("Aborted, error Success", false))), OnAir::Yes);
        assert_eq!(
            judge(Ok((false, "Aborted".into())), Some(&change("Aborted, error RadioNotAvailable", true))),
            OnAir::No { why: "status Aborted; last change Aborted, error RadioNotAvailable".into(), radio_gone: true }
        );
        assert_eq!(
            judge(Ok((false, "Stopped".into())), None),
            OnAir::No { why: "status Stopped; no change reported".into(), radio_gone: false }
        );
        assert!(
            matches!(judge(Err("gone".into()), None), OnAir::No { why, radio_gone: false } if why.contains("gone"))
        );
    }

    #[test]
    fn a_fast_advertisement_has_the_documented_layout() {
        let data = fast_advertisement(b"AbCd", &[9, 8, 7]).unwrap();
        // Version 1 and point to point, the endpoint id, the info length, the info.
        assert_eq!(data, [0x23, b'A', b'b', b'C', b'd', 3, 9, 8, 7]);
    }

    #[test]
    fn the_longest_info_still_fits_in_a_legacy_advertisement() {
        let data = fast_advertisement(b"AbCd", &[0; MAX_FAST_INFO_BYTES]).unwrap();
        // Google's Windows code refuses service data above 27 bytes for a non-extended advertisement.
        assert!(data.len() <= 27, "{}", data.len());
        assert_eq!(usize::from(data[5]), MAX_FAST_INFO_BYTES);
    }

    #[test]
    fn an_info_that_is_too_long_is_refused() {
        assert!(fast_advertisement(b"AbCd", &[0; MAX_FAST_INFO_BYTES + 1]).is_none());
    }

    #[test]
    fn a_long_advertisement_has_the_documented_layout() {
        let data = long_advertisement(b"AbCd", &[9, 8], [1, 2, 3, 4, 5, 6]).unwrap();
        assert_eq!(
            data,
            [
                0x23, 0xfc, 0x9f, 0x5e, // version and strategy, service id
                b'A', b'b', b'C', b'd', // endpoint id
                2, 9, 8, // info
                1, 2, 3, 4, 5, 6, // Bluetooth address
                0, 0, // UWB address length, flags
            ]
        );
    }

    #[test]
    fn a_long_advertisement_accepts_the_longest_info_and_refuses_more() {
        assert!(long_advertisement(b"AbCd", &[0; MAX_LONG_INFO_BYTES], [0; 6]).is_some());
        assert!(long_advertisement(b"AbCd", &[0; MAX_LONG_INFO_BYTES + 1], [0; 6]).is_none());
    }

    #[test]
    fn a_long_advertisement_with_a_name_is_too_big_for_a_legacy_one() {
        // 2 for the UUID and 2 for the AD structure header, against the 31 bytes of a legacy packet.
        let info = vec![0; 1 + 16 + 1 + "Frankini PC".len()];
        let data = long_advertisement(b"AbCd", &info, [0; 6]).unwrap();
        assert!(2 + 2 + data.len() > 31);
    }

    #[test]
    fn the_service_id_hash_is_the_start_of_the_service_id_hash_in_the_mdns_name() {
        // The mDNS instance name carries the same three bytes (see `receiver::instance_name`).
        assert_eq!(SERVICE_ID_HASH, [0xfc, 0x9f, 0x5e]);
    }

    #[test]
    fn the_fast_envelope_matches_a_real_advertisement_seen_on_the_air() {
        // Captured from a nearby Windows Quick Share app: 0x4a, length 0x17 (23), the 23-byte payload, and
        // the two-byte device token.
        let payload = [
            0x23, 0x4d, 0x35, 0x44, 0x4a, 0x11, 0x16, 0x01, 0xbf, 0x25, 0x14, 0x02, 0x4c, 0xc9, 0x38, 0x2f, 0x38, 0xec,
            0x67, 0x90, 0xba, 0x19, 0x41,
        ];
        let on_air = fast_on_air(&payload, [0x70, 0x51]).unwrap();
        let mut expected = vec![0x4a, 0x17];
        expected.extend_from_slice(&payload);
        expected.extend_from_slice(&[0x70, 0x51]);
        assert_eq!(on_air, expected);
        assert_eq!(on_air.len(), 27);
    }

    #[test]
    fn the_fast_payload_of_a_hidden_device_fits_a_legacy_advertisement_with_its_envelope() {
        let payload = fast_advertisement(b"AbCd", &[0; MAX_FAST_INFO_BYTES]).unwrap();
        assert_eq!(payload.len(), 23);
        assert!(fast_on_air(&payload, [0, 0]).is_some());
        // One byte more and it would not fit.
        assert!(fast_on_air(&[0; 24], [0, 0]).is_none());
    }

    #[test]
    fn the_long_envelope_has_the_documented_layout() {
        let on_air = long_on_air(&[9, 8, 7], [0xaa, 0xbb]).unwrap();
        assert_eq!(
            on_air,
            [
                0x48, // version 2, socket version 2, not fast
                0xfc, 0x9f, 0x5e, // service id
                0, 0, 0, 3, // payload length
                9, 8, 7, // payload
                0xaa, 0xbb, // device token
            ]
        );
    }

    #[test]
    fn the_envelope_first_byte_matches_the_values_in_the_phones_log() {
        // The log of the phone reads "version=2, socketVersion=2" and the fast flag from this byte.
        assert_eq!(envelope_first_byte(true), 0x4a);
        assert_eq!(envelope_first_byte(false), 0x48);
    }

    #[test]
    fn the_beacon_matches_the_bytes_seen_on_the_air_and_documented() {
        let random = [7; 10];
        // NearDrop documents `fc 12 8e 01 42` and nine zeros; Samsung phones send `05`.
        let notify = fast_init_beacon(FastInitKind::Notify, random);
        let silent = fast_init_beacon(FastInitKind::Silent, random);
        assert_eq!(notify[..5], [0xfc, 0x12, 0x8e, 0x01, 0x42]);
        assert_eq!(silent[..5], [0xfc, 0x12, 0x8e, 0x05, 0x42]);
        assert!(notify[5..14].iter().all(|byte| *byte == 0));
        assert_eq!(notify[14..], random);
        // Google's header gives 26 bytes for the whole advertisement: the UUID and this.
        assert_eq!(2 + notify.len(), 26);
    }

    #[test]
    fn the_service_data_starts_with_the_little_endian_uuid() {
        assert_eq!(service_data(SERVICE_UUID, &[1, 2]), [0xf3, 0xfe, 1, 2]);
        assert_eq!(service_data(FAST_INIT_UUID, &[1]), [0x2c, 0xfe, 1]);
    }

    #[test]
    fn murmur3_gives_the_reference_values() {
        assert_eq!(murmur3_x64_128(b"", 0), (0, 0));
        // Published values of the x64 128-bit variant with seed 0.
        assert_eq!(murmur3_x64_128(b"hello", 0), (0xcbd8_a7b3_41bd_9b02, 0x5b1e_906a_48ae_1d19));
        assert_eq!(
            murmur3_x64_128(b"The quick brown fox jumps over the lazy dog", 0),
            (0xe34b_bc7b_bc07_1b6c, 0x7a43_3ca9_c49a_9347)
        );
    }

    #[test]
    fn the_bloom_filter_sets_at_most_five_bits_for_an_item() {
        let mut filter = [0u8; BLOOM_FILTER_BYTES];
        bloom_add(&mut filter, SERVICE_ID.as_bytes());
        let set: u32 = filter.iter().map(|byte| byte.count_ones()).sum();
        assert!((1..=5).contains(&set), "{set}");
        // Adding the same item again changes nothing.
        let before = filter;
        bloom_add(&mut filter, SERVICE_ID.as_bytes());
        assert_eq!(filter, before);
    }

    #[test]
    fn the_header_has_the_documented_layout() {
        let slot = vec![1, 2, 3];
        let header = advertisement_header(std::slice::from_ref(&slot), &[7; DUMMY_SERVICE_ID_BYTES], false).unwrap();
        assert_eq!(header.len(), 17);
        // Version 2, no extended advertisement, one slot.
        assert_eq!(header[0], 0x41);
        assert_eq!(header[15..], [0, 0]);
        // The hash chain starts from the dummy id and then takes in each advertisement.
        let mut chained = advertisement_hash(&[7; DUMMY_SERVICE_ID_BYTES]).to_vec();
        chained.extend_from_slice(&slot);
        assert_eq!(header[11..15], advertisement_hash(&chained));
        // The filter holds the service id: every bit it sets on its own is set in the header.
        let mut alone = [0u8; BLOOM_FILTER_BYTES];
        bloom_add(&mut alone, SERVICE_ID.as_bytes());
        for (bit, held) in alone.iter().zip(&header[1..11]) {
            assert_eq!(bit & held, *bit);
        }
        assert_eq!(advertisement_header(&[slot], &[7; 4], true).unwrap()[0], 0x51);
        assert!(advertisement_header(&[], &[7; 4], false).is_none());
    }

    #[test]
    fn the_first_slot_is_the_uuid_google_creates() {
        // Seen in Google's app: `00000000-0000-3000-8000-000000000000`.
        assert_eq!(slot_uuid(0), 0x0000_0000_0000_3000_8000_0000_0000_0000);
        assert_eq!(slot_uuid(2) & 0xff, 2);
    }

    #[test]
    fn the_first_byte_matches_the_one_in_the_mdns_instance_name() {
        // The mDNS name also starts with version 1 and the point-to-point strategy.
        assert_eq!(VERSION_AND_PCP, 1 << 5 | 3);
    }
}
