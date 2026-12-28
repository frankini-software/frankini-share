// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Bluetooth classic (RFCOMM) service through which a phone makes its first contact.
//!
//! A phone that finds this computer over BLE connects to it over Bluetooth classic and runs the whole
//! Quick Share handshake there; Wi-Fi is only an optional upgrade for the data (as the phone's own log
//! shows). The connection arrives with the address
//! that the long BLE advertisement carries, on the service whose UUID is derived from the service id.
//!
//! Each connection is handed over as an ordinary byte stream, so the same conversation code that serves
//! TCP serves Bluetooth.

#[cfg(any(windows, test))]
use std::sync::{Mutex, PoisonError};

use tokio::io::DuplexStream;
use tokio::sync::mpsc;

#[cfg(any(windows, test))]
use super::sharing::SILENCE_LIMIT;
use crate::BoxError;

/// The name of the service, which is also the Quick Share service id.
pub const SERVICE_NAME: &str = "NearbySharing";

/// The service UUID: a name-based (version 3, MD5) UUID of [`SERVICE_NAME`], which is what Google's
/// `Uuid(string)` computes. The value was derived independently of this code.
pub const SERVICE_UUID: u128 = 0xa82efa21_ae5c_3dde_9bbc_f16da7b16c5a;

/// How much of a connection can wait in the pipe before the reader catches up.
#[cfg(any(windows, test))]
const PIPE_BYTES: usize = 64 * 1024;

/// The most read from the phone at once, and the most handed to the socket in one store: a whole file chunk of the
/// sender's (`sender.rs`). Each store is waited for before the next one starts, so the link may idle between two
/// stores; while one is under way the pipe fills, and the next store takes all of it.
#[cfg(any(windows, test))]
const CHUNK_BYTES: usize = 64 * 1024;

/// The SDP attribute that holds the human-readable name of the service, and the type byte of a
/// UTF-8 text string with a one-byte length, as Google's Windows code writes them.
#[cfg(windows)]
const SDP_SERVICE_NAME_ATTRIBUTE: u32 = 0x100;
#[cfg(windows)]
const SDP_TEXT_STRING: u8 = (4 << 3) | 5;

/// The service while it is being advertised; it stops when this is dropped.
pub struct Service {
    #[cfg(windows)]
    provider: windows::Devices::Bluetooth::Rfcomm::RfcommServiceProvider,
    /// The listener must live as long as the service: when it is released the channel closes, and a
    /// phone that connects gets a refusal at the RFCOMM level.
    #[cfg(windows)]
    _listener: windows::Networking::Sockets::StreamSocketListener,
}

#[cfg(windows)]
impl Drop for Service {
    fn drop(&mut self) {
        // Nothing useful can be done if stopping fails while shutting down.
        let _ = self.provider.StopAdvertising();
    }
}

/// A connection a phone made to the service.
pub struct Connection {
    /// What it carries, as a byte stream.
    pub stream: DuplexStream,
    /// The address of the phone's Bluetooth adapter, when the system says it.
    pub address: Option<u64>,
}

/// The number of a Bluetooth address as the system writes it, `(5E:3B:91:C4:27:68)`.
#[cfg(any(windows, test))]
fn address_in(written: &str) -> Option<u64> {
    let digits: String = written.trim_matches(['(', ')']).split(':').collect();
    (digits.len() == 12).then(|| u64::from_str_radix(&digits, 16).ok()).flatten()
}

/// Starts the service. Every connection a phone makes is sent to `connections`.
#[cfg(windows)]
pub async fn listen(connections: mpsc::Sender<Connection>) -> Result<Service, BoxError> {
    use windows::core::GUID;
    use windows::Devices::Bluetooth::Rfcomm::{RfcommServiceId, RfcommServiceProvider};
    use windows::Foundation::TypedEventHandler;
    use windows::Networking::Sockets::{
        SocketProtectionLevel, StreamSocketListener, StreamSocketListenerConnectionReceivedEventArgs,
    };
    use windows::Storage::Streams::DataWriter;

    crate::winrt::enter();
    let provider =
        RfcommServiceProvider::CreateAsync(&RfcommServiceId::FromUuid(GUID::from_u128(SERVICE_UUID))?)?.await?;

    let listener = StreamSocketListener::new()?;
    // The connection stays open while the phone is quiet, as Google's code does.
    listener.Control()?.SetKeepAlive(true)?;
    let runtime = tokio::runtime::Handle::current();
    listener.ConnectionReceived(&TypedEventHandler::<
        StreamSocketListener,
        StreamSocketListenerConnectionReceivedEventArgs,
    >::new(move |_, args| {
        let socket = args.ok()?.Socket()?;
        let remote = socket.Information().and_then(|information| information.RemoteHostName()?.RawName());
        let address = remote.ok().and_then(|name| address_in(&name.to_string()));
        let connections = connections.clone();
        let handle = runtime.clone();
        runtime.spawn(async move {
            if let Ok(stream) = bridge(socket, &handle) {
                // The receiver is gone when the probe has stopped; there is nobody to tell.
                let _ = connections.send(Connection { stream, address }).await;
            }
        });
        Ok(())
    }))?;
    listener
        .BindServiceNameWithProtectionLevelAsync(
            &provider.ServiceId()?.AsString()?,
            SocketProtectionLevel::PlainSocket,
        )?
        .await?;

    // The service name goes into the service record before the advertisement starts.
    let writer = DataWriter::new()?;
    writer.WriteByte(SDP_TEXT_STRING)?;
    writer.WriteByte(SERVICE_NAME.len() as u8)?;
    writer.WriteBytes(SERVICE_NAME.as_bytes())?;
    provider.SdpRawAttributes()?.Insert(SDP_SERVICE_NAME_ATTRIBUTE, &writer.DetachBuffer()?)?;

    // Not discoverable: phones learn the address from the BLE advertisement.
    provider.StartAdvertisingWithRadioDiscoverability(&listener, false)?;
    Ok(Service { provider, _listener: listener })
}

#[cfg(not(windows))]
pub async fn listen(_connections: mpsc::Sender<Connection>) -> Result<Service, BoxError> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Bluetooth classic is only implemented on Windows").into())
}

/// Why a phone could not be connected to over Bluetooth classic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectError {
    /// The phone offers its service and the system could not open the connection to it, though the two are paired. The
    /// usual cause is a pairing that only this computer still has: the system checks it, and the phone cannot answer.
    pub pairing_suspect: bool,
    message: String,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConnectError {}

impl ConnectError {
    fn new(message: impl std::fmt::Display) -> Self {
        Self { pairing_suspect: false, message: message.to_string() }
    }
}

/// What the system says about a question to a phone, when it is not that the phone answered.
#[cfg(windows)]
fn unanswered(error: windows::Devices::Bluetooth::BluetoothError) -> Option<&'static str> {
    use windows::Devices::Bluetooth::BluetoothError as Said;
    match error {
        Said::Success => None,
        Said::RadioNotAvailable => Some("Bluetooth is off or has no adapter"),
        Said::ResourceInUse => Some("Bluetooth is in use"),
        Said::DeviceNotConnected => Some("the phone does not answer over Bluetooth"),
        Said::DisabledByPolicy => Some("Bluetooth is turned off by a policy of this computer"),
        Said::DisabledByUser => Some("Bluetooth is turned off for this app"),
        Said::ConsentRequired => Some("Windows wants the user's consent to use the phone"),
        _ => Some("Windows could not ask the phone over Bluetooth"),
    }
}

/// Opens the connection to the Bluetooth classic service of a phone: the same service UUID, a plain socket. The Windows
/// calls are made on a thread of their own and waited for there (their objects belong to one thread).
#[cfg(windows)]
fn open_socket(address: u64) -> Result<windows::Networking::Sockets::StreamSocket, ConnectError> {
    use windows::core::GUID;
    use windows::Devices::Bluetooth::Rfcomm::RfcommServiceId;
    use windows::Devices::Bluetooth::{BluetoothCacheMode, BluetoothDevice};
    use windows::Networking::Sockets::{SocketProtectionLevel, StreamSocket};

    crate::winrt::enter();
    let find = || -> windows::core::Result<_> {
        let device = BluetoothDevice::FromBluetoothAddressAsync(address)?.join()?;
        let found = device
            .GetRfcommServicesForIdWithCacheModeAsync(
                &RfcommServiceId::FromUuid(GUID::from_u128(SERVICE_UUID))?,
                BluetoothCacheMode::Uncached,
            )?
            .join()?;
        Ok((device, found.Error()?, found.Services()?))
    };
    let (device, error, services) = find().map_err(ConnectError::new)?;
    if let Some(why) = unanswered(error) {
        return Err(ConnectError::new(why));
    }
    if services.Size().map_err(ConnectError::new)? == 0 {
        return Err(ConnectError::new("the phone does not offer the Quick Share service over Bluetooth classic"));
    }
    let open = || -> windows::core::Result<StreamSocket> {
        let service = services.GetAt(0)?;
        let socket = StreamSocket::new()?;
        socket
            .ConnectWithProtectionLevelAsync(
                &service.ConnectionHostName()?,
                &service.ConnectionServiceName()?,
                SocketProtectionLevel::PlainSocket,
            )?
            .join()?;
        Ok(socket)
    };
    open().map_err(|error| {
        let paired = device
            .DeviceInformation()
            .and_then(|information| information.Pairing())
            .and_then(|pairing| pairing.IsPaired())
            .unwrap_or(false);
        let about = if paired { "; the phone is paired with this computer" } else { "" };
        ConnectError { pairing_suspect: paired, message: format!("{error}{about}") }
    })
}

/// Connects to the Bluetooth classic service of a phone whose address is known, as a sender would. The address is the
/// 48-bit number of the phone's Bluetooth adapter.
#[cfg(windows)]
pub async fn connect(address: u64) -> Result<DuplexStream, ConnectError> {
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let socket = open_socket(address)?;
        bridge(socket, &handle).map_err(ConnectError::new)
    })
    .await
    .map_err(ConnectError::new)?
}

/// The phones whose service record is being asked for right now.
#[cfg(any(windows, test))]
static ASKING: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// One question to a phone that is under way; the phone can be asked again once it is dropped.
#[cfg(any(windows, test))]
struct Question(u64);

#[cfg(any(windows, test))]
impl Question {
    /// Starts a question to the phone at `address`, unless one is already under way.
    fn begin(address: u64) -> Option<Self> {
        let mut asking = ASKING.lock().unwrap_or_else(PoisonError::into_inner);
        if asking.contains(&address) {
            return None;
        }
        asking.push(address);
        Some(Self(address))
    }
}

#[cfg(any(windows, test))]
impl Drop for Question {
    fn drop(&mut self) {
        ASKING.lock().unwrap_or_else(PoisonError::into_inner).retain(|address| *address != self.0);
    }
}

/// Whether the phone at `address` offers the Quick Share service over Bluetooth classic right now: it does while it is on
/// its receiving screen, and only then. The answer comes from the phone's service record, so it needs the phone in range.
///
/// A phone out of range makes Windows wait much longer than this does, and the thread that asks cannot be stopped, so a
/// phone is asked again only once the last question to it is over: until then the answer is no.
#[cfg(windows)]
pub async fn offers_service(address: u64) -> bool {
    use windows::core::GUID;
    use windows::Devices::Bluetooth::Rfcomm::RfcommServiceId;
    use windows::Devices::Bluetooth::{BluetoothCacheMode, BluetoothDevice};

    let Some(question) = Question::begin(address) else { return false };
    let ask = tokio::task::spawn_blocking(move || -> Result<bool, windows::core::Error> {
        let _question = question;
        crate::winrt::enter();
        let device = BluetoothDevice::FromBluetoothAddressAsync(address)?.join()?;
        let found = device
            .GetRfcommServicesForIdWithCacheModeAsync(
                &RfcommServiceId::FromUuid(GUID::from_u128(SERVICE_UUID))?,
                BluetoothCacheMode::Uncached,
            )?
            .join()?;
        Ok(found.Services()?.Size()? > 0)
    });
    // A phone that is not there makes the system wait; ten seconds is more than a phone in range needs.
    matches!(tokio::time::timeout(std::time::Duration::from_secs(10), ask).await, Ok(Ok(Ok(true))))
}

/// The phones this computer is paired with (name and Bluetooth address): Windows knows their class of device, so
/// headphones and the like are left out. A phone that was paired once is found again without anyone typing its address.
#[cfg(windows)]
pub async fn paired_phones() -> Vec<(String, u64)> {
    use windows::Devices::Bluetooth::{BluetoothDevice, BluetoothMajorClass};
    use windows::Devices::Enumeration::DeviceInformation;

    tokio::task::spawn_blocking(|| -> windows::core::Result<Vec<(String, u64)>> {
        crate::winrt::enter();
        let selector = BluetoothDevice::GetDeviceSelectorFromPairingState(true)?;
        let devices = DeviceInformation::FindAllAsyncAqsFilter(&selector)?.join()?;
        let mut phones = Vec::new();
        for information in devices {
            let Ok(device) = BluetoothDevice::FromIdAsync(&information.Id()?).and_then(|operation| operation.join())
            else {
                continue;
            };
            let is_phone = device
                .ClassOfDevice()
                .and_then(|class| class.MajorClass())
                .is_ok_and(|major| major == BluetoothMajorClass::Phone);
            if is_phone {
                phones.push((device.Name()?.to_string(), device.BluetoothAddress()?));
            }
        }
        Ok(phones)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_default()
}

#[cfg(not(windows))]
pub async fn paired_phones() -> Vec<(String, u64)> {
    Vec::new()
}

#[cfg(not(windows))]
pub async fn connect(_address: u64) -> Result<DuplexStream, ConnectError> {
    Err(ConnectError::new("Bluetooth classic is only implemented on Windows"))
}

#[cfg(not(windows))]
pub async fn offers_service(_address: u64) -> bool {
    false
}
/// A Windows Runtime object that may be moved to another thread. The windows crate marks interfaces as
/// bound to the thread that got them, but the streams of a socket are free-threaded objects, which
/// Windows documents as agile.
#[cfg(windows)]
struct Agile<T>(T);

// SAFETY: only used for the streams of a `StreamSocket`, which are agile Windows Runtime objects.
#[cfg(windows)]
unsafe impl<T> Send for Agile<T> {}

/// Turns a Windows socket into a byte stream: two threads move the bytes between the socket and a pipe.
/// The Windows calls block (`join`), so each direction gets a thread of its own, and the pipe side talks
/// to the async runtime through its handle.
#[cfg(windows)]
fn bridge(
    socket: windows::Networking::Sockets::StreamSocket,
    runtime: &tokio::runtime::Handle,
) -> windows::core::Result<DuplexStream> {
    use tokio::io::{duplex, AsyncWriteExt};
    use windows::Storage::Streams::{Buffer, DataReader, DataWriter, InputStreamOptions};

    let (ours, theirs) = duplex(PIPE_BYTES);
    let (from_pipe, mut to_pipe) = tokio::io::split(theirs);

    // From the phone into the pipe.
    let input = Agile(socket.InputStream()?);
    let reading = Agile(socket.clone());
    let handle = runtime.clone();
    std::thread::spawn(move || {
        let (input, _keep_open) = (input, reading);
        let mut read = || -> windows::core::Result<()> {
            loop {
                let buffer = Buffer::Create(CHUNK_BYTES as u32)?;
                let filled = input.0.ReadAsync(&buffer, CHUNK_BYTES as u32, InputStreamOptions::Partial)?.join()?;
                let length = filled.Length()? as usize;
                if length == 0 {
                    return Ok(());
                }
                let mut bytes = vec![0u8; length];
                DataReader::FromBuffer(&filled)?.ReadBytes(&mut bytes)?;
                if handle.block_on(to_pipe.write_all(&bytes)).is_err() {
                    return Ok(());
                }
            }
        };
        // Either way the other side sees the end of the stream.
        let _ = read();
        let _ = handle.block_on(to_pipe.shutdown());
    });

    // From the pipe to the phone.
    let writer = Agile(DataWriter::CreateDataWriter(&socket.OutputStream()?)?);
    let socket = Agile(socket);
    let handle = runtime.clone();
    std::thread::spawn(move || {
        let (writer, socket) = (writer, socket);
        handle.block_on(pump_out(from_pipe, |bytes| {
            let stored = writer.0.WriteBytes(bytes).and_then(|()| writer.0.StoreAsync());
            async move { stored?.await.map(|_| ()) }
        }));
        // Closing also ends a store the phone never took and the read under way, and with it the other thread.
        let _ = socket.0.Close();
    });

    Ok(ours)
}

/// Hands what the conversation writes to the socket's `store`, all that waits in the pipe (up to [`CHUNK_BYTES`]) at
/// a time, until the pipe ends, a store fails, or the socket does not take one within [`SILENCE_LIMIT`]: a phone that
/// stops reading leaves a store waiting for as long as it stays in range, also after the conversation has given up.
#[cfg(any(windows, test))]
async fn pump_out<R, F, E>(mut from_pipe: R, mut store: impl FnMut(&[u8]) -> F)
where
    R: tokio::io::AsyncRead + Unpin,
    F: std::future::Future<Output = Result<(), E>>,
{
    use tokio::io::AsyncReadExt;

    let mut chunk = vec![0u8; CHUNK_BYTES];
    loop {
        let length = match from_pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(length) => length,
        };
        if !matches!(tokio::time::timeout(SILENCE_LIMIT, store(&chunk[..length])).await, Ok(Ok(()))) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_read_as_the_system_writes_it() {
        assert_eq!(address_in("(5E:3B:91:C4:27:68)"), Some(0x5e3b_91c4_2768));
        assert_eq!(address_in("5e:3b:91:c4:27:68"), Some(0x5e3b_91c4_2768));
        for other in ["", "()", "(5E:3B:91)", "192.168.1.20", "(ZZ:3B:91:C4:27:68)", "(5E:3B:91:C4:27:68:00)"] {
            assert_eq!(address_in(other), None, "{other}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_socket_takes_what_waits_in_the_pipe_in_few_large_stores() {
        use super::super::framing::write_frame;

        const FRAMES: usize = 16;
        // A file chunk of the sender's, with its header and encryption.
        const FRAME: usize = 64 * 1024 + 120;
        let (mut ours, theirs) = tokio::io::duplex(PIPE_BYTES);
        let pump = tokio::spawn(async move {
            let mut stores: Vec<Vec<u8>> = Vec::new();
            pump_out(theirs, |bytes| {
                stores.push(bytes.to_vec());
                // The socket takes a moment for each store, as a radio does.
                async {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    Ok::<(), ()>(())
                }
            })
            .await;
            stores
        });
        let mut written = Vec::new();
        for n in 0..FRAMES {
            let frame: Vec<u8> = (0..FRAME).map(|i| ((i + n) % 251) as u8).collect();
            write_frame(&mut ours, &frame).await.unwrap();
            written.extend_from_slice(&(FRAME as u32).to_be_bytes());
            written.extend_from_slice(&frame);
        }
        drop(ours);
        let stores = pump.await.unwrap();
        assert!(stores.concat() == written, "the bytes reach the socket whole and in order");
        // 8 KiB stores took 128 for these frames; a store of what waits takes about one per chunk.
        assert!(stores.len() <= FRAMES * 2 + 2, "{} stores", stores.len());
        assert!(stores.iter().all(|store| store.len() <= CHUNK_BYTES));
    }

    #[tokio::test(start_paused = true)]
    async fn a_store_the_phone_never_takes_ends_the_pump() {
        use tokio::io::AsyncWriteExt;

        let (mut ours, theirs) = tokio::io::duplex(PIPE_BYTES);
        ours.write_all(b"never read").await.unwrap();
        // The conversation has given up; the store it left behind is still under way.
        drop(ours);
        let started = tokio::time::Instant::now();
        let pump = pump_out(theirs, |_| std::future::pending::<Result<(), ()>>());
        tokio::time::timeout(SILENCE_LIMIT * 2, pump).await.expect("the pump gave up");
        assert!(started.elapsed() >= SILENCE_LIMIT);
    }

    #[test]
    fn a_phone_is_asked_one_question_at_a_time() {
        // An address no test elsewhere uses, since the list of questions is shared.
        let address = 0x0000_dead_beef;
        let first = Question::begin(address).unwrap();
        assert!(Question::begin(address).is_none());
        assert!(Question::begin(address + 1).is_some(), "another phone can be asked meanwhile");
        drop(first);
        assert!(Question::begin(address).is_some());
    }

    #[test]
    fn the_service_uuid_is_a_name_based_version_3_uuid() {
        let bytes = SERVICE_UUID.to_be_bytes();
        assert_eq!(bytes[6] >> 4, 3, "version");
        assert_eq!(bytes[8] >> 6, 0b10, "variant");
    }

    #[test]
    fn the_service_uuid_prints_the_way_it_was_derived() {
        let text = format!(
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            (SERVICE_UUID >> 96) as u32,
            (SERVICE_UUID >> 80) as u16,
            (SERVICE_UUID >> 64) as u16,
            (SERVICE_UUID >> 48) as u16,
            SERVICE_UUID & 0xffff_ffff_ffff
        );
        assert_eq!(text, "a82efa21-ae5c-3dde-9bbc-f16da7b16c5a");
    }

    #[test]
    fn the_service_name_fits_the_one_byte_length_of_the_sdp_string() {
        assert!(SERVICE_NAME.len() <= usize::from(u8::MAX));
    }
}
