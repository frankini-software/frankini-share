// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The worker: the only process that parses frames from the air.
//! It runs as the `FrankiniShareAwdl` service under its own virtual account, not an administrator, inside a job
//! that bounds its memory and forbids child processes. It connects to the broker's private pipe (owned by SYSTEM, or
//! it refuses) and drives the stick the broker names (a device instance it has taken), with the firmware of the
//! install folder (`radio\firmware`, each file checked against its SHA-256 by frankini-radio): AWDL on its Wi-Fi
//! part, on the channel where the Apple devices are ([`frankini_airdrop::follow`]) unless the broker asks for one,
//! carrying awdl0's IPv6 packets over the pipe both ways, and Quick Share's BLE medium on its Bluetooth part
//! ([`super::ble_part`]), carrying Weave packets. The two parts start and stop on the broker's word; while both run,
//! Bluetooth shares the antenna (on 5 GHz). It reports the stick's address once AWDL runs, its channel when that
//! changes, the peers when they change (addresses and signal only: never the names peers announce), and a failure if
//! AWDL stops by itself. One session per run: on `stop`, on the service's stop, on the end of the pipe, or on a failure,
//! the stick is powered off (the broker is told when it could not be) and the process ends.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use frankini_airdrop::channels::SOCIAL;
use frankini_airdrop::follow::{start_following, Following};
use frankini_airdrop::radio::{Channel, MacAddr, Radio};
use frankini_airdrop::stick::StickRadio;
use frankini_radio::qsble::{QuickShareBle, StickQuickShare};
use owly_awdl::driver::Netif;
use owly_awdl::{Config, Ipv6Packet, Presence, RadioConstraints};
use tokio::io::ReadHalf;
use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio::sync::mpsc;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, SetPriorityClass, ABOVE_NORMAL_PRIORITY_CLASS};

use super::ble_part::BlePart;
use crate::hardware::mac_text;
use crate::link::{plausible_ipv6, read_frame, write_frame, Frame, FromWorker, Passphrase, ToWorker, MAX_SLOTS};
use crate::protocol::{AwdlPeer, DEFAULT_AWDL_CHANNEL, MAX_PEERS};
use crate::wlan::join::{self, Command, Report, Station, StationEvent};

/// The worker's memory, at most.
const MEMORY_LIMIT: usize = 256 << 20;

/// Puts this process in a job of its own: memory bounded, no child process, ended with the job.
pub fn confine() -> io::Result<()> {
    // SAFETY: an unnamed job; the limits structure is fully initialised; the job handle is kept open for the life
    // of the process on purpose (closing it would end the process, KILL_ON_JOB_CLOSE).
    unsafe {
        let job = CreateJobObjectW(None, windows::core::PCWSTR::null()).map_err(io::Error::other)?;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.ProcessMemoryLimit = MEMORY_LIMIT;
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .map_err(io::Error::other)?;
        AssignProcessToJobObject(job, GetCurrentProcess()).map_err(io::Error::other)?;
    }
    Ok(())
}

/// Puts this process a little before the others. A change of channel is hundreds of USB transfers one after the other,
/// each waiting for a thread of ours to run again: on a busy computer it took seconds instead of 120 ms, with the
/// devices out of hearing meanwhile.
pub fn go_first() -> io::Result<()> {
    // SAFETY: the pseudo handle of this process.
    unsafe { SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS) }.map_err(io::Error::other)
}

/// owly-awdl's network interface: packets for peers come from the broker, packets from peers go to it.
/// Made anew each time AWDL changes channel: the queue from the broker goes on to the next one.
struct PipeNetif {
    inbound: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
    outbound: mpsc::Sender<Frame<FromWorker>>,
    drops: Arc<Drops>,
}

/// awdl0's packets dropped in the worker, its queues being full.
#[derive(Default)]
struct Drops {
    to_air: std::sync::atomic::AtomicU64,
    from_air: std::sync::atomic::AtomicU64,
}

impl Drops {
    fn now(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (self.to_air.load(Relaxed), self.from_air.load(Relaxed))
    }
}

/// How often the worker tells the broker its drops, at most.
const DROPS_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

impl Netif for PipeNetif {
    async fn recv(&mut self) -> io::Result<Ipv6Packet> {
        loop {
            let data =
                self.inbound.lock().await.recv().await.ok_or_else(|| io::Error::other("the broker's link closed"))?;
            if let Some(packet) = Ipv6Packet::from_ip(data) {
                return Ok(packet);
            }
        }
    }

    fn deliver(&mut self, packet: Ipv6Packet) {
        if plausible_ipv6(&packet.data) {
            // A full queue drops the packet, as a busy link would; TCP above recovers.
            if self.outbound.try_send(Frame::Packet(packet.data)).is_err() {
                self.drops.from_air.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    fn peer_up(&mut self, _mac: MacAddr) {}

    fn peer_down(&mut self, _mac: MacAddr) {}
}

/// A failure's text for the broker: one line, bounded.
fn reason(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// The install's firmware folder, beside the program: `<install>\radio\firmware` (writable only by SYSTEM and
/// Administrators). The repository's copy is never used by the service.
fn firmware_folder() -> io::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.parent().ok_or_else(|| io::Error::other("the program has no folder"))?.join("radio").join("firmware"))
}

/// AWDL while it runs.
struct AwdlPart {
    radio: Arc<StickRadio>,
    following: Following,
    /// Whether the stick's Bluetooth is open, to share the antenna with.
    bluetooth: Arc<AtomicBool>,
    /// Packets from the broker for peers.
    inbound: mpsc::Sender<Vec<u8>>,
    drops: Arc<Drops>,
    watch: tokio::task::JoinHandle<()>,
    _timer: frankini_airdrop::timer::FineTimer,
}

impl AwdlPart {
    /// Lets the stick's Bluetooth have the antenna beside Wi-Fi, or not: whether it has it now.
    fn share_antenna(&self, bluetooth: bool) -> bool {
        self.bluetooth.store(bluetooth, Ordering::Relaxed);
        self.following.share_with_bluetooth(bluetooth);
        self.radio.stick().share_antenna(bluetooth).unwrap_or(false)
    }

    /// Ends AWDL, then powers the stick's Wi-Fi off, whoever else still holds the radio: a stick left receiving with
    /// nobody to read it may answer nothing the next time. Blocks.
    fn end(self) -> Result<(), String> {
        self.watch.abort();
        drop(self.following);
        self.radio.stick().power_off()
    }
}

/// Starts AWDL on the stick `instance`: the Wi-Fi part brought up, owly-awdl on it (on the channel `asked`, or where the
/// Apple devices are), and a task that reports peers, the channel and a failure, until the part is ended
/// ([`AwdlPart::end`]).
async fn start_awdl(
    instance: String,
    asked: Option<u8>,
    port: Option<OwnedHandle>,
    firmware: std::path::PathBuf,
    out: &mpsc::Sender<Frame<FromWorker>>,
) -> Result<AwdlPart, String> {
    let channel = asked.unwrap_or(DEFAULT_AWDL_CHANNEL);
    // AWDL's timers need 1 ms resolution, also without a window.
    let timer = frankini_airdrop::timer::FineTimer::request();
    // At 5 GHz peers send in 80 MHz PPDUs: the whole block is received, sending stays 20 MHz; a chip whose layer
    // tunes narrower receives what fits its width.
    let widest =
        frankini_radio::stick_by_instance(&instance).map_or(80, |(_, model)| model.family.max_bandwidth().mhz());
    let width = if channel > 14 { widest.min(80) } else { 20 };
    // A radio that receives 20 MHz only (the ESP32 board) announces HT at 20 MHz only.
    let opened = tokio::task::spawn_blocking(move || match port {
        // The ESP32 board, on the serial port the broker handed over: never opened by its name here.
        Some(port) => frankini_radio::phy::Chan::new(channel)
            .and_then(|chan| frankini_radio::stick::Stick::open_esp32(port, chan))
            .map_err(frankini_airdrop::radio::RadioError)
            .and_then(|stick| StickRadio::with_stick(stick, 20, false))
            .map(|r| r.ht20(true)),
        None if crate::link::on_serial_port(&instance) => {
            Err(frankini_airdrop::radio::RadioError("the broker did not hand the board's serial port over".into()))
        }
        None => {
            StickRadio::open_device(&instance, Channel(channel), width, false, &firmware).map(|r| r.ht20(widest == 20))
        }
    })
    .await
    .map_err(|e| e.to_string())?;
    let radio = Arc::new(opened.map_err(|e| format!("the stick did not come up: {e}"))?);
    let address = radio.address();
    let (inbound, packets) = mpsc::channel::<Vec<u8>>(256);
    let drops = Arc::new(Drops::default());
    let netif = {
        let (packets, out, drops) = (Arc::new(tokio::sync::Mutex::new(packets)), out.clone(), drops.clone());
        move || PipeNetif { inbound: packets.clone(), outbound: out.clone(), drops: drops.clone() }
    };
    let config =
        Config::new(address, "Frankini", RadioConstraints { channel: Channel(channel), presence: Presence::Fixed });
    let channels = asked.map_or(SOCIAL.to_vec(), |channel| vec![channel]);
    let following =
        start_following(radio.clone(), config, &channels, netif).map_err(|e| format!("AWDL did not start: {e}"))?;
    let bluetooth = Arc::new(AtomicBool::new(false));
    let watch =
        tokio::spawn(watch_awdl(radio.clone(), Watch::of(&following), bluetooth.clone(), out.clone(), drops.clone()));
    Ok(AwdlPart { radio, following, bluetooth, inbound, drops, watch, _timer: timer })
}

/// What AWDL says of itself while it runs.
struct Watch {
    peers: tokio::sync::watch::Receiver<Vec<owly_awdl::PeerInfo>>,
    channel: tokio::sync::watch::Receiver<u8>,
    failed: tokio::sync::watch::Receiver<Option<String>>,
}

impl Watch {
    fn of(following: &Following) -> Watch {
        Watch { peers: following.peers.clone(), channel: following.channel.clone(), failed: following.failed.clone() }
    }
}

/// Reports AWDL's peers when they change (and follows the strongest with the crystal), the channel it moves to, with what
/// that leaves of the antenna to the stick's Bluetooth, and its failure.
async fn watch_awdl(
    radio: Arc<StickRadio>,
    Watch { mut peers, mut channel, mut failed }: Watch,
    bluetooth: Arc<AtomicBool>,
    out: mpsc::Sender<Frame<FromWorker>>,
    drops: Arc<Drops>,
) {
    let mut followed: Option<MacAddr> = None;
    let mut told = (0, 0);
    let mut tick = tokio::time::interval(DROPS_EVERY);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let now = drops.now();
                if now != told {
                    told = now;
                    if out.send(Frame::Control(FromWorker::Dropped { to_air: now.0, from_air: now.1 })).await.is_err() {
                        return;
                    }
                }
            }
            changed = peers.changed() => {
                if changed.is_err() {
                    return;
                }
                let list = peers.borrow().clone();
                // The crystal follows the strongest valid peer, as Linux tracks its linked station.
                let strongest = list.iter().filter(|p| p.rssi.is_some()).max_by_key(|p| p.rssi).map(|p| p.mac);
                if strongest != followed {
                    followed = strongest;
                    radio.stick().set_cfo_peer(followed.map(|m| m.0));
                }
                // The gain control follows the weakest valid peer's signal as it changes, not only when the peer does.
                radio.stick().set_link_rssi(list.iter().filter_map(|p| p.rssi).min());
                let peers: Vec<AwdlPeer> = list.iter().take(MAX_PEERS).map(|p| AwdlPeer { mac: mac_text(p.mac.0), rssi: p.rssi }).collect();
                if out.send(Frame::Control(FromWorker::Peers { peers })).await.is_err() {
                    return;
                }
            }
            changed = channel.changed() => {
                if changed.is_err() {
                    return;
                }
                let channel = *channel.borrow_and_update();
                if out.send(Frame::Control(FromWorker::Channel { channel })).await.is_err() {
                    return;
                }
                if bluetooth.load(Ordering::Relaxed) {
                    let on = radio.stick().share_antenna(true).unwrap_or(false);
                    if out.send(Frame::Control(FromWorker::BleAntenna { on })).await.is_err() {
                        return;
                    }
                }
            }
            changed = failed.changed() => {
                if changed.is_err() {
                    return;
                }
                let why = failed.borrow().clone();
                if let Some(why) = why {
                    let _ = out.send(Frame::Control(FromWorker::Failed { reason: reason(&why) })).await;
                    return;
                }
            }
        }
    }
}

/// The stick's Wi-Fi joined to a network: the join runs on a thread of its own
/// ([`join::drive`]), polling the station; the broker's packets and its stop reach it through `commands`.
struct WlanPart {
    commands: std::sync::mpsc::Sender<Command>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WlanPart {
    fn send(&self, packet: Vec<u8>) {
        let _ = self.commands.send(Command::Packet(packet));
    }
}

impl Drop for WlanPart {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// `frankini-radio`'s station on the stick as the join's [`Station`]: its events as the join reads them, the end
/// named by its kind only (nothing of the peer's).
struct OnStick<'a>(frankini_radio::wlan::on_stick::StickStation<'a>);

impl Station for OnStick<'_> {
    fn address(&self) -> [u8; 6] {
        self.0.address()
    }

    fn poll(&mut self, wait: std::time::Duration) -> Option<StationEvent> {
        self.0.poll(wait).map(station_event)
    }

    fn send(&mut self, destination: [u8; 6], ethertype: u16, payload: &[u8]) -> Result<(), &'static str> {
        self.0.send(destination, ethertype, payload)
    }
}

/// A station's event as the join reads it; an end is named by its kind only.
fn station_event(event: frankini_radio::wlan::station::Event) -> StationEvent {
    use frankini_radio::wlan::station::Event;
    match event {
        Event::Connected { bssid, channel, .. } => StationEvent::Connected { bssid, channel },
        Event::Received { source, destination, ethertype, payload } => {
            StationEvent::Received { source, destination, ethertype, payload }
        }
        Event::Ended(end) => StationEvent::Ended(format!("{end:?}")),
    }
}

/// Opens the stick `instance`'s Wi-Fi part on `channel` (the join's, or 1 to scan from), with the install's firmware.
fn open_stick(
    instance: &str,
    channel: Option<u8>,
    firmware: &std::path::Path,
) -> Result<frankini_radio::stick::Stick, String> {
    if crate::link::on_serial_port(instance) {
        return Err("the ESP32 radio cannot join a network".into());
    }
    let (info, _) = frankini_radio::stick_by_instance(instance)?;
    let chan = frankini_radio::phy::Chan::new(channel.unwrap_or(1))?;
    frankini_radio::stick::Stick::open_device(&info, chan, firmware)
        .map_err(|e| format!("the stick did not come up: {e}"))
}

/// Starts a join on its own thread: the stick's Wi-Fi part opened, the station started on it (`Stick::station`), then
/// driven ([`join::drive`]) until it is down; the stick powers off with the thread. Every report goes to the broker;
/// the passphrase is wiped once the station has derived its key.
fn start_wlan(
    instance: String,
    ssid: Vec<u8>,
    passphrase: Passphrase,
    channel: Option<u8>,
    firmware: std::path::PathBuf,
    out: mpsc::Sender<Frame<FromWorker>>,
) -> WlanPart {
    let (commands, taken) = std::sync::mpsc::channel();
    let thread = std::thread::Builder::new().name("wlan".into()).spawn(move || {
        let down = |why: &str| {
            let _ = out.blocking_send(Frame::Control(FromWorker::WlanDown { reason: reason(why) }));
        };
        let stick = match open_stick(&instance, channel, &firmware) {
            Ok(stick) => stick,
            Err(why) => return down(&why),
        };
        let request = frankini_radio::wlan::on_stick::JoinRequest {
            ssid,
            passphrase: zeroize::Zeroizing::new(passphrase.expose().as_bytes().to_vec()),
            channel,
        };
        drop(passphrase);
        let station = stick.station(&request);
        drop(request);
        let mut station = match station {
            Ok(station) => OnStick(station),
            Err(why) => return down(&why),
        };
        let mut xid = [0u8; 4];
        let xid = getrandom::fill(&mut xid).map(|()| u32::from_le_bytes(xid)).unwrap_or(0x4652_4b53);
        let start = std::time::Instant::now();
        join::drive(
            &mut station,
            None,
            xid,
            &taken,
            |told| {
                let frame = match told {
                    Report::Up { bssid, channel, lease } => Frame::Control(FromWorker::WlanUp {
                        bssid,
                        channel,
                        address: lease.address.octets(),
                        prefix: lease.prefix,
                        gateway: lease.gateway.octets(),
                    }),
                    Report::Packet(packet) => {
                        // A full queue drops the packet, as a busy link would.
                        return !matches!(out.try_send(Frame::Ipv4(packet)), Err(mpsc::error::TrySendError::Closed(_)));
                    }
                    Report::Down(why) => Frame::Control(FromWorker::WlanDown { reason: reason(&why) }),
                };
                out.blocking_send(frame).is_ok()
            },
            || start.elapsed(),
        );
        // Dropped in reverse order: the station leaves the network (deauthentication), then the stick powers off.
    });
    WlanPart { commands, thread: thread.ok() }
}

/// Lets the stick's Bluetooth have the antenna beside Wi-Fi while both parts run (it holds only on 5 GHz), and tells
/// the broker whether it has it.
async fn share_antenna(awdl: Option<&AwdlPart>, bluetooth: bool, out: &mpsc::Sender<Frame<FromWorker>>) -> bool {
    let has = match awdl {
        Some(part) => part.share_antenna(bluetooth),
        // Without Wi-Fi, Bluetooth has the antenna to itself.
        None => true,
    };
    if bluetooth {
        let _ = out.send(Frame::Control(FromWorker::BleAntenna { on: has })).await;
    }
    has
}

/// Ends AWDL if it runs, and tells the broker when the stick could not be powered off: whether it ran.
async fn stop_awdl(awdl: &mut Option<AwdlPart>, out: &mpsc::Sender<Frame<FromWorker>>) -> bool {
    let Some(part) = awdl.take() else { return false };
    if let Err(why) = tokio::task::block_in_place(|| part.end()) {
        let _ = out.send(Frame::Control(FromWorker::StillOn { reason: reason(&why) })).await;
    }
    true
}

/// What runs on the stick, and which stick it is.
#[derive(Default)]
struct Parts {
    /// The first part started names it.
    stick: Option<String>,
    awdl: Option<AwdlPart>,
    ble: Option<BlePart>,
    wlan: Option<WlanPart>,
}

/// The worker's session over the broker's pipe, until the broker ends it or `stop` says so. Whichever ends it, the parts
/// end (links closed, the stick powered off) before the link to the broker does.
pub async fn run(pipe: NamedPipeClient, mut stop: tokio::sync::watch::Receiver<bool>) -> io::Result<()> {
    let (read, mut write) = tokio::io::split(pipe);
    let (out, mut outgoing) = mpsc::channel::<Frame<FromWorker>>(512);
    // The AWDL layer's own log goes to the broker's from now on.
    super::worker_log::connect(&out);
    let writer = tokio::spawn(async move {
        while let Some(frame) = outgoing.recv().await {
            if write_frame(&mut write, &frame).await.is_err() {
                break;
            }
        }
    });
    let firmware = firmware_folder()?;
    let mut parts = Parts::default();
    tokio::select! {
        () = serve(read, &out, firmware, &mut parts) => {}
        _ = stop.wait_for(|s| *s) => {}
    }
    tokio::task::block_in_place(|| {
        drop(parts.wlan.take());
        drop(parts.ble.take());
    });
    stop_awdl(&mut parts.awdl, &out).await;
    drop(out);
    let _ = writer.await;
    Ok(())
}

/// Does what the broker asks: AWDL and the stick's Bluetooth, each started and stopped by it, on one stick. Until its
/// `stop`, the end of the link, or a frame that breaks the link's rules.
async fn serve(
    mut read: ReadHalf<NamedPipeClient>,
    out: &mpsc::Sender<Frame<FromWorker>>,
    firmware: std::path::PathBuf,
    Parts { stick, awdl, ble, wlan }: &mut Parts,
) {
    let same_stick = |stick: &mut Option<String>, instance: &str| match stick {
        Some(current) => current.eq_ignore_ascii_case(instance),
        None => {
            *stick = Some(instance.to_string());
            true
        }
    };
    loop {
        let frame = match read_frame::<_, ToWorker>(&mut read).await {
            Ok(Some(frame)) => frame,
            // The end of the link or a malformed frame: the session ends.
            Ok(None) | Err(_) => break,
        };
        match frame {
            Frame::Packet(packet) => {
                if let Some(part) = awdl {
                    if part.inbound.try_send(packet).is_err() {
                        part.drops.to_air.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            Frame::Ipv4(packet) => {
                if let Some(part) = wlan {
                    part.send(packet);
                }
            }
            Frame::Weave { link, packet } => {
                if !ble.as_ref().is_some_and(|part| part.send(link, packet)) {
                    let _ = out.send(Frame::Control(FromWorker::BleSent { link, ok: false })).await;
                }
            }
            Frame::Control(ToWorker::Start { instance, channel, port }) => {
                // A handed port is this worker's from here on, whatever follows: it closes when not used.
                // SAFETY: the broker duplicated the handle into this process for this message alone.
                let port = port.map(|p| unsafe { OwnedHandle::from_raw_handle(p as usize as RawHandle) });
                if !same_stick(stick, &instance) {
                    let _ = out
                        .send(Frame::Control(FromWorker::Failed { reason: "this worker drives another stick".into() }))
                        .await;
                    continue;
                }
                if awdl.is_some() {
                    continue;
                }
                match start_awdl(instance, channel, port, firmware.clone(), out).await {
                    Ok(part) => {
                        let mac = part.radio.address().0;
                        *awdl = Some(part);
                        let _ = out.send(Frame::Control(FromWorker::Up { mac })).await;
                        if ble.is_some() {
                            share_antenna(awdl.as_ref(), true, out).await;
                        }
                    }
                    Err(why) => {
                        let _ = out.send(Frame::Control(FromWorker::Failed { reason: reason(&why) })).await;
                    }
                }
            }
            Frame::Control(ToWorker::ReadMac { instance }) => {
                // Only while the stick's Wi-Fi is idle: the read powers it on and off.
                let answer = if crate::link::on_serial_port(&instance) {
                    Err("the broker reads the board's address itself".to_string())
                } else if !same_stick(stick, &instance) {
                    Err("this worker drives another stick".to_string())
                } else if awdl.is_some() || wlan.is_some() {
                    Err("the stick's Wi-Fi is in use".to_string())
                } else {
                    tokio::task::spawn_blocking(move || frankini_radio::read_mac_by_instance(&instance))
                        .await
                        .unwrap_or_else(|_| Err("the read ended abnormally".to_string()))
                };
                let message = match answer {
                    Ok(mac) => FromWorker::Mac { mac: Some(mac), reason: None },
                    Err(why) => FromWorker::Mac { mac: None, reason: Some(reason(&why)) },
                };
                let _ = out.send(Frame::Control(message)).await;
            }
            Frame::Control(ToWorker::AwdlStop) => {
                // The stick's Wi-Fi part powers off with it; Bluetooth then has the antenna alone.
                if stop_awdl(awdl, out).await && ble.is_some() {
                    share_antenna(None, true, out).await;
                }
            }
            Frame::Control(ToWorker::BleOpen { instance, name, advertisement }) => {
                if !same_stick(stick, &instance) {
                    let _ = out
                        .send(Frame::Control(FromWorker::BleFailed {
                            reason: "this worker drives another stick".into(),
                        }))
                        .await;
                    continue;
                }
                if ble.is_some() {
                    continue;
                }
                let folder = firmware.clone();
                let opened = tokio::task::spawn_blocking(move || -> Result<StickQuickShare, String> {
                    let (info, _) = frankini_radio::stick_by_instance(&instance)?;
                    StickQuickShare::open_device(&info, &name, advertisement.as_deref(), &folder, None)
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(|opened| opened);
                match opened {
                    Ok(medium) => {
                        let address = medium.radio().address();
                        let slots = QuickShareBle::slots(&medium).min(MAX_SLOTS);
                        match BlePart::start(Arc::new(medium), out.clone()) {
                            Ok(part) => {
                                *ble = Some(part);
                                let antenna = match awdl {
                                    Some(part) => part.share_antenna(true),
                                    None => true,
                                };
                                let _ = out.send(Frame::Control(FromWorker::BleUp { address, slots, antenna })).await;
                            }
                            Err(e) => {
                                let _ = out
                                    .send(Frame::Control(FromWorker::BleFailed { reason: reason(&e.to_string()) }))
                                    .await;
                            }
                        }
                    }
                    Err(why) => {
                        let why = format!("the stick's Bluetooth did not come up: {why}");
                        let _ = out.send(Frame::Control(FromWorker::BleFailed { reason: reason(&why) })).await;
                    }
                }
            }
            Frame::Control(
                command @ (ToWorker::BleAdvertise { .. }
                | ToWorker::BleStopAdvertising { .. }
                | ToWorker::BleScan { .. }),
            ) => {
                let error = match ble {
                    Some(part) => {
                        // The medium's commands wait for the controller: off the async threads, one at a time.
                        let done = tokio::task::block_in_place(|| part.command(&command));
                        done.err().map(|e| reason(&e))
                    }
                    None => Some("the stick's Bluetooth is not open".into()),
                };
                let _ = out.send(Frame::Control(FromWorker::BleAnswer { error })).await;
            }
            Frame::Control(ToWorker::BleConnect { link, address, random }) => {
                let asked = match ble {
                    Some(part) => part.connect(link, address, random),
                    None => Err("the stick's Bluetooth is not open"),
                };
                if let Err(why) = asked {
                    let _ = out.send(Frame::Control(FromWorker::BleLinkClosed { link, reason: why.into() })).await;
                }
            }
            Frame::Control(ToWorker::BleCloseLink { link }) => {
                if let Some(part) = ble {
                    part.close_link(link);
                }
            }
            Frame::Control(ToWorker::BleClose) => {
                if let Some(part) = ble.take() {
                    tokio::task::block_in_place(|| drop(part));
                    share_antenna(awdl.as_ref(), false, out).await;
                }
            }
            Frame::Control(ToWorker::WlanJoin { instance, ssid, passphrase, channel }) => {
                if !same_stick(stick, &instance) {
                    let _ = out
                        .send(Frame::Control(FromWorker::WlanDown {
                            reason: "this worker drives another stick".into(),
                        }))
                        .await;
                    continue;
                }
                // One radio, one channel: the station takes the Wi-Fi part, AWDL stops.
                tokio::task::block_in_place(|| drop(wlan.take()));
                stop_awdl(awdl, out).await;
                *wlan = Some(start_wlan(instance, ssid, passphrase, channel, firmware.clone(), out.clone()));
            }
            Frame::Control(ToWorker::WlanStop) => {
                tokio::task::block_in_place(|| drop(wlan.take()));
            }
            Frame::Control(ToWorker::Stop) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_station_s_events_reach_the_join_as_they_are_and_ends_by_kind() {
        use frankini_radio::wlan::station::{End, Event};
        let bssid = [2, 0, 0, 0, 0, 1];
        assert_eq!(
            station_event(Event::Connected { bssid, channel: 149, aid: 1 }),
            StationEvent::Connected { bssid, channel: 149 }
        );
        let received =
            Event::Received { source: bssid, destination: [2, 0, 0, 0, 0, 2], ethertype: 0x0800, payload: vec![0x45] };
        assert_eq!(
            station_event(received),
            StationEvent::Received {
                source: bssid,
                destination: [2, 0, 0, 0, 0, 2],
                ethertype: 0x0800,
                payload: vec![0x45]
            }
        );
        assert_eq!(station_event(Event::Ended(End::BeaconLoss)), StationEvent::Ended("BeaconLoss".into()));
        assert_eq!(
            station_event(Event::Ended(End::Deauthenticated(3))),
            StationEvent::Ended("Deauthenticated(3)".into())
        );
    }

    #[test]
    fn reasons_are_one_bounded_line() {
        assert_eq!(reason("a\nb\tc"), "abc");
        assert_eq!(reason(&"x".repeat(500)).len(), 200);
    }
}
