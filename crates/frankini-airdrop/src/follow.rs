// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! AWDL on the channel where the devices are.
//!
//! A radio hears one channel at a time, and its channel changes take too long to follow the devices from slot to slot
//! (about 120 ms on the RTL8851B, against slots of 65 ms). So the node stays on one channel, and while nothing is under
//! way the radio looks at the others in turn, long enough on each to hear a device that has a single slot there: all the
//! time while no device is reachable, every [`LOOK_EVERY`] otherwise. What it hears there goes to [`Devices`] and never to
//! the node, which would take for a peer a device it cannot reach. When another channel is better the node starts again
//! there. A connection open with a device ([`Connections`]) keeps the node where it is, and one that lasts the radio too.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use owly_awdl::driver::Netif;
use owly_awdl::{Config, Ipv6Packet, PeerInfo};
use tokio::sync::watch;

use crate::channels::{Connections, Devices, Way, SOCIAL};
use crate::radio::{Channel, MacAddr, Radio, RadioError, RxFrame, SendError, TxFrame};
use crate::Session;

/// One round of the 16 slots (1.05 s), with a little over: the time in which every device on a channel is heard.
const ROUND: Duration = Duration::from_millis(1060);
/// How often another channel is looked at while a device is reachable on ours.
const LOOK_EVERY: Duration = Duration::from_secs(8);
/// A look that took longer than usual, the radio changing channel slowly, is made up for: the time on our channel is at
/// least so many times the time away.
const HOME_PER_AWAY: u32 = 6;
/// Frames heard just before the radio came back may still be on their way from the stick.
const SETTLE: Duration = Duration::from_millis(20);
/// How often the channel is thought over.
const TICK: Duration = Duration::from_millis(100);
/// While Bluetooth shares the antenna, which it has only beside 5 GHz, 2.4 GHz is looked at once in so many rounds.
const ROUNDS_PER_2GHZ_LOOK: usize = 4;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The node's radio, which also hears for [`Devices`]. While it is away on another channel the node hears nothing and
/// its frames wait.
struct Scout<R> {
    radio: Arc<R>,
    away: AtomicBool,
    devices: Mutex<Devices>,
    /// A device heard more weakly than this counts for nothing, as for the node.
    weakest: Option<i8>,
    /// The looks so far, and the milliseconds the last one spent changing channel.
    looks: AtomicU64,
    changing_ms: AtomicU64,
}

impl<R: Radio> Scout<R> {
    /// What a frame heard says of the devices around.
    fn heard(&self, frame: &RxFrame) {
        if frame.rssi.zip(self.weakest).is_none_or(|(rssi, weakest)| rssi >= weakest) {
            lock(&self.devices).hear(&frame.bytes, Instant::now());
        }
    }

    /// Takes the frames that waited while no node ran: they are of the channel left, and not for the next node.
    fn catch_up(&self) -> Result<(), RadioError> {
        let until = Instant::now() + TICK;
        while Instant::now() < until {
            match self.radio.recv_raw(Duration::ZERO)? {
                Some(frame) => self.heard(&frame),
                None => break,
            }
        }
        Ok(())
    }
}

impl<R: Radio> Radio for Scout<R> {
    fn address(&self) -> MacAddr {
        self.radio.address()
    }

    fn set_channel(&self, channel: Channel) -> Result<(), RadioError> {
        self.radio.set_channel(channel)
    }

    fn visit(&self, channel: Channel) -> Result<(), RadioError> {
        self.radio.visit(channel)
    }

    fn go_back(&self, channel: Channel) -> Result<(), RadioError> {
        self.radio.go_back(channel)
    }

    fn channel(&self) -> Channel {
        self.radio.channel()
    }

    fn send_raw(&self, frame: TxFrame) -> Result<(), SendError> {
        match self.away.load(Ordering::Relaxed) {
            true => Err(SendError::Full(frame)),
            false => self.radio.send_raw(frame),
        }
    }

    fn recv_raw(&self, timeout: Duration) -> Result<Option<RxFrame>, RadioError> {
        let frame = self.radio.recv_raw(timeout)?;
        if let Some(frame) = &frame {
            self.heard(frame);
        }
        Ok(frame.filter(|_| !self.away.load(Ordering::Relaxed)))
    }

    fn tsf(&self) -> Result<u64, RadioError> {
        self.radio.tsf()
    }

    fn peers(&self, valid: &[MacAddr]) {
        self.radio.peers(valid)
    }

    fn summary(&self) -> Vec<String> {
        let now = Instant::now();
        let devices = lock(&self.devices);
        let on = SOCIAL.map(|channel| format!("{channel} x{}", devices.on(channel, now).0));
        let mut lines = self.radio.summary();
        lines.push(format!(
            "devices on {}; looks {} (the last with {} ms of tuning)",
            on.join(", "),
            self.looks.load(Ordering::Relaxed),
            self.changing_ms.load(Ordering::Relaxed)
        ));
        lines
    }
}

/// The host's interface, its packets seen by [`Connections`].
struct Watched<N> {
    netif: N,
    connections: Arc<Mutex<Connections>>,
}

impl<N: Netif> Netif for Watched<N> {
    async fn recv(&mut self) -> io::Result<Ipv6Packet> {
        let packet = self.netif.recv().await?;
        lock(&self.connections).saw(&packet.data, Way::ToThem, Instant::now());
        Ok(packet)
    }

    fn deliver(&mut self, packet: Ipv6Packet) {
        lock(&self.connections).saw(&packet.data, Way::ToUs, Instant::now());
        self.netif.deliver(packet);
    }

    fn peer_up(&mut self, mac: MacAddr) {
        self.netif.peer_up(mac);
    }

    fn peer_down(&mut self, mac: MacAddr) {
        self.netif.peer_down(mac);
    }
}

/// A node that runs where the devices are. It stops when dropped, once a channel change under way is done.
pub struct Following {
    /// The valid peers, as the node publishes them: none for a moment after a change of channel.
    pub peers: watch::Receiver<Vec<PeerInfo>>,
    /// The channel the node is on.
    pub channel: watch::Receiver<u8>,
    /// Why AWDL stopped by itself, once it has.
    pub failed: watch::Receiver<Option<String>>,
    bluetooth: Arc<AtomicBool>,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Following {
    /// Whether Bluetooth shares the radio's antenna: 2.4 GHz, where it would be silent, is then looked at less.
    pub fn share_with_bluetooth(&self, on: bool) {
        self.bluetooth.store(on, Ordering::Relaxed);
    }
}

impl Drop for Following {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Starts Owly's node on `radio`, on the channel of `cfg`, and moves it among `channels` to where the devices are; with
/// its own channel alone in `channels` it stays there. `netif` makes the host's interface anew for each channel.
pub fn start_following<R, N, F>(radio: Arc<R>, cfg: Config, channels: &[u8], netif: F) -> io::Result<Following>
where
    R: Radio,
    N: Netif + Send + 'static,
    F: FnMut() -> N + Send + 'static,
{
    start(radio, cfg, channels, netif, Arc::default())
}

fn start<R, N, F>(
    radio: Arc<R>,
    cfg: Config,
    channels: &[u8],
    mut netif: F,
    connections: Arc<Mutex<Connections>>,
) -> io::Result<Following>
where
    R: Radio,
    N: Netif + Send + 'static,
    F: FnMut() -> N + Send + 'static,
{
    let scout = Arc::new(Scout {
        radio,
        away: AtomicBool::new(false),
        devices: Mutex::default(),
        weakest: cfg.rssi_threshold,
        looks: AtomicU64::new(0),
        changing_ms: AtomicU64::new(0),
    });
    let home = cfg.radio.channel.0;
    let (peers_tx, peers) = watch::channel(Vec::new());
    let (channel_tx, channel) = watch::channel(home);
    let (failed_tx, failed) = watch::channel(None);
    let bluetooth = Arc::new(AtomicBool::new(false));
    let start = {
        let (scout, connections) = (scout.clone(), connections.clone());
        move |channel: u8| {
            let mut cfg = cfg.clone();
            cfg.radio.channel = Channel(channel);
            let watched = Watched { netif: netif(), connections: connections.clone() };
            crate::start_publishing(scout.clone(), cfg, move || Ok(watched), peers_tx.clone())
        }
    };
    let mut follower = Follower {
        scout,
        connections,
        channels: channels.to_vec(),
        home,
        start,
        session: None,
        rounds: 0,
        look_at: Instant::now() + ROUND,
        channel: channel_tx,
        bluetooth: bluetooth.clone(),
    };
    follower.session = Some((follower.start)(home)?);
    let (stop, stopped) = mpsc::channel();
    let thread = std::thread::Builder::new().name("awdl-channel".into()).spawn(move || {
        if let Err(why) = follower.run(&stopped) {
            tracing::warn!("AWDL stopped: {why}");
            failed_tx.send_replace(Some(why));
        }
        // The node ends before whoever waits for this thread takes the radio down.
        follower.end();
    })?;
    Ok(Following { peers, channel, failed, bluetooth, stop: Some(stop), thread: Some(thread) })
}

/// Waits for `time`, or until whoever follows is dropped: whether it was.
fn dropped_within(stopped: &mpsc::Receiver<()>, time: Duration) -> bool {
    !matches!(stopped.recv_timeout(time), Err(RecvTimeoutError::Timeout))
}

/// The thread that thinks the channel over.
struct Follower<R, S> {
    scout: Arc<Scout<R>>,
    connections: Arc<Mutex<Connections>>,
    /// The channels the radio takes, `home` among them.
    channels: Vec<u8>,
    /// The channel the node is on.
    home: u8,
    /// Starts the node on a channel.
    start: S,
    session: Option<Session>,
    /// The looks so far.
    rounds: usize,
    look_at: Instant,
    channel: watch::Sender<u8>,
    bluetooth: Arc<AtomicBool>,
}

impl<R: Radio, S: FnMut(u8) -> io::Result<Session>> Follower<R, S> {
    /// Until `stopped` (`Ok`), or until AWDL cannot go on.
    fn run(&mut self, stopped: &mpsc::Receiver<()>) -> Result<(), String> {
        while !dropped_within(stopped, TICK) {
            if let Some(why) = self.session.as_ref().and_then(|s| s.running.failed().borrow().clone()) {
                return Err(why);
            }
            let now = Instant::now();
            let (connected, lasting) = {
                let connections = lock(&self.connections);
                (connections.any(now), connections.lasting(now))
            };
            let better = lock(&self.scout.devices).better_than(self.home, &self.channels, now);
            let ended = match better {
                // Once the connections there are have ended: what is asked of a device takes a moment.
                Some(better) if !connected => {
                    self.move_to(better)?;
                    false
                }
                None if now >= self.look_at && !lasting => self.look(stopped)?,
                _ => false,
            };
            if ended {
                break;
            }
        }
        Ok(())
    }

    fn end(&mut self) {
        if let Some(session) = self.session.take() {
            session.running.stop();
        }
    }

    /// Whether a device is reachable on our channel.
    fn in_company(&self) -> bool {
        lock(&self.scout.devices).on(self.home, Instant::now()).0 > 0
    }

    /// The channels of this look: every other one while no device is reachable, one in turn otherwise.
    fn to_look_at(&self) -> Vec<u8> {
        let skips_2ghz = self.home > 14
            && self.bluetooth.load(Ordering::Relaxed)
            && !self.rounds.is_multiple_of(ROUNDS_PER_2GHZ_LOOK);
        let others: Vec<u8> =
            self.channels.iter().copied().filter(|c| *c != self.home && !(skips_2ghz && *c <= 14)).collect();
        match self.in_company() {
            true => others.get(self.rounds % others.len().max(1)).copied().into_iter().collect(),
            false => others,
        }
    }

    /// Hears a round of slots on other channels, then comes back to ours. Whether it was `stopped` meanwhile.
    fn look(&mut self, stopped: &mpsc::Receiver<()>) -> Result<bool, String> {
        let channels = self.to_look_at();
        self.rounds += 1;
        let mut stop = false;
        let left = Instant::now();
        if !channels.is_empty() {
            self.scout.away.store(true, Ordering::Relaxed);
            let mut changing = Duration::ZERO;
            for channel in channels {
                let asked = Instant::now();
                let visited = self.scout.visit(Channel(channel));
                changing += asked.elapsed();
                match visited {
                    Ok(()) => stop = dropped_within(stopped, ROUND),
                    Err(why) => self.without(channel, &why),
                }
                let now = Instant::now();
                if stop || lock(&self.scout.devices).better_than(self.home, &self.channels, now).is_some() {
                    break;
                }
            }
            let asked = Instant::now();
            self.scout.go_back(Channel(self.home)).map_err(|e| e.to_string())?;
            changing += asked.elapsed();
            self.scout.looks.fetch_add(1, Ordering::Relaxed);
            self.scout.changing_ms.store(changing.as_millis() as u64, Ordering::Relaxed);
            stop = stop || dropped_within(stopped, SETTLE);
            self.scout.away.store(false, Ordering::Relaxed);
        }
        let back = Instant::now();
        self.look_at = back + if self.in_company() { LOOK_EVERY.max((back - left) * HOME_PER_AWAY) } else { ROUND };
        Ok(stop)
    }

    /// The radio does not take `channel`: AWDL goes on among the others.
    fn without(&mut self, channel: u8, why: &RadioError) {
        tracing::warn!("AWDL goes on without channel {channel}, which the radio refused: {why}");
        self.channels.retain(|c| *c != channel);
    }

    /// Starts the node again on `channel`.
    fn move_to(&mut self, channel: u8) -> Result<(), String> {
        self.end();
        let started = Instant::now();
        match self.scout.set_channel(Channel(channel)) {
            Ok(()) => {
                let (devices, _) = lock(&self.scout.devices).on(channel, started);
                tracing::info!(
                    "AWDL moved from channel {} to {channel}, with {devices} device(s) there ({} ms)",
                    self.home,
                    started.elapsed().as_millis()
                );
                self.home = channel;
            }
            Err(why) => {
                self.without(channel, &why);
                self.scout.go_back(Channel(self.home)).map_err(|e| e.to_string())?;
            }
        }
        self.scout.catch_up().map_err(|e| e.to_string())?;
        self.session = Some((self.start)(self.home).map_err(|e| format!("AWDL did not start again: {e}"))?);
        self.channel.send_replace(self.home);
        self.look_at = Instant::now() + LOOK_EVERY;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::tests::announcing;
    use crate::channels::SOCIAL;
    use crate::netif::LogNetif;
    use owly_awdl::{Presence, RadioConstraints};

    /// A radio in an air with one device, which is heard on the channels of its slots, and how it was tuned.
    struct Air {
        channel: Mutex<u8>,
        slots: Mutex<[u8; 16]>,
        rssi: i8,
        refuses: Option<u8>,
        /// Each tuning: the channel, and whether it was to stay.
        tuned: Mutex<Vec<(u8, bool)>>,
        sent: Mutex<Vec<u8>>,
    }

    impl Air {
        fn new(slots: [u8; 16]) -> Air {
            Air {
                channel: Mutex::new(44),
                slots: Mutex::new(slots),
                rssi: -40,
                refuses: None,
                tuned: Mutex::default(),
                sent: Mutex::default(),
            }
        }

        fn tune(&self, channel: Channel, stay: bool) -> Result<(), RadioError> {
            lock(&self.tuned).push((channel.0, stay));
            if self.refuses == Some(channel.0) {
                return Err(RadioError("not here".into()));
            }
            *lock(&self.channel) = channel.0;
            Ok(())
        }
    }

    impl Radio for Air {
        fn address(&self) -> MacAddr {
            MacAddr([2, 0, 0, 0, 0, 0xff])
        }
        fn set_channel(&self, channel: Channel) -> Result<(), RadioError> {
            // The start tunes to where the radio is already.
            if *lock(&self.channel) == channel.0 {
                return Ok(());
            }
            self.tune(channel, true)
        }
        fn visit(&self, channel: Channel) -> Result<(), RadioError> {
            self.tune(channel, false)
        }
        fn go_back(&self, channel: Channel) -> Result<(), RadioError> {
            self.tune(channel, false)
        }
        fn channel(&self) -> Channel {
            Channel(*lock(&self.channel))
        }
        fn send_raw(&self, _: TxFrame) -> Result<(), SendError> {
            lock(&self.sent).push(*lock(&self.channel));
            Ok(())
        }
        fn recv_raw(&self, timeout: Duration) -> Result<Option<RxFrame>, RadioError> {
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
            let (channel, slots) = (*lock(&self.channel), *lock(&self.slots));
            Ok(slots.contains(&channel).then(|| RxFrame {
                bytes: announcing(1, slots),
                rssi: Some(self.rssi),
                channel: Channel(channel),
                rate: None,
                tsf: None,
                aggregated: None,
                host_time: Instant::now(),
            }))
        }
        fn tsf(&self) -> Result<u64, RadioError> {
            Ok(0)
        }
    }

    /// A TCP packet between the device and us.
    fn packet(way: Way, flags: u8) -> Ipv6Packet {
        let (us, device) = (MacAddr([2, 0, 0, 0, 0, 0xff]), MacAddr([2, 0, 0, 0, 0, 1]));
        let (from, to, ports) = if way == Way::ToThem { (us, device, [1, 2]) } else { (device, us, [2, 1]) };
        let mut data = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
        data.extend(from.link_local().octets());
        data.extend(to.link_local().octets());
        data.extend([0, ports[0], 0, ports[1], 0, 0, 0, 0, 0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0]);
        Ipv6Packet::from_ip(data).unwrap()
    }

    #[test]
    fn a_connection_open_keeps_the_node_where_it_is() {
        const ACK: u8 = 0x10;
        const RST: u8 = 0x04;
        let connections: Arc<Mutex<Connections>> = Arc::default();
        let mut netif = Watched { netif: LogNetif::new().0, connections: connections.clone() };
        lock(&connections).saw(&packet(Way::ToThem, ACK).data, Way::ToThem, Instant::now());
        netif.deliver(packet(Way::ToUs, ACK));
        let air = Arc::new(Air::new(ON_149_AND_6));
        let following = start(air.clone(), config(&air), &SOCIAL, || LogNetif::new().0, connections).unwrap();
        // A look finds the device; then the connection lasts, and there is none any more.
        assert!(within(Duration::from_secs(3), || lock(&air.tuned).len() == 2));
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!((*lock(&air.tuned)).as_slice(), [(149, false), (44, false)]);
        assert_eq!(*following.channel.borrow(), 44);
        netif.deliver(packet(Way::ToUs, RST));
        assert!(within(Duration::from_secs(2), || *following.channel.borrow() == 149));
    }

    const ON_149_AND_6: [u8; 16] = [149, 149, 149, 0, 0, 0, 0, 0, 6, 149, 149, 0, 0, 0, 0, 0];

    fn config(air: &Air) -> Config {
        let radio = RadioConstraints { channel: Channel(44), presence: Presence::Fixed };
        Config::new(air.address(), "test", radio)
    }

    fn follow(air: &Arc<Air>, channels: &[u8]) -> Following {
        start_following(air.clone(), config(air), channels, || LogNetif::new().0).unwrap()
    }

    fn within(time: Duration, mut done: impl FnMut() -> bool) -> bool {
        let until = Instant::now() + time;
        while Instant::now() < until {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        done()
    }

    #[test]
    fn the_node_goes_where_the_device_is_and_stays() {
        let air = Arc::new(Air::new(ON_149_AND_6));
        let following = follow(&air, &SOCIAL);
        assert!(within(Duration::from_secs(8), || *following.channel.borrow() == 149));
        assert_eq!(*lock(&air.channel), 149);
        assert!(lock(&air.tuned).contains(&(149, true)), "tuned to stay");
        assert!(lock(&air.sent).iter().all(|c| [44, 149].contains(c)), "nothing is sent on a visit");
        let looked = lock(&air.tuned).len();
        std::thread::sleep(Duration::from_secs(2));
        assert_eq!(lock(&air.tuned).len(), looked, "no look so soon with a device reachable");
        assert!(lock(&air.sent).contains(&149));
        assert!(following.failed.borrow().is_none());
        // Dropped, it leaves the radio alone.
        drop(following);
        let sent = lock(&air.sent).len();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(lock(&air.sent).len(), sent);
    }

    #[test]
    fn alone_it_looks_at_every_channel_and_comes_back() {
        let air = Arc::new(Air::new([0; 16]));
        let following = follow(&air, &SOCIAL);
        assert!(within(Duration::from_secs(8), || lock(&air.tuned).len() >= 3));
        assert_eq!(lock(&air.tuned)[..3], [(149, false), (6, false), (44, false)]);
        assert_eq!(*following.channel.borrow(), 44);
        // Dropped during a look, it ends at once.
        let dropping = Instant::now();
        drop(following);
        assert!(dropping.elapsed() < Duration::from_millis(500), "{:?}", dropping.elapsed());
    }

    #[test]
    fn a_channel_asked_for_is_never_left() {
        let air = Arc::new(Air::new(ON_149_AND_6));
        let following = follow(&air, &[44]);
        std::thread::sleep(Duration::from_millis(2500));
        assert!(lock(&air.tuned).is_empty() && *following.channel.borrow() == 44);
    }

    #[test]
    fn a_channel_the_radio_refuses_is_left_out() {
        let air = Arc::new(Air { refuses: Some(149), ..Air::new(ON_149_AND_6) });
        let following = follow(&air, &SOCIAL);
        assert!(within(Duration::from_secs(8), || *following.channel.borrow() == 6), "the device's other channel");
        assert!(following.failed.borrow().is_none());
        assert_eq!(lock(&air.tuned).iter().filter(|(c, _)| *c == 149).count(), 1, "asked once");
    }

    #[test]
    fn a_device_too_weak_for_the_node_moves_nothing() {
        let air = Arc::new(Air { rssi: -80, ..Air::new(ON_149_AND_6) });
        let following = follow(&air, &SOCIAL);
        assert!(within(Duration::from_secs(8), || lock(&air.tuned).len() >= 3));
        assert_eq!(*following.channel.borrow(), 44);
    }
}
