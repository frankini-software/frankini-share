// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What decides the channel AWDL stays on: the channels the Apple devices around announce, and the connections open
//! with them.
//!
//! An AWDL device spreads its time over a sequence of 16 slots, each on a channel or on none, and announces the whole
//! sequence in its frames: one frame heard on any of its channels tells them all. Which of the social channels
//! (6, 44 and 149) a device uses changes with its country and with the Wi-Fi network it is on; a radio that stays on a
//! channel meets only the devices that have slots there.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::frames;

/// The social channels, the preferred first where nothing else decides: 5 GHz before 2.4.
pub const SOCIAL: [u8; 3] = [44, 149, 6];

/// How long a device counts after it was last heard. Longer than two looks at a channel are apart ([`crate::follow`]).
const DEVICE_KEPT: Duration = Duration::from_secs(30);
/// Devices kept at most; beyond them a new one takes the place of the one heard longest ago.
const MAX_DEVICES: usize = 64;
/// A channel with as many devices is better only with this many times the slots: more of their time, so a faster link.
const SLOTS_WORTH_A_MOVE: usize = 2;

/// The AWDL devices heard lately, with how many of their slots each social channel has.
#[derive(Debug, Default)]
pub struct Devices {
    heard: HashMap<[u8; 6], Device>,
}

#[derive(Debug, Clone, Copy)]
struct Device {
    slots: [usize; SOCIAL.len()],
    at: Instant,
}

impl Devices {
    /// A frame heard, on whichever channel. Only an AWDL action frame with a channel sequence says anything here.
    pub fn hear(&mut self, frame: &[u8], now: Instant) {
        let Some((device, sequence)) = frames::channel_sequence(frame) else { return };
        if self.heard.len() >= MAX_DEVICES && !self.heard.contains_key(&device) {
            if let Some(oldest) = self.heard.iter().min_by_key(|(_, d)| d.at).map(|(device, _)| *device) {
                self.heard.remove(&oldest);
            }
        }
        self.heard.insert(device, Device { slots: SOCIAL.map(|channel| sequence.count(channel)), at: now });
    }

    /// The devices heard lately with slots on `channel`, and the slots of all of them there.
    pub fn on(&self, channel: u8, now: Instant) -> (usize, usize) {
        let Some(index) = SOCIAL.iter().position(|c| *c == channel) else { return (0, 0) };
        self.heard
            .values()
            .filter(|d| now.saturating_duration_since(d.at) < DEVICE_KEPT && d.slots[index] > 0)
            .fold((0, 0), |(devices, slots), d| (devices + 1, slots + d.slots[index]))
    }

    /// The channel among `channels` to leave `home` for: the one with the most devices, then the most slots, when it has
    /// more devices than `home`, or as many with clearly more slots.
    pub fn better_than(&self, home: u8, channels: &[u8], now: Instant) -> Option<u8> {
        let (devices, slots) = self.on(home, now);
        // Of equal ones `max_by_key` takes the last: the order of preference, reversed.
        let best = channels.iter().rev().copied().max_by_key(|c| self.on(*c, now))?;
        let (more_devices, more_slots) = self.on(best, now);
        let better =
            more_devices > devices || more_devices == devices && more_slots >= SLOTS_WORTH_A_MOVE * slots.max(1);
        (best != home && more_devices > 0 && better).then_some(best)
    }
}

const IPV6_HEADER: usize = 40;
const TCP: u8 = 6;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// Connections kept at most; beyond them the one silent longest is forgotten, those over first.
const MAX_CONNECTIONS: usize = 256;
/// A connection silent for this long no longer counts. Longer than a receiving user is given to answer.
const CONNECTION_KEPT: Duration = Duration::from_secs(11 * 60);
/// A connection older than this is an exchange under way: a question to the user, or a transfer. Asking a device who it
/// is takes less, and is done again every few seconds.
const LASTING: Duration = Duration::from_secs(3);
/// After a connection closed, the next one of the same exchange may follow at once.
const AFTER_THE_LAST: Duration = Duration::from_millis(500);

/// Which way a packet goes on the AWDL interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    ToThem,
    ToUs,
}

/// The other side's address and port, and our port.
type Key = ([u8; 16], u16, u16);

#[derive(Debug, Clone, Copy)]
struct Connection {
    /// A packet went each way: neither an attempt nobody answers nor a probe we do not answer is a connection.
    seen: [bool; 2],
    /// We said that we send no more, which AirDrop's two sides do once the exchange is over. The other side's own end is
    /// not waited for: an Apple device asked who it is leaves its side open for minutes. Kept, so that its late packets
    /// do not pass for a new connection.
    over: bool,
    since: Instant,
    /// Its last packet.
    at: Instant,
}

impl Connection {
    fn is_open(&self) -> bool {
        self.seen == [true; 2] && !self.over
    }
}

/// The TCP connections open with AWDL devices, read from the packets of the AWDL interface: a change of channel would
/// break them, and a look elsewhere would hold up an exchange under way.
#[derive(Debug, Default)]
pub struct Connections {
    kept: HashMap<Key, Connection>,
    closed_at: Option<Instant>,
}

impl Connections {
    /// An IPv6 packet of the AWDL interface.
    pub fn saw(&mut self, packet: &[u8], way: Way, now: Instant) {
        // The TCP header right after the fixed one: AirDrop's connections carry no extension header.
        let (Some(&TCP), Some(header)) = (packet.get(6), packet.get(..IPV6_HEADER + 14)) else { return };
        let port = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
        let address = |at: usize| std::array::from_fn(|i| header[at + i]);
        let (source, destination, flags) = (port(IPV6_HEADER), port(IPV6_HEADER + 2), header[IPV6_HEADER + 13]);
        let key: Key = match way {
            Way::ToThem => (address(24), destination, source),
            Way::ToUs => (address(8), source, destination),
        };
        // A reset ends a connection, and a first packet begins another one on the same ports.
        if flags & RST != 0 || flags & (SYN | ACK) == SYN {
            if self.kept.remove(&key).is_some_and(|c| c.is_open()) {
                self.closed_at = Some(now);
            }
            if flags & RST != 0 {
                return;
            }
        }
        if self.kept.len() >= MAX_CONNECTIONS && !self.kept.contains_key(&key) {
            if let Some(oldest) = self.kept.iter().min_by_key(|(_, c)| (!c.over, c.at)).map(|(key, _)| *key) {
                self.kept.remove(&oldest);
            }
        }
        let new = Connection { seen: [false; 2], over: false, since: now, at: now };
        let connection = self.kept.entry(key).or_insert(new);
        connection.at = now;
        connection.seen[way as usize] = true;
        if way == Way::ToThem && flags & FIN != 0 {
            if connection.is_open() {
                self.closed_at = Some(now);
            }
            connection.over = true;
        }
    }

    fn open_now(&self, now: Instant) -> impl Iterator<Item = &Connection> {
        let open = move |c: &&Connection| c.is_open() && now.saturating_duration_since(c.at) < CONNECTION_KEPT;
        self.kept.values().filter(open)
    }

    /// Whether a connection is open, or closed a moment ago: not the time to change channel.
    pub fn any(&self, now: Instant) -> bool {
        self.open_now(now).next().is_some()
            || self.closed_at.is_some_and(|at| now.saturating_duration_since(at) < AFTER_THE_LAST)
    }

    /// Whether an exchange is under way: not the time to look at another channel either.
    pub fn lasting(&self, now: Instant) -> bool {
        self.open_now(now).any(|c| now.saturating_duration_since(c.since) >= LASTING)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use owly_awdl::channel::{Encoding, Sequence};

    /// A device's AWDL action frame (a PSF) that announces `slots`.
    pub(crate) fn announcing(device: u8, slots: [u8; 16]) -> Vec<u8> {
        let mut frame = vec![0xd0, 0, 0, 0];
        frame.extend([0xff; 6]);
        frame.extend([2, 0, 0, 0, 0, device]);
        frame.extend(owly_awdl::BSSID.0);
        frame.extend([0, 0]);
        // AWDL's fixed header: the vendor action, version 1.0, subtype PSF, two timestamps.
        frame.extend([0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10, 0, 0]);
        frame.extend([0; 8]);
        let mut sequence = Sequence::empty(Encoding::OpClass);
        for (slot, channel) in sequence.slots.iter_mut().zip(slots) {
            *slot = [channel, 0x80];
        }
        // Count less one, encoding, duplicates, step count, fill channel, the slots.
        let mut value = vec![15, 3, 0, 3, 0xff, 0xff];
        value.extend(sequence.slots.iter().flatten());
        value.extend([0; 3]);
        frame.push(owly_awdl::tlv::kind::CHANNEL_SEQUENCE);
        frame.extend((value.len() as u16).to_le_bytes());
        frame.extend(value);
        frame
    }

    const ON_149_AND_6: [u8; 16] = [149, 149, 149, 0, 0, 0, 0, 0, 6, 149, 149, 0, 0, 0, 0, 0];
    const ON_ALL: [u8; 16] = [44, 0, 149, 0, 0, 0, 0, 0, 6, 0, 149, 0, 0, 0, 0, 0];
    const ON_44: [u8; 16] = [44, 44, 44, 0, 0, 0, 0, 0, 0, 44, 44, 0, 0, 0, 0, 0];
    const ON_6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0];

    fn heard(devices: &[[u8; 16]], now: Instant) -> Devices {
        let mut all = Devices::default();
        for (n, slots) in devices.iter().enumerate() {
            all.hear(&announcing(n as u8, *slots), now);
        }
        all
    }

    #[test]
    fn one_frame_tells_every_channel_of_a_device() {
        let now = Instant::now();
        let devices = heard(&[ON_149_AND_6], now);
        assert_eq!((devices.on(149, now), devices.on(6, now), devices.on(44, now)), ((1, 5), (1, 1), (0, 0)));
        assert_eq!(devices.on(149, now + DEVICE_KEPT), (0, 0), "a device gone counts no more");
    }

    #[test]
    fn awdl_goes_where_the_devices_are() {
        let now = Instant::now();
        let from = |home: u8, devices: &[[u8; 16]]| heard(devices, now).better_than(home, &SOCIAL, now);
        assert_eq!(from(44, &[]), None);
        assert_eq!(from(44, &[ON_149_AND_6]), Some(149), "five slots there, one on 6");
        assert_eq!(from(44, &[ON_ALL, ON_149_AND_6]), Some(149), "both are there, one of them on 44");
        assert_eq!(from(149, &[ON_ALL, ON_149_AND_6]), None);
        assert_eq!(from(44, &[ON_6]), Some(6));
        assert_eq!(from(44, &[ON_44, ON_6]), None, "as many elsewhere is no reason to move");
        assert_eq!(from(6, &[ON_149_AND_6]), Some(149), "the same device, five times the slots");
        assert_eq!(from(44, &[ON_ALL]), Some(149), "the same device, twice the slots");
        assert_eq!(from(149, &[ON_ALL]), None);
        // Only the channels given are gone to.
        assert_eq!(heard(&[ON_149_AND_6], now).better_than(44, &[44], now), None);
    }

    #[test]
    fn of_equal_channels_5_ghz_comes_first() {
        let now = Instant::now();
        let mut both = [0; 16];
        both[0] = 6;
        both[1] = 149;
        assert_eq!(heard(&[both], now).better_than(44, &SOCIAL, now), Some(149));
        both[2] = 44;
        assert_eq!(heard(&[both], now).better_than(6, &SOCIAL, now), None);
    }

    #[test]
    fn devices_are_bounded_and_what_is_no_sequence_is_left_out() {
        let now = Instant::now();
        let mut devices = Devices::default();
        for n in 0..=255u8 {
            devices.hear(&announcing(n, ON_44), now + Duration::from_millis(u64::from(n)));
        }
        assert_eq!(devices.heard.len(), MAX_DEVICES);
        assert!(devices.heard.contains_key(&[2, 0, 0, 0, 0, 255]));
        let frame = announcing(1, ON_44);
        let mut devices = Devices::default();
        for cut in 0..frame.len() {
            devices.hear(&frame[..cut], now);
        }
        assert!(devices.heard.is_empty(), "a frame cut short says nothing");
    }

    /// A TCP packet between port 8770 of the other side and our port 50000.
    fn tcp(way: Way, flags: u8) -> Vec<u8> {
        let mut packet = vec![0x60, 0, 0, 0, 0, 20, TCP, 64];
        let (us, them) = ([1u8; 16], [2u8; 16]);
        let (from, to, source, destination) =
            if way == Way::ToThem { (us, them, 50000u16, 8770u16) } else { (them, us, 8770, 50000) };
        packet.extend(from);
        packet.extend(to);
        packet.extend(source.to_be_bytes());
        packet.extend(destination.to_be_bytes());
        packet.extend([0; 8]);
        packet.extend([5 << 4, flags]);
        packet.extend([0; 6]);
        packet
    }

    #[test]
    fn a_connection_keeps_the_channel_until_it_ends() {
        let now = Instant::now();
        let mut c = Connections::default();
        c.saw(&tcp(Way::ToThem, SYN), Way::ToThem, now);
        assert!(!c.any(now) && !c.lasting(now + LASTING), "nobody answered yet");
        c.saw(&tcp(Way::ToUs, SYN | ACK), Way::ToUs, now);
        assert!(c.any(now) && !c.lasting(now), "a short one stops no look");
        // A receiving user takes minutes to answer.
        let later = now + Duration::from_secs(600);
        assert!(c.any(later) && c.lasting(later));
        c.saw(&tcp(Way::ToUs, FIN | ACK), Way::ToUs, later);
        assert!(c.any(later + AFTER_THE_LAST) && c.lasting(later), "our answer is still to go");
        c.saw(&tcp(Way::ToThem, FIN | ACK), Way::ToThem, later);
        assert!(c.any(later) && !c.lasting(later), "the next one may follow");
        assert!(!c.any(later + AFTER_THE_LAST));
    }

    #[test]
    fn a_connection_the_other_side_leaves_half_open_is_over() {
        let now = Instant::now();
        let mut c = Connections::default();
        let open = |c: &mut Connections, now: Instant| {
            c.saw(&tcp(Way::ToThem, SYN), Way::ToThem, now);
            c.saw(&tcp(Way::ToUs, SYN | ACK), Way::ToUs, now);
            assert!(c.any(now));
        };
        open(&mut c, now);
        c.saw(&tcp(Way::ToThem, FIN | ACK), Way::ToThem, now);
        // Its packets still come, and ours acknowledge them: no connection for that.
        for (way, flags) in [(Way::ToUs, ACK), (Way::ToThem, ACK), (Way::ToThem, FIN | ACK), (Way::ToUs, FIN | ACK)] {
            c.saw(&tcp(way, flags), way, now + AFTER_THE_LAST);
        }
        let later = now + LASTING;
        assert!(!c.any(later) && !c.lasting(later));
        // The same ports again are another connection.
        open(&mut c, later);
        assert!(!c.lasting(later) && c.lasting(later + LASTING));
    }

    #[test]
    fn connections_over_make_room_before_a_silent_open_one() {
        let now = Instant::now();
        let mut c = Connections::default();
        let on_port = |way: Way, flags: u8, ours: u16| {
            let mut packet = tcp(way, flags);
            let at = if way == Way::ToThem { IPV6_HEADER } else { IPV6_HEADER + 2 };
            packet[at..at + 2].copy_from_slice(&ours.to_be_bytes());
            packet
        };
        for port in 0..=MAX_CONNECTIONS as u16 {
            let at = now + Duration::from_millis(u64::from(port));
            c.saw(&on_port(Way::ToThem, SYN, port), Way::ToThem, at);
            c.saw(&on_port(Way::ToUs, SYN | ACK, port), Way::ToUs, at);
            // The first is the one whose user is asked: silent, and open.
            if port > 0 {
                c.saw(&on_port(Way::ToThem, FIN | ACK, port), Way::ToThem, at);
            }
        }
        assert_eq!(c.kept.len(), MAX_CONNECTIONS);
        assert!(c.lasting(now + LASTING));
    }

    #[test]
    fn a_connection_reset_or_silent_too_long_is_over() {
        let now = Instant::now();
        let open = |c: &mut Connections| {
            c.saw(&tcp(Way::ToUs, SYN), Way::ToUs, now);
            c.saw(&tcp(Way::ToThem, SYN | ACK), Way::ToThem, now);
            assert!(c.any(now));
        };
        let mut c = Connections::default();
        open(&mut c);
        c.saw(&tcp(Way::ToUs, RST), Way::ToUs, now);
        assert!(!c.any(now + AFTER_THE_LAST));
        open(&mut c);
        assert!(!c.any(now + CONNECTION_KEPT) && !c.lasting(now + CONNECTION_KEPT));
        // The last acknowledgement of a connection both sides ended opens nothing.
        let mut c = Connections::default();
        c.saw(&tcp(Way::ToThem, ACK), Way::ToThem, now);
        assert!(!c.any(now));
    }

    #[test]
    fn what_is_not_tcp_opens_nothing() {
        let now = Instant::now();
        let mut c = Connections::default();
        for way in [Way::ToThem, Way::ToUs] {
            let mut udp = tcp(way, SYN);
            udp[6] = 17;
            c.saw(&udp, way, now);
            let whole = tcp(way, ACK);
            for cut in 0..IPV6_HEADER + 14 {
                c.saw(&whole[..cut], way, now);
            }
        }
        assert!(c.kept.is_empty() && !c.any(now));
    }
}
