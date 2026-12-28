// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The frames and the address choice of the bandwidth upgrade to Wi-Fi LAN, and the reading of an offer of the
//! phone's Wi-Fi hotspot.
//!
//! A connection that starts over Bluetooth is slow, so one side offers the other a TCP port on the local
//! network. If the other side can reach it, the rest of the conversation moves there. This computer offers a
//! port when it receives (the steps are in `sharing.rs`) and takes up the phone's offer when it sends (in
//! `sender.rs`); this module builds and reads the frames, picks the addresses to offer, and decides which
//! offered addresses may be connected to.
//!
//! Source: the upgrade protocol in `connections/implementation/bwu_manager.cc` and
//! `offline_frames.cc` of Google's Nearby, and the messages in `offline_wire_formats.proto`.

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

use super::proto::location::nearby::connections as nc;
use super::proto::location::nearby::connections::bandwidth_upgrade_negotiation_frame as bwu;

pub use bwu::EventType;

fn negotiation(event: EventType, edit: impl FnOnce(&mut nc::BandwidthUpgradeNegotiationFrame)) -> nc::OfflineFrame {
    let mut frame = nc::BandwidthUpgradeNegotiationFrame { event_type: Some(event as i32), ..Default::default() };
    edit(&mut frame);
    nc::OfflineFrame {
        version: Some(nc::offline_frame::Version::V1 as i32),
        v1: Some(nc::V1Frame {
            r#type: Some(nc::v1_frame::FrameType::BandwidthUpgradeNegotiation as i32),
            bandwidth_upgrade_negotiation: Some(frame),
            ..Default::default()
        }),
    }
}

/// The mediums this side can move the conversation to, said once the channel is open. A phone that sends says it
/// right after connecting, and the side that receives offers its path from that list (see `sharing.rs`); the sender
/// in `sender.rs` says it too.
pub fn retry(mediums: &[i32]) -> nc::OfflineFrame {
    nc::OfflineFrame {
        version: Some(nc::offline_frame::Version::V1 as i32),
        v1: Some(nc::V1Frame {
            r#type: Some(nc::v1_frame::FrameType::BandwidthUpgradeRetry as i32),
            bandwidth_upgrade_retry: Some(nc::BandwidthUpgradeRetryFrame {
                supported_medium: mediums.to_vec(),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

/// "Connect here instead": the addresses and the port of the TCP service we opened. The first address
/// and the port are also repeated in the old single-address fields, which older phones read.
pub fn path_available(addresses: &[Ipv4Addr], port: u16) -> nc::OfflineFrame {
    negotiation(EventType::UpgradePathAvailable, |frame| {
        let candidates: Vec<nc::ServiceAddress> = addresses
            .iter()
            .map(|address| nc::ServiceAddress {
                ip_address: Some(address.octets().to_vec()),
                port: Some(i32::from(port)),
            })
            .collect();
        let mut socket = bwu::upgrade_path_info::WifiLanSocket { address_candidates: candidates, ..Default::default() };
        // Google sets the old fields to the last address of its list.
        if let Some(last) = addresses.last() {
            socket.ip_address = Some(last.octets().to_vec());
            socket.wifi_port = Some(i32::from(port));
        }
        frame.upgrade_path_info = Some(bwu::UpgradePathInfo {
            medium: Some(bwu::upgrade_path_info::Medium::WifiLan as i32),
            wifi_lan_socket: Some(socket),
            supports_client_introduction_ack: Some(true),
            ..Default::default()
        });
    })
}

/// "Join my hotspot": the network this computer hosts (see `softap.rs`), and its address and port there. The
/// address and port are also given in the old gateway and port fields, which older phones read.
pub fn hotspot_available(ssid: &str, password: &str, address: Ipv4Addr, port: u16) -> nc::OfflineFrame {
    negotiation(EventType::UpgradePathAvailable, |frame| {
        frame.upgrade_path_info = Some(bwu::UpgradePathInfo {
            medium: Some(bwu::upgrade_path_info::Medium::WifiHotspot as i32),
            wifi_hotspot_credentials: Some(bwu::upgrade_path_info::WifiHotspotCredentials {
                ssid: Some(ssid.to_string()),
                password: Some(password.to_string()),
                port: Some(i32::from(port)),
                gateway: Some(address.to_string()),
                address_candidates: vec![nc::ServiceAddress {
                    ip_address: Some(address.octets().to_vec()),
                    port: Some(i32::from(port)),
                }],
                ..Default::default()
            }),
            supports_client_introduction_ack: Some(true),
            ..Default::default()
        });
    })
}

/// The last frame we write on the old channel; everything after it goes over the new one.
pub fn last_write() -> nc::OfflineFrame {
    negotiation(EventType::LastWriteToPriorChannel, |_| {})
}

/// "I will not read the old channel any more."
pub fn safe_to_close() -> nc::OfflineFrame {
    negotiation(EventType::SafeToClosePriorChannel, |_| {})
}

/// Our answer to the client's introduction on the new connection.
pub fn introduction_ack() -> nc::OfflineFrame {
    negotiation(EventType::ClientIntroductionAck, |frame| {
        frame.client_introduction_ack = Some(bwu::ClientIntroductionAck::default());
    })
}

/// "I cannot use the path you offered": the answer of a client that does not move, so that the offering side stops
/// waiting for it. It names the medium that was offered.
pub fn failure(medium: i32) -> nc::OfflineFrame {
    negotiation(EventType::UpgradeFailure, |frame| {
        frame.upgrade_path_info = Some(bwu::UpgradePathInfo { medium: Some(medium), ..Default::default() });
    })
}

/// What the client says about itself when it connects to the new service: the endpoint id of the conversation
/// that moves, and whether it could do without encryption there (this computer never says it could).
pub fn client_introduction(endpoint_id: &str, supports_disabling_encryption: bool) -> nc::OfflineFrame {
    negotiation(EventType::ClientIntroduction, |frame| {
        frame.client_introduction = Some(bwu::ClientIntroduction {
            endpoint_id: Some(endpoint_id.to_string()),
            supports_disabling_encryption: Some(supports_disabling_encryption),
            last_endpoint_id: None,
        });
    })
}

/// The upgrade-negotiation part of an offline frame, with its event.
pub fn negotiation_of(frame: &nc::OfflineFrame) -> Option<(EventType, &nc::BandwidthUpgradeNegotiationFrame)> {
    let negotiation = frame.v1.as_ref()?.bandwidth_upgrade_negotiation.as_ref()?;
    let event = EventType::try_from(negotiation.event_type?).ok()?;
    Some((event, negotiation))
}

/// What a client's introduction says: its endpoint id, and whether it could do without encryption on the new channel.
/// That is a capability, not a request: encryption is dropped only if both sides offer to, and this computer never
/// does (see [`path_available`]).
pub fn read_introduction(frame: &nc::OfflineFrame) -> Option<(String, bool)> {
    let (event, negotiation) = negotiation_of(frame)?;
    if event != EventType::ClientIntroduction {
        return None;
    }
    let introduction = negotiation.client_introduction.as_ref()?;
    Some((introduction.endpoint_id.clone()?, introduction.supports_disabling_encryption.unwrap_or(false)))
}

/// Where an offer of the Wi-Fi LAN medium says to connect, in the order to try: the address candidates, or the
/// old single address when there are none. Only IPv4 addresses with a port that can be connected to.
pub fn wifi_lan_targets(info: &bwu::UpgradePathInfo) -> Vec<SocketAddrV4> {
    let Some(socket) = &info.wifi_lan_socket else { return Vec::new() };
    let target = |address: &Option<Vec<u8>>, port: Option<i32>| -> Option<SocketAddrV4> {
        let octets: [u8; 4] = address.as_deref()?.try_into().ok()?;
        let port = u16::try_from(port?).ok().filter(|port| *port != 0)?;
        Some(SocketAddrV4::new(Ipv4Addr::from(octets), port))
    };
    if socket.address_candidates.is_empty() {
        return target(&socket.ip_address, socket.wifi_port).into_iter().collect();
    }
    socket.address_candidates.iter().filter_map(|candidate| target(&candidate.ip_address, candidate.port)).collect()
}

/// The network an offer of the Wi-Fi hotspot medium names: the phone's own Wi-Fi Direct group in its legacy mode
/// ("DIRECT-…"), which a computer joins as it would any WPA2 network, and where to connect once there.
#[derive(Clone, PartialEq, Eq)]
pub struct Hotspot {
    pub ssid: String,
    pub password: String,
    /// The IPv4 addresses with their port, in the order to try: the candidates, or the old gateway and port.
    pub targets: Vec<SocketAddrV4>,
    /// The hotspot's frequency in MHz, when the phone named one (it sends -1 otherwise).
    pub frequency: Option<i32>,
}

/// The password stays out of the log.
impl std::fmt::Debug for Hotspot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hotspot")
            .field("ssid", &self.ssid)
            .field("targets", &self.targets)
            .field("frequency", &self.frequency)
            .finish_non_exhaustive()
    }
}

/// The addresses of a hotspot offer that are looked at: a phone gives one or two.
const MAX_HOTSPOT_TARGETS: usize = 16;

/// What an offer of the Wi-Fi hotspot medium says, if it names a network and somewhere to connect.
pub fn hotspot_of(info: &bwu::UpgradePathInfo) -> Option<Hotspot> {
    let credentials = info.wifi_hotspot_credentials.as_ref()?;
    // A Wi-Fi network name is 1 to 32 bytes, a WPA2 passphrase 8 to 63 characters (or none, for an open network).
    let ssid = credentials.ssid.clone().filter(|ssid| (1..=32).contains(&ssid.len()))?;
    let password = credentials.password.clone().unwrap_or_default();
    if !password.is_empty() && !(8..=63).contains(&password.chars().count()) {
        return None;
    }
    let port_of = |port: Option<i32>| u16::try_from(port?).ok().filter(|port| *port != 0);
    let mut targets: Vec<SocketAddrV4> = credentials
        .address_candidates
        .iter()
        .filter_map(|candidate| {
            let octets: [u8; 4] = candidate.ip_address.as_deref()?.try_into().ok()?;
            Some(SocketAddrV4::new(Ipv4Addr::from(octets), port_of(candidate.port)?))
        })
        .take(MAX_HOTSPOT_TARGETS)
        .collect();
    if targets.is_empty() {
        let gateway: Option<Ipv4Addr> = credentials.gateway.as_deref().and_then(|gateway| gateway.parse().ok());
        if let (Some(gateway), Some(port)) =
            (gateway.filter(|gateway| !gateway.is_unspecified()), port_of(credentials.port))
        {
            targets.push(SocketAddrV4::new(gateway, port));
        }
    }
    if targets.is_empty() {
        return None;
    }
    let frequency = credentials.frequency.filter(|mhz| *mhz > 0);
    Some(Hotspot { ssid, password, targets, frequency })
}

/// Every address an offer of the Wi-Fi LAN medium gives, as written in the log: IPv4 and IPv6 with their port,
/// anything else by its length. For finding out why an offer was not taken.
pub fn offered_addresses(info: &bwu::UpgradePathInfo) -> String {
    let Some(socket) = &info.wifi_lan_socket else { return "no address".to_string() };
    let describe = |address: &Option<Vec<u8>>, port: Option<i32>| -> String {
        let port = port.map_or_else(|| "?".to_string(), |port| port.to_string());
        match address.as_deref() {
            Some(bytes) if bytes.len() == 4 => format!("{}.{}.{}.{}:{port}", bytes[0], bytes[1], bytes[2], bytes[3]),
            Some(bytes) if bytes.len() == 16 => {
                let octets: [u8; 16] = bytes.try_into().unwrap_or([0; 16]);
                format!("[{}]:{port}", std::net::Ipv6Addr::from(octets))
            }
            Some(bytes) => format!("({} bytes):{port}", bytes.len()),
            None => format!("(none):{port}"),
        }
    };
    // A handful is enough to see why an offer was not taken; the rest are counted.
    const SHOWN: usize = 8;
    let candidates = &socket.address_candidates;
    let mut all: Vec<String> = candidates.iter().take(SHOWN).map(|c| describe(&c.ip_address, c.port)).collect();
    if candidates.len() > SHOWN {
        all.push(format!("and {} more", candidates.len() - SHOWN));
    }
    if all.is_empty() {
        all.push(describe(&socket.ip_address, socket.wifi_port));
    }
    all.join(", ")
}

/// An IPv4 network: an address and the length of its prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    base: Ipv4Addr,
    prefix: u8,
}

/// The networks set aside for private use (RFC 1918) and the link-local one, with their prefixes.
const PRIVATE_BLOCKS: [(Ipv4Addr, u8); 4] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
];

fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix.min(32))).unwrap_or(0)
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

impl Network {
    pub fn new(address: Ipv4Addr, prefix: u8) -> Self {
        let prefix = prefix.min(32);
        Self { base: Ipv4Addr::from(u32::from(address) & mask(prefix)), prefix }
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask(self.prefix) == u32::from(self.base)
    }

    /// The part of an interface's network (its address and prefix) that is private or link-local; none for an
    /// interface on a public network. A short prefix is narrowed to the private block, so that whatever the
    /// network contains is private too.
    pub fn private_part(address: Ipv4Addr, prefix: u8) -> Option<Self> {
        let (_, block) = PRIVATE_BLOCKS.iter().find(|(base, block)| Self::new(*base, *block).contains(address))?;
        Some(Self::new(address, prefix.max(*block)))
    }
}

/// The networks a phone may move a transfer into: the private and link-local networks that this computer's
/// interfaces are on. An offer to connect anywhere else (a public address, another subnet) is not taken up, so
/// that a peer cannot make this computer connect to an address of its choosing.
pub fn local_networks() -> Vec<Network> {
    let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
    let mut networks: Vec<Network> = Vec::new();
    for interface in interfaces {
        if let if_addrs::IfAddr::V4(v4) = &interface.addr {
            if let Some(network) = Network::private_part(v4.ip, v4.prefixlen) {
                if !networks.contains(&network) {
                    networks.push(network);
                }
            }
        }
    }
    networks
}

/// Whether an address is worth offering: a real unicast address of this computer on some network.
fn usable(address: Ipv4Addr) -> bool {
    !(address.is_loopback()
        || address.is_unspecified()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast())
}

/// The IPv4 addresses to offer, from the addresses of all interfaces: private ones only (RFC 1918), no duplicates,
/// in the order given. The sender tries them in order until one connects, so offering every local network is fine; a
/// public address is never offered, nor listened on.
pub fn candidates_from(addresses: impl IntoIterator<Item = IpAddr>) -> Vec<Ipv4Addr> {
    let mut chosen: Vec<Ipv4Addr> = Vec::new();
    for address in addresses {
        // Only IPv4: that is what every phone understands here.
        if let IpAddr::V4(v4) = address {
            if usable(v4) && v4.is_private() && !chosen.contains(&v4) {
                chosen.push(v4);
            }
        }
    }
    chosen
}

/// The private addresses of this computer's network interfaces.
pub fn local_candidates() -> Vec<Ipv4Addr> {
    let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
    candidates_from(interfaces.into_iter().map(|interface| interface.ip()))
}

/// The addresses offered to a phone to move a conversation to: the private addresses of this computer's Wi-Fi and
/// Ethernet adapters. Where the kind of adapter can be told, a VPN's or a virtual switch's address is not offered: the
/// phone is not on those networks.
pub fn offer_candidates() -> Vec<Ipv4Addr> {
    local_candidates()
        .into_iter()
        .filter(|address| !cfg!(windows) || crate::netlink::link_of(IpAddr::V4(*address)).is_some())
        .collect()
}

#[cfg(test)]
pub(super) mod fuzz;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_names_every_offered_address() {
        let frame = path_available(&[Ipv4Addr::new(192, 168, 1, 5), Ipv4Addr::new(10, 0, 0, 7)], 4242);
        let (_, negotiation) = negotiation_of(&frame).unwrap();
        let mut info = negotiation.upgrade_path_info.clone().unwrap();
        assert_eq!(offered_addresses(&info), "192.168.1.5:4242, 10.0.0.7:4242");
        let socket = info.wifi_lan_socket.as_mut().unwrap();
        socket.address_candidates[0].ip_address = Some(std::net::Ipv6Addr::LOCALHOST.octets().to_vec());
        socket.address_candidates[1].ip_address = Some(vec![1, 2]);
        assert_eq!(offered_addresses(&info), "[::1]:4242, (2 bytes):4242");
    }

    #[test]
    fn the_offer_lists_every_address_and_repeats_the_last_in_the_old_fields() {
        let frame = path_available(&[Ipv4Addr::new(192, 168, 1, 5), Ipv4Addr::new(10, 0, 0, 7)], 4242);
        let (event, negotiation) = negotiation_of(&frame).unwrap();
        assert_eq!(event, EventType::UpgradePathAvailable);

        let info = negotiation.upgrade_path_info.as_ref().unwrap();
        assert_eq!(info.medium, Some(bwu::upgrade_path_info::Medium::WifiLan as i32));
        assert_eq!(info.supports_client_introduction_ack, Some(true));
        let socket = info.wifi_lan_socket.as_ref().unwrap();
        assert_eq!(socket.address_candidates.len(), 2);
        assert_eq!(socket.address_candidates[0].ip_address, Some(vec![192, 168, 1, 5]));
        assert_eq!(socket.address_candidates[1].port, Some(4242));
        assert_eq!(socket.ip_address, Some(vec![10, 0, 0, 7]));
        assert_eq!(socket.wifi_port, Some(4242));
    }

    #[test]
    fn the_closing_frames_carry_their_events() {
        for (frame, expected) in [
            (last_write(), EventType::LastWriteToPriorChannel),
            (safe_to_close(), EventType::SafeToClosePriorChannel),
            (introduction_ack(), EventType::ClientIntroductionAck),
        ] {
            assert_eq!(negotiation_of(&frame).unwrap().0, expected);
        }
    }

    #[test]
    fn an_introduction_is_read_back() {
        assert_eq!(read_introduction(&client_introduction("AbCd", false)), Some(("AbCd".to_string(), false)));
        assert_eq!(read_introduction(&client_introduction("AbCd", true)), Some(("AbCd".to_string(), true)));
        // Another frame of the same kind is not an introduction.
        assert_eq!(read_introduction(&last_write()), None);
    }

    #[test]
    fn loopback_link_local_and_ipv6_addresses_are_not_offered() {
        let all = [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 3, 4)),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            IpAddr::V4(Ipv4Addr::new(10, 2, 7, 74)),
            // A public address, and the carrier-grade NAT block some VPNs use, are not private networks.
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)),
        ];
        assert_eq!(candidates_from(all), vec![Ipv4Addr::new(192, 168, 1, 5), Ipv4Addr::new(10, 2, 7, 74)]);
    }

    fn candidate(octets: [u8; 4], port: i32) -> nc::ServiceAddress {
        nc::ServiceAddress { ip_address: Some(octets.to_vec()), port: Some(port) }
    }

    #[test]
    fn the_targets_of_an_offer_are_its_ipv4_candidates_or_else_the_old_fields() {
        let ipv6 = nc::ServiceAddress {
            ip_address: Some([0xfe, 0x80].into_iter().chain([0; 13]).chain([1]).collect()),
            port: Some(4000),
        };
        let mut info = bwu::UpgradePathInfo {
            wifi_lan_socket: Some(bwu::upgrade_path_info::WifiLanSocket {
                address_candidates: vec![
                    candidate([192, 168, 1, 9], 4000),
                    ipv6,
                    candidate([10, 0, 0, 2], 0),
                    candidate([10, 0, 0, 3], 70_000),
                    candidate([10, 0, 0, 4], 4001),
                ],
                ip_address: Some(vec![1, 2, 3, 4]),
                wifi_port: Some(5),
            }),
            ..Default::default()
        };
        assert_eq!(
            wifi_lan_targets(&info),
            vec![
                SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 9), 4000),
                SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 4), 4001)
            ]
        );
        info.wifi_lan_socket.as_mut().unwrap().address_candidates.clear();
        assert_eq!(wifi_lan_targets(&info), vec![SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 5)]);
        assert!(wifi_lan_targets(&bwu::UpgradePathInfo::default()).is_empty());
    }

    #[test]
    fn only_the_private_part_of_an_interface_network_may_be_moved_into() {
        let home = Network::private_part(Ipv4Addr::new(192, 168, 1, 20), 24).unwrap();
        assert!(home.contains(Ipv4Addr::new(192, 168, 1, 7)));
        assert!(!home.contains(Ipv4Addr::new(192, 168, 2, 7)), "another subnet");
        // A short prefix is narrowed to the private block: a public address is never on the network.
        let wide = Network::private_part(Ipv4Addr::new(10, 1, 2, 3), 4).unwrap();
        assert!(wide.contains(Ipv4Addr::new(10, 200, 0, 1)));
        assert!(!wide.contains(Ipv4Addr::new(8, 8, 8, 8)));
        let link_local = Network::private_part(Ipv4Addr::new(169, 254, 9, 9), 16).unwrap();
        assert!(link_local.contains(Ipv4Addr::new(169, 254, 1, 1)));
        // Public and loopback interfaces give nothing.
        assert_eq!(Network::private_part(Ipv4Addr::new(84, 1, 2, 3), 24), None);
        assert_eq!(Network::private_part(Ipv4Addr::LOCALHOST, 8), None);
        assert!(local_networks().iter().all(|network| !network.contains(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(Network::new(Ipv4Addr::new(127, 9, 9, 9), 8).contains(Ipv4Addr::LOCALHOST));
    }

    fn hotspot_offer(candidates: Vec<nc::ServiceAddress>, gateway: &str, port: i32) -> bwu::UpgradePathInfo {
        bwu::UpgradePathInfo {
            medium: Some(bwu::upgrade_path_info::Medium::WifiHotspot as i32),
            wifi_hotspot_credentials: Some(bwu::upgrade_path_info::WifiHotspotCredentials {
                ssid: Some("DIRECT-12-ABCDEF".to_string()),
                password: Some("secret12".to_string()),
                port: Some(port),
                gateway: Some(gateway.to_string()),
                address_candidates: candidates,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn our_hotspot_offer_is_read_back_as_a_phone_would() {
        let frame = hotspot_available("DIRECT-AB12CD34", "pass1234pass1234", Ipv4Addr::new(192, 168, 137, 1), 4321);
        let (event, negotiation) = negotiation_of(&frame).unwrap();
        assert_eq!(event, EventType::UpgradePathAvailable);
        let info = negotiation.upgrade_path_info.as_ref().unwrap();
        assert_eq!(info.medium, Some(bwu::upgrade_path_info::Medium::WifiHotspot as i32));
        let hotspot = hotspot_of(info).unwrap();
        assert_eq!(hotspot.ssid, "DIRECT-AB12CD34");
        assert_eq!(hotspot.password, "pass1234pass1234");
        assert_eq!(hotspot.targets, vec![SocketAddrV4::new(Ipv4Addr::new(192, 168, 137, 1), 4321)]);
        assert_eq!(info.wifi_hotspot_credentials.as_ref().unwrap().gateway.as_deref(), Some("192.168.137.1"));
    }

    #[test]
    fn a_hotspot_offer_names_its_network_and_where_to_connect() {
        let ipv6 = nc::ServiceAddress {
            ip_address: Some([0xfe, 0x80].into_iter().chain([0; 13]).chain([1]).collect()),
            port: Some(4000),
        };
        let hotspot =
            hotspot_of(&hotspot_offer(vec![ipv6, candidate([192, 168, 49, 1], 4000)], "192.168.49.1", 4000)).unwrap();
        assert_eq!(hotspot.ssid, "DIRECT-12-ABCDEF");
        assert_eq!(hotspot.password, "secret12");
        assert_eq!(hotspot.targets, vec![SocketAddrV4::new(Ipv4Addr::new(192, 168, 49, 1), 4000)]);
        assert!(!format!("{hotspot:?}").contains("secret12"), "the password stays out of the log");
        // Without candidates, the old gateway and port.
        let hotspot = hotspot_of(&hotspot_offer(Vec::new(), "192.168.49.1", 4100)).unwrap();
        assert_eq!(hotspot.targets, vec![SocketAddrV4::new(Ipv4Addr::new(192, 168, 49, 1), 4100)]);
        // More addresses than a phone has: the first ones.
        let many = vec![candidate([192, 168, 49, 1], 4000); 10_000];
        assert_eq!(hotspot_of(&hotspot_offer(many, "192.168.49.1", 4100)).unwrap().targets.len(), MAX_HOTSPOT_TARGETS);
        // Nowhere to connect, or no network: no hotspot.
        assert_eq!(hotspot_of(&hotspot_offer(Vec::new(), "0.0.0.0", 4100)), None);
        assert_eq!(hotspot_of(&hotspot_offer(Vec::new(), "192.168.49.1", 0)), None);
        assert_eq!(hotspot_of(&bwu::UpgradePathInfo::default()), None);
        // A name or a passphrase no Wi-Fi network can have.
        let with = |ssid: &str, password: &str| {
            let mut offer = hotspot_offer(Vec::new(), "192.168.49.1", 4100);
            let credentials = offer.wifi_hotspot_credentials.as_mut().unwrap();
            credentials.ssid = Some(ssid.to_string());
            credentials.password = Some(password.to_string());
            hotspot_of(&offer)
        };
        assert!(with(&"x".repeat(32), "secret12").is_some());
        assert_eq!(with(&"x".repeat(33), "secret12"), None);
        assert_eq!(with("DIRECT-ab", "short"), None);
        assert_eq!(with("DIRECT-ab", &"p".repeat(64)), None);
        assert!(with("DIRECT-ab", "").is_some(), "an open network");
    }

    #[test]
    fn a_failure_names_the_medium_that_was_offered() {
        let frame = failure(bwu::upgrade_path_info::Medium::WifiDirect as i32);
        let (event, negotiation) = negotiation_of(&frame).unwrap();
        assert_eq!(event, EventType::UpgradeFailure);
        assert_eq!(
            negotiation.upgrade_path_info.as_ref().unwrap().medium,
            Some(bwu::upgrade_path_info::Medium::WifiDirect as i32)
        );
    }

    #[test]
    fn no_address_means_no_offer_and_no_panic() {
        assert!(candidates_from(Vec::new()).is_empty());
        let frame = path_available(&[], 1);
        let socket =
            negotiation_of(&frame).unwrap().1.upgrade_path_info.as_ref().unwrap().wifi_lan_socket.clone().unwrap();
        assert!(socket.address_candidates.is_empty());
        assert_eq!(socket.ip_address, None);
    }
}
