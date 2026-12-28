// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The kind of network adapter of this computer that carries the local network: Wi-Fi or Ethernet.
//!
//! Only adapters that are up and are hardware count: the virtual ones (Hyper-V and WSL switches, Bluetooth
//! tethering, Wi-Fi Direct, VPNs) say nothing about the cable or the radio the data takes, so their addresses give
//! no link. On Windows the adapters are read with `GetAdaptersAddresses` each time they are asked for; elsewhere
//! there is never a link.

use std::net::{IpAddr, Ipv4Addr};

/// The kind of adapter a local-network connection runs over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// A Wi-Fi adapter (interface type IEEE 802.11, 71).
    Wifi,
    /// An Ethernet adapter (interface type 6), a cable.
    Ethernet,
}

impl Link {
    /// The name used on the IPC wire.
    pub fn name(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Ethernet => "ethernet",
        }
    }
}

/// An adapter that is up, of a kind that has a link, with its unicast addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Adapter {
    link: Link,
    addresses: Vec<IpAddr>,
}

/// The kind of adapter that has `local`, the local address of a connection. None for the loopback address, for an
/// address no adapter that is up has, and for an adapter of any other kind.
pub fn link_of(local: IpAddr) -> Option<Link> {
    if local.is_loopback() || local.is_unspecified() {
        return None;
    }
    link_among(&adapters(), local)
}

/// The kinds of adapter that have a usable private IPv4 address, Wi-Fi first: the networks the local announcement
/// reaches. Empty if there is none.
pub fn local_links() -> Vec<Link> {
    links_reached(&adapters())
}

fn link_among(adapters: &[Adapter], local: IpAddr) -> Option<Link> {
    let local = local.to_canonical();
    adapters.iter().find(|adapter| adapter.addresses.contains(&local)).map(|adapter| adapter.link)
}

fn links_reached(adapters: &[Adapter]) -> Vec<Link> {
    [Link::Wifi, Link::Ethernet]
        .into_iter()
        .filter(|link| {
            adapters.iter().any(|adapter| {
                adapter.link == *link
                    && adapter.addresses.iter().any(|address| matches!(address, IpAddr::V4(v4) if usable_private(*v4)))
            })
        })
        .collect()
}

/// A private address (RFC 1918). A link-local one (169.254/16) is what an adapter gives itself when no network
/// handed it an address: it does not count.
fn usable_private(address: Ipv4Addr) -> bool {
    address.is_private()
}

#[cfg(windows)]
fn adapters() -> Vec<Adapter> {
    use std::net::Ipv6Addr;

    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetIfEntry2, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
        IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
    };
    use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    };

    /// The first bit of the interface flags of `MIB_IF_ROW2`: the adapter is hardware.
    const HARDWARE_INTERFACE: u8 = 1;

    /// Whether the adapter with `luid` is hardware. An adapter that cannot be looked up is taken as not.
    fn is_hardware(luid: NET_LUID_LH) -> bool {
        let mut row = MIB_IF_ROW2 { InterfaceLuid: luid, ..Default::default() };
        // SAFETY: `row` is a valid, writable row whose LUID names the interface asked for.
        let found = unsafe { GetIfEntry2(&mut row) };
        found == NO_ERROR && row.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE != 0
    }

    /// The address a socket address holds; none for a family other than IPv4 and IPv6.
    ///
    /// SAFETY: `address.lpSockaddr` is null or points at `iSockaddrLength` readable bytes.
    unsafe fn ip_of(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
        let raw = address.lpSockaddr;
        let length = usize::try_from(address.iSockaddrLength).unwrap_or(0);
        if raw.is_null() {
            return None;
        }
        // SAFETY: the caller promises `length` readable bytes; each family is read only when it fits.
        unsafe {
            match (*raw).sa_family {
                AF_INET if length >= size_of::<SOCKADDR_IN>() => {
                    let v4 = std::ptr::read_unaligned(raw.cast::<SOCKADDR_IN>());
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr))))
                }
                AF_INET6 if length >= size_of::<SOCKADDR_IN6>() => {
                    let v6 = std::ptr::read_unaligned(raw.cast::<SOCKADDR_IN6>());
                    Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
                }
                _ => None,
            }
        }
    }

    let flags =
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME;
    // The list is written into a buffer of the caller's; when it does not fit, the call says how big it must be.
    // Words of eight bytes keep the structures aligned.
    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u64> = Vec::new();
    let mut listed = false;
    for _ in 0..4 {
        buffer = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
        // SAFETY: `buffer` holds at least `size` writable bytes, aligned for the structures written into it.
        let result = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                flags,
                None,
                Some(buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut size,
            )
        };
        if result == NO_ERROR.0 {
            listed = true;
            break;
        }
        if result != ERROR_BUFFER_OVERFLOW.0 {
            break;
        }
    }
    if !listed {
        return Vec::new();
    }

    let mut adapters = Vec::new();
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: after a successful call the buffer holds a list of adapters linked by `Next`, each with a list of
    // unicast addresses linked the same way, all within `buffer`, which outlives the walk.
    unsafe {
        while let Some(adapter) = next.as_ref() {
            next = adapter.Next;
            let link = match adapter.IfType {
                IF_TYPE_IEEE80211 => Link::Wifi,
                IF_TYPE_ETHERNET_CSMACD => Link::Ethernet,
                _ => continue,
            };
            if adapter.OperStatus != IfOperStatusUp || !is_hardware(adapter.Luid) {
                continue;
            }
            let mut addresses = Vec::new();
            let mut unicast = adapter.FirstUnicastAddress;
            while let Some(entry) = unicast.as_ref() {
                unicast = entry.Next;
                if let Some(address) = ip_of(&entry.Address) {
                    addresses.push(address);
                }
            }
            adapters.push(Adapter { link, addresses });
        }
    }
    adapters
}

#[cfg(not(windows))]
fn adapters() -> Vec<Adapter> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(link: Link, addresses: &[&str]) -> Adapter {
        Adapter { link, addresses: addresses.iter().map(|text| text.parse().unwrap()).collect() }
    }

    #[test]
    fn the_wire_names() {
        assert_eq!(Link::Wifi.name(), "wifi");
        assert_eq!(Link::Ethernet.name(), "ethernet");
    }

    #[test]
    fn a_local_address_is_on_the_adapter_that_has_it() {
        let adapters = [adapter(Link::Ethernet, &["192.168.1.20", "fe80::1"]), adapter(Link::Wifi, &["10.0.0.7"])];
        assert_eq!(link_among(&adapters, "10.0.0.7".parse().unwrap()), Some(Link::Wifi));
        assert_eq!(link_among(&adapters, "192.168.1.20".parse().unwrap()), Some(Link::Ethernet));
        assert_eq!(link_among(&adapters, "fe80::1".parse().unwrap()), Some(Link::Ethernet));
        // As an IPv6 socket that accepted an IPv4 connection gives it.
        assert_eq!(link_among(&adapters, "::ffff:10.0.0.7".parse().unwrap()), Some(Link::Wifi));
        assert_eq!(link_among(&adapters, "172.16.0.1".parse().unwrap()), None);
    }

    #[test]
    fn the_announcement_reaches_the_adapters_with_a_private_address_wifi_first() {
        let both = [adapter(Link::Ethernet, &["192.168.1.20"]), adapter(Link::Wifi, &["10.0.0.7"])];
        assert_eq!(links_reached(&both), vec![Link::Wifi, Link::Ethernet]);
        let twice = [adapter(Link::Wifi, &["10.0.0.7"]), adapter(Link::Wifi, &["172.20.1.1"])];
        assert_eq!(links_reached(&twice), vec![Link::Wifi]);
        // Link-local, public and IPv6 addresses only: nothing the announcement is meant for.
        let none = [adapter(Link::Ethernet, &["169.254.3.4", "fe80::1"]), adapter(Link::Wifi, &["8.8.8.8"])];
        assert_eq!(links_reached(&none), Vec::<Link>::new());
        assert_eq!(links_reached(&[]), Vec::<Link>::new());
    }

    #[test]
    fn loopback_has_no_link() {
        assert_eq!(link_of(IpAddr::V4(Ipv4Addr::LOCALHOST)), None);
        assert_eq!(link_of("::1".parse().unwrap()), None);
    }

    /// The adapters of the computer the tests run on, read for real: whatever they are, the answers agree.
    #[test]
    fn the_answers_of_this_computer_agree() {
        let adapters = adapters();
        for adapter in &adapters {
            for address in &adapter.addresses {
                assert_eq!(link_of(*address), Some(adapter.link), "{adapter:?}");
            }
        }
        assert_eq!(local_links(), links_reached(&adapters));
    }
}
