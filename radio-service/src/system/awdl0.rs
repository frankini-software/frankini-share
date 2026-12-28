// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! awdl0 in the broker: a Wintun adapter with a fixed GUID, set up with the IP
//! Helper API (MTU 1450, our EUI-64 link-local address, no duplicate address detection, no router discovery, no other
//! link-local address), and kept in the Public network category with the Network List Manager: on a Private network
//! every rule a user allowed for private networks (file sharing, network discovery, other programs) would be open to
//! whoever is in AWDL range. AirDrop's own two rules are on this interface alone (`firewall.rs`). No child processes:
//! no `netsh`, no PowerShell.
//!
//! `wintun.dll` is loaded only from the service's own folder (writable by SYSTEM and administrators only), by full
//! path, after its SHA-256 matched the hash the build was given (`FRANKINI_WINTUN_SHA256`). A build without that
//! hash refuses to load it.

use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry, FreeMibTable, GetIpInterfaceEntry,
    GetUnicastIpAddressTable, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    IpDadStatePreferred, IpPrefixOriginManual, IpSuffixOriginManual, RouterDiscoveryDisabled, AF_INET6, IN6_ADDR,
    IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_INET,
};

use crate::hardware::HwError;
use crate::protocol::ErrorCode;

/// awdl0's MTU, as Owly's Linux awdl0 has.
pub const MTU: u32 = 1450;
const NAME: &str = "awdl0";
const TUNNEL_TYPE: &str = "Frankini AWDL";
/// The hash of the one `wintun.dll` this build accepts, given to the build.
const WINTUN_SHA256: Option<&str> = option_env!("FRANKINI_WINTUN_SHA256");

/// The IPv6 link-local address of a MAC address by modified EUI-64.
pub fn link_local(mac: [u8; 6]) -> Ipv6Addr {
    Ipv6Addr::from([0xfe, 0x80, 0, 0, 0, 0, 0, 0, mac[0] ^ 0x02, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]])
}

fn failed(message: impl Into<String>) -> HwError {
    HwError::new(ErrorCode::InterfaceFailed, message)
}

/// Whether `bytes` are the file whose SHA-256 is `expected` (hexadecimal, either case).
pub fn hash_matches(bytes: &[u8], expected: &str) -> bool {
    let digest = Sha256::digest(bytes);
    let text: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    !expected.is_empty() && text.eq_ignore_ascii_case(expected.trim())
}

/// Loads `wintun.dll` from `folder` after checking it.
pub fn load_wintun(folder: &Path) -> Result<wintun::Wintun, HwError> {
    let expected =
        WINTUN_SHA256.filter(|h| !h.is_empty()).ok_or_else(|| failed("this build has no hash for wintun.dll"))?;
    let path = folder.join("wintun.dll");
    let bytes = std::fs::read(&path).map_err(|e| failed(format!("wintun.dll: {e}")))?;
    if !hash_matches(&bytes, expected) {
        return Err(failed("wintun.dll is not the file this build ships"));
    }
    // Its own folder for its dependencies is not searched: System32 only, as for the whole process.
    use libloading::os::windows::{Library, LOAD_LIBRARY_SEARCH_SYSTEM32};
    // SAFETY: loading a DLL runs its initialisation; this one is the verified Wintun build.
    let library = unsafe { Library::load_with_flags(&path, LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .map_err(|e| failed(format!("wintun.dll: {e}")))?;
    // SAFETY: the library exports Wintun's API, as checked by the hash.
    unsafe { wintun::load_from_library(library) }.map_err(|e| failed(format!("wintun.dll: {e}")))
}

/// The adapter and its packet session; removed when dropped.
pub struct Awdl0 {
    pub session: Arc<wintun::Session>,
    _adapter: Arc<wintun::Adapter>,
    pub index: u32,
    pub address: Ipv6Addr,
}

impl Awdl0 {
    /// Creates awdl0 with the fixed `guid` for our AWDL address `mac` and configures it.
    pub fn create(wintun: &wintun::Wintun, guid: u128, mac: [u8; 6]) -> Result<Awdl0, HwError> {
        let adapter = wintun::Adapter::create(wintun, NAME, TUNNEL_TYPE, Some(guid))
            .map_err(|e| failed(format!("creating awdl0: {e}")))?;
        let index = adapter.get_adapter_index().map_err(|e| failed(e.to_string()))?;
        let luid = NET_LUID_LH { Value: unsafe { adapter.get_luid().Value } };
        let address = link_local(mac);
        configure(luid, address)?;
        let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY).map_err(|e| failed(e.to_string()))?);
        let adapter_id = windows::core::GUID::from_u128(guid);
        std::thread::Builder::new()
            .name("awdl0-category".into())
            .spawn(move || set_public(adapter_id))
            .map_err(|e| failed(e.to_string()))?;
        Ok(Awdl0 { session, _adapter: adapter, index, address })
    }
}

impl Drop for Awdl0 {
    fn drop(&mut self) {
        let _ = self.session.shutdown();
    }
}

fn win32(what: &str, code: windows::Win32::Foundation::WIN32_ERROR) -> Result<(), HwError> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(failed(format!("{what}: {}", windows::core::Error::from(code.to_hresult()).message())))
    }
}

fn sockaddr(address: Ipv6Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv6: SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_addr: IN6_ADDR { u: IN6_ADDR_0 { Byte: address.octets() } },
            ..Default::default()
        },
    }
}

/// MTU, no DAD, no router discovery; our address; no other link-local address.
fn configure(luid: NET_LUID_LH, address: Ipv6Addr) -> Result<(), HwError> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: each call gets a row it may fill; the LUID names our adapter.
    unsafe {
        InitializeIpInterfaceEntry(&mut row);
        row.Family = AF_INET6;
        row.InterfaceLuid = luid;
        win32("reading awdl0", GetIpInterfaceEntry(&mut row))?;
        row.NlMtu = MTU;
        row.DadTransmits = 0;
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        // Must be zero when setting an IPv6 interface.
        row.SitePrefixLength = 0;
        win32("configuring awdl0", SetIpInterfaceEntry(&mut row))?;
    }
    let mut ours = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: as above.
    unsafe {
        InitializeUnicastIpAddressEntry(&mut ours);
        ours.Address = sockaddr(address);
        ours.InterfaceLuid = luid;
        ours.OnLinkPrefixLength = 64;
        ours.DadState = IpDadStatePreferred;
        ours.PrefixOrigin = IpPrefixOriginManual;
        ours.SuffixOrigin = IpSuffixOriginManual;
        let code = CreateUnicastIpAddressEntry(&ours);
        if code != ERROR_OBJECT_ALREADY_EXISTS {
            win32("awdl0's address", code)?;
        }
    }
    remove_other_link_locals(luid, address)
}

/// A peer cannot map a source address that is not EUI-64 back to a MAC: Windows' own random one goes.
fn remove_other_link_locals(luid: NET_LUID_LH, keep: Ipv6Addr) -> Result<(), HwError> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the table is allocated by the call and freed below; rows are read within NumEntries.
    unsafe {
        win32("listing awdl0's addresses", GetUnicastIpAddressTable(AF_INET6, &mut table))?;
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            if row.InterfaceLuid.Value != luid.Value {
                continue;
            }
            let bytes = row.Address.Ipv6.sin6_addr.u.Byte;
            let other = Ipv6Addr::from(bytes);
            if other != keep && other.segments()[0] & 0xffc0 == 0xfe80 {
                let _ = DeleteUnicastIpAddressEntry(row);
            }
        }
        FreeMibTable(table as *const _);
    }
    Ok(())
}

/// Windows identifies the new network a few seconds after the link comes up; the category can be set then. Public,
/// also when an earlier version had made it Private (Windows remembers a network's category). Tried for half a minute.
pub(super) fn set_public(adapter: windows::core::GUID) {
    use windows::Win32::Networking::NetworkListManager::{
        INetworkListManager, NetworkListManager, NLM_NETWORK_CATEGORY_PUBLIC,
    };
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_ALL, COINIT_MULTITHREADED};
    // SAFETY: COM for this thread only, multithreaded; every interface is released when dropped.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let Ok(manager) = CoCreateInstance::<_, INetworkListManager>(&NetworkListManager, None, CLSCTX_ALL) else {
            return;
        };
        for _ in 0..30 {
            std::thread::sleep(Duration::from_secs(1));
            let Ok(connections) = manager.GetNetworkConnections() else { continue };
            loop {
                let mut one = [None];
                let mut fetched = 0u32;
                if connections.Next(&mut one, Some(&mut fetched)).is_err() || fetched == 0 {
                    break;
                }
                let Some(connection) = one[0].take() else { break };
                if connection.GetAdapterId().ok() != Some(adapter) {
                    continue;
                }
                if let Ok(network) = connection.GetNetwork() {
                    if network.SetCategory(NLM_NETWORK_CATEGORY_PUBLIC).is_ok() {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_link_local_address_is_the_eui64_of_the_awdl_address() {
        assert_eq!(
            link_local([0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x78]),
            "fe80::81b:2cff:fe3d:4e78".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn the_wintun_hash_must_match_exactly() {
        // SHA-256 of "abc".
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(hash_matches(b"abc", abc));
        assert!(hash_matches(b"abc", &abc.to_uppercase()));
        assert!(!hash_matches(b"abd", abc));
        assert!(!hash_matches(b"abc", ""));
    }

    #[test]
    fn a_build_without_the_hash_refuses_wintun() {
        if WINTUN_SHA256.is_none() {
            assert!(load_wintun(Path::new(".")).is_err());
        }
    }
}
