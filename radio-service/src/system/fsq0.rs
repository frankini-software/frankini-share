// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! fsq0 in the broker: the Wintun adapter through which Windows reaches the network
//! the stick's Wi-Fi joined for a transfer. Its own fixed GUID (`machine.json`), created when the lease is there and
//! removed when the join ends. Set up with the IP Helper API so that it carries the transfer and nothing else:
//!
//! - the leased address with its prefix, nothing more: **no gateway, no default route** (`DisableDefaultRoutes`, and
//!   no route is ever added), **no DNS servers**, dynamic DNS registration off, LLMNR off, NetBIOS over TCP/IP off;
//! - a high metric, so that no route of the PC's own networks ever prefers it; MTU 1500;
//! - the Public network category, as awdl0 (`awdl0::set_public`).
//!
//! The core binds its socket to fsq0's address and names the interface (`IP_UNICAST_IF`), so a subnet that overlaps one
//! of the PC's own networks cannot take the flow. No child processes: no `netsh`, no PowerShell.

use std::net::Ipv4Addr;
use std::sync::Arc;

use windows::core::{GUID, HSTRING, PWSTR};
use windows::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, GetIpInterfaceEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    SetInterfaceDnsSettings, SetIpInterfaceEntry, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTINGS_ENABLE_LLMNR, DNS_SETTING_REGISTRATION_ENABLED, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    IpDadStatePreferred, IpPrefixOriginManual, IpSuffixOriginManual, RouterDiscoveryDisabled, AF_INET, IN_ADDR,
    IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
};
use windows::Win32::System::Registry::{RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_DWORD};

use crate::hardware::HwError;
use crate::protocol::ErrorCode;

/// The stick's Wi-Fi carries Ethernet's MTU.
pub const MTU: u32 = 1500;
/// Above any metric Windows gives a real adapter (they are below 100), so fsq0's own subnet route never wins over
/// the PC's networks for an address both have; the core names fsq0 for its connection anyway.
pub const METRIC: u32 = 5000;
const NAME: &str = "fsq0";
const TUNNEL_TYPE: &str = "Frankini Quick Share";

fn failed(message: impl Into<String>) -> HwError {
    HwError::new(ErrorCode::InterfaceFailed, message)
}

fn win32(what: &str, code: windows::Win32::Foundation::WIN32_ERROR) -> Result<(), HwError> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(failed(format!("{what}: {}", windows::core::Error::from(code.to_hresult()).message())))
    }
}

/// fsq0 while the join is up; removed when dropped.
pub struct Fsq0 {
    pub session: Arc<wintun::Session>,
    _adapter: Arc<wintun::Adapter>,
    pub index: u32,
    pub address: Ipv4Addr,
}

impl Fsq0 {
    /// Creates fsq0 with the fixed `guid` and gives it `address`/`prefix`, nothing more.
    pub fn create(wintun: &wintun::Wintun, guid: u128, address: Ipv4Addr, prefix: u8) -> Result<Fsq0, HwError> {
        let adapter = wintun::Adapter::create(wintun, NAME, TUNNEL_TYPE, Some(guid))
            .map_err(|e| failed(format!("creating fsq0: {e}")))?;
        let index = adapter.get_adapter_index().map_err(|e| failed(e.to_string()))?;
        let luid = NET_LUID_LH { Value: unsafe { adapter.get_luid().Value } };
        let id = GUID::from_u128(guid);
        configure(luid, address, prefix)?;
        no_names(id)?;
        let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY).map_err(|e| failed(e.to_string()))?);
        std::thread::Builder::new()
            .name("fsq0-category".into())
            .spawn(move || super::awdl0::set_public(id))
            .map_err(|e| failed(e.to_string()))?;
        Ok(Fsq0 { session, _adapter: adapter, index, address })
    }
}

impl Drop for Fsq0 {
    fn drop(&mut self) {
        let _ = self.session.shutdown();
    }
}

fn sockaddr(address: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(address.octets()) } },
            ..Default::default()
        },
    }
}

/// MTU, a high metric, no default route, no router discovery; our address.
fn configure(luid: NET_LUID_LH, address: Ipv4Addr, prefix: u8) -> Result<(), HwError> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: each call gets a row it may fill; the LUID names our adapter.
    unsafe {
        InitializeIpInterfaceEntry(&mut row);
        row.Family = AF_INET;
        row.InterfaceLuid = luid;
        win32("reading fsq0", GetIpInterfaceEntry(&mut row))?;
        row.NlMtu = MTU;
        row.UseAutomaticMetric = false;
        row.Metric = METRIC;
        row.DisableDefaultRoutes = true;
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        // GetIpInterfaceEntry gives a site prefix length (64) that SetIpInterfaceEntry refuses with "invalid parameter"
        // on an IPv4 interface too: it must be zero when setting, as for awdl0.
        row.SitePrefixLength = 0;
        win32("configuring fsq0", SetIpInterfaceEntry(&mut row))?;
    }
    let mut ours = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: as above.
    unsafe {
        InitializeUnicastIpAddressEntry(&mut ours);
        ours.Address = sockaddr(address);
        ours.InterfaceLuid = luid;
        ours.OnLinkPrefixLength = prefix;
        ours.DadState = IpDadStatePreferred;
        ours.PrefixOrigin = IpPrefixOriginManual;
        ours.SuffixOrigin = IpSuffixOriginManual;
        let code = CreateUnicastIpAddressEntry(&ours);
        if code != ERROR_OBJECT_ALREADY_EXISTS {
            win32("fsq0's address", code)?;
        }
    }
    Ok(())
}

/// No name of this computer goes out on fsq0: dynamic DNS registration and LLMNR off (no DNS server is set at all),
/// NetBIOS over TCP/IP off.
fn no_names(id: GUID) -> Result<(), HwError> {
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_REGISTRATION_ENABLED | DNS_SETTINGS_ENABLE_LLMNR),
        Domain: PWSTR::null(),
        NameServer: PWSTR::null(),
        SearchList: PWSTR::null(),
        RegistrationEnabled: 0,
        RegisterAdapterName: 0,
        EnableLLMNR: 0,
        QueryAdapterName: 0,
        ProfileNameServer: PWSTR::null(),
    };
    // SAFETY: a complete settings structure of version 1, read during the call.
    win32("fsq0's DNS settings", unsafe { SetInterfaceDnsSettings(id, &settings) })?;
    // NetbiosOptions 2: disabled, for this interface alone.
    let key = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{{{id:?}}}"));
    let disabled: u32 = 2;
    // SAFETY: a DWORD of 4 bytes; the key is created if missing.
    let code = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &HSTRING::from("NetbiosOptions"),
            REG_DWORD.0,
            Some(&disabled as *const u32 as *const _),
            4,
        )
    };
    win32("fsq0's NetBIOS setting", code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_written_in_network_order() {
        let socket = sockaddr(Ipv4Addr::new(192, 168, 49, 23));
        // SAFETY: the union was written as IPv4 just above.
        let bytes = unsafe { socket.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes();
        assert_eq!(bytes, [192, 168, 49, 23]);
    }
}
