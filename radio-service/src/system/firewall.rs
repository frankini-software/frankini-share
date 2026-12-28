// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The two inbound rules AirDrop needs on awdl0, made by the broker each time it
//! creates awdl0, through the Windows Firewall's own interface (`INetFwPolicy2`): no `netsh`, no child process.
//!
//! awdl0 stays in the Public network category, where Windows files a network it does not know, so that none of the
//! rules a user allowed on private networks (file sharing, network discovery, other programs) is reachable by whoever
//! is in AWDL range. Our two rules are allowed on every profile but only on the interface named `awdl0`
//! (`INetFwRule::Interfaces` takes interfaces by their friendly name), only for the registration's listener (the
//! core, in this build's own), only from
//! link-local addresses: TCP 8770 (AirDrop) to our link-local address, and UDP 5353 (mDNS) to it and to the mDNS group
//! `ff02::fb`, where an iPhone's queries go.
//!
//! The same for the hotspot the core hosts for a phone (Quick Share, `hotspot.open`): one inbound rule for the core's
//! TCP, made when the core says the hotspot is up and removed when it is down or the core goes, bound to that
//! hotspot's own interface and to that address, from its subnet alone. No rule stays for every public wireless network.
//! The interface is the one that has the address the core names, and it must be the hosted network's own: the Wi-Fi
//! Direct virtual adapter Windows makes for a group this computer owns (the device of its interface is enumerated by
//! the Wi-Fi Direct miniport, [`WIFI_DIRECT_ENUMERATOR`], and it is no hardware interface). The computer's own Wi-Fi,
//! on whatever network it is, never qualifies.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use crate::registration::Names;

/// awdl0's friendly name (the Wintun adapter's name, `awdl0.rs`).
pub const INTERFACE: &str = "awdl0";

/// One inbound allow rule, on one interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub program: PathBuf,
    /// 6 TCP, 17 UDP.
    pub protocol: i32,
    /// Any port when empty.
    pub local_port: &'static str,
    pub local_addresses: String,
    pub remote_addresses: &'static str,
    /// The interface's friendly name.
    pub interface: String,
    pub description: &'static str,
}

const AIRDROP: &str = "AirDrop on awdl0 (Fraŋkini Share radio service)";
const HOTSPOT: &str = "Quick Share on the hotspot this computer hosts (Fraŋkini Share radio service)";

/// The rules of the service `names`, for the program that receives (`core`, the registration's listener).
pub fn airdrop_rules(names: &Names, core: &Path) -> [Rule; 2] {
    [
        Rule {
            name: names.firewall_airdrop_tcp(),
            program: core.to_path_buf(),
            protocol: 6,
            local_port: "8770",
            local_addresses: "fe80::/10".into(),
            remote_addresses: "fe80::/10",
            interface: INTERFACE.into(),
            description: AIRDROP,
        },
        Rule {
            name: names.firewall_airdrop_mdns(),
            program: core.to_path_buf(),
            protocol: 17,
            local_port: "5353",
            local_addresses: "fe80::/10,ff02::fb".into(),
            remote_addresses: "fe80::/10",
            interface: INTERFACE.into(),
            description: AIRDROP,
        },
    ]
}

/// The rule of the hotspot whose interface is `interface` and where the core has `address`: the core's TCP, to that
/// address, from that subnet.
pub fn hotspot_rule(names: &Names, core: &Path, interface: &str, address: Ipv4Addr) -> Rule {
    Rule {
        name: names.firewall_hotspot(),
        program: core.to_path_buf(),
        protocol: 6,
        local_port: "",
        local_addresses: address.to_string(),
        remote_addresses: "LocalSubnet",
        interface: interface.into(),
        description: HOTSPOT,
    }
}

/// The start of the device instance id of a Wi-Fi Direct virtual adapter: the enumerator of Microsoft's Wi-Fi Direct
/// miniport and its hardware id (`{5D624F94-8850-40C3-A3FA-A4FD2080BAF3}\VWIFIMP_WFD\...`). The mobile hotspot and
/// the Wi-Fi Direct group the core owns both run on it.
pub const WIFI_DIRECT_ENUMERATOR: &str = "{5D624F94-8850-40C3-A3FA-A4FD2080BAF3}\\VWIFIMP_WFD\\";

/// Whether the device of an interface (its PnP instance id) is a Wi-Fi Direct virtual adapter.
pub fn is_wifi_direct_device(instance: &str) -> bool {
    instance.len() > WIFI_DIRECT_ENUMERATOR.len()
        && instance.is_char_boundary(WIFI_DIRECT_ENUMERATOR.len())
        && instance[..WIFI_DIRECT_ENUMERATOR.len()].eq_ignore_ascii_case(WIFI_DIRECT_ENUMERATOR)
}

/// An address of the hosted network the core may name: private (the hotspot's own subnet), never anything else.
pub fn plausible_hotspot_address(address: Ipv4Addr) -> bool {
    address.is_private() && !address.is_unspecified()
}

/// Makes the rules again: each one of the same name is removed first (an older, wider one from an earlier install
/// included), then added on its interface alone, all profiles.
#[cfg(windows)]
pub fn ensure(rules: &[Rule]) -> Result<(), String> {
    use std::mem::ManuallyDrop;

    use windows::core::BSTR;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_ALLOW, NET_FW_PROFILE2_ALL,
        NET_FW_RULE_DIR_IN,
    };
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
    use windows::Win32::System::Ole::{SafeArrayCreateVector, SafeArrayPutElement};
    use windows::Win32::System::Variant::{VariantClear, VARIANT, VT_ARRAY, VT_BSTR, VT_VARIANT};

    let fail = |what: &str, e: windows::core::Error| format!("firewall: {what}: {}", e.message());
    // SAFETY: COM on this thread, multithreaded; the interfaces are released when dropped; the SAFEARRAY is handed to
    // the VARIANT, which frees it.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let policy: INetFwPolicy2 =
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).map_err(|e| fail("the policy", e))?;
        let all = policy.Rules().map_err(|e| fail("the rules", e))?;
        for rule in rules {
            let name = BSTR::from(rule.name.as_str());
            // Remove removes one rule of that name at a time.
            for _ in 0..16 {
                if all.Item(&name).is_err() {
                    break;
                }
                all.Remove(&name).map_err(|e| fail("removing an old rule", e))?;
            }
            if rule.interface.is_empty() {
                return Err("firewall: a rule without its interface".into());
            }
            let made: INetFwRule =
                CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER).map_err(|e| fail("a rule", e))?;
            made.SetName(&name).map_err(|e| fail("its name", e))?;
            made.SetDescription(&BSTR::from(rule.description)).map_err(|e| fail("its description", e))?;
            made.SetApplicationName(&BSTR::from(rule.program.to_string_lossy().as_ref()))
                .map_err(|e| fail("its program", e))?;
            made.SetProtocol(rule.protocol).map_err(|e| fail("its protocol", e))?;
            if !rule.local_port.is_empty() {
                made.SetLocalPorts(&BSTR::from(rule.local_port)).map_err(|e| fail("its port", e))?;
            }
            made.SetLocalAddresses(&BSTR::from(rule.local_addresses.as_str()))
                .map_err(|e| fail("its local addresses", e))?;
            made.SetRemoteAddresses(&BSTR::from(rule.remote_addresses)).map_err(|e| fail("its remote addresses", e))?;
            made.SetDirection(NET_FW_RULE_DIR_IN).map_err(|e| fail("its direction", e))?;
            made.SetAction(NET_FW_ACTION_ALLOW).map_err(|e| fail("its action", e))?;
            made.SetProfiles(NET_FW_PROFILE2_ALL.0).map_err(|e| fail("its profiles", e))?;
            // The interface list: a VARIANT holding a SAFEARRAY of VARIANTs, each a friendly name.
            let names = SafeArrayCreateVector(VT_VARIANT, 0, 1);
            if names.is_null() {
                return Err("firewall: no memory for the interface list".into());
            }
            let mut awdl0 = VARIANT::default();
            (*awdl0.Anonymous.Anonymous).vt = VT_BSTR;
            (*awdl0.Anonymous.Anonymous).Anonymous.bstrVal = ManuallyDrop::new(BSTR::from(rule.interface.as_str()));
            // The array keeps a copy of the element; ours is cleared.
            let put = SafeArrayPutElement(names, &0i32, std::ptr::from_ref(&awdl0).cast());
            let _ = VariantClear(&mut awdl0);
            let mut list = VARIANT::default();
            (*list.Anonymous.Anonymous).vt = VT_ARRAY | VT_VARIANT;
            (*list.Anonymous.Anonymous).Anonymous.parray = names;
            let set = put.and_then(|()| made.SetInterfaces(&list));
            // Frees the array with its element.
            let _ = VariantClear(&mut list);
            set.map_err(|e| fail("its interface", e))?;
            made.SetEnabled(true.into()).map_err(|e| fail("enabling it", e))?;
            all.Add(&made).map_err(|e| fail("adding it", e))?;
        }
    }
    Ok(())
}

/// Removes every rule named `name` (none there is fine).
#[cfg(windows)]
pub fn remove(name: &str) -> Result<(), String> {
    use windows::core::BSTR;
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
    let fail = |what: &str, e: windows::core::Error| format!("firewall: {what}: {}", e.message());
    // SAFETY: COM on this thread, multithreaded; the interfaces are released when dropped.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let policy: INetFwPolicy2 =
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).map_err(|e| fail("the policy", e))?;
        let all = policy.Rules().map_err(|e| fail("the rules", e))?;
        let name = BSTR::from(name);
        for _ in 0..16 {
            if all.Item(&name).is_err() {
                break;
            }
            all.Remove(&name).map_err(|e| fail("removing the rule", e))?;
        }
    }
    Ok(())
}

/// Whether an inbound rule is one Windows made for `core` at its own prompt ("allow this app through the firewall"),
/// whatever the answer was: of that program, and with the edge traversal left to the user, which Windows' prompt alone
/// sets. Paths are compared as Windows does: its prompt writes them in lower case.
fn is_prompted(program: &str, edge_traversal: i32, core: &Path) -> bool {
    /// NET_FW_EDGE_TRAVERSAL_TYPE_DEFER_TO_USER.
    const DEFER_TO_USER: i32 = 3;
    edge_traversal == DEFER_TO_USER && crate::registration::same_path(Path::new(program), core)
}

/// Removes the inbound rules Windows made for `core` at its own prompt: one that blocks wins over any rule that allows,
/// and one that allows stays after the program is gone. Nothing else's rule is touched, an administrator's own for the
/// core included.
#[cfg(windows)]
pub fn forget_prompted(core: &Path) -> Result<(), String> {
    use windows::core::{Interface, BSTR};
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule2, NetFwPolicy2, NET_FW_RULE_DIR_IN,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, IDispatch, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
    };
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::VARIANT;
    let fail = |what: &str, e: windows::core::Error| format!("firewall: {what}: {}", e.message());
    // Windows removes a rule by its name, and the prompt's are named after the program, as another build's are: each is
    // given a name of its own first, which holds the program's whole path.
    let name = format!("{} (removed)", core.display());
    // SAFETY: COM on this thread, multithreaded; the interfaces are released when dropped, each VARIANT with what it
    // holds.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let policy: INetFwPolicy2 =
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).map_err(|e| fail("the policy", e))?;
        let all = policy.Rules().map_err(|e| fail("the rules", e))?;
        let list: IEnumVARIANT =
            all._NewEnum().and_then(|list| list.cast()).map_err(|e| fail("listing the rules", e))?;
        let mut prompted = Vec::new();
        loop {
            let mut one = [VARIANT::default()];
            let mut fetched = 0;
            if list.Next(&mut one, &mut fetched).is_err() || fetched == 0 {
                break;
            }
            let Ok(rule) = IDispatch::try_from(&one[0]).and_then(|rule| rule.cast::<INetFwRule2>()) else { continue };
            let program = rule.ApplicationName().unwrap_or_default().to_string();
            let edge = rule.EdgeTraversalOptions().unwrap_or_default();
            if rule.Direction().is_ok_and(|d| d == NET_FW_RULE_DIR_IN) && is_prompted(&program, edge, core) {
                prompted.push(rule);
            }
        }
        for rule in &prompted {
            rule.SetName(&BSTR::from(name.as_str())).map_err(|e| fail("naming a rule to remove", e))?;
        }
    }
    remove(&name)
}

/// The friendly name of the hosted network's interface on which this computer has `address`. None when no interface
/// has it, or when the one that has it is not a Wi-Fi Direct virtual adapter (the computer's own Wi-Fi included).
#[cfg(windows)]
pub fn hosted_interface(address: Ipv4Addr) -> Result<Option<String>, String> {
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfEntry2, GetUnicastIpAddressTable, MIB_IF_ROW2, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows::Win32::Networking::WinSock::AF_INET;
    /// IF_TYPE_IEEE80211.
    const WIFI: u32 = 71;
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the table is allocated by the call and freed below; rows are read within NumEntries; the interface row
    // is filled by GetIfEntry2 from its LUID.
    unsafe {
        let listed = GetUnicastIpAddressTable(AF_INET, &mut table);
        if listed != NO_ERROR {
            return Err(format!("listing the addresses: error {}", listed.0));
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let luid = rows
            .iter()
            .find(|row| Ipv4Addr::from(u32::from_be(row.Address.Ipv4.sin_addr.S_un.S_addr)) == address)
            .map(|row| row.InterfaceLuid);
        FreeMibTable(table as *const _);
        let Some(luid) = luid else { return Ok(None) };
        let mut interface = MIB_IF_ROW2 { InterfaceLuid: luid, ..Default::default() };
        let read = GetIfEntry2(&mut interface);
        if read != NO_ERROR {
            return Err(format!("reading the interface: error {}", read.0));
        }
        // Bit 0 of the flags: a hardware interface (a real adapter, not a virtual one).
        let hardware = interface.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
        if interface.Type != WIFI || hardware {
            return Ok(None);
        }
        if !device_of(&interface.InterfaceGuid).is_some_and(|instance| is_wifi_direct_device(&instance)) {
            return Ok(None);
        }
        let end = interface.Alias.iter().position(|&c| c == 0).unwrap_or(interface.Alias.len());
        Ok(Some(String::from_utf16_lossy(&interface.Alias[..end])))
    }
}

/// The PnP instance id of the device of the network interface `guid`, as Windows records it for the interface's
/// connection (`...\Control\Network\{4D36E972-...}\{guid}\Connection`, `PnPInstanceId`).
#[cfg(windows)]
fn device_of(guid: &windows::core::GUID) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    let key: Vec<u16> = format!(
        "SYSTEM\\CurrentControlSet\\Control\\Network\\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\\{{{guid:?}}}\\Connection"
    )
    .encode_utf16()
    .chain(Some(0))
    .collect();
    let value: Vec<u16> = "PnPInstanceId".encode_utf16().chain(Some(0)).collect();
    let mut buffer = vec![0u16; 512];
    let mut size = (buffer.len() * 2) as u32;
    // SAFETY: NUL-terminated names; the buffer holds `size` bytes and the call writes at most that many.
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(value.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if read != NO_ERROR {
        return None;
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    Some(String::from_utf16_lossy(&buffer[..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_airdrop_rules_admit_link_local_traffic_and_mdns_queries_for_the_core_alone() {
        let core = Path::new(r"C:\Program Files\Fraŋkini Share\frankini-share-core.exe");
        let names = Names::of_this_build();
        let [tcp, mdns] = airdrop_rules(&names, core);
        assert_eq!(
            (tcp.name.as_str(), mdns.name.as_str()),
            (crate::flavor::FW_AIRDROP_TCP, crate::flavor::FW_AIRDROP_MDNS)
        );
        assert_eq!((tcp.protocol, tcp.local_port, tcp.local_addresses.as_str()), (6, "8770", "fe80::/10"));
        assert_eq!((mdns.protocol, mdns.local_port, mdns.local_addresses.as_str()), (17, "5353", "fe80::/10,ff02::fb"));
        for rule in [&tcp, &mdns] {
            assert_eq!(rule.program, core);
            assert_eq!(rule.remote_addresses, "fe80::/10");
            assert_eq!(rule.interface, INTERFACE);
        }
    }

    #[test]
    fn the_hotspot_rule_admits_the_core_s_tcp_on_that_interface_and_address_alone() {
        let core = Path::new(r"C:\Program Files\Fraŋkini Share\frankini-share-core.exe");
        let address = Ipv4Addr::new(192, 168, 137, 1);
        let rule = hotspot_rule(&Names::of_this_build(), core, "Local Area Connection* 12", address);
        assert_eq!((rule.name.as_str(), rule.protocol), (crate::flavor::FW_QS_HOTSPOT, 6));
        assert_eq!(rule.program, core);
        assert_eq!(rule.local_addresses, "192.168.137.1");
        assert_eq!(rule.remote_addresses, "LocalSubnet");
        assert_eq!(rule.interface, "Local Area Connection* 12");
        assert!(plausible_hotspot_address(address));
        for refused in [Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(169, 254, 1, 1)] {
            assert!(!plausible_hotspot_address(refused), "{refused}");
        }
    }

    #[test]
    fn only_the_rules_windows_prompt_made_for_the_core_are_forgotten() {
        let core = Path::new(r"C:\Program Files\Frankini\Share\frankini-share-core.exe");
        // The prompt writes the path in lower case after the drive.
        assert!(is_prompted(r"C:\program files\frankini\share\frankini-share-core.exe", 3, core));
        // The installer's own and an administrator's, the other build's, another program's, a rule of no program.
        assert!(!is_prompted(r"C:\Program Files\Frankini\Share\frankini-share-core.exe", 0, core));
        assert!(!is_prompted(r"C:\program files\frankini\share beta\frankini-share-core.exe", 3, core));
        assert!(!is_prompted(r"C:\program files\frankini\share\frankini-share.exe", 3, core));
        assert!(!is_prompted("", 3, core));
    }

    #[cfg(windows)]
    #[test]
    fn a_program_windows_never_asked_about_has_no_rule_to_forget() {
        forget_prompted(Path::new(r"C:\Program Files\Frankini\No such folder\frankini-share-core.exe")).unwrap();
    }

    #[test]
    fn only_a_wifi_direct_virtual_adapter_is_a_hosted_network() {
        assert!(is_wifi_direct_device(r"{5D624F94-8850-40C3-A3FA-A4FD2080BAF3}\VWIFIMP_WFD\5&2E8F1A3&0&11"));
        assert!(is_wifi_direct_device(r"{5d624f94-8850-40c3-a3fa-a4fd2080baf3}\vwifimp_wfd\5&1"));
        for other in [
            r"PCI\VEN_8086&DEV_2725&SUBSYS_00248086&REV_1A\4&1",
            r"USB\VID_0BDA&PID_8812\00E04C000001",
            r"{5D624F94-8850-40C3-A3FA-A4FD2080BAF3}\VWIFIMP_WFD\",
            r"{5D624F94-8850-40C3-A3FA-A4FD2080BAF3}\VWIFIMP_WFDX\1",
            "",
        ] {
            assert!(!is_wifi_direct_device(other), "{other}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn an_address_no_wifi_interface_has_names_no_hotspot() {
        // The loopback interface has 127.0.0.1 and is not Wi-Fi; TEST-NET-1 is on no interface.
        assert_eq!(hosted_interface(Ipv4Addr::LOCALHOST).unwrap(), None);
        assert_eq!(hosted_interface(Ipv4Addr::new(192, 0, 2, 1)).unwrap(), None);
    }
}
