// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Joining the Wi-Fi hotspot a phone offers when a transfer should move off Bluetooth and there is no shared
//! network: the phone's Wi-Fi Direct group in its legacy mode ("DIRECT-…"), a WPA2 network like any other.
//!
//! The steps are those of Google's Windows app: a temporary profile for the network, a scan for it, the connection,
//! and a wait for an address there (about 4 s in all for Google's). The Wi-Fi adapter leaves the network it was on;
//! when the [`Joined`] is dropped the profile is removed, and Windows connects the adapter to the user's networks as it
//! always does. A computer whose Wi-Fi was not connected (one on a cable) only gains the hotspot.
//!
//! Nothing here reads which network the adapter is on or which networks are around: since Windows 11 24H2 that needs
//! the user's permission to use the location (it tells where the computer is), and Windows asks for it. The scan
//! asked for returns nothing, it only makes the adapter look for the phone's network at once. Whether the hotspot is
//! joined is told by the Wi-Fi service's notification that the adapter connected with the temporary profile, which
//! names the phone's network alone; then that adapter's own address on the hotspot's network is waited for, and the
//! connection to the phone goes out from it.
//!
//! Elsewhere than on Windows nothing is joined.

use std::net::Ipv4Addr;
use std::time::Duration;

use super::upgrade::Network;

/// The phone's hotspot as this computer holds it during a send: joined by its own adapter (which left its network), or
/// by the stick's Wi-Fi through the radio service (the computer stays on its network). Dropping it leaves the hotspot.
#[derive(Debug)]
pub enum Held {
    Adapter(Joined),
    /// Held for its drop, which leaves the hotspot.
    Stick {
        _join: super::stick_wifi::StickJoin,
    },
}

/// The name of the temporary profile. Profiles are per user, so the name only has to stay clear of the user's own.
pub const PROFILE: &str = "_FS_peer_hotspot_";

/// How long the adapter may take to be connected to the hotspot.
pub const CONNECT_TIME: Duration = Duration::from_secs(20);

/// How long the hotspot may take to give this computer an address once connected.
pub const ADDRESS_TIME: Duration = Duration::from_secs(15);

/// `<`, `>`, `&` and quotes made safe for the text of an XML element.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The WLAN profile of the phone's network: WPA2-Personal with AES, joined by hand only, the name given in
/// hexadecimal so that any byte of it survives. The network may not be broadcast yet when the profile is made.
pub fn profile_xml(ssid: &str, password: &str) -> String {
    let hex: String = ssid.bytes().map(|byte| format!("{byte:02X}")).collect();
    format!(
        concat!(
            "<?xml version=\"1.0\"?>",
            "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">",
            "<name>{profile}</name>",
            "<SSIDConfig><SSID><hex>{hex}</hex></SSID><nonBroadcast>true</nonBroadcast></SSIDConfig>",
            "<connectionType>ESS</connectionType>",
            "<connectionMode>manual</connectionMode>",
            "<MSM><security>",
            "<authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>",
            "<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{password}</keyMaterial></sharedKey>",
            "</security></MSM>",
            "</WLANProfile>"
        ),
        profile = PROFILE,
        hex = hex,
        password = escape(password),
    )
}

/// Among an adapter's addresses (with the prefixes of their networks), the one on a private network that holds
/// `gateway`, the phone's address on its hotspot: that network is the hotspot's. None while the adapter has none.
fn address_on(addresses: &[(Ipv4Addr, u8)], gateway: Ipv4Addr) -> Option<(Ipv4Addr, u8)> {
    addresses.iter().copied().find(|(address, prefix)| {
        Network::private_part(*address, *prefix).is_some_and(|network| network.contains(gateway)) && *address != gateway
    })
}

pub use platform::{clean_up, join, Joined};

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::net::Ipv4Addr;
    use std::sync::mpsc;
    use std::thread::sleep;
    use std::time::{Duration, Instant};

    use windows::core::{w, GUID, HSTRING, PCWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceGuidToLuid, FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows::Win32::NetworkManagement::WiFi::{
        dot11_BSS_type_infrastructure, wlan_connection_mode_profile, wlan_notification_acm_connection_attempt_fail,
        wlan_notification_acm_connection_complete, WlanCloseHandle, WlanConnect, WlanDeleteProfile, WlanEnumInterfaces,
        WlanFreeMemory, WlanOpenHandle, WlanRegisterNotification, WlanScan, WlanSetProfile, DOT11_SSID,
        L2_NOTIFICATION_DATA, WLAN_CONNECTION_NOTIFICATION_DATA, WLAN_CONNECTION_PARAMETERS, WLAN_INTERFACE_INFO_LIST,
        WLAN_NOTIFICATION_SOURCE_ACM,
    };
    use windows::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET};
    use windows::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};

    use super::{profile_xml, ADDRESS_TIME, CONNECT_TIME, PROFILE};

    /// A profile made for the current user only, which needs no administrator.
    const WLAN_PROFILE_USER: u32 = 0x2;

    /// How often the address is looked at while waiting for it.
    const POLL: Duration = Duration::from_millis(250);

    /// How long the adapter is given to see the phone's network after the scan, before the connection is asked for.
    const SCAN_WAIT: Duration = Duration::from_millis(700);

    /// How long a connection that was asked for runs before it is asked for again. A request cancels the one under
    /// way, which takes nearly 3 s by itself: asking more often would never let one finish.
    const ASK_AGAIN: Duration = Duration::from_secs(6);

    /// Whether Windows' Wi-Fi library is there: the program loads it at its first call only (build.rs), which must
    /// not be made without it. Every call goes through a [`Client`]. Once loaded it stays.
    fn has_wifi_library() -> bool {
        // SAFETY: a NUL-terminated name, looked for in Windows' own folder alone.
        unsafe { LoadLibraryExW(w!("wlanapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }.is_ok()
    }

    /// A WLAN client handle, closed when dropped, and the channel its notifications go to while it listens. The channel
    /// is freed only after the handle is closed, which ends the notifications.
    struct Client(HANDLE, Option<Box<mpsc::Sender<Notice>>>);

    impl Client {
        fn open() -> Result<Self, String> {
            if !has_wifi_library() {
                return Err("this Windows has no Wi-Fi library".into());
            }
            let mut version = 0u32;
            let mut handle = HANDLE::default();
            let status = unsafe { WlanOpenHandle(2, None, &mut version, &mut handle) };
            if status != 0 {
                return Err(format!("the Wi-Fi service did not answer (error {status})"));
            }
            Ok(Self(handle, None))
        }

        /// The Wi-Fi adapters, by their GUID.
        fn adapters(&self) -> Result<Vec<GUID>, String> {
            let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
            let status = unsafe { WlanEnumInterfaces(self.0, None, &mut list) };
            if status != 0 || list.is_null() {
                return Err(format!("the Wi-Fi adapters could not be listed (error {status})"));
            }
            let guids = unsafe {
                let count = (*list).dwNumberOfItems as usize;
                let first = (*list).InterfaceInfo.as_ptr();
                let guids = (0..count).map(|i| (*first.add(i)).InterfaceGuid).collect();
                WlanFreeMemory(list as *const _);
                guids
            };
            Ok(guids)
        }

        fn connect(&self, adapter: &GUID, profile: &str) -> u32 {
            let profile = HSTRING::from(profile);
            let parameters = WLAN_CONNECTION_PARAMETERS {
                wlanConnectionMode: wlan_connection_mode_profile,
                strProfile: PCWSTR(profile.as_ptr()),
                dot11BssType: dot11_BSS_type_infrastructure,
                ..Default::default()
            };
            unsafe { WlanConnect(self.0, adapter, &parameters, None) }
        }

        /// Listens to the Wi-Fi service's connection notifications from now on, until the handle is closed.
        fn listen(&mut self) -> Result<mpsc::Receiver<Notice>, String> {
            let (sender, receiver) = mpsc::channel();
            let context: *const mpsc::Sender<Notice> = &**self.1.insert(Box::new(sender));
            // SAFETY: the context lives in this client until after its handle is closed (see `drop`).
            let status = unsafe {
                WlanRegisterNotification(
                    self.0,
                    WLAN_NOTIFICATION_SOURCE_ACM,
                    true,
                    Some(on_notification),
                    Some(context.cast::<c_void>()),
                    None,
                    None,
                )
            };
            if status != 0 {
                return Err(format!("the Wi-Fi service's notifications could not be had (error {status})"));
            }
            Ok(receiver)
        }

        fn delete_profile(&self, adapter: &GUID) {
            unsafe {
                let _ = WlanDeleteProfile(self.0, adapter, &HSTRING::from(PROFILE), None);
            }
        }
    }

    impl Drop for Client {
        /// Closes the handle, which ends its notifications; the channel they went to is freed after, with the fields.
        fn drop(&mut self) {
            unsafe {
                let _ = WlanCloseHandle(self.0, None);
            }
        }
    }

    /// The phone's hotspot, joined. Dropping it removes the temporary profile: the adapter leaves the hotspot and
    /// Windows connects it to the user's networks.
    #[derive(Debug)]
    pub struct Joined {
        adapter: GUID,
        /// This computer's address on the hotspot, on the adapter that joined it, and the prefix of its network: the
        /// connection to the phone goes out from this address, to addresses on this network only.
        pub address: Ipv4Addr,
        pub prefix: u8,
        /// How long the join took, and how many times the connection was asked for: for the log.
        pub took: Duration,
        pub asked: u32,
    }

    impl Drop for Joined {
        fn drop(&mut self) {
            let Ok(client) = Client::open() else { return };
            client.delete_profile(&self.adapter);
        }
    }

    /// Removes the temporary profile from every Wi-Fi adapter, if a send left it behind. An adapter that was
    /// connected with it disconnects, and Windows connects it to the user's networks as usual.
    pub fn clean_up() {
        let Ok(client) = Client::open() else { return };
        for adapter in client.adapters().unwrap_or_default() {
            client.delete_profile(&adapter);
        }
    }

    /// What the Wi-Fi service said about a connection on one adapter: the profile it was for, and whether it was made
    /// (its reason code, 0 when it was).
    struct Notice {
        adapter: GUID,
        profile: String,
        complete: bool,
        reason: u32,
    }

    /// Passes on the end of each connection attempt: made or failed, on which adapter, for which profile. Nothing else
    /// of the notification is read.
    unsafe extern "system" fn on_notification(data: *mut L2_NOTIFICATION_DATA, context: *mut c_void) {
        // SAFETY: the Wi-Fi service hands a valid notification, and the context registered with it.
        let (Some(data), Some(sender)) =
            (unsafe { data.as_ref() }, unsafe { context.cast::<mpsc::Sender<Notice>>().as_ref() })
        else {
            return;
        };
        if data.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM {
            return;
        }
        let code = data.NotificationCode as i32;
        let complete = code == wlan_notification_acm_connection_complete.0;
        if !complete && code != wlan_notification_acm_connection_attempt_fail.0 {
            return;
        }
        let needed = std::mem::offset_of!(WLAN_CONNECTION_NOTIFICATION_DATA, strProfileXml);
        if data.pData.is_null() || (data.dwDataSize as usize) < needed {
            return;
        }
        // SAFETY: a connection notification carries this structure, at least as long as checked above.
        let connection = unsafe { std::ptr::read_unaligned(data.pData.cast::<WLAN_CONNECTION_NOTIFICATION_DATA>()) };
        let name = &connection.strProfileName;
        let length = name.iter().position(|unit| *unit == 0).unwrap_or(name.len());
        let _ = sender.send(Notice {
            adapter: data.InterfaceGuid,
            profile: String::from_utf16_lossy(&name[..length]),
            complete,
            reason: connection.wlanReasonCode,
        });
    }

    /// The IPv4 addresses of the adapter `guid`, ready for use, with the prefixes of their networks.
    fn addresses_of(guid: &GUID) -> Vec<(Ipv4Addr, u8)> {
        let mut luid = NET_LUID_LH::default();
        // SAFETY: both point at valid values of their types.
        if unsafe { ConvertInterfaceGuidToLuid(guid, &mut luid) }.is_err() {
            return Vec::new();
        }
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        // SAFETY: on success the table is allocated by the call and freed below.
        if unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) }.is_err() || table.is_null() {
            return Vec::new();
        }
        let mut found = Vec::new();
        // SAFETY: the table holds `NumEntries` rows, read before it is freed; IPv4 rows hold an IPv4 address.
        unsafe {
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            for row in rows {
                if row.InterfaceLuid.Value == luid.Value && row.DadState == IpDadStatePreferred {
                    let address = Ipv4Addr::from(u32::from_be(row.Address.Ipv4.sin_addr.S_un.S_addr));
                    found.push((address, row.OnLinkPrefixLength));
                }
            }
            FreeMibTable(table as *const c_void);
        }
        found
    }

    /// Joins the network `ssid` with `password` on the first Wi-Fi adapter, and waits until the Wi-Fi service says that
    /// adapter is connected with the profile made for it (which names that network alone), then until the adapter has
    /// an address on a private network that holds `gateway`. Blocking: it takes seconds.
    pub fn join(ssid: &str, password: &str, gateway: Ipv4Addr) -> Result<Joined, String> {
        let mut client = Client::open()?;
        let adapter = *client.adapters()?.first().ok_or("this computer has no Wi-Fi adapter")?;
        // Listened to before anything is asked, so that no answer is missed.
        let notices = client.listen()?;

        let xml = HSTRING::from(profile_xml(ssid, password));
        let mut reason = 0u32;
        let status = unsafe {
            WlanSetProfile(client.0, &adapter, WLAN_PROFILE_USER, &xml, PCWSTR::null(), true, None, &mut reason)
        };
        if status != 0 {
            return Err(format!("the profile for {ssid} was not accepted (error {status}, reason {reason})"));
        }
        // From here on a failure puts things back as they were.
        let start = Instant::now();
        let mut joined = Joined { adapter, address: Ipv4Addr::UNSPECIFIED, prefix: 0, took: Duration::ZERO, asked: 0 };

        // A network that has only just come up may not be in the adapter's list yet: it is looked for by its name.
        let mut name = DOT11_SSID::default();
        let bytes = ssid.as_bytes();
        let length = bytes.len().min(name.ucSSID.len());
        name.ucSSID[..length].copy_from_slice(&bytes[..length]);
        name.uSSIDLength = length as u32;
        unsafe {
            let _ = WlanScan(client.0, &adapter, Some(&name), None, None);
        }
        sleep(SCAN_WAIT);

        // Connected once the service says so for this adapter and this profile.
        let mut last_ask: Option<Instant> = None;
        let mut last = "no answer".to_string();
        loop {
            if start.elapsed() > CONNECT_TIME {
                return Err(format!("could not join {ssid} ({last})"));
            }
            if last_ask.is_none_or(|at| at.elapsed() >= ASK_AGAIN) {
                let status = client.connect(&adapter, PROFILE);
                if status != 0 {
                    last = format!("the connection was refused, error {status}");
                }
                last_ask = Some(Instant::now());
                joined.asked += 1;
            }
            match notices.recv_timeout(POLL) {
                Ok(notice) if notice.adapter == adapter && notice.profile == PROFILE => {
                    if notice.complete && notice.reason == 0 {
                        break;
                    }
                    last = format!("the attempt failed, reason {}", notice.reason);
                }
                Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err("the Wi-Fi service went away".to_string()),
            }
        }

        // Then the hotspot gives this adapter its address.
        let connected = Instant::now();
        let (address, prefix) = loop {
            if let Some(found) = super::address_on(&addresses_of(&adapter), gateway) {
                break found;
            }
            if connected.elapsed() > ADDRESS_TIME {
                return Err(format!("joined {ssid}, but got no address on its network"));
            }
            sleep(POLL);
        };
        joined.address = address;
        joined.prefix = prefix;
        joined.took = start.elapsed();
        Ok(joined)
    }
}

#[cfg(not(windows))]
mod platform {
    use std::net::Ipv4Addr;

    /// Never made elsewhere than on Windows.
    #[derive(Debug)]
    pub struct Joined {
        pub address: Ipv4Addr,
        pub prefix: u8,
        pub took: std::time::Duration,
        pub asked: u32,
    }

    pub fn clean_up() {}

    pub fn join(_ssid: &str, _password: &str, _gateway: Ipv4Addr) -> Result<Joined, String> {
        Err("joining a phone's hotspot is not done on this system".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hotspot_address_is_the_adapters_own_on_a_private_network_that_holds_the_gateway() {
        let gateway = Ipv4Addr::new(192, 168, 49, 1);
        let on = |list: &[(&str, u8)]| {
            let list: Vec<(Ipv4Addr, u8)> = list.iter().map(|(a, p)| (a.parse().unwrap(), *p)).collect();
            address_on(&list, gateway)
        };
        assert_eq!(on(&[]), None, "no address yet");
        // The user's own network on another adapter is not this adapter's; on this one, only the hotspot's counts.
        assert_eq!(on(&[("10.0.0.5", 8), ("192.168.49.20", 24)]), Some((Ipv4Addr::new(192, 168, 49, 20), 24)));
        // A link-local address while the hotspot has not answered yet, or the gateway itself, is not it.
        assert_eq!(on(&[("169.254.3.4", 16), ("192.168.49.1", 24)]), None);
        // A public network that would hold the gateway by its prefix is never taken.
        assert_eq!(on(&[("100.64.0.2", 1)]), None);
        // A prefix too short to be the hotspot's is narrowed to the private block.
        assert_eq!(on(&[("192.168.49.7", 8)]), Some((Ipv4Addr::new(192, 168, 49, 7), 8)));
    }

    #[test]
    fn the_profile_names_the_network_in_hexadecimal_and_escapes_the_password() {
        let xml = profile_xml("DIRECT-ab", "p<&>\"'w");
        assert!(xml.contains("<hex>4449524543542D6162</hex>"), "{xml}");
        assert!(xml.contains(&format!("<name>{PROFILE}</name>")));
        assert!(xml.contains("<keyMaterial>p&lt;&amp;&gt;&quot;&apos;w</keyMaterial>"), "{xml}");
        assert!(xml.contains("<authentication>WPA2PSK</authentication>"));
        assert!(xml.contains("<connectionMode>manual</connectionMode>"));
    }
}
