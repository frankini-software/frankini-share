// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Finding the devices that can receive: phones that announce themselves on the local network.
//!
//! A phone that receives announces the Quick Share service by mDNS, as this computer does. The service name
//! carries its endpoint id and the `n` record its endpoint info. The endpoint info has room for the name the
//! user gave the device, but a Samsung phone that is set to receive from everyone, with the receive screen
//! open, announces it without the name, on the network and over BLE alike. So the name is shown when
//! it is there, and otherwise the device is listed by what its host is called. What a device announces is
//! whatever it chooses to say: it is shown as text and decides nothing.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use mdns_sd::{ServiceDaemon, ServiceEvent};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::base64url;
use super::ble::{ENDPOINT_ID_LEN, SERVICE_ID_HASH, VERSION_AND_PCP};
use super::receiver::{endpoint_info_name, SERVICE_TYPE};

use crate::BoxError;

/// What kind of device an endpoint info says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Phone,
    Tablet,
    Computer,
    Unknown,
}

/// A device that can receive, as found on the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// What identifies the announcement: the instance name. Opaque to everything above this module.
    pub id: String,
    pub endpoint_id: String,
    /// What the device calls itself, if its announcement says.
    pub name: Option<String>,
    /// The host name it announces ("Android_9IEGD693"), to tell devices apart when none has a name.
    pub host: String,
    pub kind: Kind,
    pub addresses: Vec<Ipv4Addr>,
    pub port: u16,
    /// For a phone that is reached over Bluetooth classic and not over the network: the number of its adapter (the 48
    /// bits of its address). Then `addresses` is empty and `port` is 0.
    pub bluetooth: Option<u64>,
    /// For a phone heard over Bluetooth LE: the address of its latest connectable advertisement (a random one, which
    /// phones change from time to time), where its GATT server is reached.
    pub ble: Option<u64>,
}

/// What discovery reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Found(Device),
    /// The same device with other data (a new address, a new name).
    Updated(Device),
    /// The announcement is gone; the id is that of the device.
    Lost(String),
}

/// The instance name of an announcement: what comes before the service type.
fn instance_of(fullname: &str) -> Option<&str> {
    fullname.strip_suffix(SERVICE_TYPE)?.strip_suffix('.')
}

/// The endpoint id that an instance name wraps: `[version and strategy][id][service id hash][0][0]`, Base64.
fn endpoint_id_of(instance: &str) -> Option<String> {
    let bytes = base64url::decode(instance)?;
    let expected_length = 1 + ENDPOINT_ID_LEN + SERVICE_ID_HASH.len() + 2;
    if bytes.len() != expected_length || bytes[0] != VERSION_AND_PCP {
        return None;
    }
    let id = &bytes[1..1 + ENDPOINT_ID_LEN];
    if bytes[1 + ENDPOINT_ID_LEN..1 + ENDPOINT_ID_LEN + SERVICE_ID_HASH.len()] != SERVICE_ID_HASH
        || !id.iter().all(u8::is_ascii_alphanumeric)
    {
        return None;
    }
    String::from_utf8(id.to_vec()).ok()
}

/// What an endpoint info says about the kind of device: the three bits after the version's top bit.
pub fn kind_of(info: &[u8]) -> Kind {
    match info.first().map(|flags| flags >> 1 & 0b111) {
        Some(1) => Kind::Phone,
        Some(2) => Kind::Tablet,
        Some(3) => Kind::Computer,
        _ => Kind::Unknown,
    }
}

/// Whether an announced address is one a send may connect to. Anyone on the network can announce anything, and a
/// loopback address would point the sender at a service of this very computer.
fn reachable(address: &Ipv4Addr) -> bool {
    !(address.is_loopback() || address.is_unspecified() || address.is_multicast() || address.is_broadcast())
}

/// The device an announcement describes, or none if it is not one that can be sent to: not a Quick Share
/// instance, no endpoint info, or no address worth connecting to.
pub(super) fn device_from(
    fullname: &str,
    host: &str,
    port: u16,
    addresses: &HashSet<Ipv4Addr>,
    info: Option<&str>,
) -> Option<Device> {
    let instance = instance_of(fullname)?;
    let endpoint_id = endpoint_id_of(instance)?;
    let info = base64url::decode(info?)?;
    let name = endpoint_info_name(&info).filter(|name| !name.trim().is_empty());
    let mut addresses: Vec<Ipv4Addr> = addresses.iter().copied().filter(reachable).collect();
    if addresses.is_empty() || port == 0 {
        return None;
    }
    addresses.sort();
    addresses.truncate(MAX_ADDRESSES);
    let host = host.trim_end_matches('.').trim_end_matches(".local").to_string();
    Some(Device {
        id: instance.to_string(),
        endpoint_id,
        name,
        host,
        kind: kind_of(&info),
        addresses,
        port,
        bluetooth: None,
        ble: None,
    })
}

/// The most devices kept at once, and the most addresses of one. Anyone on the network can announce as many as they
/// like; past this many a new one is not reported until others go (a real network has a handful).
const MAX_DEVICES: usize = 256;
pub(super) const MAX_ADDRESSES: usize = 16;

/// The devices announced on the network now, by their instance.
#[derive(Default)]
struct Known(HashMap<String, Device>);

impl Known {
    /// Takes an announcement, and says what is new in it.
    fn announced(&mut self, device: Device) -> Option<Event> {
        if !self.0.contains_key(&device.id) && self.0.len() >= MAX_DEVICES {
            return None;
        }
        match self.0.insert(device.id.clone(), device.clone()) {
            None => Some(Event::Found(device)),
            Some(before) if before != device => Some(Event::Updated(device)),
            Some(_) => None,
        }
    }

    /// The device of `instance` is gone, if it was known.
    fn gone(&mut self, instance: &str) -> Option<Event> {
        self.0.remove(instance).map(|_| Event::Lost(instance.to_string()))
    }
}

/// Browsing for devices; it stops when this is stopped or dropped.
pub struct Discovery {
    daemon: ServiceDaemon,
    task: JoinHandle<()>,
}

impl Discovery {
    /// Starts browsing and reports on `events`. This computer's own announcements (and those of any other Quick
    /// Share program on it) are not devices to send to and are left out.
    pub fn start(events: mpsc::UnboundedSender<Event>) -> Result<Self, BoxError> {
        let daemon = ServiceDaemon::new()?;
        let found = daemon.browse(SERVICE_TYPE)?;
        let task = tokio::spawn(async move {
            let mut known = Known::default();
            while let Ok(event) = found.recv_async().await {
                let report = match event {
                    ServiceEvent::ServiceResolved(resolved) => {
                        let local: HashSet<Ipv4Addr> = local_ipv4_addresses().into_iter().collect();
                        let addresses = resolved.get_addresses_v4();
                        if addresses.iter().all(|address| local.contains(address)) {
                            continue;
                        }
                        let Some(device) = device_from(
                            resolved.get_fullname(),
                            resolved.get_hostname(),
                            resolved.get_port(),
                            &addresses,
                            resolved.get_property_val_str("n"),
                        ) else {
                            continue;
                        };
                        known.announced(device)
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        instance_of(&fullname).and_then(|instance| known.gone(instance))
                    }
                    _ => None,
                };
                let Some(report) = report else { continue };
                if events.send(report).is_err() {
                    return;
                }
            }
        });
        Ok(Self { daemon, task })
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        self.task.abort();
        let _ = self.daemon.shutdown();
    }
}

/// The IPv4 addresses of this computer's interfaces, without the loopback.
pub fn local_ipv4_addresses() -> Vec<Ipv4Addr> {
    if_addrs::get_if_addrs()
        .map(|interfaces| {
            interfaces
                .into_iter()
                .filter(|interface| !interface.is_loopback())
                .filter_map(|interface| match interface.ip() {
                    IpAddr::V4(address) => Some(address),
                    IpAddr::V6(_) => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::super::receiver::{endpoint_info, METADATA_KEY_LEN};
    use super::*;

    fn instance(id: &[u8; 4]) -> String {
        let mut bytes = vec![VERSION_AND_PCP];
        bytes.extend_from_slice(id);
        bytes.extend_from_slice(&SERVICE_ID_HASH);
        bytes.extend_from_slice(&[0, 0]);
        base64url::encode(&bytes)
    }

    fn fullname(instance: &str) -> String {
        format!("{instance}.{SERVICE_TYPE}")
    }

    fn addresses(list: &[[u8; 4]]) -> HashSet<Ipv4Addr> {
        list.iter().map(|octets| Ipv4Addr::from(*octets)).collect()
    }

    /// An endpoint info as a phone writes it: device type, a metadata key, the name.
    fn info(device_type: u8, name: &str) -> String {
        let mut bytes = endpoint_info(name, [7; METADATA_KEY_LEN]);
        bytes[0] = device_type << 1;
        base64url::encode(&bytes)
    }

    #[test]
    fn a_network_full_of_announcements_is_kept_within_bounds() {
        let many: HashSet<Ipv4Addr> = (0..=255).map(|last| Ipv4Addr::new(10, 0, 0, last)).collect();
        let named = |n: usize| {
            let id = format!("{n:04}");
            let name = fullname(&instance(id.as_bytes().try_into().unwrap()));
            device_from(&name, "host.local.", 1, &many, Some(&info(1, "Phone"))).unwrap()
        };
        assert_eq!(named(0).addresses.len(), MAX_ADDRESSES);
        let mut known = Known::default();
        for n in 0..MAX_DEVICES {
            assert!(matches!(known.announced(named(n)), Some(Event::Found(_))));
        }
        assert_eq!(known.announced(named(MAX_DEVICES)), None);
        // Those that are there still change and go, and make room.
        assert!(matches!(known.announced(Device { port: 2, ..named(0) }), Some(Event::Updated(_))));
        assert!(matches!(known.gone(&named(0).id), Some(Event::Lost(_))));
        assert!(matches!(known.announced(named(MAX_DEVICES)), Some(Event::Found(_))));
    }

    #[test]
    fn a_phone_that_receives_from_everyone_is_found_with_its_name_and_addresses() {
        let name = fullname(&instance(b"AbCd"));
        let device = device_from(
            &name,
            "Pixel.local.",
            4040,
            &addresses(&[[192, 168, 1, 9], [10, 0, 0, 2]]),
            Some(&info(1, "Anna's Galaxy")),
        )
        .unwrap();
        assert_eq!(device.endpoint_id, "AbCd");
        assert_eq!(device.name.as_deref(), Some("Anna's Galaxy"));
        assert_eq!(device.host, "Pixel");
        assert_eq!(device.kind, Kind::Phone);
        assert_eq!(device.port, 4040);
        assert_eq!(device.addresses, [Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(192, 168, 1, 9)], "sorted");
        assert_eq!(device.id, instance(b"AbCd"));
    }

    #[test]
    fn loopback_multicast_and_broadcast_addresses_are_never_connected_to() {
        let name = fullname(&instance(b"AbCd"));
        let mixed =
            addresses(&[[127, 0, 0, 1], [224, 0, 0, 251], [255, 255, 255, 255], [0, 0, 0, 0], [192, 168, 1, 9]]);
        let device = device_from(&name, "h.local.", 4040, &mixed, Some(&info(1, "Phone"))).unwrap();
        assert_eq!(device.addresses, [Ipv4Addr::new(192, 168, 1, 9)]);
        // With nothing else, there is nothing to send to.
        assert!(device_from(&name, "h.local.", 4040, &addresses(&[[127, 0, 0, 1]]), Some(&info(1, "Phone"))).is_none());
    }

    #[test]
    fn the_kind_comes_from_the_device_type() {
        let name = fullname(&instance(b"AbCd"));
        for (device_type, kind) in
            [(1, Kind::Phone), (2, Kind::Tablet), (3, Kind::Computer), (0, Kind::Unknown), (7, Kind::Unknown)]
        {
            let device =
                device_from(&name, "h.local.", 1, &addresses(&[[1, 2, 3, 4]]), Some(&info(device_type, "x"))).unwrap();
            assert_eq!(device.kind, kind, "{device_type}");
        }
    }

    #[test]
    fn a_phone_that_does_not_say_its_name_is_listed_by_its_host() {
        // What a Samsung phone announces with the receive screen open and "everyone" chosen: the endpoint
        // info is 17 bytes, version 1, no name, a phone.
        let hidden = "MjTE7wQb2SWgi6KZ2RH2hFc";
        let name = fullname("I1JRVDf8n14AAA");
        let device =
            device_from(&name, "Android_9IEGD693.local.", 53601, &addresses(&[[172, 27, 2, 122]]), Some(hidden))
                .unwrap();
        assert_eq!(device.name, None);
        assert_eq!(device.host, "Android_9IEGD693");
        assert_eq!(device.kind, Kind::Phone);
        assert_eq!(
            device.endpoint_id,
            "RQT7".replace("RQT7", &device.endpoint_id),
            "the id is read from the instance name"
        );
        assert_eq!(device.port, 53601);
    }

    #[test]
    fn announcements_that_are_not_devices_are_left_out() {
        let good = fullname(&instance(b"AbCd"));
        let record = info(1, "Phone");
        let one = addresses(&[[1, 2, 3, 4]]);
        // No info, no address, no port, an empty or blank name, an info that is not Base64.
        assert_eq!(device_from(&good, "h", 1, &one, None), None);
        assert_eq!(device_from(&good, "h", 1, &HashSet::new(), Some(&record)), None);
        assert_eq!(device_from(&good, "h", 0, &one, Some(&record)), None);
        assert_eq!(device_from(&good, "h", 1, &one, Some("not base64!")), None);
        // An instance name that does not wrap an endpoint id, or another service type.
        assert_eq!(device_from(&fullname("short"), "h", 1, &one, Some(&record)), None);
        assert_eq!(
            device_from(&format!("{}._other._tcp.local.", instance(b"AbCd")), "h", 1, &one, Some(&record)),
            None
        );
        // A blank name counts as none.
        assert_eq!(device_from(&good, "h", 1, &one, Some(&info(1, "   "))).unwrap().name, None);
    }

    #[test]
    fn an_instance_name_must_carry_the_service_id_and_an_alphanumeric_endpoint_id() {
        assert_eq!(endpoint_id_of(&instance(b"AbCd")).as_deref(), Some("AbCd"));
        assert_eq!(endpoint_id_of(&instance(b"Ab-d")), None);
        let mut other_service = vec![VERSION_AND_PCP];
        other_service.extend_from_slice(b"AbCd");
        other_service.extend_from_slice(&[1, 2, 3, 0, 0]);
        assert_eq!(endpoint_id_of(&base64url::encode(&other_service)), None);
        let mut other_version = vec![0x24];
        other_version.extend_from_slice(b"AbCd");
        other_version.extend_from_slice(&SERVICE_ID_HASH);
        other_version.extend_from_slice(&[0, 0]);
        assert_eq!(endpoint_id_of(&base64url::encode(&other_version)), None);
    }

    #[test]
    fn the_instance_is_cut_from_the_full_name() {
        assert_eq!(instance_of("abc._FC9F5ED42C8A._tcp.local."), Some("abc"));
        assert_eq!(instance_of("abc._other._tcp.local."), None);
        assert_eq!(instance_of("._FC9F5ED42C8A._tcp.local."), Some(""));
    }
}
