// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The stick's Wi-Fi joining the phone's hotspot for a send: the core's end of the radio
//! service's `wlan.join`, so that the computer's own Wi-Fi keeps its network.
//!
//! One connection to the service per join, and the join lives as long as it does ([`StickJoin`]): dropping it closes
//! the connection, and the service leaves the network and removes fsq0 (a join ends with its owner). The connection
//! to the phone then goes out on fsq0 alone: bound to fsq0's address and pinned to its interface (`IP_UNICAST_IF`), so a
//! network of the computer's own with the same addresses cannot take it.
//!
//! The service is optional: without it, or without a taken stick, [`available`] says no and the computer's adapter is
//! used, if the user allows it.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use frankini_share_radio::client::Client;
use frankini_share_radio::protocol::AdapterState;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::stick_ble::Connect;

/// The radio service as a send reaches it for a join (printed by name only).
#[derive(Clone)]
pub struct Service(pub Connect);

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Service")
    }
}

/// How long the service may take to tell whether a stick is there.
const ASK_TIME: Duration = Duration::from_secs(2);
/// How long a join may take: the scan, the 4-way handshake and the lease (within 10 s in the worker).
pub const JOIN_TIME: Duration = Duration::from_secs(25);

/// Whether the stick's Wi-Fi can join for this send: the service is there and a stick is taken (in use here).
pub async fn available(connect: &Connect) -> bool {
    let asked = async {
        let (client, _events) = connect().await.ok()?;
        let list = client.adapters_list(ASK_TIME).await.ok()?;
        Some(list.iter().any(|adapter| adapter.state == AdapterState::Ours && adapter.problem.is_none()))
    };
    tokio::time::timeout(ASK_TIME * 2, asked).await.ok().flatten().unwrap_or(false)
}

/// The frequency (MHz) the stick may join on, when it may: one the phone named, 2.4 or 5 GHz, but not 2.4 GHz while the
/// conversation runs over Bluetooth LE, whose antenna the stick's Wi-Fi takes on that band.
/// Without a frequency (the phone's `-1`) the stick is not used: the service joins on a named channel.
pub fn usable_frequency(frequency: Option<i32>, over_ble: bool) -> Option<u32> {
    let mhz = u32::try_from(frequency?).ok()?;
    match mhz {
        2412..=2472 if !over_ble => Some(mhz),
        5180..=5885 => Some(mhz),
        _ => None,
    }
}

/// The stick joined to the phone's hotspot; the join ends when this is dropped: `wlan.stop` is sent, and the
/// connection, which owns the join, closes.
pub struct StickJoin {
    client: Client,
    /// Takes the connection's events while the join lasts (a connection whose events are not taken closes).
    events: tokio::task::JoinHandle<()>,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub interface_index: u32,
}

impl std::fmt::Debug for StickJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StickJoin").field("interface_index", &self.interface_index).finish_non_exhaustive()
    }
}

/// Joins `ssid` with `passphrase` on `frequency` (MHz) through the service, and waits until fsq0 is up with an address
/// in the subnet of `gateway`.
pub async fn join(
    connect: &Connect,
    ssid: &str,
    passphrase: &str,
    frequency: u32,
    gateway: Ipv4Addr,
) -> Result<StickJoin, String> {
    let (client, mut events) = connect().await.map_err(|e| format!("the radio service is not reachable: {e}"))?;
    client.wlan_join(ssid, passphrase, frequency, gateway, ASK_TIME * 5).await.map_err(|e| e.message)?;
    let status = tokio::time::timeout(JOIN_TIME, until_settled(&mut events))
        .await
        .map_err(|_| "the stick did not join in time".to_string())??;
    let address: Ipv4Addr =
        status["address"].as_str().and_then(|a| a.parse().ok()).ok_or("the service gave no address")?;
    let interface_index =
        status["ifIndex"].as_u64().and_then(|i| u32::try_from(i).ok()).ok_or("the service gave no interface")?;
    let prefix = status["prefix"]
        .as_u64()
        .and_then(|p| u8::try_from(p).ok())
        .filter(|p| (8..=30).contains(p))
        .ok_or("the service gave no prefix")?;
    let events = tokio::spawn(async move { while events.recv().await.is_some() {} });
    Ok(StickJoin { client, events, address, prefix, interface_index })
}

impl Drop for StickJoin {
    fn drop(&mut self) {
        self.events.abort();
        let client = self.client.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = client.wlan_stop(ASK_TIME).await;
            });
        }
    }
}

/// The first `wlan.status` that is up (its data) or down (its reason, as the error).
async fn until_settled(events: &mut mpsc::Receiver<(String, Value)>) -> Result<Value, String> {
    while let Some((name, data)) = events.recv().await {
        if name != "wlan.status" {
            continue;
        }
        match data["state"].as_str() {
            Some("up") => return Ok(data),
            Some("down") => {
                return Err(format!("the stick did not join: {}", data["reason"].as_str().unwrap_or("no reason")))
            }
            _ => {}
        }
    }
    Err("the radio service went away".into())
}

/// A TCP connection to `target` that leaves through fsq0 only: bound to its `address` and pinned to its interface.
pub async fn connect_on(join: &StickJoin, target: SocketAddrV4) -> std::io::Result<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    pin_to_interface(&socket, join.interface_index)?;
    socket.bind(SocketAddrV4::new(join.address, 0).into())?;
    socket.connect(target.into()).await
}

#[cfg(windows)]
fn pin_to_interface(socket: &tokio::net::TcpSocket, index: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF, SOCKET};
    // IP_UNICAST_IF takes the interface index in network byte order for IPv4.
    let value = index.to_be().to_ne_bytes();
    // SAFETY: a valid socket; the option's value is four bytes, read during the call.
    let result =
        unsafe { setsockopt(SOCKET(socket.as_raw_socket() as usize), IPPROTO_IP.0, IP_UNICAST_IF, Some(&value)) };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn pin_to_interface(_socket: &tokio::net::TcpSocket, _index: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use frankini_share_radio::fake::FakeHardware;
    use frankini_share_radio::hardware::{MemoryStore, WlanLink};
    use frankini_share_radio::radio::Radio;
    use serde_json::json;

    use super::*;

    /// A connector to an in-memory session of `radio`, as the core's program.
    fn to(radio: &Arc<Radio>) -> Connect {
        let radio = radio.clone();
        Arc::new(move || {
            let radio = radio.clone();
            Box::pin(async move {
                let (ours, theirs) = tokio::io::duplex(256 * 1024);
                tokio::spawn(frankini_share_radio::session::serve_client(
                    theirs,
                    radio,
                    Box::new(|| true),
                    true,
                    std::future::pending(),
                ));
                let (client, _, events) = Client::start(ours).await?;
                Ok((client, events))
            })
        })
    }

    async fn machine(take: bool) -> (Arc<FakeHardware>, Arc<Radio>) {
        let fake = Arc::new(FakeHardware::with_one_stick());
        let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
        if take {
            // The events are kept until the take is answered (see stick_ble's tests).
            let (app, _events) = (to(&radio))().await.unwrap();
            let id = app.request("adapters.list", Value::Null, ASK_TIME).await.unwrap()["adapters"][0]["id"]
                .as_str()
                .unwrap()
                .to_string();
            app.request("adapters.take", json!({ "id": id }), ASK_TIME).await.unwrap();
        }
        (fake, radio)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_stick_is_available_only_when_one_is_taken() {
        let (_, untaken) = machine(false).await;
        assert!(!available(&to(&untaken)).await);
        let (_, taken) = machine(true).await;
        assert!(available(&to(&taken)).await);
        let nobody: Connect =
            Arc::new(|| Box::pin(async { Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no service")) }));
        assert!(!available(&nobody).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_join_waits_for_fsq0_and_ends_with_its_connection() {
        let (fake, radio) = machine(true).await;
        let connect = to(&radio);
        let gateway = Ipv4Addr::new(192, 168, 49, 1);
        let joining = tokio::spawn({
            let connect = connect.clone();
            async move { join(&connect, "DIRECT-ab", "s3cret-pass", 5745, gateway).await }
        });
        while fake.wlan_join_asked().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        fake.wlan_up(WlanLink {
            interface_index: 31,
            address: Ipv4Addr::new(192, 168, 49, 23),
            prefix: 24,
            gateway,
            channel: 149,
        });
        let joined = joining.await.unwrap().unwrap();
        assert_eq!((joined.address, joined.prefix, joined.interface_index), (Ipv4Addr::new(192, 168, 49, 23), 24, 31));
        // Dropping it ends the join: the service leaves the network.
        drop(joined);
        tokio::time::timeout(Duration::from_secs(5), async {
            while fake.wlan_join_asked().is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_join_that_fails_says_why() {
        let (fake, radio) = machine(true).await;
        let connect = to(&radio);
        let joining = tokio::spawn({
            let connect = connect.clone();
            async move { join(&connect, "DIRECT-ab", "s3cret-pass", 2437, Ipv4Addr::new(192, 168, 49, 1)).await }
        });
        while fake.wlan_join_asked().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        fake.wlan_down("NotFound");
        assert_eq!(joining.await.unwrap().unwrap_err(), "the stick did not join: NotFound");
        // Without a taken stick the service says so at once.
        let (_, untaken) = machine(false).await;
        assert!(join(&to(&untaken), "DIRECT-ab", "s3cret-pass", 5745, Ipv4Addr::new(192, 168, 49, 1)).await.is_err());
    }

    #[test]
    fn the_stick_joins_on_5_ghz_and_on_2_4_ghz_only_away_from_bluetooth_le() {
        assert_eq!(usable_frequency(Some(5745), true), Some(5745));
        assert_eq!(usable_frequency(Some(5180), false), Some(5180));
        assert_eq!(usable_frequency(Some(2437), false), Some(2437));
        assert_eq!(usable_frequency(Some(2437), true), None, "the stick's BLE would lose its antenna");
        assert_eq!(usable_frequency(Some(5955), false), None, "6 GHz is not the stick's");
        assert_eq!(usable_frequency(Some(-1), false), None, "not said");
        assert_eq!(usable_frequency(None, false), None);
    }
}
