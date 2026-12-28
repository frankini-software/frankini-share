// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! A Wi-Fi hotspot of this computer's, for a phone that sends to us over Bluetooth while the two share no network (a
//! phone on mobile data). It is a Wi-Fi Direct group owned by this computer in its legacy mode, which any phone joins
//! as a WPA2 network: Google's Windows app does the same ("DIRECT-…").
//!
//! The network has a fresh name and password each time; both reach the phone only over the encrypted conversation.
//! It lives as long as the [`Hosted`] value, which stops it when dropped. Elsewhere than on Windows none is made.
//!
//! Either side of a transfer may offer it: the receiver when the phone sends (`sharing.rs`), the sender when the phone
//! receives and could not move the transfer itself (`sender.rs`).
//!
//! The firewall lets the phone's connection in on that network only while the hotspot runs: once it has its address,
//! the radio service is asked (`hotspot.open {address}`) for one rule for the core, on that
//! hotspot's interface, to that address, from its subnet; it is given back (`hotspot.close`) when the hotspot stops.
//! Without that rule the phone could not come, so a hotspot the service does not open is not offered.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use frankini_share_radio::client::Client;

use super::crypto;
use super::stick_ble::Connect;

/// How long the radio service may take to answer about the hotspot's rule.
const RULE_TIME: Duration = Duration::from_secs(5);

/// How long the hotspot may take to start and to get its address.
pub const START_TIME: Duration = Duration::from_secs(8);

/// A network name in the form Wi-Fi Direct groups use, and a password of 16 letters and digits, both random.
pub fn credentials() -> Option<(String, String)> {
    const LETTERS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let bytes = crypto::random::<20>().ok()?;
    let ssid = format!("DIRECT-{}", bytes[..4].iter().map(|b| format!("{:02X}", b)).collect::<String>());
    let password = bytes[4..].iter().map(|b| LETTERS[*b as usize % LETTERS.len()] as char).collect();
    Some((ssid, password))
}

/// The hotspot, running: its name, password and this computer's address on it. Dropping it stops it.
pub struct Hosted {
    pub ssid: String,
    pub password: String,
    pub address: Ipv4Addr,
    stop: Option<Box<dyn FnOnce() + Send>>,
    /// The firewall's rule for the phone on this hotspot, given back after the hotspot stops.
    rule: Option<Rule>,
}

impl Hosted {
    /// A hotspot that runs until `stop` is called, which happens when the value is dropped.
    pub fn new(ssid: &str, password: &str, address: Ipv4Addr, stop: impl FnOnce() + Send + 'static) -> Self {
        Self { ssid: ssid.to_string(), password: password.to_string(), address, stop: Some(Box::new(stop)), rule: None }
    }
}

/// The rule the radio service keeps for the hotspot while this lives: dropping it says `hotspot.close`, and the
/// connection that owns the rule closes, which ends it in the service too.
pub struct Rule {
    client: Client,
    /// Takes the connection's events while the rule lasts (a connection whose events are not taken closes).
    events: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Rule {
    /// `hotspot.close` goes out first; the connection's events are let go only after its answer, so that the
    /// connection is still there to carry it.
    fn drop(&mut self) {
        let client = self.client.clone();
        let events = self.events.take();
        let stop = move || {
            if let Some(events) = events {
                events.abort();
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    let _ = client.hotspot_close(RULE_TIME).await;
                    stop();
                });
            }
            // Without a runtime the connection closes with the rule, which ends it in the service too.
            Err(_) => stop(),
        }
    }
}

/// Asks the radio service to let the phone in on the hotspot this computer hosts at `address`, and nothing broader.
pub async fn open_rule(connect: &Connect, address: Ipv4Addr) -> Result<Rule, String> {
    let (client, mut events) = connect()
        .await
        .map_err(|e| format!("the radio service, which opens the firewall for it, is not reachable: {e}"))?;
    client
        .hotspot_open(address, RULE_TIME)
        .await
        .map_err(|e| format!("the radio service did not open the firewall for it: {}", e.message))?;
    let events = tokio::spawn(async move { while events.recv().await.is_some() {} });
    Ok(Rule { client, events: Some(events) })
}

/// The password stays out of the log.
impl std::fmt::Debug for Hosted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hosted").field("ssid", &self.ssid).field("address", &self.address).finish_non_exhaustive()
    }
}

impl Drop for Hosted {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop();
        }
    }
}

/// Starts a hotspot with a name and a password.
type StartHotspot = Arc<dyn Fn(&str, &str) -> Result<Hosted, String> + Send + Sync>;

/// What starts a hotspot of this computer's, given its name and password: Windows' Wi-Fi Direct ([`Host::system`]),
/// or a stand-in that gives an address the conversation can reach without touching the Wi-Fi (tests). Starting
/// blocks for a second or two.
#[derive(Clone)]
pub struct Host {
    start: StartHotspot,
    /// The radio service that opens the firewall for the hotspot; none for a stand-in that needs no rule.
    firewall: Option<Connect>,
}

impl Host {
    /// The hotspot this system hosts: a Wi-Fi Direct group in its legacy mode on Windows, none elsewhere, with its
    /// firewall rule from the radio service.
    pub fn system() -> Self {
        Self { start: Arc::new(platform::start), firewall: Some(super::stick_ble::connect_to_service()) }
    }

    pub fn new(start: impl Fn(&str, &str) -> Result<Hosted, String> + Send + Sync + 'static) -> Self {
        Self { start: Arc::new(start), firewall: None }
    }

    /// The same, with its firewall rule asked of the radio service `connect` reaches.
    pub fn with_firewall(self, connect: Connect) -> Self {
        Self { firewall: Some(connect), ..self }
    }

    /// Starts a hotspot with this name and password and waits until it runs and has an address. Blocking: call
    /// [`Host::open`] after it, from the async side.
    pub fn start(&self, ssid: &str, password: &str) -> Result<Hosted, String> {
        (self.start)(ssid, password)
    }

    /// Lets the phone in on `hosted`, the hotspot this host started: the radio service's rule, held by `hosted` from
    /// now on. An error if the service would not, and then the hotspot cannot be offered.
    pub async fn open(&self, hosted: &mut Hosted) -> Result<(), String> {
        if let Some(connect) = &self.firewall {
            hosted.rule = Some(open_rule(connect, hosted.address).await?);
        }
        Ok(())
    }
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Host")
    }
}

#[cfg(windows)]
mod platform {
    use std::net::Ipv4Addr;
    use std::thread::sleep;
    use std::time::{Duration, Instant};

    use windows::core::HSTRING;
    use windows::Devices::WiFiDirect::{WiFiDirectAdvertisementPublisher, WiFiDirectAdvertisementPublisherStatus};
    use windows::Security::Credentials::PasswordCredential;

    use super::{Hosted, START_TIME};
    use crate::quickshare::upgrade;

    /// How often the publisher's state and this computer's addresses are looked at while waiting.
    const POLL: Duration = Duration::from_millis(200);

    /// Starts the hotspot and waits until it runs and this computer has a new private address, which is the one on
    /// it. Blocking: it takes a second or two.
    pub fn start(ssid: &str, password: &str) -> Result<Hosted, String> {
        crate::winrt::enter();
        let before = upgrade::local_candidates();
        let publisher = WiFiDirectAdvertisementPublisher::new().map_err(|e| format!("no Wi-Fi Direct here: {e}"))?;
        let advertisement = publisher.Advertisement().map_err(|e| e.to_string())?;
        advertisement.SetIsAutonomousGroupOwnerEnabled(true).map_err(|e| e.to_string())?;
        let legacy = advertisement.LegacySettings().map_err(|e| e.to_string())?;
        legacy.SetIsEnabled(true).map_err(|e| e.to_string())?;
        legacy.SetSsid(&HSTRING::from(ssid)).map_err(|e| e.to_string())?;
        let passphrase = PasswordCredential::new().map_err(|e| e.to_string())?;
        passphrase.SetPassword(&HSTRING::from(password)).map_err(|e| e.to_string())?;
        legacy.SetPassphrase(&passphrase).map_err(|e| e.to_string())?;
        publisher.Start().map_err(|e| format!("the hotspot did not start: {e}"))?;
        let hosted = |address: Ipv4Addr| {
            let publisher = publisher.clone();
            Hosted::new(ssid, password, address, move || {
                let _ = publisher.Stop();
            })
        };

        let start = Instant::now();
        loop {
            let status = publisher.Status().map_err(|e| e.to_string())?;
            if status == WiFiDirectAdvertisementPublisherStatus::Aborted
                || status == WiFiDirectAdvertisementPublisherStatus::Stopped
            {
                return Err("the hotspot stopped as it started (the Wi-Fi adapter may not host one)".to_string());
            }
            if status == WiFiDirectAdvertisementPublisherStatus::Started {
                let fresh = upgrade::local_candidates()
                    .into_iter()
                    .find(|address| !before.contains(address) && address.is_private());
                if let Some(address) = fresh {
                    return Ok(hosted(address));
                }
            }
            if start.elapsed() > START_TIME {
                let _ = publisher.Stop();
                return Err(format!("the hotspot gave no address within {} s", START_TIME.as_secs()));
            }
            sleep(POLL);
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::Hosted;

    pub fn start(_ssid: &str, _password: &str) -> Result<Hosted, String> {
        Err("hosting a hotspot is not done on this system".to_string())
    }
}

/// A stand-in for the system's hotspot, shared by the tests of the layers that offer one.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// A host whose hotspot is this computer's loopback address, and a flag that tells whether it was stopped.
    pub fn loopback() -> (Host, Arc<AtomicBool>) {
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stopped);
        let host = Host::new(move |ssid, password| {
            let flag = Arc::clone(&flag);
            Ok(Hosted::new(ssid, password, Ipv4Addr::LOCALHOST, move || flag.store(true, Ordering::SeqCst)))
        });
        (host, stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_credentials_look_like_a_wifi_direct_group_and_differ_each_time() {
        let (ssid, password) = credentials().unwrap();
        assert!(ssid.starts_with("DIRECT-") && ssid.len() == 15, "{ssid}");
        assert_eq!(password.len(), 16);
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(credentials().unwrap(), (ssid, password));
    }

    #[test]
    fn a_hotspot_stops_when_it_is_dropped_and_its_password_stays_out_of_the_log() {
        let (host, stopped) = testing::loopback();
        let hosted = host.start("DIRECT-ABCD", "secretpassword12").unwrap();
        assert!(!format!("{hosted:?}").contains("secretpassword12"));
        assert!(!stopped.load(std::sync::atomic::Ordering::SeqCst));
        drop(hosted);
        assert!(stopped.load(std::sync::atomic::Ordering::SeqCst));
    }

    use std::sync::atomic::Ordering;

    use frankini_share_radio::fake::FakeHardware;
    use frankini_share_radio::hardware::MemoryStore;
    use frankini_share_radio::radio::Radio;

    /// A connector to an in-memory session of `radio`, as the core's program.
    fn to(radio: &Arc<Radio>) -> Connect {
        let radio = radio.clone();
        Arc::new(move || {
            let radio = radio.clone();
            Box::pin(async move {
                let (ours, theirs) = tokio::io::duplex(64 * 1024);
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_firewall_lets_the_phone_in_on_our_hotspot_while_it_runs_and_on_its_address_alone() {
        let fake = Arc::new(FakeHardware::with_one_stick());
        let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
        // A stand-in on the address Windows gives its hosted networks; nothing connects to it here.
        let address = Ipv4Addr::new(192, 168, 137, 1);
        let host = Host::new(move |ssid, password| Ok(Hosted::new(ssid, password, address, || {})));
        let hosted = super::super::sharing::start_hotspot(host.with_firewall(to(&radio))).await.unwrap();
        assert_eq!(fake.hotspot(), Some(address));
        drop(hosted);
        tokio::time::timeout(Duration::from_secs(5), async {
            while fake.hotspot().is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the rule is given back when the hotspot stops");
    }

    #[tokio::test]
    async fn a_hotspot_the_firewall_does_not_open_is_stopped_and_says_why() {
        let nobody: Connect =
            Arc::new(|| Box::pin(async { Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no service")) }));
        let (host, stopped) = testing::loopback();
        let error = super::super::sharing::start_hotspot(host.with_firewall(nobody)).await.unwrap_err();
        assert!(error.contains("radio service") && error.contains("firewall"), "{error}");
        assert!(stopped.load(Ordering::SeqCst), "the hotspot was stopped again");
    }
}
