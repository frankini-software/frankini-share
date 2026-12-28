// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Sending with AirDrop. An iPhone in "Everyone for 10 minutes" that has heard the BLE wake advertisement
//! ([`crate::ble`]) answers `/Discover` on its AWDL link-local address; [`knock`] asks it, and [`run`] sends it files or
//! links with owly-airdrop's sender (`/Ask`, `/Upload`), saying how it goes as [`Step`]s. What a receiver says about
//! itself is its own word: the application cleans it before showing it.

use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::PathBuf;
use std::time::Duration;

use owly_airdrop::driver::sender::{Event, Payload, Sender};
use owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
use owly_airdrop::proto::sender::{Config, Outcome};
use tokio::sync::{mpsc, watch};

/// AirDrop's port.
pub const PORT: u16 = 8770;
/// How long a receiver has to answer `/Discover`, from the connection attempt on. An iPhone woken by the BLE
/// advertisement can take seconds before it accepts a connection (Owly's SPEC, DISC-5), and owly-airdrop's sender
/// itself gives the connection and the answer 10 s each.
pub const DISCOVER_WAIT: Duration = Duration::from_secs(20);
/// How long a receiver that refuses the connection of a send is tried again. A listed one refuses for a while at times:
/// an iPad did 16 to 24 s after it had sent something itself, and took the send some seconds later.
pub const REFUSED_WAIT: Duration = Duration::from_secs(20);
/// How long the receiver's user has to answer the `/Ask`, unless the application says otherwise. An iPad keeps its request on screen well after
/// owly-airdrop's 20 s, and an answer given then found the connection closed.
pub const ANSWER_WAIT: Duration = Duration::from_secs(60);

/// A receiver that answered `/Discover`, in its own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub id: String,
    pub name: String,
    pub model: Option<String>,
    pub addr: SocketAddrV6,
    pub flags: u32,
}

/// The IPv6 link-local address of a MAC address by modified EUI-64: where an AWDL peer listens.
pub fn link_local(mac: [u8; 6]) -> Ipv6Addr {
    Ipv6Addr::from([0xfe, 0x80, 0, 0, 0, 0, 0, 0, mac[0] ^ 0x02, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]])
}

/// `AA:BB:CC:DD:EE:FF` to bytes.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (byte, part) in mac.iter_mut().zip(parts) {
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

/// The id of an AirDrop peer: `ad-` and its address's interface part. AWDL addresses are random per session of the
/// device, so the id identifies the session only.
pub fn peer_id(address: &Ipv6Addr) -> String {
    let octets = address.octets();
    format!("ad-{}", octets[8..].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// The kind of device, from the model the receiver gave (`iPhone15,2`, `iPad13,4`, `MacBookPro18,1`).
pub fn kind_of(model: Option<&str>) -> &'static str {
    match model {
        Some(m) if m.starts_with("iPhone") => "phone",
        Some(m) if m.starts_with("iPad") => "tablet",
        Some(m) if m.starts_with("Mac") || m.starts_with("iMac") => "computer",
        _ => "unknown",
    }
}

/// The Apple product family, from the model the device gave: `iphone`, `ipad`, `macbook`, `imac`, `mac-mini` or
/// `mac-desktop` (Mac Studio, Mac Pro); none for a model outside these. Macs since 2022 give a model with no name in
/// it (`Mac14,2`): those named in Apple's published list of identifiers are told apart, and any other is taken for a
/// MacBook, the Mac most often met.
pub fn family_of(model: Option<&str>) -> Option<&'static str> {
    let model = model?;
    let prefixed = [
        ("iPhone", "iphone"),
        ("iPad", "ipad"),
        ("MacBook", "macbook"),
        ("iMac", "imac"),
        ("Macmini", "mac-mini"),
        ("MacPro", "mac-desktop"),
    ];
    if let Some((_, family)) = prefixed.iter().find(|(prefix, _)| model.starts_with(prefix)) {
        return Some(family);
    }
    let number = model.strip_prefix("Mac")?;
    if !number.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    // Apple's identifiers of the Macs that are not MacBooks.
    const IMAC: &[&str] = &["15,4", "15,5", "16,2", "16,3"];
    const MAC_MINI: &[&str] = &["14,3", "14,12", "16,10", "16,11"];
    const MAC_DESKTOP: &[&str] = &["13,1", "13,2", "14,8", "14,13", "14,14", "15,14", "16,9"];
    Some(if IMAC.contains(&number) {
        "imac"
    } else if MAC_MINI.contains(&number) {
        "mac-mini"
    } else if MAC_DESKTOP.contains(&number) {
        "mac-desktop"
    } else {
        "macbook"
    })
}

/// A sender named `name` with the sender id `id`, whose receivers' users have `answer_wait` to answer. owly-airdrop's TLS needs a rustls crypto provider chosen by the
/// application: it is installed here first, so that a sender never depends on a receiver having started before it.
pub fn sender(name: impl Into<String>, id: impl Into<String>, answer_wait: Duration) -> io::Result<Sender> {
    crate::receive::install_crypto();
    Sender::new(config(name, id, answer_wait))
}

fn config(name: impl Into<String>, id: impl Into<String>, answer_wait: Duration) -> Config {
    let mut config = Config::new(name, id);
    config.ask_timeout = answer_wait;
    config.refused_timeout = REFUSED_WAIT;
    config
}

/// Why a receiver did not list itself, without anything about who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotListed {
    /// No answer within the wait.
    Silent,
    /// The connection or TLS failed: the error's own words.
    Failed(String),
    /// It answered without listing us (contacts only, or not discoverable).
    Declined,
    /// It answered with an empty name.
    Nameless,
}

impl std::fmt::Display for NotListed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotListed::Silent => write!(f, "no answer within {} s", DISCOVER_WAIT.as_secs()),
            NotListed::Failed(why) => write!(f, "{why}"),
            NotListed::Declined => write!(f, "answered without listing this computer"),
            NotListed::Nameless => write!(f, "answered with no name"),
        }
    }
}

/// Asks the receiver at `addr` for its name.
pub async fn ask(sender: &Sender, addr: SocketAddrV6) -> Result<Listed, NotListed> {
    let answer = match tokio::time::timeout(DISCOVER_WAIT, sender.discover(addr)).await {
        Err(_) => return Err(NotListed::Silent),
        Ok(Err(e)) => {
            return Err(NotListed::Failed(e.to_string().chars().filter(|c| !c.is_control()).take(200).collect()))
        }
        Ok(Ok(None)) => return Err(NotListed::Declined),
        Ok(Ok(Some(answer))) => answer,
    };
    if answer.computer_name.trim().is_empty() {
        return Err(NotListed::Nameless);
    }
    Ok(Listed {
        id: peer_id(addr.ip()),
        name: answer.computer_name,
        model: answer.model_name,
        addr,
        flags: RECEIVER_FLAGS | SUPPORTS_DVZIP,
    })
}

/// Asks the receiver at `addr` for its name. `None` when it does not answer, or answers without listing us.
pub async fn knock(sender: &Sender, addr: SocketAddrV6) -> Option<Listed> {
    ask(sender, addr).await.ok()
}

/// What a send carries: files, or links (AirDrop sends one or the other).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Files(Vec<PathBuf>),
    Links(Vec<String>),
}

/// How a send goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The files are made ready and the receiver connected to, for up to [`REFUSED_WAIT`] while it refuses.
    Connecting,
    /// Connected and the `/Ask` is out: the receiver's user decides.
    Waiting,
    /// Accepted: the upload begins.
    Sending,
    /// Bytes of the compressed upload sent so far, of the total.
    Progress { sent: u64, total: u64 },
}

/// How a send ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    Delivered,
    /// Declined, or no answer in time.
    Declined,
    Cancelled,
    Failed(String),
}

/// One send, from `/Ask` to its end; `step` hears how it goes.
pub async fn run(
    sender: &Sender,
    to: &Listed,
    content: Content,
    mut cancelled: watch::Receiver<bool>,
    mut step: impl FnMut(Step),
) -> Ended {
    step(Step::Connecting);
    let payload = match content {
        Content::Files(paths) => Payload::Files(paths),
        Content::Links(urls) => Payload::Urls(urls),
    };
    let (report, mut reports) = mpsc::unbounded_channel();
    let sending = sender.send(to.addr, &payload, to.flags, Some(report));
    tokio::pin!(sending);
    loop {
        tokio::select! {
            outcome = &mut sending => {
                // What was said just before the end still counts.
                while let Ok(event) = reports.try_recv() {
                    step(step_of(event));
                }
                return match outcome {
                    Ok(Outcome::Delivered) => Ended::Delivered,
                    Ok(Outcome::Declined) => Ended::Declined,
                    Ok(Outcome::Failed(why)) => Ended::Failed(why),
                    Err(e) => Ended::Failed(e.to_string()),
                };
            }
            Some(event) = reports.recv() => step(step_of(event)),
            // Dropping the send closes the connection: the receiver sees the transfer end.
            _ = cancelled.wait_for(|c| *c) => return Ended::Cancelled,
        }
    }
}

fn step_of(event: Event) -> Step {
    match event {
        Event::Connected => Step::Waiting,
        Event::Accepted => Step::Sending,
        Event::Progress(p) => Step::Progress { sent: p.sent, total: p.total },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_receivers_user_has_the_time_asked_for_to_answer() {
        let wait = Duration::from_secs(90);
        assert_eq!(config("PC", "0123456789ab", wait).ask_timeout, wait);
    }

    #[test]
    fn peers_are_found_at_the_eui64_of_their_awdl_address() {
        let mac = parse_mac("0A:1B:2C:3D:4E:78").unwrap();
        let address = link_local(mac);
        assert_eq!(address, "fe80::81b:2cff:fe3d:4e78".parse::<Ipv6Addr>().unwrap());
        assert_eq!(peer_id(&address), "ad-081b2cfffe3d4e78");
        assert_eq!(parse_mac("0A:1B:2C:3D:4E"), None);
        assert_eq!(parse_mac("0A:1B:2C:3D:4E:7G"), None);
    }

    #[tokio::test]
    async fn a_sender_needs_no_receiver_before_it() {
        // The crypto provider is installed by `sender` itself (it is process-wide: other tests may have installed it).
        assert!(sender("PC", "0123456789ab", ANSWER_WAIT).is_ok());
        // Nobody listens there: the reason says so, with no address in it.
        let nobody = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 1, 0, 0);
        let why = ask(&sender("PC", "0123456789ab", ANSWER_WAIT).unwrap(), nobody).await.unwrap_err();
        assert!(matches!(why, NotListed::Failed(_) | NotListed::Silent), "{why:?}");
        assert!(!why.to_string().contains("::1"));
    }

    #[test]
    fn the_kind_comes_from_the_model() {
        assert_eq!(kind_of(Some("iPhone12,8")), "phone");
        assert_eq!(kind_of(Some("iPad13,4")), "tablet");
        assert_eq!(kind_of(Some("MacBookPro18,1")), "computer");
        assert_eq!(kind_of(None), "unknown");
    }

    #[test]
    fn the_family_comes_from_the_model() {
        for (model, family) in [
            ("iPhone15,2", "iphone"),
            ("iPad13,4", "ipad"),
            ("MacBookPro18,1", "macbook"),
            ("MacBookAir10,1", "macbook"),
            ("iMac21,1", "imac"),
            ("iMacPro1,1", "imac"),
            ("Macmini9,1", "mac-mini"),
            ("MacPro7,1", "mac-desktop"),
            ("Mac14,2", "macbook"),
            ("Mac14,3", "mac-mini"),
            ("Mac13,1", "mac-desktop"),
            ("Mac16,3", "imac"),
            ("Mac99,1", "macbook"),
        ] {
            assert_eq!(family_of(Some(model)), Some(family), "{model}");
        }
        for model in [None, Some("Watch6,1"), Some("RealityDevice14,1"), Some("Mac"), Some("Machine1,1")] {
            assert_eq!(family_of(model), None, "{model:?}");
        }
    }
}
