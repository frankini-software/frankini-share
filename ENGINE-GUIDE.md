<!-- SPDX-License-Identifier: MPL-2.0 -->

# Using the Fraŋkini Share engine

This guide shows how to use the engine from a Rust program of your own: receiving and sending files and texts with
Quick Share, AirDrop through a USB radio, the radio service and its pipe, running the radio service for your own
program, and what the computer can do. Every example below compiles against the source in this repository.

The engine runs on Windows 10 and 11 (x64). It is a work in progress: the API may change between versions.

## What is in the engine

| Crate | Folder | What it does |
|---|---|---|
| `frankini-share-core` | `helper-rust/` | The library a program uses: finding devices, Quick Share (receive and send), AirDrop, the rules every transfer follows, and safe file names. |
| `frankini-share-radio` | `radio-service/` | The radio service: a Windows service that owns the USB radios and runs AWDL. Its library holds the pipe protocol and a client for it. |
| `frankini-radio` | `crates/frankini-radio/` | A user-space driver (WinUSB) for the supported Realtek and AICSemi USB sticks and the ESP32 radio board. The radio service uses it. |
| `frankini-airdrop` | `crates/frankini-airdrop/` | AWDL on the USB radio, and AirDrop's receiver and sender over it. The core uses its AirDrop part; the radio service uses its AWDL part. |
| (firmware) | `firmware/esp32/` | Firmware that turns an ESP32-C5 board into a Wi-Fi radio for the PC. Built with ESP-IDF, not with Cargo. |

A program normally depends on `frankini-share-core` alone. It talks to the radio service through the core when it
uses AirDrop; it needs `frankini-share-radio` directly only to speak to the service itself.

## Adding the core to a project

The crates are **not published on crates.io**. Use a git dependency on this repository, or a path to a copy of it.

The core uses a modified copy of Owly's `owly-airdrop` crate, kept in `third_party/owly-airdrop`. This repository
selects it with a `[patch]` section, and Cargo applies `[patch]` only from the top-level project, so your
`Cargo.toml` needs the same section.

With git:

```toml
[dependencies]
frankini-share-core = { git = "https://github.com/frankini-software/frankini-share" }
tokio = { version = "1", features = ["rt-multi-thread", "macros", "signal", "sync"] }

[patch."https://github.com/t4t5/owly"]
owly-airdrop = { git = "https://github.com/frankini-software/frankini-share" }
```

With a path, for a copy of the repository next to your project:

```toml
[dependencies]
frankini-share-core = { path = "../frankini-share/helper-rust" }
tokio = { version = "1", features = ["rt-multi-thread", "macros", "signal", "sync"] }

[patch."https://github.com/t4t5/owly"]
owly-airdrop = { path = "../frankini-share/third_party/owly-airdrop" }
```

The radio service's client example, and the example of a program with a service of its own, also need
`frankini-share-radio`:

```toml
frankini-share-radio = { path = "../frankini-share/radio-service", default-features = false }
```

`default-features = false` leaves out the parts that only the radio service itself runs (the stick driver, AWDL and
the service's machine code).

## The runtime

Everything runs on a Tokio runtime, multi-threaded, with I/O and time enabled. `#[tokio::main]` gives one. The core
starts its own tasks on the runtime it is called from (`Receiver::start`, `Discovery::start`, `AirDrop::start`), so
call these from inside the runtime and keep it running for as long as they are in use.

## What the computer can do

`caps::probe` checks each transport and says whether it is available, unavailable, or unknown, with a reason:

```rust
use frankini_share_core::caps::{self, Status};

fn main() {
    for capability in caps::probe().capabilities {
        let mark = match capability.status {
            Status::Available => "yes",
            Status::Unavailable => "no",
            Status::Unknown => "?",
        };
        println!("{:?}: {mark} ({})", capability.transport, capability.reason);
    }
}
```

The transports (`caps::Transport`) are `QuickShareLan` (a route to a local network), `Bluetooth` (the PC's radio is on,
off, disabled or missing), and `AirDropAwdl`: available when the radio service is reachable and has a stick in use that
can run AWDL, unavailable otherwise, with the reason. The look at the service takes at most `caps::SERVICE_LOOK`
(1.5 s). `caps::probe_on(pipe, awdl_up)` looks at a service registered under another pipe name; `awdl_up` is whether a
session that runs AirDrop has `awdl0` up (`Some(true)` answers without asking). A program that asks again and again
keeps a `caps::Prober` (`Prober::new()`, or `Prober::on(pipe)`) and calls its `probe(awdl_up)`: the service's answer is
kept for `caps::SERVICE_KEPT` (3 s), and only one look at it runs at a time.
`AirDropWifiAware` and `QuickShareWifiDirect` have no probe yet.

## Receiving with Quick Share

`quickshare::receiver::Receiver::start` makes the computer visible to phones (on the local network by mDNS, and over
Bluetooth) and returns the receiver with a channel of `Update`s. Every offer waits for an answer; nothing is written
to disk before it is accepted.

```rust
use std::sync::Arc;

use frankini_share_core::inbox::FileDates;
use frankini_share_core::quickshare::coexist;
use frankini_share_core::quickshare::receiver::{Advertisements, Bluetooth, Config, Receiver, Update};
use frankini_share_core::quickshare::stick_ble::StickBle;
use frankini_share_core::transfer::{Decision, Limits, Outcome, Timeouts};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let download_dir = std::env::current_dir()?.join("received");
    std::fs::create_dir_all(&download_dir)?;

    let config = Config {
        device_name: "My PC".into(),
        download_dir,
        file_dates: FileDates::Modified,
        bluetooth: Bluetooth::Classic,
        advertisements: Advertisements::default(),
        limits: Limits::default(),
        timeouts: Timeouts::default(),
        announce: true,
        identity_file: None,
        identity: None,
        other_service: Arc::new(coexist::other_service),
        visible_for: None,
        // The stick's Bluetooth of the installed radio service, when it has one in use: a second BLE medium.
        stick: Some(StickBle::shared(&tokio::runtime::Handle::current())),
    };
    let (receiver, mut updates) = Receiver::start(config).await?;

    loop {
        let update = tokio::select! {
            update = updates.recv() => match update {
                Some(update) => update,
                None => break,
            },
            _ = tokio::signal::ctrl_c() => break,
        };
        match update {
            Update::Offer { offer, transport } => {
                println!(
                    "{} offers {} file(s) and {} text(s) over {transport:?}, code {:?}",
                    offer.sender.name,
                    offer.files.len(),
                    offer.texts.len(),
                    offer.verification_code,
                );
                receiver.respond(&offer.transfer_id, Decision::Accept);
            }
            Update::Progress { bytes_done, bytes_total, .. } => println!("{bytes_done} / {bytes_total}"),
            Update::Text { text, .. } => println!("text: {}", text.text),
            Update::Done { outcome: Outcome::Completed { saved }, .. } => {
                for file in saved {
                    println!("saved {}", file.path.display());
                }
            }
            Update::Done { outcome, .. } => println!("ended: {outcome:?}"),
            Update::Log(line) => eprintln!("{line}"),
            _ => {}
        }
    }
    drop(receiver);
    Ok(())
}
```

### The configuration

- `device_name`: the name phones list, cut to what the protocol carries.
- `download_dir`: where received files go. It must exist.
- `file_dates`: `FileDates::Modified` gives each file the sender's modification time; `ModifiedAndCreated` sets the
  creation time too.
- `bluetooth`: `Bluetooth::Classic` serves phones over Bluetooth classic (RFCOMM) as well as the network, and sends
  no connectable GATT advertisement; `Bluetooth::LowEnergyOnly` offers a connectable Bluetooth LE advertisement with no
  RFCOMM service and no adapter address, so the phone connects over GATT.
- `advertisements`: which Bluetooth LE advertisements go out; the default sends both.
- `limits` (`transfer::Limits`): the most files, the largest file and the largest total an offer may have.
- `timeouts` (`transfer::Timeouts`): how long the user has to answer an offer, and how long a transfer may stall.
- `announce`: `false` announces nothing and only listens on a TCP port (for tests).
- `identity_file` or `identity`: keep the endpoint identity, so that phones see the same computer after a restart
  instead of a second one. `Receiver::identity()` returns the identity to pass to the next start.
- `other_service`: a function that names another Quick Share program running on the computer, if any.
  `quickshare::coexist::other_service` is the built-in one. While another one runs, the receiver leaves Bluetooth to it
  and works on the network only.
- `visible_for`: how long the computer stays visible; `None` means until it is stopped. A transfer in progress is never
  cut when the time is up.
- `stick`: the stick's Bluetooth through the radio service, a second BLE medium for phones. `StickBle::shared(&handle)`
  uses the installed service; `StickBle::start(&handle, stick_ble::GATT_NAME, stick_ble::connect_to(pipe))` a service
  registered under another pipe name. Its service also opens the firewall for a hotspot this computer hosts for a
  phone. `None` uses no stick.

### Updates

- `Offer { offer, transport }`: someone wants to send. `offer.sender` (name, model, kind) is what the sender claims
  about itself, unchecked: show it as text, never act on it. `offer.files` and `offer.texts` list what comes, and
  `offer.verification_code` is the code to compare with the sender's screen.
- `Progress`, `Medium` (what carries the data: Bluetooth, Bluetooth LE or the local network), `Text` (a text that
  arrived whole).
- `AwaitingDestination`: everything arrived for a transfer accepted with `Decision::AcceptThenChoose`.
- `Done { transfer_id, outcome }`: the last update of every transfer, exactly once. `Outcome` is `Completed { saved }`,
  `Rejected`, `NotEnoughSpace`, `Cancelled` or `Failed(reason)`.
- `Status`: what the receiver offers changed (another Quick Share program came or went, the networks changed).
- `Log(line)`: a line for your log.

### Answering offers

`receiver.respond(transfer_id, decision)` answers an offer and returns `false` if there is no such offer any more. The
decisions (`transfer::Decision`) are:

- `Accept`: receive into the download folder;
- `AcceptThenChoose`: receive now and choose the folder later, with `receiver.set_destination(transfer_id, folder)` or
  `receiver.use_default_destination(transfer_id)`;
- `Reject`.

An offer that gets no answer within `Timeouts::offer` is rejected. Only one transfer runs at a time; a second offer
during a transfer is refused as busy. `receiver.cancel(transfer_id).await` cancels an offer or a transfer in progress.

### Where files land

Received data is written to a private staging folder, `.frankini-share-incoming`, inside the download folder, and moved
into the download folder only when the whole transfer succeeded. A failed or cancelled transfer leaves nothing behind,
and what an interrupted run left there more than a day ago is cleared at the next start. The names a sender gives are reduced to safe file
names (`inbox::sanitize_file_name`), an existing file is never overwritten, and on Windows every received file is
marked as downloaded from another computer, as a browser download is. Texts are held in memory and never written to
disk.

### Visibility and stopping

`receiver.set_visible_for(Some(duration)).await` changes how long the computer stays visible;
`receiver.is_visible()`, `receiver.is_busy()` and `receiver.status()` tell what it does now. `receiver.stop()` hides the
computer and lets conversations that already run finish. Dropping the receiver stops it. Before your program exits,
`receiver.finish_held(limit).await` moves a transfer that still waits for its destination into the download folder.

## Sending with Quick Share

Sending has three steps: find the device, open a connection to it, and run `quickshare::sender::send_content` (files and
texts) or `quickshare::sender::send` (files only) on that connection.

### Over the local network

`quickshare::discovery::Discovery::start` browses the local network and reports `Found`, `Updated` and `Lost` events.
A phone appears while its share screen is open and it is visible to this computer. Browsing stops when the
`Discovery` is dropped.

```rust
use std::path::Path;

use frankini_share_core::quickshare::discovery::{self, Discovery};
use frankini_share_core::quickshare::sender::{self, Config, Content, Event, LocalFile, OutgoingText, Outcome};
use frankini_share_core::transfer::{Medium, TextKind};
use tokio::sync::{mpsc, watch};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let path = std::env::args().nth(1).ok_or("usage: send <file>")?;

    // Wait for the first device that announces itself on the local network.
    let (found_tx, mut found) = mpsc::unbounded_channel();
    let _discovery = Discovery::start(found_tx)?;
    let device = loop {
        match found.recv().await {
            Some(discovery::Event::Found(device)) => break device,
            Some(_) => continue,
            None => return Err("discovery ended".into()),
        }
    };
    println!("sending to {}", device.name.as_deref().unwrap_or(&device.host));

    let stream = sender::connect(&device.addresses, device.port).await?;
    let config = Config::new("My PC", Medium::WifiLan)?;
    let content = Content {
        files: vec![LocalFile::open(Path::new(&path)).await?],
        texts: vec![OutgoingText {
            kind: TextKind::Url,
            title: "https://example.com".into(),
            text: "https://example.com".into(),
            sensitive: false,
        }],
    };

    let (events_tx, mut events) = mpsc::unbounded_channel();
    let (confirm, confirmed) = watch::channel(false);
    let (cancel, cancelled) = watch::channel(false);
    let send = tokio::spawn(sender::send_content(stream, config, content, events_tx, confirmed, cancelled));
    while let Some(event) = events.recv().await {
        match event {
            Event::Pin(pin) => {
                println!("PIN to compare: {pin}");
                // A program with an interface asks its user here, and cancels when the PIN is another one.
                let _ = confirm.send(true);
            }
            Event::Progress { sent, total, .. } => println!("{sent} / {total}"),
            other => println!("{other:?}"),
        }
    }
    drop(cancel);

    match send.await?? {
        Outcome::Completed => println!("delivered"),
        Outcome::Refused(why) => println!("refused: {why:?}"),
        Outcome::Cancelled { by_peer } => println!("cancelled (by the phone: {by_peer})"),
        Outcome::NotConfirmed => println!("the PIN was not confirmed in time"),
        Outcome::NoFasterPath => println!("no way from Bluetooth LE to Wi-Fi"),
    }
    Ok(())
}
```

- `LocalFile::open` reads a file's name, size, type and date. Set its `folder` to tell the phone the file belongs to a
  folder (`Photos/2024`).
- `OutgoingText` sends a note (`TextKind::Text`), a link (`Url`), an address (`Address`) or a phone number (`Phone`),
  up to one megabyte. `sensitive: true` tells the phone it is a secret, such as a password.
- `Config::new(name, medium)` gives a fresh identity for one send. Its public fields can be changed before the send:
  `hotspots: false`, for example, never moves the computer's Wi-Fi onto the phone's hotspot during a send that started
  over Bluetooth, and `leaves_ble: true` ends a send over Bluetooth LE that finds no way to Wi-Fi, before any of its
  content goes, as `Outcome::NoFasterPath` (for a program that can then send over Bluetooth classic, many times faster).
- `Event`s: `Pin` (the code to compare with the phone), `WaitingForAnswer`, `WaitingForConfirmation`, `Accepted`,
  `Medium`, `OnNetwork` (the address a phone moved the send to), `Progress` and `Log`. The channel closes when the send ends.
- Setting the first watch channel to `true` (`confirm.send(true)`) says that the PIN is the one the phone shows. Files
  and texts go out only after that and after the phone's accept, in either order; names and sizes go before, since the
  phone shows its PIN with them. Another device can announce itself under the phone's name, and only the PIN tells them
  apart. Once the phone has accepted, the send waits 100 seconds for it and then ends as `Outcome::NotConfirmed`.
- Setting the second one to `true` (`cancel.send(true)`) cancels the send.

### Over Bluetooth

`quickshare::rfcomm::connect` opens a Bluetooth classic connection to a phone whose 48-bit address is known, for
example a phone paired with the computer (`rfcomm::paired_phones`). The send itself is the same; over Bluetooth the
phone may move the transfer to the local network or its hotspot on the way.

```rust
use frankini_share_core::quickshare::rfcomm;
use frankini_share_core::quickshare::sender::{self, Config, Event, LocalFile, Outcome};
use frankini_share_core::transfer::Medium;
use tokio::sync::{mpsc, watch};

/// Sends `files` over Bluetooth classic to the first phone paired with this computer.
async fn send_to_paired_phone(files: Vec<LocalFile>) -> Result<Outcome, Box<dyn std::error::Error + Send + Sync>> {
    let phones = rfcomm::paired_phones().await;
    let (name, address) = phones.first().ok_or("no paired phone")?;
    println!("sending to {name}");

    let stream = rfcomm::connect(*address).await?;
    let config = Config::new("My PC", Medium::Bluetooth)?;
    let (events, mut reports) = mpsc::unbounded_channel();
    let (confirm, confirmed) = watch::channel(false);
    let (_cancel, cancelled) = watch::channel(false);
    tokio::spawn(async move {
        while let Some(event) = reports.recv().await {
            println!("{event:?}");
            // The PIN is compared here, as over the local network.
            if matches!(event, Event::Pin(_)) {
                let _ = confirm.send(true);
            }
        }
    });
    Ok(sender::send(stream, config, files, events, confirmed, cancelled).await?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let path = std::env::args().nth(1).ok_or("usage: send_bluetooth <file>")?;
    let file = LocalFile::open(std::path::Path::new(&path)).await?;
    println!("{:?}", send_to_paired_phone(vec![file]).await?);
    Ok(())
}
```

Other building blocks for finding and reaching phones over Bluetooth:

- `quickshare::scan::start()` listens to Bluetooth LE advertisements and returns a `Scanner` (scanning stops when it is
  dropped) with a channel of `Sighting`s; `sighting.quick_share()` reads the advertisement of a phone that is ready to
  receive.
- `quickshare::medium::adapter_beacon(kind)` sends the beacon that wakes phones on their receiving screen, until the
  returned advertiser is dropped.
- `quickshare::gatt_client::connect(address, log)` opens Quick Share's Bluetooth LE connection to a phone heard by the
  scanner, for `sender::send` like the other connections.

## AirDrop

A PC's own Wi-Fi cannot run AWDL, Apple's peer-to-peer link that AirDrop uses. AirDrop therefore needs:

- the **radio service** installed and running (see "The radio service" below, and "Running the radio service for
  your own program" for a service of your program's own);
- a **supported USB radio** taken by the service: a Realtek RTL8812BU stick (such as the TP-Link Archer T3U v1) or
  RTL8851BU stick (such as the TP-Link Archer TX10UB Nano or the Mercusys MA60XNB) or an AICSemi AIC8800D80 stick (such
  as the Tenda U11, whose firmware files are its maker's and not included here), with which AirDrop has been seen
  working, or an ESP32-C5 board with the firmware in `firmware/esp32`, with which AirDrop is still being tested.

The service runs AWDL on the radio and creates the `awdl0` network interface. The core does the rest in your process:
the announcement, the TLS connection and the files.

`airdrop::AirDrop::start` connects to the installed service and keeps the connection, reconnecting when it is lost.
Offers come on the same kind of `Update` channel as Quick Share's (`airdrop::Updates`, from
`airdrop::updates_channel`), with the transport `AirDropAwdl`, and so does AirDrop's log; the devices it lists and the
steps of its sends come as `airdrop::Event`s on a callback.

```rust
use std::path::PathBuf;
use std::sync::Arc;

use frankini_share_core::airdrop::{self, AirDrop, Content, Ended, Event, Events, MediaFormats, ReceiveWant, Update};
use frankini_share_core::inbox::FileDates;
use frankini_share_core::transfer::Decision;
use tokio::sync::mpsc;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let to_send = std::env::args().nth(1).map(PathBuf::from);
    let download_dir = std::env::current_dir()?.join("received");
    std::fs::create_dir_all(&download_dir)?;

    // Offers and the log arrive as receiver updates; devices and sends arrive as events.
    let (updates_tx, mut updates) = airdrop::updates_channel();
    let (events_tx, mut events) = mpsc::unbounded_channel::<Event>();
    let sink: Events = Arc::new(move |event| {
        let _ = events_tx.send(event);
    });
    let air = AirDrop::start(&tokio::runtime::Handle::current(), sink, updates_tx);

    air.receive(Some(ReceiveWant {
        name: "My PC".into(),
        download_dir,
        file_dates: FileDates::Modified,
        media: MediaFormats::Compatible,
        identity_dir: None,
    }));
    air.discover(to_send.is_some());

    let mut sent = false;
    loop {
        tokio::select! {
            Some(update) = updates.recv() => match update {
                Update::Offer { offer, .. } => {
                    println!("{} offers {} file(s)", offer.sender.name, offer.files.len());
                    air.respond(&offer.transfer_id, Decision::Accept);
                }
                Update::Done { transfer_id, outcome } => println!("{transfer_id}: {outcome:?}"),
                Update::Log(line) => eprintln!("{line}"),
                _ => {}
            },
            Some(event) = events.recv() => match event {
                Event::PeerFound(peer) => {
                    println!("found {} ({})", peer.name, peer.kind());
                    if let (false, Some(path)) = (sent, &to_send) {
                        match air.send("My PC".into(), &peer.id, Content::Files(vec![path.clone()])) {
                            Ok(transfer_id) => println!("send {transfer_id} started"),
                            Err(error) => eprintln!("not sent: {error}"),
                        }
                        sent = true;
                    }
                }
                Event::PeerLost { id } => println!("{id} is gone"),
                Event::State { transfer_id, state } => println!("{transfer_id}: {}", state.name()),
                Event::Progress { transfer_id, bytes_done, bytes_total } => {
                    println!("{transfer_id}: {bytes_done} / {bytes_total}")
                }
                Event::Done { transfer_id, ended: Ended::Failed(why) } => eprintln!("{transfer_id} failed: {why}"),
                Event::Done { transfer_id, ended } => println!("{transfer_id}: {ended:?}"),
                _ => {}
            },
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    air.shutdown().await;
    Ok(())
}
```

- `air.receive(Some(want))` receives with that name and folder; `air.receive(None)` stops receiving.
  `ReceiveWant::media` asks the sender for photos and videos in their original formats (`MediaFormats::Original`, such
  as HEIC) or in widely supported ones (`Compatible`); `airdrop::MediaFormats` is the AirDrop crate's, re-exported.
  `identity_dir` keeps the TLS identity between runs; `None` makes a new one for each run.
- `air.discover(true)` lists the Apple devices nearby while it is on.
- `air.respond`, `air.cancel`, `air.set_destination`, `air.use_default_destination` and `air.finish_held` work as the
  Quick Share receiver's do.
- `air.send(name, peer_id, content)` sends `Content::Files(paths)` or `Content::Links(urls)` to a listed device and
  returns its transfer id at once. It fails with an `airdrop::SendError`: `PeerGone` when the device is no longer
  listed, `Busy` when `airdrop::MAX_SENDS` sends already run, `Internal` when no transfer id could be made.
- `air.link_up()` says whether `awdl0` is up; `air.shutdown().await` ends AirDrop cleanly, within
  `airdrop::SHUTDOWN_WITHIN`.
- `AirDrop::start_with(&handle, events, updates, airdrop::radio::service_on(pipe))` reaches a radio service registered
  under another pipe name.

The events (`airdrop::Event`):

| Event | Fields |
|---|---|
| `PeerFound(Peer)`, `PeerUpdated(Peer)` | `Peer`: `id`, `name` and `model` (cleaned), `kind()`: `phone`, `tablet`, `computer` or `unknown` |
| `PeerLost` | `id` |
| `State` | `transfer_id`, `state`: `SendState::Connecting`, `Waiting` (the receiver's user decides), `Sending` |
| `Medium` | `transfer_id`, `medium`: `Medium::Awdl` |
| `Progress` | `transfer_id`, `bytes_done`, `bytes_total`, at most every tenth of a second and once with all of them |
| `Done` | `transfer_id`, `ended`: `Ended::Delivered`, `Declined` (or no answer in time), `Cancelled` or `Failed(reason)` |

Every send ends with exactly one `Done`. What a receiver says about itself and a failure's reason are cleaned before
they are told.

## The radio service

The radio service (`frankini-share-radio`) is the only part of the engine that runs with high rights. It binds the
supported USB radios to the engine's driver, drives the ones it has taken, runs AWDL on one of them and creates
`awdl0`. AirDrop itself (mDNS, TLS, HTTP, the files) runs unprivileged, in the program that uses the core.

The service listens on the local named pipe `\\.\pipe\frankini-share-radio` (`protocol::PIPE_NAME`). Remote clients are
refused, and the pipe must be owned by LocalSystem: `pipe::connect` checks this before it returns.

### A client

`client::Client::start` reads the service's greeting, checks the protocol version, and returns the client, the
greeting and a channel of events. The client has a typed method for each request (`adapters_list`, `adapters_take`,
`awdl_status`, `awdl_start`, `ble_open`, `wlan_join`, `update_begin` and the others), each with the time it may take
and returning the protocol's types; `client.request(method, params, timeout)` sends any request as JSON.

```rust
use std::time::Duration;

use frankini_share_radio::client::Client;
use frankini_share_radio::pipe::{self, ServerCheck};
use frankini_share_radio::protocol::{AdapterId, ErrorCode, PIPE_NAME};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let pipe = pipe::connect(PIPE_NAME, ServerCheck::LocalSystem)?;
    let (client, hello, mut events) = Client::start(pipe).await?;
    println!("radio service {} ({})", hello.service_version, hello.backend);

    match client.adapters_list(Duration::from_secs(5)).await {
        Ok(adapters) => {
            for adapter in &adapters {
                println!("{} {}: {:?}", adapter.id, adapter.name, adapter.state);
            }
            // A stick that is free or on its Windows driver can be taken (the console's user only).
            if let Some(id) = adapters.first().and_then(|a| AdapterId::parse(&a.id)) {
                if let Err(error) = client.adapters_take(&id, Duration::from_secs(60)).await {
                    eprintln!("not taken: {:?}: {}", error.code, error.message);
                }
            }
        }
        Err(error) => eprintln!("{:?}: {}", error.code, error.message),
    }

    match client.awdl_start(Some(44), Duration::from_secs(60)).await {
        Ok(status) => println!("AWDL: {:?} on interface {:?}", status.state, status.interface_index),
        Err(error) if error.code == ErrorCode::NotTaken => eprintln!("no stick is in use"),
        Err(error) => eprintln!("{:?}: {}", error.code, error.message),
    }

    while let Some((name, data)) = events.recv().await {
        println!("{name}: {data}");
    }
    Ok(())
}
```

`pipe::connect` fails with `ErrorKind::NotFound` when the service is not running. When the connection ends, waiting
requests fail with `unavailable` and the event channel closes. An answer of a shape the method does not expect fails
with `internal`. A service registered under another pipe name is reached by that name in place of `PIPE_NAME`.

### The protocol

One UTF-8 JSON object per line, at most 64 KiB (`protocol::MAX_LINE`):

```json
{"kind":"event","event":"hello","data":{"protocol":1,"serviceVersion":"0.1.0","backend":"system"}}
{"kind":"request","id":1,"method":"adapters.take","params":{"id":"a-0123456789abcdef"}}
{"kind":"response","id":1,"ok":true,"result":{"adapters":[]}}
{"kind":"response","id":2,"ok":false,"error":{"code":"notTaken","message":"..."}}
```

The service parses requests strictly: unknown fields and unknown values are refused. Requests that change something
are carried out one after another, in the order asked, so their responses may come after those of later requests;
match responses by `id` (`Client` does this). A client may send 20 requests at once and 10 a second after that.

The main requests (the full list is `protocol::Call`):

| Method | Parameters | Answer |
|---|---|---|
| `adapters.list` | none | `{"adapters": [Adapter]}` |
| `adapters.take` | `id` | the adapters, with this one taken by the service |
| `adapters.release` | `id` | the adapters, with this one given back to Windows |
| `awdl.status` | none | `AwdlStatus` |
| `awdl.start` | `channel` (6, 44 or 149; 44 when left out) | `AwdlStatus` |
| `awdl.stop` | none | `AwdlStatus` |
| `awdl.peers` | none | `{"peers": [{"mac", "rssi"}]}` |
| `log.recent` | none | `{"lines": [LogLine]}` |
| `ble.status` | none | `BleStatus` |

An `Adapter` has an opaque `id` (`a-` and 16 hexadecimal digits), a `name`, a `model`, its `parts` (`wifi`,
`bluetooth`), and a `state`: `ours` (taken by the service), `windows`, `free` or `unplugged`. `AwdlStatus` has a
`state` (`off`, `starting`, `on`, `failed`) and, once AWDL runs, the adapter, the channel, and `awdl0`'s interface
index and IPv6 link-local address.

Only a client in the session of the user at the console may change sticks or AWDL, or read `awdl.peers` and
`log.recent`; others get `forbidden`.

The events (`(name, data)` on the client's channel):

| Event | Data |
|---|---|
| `adapters.changed` | `{"adapters": [Adapter]}` |
| `adapter.found` | an `Adapter` that was plugged in |
| `awdl.status` | `AwdlStatus` |
| `awdl.peers` | `{"peers": [...]}`, the whole list each time |
| `ble.status` | `BleStatus` |
| `log` | `LogLine`: `at` (Unix milliseconds), `level`, `message` |

`log` and `awdl.peers` go only to clients of the console's session, and are dropped rather than queued when a client
does not keep up. The service also has requests for the stick's Bluetooth (`ble.*`), for joining a phone's hotspot
with the stick (`wlan.*`, `hotspot.*`), and for installing updates (`update.*`).

### Error codes

`RpcError` has a `code` (`protocol::ErrorCode`) and a `message`. Branch on the code, never on the message.

| Code | Meaning |
|---|---|
| `invalidRequest`, `unknownMethod` | The request is malformed or names no method. |
| `unknownAdapter`, `unplugged` | No adapter has that id, or it is not plugged in. |
| `notTaken` | The adapter (or, for AWDL, any adapter) is not in use by the service. |
| `busy` | Another change is being made, or too many wait; try again later. |
| `unavailable` | The service cannot do this here, did not answer in time, or the connection ended. |
| `forbidden` | Only a client in the console's session may do this. |
| `rateLimited` | Too many requests in a short time. |
| `driverMissing`, `takeFailed`, `releaseFailed`, `stickNotReady`, `boardNotReady` | Windows did not move the stick to or from the engine's driver, or has not finished listing it. |
| `workerFailed`, `stickTimeout`, `stickFailed`, `interfaceFailed` | AWDL could not be started: the radio did not come up or answer, or `awdl0` could not be made. |
| `peerRefused` | A phone did not take a packet sent over the stick's Bluetooth. |
| `failed`, `internal` | Anything else; the message says why. |

## Running the radio service for your own program

An installed radio service serves only the programs it was registered with. Fraŋkini Share's installer registers
the app and the core of its own folder; your program gets a service of its own the same way, under its own names, so
that it can sit beside Fraŋkini Share's on the same computer. The commands that change the computer (`setup register`,
`setup unregister`, `setup driver-package install`) run in an elevated prompt.

### What a registration holds

- **The two services**: the broker (`--broker`, LocalSystem, the pipe server) and the AWDL worker (`--worker`, its own
  virtual account `NT SERVICE\<worker>`, started by the broker only). Both run `frankini-share-radio.exe`.
- **The pipe** your program connects to (`--pipe`, `\\.\pipe\<name>`), and the broker's private pipe to its worker,
  the same name followed by `-worker`.
- **The data folder** (`--folder`): `%ProgramData%\Frankini\<folder>\Radio`, which only SYSTEM and the administrators
  can open.
- **The product's name** (`--product`): the services' display names and the firewall rules carry it.
- **The clients** (`--client`, once per program): full paths, stored in their long form (`PROGRA~1` as `Program
  Files`). A client is let in only when the full path of its program, read from its process and taken in its long form,
  is exactly one of them, folder and name; it must also run in a user's session, at
  medium integrity or above, outside an AppContainer.
- **The listener** (`--listener`): the client that receives (AirDrop on `awdl0`, Quick Share on a hotspot this
  computer hosts). The broker's firewall rules let only this program in. With one client, it is that client.

A name not given is Fraŋkini Share's. The values are stored in the broker's service key,
`HKLM\SYSTEM\CurrentControlSet\Services\<broker>\Parameters`, which only the administrators and SYSTEM can change; the
worker's key names its broker. Each service reads them when it starts, by the name Windows started it under.

The service's program, and every client, must be out of every user's reach but SYSTEM's, the administrators' and
TrustedInstaller's: the program, its folder and every folder above it. A folder under `C:\Program Files` made by an
elevated installer is; a folder a user made, or one under `C:\` that inherits the drive's "Authenticated Users:
Modify", is not. The commands check this before they change anything, and stop with the path and the reason.

### The files

Build the service from this repository:

```
cargo build --release -p frankini-share-radio
```

and put it in a folder of your program's, such as `C:\Program Files\Example`:

```
C:\Program Files\Example\
  example.exe                      your program (a client)
  frankini-share-radio.exe         the radio service
  radio\
    wintun.dll                     Wintun (wintun.net, amd64), for awdl0
    firmware\rtw89\rtw8851b_fw-1.bin
    firmware\rtw88\rtw8822b_fw.bin
    firmware\rtl_bt\rtl8851bu_fw.bin    the sticks' firmware, from third_party/realtek-firmware
    firmware\LICENCE.rtlwifi_firmware.txt
    driver\frankini-stick.inf      the driver package (below)
    driver\frankini-stick.cat
```

### The driver package

The supported sticks are driven from user space through WinUSB, Windows' own USB driver. The driver package is an
INF that binds their parts to WinUSB, and a catalog that Windows needs signed. The INF also says who may open a stick
bound with it: SYSTEM, the administrators and your worker's service account. Print your worker's SID with:

```
frankini-share-radio sid --worker ExampleAwdl
```

and put it in both `Security` lines of this INF, saved as `radio\driver\frankini-stick.inf` in UTF-16 (Windows reads
an INF as UTF-16 when it starts with the byte-order mark):

```ini
[Version]
Signature   = "$Windows NT$"
Class       = USBDevice
ClassGuid   = {88BAE032-5A81-49f0-BC3D-A4FF138216D6}
Provider    = %Frankini%
CatalogFile = frankini-stick.cat
DriverVer   = MM/DD/YYYY,1.0.0.0   ; your package's date and version
PnpLockdown = 1

[Manufacturer]
%Frankini% = Sticks, NTamd64, NTarm64

[Sticks.NTamd64]
%Wifi.TX10UB%       = Wifi_Install, USB\VID_3625&PID_010B&MI_02
%Bluetooth.TX10UB%  = Bluetooth_Install, USB\VID_3625&PID_010B&MI_00
%Wifi.MA60XNB%      = Wifi_Install, USB\VID_2C4E&PID_0128&MI_02
%Bluetooth.MA60XNB% = Bluetooth_Install, USB\VID_2C4E&PID_0128&MI_00
%Wifi.T3U%          = Wifi_Install, USB\VID_2357&PID_012D

[Sticks.NTarm64]
%Wifi.TX10UB%       = Wifi_Install, USB\VID_3625&PID_010B&MI_02
%Bluetooth.TX10UB%  = Bluetooth_Install, USB\VID_3625&PID_010B&MI_00
%Wifi.MA60XNB%      = Wifi_Install, USB\VID_2C4E&PID_0128&MI_02
%Bluetooth.MA60XNB% = Bluetooth_Install, USB\VID_2C4E&PID_0128&MI_00
%Wifi.T3U%          = Wifi_Install, USB\VID_2357&PID_012D

[Wifi_Install]
Include = winusb.inf
Needs   = WINUSB.NT

[Wifi_Install.Services]
Include = winusb.inf
Needs   = WINUSB.NT.Services

[Wifi_Install.HW]
AddReg = Wifi_AddReg

[Wifi_AddReg]
HKR,,DeviceInterfaceGUIDs,0x10000,"{6E0B6F0A-6D1B-4C5E-9F3B-F5A1C1D2E801}"
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<your worker's SID>)"
HKR,,DeviceIdleEnabled,0x00010001,0
HKR,,DefaultIdleState,0x00010001,0
HKR,,UserSetDeviceIdleEnabled,0x00010001,0
HKR,,SystemWakeEnabled,0x00010001,0

[Bluetooth_Install]
Include = winusb.inf
Needs   = WINUSB.NT

[Bluetooth_Install.Services]
Include = winusb.inf
Needs   = WINUSB.NT.Services

[Bluetooth_Install.HW]
AddReg = Bluetooth_AddReg

[Bluetooth_AddReg]
HKR,,DeviceInterfaceGUIDs,0x10000,"{6E0B6F0A-6D1B-4C5E-9F3B-F5A1C1D2E802}"
HKR,,Security,,"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<your worker's SID>)"
HKR,,DeviceIdleEnabled,0x00010001,0
HKR,,DefaultIdleState,0x00010001,0
HKR,,UserSetDeviceIdleEnabled,0x00010001,0
HKR,,SystemWakeEnabled,0x00010001,0

[Strings]
Frankini          = "Frankini"
Wifi.TX10UB       = "Wi-Fi (TP-Link Archer TX10UB Nano)"
Bluetooth.TX10UB  = "Bluetooth (TP-Link Archer TX10UB Nano)"
Wifi.MA60XNB      = "Wi-Fi (Mercusys MA60XNB)"
Bluetooth.MA60XNB = "Bluetooth (Mercusys MA60XNB)"
Wifi.T3U          = "Wi-Fi (TP-Link Archer T3U)"
```

Keep the provider, `Frankini`: the service knows a stick bound to its driver by it. Keep the interface GUIDs: the
driver opens the sticks by them. Selective suspend stays off (a suspended stick comes back in its driver-CD mode).

Make the catalog with `makecat.exe` from the Windows SDK, from this file saved as `frankini-stick.cdf` beside the INF
(`<folder>` is the `driver` folder's full path):

```
[CatalogHeader]
Name=frankini-stick.cat
ResultDir=<folder>
PublicVersion=0x0000001
EncodingType=0x00010001
CATATTR1=0x10010001:OSAttr:2:10.0
[CatalogFiles]
<hash>frankini-stick.inf=<folder>\frankini-stick.inf
<hash>frankini-stick.infATTR1=0x10010001:File:frankini-stick.inf
```

```
makecat -v frankini-stick.cdf
```

Then choose how the catalog is signed:

- **On each computer (the default).** Ship the catalog unsigned. `setup register` (and `setup driver-package
  install`) signs it at install: an RSA key is made in memory only, a self-signed certificate with only the code
  signing use is made with it, the catalog is signed, and the key is destroyed. The certificate is trusted on that
  computer alone (its Root and Trusted Publishers stores, the Root entry limited to code signing), and it can sign
  nothing else. The package is then staged in the driver store; no stick is bound until your program takes one.
  Fraŋkini Share's installer does this.
- **With your own certificate.** Sign the catalog yourself (`signtool sign /fd SHA256 ... frankini-stick.cat`),
  make sure the computer trusts the certificate as a publisher (in its Trusted Publishers store, or a signature
  Windows trusts by itself), and give `--signed` to `setup register` or `setup driver-package install`: the package is
  staged as it is, and no certificate is made or trusted.

`setup unregister` (and `setup driver-package remove`) takes the package out of the driver store, and the certificate
the computer made, if any, out of both stores.

### Registering

Say what would be done first; `--dry-run` changes nothing:

```
& "C:\Program Files\Example\frankini-share-radio.exe" setup register --broker ExampleRadio --worker ExampleAwdl `
    --pipe \\.\pipe\example-radio --folder Example --product "Example" `
    --client "C:\Program Files\Example\example.exe" --dry-run
```

Then run the same without `--dry-run`. `setup register`:

1. checks this program and every client (above), and that the driver package's INF lets the worker open the sticks
   (each `Security` line allows the worker's SID; `setup driver-package install` and `setup configure` check it too);
2. stops both services, when they exist already and are this program's: they run this program, or hold one of its
   registrations. A service of another program under either name is left as it is, and the command stops: register
   under other names;
3. makes both services, or sets them again: the broker starts with Windows, after the boot (delayed), with its own
   SID in its token and only `SeLoadDriverPrivilege`, `SeCreateGlobalPrivilege` and `SeChangeNotifyPrivilege`, and is
   started again 5 s, 30 s and 5 minutes after a failure; the worker's token is write-restricted to its own SID and
   keeps `SeChangeNotifyPrivilege` alone;
4. stores the registration;
5. prepares the data folder (made empty on a first registration);
6. signs and stages the driver package (or stages it as it is, with `--signed`);
7. starts the broker.

An installer of your own does the same with its own steps: it makes the services with its service table (the broker
`"<folder>\frankini-share-radio.exe" service`, LocalSystem, automatic; the worker `... worker`,
`NT SERVICE\<worker>`, on demand), runs `setup data-folders fresh` (`setup data-folders` on an update), then
`setup configure` with the same options as `register` once the services exist, then
`setup driver-package install`, before the broker starts. On uninstall: `setup stop`, `setup release-all`,
`setup driver-package remove`, `setup data-folders remove`, each with `--broker <name>`, then the services go.

### Your program

Your program connects to its pipe in place of `protocol::PIPE_NAME`:

- the radio client: `pipe::connect(r"\\.\pipe\example-radio", ServerCheck::LocalSystem)`, then `Client::start`;
- AirDrop: `AirDrop::start_with(handle, events, updates, airdrop::radio::service_on(pipe))`;
- Quick Share's Bluetooth on a stick: `StickBle::start(handle, name, stick_ble::connect_to(pipe))`, given to the
  receiver's `Config::stick`;
- the capabilities: `caps::probe_on(pipe, None)`.

```rust
use std::sync::Arc;
use std::time::Duration;

use frankini_share_core::airdrop::{self, AirDrop, Event, Events};
use frankini_share_core::caps;
use frankini_share_radio::client::Client;
use frankini_share_radio::pipe::{self, ServerCheck};

/// The pipe given to `setup register --pipe`.
const PIPE: &str = r"\\.\pipe\example-radio";

#[tokio::main]
async fn main() -> std::io::Result<()> {
    // What this computer can do, AirDrop through this program's own service.
    for capability in caps::probe_on(PIPE, None).capabilities {
        println!("{:?}: {:?} ({})", capability.transport, capability.status, capability.reason);
    }

    // The service itself: refused unless this program is one of the registered clients.
    let (client, hello, _events) = Client::start(pipe::connect(PIPE, ServerCheck::LocalSystem)?).await?;
    println!("radio service {}", hello.service_version);
    match client.adapters_list(Duration::from_secs(5)).await {
        Ok(adapters) => println!("{} stick(s)", adapters.len()),
        Err(error) => eprintln!("{:?}: {}", error.code, error.message),
    }

    // AirDrop, asking this service for AWDL.
    let (updates, _received) = airdrop::updates_channel();
    let events: Events = Arc::new(|event| {
        if let Event::PeerFound(peer) = event {
            println!("found {}", peer.name);
        }
    });
    let air = AirDrop::start_with(&tokio::runtime::Handle::current(), events, updates, airdrop::radio::service_on(PIPE));
    air.discover(true);
    tokio::time::sleep(Duration::from_secs(30)).await;
    air.shutdown().await;
    Ok(())
}
```

A program that is not a registered client gets no greeting: `Client::start` fails.

### Beside Fraŋkini Share

Two registrations share nothing but the sticks. A stick is driven by one service at a time: the one whose program
took it. A stick bound with one product's driver package opens only in the workers that package's INF names; taking
a stick binds it again with the taking service's own package. `setup release-all` (run by
`setup unregister`) gives back to Windows every stick bound to a package of the `Frankini` provider, whichever product
bound it.

### Removing

```
& "C:\Program Files\Example\frankini-share-radio.exe" setup unregister --broker ExampleRadio
```

stops both services, gives the sticks back to Windows, removes the driver package (and the certificate the computer
made for it), the broker's firewall rules and the data folder, then both services with what was stored.

## Logging and errors

The core writes nothing to standard output or standard error, and uses no logging crate: a program may use its own
standard output for something else. It reports what is worth logging as data:

- the Quick Share receiver as `Update::Log(line)`, AirDrop on the same updates channel;
- a send as `sender::Event::Log(line)`;
- the radio service as `log` events and `log.recent`.

What peers say about themselves is cleaned before the core reports it (`peer_text::clean`), and a received text's
content is left out of its `Debug` output, so that a log line cannot carry a password.

Errors:

- `Receiver::start`, `Discovery::start`, `scan::start` and the Bluetooth connects return a `BoxError`
  (`Box<dyn std::error::Error + Send + Sync>`, the core's public alias).
- `sender::send`, `sender::send_content` and `sender::Config::new` return `quickshare::sharing::SharingError`: `Io`,
  `Secure` (the encrypted channel), `Protocol`, `Silent` (the phone stopped answering) or `Transfer`.
- `AirDrop::send` returns `airdrop::SendError` (`PeerGone`, `Busy`, `Internal`); a send that started ends with
  `Event::Done` instead.
- `transfer::TransferError` is what the transfer rules refuse: `Busy`, `TooLarge`, `NotEnoughSpace`,
  `ChecksumMismatch`, `Timeout` and others.
- How a transfer ended is not an error: it is the receiver's `Outcome` in `Update::Done`, or the sender's `Outcome`
  (`Completed`, `Refused`, `Cancelled`, `NotConfirmed`).
- The radio service answers with `RpcError` (above).

## Not available yet

- **Other platforms.** Linux and macOS are not supported yet; Bluetooth, the radio service and the USB radios are
  Windows only.
- **crates.io.** The crates are not published there; use git or a path, as above.
