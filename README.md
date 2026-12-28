<div align="center">
  <img src="assets/logo.png" width="112" height="112" alt="Fraŋkini Share">
  <h1>Fraŋkini Share</h1>
  <p>
    Send files and texts between a Windows PC and the phones nearby: no app on the phone, no cable, no account, no cloud.<br>
    This is the open-source engine of Fraŋkini Share.
  </p>
  <p>
    <a href="https://github.com/frankini-software/frankini-share/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/frankini-software/frankini-share/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/frankini-software/frankini-share/tags"><img alt="Latest release" src="https://img.shields.io/github/v/tag/frankini-software/frankini-share?sort=date&amp;label=release"></a>
    <a href="https://github.com/frankini-software/frankini-share/commits"><img alt="Last commit" src="https://img.shields.io/github/last-commit/frankini-software/frankini-share"></a>
    <a href="LICENSE"><img alt="License: MPL-2.0" src="https://img.shields.io/badge/license-MPL--2.0-brightgreen"></a>
    <img alt="Platform: Windows" src="https://img.shields.io/badge/platform-Windows-0078D6">
    <img alt="Language: Rust" src="https://img.shields.io/badge/language-Rust-B7410E">
    <img alt="Compatible with Quick Share" src="https://img.shields.io/badge/compatible%20with-Quick%20Share-4C8BF5">
    <img alt="Compatible with AirDrop" src="https://img.shields.io/badge/compatible%20with-AirDrop-4C8BF5">
    <img alt="Status: work in progress" src="https://img.shields.io/badge/status-work%20in%20progress-orange">
  </p>
</div>

## What it is

Phones share files with each other in a tap: Android phones with Quick Share, iPhones with AirDrop. A Windows PC is
usually left out. Fraŋkini Share brings these worlds together in one place: a phone sees the PC in its own share
sheet, with no app to install on the phone, and the PC sees the phones around it, so files and texts go both ways
without a cable, an account or a cloud service.

This repository holds the engine that does the work: finding nearby devices, speaking their protocols, moving the
files, and driving the radios. The Fraŋkini Share app is built on top of it.

**Platforms:** Windows only for now. Linux and macOS ports are coming soon.

**Get the app:** [frankini.com/products/share/download](https://frankini.com/products/share/download/)

## Status

This is a work in progress, and more support is to come. ✅ works, 🧪 built and being tested, 🚧 in progress.

### Quick Share (Android)

| What | |
|---|---|
| Being found by phones over the local network (mDNS) and Bluetooth Low Energy | ✅ |
| A phone's first contact over Bluetooth classic (RFCOMM) or the local network | ✅ |
| In the Bluetooth Low Energy mode, a phone's first contact over Bluetooth Low Energy (GATT, Weave), then Wi-Fi | ✅ |
| Finding phones over the local network and Bluetooth Low Energy, and waking phones that are on their receiving screen | ✅ |
| Finding a phone paired with the PC by its Bluetooth classic address, also in "Contacts" mode | ✅ |
| Receiving files over the local network, Bluetooth classic and Bluetooth Low Energy | ✅ |
| Sending files over the local network and Bluetooth classic, also to a paired phone in "Contacts" mode | ✅ |
| Sending over Bluetooth Low Energy, alongside a Bluetooth classic send | 🧪 |
| The same PIN shown on both sides | ✅ |
| Receiving: moving from Bluetooth Low Energy to Wi-Fi on a shared network | ✅ |
| Receiving: moving from Bluetooth classic to Wi-Fi on a shared network | 🚧 |
| Sending: moving to Wi-Fi when the phone offers it | 🚧 |
| No shared network: the phone's hotspot when sending, the PC's own hotspot when receiving | 🧪 |
| The hotspot link on a USB Wi-Fi radio, so the PC keeps its own internet connection | 🧪 |
| A USB radio's Bluetooth Low Energy, for a PC without Bluetooth of its own | 🧪 |
| Receiving a link | ✅ |
| Receiving texts, and sending texts and links | 🧪 |
| Pairing with a phone over Bluetooth, the code compared on both sides | 🧪 |
| A phone paired with the PC over Bluetooth classic is remembered, and its transfers are accepted as from a contact | 🚧 |

### AirDrop (Apple devices; seen with iPhone and iPad)

AirDrop needs one of the [supported USB radios](#supported-hardware). The limit is Windows': its Wi-Fi drivers give
programs no way to run AWDL, Apple's peer-to-peer Wi-Fi link, on the PC's own adapter, so the engine drives a USB radio
itself. AirDrop has been seen working with sticks of three chips: the TP-Link Archer T3U (RTL8812BU), the TP-Link Archer
TX10UB Nano and Mercusys MA60XNB (RTL8851BU), and the Tenda U11 (AIC8800D80); with the ESP32-C5 board it is 🧪.

| What | |
|---|---|
| Being seen by iPhones with AirDrop set to "Everyone for 10 minutes" | ✅ |
| Receiving an offer from an iPhone | ✅ |
| Asking an iPhone to receive | ✅ |
| Complete transfers in both directions with an iPhone, on the TP-Link Archer T3U and TX10UB Nano | ✅ |
| Complete transfers in both directions with an iPad, on the TP-Link Archer TX10UB Nano and the Tenda U11 | ✅ |
| The Mercusys MA60XNB (the same chip as the TX10UB Nano) | ✅ |
| Following the Apple devices to the channel they use (files sent and received on 44 and 149) | ✅ |
| Files on channel 6 | 🧪 |
| Sending to an iPhone with the Tenda U11 | 🧪 |
| AirDrop with the ESP32-C5 board | 🧪 |
| AirDrop's "Contacts Only" mode | not supported (it needs Apple's own identity certificates) |

### USB radios

Our own user-space driver for the supported Realtek and AICSemi sticks (Wi-Fi, and Bluetooth on the sticks that have it),
and firmware that makes an ESP32-C5 board a Wi-Fi radio for the PC. More radios and drivers are to come.

### Known limits

- With Google's Quick Share app running on the same PC, the engine leaves Bluetooth to it and receives over the local network only: a phone's Bluetooth connection cannot say which of the two apps it meant. Samsung's Quick Share for Windows is not detected yet.
- Bluetooth classic sends go one at a time.
- Several items in one send are still being tested.

## How it works

### Quick Share

- **Being found.** The PC announces itself on the local network (mDNS) and over Bluetooth Low Energy, with its name in
  the advertisement. In the default mode it offers Quick Share's Bluetooth classic service (RFCOMM); in the Bluetooth
  Low Energy mode, and on a USB radio's Bluetooth Low Energy, it offers a connectable Bluetooth Low Energy GATT service
  instead. Either way a phone can reach it with or without a shared network. When Google's Quick Share app runs on
  the same PC, the engine leaves Bluetooth to it and is found over the local network only.
- **Finding phones.** The engine browses the local network, listens to Bluetooth Low Energy advertisements, sends the
  short beacon that makes phones on their receiving screen announce themselves, and asks phones paired with the PC
  directly over Bluetooth classic by their address.
- **The connection.** The first contact runs over the local network (TCP) or over Bluetooth classic (RFCOMM). In the
  Bluetooth Low Energy mode it runs over Bluetooth Low Energy (GATT, with Google's Weave packets), and the transfer
  then moves to Wi-Fi. Both sides then run Google's Nearby Connections protocol: a UKEY2 handshake gives them a shared
  key and a short PIN to compare, and everything after it is encrypted.
- **Moving to Wi-Fi.** Bluetooth is slow, so a transfer moves to Wi-Fi when it can: to the local network when both
  sides share one; otherwise to a hotspot, the phone's when the PC sends and the PC's own when it receives (a Wi-Fi
  Direct group in its legacy mode, as Google's Windows app does). A USB Wi-Fi radio can join the phone's hotspot in
  place of the PC's adapter, so the PC stays on its own network.

### AirDrop

- **The link.** AirDrop runs over AWDL, Apple's peer-to-peer Wi-Fi link. The engine drives a USB Wi-Fi radio directly,
  runs AWDL on it, and gives Windows a network interface for it (awdl0).
- **Being found and finding.** On awdl0 the engine announces AirDrop's service (mDNS) and browses for Apple devices;
  a Bluetooth Low Energy advertisement tells nearby iPhones to open AWDL. Each device found is asked for its name
  (AirDrop's `/Discover`).
- **The transfer.** AirDrop's own HTTPS exchange runs over awdl0, as on a Mac: the offer (`/Ask`), the answer, then
  the files (`/Upload`).

### The radio service

A small Windows service owns the USB radios and lends them to programs over a local named pipe, so the program that
uses them needs no administrator rights. AWDL runs in a separate service account with only the rights it needs.

## What is in this repository

| Folder | What it is |
|---|---|
| [`helper-rust/`](helper-rust) | The core library (`frankini-share-core`): discovery, the Quick Share protocol (Nearby Connections, UKEY2), AirDrop, transfers and the inbox. |
| [`radio-service/`](radio-service) | The radio service (`frankini-share-radio`): a Windows service that owns the USB radios and answers over a local named pipe; the library holds the pipe protocol and its client. |
| [`crates/frankini-radio/`](crates/frankini-radio) | A user-space driver (WinUSB) for Realtek and AICSemi USB Wi-Fi/Bluetooth sticks and for the ESP32 radio board. |
| [`crates/frankini-airdrop/`](crates/frankini-airdrop) | AWDL on the USB radio, and AirDrop over it. |
| [`firmware/esp32/`](firmware/esp32) | Firmware that turns an ESP32-C5 board into a Wi-Fi radio for the PC. |
| [`third_party/`](third_party) | Material from other projects, with its licences and origin ([`third_party/README.md`](third_party/README.md)). |

Everything here is under the Mozilla Public License 2.0, except `third_party/` (each project's own licence) and the
logo in `assets/`.

The Fraŋkini Share app (its window, tray, pages, translations and installer) is not part of this repository. It uses
this engine as any other program could.

**Using the engine from your own program:** see [`ENGINE-GUIDE.md`](ENGINE-GUIDE.md).

## Building

You need Windows 10 or 11 (x64) and Rust (stable, through [rustup](https://rustup.rs)). The Protocol Buffers
definitions are compiled by the build itself, so no `protoc` is needed.

```
cargo build --workspace
cargo test --workspace
```

**ESP32 board (do it yourself).** An ESP32-C5 board is a supported radio for makers and tinkerers: a cheap board
and an antenna instead of a USB stick. Its firmware is not part of the Rust build: it is built and flashed with
Espressif's [ESP-IDF](https://github.com/espressif/esp-idf) v5.5, as
[`firmware/esp32/README.md`](firmware/esp32/README.md) explains.

## Supported hardware

The PC's own Wi-Fi and Bluetooth are enough for Quick Share. AirDrop needs one of these USB radios:

| Radio | Chip | Used for |
|---|---|---|
| USB stick, e.g. TP-Link Archer TX10UB Nano or Mercusys MA60XNB | Realtek RTL8851BU (Wi-Fi 6 and Bluetooth) | Wi-Fi and Bluetooth through the driver in `crates/frankini-radio`; AirDrop seen working |
| USB stick, e.g. TP-Link Archer T3U (v1) | Realtek RTL8812BU (RTL8822B, Wi-Fi 5) | Wi-Fi through the same driver; AirDrop seen working |
| USB stick, e.g. Tenda U11 | AICSemi AIC8800D80 (Wi-Fi 6 and Bluetooth) | Wi-Fi and Bluetooth through the same driver; AirDrop seen working; its firmware is not included here |
| ESP32-C5 board, e.g. Seeed XIAO ESP32-C5 (do it yourself) | Espressif ESP32-C5 (dual-band Wi-Fi 6) | a Wi-Fi radio over USB, with `firmware/esp32`; AirDrop 🧪 |

The Realtek sticks are given their firmware from `third_party/realtek-firmware` at every start. The AIC8800D80 needs its
maker's firmware files, which are not part of this repository: without them that stick cannot be used. Other
sticks with these chips are in the driver's list by their USB ids, though not every model has been tested. Product names are given only to
say which hardware the driver was written for; the project is not affiliated with their makers.

## Licences

- This project: [Mozilla Public License 2.0](LICENSE). Each source file says so in its `SPDX-License-Identifier` line.
- Third-party material: see [`NOTICE`](NOTICE) and [`third_party/README.md`](third_party/README.md). Rust libraries
  keep their own licences, those of the crates in `Cargo.lock`.
- The name "Fraŋkini" and the logo are trademarks of Frankini and are not covered by the MPL-2.0: see the [trademark policy](https://frankini.com/policies/trademark).

## Security

Please do not report security problems in public issues. See [`SECURITY.md`](SECURITY.md).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md).

Changelog: [`CHANGELOG.md`](CHANGELOG.md)

## Disclaimer

Fraŋkini Share is an independent project. It is not affiliated with, endorsed by or sponsored by Google, Samsung or
Apple. Quick Share and AirDrop are trademarks of their respective owners and are named only to say what this software
interoperates with.