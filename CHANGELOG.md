<!-- SPDX-License-Identifier: MPL-2.0 -->

# Changelog

What changed in each release of Fraŋkini Share's engine. The newest release comes first.

## 0.1.0.3

- Receiving: when the Bluetooth radio goes away (switched off, or its adapter reset), everything on it is started again once
  it is back: the classic service, the GATT form and the Bluetooth LE advertisement. Only the last one was, and a phone
  could stop finding the computer.
- `quickshare::scan::Scanner::ended` says that a scan ended by itself, as with the radio, so that a new one can be started.

## 0.1.0.2

- The core's programs and tests load Windows' Wi-Fi library at its first use instead of at their start, so they run on
  editions without it (Windows Server without the wireless feature), where joining a phone's hotspot answers that the
  library is missing. A program that embeds the core does the same with the linker options of `helper-rust/build.rs`.

## 0.1.0.1

- `frankini-share-radio` accepts a program whose folder has an access entry with a condition, as Windows adds when a package
  names that folder as its external location. The entry is judged by the rights it gives (`secure_dir`).

## 0.1.0.0

First public release. The [README](README.md#status) says, function by function, what works and what is being tested.

### Quick Share (Android)

- Being found, and finding phones, over the local network (mDNS) and Bluetooth Low Energy.
- Receiving files over the local network, Bluetooth classic and Bluetooth Low Energy, moving to Wi-Fi when there is a way.
- Sending files over the local network and Bluetooth. A send that starts over Bluetooth Low Energy moves to Wi-Fi and needs
  no pairing; Bluetooth classic is used when that finds no way.
- The same PIN on both sides (`Event::Pin`). A send's files and texts go out only once the program has confirmed it.
- Texts and links, both ways.
- Without a shared network: the phone's hotspot when sending, the PC's own when receiving.
- Pairing with a phone over Bluetooth, at the user's request (`quickshare::pairing`).

### AirDrop (iPhone and iPad)

- AWDL, Apple's peer-to-peer Wi-Fi link, on a supported USB radio, following the Apple devices among channels 6, 44 and
  149.
- Being seen by devices set to "Everyone for 10 minutes", receiving from them and sending to them.
- Each device found carries its product family (iPhone, iPad, Mac), read from the model it gives.
- The program says how long a send waits for the other user's answer (`AirDrop::send`), a minute by default
  (`ANSWER_WAIT`).

### USB radios

- `frankini-radio`, a user-space driver for sticks with the Realtek RTL8851BU and RTL8812BU and the AICSemi AIC8800D80:
  Wi-Fi, and Bluetooth Low Energy on the chips that have it. The AIC8800D80's firmware is not included.
- Sticks with one of the Realtek chips whose model has not been tested are recognised by their USB ids
  (`frankini_radio::SAME_CHIP`).
- Firmware that makes an ESP32-C5 board a Wi-Fi radio for the PC.
- `frankini-share-radio`, a Windows service that owns the radios and lends them to programs over a local named pipe, so
  that they need no administrator rights. `setup register` registers it for another program.

### Known limits

- AirDrop's "Contacts Only" mode is not supported: it needs Apple's own identity certificates.
- With Google's Quick Share app running on the same PC, the engine leaves Bluetooth to it and receives over the local
  network only. Samsung's Quick Share for Windows is not detected yet.
- Bluetooth classic sends go one at a time.
