# Third-party material

Files in this folder are **unmodified copies** (except those whose section says "modified") of material published by other people under open
licences. They are kept apart from our own code, with their licence texts, so that their origin and
terms are never in doubt. Our own files are either MPL-2.0 or proprietary, as `../NOTICE` lists by folder; these are not ours.

Do not edit anything here. To update a file, copy the new version from upstream and change the commit
and hash below. If a file ever has to be modified, mark the change inside the file itself, as
Apache-2.0 section 4(b) requires, and say so in `../NOTICE`.

## google-nearby

- Source: https://github.com/google/nearby (Google LLC), commit `702e52c3c45c13fc75db9ad33b65e30d83155059`
  (2026-10-28), retrieved 2026-10-29.
- Licence: Apache License 2.0, text in `google-nearby/LICENSE`. The repository has no `NOTICE` file.
- Used for: the Protocol Buffers message definitions of Nearby Connections (`offline_wire_formats.proto`)
  and of the Quick Share sharing layer (`wire_format.proto`, which imports `sharing_enums.proto`).
  Only the definitions are used, to speak the same wire format; no C++ code is included.

| File | SHA-256 (line endings normalised to LF) |
|---|---|
| `google-nearby/LICENSE` | `a6cba85bc92e0cff7a450b1d873c0eaa2e9fc96bf472df0247a26bec77bf3ff9` |
| `google-nearby/proto/sharing_enums.proto` | `6e971cbd43c4a65dc7d558ae1f789be557f7d365bc3e31e23588368582ea6851` |
| `google-nearby/sharing/proto/wire_format.proto` | `549f475102ae95f65785c4265f0ca373a4765d717d6767ed5ede71d3d07c9602` |
| `google-nearby/connections/implementation/proto/offline_wire_formats.proto` | `a7b7d439f7d41001524cbea39037e5cb2ca1e85e85584ea238d600ebd53a909e` |

## google-ukey2

- Source: https://github.com/google/ukey2 (Google LLC), commit `10fc737aa901e873a3367e7e26b88eb01cd55d69`
  (2026-01-20), retrieved 2026-10-29.
- Licence: Apache License 2.0, text in `google-ukey2/LICENSE`. The repository's `NOTICE` file only
  contains the word "LICENSE" (a pointer), so there is nothing further to reproduce.
- Used for: the Protocol Buffers definitions of the UKEY2 key exchange (`ukey.proto`) and of the
  secure message envelope and device-to-device messages that follow it. The copy of
  `securemessage.proto` is the one from the UKEY2 repository, which differs from the one in the
  archived `google/securemessage` repository (their hashes are not equal); the UKEY2 one is used
  because `device_to_device_messages.proto` imports it.

| File | SHA-256 (line endings normalised to LF) |
|---|---|
| `google-ukey2/LICENSE` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `google-ukey2/src/main/proto/ukey.proto` | `51afa615ebc1e31e92afcb23c333abd480aefecb7593da0b5c65f451f7d18613` |
| `google-ukey2/src/main/proto/securegcm.proto` | `2e7c6b57141a25448f9a014297b38c5da596f1e5aaf207b14fd2a90e0d21a1f1` |
| `google-ukey2/src/main/proto/securemessage.proto` | `159721009a11f86f3504335993b72c64195eda9e3044cbfc29936fbafcf1544b` |
| `google-ukey2/src/main/proto/device_to_device_messages.proto` | `e111fcfa7bad453221e5e9163b6c74bd60bfdc10d5607cd3722b49f07ea6f6a4` |

## realtek-firmware

- Source: the linux-firmware repository, https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git,
  commit `6d6bffb1d85a1fe077f26853edce482f6c112f2b`, retrieved 2026-11-07.
- Licence: Realtek's redistribution licence, text in `realtek-firmware/LICENCE.rtlwifi_firmware.txt` (upstream
  `LICENSES/LICENCE.rtlwifi_firmware.txt`): binary redistribution without modification, with the notice; no reverse
  engineering, decompilation or disassembly.
- Used for: loading into the RAM of a Realtek RTL8851BU USB stick (TP-Link Archer TX10UB Nano) at every start, by
  our user-space driver. `rtw89/` is the Wi-Fi firmware (`-1` is the newer format), `rtl_bt/` the Bluetooth firmware;
  upstream `rtl_bt/rtl8851bu_config.bin` is a link to `rtl8761bu_config.bin`, copied under that name. The files are
  data for the chip: nothing here runs on the PC.
- `rtw88/rtw8822b_fw.bin`: the same repository at commit `a1ebb5ad7eae3caca60b8b3db5792cf43339ba58` (the head of
  kernel.org's `main`), retrieved 2026-11-23 through its official GitLab mirror (gitlab.com/kernel-firmware/linux-firmware);
  its git blob `7ed1ab4845c960001aa51e2968bc2baf19008a55` matches that commit's tree. Used for: loading into the RAM of
  a Realtek RTL8812BU USB stick (TP-Link Archer T3U v1, 2357:012D), same licence.

| File | SHA-256 |
|---|---|
| `realtek-firmware/LICENCE.rtlwifi_firmware.txt` | `a61351665b4f264f6c631364f85b907d8f8f41f8b369533ef4021765f9f3b62e` |
| `realtek-firmware/rtw89/rtw8851b_fw.bin` | `945c854d7cf69dd97bf1da0181b011787d9b3c5d59c47e8b9dbea4eb4eee170b` |
| `realtek-firmware/rtw89/rtw8851b_fw-1.bin` | `1c4ccb5fa06bf5649146025e95993db66876a1fbc0bd766ec05686587f69c1b7` |
| `realtek-firmware/rtl_bt/rtl8851bu_fw.bin` | `7fcf88c00b2548a5ff157102a35722db5e4be655dab1ce8d9bddb6df85f88f24` |
| `realtek-firmware/rtl_bt/rtl8761bu_config.bin` | `6c28a3f07c6a30ed208c4b64862a23f02b7d93543ea980edd24df16bab45095f` |
| `realtek-firmware/rtw88/rtw8822b_fw.bin` | `a72da690597bfa99d8eb6fc2ab090d18d8ad92ac2befd35db1c9e3662d8d8418` |

## How the files are used

The `.proto` files are compiled into Rust types by the core's build script (`../helper-rust/build.rs`). Include
roots for the compiler: `google-nearby/` and `google-ukey2/src/main/proto/`, because the files import each other
by those relative paths.


## owly-airdrop (modified)

- Source: https://github.com/t4t5/owly, `crates/owly-airdrop` at commit `6f2e8ea99aed0687558d78a1dd49154ab3a5fa76`
  (the commit at which owly-awdl is used), copied 2026-11-12, with Owly's top-level `LICENSE`.
- Licence: MIT, text in `owly-airdrop/LICENSE`.
- Why vendored: Apple's AirDrop archive (cpio) gives every file its modification time, and Owly's receiver parsed it but
  did not pass it on, so a received photo got the time it arrived. Share keeps the sender's date, as a Mac does.
- Changed (each change marked "Frankini" in the source): `Unpacked::File` and `Event::CreateFile` carry the entry's
  `mtime` (`src/proto/archive/mod.rs`, `src/proto/receiver.rs`), the driver's match takes the new field
  (`src/driver/receiver.rs`), and one unit test checks it. `Cargo.toml`: the workspace keys written out, the
  conformance tests (`tests/`, which need owly-awdl from Owly's workspace) left out.
- Also changed, for an application that renews its identity and withdraws its announcement before it stops:
  `Identity::remove` deletes a stored identity (`src/driver/tls.rs`), and the comment on the key file's permissions
  says they are set on Unix only (Owly's said so for every platform); `Registration::withdraw` returns once the mDNS
  goodbye was sent (`src/driver/mdns.rs`). Both additions; Owly's behaviour is unchanged.
- Also changed, for a receiver that closes its port for a while after it was listed: `Config::refused_timeout`
  (`src/proto/sender.rs`; zero unless set, as Owly's) tries a transfer's refused connection again, with the archive made
  once, and `Event::Connected` says when it is made (`src/driver/sender.rs`).
- Used through `[patch."https://github.com/t4t5/owly"]` in `../Cargo.toml`. To update: copy the crate again from the
  new commit, apply the same change, and run its unit tests (`cargo test --manifest-path third_party/owly-airdrop/Cargo.toml --lib`).
- Worth offering upstream: the change is small and keeps Owly's own behaviour (its driver ignores the date).

