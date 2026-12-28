# ESP32 radio firmware

An ESP32 board as a raw 802.11 radio for the PC: promiscuous receive on the channel the PC sets, raw frames sent with
`esp_wifi_80211_tx`, counters, and link tests, all over the chip's built-in USB Serial/JTAG link (USB 303a:1001, full
speed). The PC side is the driver in `crates/frankini-radio` (`src/esp32/`).

Boards: one file each in `boards/`, with all that belongs to the board (target chip, CPU clock, pins); the firmware
itself is the same for all. Today: `xiao-esp32c5` (Seeed XIAO ESP32-C5, dual-band, the default). Another board needs
a chip with the USB Serial/JTAG link (C3, C5, C6, S3, ...) and, for AWDL's 44 and 149, a 5 GHz radio (the C5).

Licence: MPL-2.0 (LICENSE). Built with ESP-IDF v5.5 (Apache-2.0), which is used and not copied here; the built image
also carries Espressif's closed Wi-Fi libraries from ESP-IDF.

## Build and flash

With ESP-IDF v5.5 set up (`C:\Espressif\Initialize-Idf.ps1`, or its `export.ps1`), in this folder:

```
idf.py build
idf.py -p COM9 flash
```

The board's file sets the target; another board: `idf.py -DESP32_BOARD=<name> build` in a clean folder.

The link test commands (sink, source, burst, driven from a test tool on the PC) are left out
of the firmware unless it is built for them: `idf.py -DESP32_LINK_TESTS=ON build` (a fresh build folder, or
`-DESP32_LINK_TESTS=OFF` again to go back). INFO says whether they are in.

`build/` and the generated `sdkconfig` stay out of git; the settings are in `sdkconfig.defaults`.

## Files

- `boards/xiao-esp32c5.defaults`: the XIAO ESP32-C5's settings.
- `main/main.c`: Wi-Fi start, the commands, the receive and TX-done callbacks.
- `main/link.h`: the protocol's message types and structures (the reference for both sides).
- `main/usb_link.c`, `main/usb_link.h`: the USB Serial/JTAG link, driven directly.

## Protocol

Both ways, a byte stream of messages: `C5 5C type seq(u16) length(u16) payload crc(u32)`. Numbers are
little-endian; a payload is at most 2048 bytes. `seq` numbers the PC's commands, and the reply to a command (or the
`EVENT_ERROR` refusing it) carries the command's number back, so a reply can only answer its own command; the
board's own events carry 0. `crc` is the CRC-32 of IEEE 802.3 (zlib's `crc32`) of everything after the sync pair: a
message whose CRC does not match is dropped and the search for the next sync pair starts from the byte after its
own. Bytes before a sync pair are skipped (the PC may see the ROM's boot text after a reset). The types and payloads
are listed in `main/link.h`:

- from the PC (`CMD_*`): ping, info, channel, receiver on/off with its filter, send a frame (with the rate it goes
  at: a rate the radio refuses refuses the frame), TX rate, counters; built for them, link sink and source, burst;
- to the PC (`REPLY_*`, `EVENT_*`): one reply per command, in order, `EVENT_ERROR` for a command refused (its type,
  ESP-IDF's error, and whether the command or the frame's rate was refused), and `EVENT_RX` for each frame heard
  while the receiver is on: a 26-byte header (sequence number, radio timestamp, RSSI, noise floor, channel, PHY
  format, rate, reception state, HT/VHT/HE SIG-A fields, length, length on air), then the frame without its FCS, as
  much of it as the radio passed up: the length on air (FCS included) tells a frame cut short. Protocol version 3.

Every message to the PC goes through one queue, so replies and frames arrive in the order the board queued them.
Frames heard never wait: when the queue is full they are dropped and counted (`rx_dropped`), and the gap shows in
`EVENT_RX`'s sequence numbers.

## Why not the IDF driver

ESP-IDF's `usb_serial_jtag` driver reads every packet from the PC into its ring buffer and drops it when the buffer
is full (`xRingbufferSendFromISR`'s result is not checked), so a busy board loses commands. `usb_link.c` leaves the
OUT FIFO unread instead, and the hardware refuses the host's next packets until there is room: the PC's writes slow
down, nothing is lost. It also moves the queued messages straight into the IN FIFO, with no second copy.

## What the radio allows (ESP-IDF v5.5.6, read from its headers and docs, then measured on the XIAO ESP32-C5 by injecting frames)

- `esp_wifi_80211_tx`: beacon, probe request, probe response, action and non-QoS data frames, 24 to 1500 bytes,
  never encrypted, never QoS data (so no A-MSDU). Station or AP mode must be on; this firmware uses station mode
  without a connection, so the board's own address (its station MAC) is acknowledged by its hardware.
- `esp_wifi_config_80211_tx` sets the rate of those frames. Its header says to call it before `esp_wifi_start`; in
  v5.5.6 it returns `ESP_FAIL` there and works on the running driver, so it is set after the start.
- Width: the ESP32-C5 does 20 MHz on both bands, and 40 MHz only in 802.11n (2.4 GHz) or 802.11an (5 GHz) modes;
  802.11ac and 802.11ax are 20 MHz only (`esp_wifi_set_bandwidths`, the Wi-Fi guide's bandwidth section). No 80 MHz.
