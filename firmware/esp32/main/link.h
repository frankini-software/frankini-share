// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

// The framed binary protocol between the PC and the board over the USB Serial/JTAG link (README.md, "Protocol").
// Every message, both ways: SYNC0 SYNC1 type seq(u16) length(u16) payload crc(u32). Numbers are little-endian.
// `seq` numbers the PC's commands: the reply to a command, or the EVENT_ERROR refusing it, carries its number back;
// the board's own events (EVENT_RX, the link test's REPLY_SOURCE) carry 0. `crc` is the CRC-32 of IEEE 802.3 (zlib's
// crc32, the ROM's esp_rom_crc32_le) of every byte after the sync pair.

#pragma once

#include <stdint.h>

#define LINK_SYNC0 0xC5
#define LINK_SYNC1 0x5C
#define LINK_HEADER 7
#define LINK_CRC 4
#define LINK_MAX_PAYLOAD 2048
#define LINK_VERSION 3

// From the PC. A command whose payload has the wrong length is refused with EVENT_ERROR (ESP_ERR_INVALID_SIZE).
#define CMD_PING 0x01      // any bytes, echoed back in REPLY_PING
#define CMD_INFO 0x02      // nothing
#define CMD_CHANNEL 0x03   // u8 primary, u8 secondary (0 none, 1 above, 2 below)
#define CMD_RX 0x04        // u8 on, u32 promiscuous filter mask
#define CMD_TX 0x05        // u16 tag, u8 flags, u8 wifi_phy_mode_t, u8 wifi_phy_rate_t, 802.11 frame without FCS:
                           // the rate is set first when it is not the current one; refused, the frame is not sent
#define CMD_TX_RATE 0x06   // u8 wifi_phy_mode_t, u8 wifi_phy_rate_t
#define CMD_STATS 0x07     // nothing
// The link tests, built only with LINK_TESTS (CMakeLists.txt, ESP32_LINK_TESTS); otherwise refused as unknown.
#define CMD_SINK 0x08      // any bytes, counted and dropped
#define CMD_SOURCE 0x09    // u32 count, u16 size
#define CMD_BURST 0x0B     // u32 count (at most BURST_MAX), u8 flags, 802.11 frame without FCS

// CMD_TX and CMD_BURST flags.
#define TX_FLAG_SYS_SEQ 0x01 // the Wi-Fi driver writes the sequence number
#define TX_FLAG_QUIET 0x02   // CMD_TX only: no REPLY_TX, the counters only (a refusal still comes)

// REPLY_INFO's feature bits.
#define LINK_FEATURE_TESTS 0x01 // the link test commands are built in

// EVENT_ERROR's last byte: what was refused.
#define REFUSED_COMMAND 0
#define REFUSED_RATE 1     // CMD_TX: the rate it asked for, so the frame was not sent

// To the PC.
#define REPLY_PING 0x81    // the bytes of CMD_PING
#define REPLY_INFO 0x82    // u8 version, mac[6], u16 chip model, u16 revision, u8 cores, u32 free heap,
                           // i32 Wi-Fi start-up error, u8 its step (main.c, 0 none), u8 features, IDF version text
#define REPLY_CHANNEL 0x83 // i32 error, u32 microseconds in esp_wifi_set_channel, u8 primary, u8 secondary read back
#define REPLY_RX 0x84      // i32 error
#define REPLY_TX 0x85      // u16 tag, i32 error, u32 microseconds in esp_wifi_80211_tx
#define REPLY_TX_RATE 0x86 // i32 error, u32 microseconds in esp_wifi_config_80211_tx
#define REPLY_STATS 0x87   // struct link_stats
#define REPLY_SOURCE 0x89  // u32 index, then filler up to the size asked
#define REPLY_SOURCE_END 0x8A // u32 count, u32 microseconds from the first message queued to the last
#define REPLY_BURST 0x8B   // struct burst_result
#define EVENT_RX 0x90      // struct rx_header, then the frame without FCS
#define EVENT_ERROR 0x9F   // u8 type of the message refused, i32 error, u8 what (REFUSED_*)

typedef struct __attribute__((packed)) {
    uint32_t uptime_us;
    uint32_t rx_seen;          // frames the promiscuous callback was given
    uint32_t rx_queued;        // of them, queued for the PC
    uint32_t rx_dropped;       // of them, dropped because the queue to the PC was full
    uint32_t usb_in_bytes;     // bytes read from the PC
    uint32_t usb_out_bytes;    // bytes moved into the USB IN FIFO for the PC
    uint32_t sink_bytes;       // CMD_SINK payload bytes
    uint32_t tx_ok;            // esp_wifi_80211_tx calls that returned ESP_OK
    uint32_t tx_err;           // calls that returned an error
    uint32_t tx_done_ok;       // TX done callbacks with WIFI_SEND_SUCCESS
    uint32_t tx_done_fail;     // TX done callbacks with WIFI_SEND_FAIL
    uint32_t tx_done_min_us;   // call to callback, CMD_TX frames only
    uint32_t tx_done_max_us;
    uint32_t tx_done_sum_us;
    uint32_t tx_done_count;
    uint32_t bad_messages;     // messages refused (unknown type, wrong length, bad CRC) and runs of stray bytes
    uint32_t free_heap;
    uint32_t queue_free;       // free bytes in the queue to the PC
} link_stats;

typedef struct __attribute__((packed)) {
    uint32_t sent;             // calls that returned ESP_OK
    uint32_t no_mem_retries;   // calls that returned ESP_ERR_NO_MEM and were tried again
    uint32_t errors;           // other errors
    int32_t first_error;
    uint32_t elapsed_us;       // first call to last call returned
    uint32_t done_ok;          // TX done callbacks during the burst and 100 ms after
    uint32_t done_fail;
    uint32_t done_elapsed_us;  // first call to last callback
} burst_result;

typedef struct __attribute__((packed)) {
    uint32_t seq;              // counts every frame the callback was given, so gaps are frames dropped
    uint32_t timestamp_us;     // the radio's receive time
    int8_t rssi;
    int8_t noise_floor;
    uint8_t channel;
    uint8_t secondary;
    uint8_t format;            // wifi_rx_bb_format_t
    uint8_t rate;              // 11b rate code or the L-SIG rate field
    uint8_t rx_state;
    uint8_t pkt_type;          // wifi_promiscuous_pkt_type_t
    uint32_t siga1;            // HT-SIG, VHT-SIG-A1 or HE-SIG-A1
    uint16_t siga2;            // HE-SIG-A2 (VHT-SIG-A2)
    uint16_t length;           // frame bytes that follow
    uint16_t air_length;       // the frame's length on air, FCS included (rx_ctrl.sig_len): more than length + 4
                               // when only part of the frame was passed up
} rx_header;
