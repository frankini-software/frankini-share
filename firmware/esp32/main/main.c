// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

// An ESP32 as a raw 802.11 radio for the PC: promiscuous receive on the channel the PC sets, raw frames sent
// with esp_wifi_80211_tx, counters, and (built with LINK_TESTS) link tests, all over the USB Serial/JTAG link in the
// messages of link.h.
//
// Tasks: the Wi-Fi driver's own task runs the receive and TX-done callbacks; `reader` parses the PC's messages and
// runs each command; `source` runs the link test's sending. Every message for the PC, replies and received frames
// alike, goes through one queue that the USB interrupt empties (usb_link.c), so that they reach the PC in the order
// queued. Received frames never wait for room: when the queue is full they are counted as dropped.

#include <string.h>

#include "esp_chip_info.h"
#include "esp_event.h"
#include "esp_idf_version.h"
#include "esp_rom_crc.h"
#include "esp_rom_sys.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/ringbuf.h"
#include "freertos/task.h"

#include "link.h"
#include "usb_link.h"

#define OUT_QUEUE_BYTES (64 * 1024)
#define PENDING_SLOTS 256
#define MIN_FRAME 24
#define MAX_FRAME 1500
// CMD_TX's bytes before the frame: tag, flags, PHY mode, rate.
#define TX_HEAD 5
#define BURST_MAX 1000

static RingbufHandle_t out_queue;
// Each counter has one writer (the Wi-Fi task's callbacks or the reader); CMD_STATS copies them all at once, and the
// TX-done timing group is updated as one under the same lock.
static link_stats stats;
static portMUX_TYPE stats_lock = portMUX_INITIALIZER_UNLOCKED;
static volatile bool rx_on;
static uint32_t rx_seq;
static int32_t init_error;
static uint8_t channel_primary = 6;
static wifi_second_chan_t channel_second = WIFI_SECOND_CHAN_NONE;
static uint32_t rx_filter = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
// The rate esp_wifi_80211_tx frames go at, as last set on the running driver.
static wifi_tx_rate_config_t tx_rate = {.phymode = WIFI_PHY_MODE_11G, .rate = WIFI_PHY_RATE_6M};

// The call times of CMD_TX frames not yet reported done, oldest first: the driver reports frames in the order they
// were queued.
static portMUX_TYPE pending_lock = portMUX_INITIALIZER_UNLOCKED;
static int64_t pending_at[PENDING_SLOTS];
static uint32_t pending_head, pending_tail;
static volatile bool burst_active;
static volatile int64_t last_done_at;

static uint32_t elapsed_since(int64_t start) { return (uint32_t)(esp_timer_get_time() - start); }

static void put_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static uint16_t get_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t get_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

// The CRC of a message: every byte after the sync pair, up to the end of the payload.
static uint32_t message_crc(const uint8_t *message, size_t length) {
    return esp_rom_crc32_le(0, message + 2, LINK_HEADER - 2 + length);
}

// Room for one message of `length` payload bytes in the queue to the PC, its header written; NULL when no room came
// within `wait`. The payload goes at the pointer returned plus LINK_HEADER; queue_message sends it.
static uint8_t *take_message(uint8_t type, uint16_t seq, size_t length, TickType_t wait) {
    uint8_t *item;
    if (length > LINK_MAX_PAYLOAD ||
        xRingbufferSendAcquire(out_queue, (void **)&item, LINK_HEADER + length + LINK_CRC, wait) != pdTRUE) {
        return NULL;
    }
    item[0] = LINK_SYNC0;
    item[1] = LINK_SYNC1;
    item[2] = type;
    put_u16(item + 3, seq);
    put_u16(item + 5, (uint16_t)length);
    return item;
}

static void queue_message(uint8_t *item, size_t length) {
    put_u32(item + LINK_HEADER + length, message_crc(item, length));
    xRingbufferSendComplete(out_queue, item);
    usb_link_kick();
}

// Queues one message for the PC: the header, then `a`, then `b`. False when no room came within `wait`.
static bool send_msg(uint8_t type, uint16_t seq, const void *a, size_t a_len, const void *b, size_t b_len,
                     TickType_t wait) {
    size_t length = a_len + b_len;
    uint8_t *item = take_message(type, seq, length, wait);
    if (item == NULL) {
        return false;
    }
    if (a_len) {
        memcpy(item + LINK_HEADER, a, a_len);
    }
    if (b_len) {
        memcpy(item + LINK_HEADER + a_len, b, b_len);
    }
    queue_message(item, length);
    return true;
}

static void reply(uint8_t type, uint16_t seq, const void *payload, size_t length) {
    send_msg(type, seq, payload, length, NULL, 0, portMAX_DELAY);
}

static void reply_error(uint8_t refused, uint16_t seq, esp_err_t err, uint8_t what) {
    uint8_t p[6];
    p[0] = refused;
    put_u32(p + 1, (uint32_t)err);
    p[5] = what;
    reply(EVENT_ERROR, seq, p, sizeof p);
}

// A command whose payload has the wrong length.
static void refuse_size(uint8_t type, uint16_t seq) {
    stats.bad_messages++;
    reply_error(type, seq, ESP_ERR_INVALID_SIZE, REFUSED_COMMAND);
}

static void on_rx(void *buf, wifi_promiscuous_pkt_type_t type) {
    const wifi_promiscuous_pkt_t *pkt = buf;
    uint32_t seq = rx_seq++;
    stats.rx_seen++;
    if (!rx_on) {
        return;
    }
    const wifi_pkt_rx_ctrl_t *c = &pkt->rx_ctrl;
    // The frame without its FCS: sig_len counts the FCS, and dump_len runs 8 bytes past the frame on the ESP32-C5
    // (every frame kind, IDF v5.5.6, measured against sig_len), so the length comes from sig_len, never past what was
    // dumped.
    uint16_t length = 0;
    if (type != WIFI_PKT_MISC && c->sig_len > 4) {
        length = c->sig_len - 4;
        if (length > c->dump_len) {
            length = c->dump_len;
        }
    }
    if (length > LINK_MAX_PAYLOAD - sizeof(rx_header)) {
        length = LINK_MAX_PAYLOAD - sizeof(rx_header);
    }
    rx_header h = {
        .seq = seq,
        .timestamp_us = c->timestamp,
        .rssi = c->rssi,
        .noise_floor = c->noise_floor,
        .channel = c->channel,
        .secondary = c->second,
        .format = c->cur_bb_format,
        .rate = c->rate,
        .rx_state = c->rx_state,
        .pkt_type = (uint8_t)type,
        .siga1 = c->he_siga1,
        .siga2 = c->he_siga2,
        .length = length,
        .air_length = type == WIFI_PKT_MISC ? 0 : c->sig_len,
    };
    if (send_msg(EVENT_RX, 0, &h, sizeof h, pkt->payload, length, 0)) {
        stats.rx_queued++;
    } else {
        stats.rx_dropped++;
    }
}

static void on_tx_done(const esp_80211_tx_info_t *info) {
    int64_t now = esp_timer_get_time();
    last_done_at = now;
    if (info->tx_status == WIFI_SEND_SUCCESS) {
        stats.tx_done_ok++;
    } else {
        stats.tx_done_fail++;
    }
    if (burst_active) {
        return;
    }
    int64_t at = -1;
    taskENTER_CRITICAL(&pending_lock);
    if (pending_tail != pending_head) {
        at = pending_at[pending_tail % PENDING_SLOTS];
        pending_tail++;
    }
    taskEXIT_CRITICAL(&pending_lock);
    if (at < 0) {
        return;
    }
    uint32_t took = (uint32_t)(now - at);
    // The four counters change together, so that CMD_STATS never copies them half-updated.
    taskENTER_CRITICAL(&stats_lock);
    if (stats.tx_done_count == 0 || took < stats.tx_done_min_us) {
        stats.tx_done_min_us = took;
    }
    if (took > stats.tx_done_max_us) {
        stats.tx_done_max_us = took;
    }
    stats.tx_done_sum_us += took;
    stats.tx_done_count++;
    taskEXIT_CRITICAL(&stats_lock);
}

// The steps of the radio's start, in order; the first that fails is reported in REPLY_INFO.
enum {
    STEP_EVENT_LOOP = 1,
    STEP_INIT,
    STEP_STORAGE,
    STEP_MODE,
    STEP_TX_CALLBACK,
    STEP_RX_CALLBACK,
    STEP_START,
    STEP_TX_RATE,
    STEP_BAND_MODE,
    STEP_POWER_SAVE,
    STEP_FILTER,
    STEP_PROMISCUOUS,
    STEP_CHANNEL,
};
static uint8_t init_step;

#define STEP(step, call)                                                                                    \
    do {                                                                                                    \
        esp_err_t step_err = (call);                                                                        \
        if (step_err != ESP_OK) {                                                                           \
            init_step = (step);                                                                             \
            return step_err;                                                                                \
        }                                                                                                   \
    } while (0)

// Station mode without a connection (esp_wifi_80211_tx needs station or AP mode), receiving on both bands with no
// power save. The TX rate and the band mode are taken only once the driver runs.
static esp_err_t radio_start(void) {
    wifi_init_config_t config = WIFI_INIT_CONFIG_DEFAULT();
    config.nvs_enable = 0;
    wifi_promiscuous_filter_t filter = {.filter_mask = rx_filter};
    STEP(STEP_EVENT_LOOP, esp_event_loop_create_default());
    STEP(STEP_INIT, esp_wifi_init(&config));
    STEP(STEP_STORAGE, esp_wifi_set_storage(WIFI_STORAGE_RAM));
    STEP(STEP_MODE, esp_wifi_set_mode(WIFI_MODE_STA));
    STEP(STEP_TX_CALLBACK, esp_wifi_register_80211_tx_cb(on_tx_done));
    STEP(STEP_RX_CALLBACK, esp_wifi_set_promiscuous_rx_cb(on_rx));
    STEP(STEP_START, esp_wifi_start());
    // 6 Mbit/s OFDM until the PC asks otherwise: valid on both bands, unlike the driver's 1 Mbit/s default.
    STEP(STEP_TX_RATE, esp_wifi_config_80211_tx(WIFI_IF_STA, &tx_rate));
    STEP(STEP_BAND_MODE, esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO));
    STEP(STEP_POWER_SAVE, esp_wifi_set_ps(WIFI_PS_NONE));
    STEP(STEP_FILTER, esp_wifi_set_promiscuous_filter(&filter));
    STEP(STEP_PROMISCUOUS, esp_wifi_set_promiscuous(true));
    STEP(STEP_CHANNEL, esp_wifi_set_channel(channel_primary, channel_second));
    return ESP_OK;
}

static void cmd_info(uint16_t seq) {
    uint8_t p[22 + 32];
    esp_chip_info_t chip;
    esp_chip_info(&chip);
    p[0] = LINK_VERSION;
    esp_wifi_get_mac(WIFI_IF_STA, p + 1);
    put_u16(p + 7, (uint16_t)chip.model);
    put_u16(p + 9, chip.revision);
    p[11] = chip.cores;
    put_u32(p + 12, esp_get_free_heap_size());
    put_u32(p + 16, (uint32_t)init_error);
    p[20] = init_step;
#if LINK_TESTS
    p[21] = LINK_FEATURE_TESTS;
#else
    p[21] = 0;
#endif
    const char *version = esp_get_idf_version();
    size_t n = strnlen(version, 32);
    memcpy(p + 22, version, n);
    reply(REPLY_INFO, seq, p, 22 + n);
}

static void cmd_channel(uint16_t seq, const uint8_t *p, uint16_t len) {
    if (len != 2) {
        refuse_size(CMD_CHANNEL, seq);
        return;
    }
    int64_t start = esp_timer_get_time();
    esp_err_t err = esp_wifi_set_channel(p[0], (wifi_second_chan_t)p[1]);
    uint32_t took = elapsed_since(start);
    if (err == ESP_OK) {
        channel_primary = p[0];
        channel_second = (wifi_second_chan_t)p[1];
    }
    uint8_t primary = 0;
    wifi_second_chan_t second = WIFI_SECOND_CHAN_NONE;
    esp_wifi_get_channel(&primary, &second);
    uint8_t r[10];
    put_u32(r, (uint32_t)err);
    put_u32(r + 4, took);
    r[8] = primary;
    r[9] = (uint8_t)second;
    reply(REPLY_CHANNEL, seq, r, sizeof r);
}

static void cmd_rx(uint16_t seq, const uint8_t *p, uint16_t len) {
    if (len != 5) {
        refuse_size(CMD_RX, seq);
        return;
    }
    rx_filter = get_u32(p + 1);
    wifi_promiscuous_filter_t filter = {.filter_mask = rx_filter};
    // Control frames pass only with their own filter open as well.
    wifi_promiscuous_filter_t ctrl = {.filter_mask = WIFI_PROMIS_CTRL_FILTER_MASK_ALL};
    esp_err_t err = esp_wifi_set_promiscuous_filter(&filter);
    if (err == ESP_OK && (rx_filter & WIFI_PROMIS_FILTER_MASK_CTRL)) {
        err = esp_wifi_set_promiscuous_ctrl_filter(&ctrl);
    }
    rx_on = p[0] != 0;
    uint8_t r[4];
    put_u32(r, (uint32_t)err);
    reply(REPLY_RX, seq, r, sizeof r);
}

// Sets the rate of esp_wifi_80211_tx frames when it is not the current one. In v5.5.6 esp_wifi_config_80211_tx
// returns ESP_FAIL before esp_wifi_start (its header says to call it before), and takes effect while the driver runs,
// so it is set on the running driver.
static esp_err_t set_tx_rate(uint8_t phymode, uint8_t rate) {
    if (tx_rate.phymode == (wifi_phy_mode_t)phymode && tx_rate.rate == (wifi_phy_rate_t)rate) {
        return ESP_OK;
    }
    wifi_tx_rate_config_t want = {.phymode = (wifi_phy_mode_t)phymode, .rate = (wifi_phy_rate_t)rate};
    esp_err_t err = esp_wifi_config_80211_tx(WIFI_IF_STA, &want);
    if (err == ESP_OK) {
        tx_rate = want;
    }
    return err;
}

static void cmd_tx(uint16_t seq, const uint8_t *p, uint16_t len) {
    if (len < TX_HEAD + MIN_FRAME || len > TX_HEAD + MAX_FRAME) {
        refuse_size(CMD_TX, seq);
        return;
    }
    uint16_t tag = get_u16(p);
    uint8_t flags = p[2];
    esp_err_t rate_err = set_tx_rate(p[3], p[4]);
    if (rate_err != ESP_OK) {
        stats.tx_err++;
        reply_error(CMD_TX, seq, rate_err, REFUSED_RATE);
        return;
    }
    int64_t start = esp_timer_get_time();
    taskENTER_CRITICAL(&pending_lock);
    if (pending_head - pending_tail < PENDING_SLOTS) {
        pending_at[pending_head % PENDING_SLOTS] = start;
        pending_head++;
    }
    taskEXIT_CRITICAL(&pending_lock);
    esp_err_t err = esp_wifi_80211_tx(WIFI_IF_STA, p + TX_HEAD, len - TX_HEAD, (flags & TX_FLAG_SYS_SEQ) != 0);
    uint32_t took = elapsed_since(start);
    if (err == ESP_OK) {
        stats.tx_ok++;
    } else {
        stats.tx_err++;
        // No callback comes for a frame refused: its slot, the newest, is taken back.
        taskENTER_CRITICAL(&pending_lock);
        if (pending_head != pending_tail && pending_at[(pending_head - 1) % PENDING_SLOTS] == start) {
            pending_head--;
        }
        taskEXIT_CRITICAL(&pending_lock);
    }
    if (!(flags & TX_FLAG_QUIET)) {
        uint8_t r[10];
        put_u16(r, tag);
        put_u32(r + 2, (uint32_t)err);
        put_u32(r + 6, took);
        reply(REPLY_TX, seq, r, sizeof r);
    } else if (err != ESP_OK) {
        reply_error(CMD_TX, seq, err, REFUSED_COMMAND);
    }
}

static void cmd_tx_rate(uint16_t seq, const uint8_t *p, uint16_t len) {
    if (len != 2) {
        refuse_size(CMD_TX_RATE, seq);
        return;
    }
    // Set even when it is the current one, so that the time measured is the call's.
    wifi_tx_rate_config_t want = {.phymode = (wifi_phy_mode_t)p[0], .rate = (wifi_phy_rate_t)p[1]};
    int64_t start = esp_timer_get_time();
    esp_err_t err = esp_wifi_config_80211_tx(WIFI_IF_STA, &want);
    if (err == ESP_OK) {
        tx_rate = want;
    }
    uint8_t r[8];
    put_u32(r, (uint32_t)err);
    put_u32(r + 4, elapsed_since(start));
    reply(REPLY_TX_RATE, seq, r, sizeof r);
}

static void cmd_stats(uint16_t seq) {
    link_stats s;
    taskENTER_CRITICAL(&stats_lock);
    s = stats;
    taskEXIT_CRITICAL(&stats_lock);
    s.usb_out_bytes = usb_link_bytes_sent();
    s.uptime_us = (uint32_t)esp_timer_get_time();
    s.free_heap = esp_get_free_heap_size();
    s.queue_free = xRingbufferGetCurFreeSize(out_queue);
    reply(REPLY_STATS, seq, &s, sizeof s);
}

#if LINK_TESTS
static volatile bool source_running;
static uint32_t source_count;
static uint16_t source_size;
static uint16_t source_seq;

// Sends the link test's messages from a task of its own, so that the reader keeps reading the PC meanwhile.
static void source(void *arg) {
    int64_t start = esp_timer_get_time();
    for (uint32_t i = 0; i < source_count; i++) {
        uint8_t *item = take_message(REPLY_SOURCE, 0, source_size, portMAX_DELAY);
        put_u32(item + LINK_HEADER, i);
        memset(item + LINK_HEADER + 4, (uint8_t)i, source_size - 4);
        queue_message(item, source_size);
    }
    uint8_t r[8];
    put_u32(r, source_count);
    put_u32(r + 4, elapsed_since(start));
    reply(REPLY_SOURCE_END, source_seq, r, sizeof r);
    source_running = false;
    vTaskDelete(NULL);
}

static void cmd_source(uint16_t seq, const uint8_t *p, uint16_t len) {
    if (len != 6) {
        refuse_size(CMD_SOURCE, seq);
        return;
    }
    uint16_t size = get_u16(p + 4);
    if (size < 4 || size > LINK_MAX_PAYLOAD || source_running) {
        reply_error(CMD_SOURCE, seq, source_running ? ESP_ERR_INVALID_STATE : ESP_ERR_INVALID_SIZE, REFUSED_COMMAND);
        return;
    }
    source_count = get_u32(p);
    source_size = size;
    source_seq = seq;
    source_running = true;
    if (xTaskCreate(source, "source", 3072, NULL, 5, NULL) != pdPASS) {
        source_running = false;
        reply_error(CMD_SOURCE, seq, ESP_ERR_NO_MEM, REFUSED_COMMAND);
    }
}

// The same frame sent `count` times as fast as the driver takes it: the radio's own send rate, without the USB link.
// A call refused for want of buffers is tried again for at most BURST_RETRY_US in all.
#define BURST_RETRY_US 10000000
static void cmd_burst(uint16_t seq, const uint8_t *p, uint16_t len) {
    if (len < 5 + MIN_FRAME || len > 5 + MAX_FRAME) {
        refuse_size(CMD_BURST, seq);
        return;
    }
    uint32_t count = get_u32(p);
    if (count > BURST_MAX) {
        reply_error(CMD_BURST, seq, ESP_ERR_INVALID_ARG, REFUSED_COMMAND);
        return;
    }
    bool sys_seq = (p[4] & TX_FLAG_SYS_SEQ) != 0;
    const uint8_t *frame = p + 5;
    uint16_t frame_len = len - 5;
    burst_result r = {0};
    uint32_t ok_before = stats.tx_done_ok, fail_before = stats.tx_done_fail;
    burst_active = true;
    int64_t start = esp_timer_get_time();
    for (uint32_t i = 0; i < count;) {
        esp_err_t err = esp_wifi_80211_tx(WIFI_IF_STA, frame, frame_len, sys_seq);
        if (err == ESP_OK) {
            r.sent++;
            i++;
        } else if (err == ESP_ERR_NO_MEM && elapsed_since(start) < BURST_RETRY_US) {
            r.no_mem_retries++;
            esp_rom_delay_us(50);
        } else {
            if (r.errors++ == 0) {
                r.first_error = err;
            }
            i++;
        }
    }
    r.elapsed_us = elapsed_since(start);
    uint32_t done = 0;
    for (int quiet = 0; quiet < 10; quiet++) {
        vTaskDelay(pdMS_TO_TICKS(10));
        uint32_t now_done = (stats.tx_done_ok - ok_before) + (stats.tx_done_fail - fail_before);
        if (now_done >= r.sent) {
            break;
        }
        if (now_done != done) {
            done = now_done;
            quiet = 0;
        }
    }
    burst_active = false;
    r.done_ok = stats.tx_done_ok - ok_before;
    r.done_fail = stats.tx_done_fail - fail_before;
    r.done_elapsed_us = last_done_at > start ? (uint32_t)(last_done_at - start) : 0;
    stats.tx_ok += r.sent;
    stats.tx_err += r.errors;
    reply(REPLY_BURST, seq, &r, sizeof r);
}
#endif

static void run(uint8_t type, uint16_t seq, const uint8_t *p, uint16_t len) {
    switch (type) {
    case CMD_PING:
        reply(REPLY_PING, seq, p, len);
        break;
    case CMD_INFO:
        if (len != 0) {
            refuse_size(CMD_INFO, seq);
        } else {
            cmd_info(seq);
        }
        break;
    case CMD_CHANNEL:
        cmd_channel(seq, p, len);
        break;
    case CMD_RX:
        cmd_rx(seq, p, len);
        break;
    case CMD_TX:
        cmd_tx(seq, p, len);
        break;
    case CMD_TX_RATE:
        cmd_tx_rate(seq, p, len);
        break;
    case CMD_STATS:
        if (len != 0) {
            refuse_size(CMD_STATS, seq);
        } else {
            cmd_stats(seq);
        }
        break;
#if LINK_TESTS
    case CMD_SINK:
        stats.sink_bytes += len;
        break;
    case CMD_SOURCE:
        cmd_source(seq, p, len);
        break;
    case CMD_BURST:
        cmd_burst(seq, p, len);
        break;
#endif
    default:
        stats.bad_messages++;
        reply_error(type, seq, ESP_ERR_NOT_SUPPORTED, REFUSED_COMMAND);
        break;
    }
}

// Finds the PC's messages in `buf[0..have)` and runs them; returns how many bytes were used up. Bytes before a sync
// pair are skipped (one bad_messages count per run of them); a length over the limit or a CRC that does not match is
// a false sync, and the search goes on from the byte after it.
static size_t parse(const uint8_t *buf, size_t have) {
    size_t at = 0;
    for (;;) {
        size_t s = at;
        while (s + 1 < have && !(buf[s] == LINK_SYNC0 && buf[s + 1] == LINK_SYNC1)) {
            s++;
        }
        if (s + 1 >= have) {
            // No whole sync pair: keep a last SYNC0, which may begin one.
            size_t keep = have > at && buf[have - 1] == LINK_SYNC0 ? 1 : 0;
            if (have - keep > at) {
                stats.bad_messages++;
            }
            return have - keep;
        }
        if (s > at) {
            stats.bad_messages++;
        }
        at = s;
        if (have - at < LINK_HEADER) {
            return at;
        }
        uint16_t length = get_u16(buf + at + 5);
        if (length > LINK_MAX_PAYLOAD) {
            stats.bad_messages++;
            at += 2;
            continue;
        }
        size_t total = LINK_HEADER + length + LINK_CRC;
        if (have - at < total) {
            return at;
        }
        if (message_crc(buf + at, length) != get_u32(buf + at + LINK_HEADER + length)) {
            stats.bad_messages++;
            at += 2;
            continue;
        }
        run(buf[at + 2], get_u16(buf + at + 3), buf + at + LINK_HEADER, length);
        at += total;
    }
}

// Reads the PC's byte stream into one buffer that always has room for a whole message and one more read.
static void reader(void *arg) {
    static uint8_t buf[LINK_HEADER + LINK_MAX_PAYLOAD + LINK_CRC + 512];
    size_t have = 0;
    for (;;) {
        size_t n = usb_link_read(buf + have, sizeof buf - have, portMAX_DELAY);
        if (n == 0) {
            continue;
        }
        stats.usb_in_bytes += n;
        have += n;
        size_t used = parse(buf, have);
        memmove(buf, buf + used, have - used);
        have -= used;
    }
}

void app_main(void) {
    out_queue = xRingbufferCreate(OUT_QUEUE_BYTES, RINGBUF_TYPE_NOSPLIT);
    ESP_ERROR_CHECK(usb_link_start(out_queue));
    init_error = radio_start();
    xTaskCreate(reader, "reader", 4096, NULL, 6, NULL);
}
