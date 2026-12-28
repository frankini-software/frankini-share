// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

// The USB Serial/JTAG link to the PC, driven directly (README.md, "Why not the IDF driver").
//
// To the PC: the messages of one NOSPLIT ring buffer, moved into the 64-byte IN FIFO by the interrupt, back to back,
// so that the PC receives them whole and in the order queued. From the PC: the OUT FIFO is read only while the
// receive buffer has room for a whole packet; otherwise the FIFO is left full and the hardware refuses (NAKs) the
// host's next packets until the reader has made room. Nothing the PC sends is ever dropped.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/ringbuf.h"

// Starts the link; messages queued in `to_pc` (RINGBUF_TYPE_NOSPLIT) are sent once usb_link_kick is called.
esp_err_t usb_link_start(RingbufHandle_t to_pc);

// To be called after each message queued in `to_pc`.
void usb_link_kick(void);

// Up to `max` bytes from the PC; 0 when none came within `wait`. One reader only.
size_t usb_link_read(uint8_t *buf, size_t max, TickType_t wait);

// Bytes moved to the PC so far.
uint32_t usb_link_bytes_sent(void);
