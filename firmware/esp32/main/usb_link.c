// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

#include "usb_link.h"

#include <string.h>

#include "esp_intr_alloc.h"
#include "esp_private/periph_ctrl.h"
#include "freertos/semphr.h"
#include "hal/usb_serial_jtag_ll.h"
#include "soc/periph_defs.h"
#include "soc/soc_caps.h"
#include "sdkconfig.h"

// The interrupt and usb_link_kick keep out of each other's way by turning interrupts off, which holds on one core
// only.
#if !CONFIG_FREERTOS_UNICORE
#error "usb_link.c needs FreeRTOS on one core (CONFIG_FREERTOS_UNICORE)"
#endif

#define PACKET 64
#define RX_BYTES 16384 // a power of two

#if !SOC_RCC_IS_INDEPENDENT
#define LINK_RCC_ATOMIC() PERIPH_RCC_ATOMIC()
#else
#define LINK_RCC_ATOMIC()
#endif

static RingbufHandle_t to_pc;
static uint8_t *tx_item;    // the message being sent, taken from to_pc
static size_t tx_size, tx_done;
static bool tx_full_packet; // the last packet sent was a full one: the host waits for more or a zero-length packet
static volatile uint32_t tx_bytes;
static bool tx_active; // IN_EMPTY unmasked: the interrupt keeps the IN FIFO filled
static portMUX_TYPE tx_lock = portMUX_INITIALIZER_UNLOCKED;

static uint8_t rx_ring[RX_BYTES];
static volatile uint32_t rx_head, rx_tail; // free-running: written by the interrupt, read by the reader
static volatile bool rx_paused;            // the OUT FIFO left full, its interrupt masked, until the reader makes room
static SemaphoreHandle_t rx_ready;

// Fills the IN FIFO from the queued messages. True when bytes were written.
static bool fill_in_fifo(BaseType_t *woken) {
    int written = 0;
    while (usb_serial_jtag_ll_txfifo_writable()) {
        if (tx_item == NULL) {
            tx_item = xRingbufferReceiveFromISR(to_pc, &tx_size);
            tx_done = 0;
            if (tx_item == NULL) {
                break;
            }
        }
        int n = usb_serial_jtag_ll_write_txfifo(tx_item + tx_done, tx_size - tx_done);
        written += n;
        tx_done += n;
        if (tx_done == tx_size) {
            vRingbufferReturnItemFromISR(to_pc, tx_item, woken);
            tx_bytes += tx_size;
            tx_item = NULL;
        }
        if (n == 0) {
            break;
        }
    }
    if (written == 0) {
        return false;
    }
    // The FIFO was empty (IN_EMPTY), so at most one packet was written: a full one has gone out by itself, a shorter
    // one goes now.
    tx_full_packet = written == PACKET;
    usb_serial_jtag_ll_txfifo_flush();
    return true;
}

static void on_interrupt(void *arg) {
    BaseType_t woken = pdFALSE;
    uint32_t status = usb_serial_jtag_ll_get_intsts_mask();

    if (status & USB_SERIAL_JTAG_INTR_SERIAL_IN_EMPTY) {
        usb_serial_jtag_ll_clr_intsts_mask(USB_SERIAL_JTAG_INTR_SERIAL_IN_EMPTY);
        if (usb_serial_jtag_ll_txfifo_writable() && !fill_in_fifo(&woken)) {
            if (tx_full_packet) {
                // Nothing more to send after a full packet: a zero-length packet ends the transfer for the host.
                usb_serial_jtag_ll_txfifo_flush();
                tx_full_packet = false;
            }
            // Masked until usb_link_kick. A message queued meanwhile was queued before this interrupt ran (the chip
            // has one core), so fill_in_fifo has seen it.
            usb_serial_jtag_ll_disable_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_IN_EMPTY);
            tx_active = false;
        }
    }

    if (status & USB_SERIAL_JTAG_INTR_SERIAL_OUT_RECV_PKT) {
        if (RX_BYTES - (rx_head - rx_tail) >= PACKET) {
            usb_serial_jtag_ll_clr_intsts_mask(USB_SERIAL_JTAG_INTR_SERIAL_OUT_RECV_PKT);
            uint8_t packet[PACKET];
            int n = usb_serial_jtag_ll_read_rxfifo(packet, PACKET);
            for (int i = 0; i < n; i++) {
                rx_ring[(rx_head + i) & (RX_BYTES - 1)] = packet[i];
            }
            rx_head += n;
            xSemaphoreGiveFromISR(rx_ready, &woken);
        } else {
            // The status stays set: unmasking it again in usb_link_read brings this interrupt back.
            usb_serial_jtag_ll_disable_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_OUT_RECV_PKT);
            rx_paused = true;
        }
    }

    if (woken) {
        portYIELD_FROM_ISR();
    }
}

esp_err_t usb_link_start(RingbufHandle_t queue) {
    to_pc = queue;
    rx_ready = xSemaphoreCreateBinary();
    if (rx_ready == NULL) {
        return ESP_ERR_NO_MEM;
    }
    LINK_RCC_ATOMIC() {
        usb_serial_jtag_ll_enable_bus_clock(true);
    }
#if USB_SERIAL_JTAG_LL_EXT_PHY_SUPPORTED
    usb_serial_jtag_ll_phy_enable_external(false);
    usb_serial_jtag_ll_phy_enable_pad(true);
#else
    usb_serial_jtag_ll_phy_set_defaults();
#endif
    // The status bits are left as they are: a packet already in the OUT FIFO is read at once.
    usb_serial_jtag_ll_ena_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_OUT_RECV_PKT);
    return esp_intr_alloc(ETS_USB_SERIAL_JTAG_INTR_SOURCE, 0, on_interrupt, NULL, NULL);
}

// When the link was idle, the FIFO is filled here: IN_EMPTY is raised only when the host takes a packet, so after
// a reset with nothing sent yet no interrupt would come by itself. With interrupts off, the interrupt cannot run
// meanwhile (one core).
void usb_link_kick(void) {
    BaseType_t woken = pdFALSE;
    taskENTER_CRITICAL(&tx_lock);
    if (!tx_active) {
        tx_active = true;
        if (usb_serial_jtag_ll_txfifo_writable()) {
            fill_in_fifo(&woken);
        }
        usb_serial_jtag_ll_ena_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_IN_EMPTY);
    }
    taskEXIT_CRITICAL(&tx_lock);
    if (woken) {
        portYIELD();
    }
}

size_t usb_link_read(uint8_t *buf, size_t max, TickType_t wait) {
    if (rx_head == rx_tail) {
        xSemaphoreTake(rx_ready, wait);
    }
    uint32_t tail = rx_tail;
    size_t n = rx_head - tail;
    if (n > max) {
        n = max;
    }
    for (size_t i = 0; i < n; i++) {
        buf[i] = rx_ring[(tail + i) & (RX_BYTES - 1)];
    }
    rx_tail = tail + n;
    if (rx_paused && n > 0) {
        rx_paused = false;
        usb_serial_jtag_ll_ena_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_OUT_RECV_PKT);
    }
    return n;
}

uint32_t usb_link_bytes_sent(void) {
    return tx_bytes;
}
