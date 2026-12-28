# -----------------------------------------------
# Copyright (c) 2026 Frankini
# SPDX-License-Identifier: MPL-2.0
# -----------------------------------------------

idf_component_register(SRCS "main.c" "usb_link.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES esp_wifi esp_event esp_timer esp_ringbuf esp_hw_support esp_rom hal soc)
# The link test commands (CMD_SINK, CMD_SOURCE, CMD_BURST) only in a firmware built for them:
# `idf.py -DESP32_LINK_TESTS=ON build`.
if(ESP32_LINK_TESTS)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE LINK_TESTS=1)
else()
    target_compile_definitions(${COMPONENT_LIB} PRIVATE LINK_TESTS=0)
endif()
