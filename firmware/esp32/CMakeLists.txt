# -----------------------------------------------
# Copyright (c) 2026 Frankini
# SPDX-License-Identifier: MPL-2.0
# -----------------------------------------------

# The ESP32 radio firmware (README.md), built with ESP-IDF v5.5 for one board at a time: `idf.py build` for the default
# board, `idf.py -DESP32_BOARD=<name> build` for another one in boards/ (a fresh build folder per board).
cmake_minimum_required(VERSION 3.16)
set(ESP32_BOARD "xiao-esp32c5" CACHE STRING "The board: boards/<name>.defaults")
option(ESP32_LINK_TESTS "Build the link test commands (sink, source, burst)" OFF)
set(SDKCONFIG_DEFAULTS "sdkconfig.defaults;boards/${ESP32_BOARD}.defaults")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# Only the components the firmware uses are built.
idf_build_set_property(MINIMAL_BUILD ON)
project(esp32-radio)
