# SPDX-License-Identifier: MPL-2.0
cmake_minimum_required(VERSION 3.16)
set(COMPONENTS main)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(ck_port_probe)
if(NOT IDF_TARGET STREQUAL "esp32s3")
    message(FATAL_ERROR "Only the ESP32-S3 build probe is supported")
endif()
