# SPDX-License-Identifier: MPL-2.0
cmake_minimum_required(VERSION 3.16)
set(COMPONENTS main)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(ck_platform)
if(NOT IDF_TARGET STREQUAL "esp32s3")
    message(FATAL_ERROR "S3 only")
endif()
