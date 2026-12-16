# SPDX-License-Identifier: MPL-2.0
cmake_minimum_required(VERSION 3.16)
set(COMPONENTS main)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(ck_oath_lab)
if(NOT IDF_TARGET STREQUAL "esp32s3")
    message(FATAL_ERROR "ESP32-S3 only")
endif()
# Local registry copies, component manager disabled. Preserve the wrapper's dependency.
idf_component_get_property(wrapper esp_tinyusb COMPONENT_LIB)
idf_component_get_property(stack tinyusb COMPONENT_LIB)
target_link_libraries(${wrapper} PUBLIC ${stack})
