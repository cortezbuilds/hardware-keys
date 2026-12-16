// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "esp_partition.h"

extern uint8_t nor[0x100000];
extern esp_partition_t nor_geometry;
extern size_t programs, cut, erases, corrupt;
extern bool read_fault;
void nor_mark(void);
