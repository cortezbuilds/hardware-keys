// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// The target links esp.c only. A host test must supply its own implementation.
bool source_start(void);
bool source_read(uint8_t *block, size_t size);
int64_t clock_us(void);
void sleep_tick(void);
