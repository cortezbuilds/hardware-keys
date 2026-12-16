// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stddef.h>
#include <stdbool.h>
enum { ESP_OK = 0, ESP_PARTITION_TYPE_DATA = 1 };
typedef struct { size_t address, size, erase_size; bool encrypted; } esp_partition_t;
const esp_partition_t *esp_partition_find_first(unsigned, unsigned, const char *);
int esp_partition_read(const esp_partition_t *, size_t, void *, size_t);
int esp_partition_write(const esp_partition_t *, size_t, const void *, size_t);
int esp_partition_erase_range(const esp_partition_t *, size_t, size_t);
