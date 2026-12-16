// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>

enum { ESP_OK = 0, ESP_PARTITION_TYPE_DATA = 1 };
typedef struct {
    size_t address, size, erase_size;
    bool encrypted;
} esp_partition_t;

const esp_partition_t *esp_partition_find_first(int type, int subtype, const char *label);
int esp_partition_read(const esp_partition_t *p, size_t off, void *data, size_t size);
int esp_partition_write(const esp_partition_t *p, size_t off, const void *data, size_t size);
int esp_partition_erase_range(const esp_partition_t *p, size_t off, size_t size);
