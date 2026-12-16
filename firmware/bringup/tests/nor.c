// SPDX-License-Identifier: MPL-2.0
// RAM-only NOR double with torn-program injection.
#include "nor.h"
#include "esp_app_desc.h"
#include <assert.h>
#include <string.h>

#if !defined(__linux__) || defined(ESP_PLATFORM) || defined(NDEBUG)
#error "Use the Linux-only fake partition with assertions"
#endif

uint8_t nor[0x100000];
esp_partition_t nor_geometry = {0x300000, sizeof(nor), 4096, false};
static const esp_app_desc_t app = {.app_elf_sha256 = {7, 11, 23, 41}};
size_t programs, cut, erases, corrupt;
bool read_fault;

void nor_mark(void) {
    const uint8_t marker[32] = "cortezbuilds/combined/lab/v1";
    memset(nor, 255, sizeof(nor));
    memcpy(nor, marker, sizeof(marker));
    memcpy(nor + 32, app.app_elf_sha256, 32);
    programs = erases = cut = corrupt = 0;
    read_fault = false;
}

const esp_app_desc_t *esp_app_get_description(void) { return &app; }

const esp_partition_t *esp_partition_find_first(unsigned type, unsigned subtype, const char *name) {
    assert(type == ESP_PARTITION_TYPE_DATA && subtype == 0x41 && !strcmp(name, "combined"));
    return &nor_geometry;
}

int esp_partition_read(const esp_partition_t *part, size_t off, void *p, size_t n) {
    assert(part == &nor_geometry && off < sizeof(nor) && n <= sizeof(nor) - off);
    if (read_fault) return -1;
    memcpy(p, nor + off, n);
    return ESP_OK;
}

int esp_partition_write(const esp_partition_t *part, size_t off, const void *p, size_t n) {
    assert(part == &nor_geometry && off >= 4096 && off < sizeof(nor) && n <= sizeof(nor) - off);
    assert(n && !(n % 256) && !(off % 256));
    bool interrupted = ++programs == cut;
    if (interrupted) n /= 2;
    for (size_t i = 0; i < n; ++i) {
        uint8_t b = ((const uint8_t *)p)[i];
        assert((nor[off+i] & b) == b);
        nor[off+i] = b;
    }
    if (programs == corrupt) nor[off + n - 1] ^= 1;
    return interrupted ? -1 : ESP_OK;
}

int esp_partition_erase_range(const esp_partition_t *part, size_t off, size_t n) {
    assert(part == &nor_geometry && n == 4096 && !(off % n) && off >= sizeof(nor) - 65 * n);
    assert(off < sizeof(nor) && n <= sizeof(nor) - off);
    ++erases;
    memset(nor + off, 255, n);
    return ESP_OK;
}
