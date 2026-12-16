// SPDX-License-Identifier: MPL-2.0
// The Python parent retains only a shared anonymous flash image across boots.
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ccid.h"
#include "esp_partition.h"
#include "esp_random.h"
#include "fs.h"
#include "lab.h"

static const esp_partition_t part = {0x200000, 0x100000, 4096, false};
static uint8_t *flash;
static const char *scenario;

const esp_partition_t *esp_partition_find_first(int type, int subtype, const char *label) {
    assert(type == ESP_PARTITION_TYPE_DATA && subtype == 0x40 && !strcmp(label, "oath"));
    return &part;
}

void esp_fill_random(void *data, size_t size) {
    // Every existing store must reuse its original handle.
    assert(!strcmp(scenario, "fresh") || !strcmp(scenario, "bad-handle"));
    memset(data, !strcmp(scenario, "fresh") ? 0x42 : 0, size);
}

int esp_partition_read(const esp_partition_t *p, size_t off, void *data, size_t size) {
    assert(p == &part && off <= p->size && size <= p->size - off);
    if (!strcmp(scenario, "read-error") && off + size == p->size) return -1;
    memcpy(data, flash + off, size);
    return ESP_OK;
}

int esp_partition_write(const esp_partition_t *p, size_t off, const void *data, size_t size) {
    assert(p == &part && off <= p->size && size <= p->size - off);
    bool interrupted = !strcmp(scenario, "torn-write");
    for (size_t i = 0; i < (interrupted ? size / 2 : size); ++i) {
        uint8_t value = ((const uint8_t *)data)[i];
        assert((flash[off + i] & value) == value); // no 0 -> 1 without an erase
        flash[off + i] = value;
    }
    return interrupted ? -1 : ESP_OK;
}

int esp_partition_erase_range(const esp_partition_t *p, size_t off, size_t size) {
    assert(p == &part && size == p->erase_size && off % size == 0 && off <= p->size - size);
    memset(flash + off, 0xff, size);
    return ESP_OK;
}

int main(int argc, char **argv) {
    if (argc != 3) return 1;
    int fd = atoi(argv[1]);
    scenario = argv[2];
    struct stat status;
    if (fcntl(fd, F_GET_SEALS) < 0 || fstat(fd, &status) || status.st_size != (off_t)part.size)
        return 1;
    flash = mmap(NULL, part.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (flash == MAP_FAILED) return 1;
    alarm(15);
    if (!lab_init()) return 2;
    if (!strcmp(scenario, "truncate")) return truncate_file("oath", 1) != 0;

    // One length-prefixed bulk OUT packet per request. A zero-length response
    // means the real CCID receiver needs more packets before replying.
    uint8_t packet[CCID_PACKET], reply[CCID_REPLY_BUFFER];
    int count;
    while ((count = getchar()) != EOF) {
        if (count > CCID_PACKET || fread(packet, 1, count, stdin) != (size_t)count) return 1;
        size_t size = ccid_receive(packet, count, reply);
        if (size > sizeof(reply) || putchar(size & 0xff) == EOF || putchar(size >> 8) == EOF ||
            fwrite(reply, 1, size, stdout) != size || fflush(stdout))
            return 1;
    }
    return ferror(stdin) ? 1 : 0;
}
