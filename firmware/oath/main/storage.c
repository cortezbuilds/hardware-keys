// SPDX-License-Identifier: MPL-2.0
#include "lab.h"

#include <stdalign.h>
#include <string.h>

#include "esp_partition.h"
#include "fs.h"
#include "oath.h"
#include "rand.h"

enum {
    STORE_OFFSET = 0x200000,
    STORE_SIZE = 0x100000,
    BLOCK_SIZE = 4096,
    BLOCK_COUNT = STORE_SIZE / BLOCK_SIZE,
    ATTR_FORMAT = 0x80,
};

static const uint8_t format[] = "hardware-keys/oath/1";
static const esp_partition_t *partition;
static alignas(4) uint8_t read_cache[LFS_CACHE_SIZE];
static alignas(4) uint8_t prog_cache[LFS_CACHE_SIZE];
static alignas(4) uint8_t lookahead[BLOCK_COUNT / 8];

static int io_failure(void) {
    lab_fault();
    return LFS_ERR_IO;
}

static bool in_block(lfs_block_t block, lfs_off_t off, lfs_size_t size) {
    return block < BLOCK_COUNT && off <= BLOCK_SIZE && size <= BLOCK_SIZE - off;
}

static int read_block(const struct lfs_config *cfg, lfs_block_t block, lfs_off_t off,
                      void *data, lfs_size_t size) {
    (void)cfg;
    if (!in_block(block, off, size) ||
        esp_partition_read(partition, block * BLOCK_SIZE + off, data, size) != ESP_OK)
        return io_failure();
    return 0;
}

static int program_block(const struct lfs_config *cfg, lfs_block_t block, lfs_off_t off,
                         const void *data, lfs_size_t size) {
    (void)cfg;
    if (!in_block(block, off, size) ||
        esp_partition_write(partition, block * BLOCK_SIZE + off, data, size) != ESP_OK)
        return io_failure();
    return 0;
}

static int erase_block(const struct lfs_config *cfg, lfs_block_t block) {
    (void)cfg;
    if (block >= BLOCK_COUNT ||
        esp_partition_erase_range(partition, block * BLOCK_SIZE, BLOCK_SIZE) != ESP_OK)
        return io_failure();
    return 0;
}

static int sync_blocks(const struct lfs_config *cfg) {
    (void)cfg;
    // The partition API completes each program/erase synchronously.
    return 0;
}

static const struct lfs_config config = {
    .read = read_block,
    .prog = program_block,
    .erase = erase_block,
    .sync = sync_blocks,
    .read_size = 16,
    .prog_size = 256,
    .block_size = BLOCK_SIZE,
    .block_count = BLOCK_COUNT,
    .block_cycles = 500,
    .cache_size = LFS_CACHE_SIZE,
    .lookahead_size = sizeof(lookahead),
    .read_buffer = read_cache,
    .prog_buffer = prog_cache,
    .lookahead_buffer = lookahead,
};

static bool uniform(const uint8_t *data, size_t size, uint8_t byte) {
    for (size_t i = 0; i < size; ++i)
        if (data[i] != byte) return false;
    return true;
}

static bool valid_handle(const uint8_t *handle) {
    return !uniform(handle, HANDLE_LEN, 0) && !uniform(handle, HANDLE_LEN, 0xff);
}

// Commit the empty store and its attributes together. Never call the generic
// installer on an existing partition: it can truncate on a failed size probe.
static bool create_store(void) {
    uint8_t handle[HANDLE_LEN];
    random_buffer(handle, sizeof(handle));
    if (!valid_handle(handle)) return false;
    const struct lfs_attr attrs[] = {
        {ATTR_KEY, NULL, 0},
        {ATTR_HANDLE, handle, sizeof(handle)},
        {ATTR_FORMAT, (void *)format, sizeof(format)},
    };
    return write_file_attrs("oath", attrs, sizeof(attrs) / sizeof(attrs[0]), NULL, 0, 1) == 0;
}

static int check_root(void *ctx, const struct lfs_info *info) {
    (void)ctx;
    if (info->type != LFS_TYPE_REG || strcmp(info->name, "oath") != 0)
        return LFS_ERR_CORRUPT;
    return 0;
}

bool lab_storage_init(void) {
    partition = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x40, "oath");
    if (!partition || partition->address != STORE_OFFSET || partition->size != STORE_SIZE ||
        partition->erase_size != BLOCK_SIZE || partition->encrypted)
        return false;

    // Prove the entire partition is erased before permitting a format. A
    // read error, failed mount or partial first boot never triggers recovery.
    bool erased = true;
    for (size_t off = 0; off < STORE_SIZE; off += sizeof(read_cache)) {
        if (esp_partition_read(partition, off, read_cache, sizeof(read_cache)) != ESP_OK)
            return false;
        if (!uniform(read_cache, sizeof(read_cache), 0xff)) {
            erased = false;
            break;
        }
    }
    if (erased && fs_format(&config) != 0) return false;
    if (fs_mount(&config) != 0) return false;
    if (erased && !create_store()) return false;

    uint8_t marker[sizeof(format)], handle[HANDLE_LEN];
    return fs_scan_root(check_root, NULL) == 0 &&
           read_attr("oath", ATTR_FORMAT, marker, sizeof(marker)) == sizeof(marker) &&
           memcmp(marker, format, sizeof(marker)) == 0 &&
           get_attr_size("oath", ATTR_KEY) == 0 &&
           read_attr("oath", ATTR_HANDLE, handle, sizeof(handle)) == sizeof(handle) &&
           valid_handle(handle);
}
