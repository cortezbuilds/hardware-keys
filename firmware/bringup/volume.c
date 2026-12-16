// SPDX-License-Identifier: MPL-2.0
// Disposable combined lab. Single owner, no rollback or repair path.
#include "volume.h"
#include <admin.h>
#include <ctap.h>
#include <device-config.h>
#include <ecc.h>
#include <esp_app_desc.h>
#include <esp_partition.h>
#include <fs.h>
#include <memzero.h>
#include <oath.h>
#include <openpgp.h>
#include <piv.h>
#include <platform-config.h>
#include <sha.h>
#include <stdalign.h>
#include <string.h>

int lab_read_features(void);
bool lab_ctap_valid(void);

enum {
    BASE = 0x300000, SIZE = 0x100000, SECTOR = 4096, PAGE = 256,
    BLOCKS = 64, LFS_START = SIZE - BLOCKS * SECTOR, CONFIG = LFS_START - SECTOR,
    FIRST = SECTOR, RECORD = 2 * PAGE, HASH = SHA256_DIGEST_LENGTH,
    RESERVE = 8 * SECTOR, GROWTH = 4 * SECTOR
};
_Static_assert((CONFIG - FIRST) / RECORD == 1520 && PLATFORM_CONFIG_PAGE_SIZE == 512,
               "review partition geometry");

static const esp_partition_t *part;
static bool failed, ready, active, intent;
static size_t cursor;
static uint8_t chain[HASH];
static uint8_t leaves[BLOCKS + 1][HASH];
static bool dirty[BLOCKS + 1];

static bool stop(void) {
    failed = true;
    return false;
}

static int io_failure(void) {
    stop();
    return LFS_ERR_IO;
}

static bool uniform(const void *src, size_t n, uint8_t value) {
    const uint8_t *p = src;
    for (size_t i = 0; i < n; ++i)
        if (p[i] != value) return false;
    return true;
}

static bool fetch(size_t off, void *p, size_t n) {
    if (failed || !part || !p || off > SIZE || n > SIZE - off ||
        esp_partition_read(part, off, p, n) != ESP_OK) return stop();
    return true;
}

static bool empty(size_t off, size_t n) {
    alignas(4) uint8_t buf[512];
    while (n) {
        size_t step = n < sizeof(buf) ? n : sizeof(buf);
        if (!fetch(off, buf, step) || !uniform(buf, step, 0xff)) return false;
        off += step;
        n -= step;
    }
    return true;
}

// Check every physical program and erase, including the journal itself.
static bool program(size_t off, const void *p, size_t n) {
    alignas(4) uint8_t buf[LFS_CACHE_SIZE];
    if (failed || !p || n > sizeof(buf) || off > SIZE || n > SIZE - off ||
        esp_partition_write(part, off, p, n) != ESP_OK ||
        !fetch(off, buf, n) || memcmp(buf, p, n)) return stop();
    memzero(buf, sizeof(buf));
    return true;
}

static bool erase(size_t off) {
    if (failed || off < CONFIG || off > SIZE - SECTOR || off % SECTOR ||
        esp_partition_erase_range(part, off, SECTOR) != ESP_OK ||
        !empty(off, SECTOR)) return stop();
    return true;
}

// Each transaction has two pages. A fully programmed intent page points
// to the preceding chain. A complete seal holds the resulting volume hash.
// An interrupted record permanently blocks reuse of this lab partition.
static bool changing(size_t sector) {
    if (!active || failed || cursor >= CONFIG || sector > BLOCKS) return stop();
    if (!intent) {
        uint8_t begin[PAGE] = {0};
        memcpy(begin, chain, HASH);
        if (!empty(cursor, RECORD) || !program(cursor, begin, PAGE)) return stop();
        intent = true;
    }
    dirty[sector] = true;
    return true;
}

static void advance(const uint8_t digest[HASH]) {
    uint8_t pair[2 * HASH];
    memcpy(pair, chain, HASH);
    memcpy(pair + HASH, digest, HASH);
    sha256_raw(pair, sizeof(pair), chain);
    cursor += RECORD;
}

// Read every sector on boot. Between commits only the single worker can
// change the volume, so reread just the affected sectors for publication.
static bool root_digest(uint8_t digest[HASH]) {
    alignas(4) uint8_t buf[512];
    sha256_ctx_t ctx;
    for (size_t i = 0; i <= BLOCKS; ++i) {
        if (!dirty[i]) continue;
        sha256_init(&ctx);
        for (size_t off = CONFIG + i * SECTOR; off < CONFIG + (i + 1) * SECTOR; off += sizeof(buf)) {
            if (!fetch(off, buf, sizeof(buf))) {
                sha256_final(&ctx, digest);
                memzero(buf, sizeof(buf));
                return false;
            }
            sha256_update(&ctx, buf, sizeof(buf));
        }
        sha256_final(&ctx, leaves[i]);
        dirty[i] = false;
    }
    memzero(buf, sizeof(buf));
    sha256_init(&ctx);
    for (size_t i = 0; i <= BLOCKS; ++i) sha256_update(&ctx, leaves[i], HASH);
    sha256_final(&ctx, digest);
    return true;
}

static bool scan(void) {
    const esp_app_desc_t *app = esp_app_get_description();
    uint8_t marker[64] = "cortezbuilds/combined/lab/v1", stored[64];
    if (!app || uniform(app->app_elf_sha256, HASH, 0) || uniform(app->app_elf_sha256, HASH, 255))
        return false;
    memcpy(marker + HASH, app->app_elf_sha256, HASH);
    if (!fetch(0, stored, sizeof(stored)) || memcmp(marker, stored, sizeof(stored)) ||
        !empty(sizeof(marker), FIRST - sizeof(marker))) return false;
    sha256_raw(marker, sizeof(marker), chain);
    uint8_t record[RECORD], last[HASH] = {0};
    cursor = FIRST;
    while (cursor < CONFIG) {
        if (!fetch(cursor, record, RECORD)) return false;
        if (uniform(record, RECORD, 255)) break;
        if (memcmp(record, chain, HASH) || !uniform(record + HASH, PAGE - HASH, 0) ||
            !uniform(record + PAGE + HASH, PAGE - HASH, 0)) return false;
        memcpy(last, record + PAGE, HASH);
        advance(last);
    }
    if (cursor >= CONFIG || !empty(cursor, CONFIG - cursor)) return false;
    if (cursor == FIRST) return empty(CONFIG, SIZE - CONFIG);
    for (size_t i = 0; i <= BLOCKS; ++i) dirty[i] = true;
    uint8_t digest[HASH];
    return root_digest(digest) && !memcmp(last, digest, HASH);
}

static bool in_block(lfs_block_t b, lfs_off_t off, lfs_size_t n) {
    return b < BLOCKS && off <= SECTOR && n <= SECTOR - off;
}

static int load(const struct lfs_config *cfg, lfs_block_t b, lfs_off_t off, void *p, lfs_size_t n) {
    (void)cfg;
    if (!in_block(b, off, n) || !fetch(LFS_START + b * SECTOR + off, p, n)) return io_failure();
    return 0;
}

static int write_block(const struct lfs_config *cfg, lfs_block_t b, lfs_off_t off,
                       const void *p, lfs_size_t n) {
    (void)cfg;
    if (!in_block(b, off, n) || !changing(b + 1) ||
        !program(LFS_START + b * SECTOR + off, p, n)) return io_failure();
    return 0;
}

static int erase_block(const struct lfs_config *cfg, lfs_block_t b) {
    (void)cfg;
    if (b >= BLOCKS || !changing(b + 1) || !erase(LFS_START + b * SECTOR)) return io_failure();
    return 0;
}

static int flush(const struct lfs_config *cfg) {
    (void)cfg;
    return failed ? LFS_ERR_IO : 0;
}

static alignas(4) uint8_t rd[LFS_CACHE_SIZE], wr[LFS_CACHE_SIZE], lookahead[BLOCKS / 8];
static const struct lfs_config config = {
    .read = load, .prog = write_block, .erase = erase_block, .sync = flush,
    .read_size = 16, .prog_size = PAGE, .block_size = SECTOR, .block_count = BLOCKS,
    .block_cycles = 500, .cache_size = sizeof(rd), .lookahead_size = sizeof(lookahead),
    .read_buffer = rd, .prog_buffer = wr, .lookahead_buffer = lookahead,
};

int platform_config_page_read(size_t off, void *p, size_t n) {
    if (off > PLATFORM_CONFIG_PAGE_SIZE || n > PLATFORM_CONFIG_PAGE_SIZE - off ||
        !fetch(CONFIG + off, p, n)) return io_failure();
    return 0;
}

int platform_config_page_write(const void *p, size_t n) {
    if (n != PLATFORM_CONFIG_PAGE_SIZE || !p || !changing(0) ||
        !erase(CONFIG) || !program(CONFIG, p, n)) return io_failure();
    return 0;
}

// Configuration and applet handlers must agree on every mandatory field.
// The Core reader also checks the page checksum.
static bool page_valid(void) {
    static const uint8_t header[288] = {
        255,255,255,255, 'F','C','K','C', 1,32,0,2, 1,0x15,0,0,
        [21] = 2,0,128, 255,255,255,255,255,255,255,255
    };
    uint8_t page[PLATFORM_CONFIG_PAGE_SIZE];
    if (platform_config_page_read(0, page, sizeof(page)) || memcmp(page, header, sizeof(header)) ||
        !device_config_is_initialized()) return false;
    size_t off = sizeof(header);
    unsigned seen = 0;
    while (off < 508 && page[off] != 255) {
        uint8_t tag = page[off++];
        if (tag < 1 || tag > 3 || (seen & (1u << tag)) || off == 508) return false;
        size_t len = page[off++];
        if (!len || len > 508 - off) return false;
        seen |= 1u << tag;
        off += len;
    }
    const piv_algorithm_extension_config_t disabled = {0};
    piv_algorithm_extension_config_t piv;
    return seen == 14 && uniform(page + off, 508 - off, 255) &&
           !piv_platform_algorithm_extension_config_read(&piv) &&
           !memcmp(&piv, &disabled, sizeof(piv));
}

struct file_spec {
    const char *path;
    uint16_t minimum, maximum;
};

static const struct file_spec files[] = {
    {"pgp-data",0,0}, {"pgp-sigk",sizeof(ecc_key_t),sizeof(ecc_key_t)},
    {"pgp-deck",sizeof(ecc_key_t),sizeof(ecc_key_t)}, {"pgp-autk",sizeof(ecc_key_t),sizeof(ecc_key_t)},
    {"pgp-sigc",0,1152}, {"pgp-decc",0,1152}, {"pgp-autc",0,1152},
    {"pgp-pw1",6,64}, {"pgp-pw3",8,64}, {"pgp-rc",0,64},
    {"piv-ccc",53,53}, {"piv-chu",61,61}, {"piv-k9b",24,24}, {"piv-pin",8,8}, {"piv-puk",8,8},
    {"ctap_cert",0,0}, {"ctap_dc",0,300}, {"ctap_dm",0,70},
    {"ctap_mpr",0,0}, {"ctap_lb",17,17}, {"oath",0,4 * sizeof(OATH_RECORD)},
    // Created lazily on 9C generation and certificate enrollment.
    {"piv-k9c",sizeof(ecc_key_t),sizeof(ecc_key_t)}, {"piv-c9c",1,PIV_CERT_OBJECT_MAX_SIZE}
};
enum { FILES = sizeof(files) / sizeof(*files), REQUIRED = FILES - 2 };
_Static_assert(FILES < 32, "root inventory mask");

static int visit(void *ctx, const struct lfs_info *info) {
    uint32_t *seen = ctx;
    for (unsigned i = 0; i < FILES; ++i) {
        if (strcmp(files[i].path, info->name)) continue;
        if (info->type != LFS_TYPE_REG || (*seen & (1u << i)) ||
            info->size < files[i].minimum || info->size > files[i].maximum) return LFS_ERR_CORRUPT;
        *seen |= 1u << i;
        return 0;
    }
    return LFS_ERR_CORRUPT;
}

static uint8_t handle[HANDLE_LEN];
static unsigned position;

// Only the public #31 trace can advance the record count, moving factor
// or tombstones. A deleted record cannot be reused under the same handle.
static bool otp_valid(void) {
    static const char *const names[] = {"LAB-HOTP", "LAB-TOTP-1", "LAB-TOTP-256", "LAB-TOTP-512"};
    static const uint8_t types[] = {0x11, 0x21, 0x22, 0x23};
    static const uint8_t lengths[] = {20, 20, 32, 64};
    uint8_t id[HANDLE_LEN];
    int n = get_file_size("oath");
    if (n < 0 || n > (int)(4 * sizeof(OATH_RECORD)) || n % sizeof(OATH_RECORD) ||
        get_attr_size("oath", ATTR_KEY) ||
        read_attr("oath", ATTR_HANDLE, id, sizeof(id)) != sizeof(id) ||
        uniform(id, sizeof(id), 0) || uniform(id, sizeof(id), 255) ||
        (ready && memcmp(id, handle, sizeof(id)))) return false;
    unsigned count = n / sizeof(OATH_RECORD), next = 0, deleted = 0;
    for (unsigned i = 0; i < count; ++i) {
        OATH_RECORD r, expected = {0};
        if (read_file("oath", &r, i * sizeof(r), sizeof(r)) != sizeof(r)) return false;
        if (!i) next = expected.challenge[7] = r.challenge[7];
        if (!r.name_len) {
            if (i != deleted || next != 10) return false;
            ++deleted;
        } else expected.name_len = strlen(names[i]);
        memcpy(expected.name, names[i], strlen(names[i]));
        expected.key_len = 2 + lengths[i];
        expected.key[0] = types[i];
        expected.key[1] = i ? 8 : 6;
        for (unsigned j = 0; j < lengths[i]; ++j) expected.key[2 + j] = '0' + (j + 1) % 10;
        if (memcmp(&r, &expected, sizeof(r))) return false;
    }
    unsigned step = count + next + deleted;
    if (next > 10 || (count != 4 && next) ||
        (ready && (step < position || step > position + 1))) return false;
    memcpy(handle, id, sizeof(id));
    position = step;
    return true;
}

static bool valid(void) {
    static const char *const pins[] = {"pgp-pw1","pgp-pw3","pgp-rc","piv-pin","piv-puk"};
    uint32_t seen = 0;
    const uint32_t required = (1u << REQUIRED) - 1;
    if ((!ready || dirty[0]) && !page_valid()) return false;
    if (fs_has_free_space(GROWTH, RESERVE) != 1 || fs_scan_root(visit, &seen) ||
        (seen & required) != required || ((seen >> REQUIRED) == 2)) return false;
    for (size_t i = 0; i < sizeof(pins) / sizeof(*pins); ++i) {
        uint8_t tries, maximum;
        if (read_attr(pins[i], 0, &tries, 1) != 1 || read_attr(pins[i], 1, &maximum, 1) != 1 ||
            maximum != 3 || tries > maximum) return false;
    }
    // The full credential validation runs at installation and cold boot.
    // Avoid touching CTAP transient caches during a live session.
    uint8_t general[9], retries;
    int resident = get_file_size("ctap_dc");
    int pin = get_attr_size("ctap_cert", 2);
    return get_attr_size("pgp-data", TAG_DIGITAL_SIG_COUNTER) == 3 && otp_valid() &&
           (resident == 0 || resident == 300) && get_file_size("ctap_dm") == (resident ? 70 : 0) &&
           read_attr("ctap_dc", 0, general, sizeof(general)) == sizeof(general) &&
           general[0] <= (resident ? 1 : 0) && uniform(general + 1, 8, 0) &&
           (pin == 16 || (!pin && !resident)) &&
           read_attr("ctap_cert", 3, &retries, 1) == 1 && retries <= 8 && (pin || retries == 8) &&
           (ready || lab_ctap_valid()) && !failed;
}

bool volume_begin(void) {
    if (!ready || failed || active || intent || cursor >= CONFIG) return stop();
    active = true;
    return true;
}

bool volume_cancel(void) {
    if (!active || intent || failed) return stop();
    active = false;
    return true;
}

bool volume_finish(void) {
    if (!active || failed) return stop();
    active = false;
    if (!intent) return true;
    uint8_t seal[PAGE] = {0};
    if (!valid() || !root_digest(seal) || !program(cursor + PAGE, seal, PAGE)) return stop();
    advance(seal);
    intent = false;
    return true;
}

static bool initialize_blank(void) {
    const admin_device_config_t flags = {.openpgp_ccid_en=1, .piv_ccid_en=1, .webauthn_en=1};
    active = true;
    for (size_t i = 0; i <= BLOCKS; ++i) dirty[i] = true;
    return changing(0) && !fs_format(&config) && !fs_mount(&config) &&
           !admin_platform_device_config_write(&flags) && !device_config_set_nfc_enabled(0) &&
           !lab_read_features() && !openpgp_install(1) && !piv_install(1) &&
           !ctap_install(1) && !oath_install(1) && !device_config_mark_initialized() &&
           volume_finish();
}

bool volume_boot(void) {
    if (part || failed) return stop();
    part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x41, "combined");
    if (!part || part->address != BASE || part->size != SIZE || part->erase_size != SECTOR ||
        part->encrypted || !scan()) return stop();
    if (cursor == FIRST) {
        if (!initialize_blank()) return stop();
    } else if (fs_mount(&config) || !valid() || lab_read_features() ||
               openpgp_install(0) || piv_install(0) || ctap_install(0) || oath_install(0) || failed) {
        return stop();
    }
    ready = true;
    return true;
}
