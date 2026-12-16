// SPDX-License-Identifier: MPL-2.0
// Isolated Linux copy only. Never map a host path or an ESP partition.
#include "store.h"
#include "peers.h"
#include "ctap_lab.h"
#include "otp.h"
#include <admin.h>
#include <assert.h>
#include <crc.h>
#include <ctap.h>
#include <device-config.h>
#include <fs.h>
#include <oath.h>
#include <openpgp.h>
#include <piv.h>
#include <platform-config.h>
#include <string.h>

#if !defined(__linux__) || defined(ESP_PLATFORM) || defined(NDEBUG) || defined(TEST) || defined(FUZZ)
#error "Use the Linux-only lab and normal applet paths"
#endif

enum { BLOCK = 4096, BLOCKS = 64, RESERVE = 8 * BLOCK, GROWTH = 4 * BLOCK };
static struct snapshot *image;
static bool writable, config_writable, refused;
_Static_assert(sizeof(image->bytes) == BLOCK * BLOCKS && sizeof(image->config) == PLATFORM_CONFIG_PAGE_SIZE,
               "storage dimensions");
int lab_read_features(void);

static int load(const struct lfs_config *c, lfs_block_t b, lfs_off_t off, void *p, lfs_size_t n) {
    if (b >= BLOCKS || off > BLOCK || n > BLOCK - off) return LFS_ERR_IO;
    memcpy(p, image->bytes[b] + off, n);
    return 0;
}

static int program(const struct lfs_config *c, lfs_block_t b, lfs_off_t off, const void *p, lfs_size_t n) {
    if (!writable || b >= BLOCKS || off > BLOCK || n > BLOCK - off) {
        refused = true;
        return LFS_ERR_IO;
    }
    for (size_t i = 0; i < n; ++i) {
        uint8_t v = ((const uint8_t *)p)[i];
        assert((image->bytes[b][off+i] & v) == v);
        image->bytes[b][off+i] = v;
    }
    return 0;
}

static int erase(const struct lfs_config *c, lfs_block_t b) {
    if (!writable || b >= BLOCKS) {
        refused = true;
        return LFS_ERR_IO;
    }
    memset(image->bytes[b], 0xff, BLOCK);
    return 0;
}

static int flush(const struct lfs_config *c) { return 0; }
static uint8_t rd[LFS_CACHE_SIZE], wr[LFS_CACHE_SIZE], lookahead[BLOCKS / 8];
static const struct lfs_config cfg = {
    .read = load, .prog = program, .erase = erase, .sync = flush, .read_size = 16, .prog_size = 256,
    .block_size = BLOCK, .block_count = BLOCKS, .block_cycles = 500, .cache_size = sizeof(rd),
    .lookahead_size = sizeof(lookahead), .read_buffer = rd, .prog_buffer = wr, .lookahead_buffer = lookahead,
};

int platform_config_page_read(size_t off, void *buf, size_t n) {
    if (!image || off > sizeof(image->config) || n > sizeof(image->config) - off) return -1;
    memcpy(buf, image->config + off, n);
    return 0;
}

int platform_config_page_write(const void *p, size_t n) {
    if (!image || !config_writable || !writable || n != sizeof(image->config)) {
        refused = true;
        return -1;
    }
    memcpy(image->config, p, n);
    return 0;
}

// Pinned little-endian Core v1 page. Validate even loader word, unused
// feature bits, keyboard data and padding not exposed by runtime readers.
static bool valid_page(void) {
    const uint8_t *p = image->config;
    uint8_t header[288] = {
        255,255,255,255, 'F','C','K','C', 1,32,0,2, 1,0x15,0,0,
        [21] = 2,0,128, 255,255,255,255,255,255,255,255
    };
    if (memcmp(p, header, sizeof(header)) || !device_config_is_initialized()) return false;
    size_t off = sizeof(header);
    unsigned seen = 0;
    while (off < 508 && p[off] != 255) {
        uint8_t tag = p[off++];
        if (tag < 1 || tag > 3 || (seen & (1u << tag)) || off == 508) return false;
        size_t len = p[off++];
        if (!len || len > 508 - off) return false;
        seen |= 1u << tag;
        off += len;
    }
    for (; off < 508; ++off) if (p[off] != 255) return false;
    // The applet checks also require exact lengths and pinned values for all three TLVs.
    return seen == 14;
}

static const char *const files[] = {
    "pgp-data", "pgp-sigk", "pgp-deck", "pgp-autk", "pgp-sigc", "pgp-decc", "pgp-autc",
    "pgp-pw1", "pgp-pw3", "pgp-rc", "piv-ccc", "piv-chu", "piv-k9b", "piv-pin", "piv-puk",
    "ctap_cert", "ctap_dc", "ctap_dm", "ctap_mpr", "ctap_lb", "oath", "piv-k9c"
};

// Independent read-only directory walk. Do not borrow the applets' cache.
static enum health inventory(void) {
    lfs_t lfs;
    lfs_dir_t dir;
    struct lfs_info info;
    struct lfs_config scan = cfg;
    uint8_t read_cache[LFS_CACHE_SIZE], write_cache[LFS_CACHE_SIZE], look[BLOCKS / 8];
    scan.read_buffer = read_cache;
    scan.prog_buffer = write_cache;
    scan.lookahead_buffer = look;
    if (lfs_mount(&lfs, &scan)) return CORRUPT;
    enum health state = CORRUPT;
    if (!lfs_dir_open(&lfs, &dir, "/")) {
        int rc;
        unsigned count = 0;
        while ((rc = lfs_dir_read(&lfs, &dir, &info)) > 0) {
            if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
            unsigned i = 0;
            while (i < sizeof(files)/sizeof(*files) && strcmp(files[i], info.name)) ++i;
            if (i == sizeof(files)/sizeof(*files) || info.type != LFS_TYPE_REG) {
                state = FOREIGN;
                break;
            }
            count |= 1u << i;
        }
        // Only PIV 9C may be absent.
        unsigned required = (1u << (sizeof(files)/sizeof(*files) - 1)) - 1;
        if (!rc) state = (count & required) == required ? INITIALIZED : PARTIAL;
        if (lfs_dir_close(&lfs, &dir)) state = CORRUPT;
    }
    return lfs_unmount(&lfs) ? CORRUPT : state;
}

void staging_writes(bool enable) {
    writable = enable;
    config_writable = false;
}

enum health validate_store(void) {
    staging_writes(false);
    if (refused || !valid_page()) return CORRUPT;
    int space = fs_has_free_space(GROWTH, RESERVE);
    if (space <= 0) return space < 0 ? CORRUPT : FULL;
    enum health state = inventory();
    if (state != INITIALIZED) return state;
    if (!card_valid() || !lab_ctap_valid() || !otp_valid() || refused) return CORRUPT;
    return INITIALIZED;
}

enum health inspect(struct snapshot *s) {
    image = s;
    staging_writes(false);
    if (fs_mount(&cfg)) return CORRUPT;
    enum health state = validate_store();
    if (state != INITIALIZED) return state;
    if (lab_read_features() || openpgp_install(0) || piv_install(0) ||
        ctap_install(0) || oath_install(0) || refused) return CORRUPT;
    return INITIALIZED;
}

bool provision(struct snapshot *s) {
    image = s;
    for (size_t i = 0; i < sizeof(*s); ++i) if (((uint8_t *)s)[i] != 255) return false;
    const admin_device_config_t flags = {.openpgp_ccid_en=1, .piv_ccid_en=1, .webauthn_en=1};
    writable = config_writable = true;
    bool ok = !fs_format(&cfg) && !fs_mount(&cfg) && !admin_platform_device_config_write(&flags) &&
              !device_config_set_nfc_enabled(0) && !lab_read_features() && !openpgp_install(1) &&
              !piv_install(1) && !ctap_install(1) && !oath_install(1) && !device_config_mark_initialized();
    staging_writes(false);
    return ok && validate_store() == INITIALIZED;
}

bool reset_applet(enum app target) {
    if (validate_store() != INITIALIZED) return false;
    writable = true;
    config_writable = target == PIV || target == FIDO;
    bool ok = false;
    switch (target) {
    case PGP: ok = !openpgp_install(1); break;
    case PIV: ok = !piv_install(1); break;
    case FIDO: ok = !ctap_install(1); break;
    case OTP: ok = !oath_install(1); break;
    default: break;
    }
    staging_writes(false);
    return ok && validate_store() == INITIALIZED;
}

// Negative tests run in disposable children. Damage never reaches publication.
static void reseal_page(void) {
    uint32_t crc = crc32_update(CRC32_INIT, image->config+4, 504);
    memcpy(image->config+508, &crc, sizeof(crc));
}

void check_damage(struct snapshot *s) {
    assert(s == image);
    struct snapshot saved = *s;
    assert(!provision(s) && !memcmp(s, &saved, sizeof(saved)));
    assert(!reset_applet(APPS));
    for (unsigned i = 0; i < 6; ++i) {
        uint8_t *p = s->config;
        switch (i) {
        case 0: p[0] ^= 1; break;                  // loader word outside the CRC
        case 1: p[508] ^= 1; break;
        case 2: p[12] ^= 2; reseal_page(); break;  // NFC
        case 3: p[288] = 9; reseal_page(); break;
        case 4: p[289] = 255; reseal_page(); break;
        case 5: p[290+p[289]] = p[288]; reseal_page(); break;
        }
        struct snapshot broken = *s;
        assert(inspect(s) == CORRUPT && !reset_applet(FIDO));
        assert(!memcmp(s, &broken, sizeof(broken)));
        *s = saved;
    }
    assert(inspect(s) == INITIALIZED);
    for (unsigned i = 0; i < 6; ++i) {
        staging_writes(true);
        uint8_t bad = 4;
        enum health expected = PARTIAL;
        switch (i) {
        case 0: assert(!remove_file("pgp-data")); break;
        case 1: assert(!remove_file("piv-k9b")); break;
        case 2: assert(!remove_file("oath")); break;
        case 3:
            assert(!write_attr("piv-pin", 0, &bad, 1));
            expected = CORRUPT;
            break;
        case 4:
            assert(write_file("foreign", &bad, 0, 1, 1) >= 0);
            expected = FOREIGN;
            break;
        case 5:
            check_ctap_incomplete();
            expected = CORRUPT;
            break;
        }
        struct snapshot broken = *s;
        assert(inspect(s) == expected && !reset_applet(OTP));
        if (i == 0) assert(openpgp_install(0) < 0);
        if (i == 1) assert(piv_install(0) < 0);
        if (i == 2) assert(oath_install(0) < 0);
        if (i == 5) assert(ctap_install(0) && get_file_size("ctap_dc") == 5);
        assert(!memcmp(s, &broken, sizeof(broken)));
        *s = saved;
        assert(inspect(s) == INITIALIZED);
    }
    // A same-size edit to a peer must be visible to the matrix.
    for (unsigned piv = 0; piv < 2; ++piv) {
        uint8_t before[32], after[32], field[3];
        unsigned tries, remaining;
        assert(observe_card(piv, before, &tries));
        staging_writes(true);
        if (piv) {
            assert(read_file("piv-chu", field, 0, 1) == 1);
            field[0] ^= 1;
            assert(write_file("piv-chu", field, 0, 1, 0) >= 0);
        } else {
            assert(read_attr("pgp-data", TAG_DIGITAL_SIG_COUNTER, field, 3) == 3);
            field[2] ^= 1;
            assert(!write_attr("pgp-data", TAG_DIGITAL_SIG_COUNTER, field, 3));
        }
        staging_writes(false);
        assert(observe_card(piv, after, &remaining) && remaining == tries);
        assert(memcmp(before, after, sizeof(before)));
        *s = saved;
        assert(inspect(s) == INITIALIZED);
    }
    assert(platform_config_page_write(s->config, sizeof(s->config)) < 0);
    assert(validate_store() == CORRUPT && !memcmp(s, &saved, sizeof(saved)));
}

void check_exhaustion(void) {
    uint8_t block[BLOCK] = {0};
    staging_writes(true);
    int rc = 0;
    for (unsigned i = 0; i < BLOCKS && rc >= 0; ++i)
        rc = append_file("pressure", block, sizeof(block));
    assert(rc == LFS_ERR_NOSPC);
    assert(validate_store() == FULL && !reset_applet(PGP));
    struct snapshot full = *image;
    assert(inspect(image) == FULL);
    assert(!memcmp(image, &full, sizeof(full)));
}
