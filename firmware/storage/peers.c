// SPDX-License-Identifier: MPL-2.0
// Linux-only disposable store. The controller double is the only APDU path.
#include "peers.h"
#include <assert.h>
#include <aes.h>
#include <key.h>
#include <memzero.h>
#include <openpgp.h>
#include <piv.h>
#include <sha.h>

#if !defined(__linux__) || defined(NDEBUG) || defined(TEST) || defined(FUZZ) || defined(BYPASS_USER_PRESENCE)
#error "Use the isolated Linux fixture with assertions and normal authorization"
#endif

size_t lab_apdu(const uint8_t *, size_t, uint8_t *);
void cycle_usb(void);
size_t lab_cbor(const uint8_t *, size_t, uint8_t *, bool);
void cp_begin_using_uv_auth_token(bool);
bool cp_get_user_verified_flag_value(void);
bool cp_get_user_present_flag_value(void);

static const char *const paths[] = {"pgp-sigk", "pgp-deck", "pgp-autk"};
enum { TRIES = 0, MAX_TRIES = 1, DEFAULT_FLAG = 0x81, TERMINATED = 0xfc, CACHE_TIME = 0xfb };

static bool byte_is(const char *file, uint8_t tag, uint8_t value) {
    uint8_t stored;
    return read_attr(file, tag, &stored, 1) == 1 && stored == value;
}

static bool pin_record(const char *file, int length, unsigned *remaining) {
    uint8_t tries;
    if (get_file_size(file) != length || !byte_is(file, MAX_TRIES, 3) ||
        read_attr(file, TRIES, &tries, 1) != 1 || tries > 3) return false;
    if (remaining) *remaining = tries;
    return true;
}

// The lab admits only the pinned test policies and P-256 key material.
static bool key_record(const char *path, bool piv, key_usage_t usage, sha256_ctx_t *hash,
                       key_origin_t *origin) {
    int length = get_file_size(path);
    if (piv && length == LFS_ERR_NOENT) return true; // 9C allocated on generation.
    key_meta_t meta;
    if (length != sizeof(ecc_key_t) || ck_read_key_metadata(path, &meta) != sizeof(meta) ||
        meta.type != SECP256R1 || meta.usage != usage ||
        meta.pin_policy != (piv ? PIN_POLICY_ALWAYS : PIN_POLICY_DEFAULT) ||
        meta.touch_policy != (piv ? TOUCH_POLICY_NEVER : TOUCH_POLICY_DEFAULT)) return false;
    ecc_key_t key;
    bool ok = read_file(path, &key, 0, sizeof(key)) == sizeof(key);
    if (ok && meta.origin == KEY_ORIGIN_GENERATED) {
        uint8_t pub[64];
        memcpy(pub, key.pub, sizeof(pub));
        ok = ecc_complete_key(SECP256R1, &key) == 0 && !memcmp(pub, key.pub, sizeof(pub));
    } else {
        const ecc_key_t empty = {0};
        ok = ok && !piv && meta.origin == KEY_ORIGIN_NOT_PRESENT && !memcmp(&key, &empty, sizeof(key));
    }
    if (ok) {
        if (origin) *origin = meta.origin;
        sha256_update(hash, (const uint8_t *)&meta, sizeof(meta));
        sha256_update(hash, (const uint8_t *)&key, sizeof(key));
    }
    memzero(&key, sizeof(key));
    return ok;
}

// Bind the stored PIN and recovery records without exposing their values.
// User retry changes are compared separately by the matrix.
static bool pin_state(const char *file, int size, unsigned *tries, sha256_ctx_t *hash) {
    unsigned remaining;
    uint8_t bytes[8] = {0};
    if (size > sizeof(bytes) || !pin_record(file, size, &remaining) ||
        (size && read_file(file, bytes, 0, size) != size)) return false;
    sha256_update(hash, bytes, sizeof(bytes));
    memzero(bytes, sizeof(bytes));
    if (tries) *tries = remaining;
    else {
        uint8_t budget = remaining;
        sha256_update(hash, &budget, 1);
    }
    return true;
}

static bool bind_object(const char *file, int size, sha256_ctx_t *hash) {
    uint8_t data[61];
    if (size > sizeof(data) || get_file_size(file) != size ||
        read_file(file, data, 0, size) != size) return false;
    sha256_update(hash, data, size);
    return true;
}

static bool bind_attr(const char *file, uint8_t tag, int size, sha256_ctx_t *hash) {
    uint8_t data[20];
    if (size > sizeof(data) || read_attr(file, tag, data, size) != size) return false;
    sha256_update(hash, data, size);
    return true;
}

static bool observe_piv(sha256_ctx_t *hash, unsigned *tries) {
    piv_algorithm_extension_config_t cfg, defaults = {0};
    key_meta_t meta;
    if (piv_platform_algorithm_extension_config_read(&cfg) ||
        memcmp(&cfg, &defaults, sizeof(cfg)) ||
        !bind_object("piv-ccc", 53, hash) || !bind_object("piv-chu", 61, hash) ||
        !pin_state("piv-pin", 8, tries, hash) || !pin_state("piv-puk", 8, NULL, hash) ||
        !byte_is("piv-pin", DEFAULT_FLAG, 1) || !byte_is("piv-puk", DEFAULT_FLAG, 1) ||
        !byte_is("piv-k9b", DEFAULT_FLAG, 1) || get_file_size("piv-k9b") != 24 ||
        ck_read_key_metadata("piv-k9b", &meta) != sizeof(meta) ||
        meta.type != AES192 || meta.origin != KEY_ORIGIN_GENERATED ||
        meta.pin_policy != PIN_POLICY_NEVER || meta.touch_policy != TOUCH_POLICY_NEVER ||
        meta.usage != ENCRYPT) return false;
    uint8_t admin[24];
    bool ok = read_file("piv-k9b", admin, 0, sizeof(admin)) == sizeof(admin);
    if (ok) sha256_update(hash, admin, sizeof(admin));
    memzero(admin, sizeof(admin));
    return ok && key_record("piv-k9c", true, KEY_USAGE_ANY, hash, NULL);
}

static bool observe_pgp(sha256_ctx_t *hash, unsigned *tries) {
    uint8_t attr[20];
    if (get_file_size("pgp-data") != 0 || !byte_is("pgp-data", TERMINATED, 0) ||
        read_attr("pgp-data", TAG_NAME, attr, sizeof(attr)) != 0 ||
        read_attr("pgp-data", TAG_LOGIN, attr, sizeof(attr)) != 0 ||
        read_attr("pgp-data", LO(TAG_LANG), attr, sizeof(attr)) != 0 ||
        !byte_is("pgp-data", LO(TAG_SEX), 0x39) ||
        !byte_is("pgp-data", CACHE_TIME, 0) || !byte_is("pgp-data", TAG_PW_STATUS, 0) ||
        !bind_attr("pgp-data", TAG_DIGITAL_SIG_COUNTER, 3, hash) ||
        !pin_state("pgp-pw1", 6, tries, hash) || !pin_state("pgp-pw3", 8, NULL, hash) ||
        !pin_state("pgp-rc", 0, NULL, hash)) return false;
    const char *const certs[] = {"pgp-sigc", "pgp-decc", "pgp-autc"};
    key_origin_t origins[3];
    for (unsigned i = 0; i < 3; ++i) {
        if (get_file_size(certs[i]) != 0 ||
            !bind_attr("pgp-data", 0xff - i, 20, hash) ||
            !bind_attr(paths[i], 0, 20, hash) || !bind_attr(paths[i], 1, 4, hash) ||
            !key_record(paths[i], false, i == 1 ? ENCRYPT : SIGN, hash, &origins[i])) return false;
    }
    // A lab change rotates all three roles in one transaction.
    return origins[0] == origins[1] && origins[0] == origins[2];
}

bool observe_card(bool piv, uint8_t digest[32], unsigned *retries) {
    sha256_ctx_t hash;
    sha256_init(&hash);
    bool ok = piv ? observe_piv(&hash, retries) : observe_pgp(&hash, retries);
    sha256_final(&hash, digest);
    return ok;
}

bool card_valid(void) {
    uint8_t digest[32];
    return observe_card(false, digest, NULL) && observe_card(true, digest, NULL);
}

static size_t exchange(const uint8_t *command, size_t n, unsigned expected, uint8_t *data) {
    uint8_t out[2048];
    size_t written = lab_apdu(command, n, out);
    assert(written >= 2 && written <= sizeof(out));
    size_t len = written - 2;
    assert(out[len] * 256u + out[len + 1] == expected);
    if (data) memcpy(data, out, len);
    memzero(out, sizeof(out));
    return len;
}

#define SEND(req, sw) exchange(req, sizeof(req), sw, NULL)

static void select_card(bool piv) {
    const uint8_t card[] = {0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 16, 0, 1, 0, 0};
    const uint8_t pgp[] = {0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1, 0};
    if (piv) assert(SEND(card, SW_NO_ERROR) == 19);
    else assert(SEND(pgp, SW_NO_ERROR) == 0);
}

static void generate(bool piv, bool allowed) {
    const uint8_t sign[] = {0, 0x47, 0, 0x9c, 5, 0xac, 3, 0x80, 1, 0x11, 0};
    uint8_t pgp[] = {0, 0x47, 0x80, 0, 2, 0xb6, 0, 0};
    const uint8_t roles[] = {0xb6, 0xb8, 0xa4};
    unsigned sw = allowed ? SW_NO_ERROR : SW_SECURITY_STATUS_NOT_SATISFIED;
    if (piv) {
        assert(SEND(sign, sw) == (allowed ? 70 : 0));
    } else {
        for (size_t i = 0; i < sizeof(roles); ++i) {
            pgp[5] = roles[i];
            assert(SEND(pgp, sw) == (allowed ? 70 : 0));
        }
    }
}

static void verify_user(bool piv, bool correct) {
    uint8_t req[13] = {0, 0x20, 0, piv ? 0x80 : 0x81, piv ? 8 : 6, [11] = 255, 255};
    for (unsigned i = 0; i < 6; ++i) req[5 + i] = '1' + i;
    if (!correct) req[5] ^= 1;
    unsigned sw = correct ? SW_NO_ERROR : (piv ? 0x63c2 : SW_SECURITY_STATUS_NOT_SATISFIED);
    assert(exchange(req, 5 + req[4], sw, NULL) == 0);
    memzero(req, sizeof(req));
}

static void authorize(bool piv) {
    // Match the public synthetic installations in the isolated store only.
    if (!piv) {
        uint8_t req[13] = {0, 0x20, 0, 0x83, 8};
        for (unsigned i = 0; i < 8; ++i) req[5 + i] = '1' + i;
        assert(SEND(req, SW_NO_ERROR) == 0);
        memzero(req, sizeof(req));
    } else {
        const uint8_t ask[] = {0, 0x87, 0x0a, 0x9b, 4, 0x7c, 2, 0x81, 0, 0};
        uint8_t proof[25] = {0, 0x87, 0x0a, 0x9b, 20, 0x7c, 18, 0x82, 16};
        uint8_t out[2048], fixture[24];
        for (unsigned i = 0; i < sizeof(fixture); ++i) fixture[i] = 1 + i % 8;
        assert(exchange(ask, sizeof(ask), SW_NO_ERROR, out) == 20);
        assert(out[0] == 0x7c && out[1] == 18 && out[2] == 0x81 && out[3] == 16);
        assert(aes192_enc(out + 4, proof + 9, fixture) == 0);
        assert(SEND(proof, SW_NO_ERROR) == 0);
        memzero(fixture, sizeof(fixture));
        memzero(proof, sizeof(proof));
        memzero(out, sizeof(out));
    }
}

void check_card_locked(bool piv, unsigned retries) {
    assert(retries <= 3);
    select_card(piv);
    const uint8_t status[] = {0, 0x20, 0, piv ? 0x80 : 0x81, 0};
    assert(SEND(status, 0x63c0 + retries) == 0);
    generate(piv, false);
}

void exercise_card_retries(bool piv) {
    check_card_locked(piv, 3);
    verify_user(piv, false);
    check_card_locked(piv, 2);
    cycle_usb();
    check_card_locked(piv, 2);
}

void seed_card(bool piv, unsigned index) {
    assert(index < 2);
    select_card(piv);
    generate(piv, false);
    authorize(piv);
    const uint8_t reset[] = {0, piv ? PIV_INS_RESET : OPENPGP_INS_TERMINATE, 0, 0, 0};
    const uint8_t retry[] = {0, 0x2c, 0, 0, 0};
    assert(SEND(reset, SW_INS_NOT_SUPPORTED) == 0);
    assert(SEND(retry, SW_INS_NOT_SUPPORTED) == 0);
    generate(piv, true);

    // Prior authorization cannot cross application selection or USB epochs.
    if (index == 0) {
        verify_user(piv, true);
        select_card(!piv);
        check_card_locked(piv, 3);
        authorize(piv);
        verify_user(piv, true);
        // A successful switch must revoke both the authorized card and
        // any CTAP token. Check before SELECT can hide stale card state.
        uint8_t out[2048];
        const uint8_t info[] = {4};
        assert(lab_cbor(info, sizeof(info), out, false) > 1 && !out[0]);
        cp_begin_using_uv_auth_token(true);
        assert(cp_get_user_verified_flag_value() && cp_get_user_present_flag_value());
        const uint8_t status[] = {0, 0x20, 0, piv ? 0x80 : 0x81, 0};
        assert(SEND(status, 0x6a82) == 0);
        assert(!cp_get_user_verified_flag_value() && !cp_get_user_present_flag_value());
        check_card_locked(piv, 3);
        authorize(piv);
        verify_user(piv, true);
        cycle_usb();
        check_card_locked(piv, 3);
    } else {
        select_card(!piv);
        select_card(piv);
        generate(piv, false);
    }
}
