// SPDX-License-Identifier: MPL-2.0
// Restrict this disposable target to a single browser RP and a nonresident fixture.
#include "ctap_lab.h"
#include "applets/ctap/cose-key.h"
#include "applets/ctap/secret.h"
#include <stddef.h>
#include <device.h>
#include <memzero.h>
#include <platform-config.h>

static const uint8_t domain[] = "localhost";
static const uint8_t options[] = {CTAP_DEFAULT_MIN_PIN_LENGTH, CTAP_MAX_PIN_LENGTH, 0, 0, 0, 0};
static const CTAP_sm2_attr unused_ids = {9, -54}; // Core's inactive algorithm slots.
_Static_assert(sizeof(CTAP_discoverable_credential) == 300 && sizeof(CTAP_rp_meta) == 70,
               "Recheck resident layout before accepting a new Core revision");

static bool no_other_attrs(const char *file, unsigned first) {
    uint8_t byte;
    for (unsigned i = first; i <= UINT8_MAX; ++i) {
        // Cold boot can scan many metadata pairs. Let the idle task run.
        if (!(i % 16)) device_delay(1);
        if (read_attr(file, i, &byte, 1) != LFS_ERR_NOATTR) return false;
    }
    return true;
}

static bool nontrivial(const uint8_t *p, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 1; i < n; ++i) diff |= p[i] ^ p[0];
    return diff != 0;
}

bool lab_rp(const uint8_t digest[32], bool resident) {
    uint8_t known[32];
    sha256_raw(domain, sizeof(domain) - 1, known);
    if (!memcmp(known, digest, sizeof(known))) return true;
    static const uint8_t fixture[] = "lab.invalid";
    sha256_raw(fixture, sizeof(fixture) - 1, known);
    return !resident && !memcmp(known, digest, sizeof(known));
}

static bool resident_ok(bool live) {
    CTAP_rp_meta meta = {.live_count = live, .rp_id_len = sizeof(domain) - 1, .deleted = !live};
    memcpy(meta.rp_id, domain, meta.rp_id_len);
    sha256_raw(meta.rp_id, meta.rp_id_len, meta.rp_id_hash);
    uint8_t bytes[sizeof(CTAP_discoverable_credential)];
    if (read_file(DC_META_FILE, bytes, 0, sizeof(meta)) != sizeof(meta) ||
        memcmp(bytes, &meta, sizeof(meta))) return false;
    if (read_file(DC_FILE, bytes, 0, sizeof(bytes)) != sizeof(bytes) ||
        bytes[offsetof(CTAP_discoverable_credential, deleted)] != !live ||
        bytes[offsetof(CTAP_discoverable_credential, has_large_blob_key)] != 0) return false;
    CTAP_discoverable_credential dc;
    memcpy(&dc, bytes, sizeof(dc));
    const credential_id *id = &dc.credential_id;
    if (dc.cred_blob_len || dc.user.id_size != 32 ||
        !memchr(dc.user.name, 0, sizeof(dc.user.name)) ||
        !memchr(dc.user.display_name, 0, sizeof(dc.user.display_name)) ||
        id->alg_type != COSE_ALG_ES256 || id->nonce[CREDENTIAL_NONCE_DC_POS] != 1 ||
        id->nonce[CREDENTIAL_NONCE_CP_POS] < CRED_PROTECT_VERIFICATION_OPTIONAL ||
        id->nonce[CREDENTIAL_NONCE_CP_POS] > CRED_PROTECT_VERIFICATION_REQUIRED ||
        memcmp(id->rp_id_hash, meta.rp_id_hash, sizeof(meta.rp_id_hash))) return false;
    ecc_key_t key = {0};
    int rc = verify_key_handle(id, &key);
    memzero(&key, sizeof(key));
    return rc == 0;
}

bool lab_ctap_valid(void) {
    uint8_t cfg[sizeof(options)], blob[17], expected[32];
    CTAP_sm2_attr ids;
    const uint8_t empty = 0x80;
    sha256_raw(&empty, 1, expected);
    if (ctap_platform_sm2_config_read(&ids, sizeof(ids)) ||
        memcmp(&ids, &unused_ids, sizeof(ids)) ||
        ctap_platform_persistent_config_read(cfg, sizeof(cfg)) ||
        memcmp(cfg, options, sizeof(cfg) - 1) ||
        get_file_size(MIN_PIN_RPIDS_FILE) != 0 || !no_other_attrs(MIN_PIN_RPIDS_FILE, 0) ||
        get_file_size(LB_FILE_TMP) != LFS_ERR_NOENT || get_file_size(LB_FILE) != sizeof(blob) ||
        read_file(LB_FILE, blob, 0, sizeof(blob)) != sizeof(blob) ||
        blob[0] != empty || memcmp(blob + 1, expected, 16) || !no_other_attrs(LB_FILE, 0)) return false;

    CTAP_dc_general_attr attr;
    int size = get_file_size(DC_FILE);
    if (read_attr(DC_FILE, DC_GENERAL_ATTR, &attr, sizeof(attr)) != sizeof(attr) ||
        attr.numbers > LAB_CTAP_LIMIT || attr.pending_op != CTAP_DC_PENDING_NONE ||
        attr.pending_index != 0 || (size != 0 && size != sizeof(CTAP_discoverable_credential)) ||
        (!size && attr.numbers) || get_file_size(DC_META_FILE) != (size ? sizeof(CTAP_rp_meta) : 0) ||
        !no_other_attrs(DC_FILE, 1) || !no_other_attrs(DC_META_FILE, 0)) return false;
    uint32_t counter;
    uint8_t byte;
    int pin = read_attr(CTAP_CERT_FILE, PIN_ATTR, &byte, 1);
    if ((pin != 0 && pin != PIN_HASH_SIZE_P1) ||
        (pin ? (cfg[5] < cfg[0] || cfg[5] > cfg[1]) : cfg[5] != 0) ||
        get_file_size(CTAP_CERT_FILE) != 0 ||
        read_attr(CTAP_CERT_FILE, KEY_ATTR, &byte, 1) != LFS_ERR_NOATTR ||
        read_attr(CTAP_CERT_FILE, SIGN_CTR_ATTR, &counter, sizeof(counter)) != sizeof(counter) ||
        counter == UINT32_MAX || (size && (!counter || !pin)) ||
        read_attr(CTAP_CERT_FILE, PIN_CTR_ATTR, &byte, 1) != 1 || byte > 8 || (!pin && byte != 8) ||
        !no_other_attrs(CTAP_CERT_FILE, HE_KEY_ATTR + 1)) return false;

    uint8_t kh[KH_KEY_SIZE], he[HE_KEY_SIZE];
    bool complete = read_attr(CTAP_CERT_FILE, KH_KEY_ATTR, kh, sizeof(kh)) == sizeof(kh) &&
                    read_attr(CTAP_CERT_FILE, HE_KEY_ATTR, he, sizeof(he)) == sizeof(he) &&
                    nontrivial(kh, sizeof(kh)) && nontrivial(he, sizeof(he)) && memcmp(kh, he, sizeof(kh));
    memzero(kh, sizeof(kh));
    memzero(he, sizeof(he));
    return complete && (!size || resident_ok(attr.numbers == 1));
}
