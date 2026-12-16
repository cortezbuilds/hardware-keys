// SPDX-License-Identifier: MPL-2.0
// Native, disposable self-attestation fixture. No certificate, device key or PIN.
#include "ctap_lab.h"
#include "applets/ctap/cose-key.h"
#include "applets/ctap/secret.h"
#include <assert.h>
#include <memzero.h>
#include <platform-config.h>

size_t lab_cbor(const uint8_t *, size_t, uint8_t [2048], bool);

static const uint8_t domain[] = "a.lab.invalid";
static const uint8_t options[] = {CTAP_DEFAULT_MIN_PIN_LENGTH, CTAP_MAX_PIN_LENGTH, 0, 0, 0, 0};
static const CTAP_sm2_attr unused_ids = {9, -54}; // Core's inactive algorithm slots.
_Static_assert(sizeof(CTAP_discoverable_credential) == 300 && sizeof(CTAP_rp_meta) == 70,
               "Recheck resident layout before accepting a new Core revision");

static bool no_other_attrs(const char *file, unsigned first) {
    uint8_t byte;
    for (unsigned i = first; i <= UINT8_MAX; ++i)
        if (read_attr(file, i, &byte, 1) != LFS_ERR_NOATTR) return false;
    return true;
}

static bool nontrivial(const uint8_t *p, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 1; i < n; ++i) diff |= p[i] ^ p[0];
    return diff != 0;
}

// A slot belongs to exactly one synthetic user and RP. Construct the expected
// byte layout rather than loading unchecked booleans from littlefs into C.
static bool resident_ok(unsigned i, sha256_ctx_t *hash) {
    CTAP_rp_meta meta = {.live_count = 1, .rp_id_len = sizeof(domain) - 1};
    memcpy(meta.rp_id, domain, meta.rp_id_len);
    meta.rp_id[0] += i;
    sha256_raw(meta.rp_id, meta.rp_id_len, meta.rp_id_hash);
    uint8_t bytes[sizeof(CTAP_discoverable_credential)];
    if (read_file(DC_META_FILE, bytes, i * sizeof(meta), sizeof(meta)) != sizeof(meta) ||
        memcmp(bytes, &meta, sizeof(meta))) return false;
    sha256_update(hash, bytes, sizeof(meta));

    CTAP_discoverable_credential dc = {0};
    if (read_file(DC_FILE, bytes, i * sizeof(dc), sizeof(dc)) != sizeof(dc)) return false;
    memcpy(&dc.credential_id, bytes, sizeof(credential_id));
    dc.user.id_size = 1;
    dc.user.id[0] = i + 1;
    const credential_id *id = &dc.credential_id;
    if (memcmp(bytes, &dc, sizeof(dc)) || id->alg_type != COSE_ALG_ES256 ||
        id->nonce[CREDENTIAL_NONCE_DC_POS] != 1 ||
        id->nonce[CREDENTIAL_NONCE_CP_POS] != CRED_PROTECT_VERIFICATION_OPTIONAL ||
        memcmp(id->rp_id_hash, meta.rp_id_hash, sizeof(meta.rp_id_hash))) return false;
    ecc_key_t key = {0};
    int rc = verify_key_handle(id, &key);
    memzero(&key, sizeof(key));
    if (rc) return false;
    sha256_update(hash, bytes, sizeof(dc));
    return true;
}

static bool inspect(sha256_ctx_t *hash, unsigned *resident, unsigned *retries) {
    uint8_t cfg[sizeof(options)], blob[17], expected[32];
    CTAP_sm2_attr ids;
    const uint8_t empty = 0x80;
    sha256_raw(&empty, 1, expected);
    if (ctap_platform_sm2_config_read(&ids, sizeof(ids)) ||
        memcmp(&ids, &unused_ids, sizeof(ids)) ||
        ctap_platform_persistent_config_read(cfg, sizeof(cfg)) ||
        memcmp(cfg, options, sizeof(cfg)) ||
        get_file_size(MIN_PIN_RPIDS_FILE) != 0 || !no_other_attrs(MIN_PIN_RPIDS_FILE, 0) ||
        get_file_size(LB_FILE_TMP) != LFS_ERR_NOENT || get_file_size(LB_FILE) != sizeof(blob) ||
        read_file(LB_FILE, blob, 0, sizeof(blob)) != sizeof(blob) ||
        blob[0] != empty || memcmp(blob + 1, expected, 16) || !no_other_attrs(LB_FILE, 0)) return false;

    CTAP_dc_general_attr attr;
    if (read_attr(DC_FILE, DC_GENERAL_ATTR, &attr, sizeof(attr)) != sizeof(attr) ||
        attr.numbers > LAB_CTAP_LIMIT || attr.pending_op != CTAP_DC_PENDING_NONE ||
        attr.pending_index != (attr.numbers ? attr.numbers - 1 : 0) ||
        get_file_size(DC_FILE) != attr.numbers * sizeof(CTAP_discoverable_credential) ||
        get_file_size(DC_META_FILE) != attr.numbers * sizeof(CTAP_rp_meta) ||
        !no_other_attrs(DC_FILE, 1) || !no_other_attrs(DC_META_FILE, 0)) return false;
    uint32_t counter;
    uint8_t byte;
    if (get_file_size(CTAP_CERT_FILE) != 0 ||
        read_attr(CTAP_CERT_FILE, KEY_ATTR, &byte, 1) != LFS_ERR_NOATTR ||
        read_attr(CTAP_CERT_FILE, SIGN_CTR_ATTR, &counter, sizeof(counter)) != sizeof(counter) ||
        counter != attr.numbers || read_attr(CTAP_CERT_FILE, PIN_ATTR, &byte, 1) != 0 ||
        read_attr(CTAP_CERT_FILE, PIN_CTR_ATTR, &byte, 1) != 1 || byte != 8 ||
        !no_other_attrs(CTAP_CERT_FILE, HE_KEY_ATTR + 1)) return false;

    uint8_t kh[KH_KEY_SIZE], he[HE_KEY_SIZE];
    bool complete = read_attr(CTAP_CERT_FILE, KH_KEY_ATTR, kh, sizeof(kh)) == sizeof(kh) &&
                    read_attr(CTAP_CERT_FILE, HE_KEY_ATTR, he, sizeof(he)) == sizeof(he) &&
                    nontrivial(kh, sizeof(kh)) && nontrivial(he, sizeof(he)) && memcmp(kh, he, sizeof(kh));
    if (complete) {
        sha256_update(hash, kh, sizeof(kh));
        sha256_update(hash, he, sizeof(he));
    }
    memzero(kh, sizeof(kh));
    memzero(he, sizeof(he));
    if (!complete) return false;

    sha256_update(hash, (const uint8_t *)&attr, sizeof(attr));
    sha256_update(hash, (const uint8_t *)&counter, sizeof(counter));
    sha256_update(hash, &byte, 1);
    for (unsigned i = 0; i < attr.numbers; ++i)
        if (!resident_ok(i, hash)) return false;
    *resident = attr.numbers;
    *retries = byte;
    return true;
}

bool observe_ctap(uint8_t digest[32], unsigned *resident, unsigned *retries) {
    ctap_kh_cache_reset();
    sha256_ctx_t hash;
    sha256_init(&hash);
    bool ok = inspect(&hash, resident, retries);
    sha256_final(&hash, digest);
    ctap_kh_cache_reset();
    if (!ok) memzero(digest, 32);
    return ok;
}

bool lab_ctap_valid(void) {
    unsigned resident, retries;
    uint8_t digest[32];
    bool ok = observe_ctap(digest, &resident, &retries);
    memzero(digest, sizeof(digest));
    return ok;
}

void seed_ctap(unsigned index) {
    assert(index < LAB_CTAP_LIMIT);
    uint8_t request[] = {
        CTAP_MAKE_CREDENTIAL, 0xa5, 1, 0x58, 32, [37] = 2,
        0xa1, 0x62, 'i','d', 0x6d, 'a','.','l','a','b','.','i','n','v','a','l','i','d',
        3, 0xa1, 0x62, 'i','d', 0x41, 1,
        4, 0x81, 0xa2, 0x63, 'a','l','g', 0x26, 0x64, 't','y','p','e',
        0x6a, 'p','u','b','l','i','c','-','k','e','y',
        7, 0xa1, 0x62, 'r','k', 0xf5
    };
    // Keep the length fixed and vary just the RP and single-byte user handle.
    enum { RP_OFFSET = 43, USER_OFFSET = RP_OFFSET + sizeof(domain) - 1 + 6 };
    assert(!memcmp(request + RP_OFFSET, domain, sizeof(domain) - 1) && request[USER_OFFSET] == 1);
    request[RP_OFFSET] += index;
    request[USER_OFFSET] += index;
    uint8_t out[2048];
    assert(lab_cbor(request, sizeof(request), out, true) > 200 && !out[0]);
    const uint8_t reset[] = {CTAP_RESET};
    assert(lab_cbor(reset, sizeof(reset), out, false) == 1 && out[0] == 0xf1);
    memzero(out, sizeof(out));
}

static void rejected(void) {
    uint32_t generation = fs_generation();
    uint8_t before[PLATFORM_CONFIG_PAGE_SIZE], after[PLATFORM_CONFIG_PAGE_SIZE];
    assert(!platform_config_page_read(0, before, sizeof(before)));
    assert(!lab_ctap_valid() && ctap_install(0) != 0);
    assert(generation == fs_generation());
    assert(!platform_config_page_read(0, after, sizeof(after)) && !memcmp(before, after, sizeof(before)));
}

void check_ctap_incomplete(void) {
    assert(lab_ctap_valid());
    CTAP_dc_general_attr attr;
    assert(read_attr(DC_FILE, DC_GENERAL_ATTR, &attr, sizeof(attr)) == sizeof(attr) && attr.numbers);
    attr.pending_op = CTAP_DC_PENDING_ADD;
    assert(!write_attr(DC_FILE, DC_GENERAL_ATTR, &attr, sizeof(attr)));
    rejected();
    attr.pending_op = CTAP_DC_PENDING_NONE;
    assert(!write_attr(DC_FILE, DC_GENERAL_ATTR, &attr, sizeof(attr)));
    assert(!remove_attr(CTAP_CERT_FILE, PIN_CTR_ATTR));
    rejected();
    assert(!set_pin_retries(8));
    uint8_t byte = 0;
    assert(!write_attr(CTAP_CERT_FILE, KEY_ATTR, &byte, 1));
    rejected();
    assert(!remove_attr(CTAP_CERT_FILE, KEY_ATTR));
    assert(!write_attr(DC_META_FILE, 255, &byte, 1));
    rejected();
    assert(!remove_attr(DC_META_FILE, 255));
    assert(lab_ctap_valid());

    // A plausible record count must not hide a changed credential tag or RP.
    const char *files[] = {DC_FILE, DC_META_FILE};
    for (unsigned i = 0; i < 2; ++i) {
        assert(read_file(files[i], &byte, 0, 1) == 1);
        byte ^= 1;
        assert(write_file(files[i], &byte, 0, 1, 0) >= 0);
        rejected();
        byte ^= 1;
        assert(write_file(files[i], &byte, 0, 1, 0) >= 0);
        assert(lab_ctap_valid());
    }
    assert(write_file(DC_FILE, "probe", 0, 5, 1) >= 0);
    rejected();
    assert(get_file_size(DC_FILE) == 5);
}
