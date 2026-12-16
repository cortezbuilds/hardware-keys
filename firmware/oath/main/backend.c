// SPDX-License-Identifier: MPL-2.0
#include "lab.h"

#include "esp_random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#include "crypto-util.h"
#include "device-config.h"
#include "device.h"
#include "hmac.h"
#include "memzero.h"
#include "pass.h"
#include "rand.h"

#if ENABLE_PASS || ENABLE_NFC || defined(DEBUG_OUTPUT) || defined(TEST) || \
    defined(BYPASS_USER_PRESENCE)
#error "Unexpected OATH lab configuration"
#endif

static void digest(mbedtls_md_type_t type, const uint8_t *key, size_t keylen,
                   const uint8_t *msg, size_t msglen, uint8_t *out, size_t size) {
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(type);
    if (!info || mbedtls_md_hmac(info, key, keylen, msg, msglen, out) != 0) {
        // Upstream still reads the digest to derive its truncation offset.
        // Initialize it, but latch a failure so no result reaches the host.
        memzero(out, size);
        lab_fault();
    }
}

void hmac_sha1(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen,
               uint8_t *out) {
    digest(MBEDTLS_MD_SHA1, key, keylen, msg, msglen, out, SHA1_DIGEST_LENGTH);
}

void hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen,
                 uint8_t *out) {
    digest(MBEDTLS_MD_SHA256, key, keylen, msg, msglen, out, SHA256_DIGEST_LENGTH);
}

void hmac_sha512(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen,
                 uint8_t *out) {
    digest(MBEDTLS_MD_SHA512, key, keylen, msg, msglen, out, SHA512_DIGEST_LENGTH);
}

void memzero(void *ptr, size_t size) {
    mbedtls_platform_zeroize(ptr, size);
}

int memcmp_s(const void *a, const void *b, size_t size) {
    return mbedtls_ct_memcmp(a, b, size);
}

// The store handle is an opaque correlation value, never a secret or proof
// of hardware identity. No credentials or keys are generated on this target.
void random_buffer(uint8_t *buf, size_t len) {
    esp_fill_random(buf, len);
}

uint8_t wait_for_user_presence(uint8_t entry) {
    (void)entry;
    return USER_PRESENCE_CANCEL;
}

// The applet always invokes this hook on DELETE. There are no PASS bindings.
int pass_delete_oath(uint32_t file_offset) {
    (void)file_offset;
    return 0;
}

// The APDU filter also rejects both legacy commands before dispatch.
int pass_hmacsha1(uint8_t slot, const uint8_t *challenge, uint16_t len,
                  uint8_t out[PASS_HMAC_RESPONSE_LENGTH]) {
    (void)slot;
    (void)challenge;
    (void)len;
    (void)out;
    return -1;
}

void device_config_fill_serial(uint8_t *buf) {
    memzero(buf, 4);
    lab_fault();
}
