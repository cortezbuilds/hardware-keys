// SPDX-License-Identifier: MPL-2.0
// Synthetic inputs and anonymous storage only. Never log response bytes.
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <cbor.h>
#include <mbedtls/private/ecdsa.h>
#include <sha.h>

#if !defined(__linux__) || defined(NDEBUG) || defined(BYPASS_USER_PRESENCE)
#error "Use the Linux simulation with normal presence checks and assertions"
#endif

size_t lab_cbor(const uint8_t *cmd, size_t n, uint8_t out[2048], bool press);
size_t lab_apdu(const uint8_t *cmd, size_t n, uint8_t out[2048]);

static const uint8_t zero_guid[16];
static const uint8_t info[] = {4};
static const uint8_t params[] = {0x81, 0xa2, 0x63, 'a','l','g', 0x26, 0x64, 't','y','p','e',
                                 0x6a, 'p','u','b','l','i','c','-','k','e','y'};

static void check_info(const uint8_t *p, size_t n) {
    CborParser parser;
    CborValue map, item;
    assert(n > 1 && !p[0] && cbor_parser_init(p + 1, n - 1, 0, &parser, &map) == 0);
    assert(cbor_value_is_map(&map) && !cbor_value_enter_container(&map, &item));
    // Exact set excludes longTouchForReset (24), transportsForReset (26)
    // and authenticatorConfig commands (31). No empty capability arrays.
    const uint8_t fields[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14, 20, 22, 29};
    const uint8_t versions[] = {0x82, 0x68, 'F','I','D','O','_','2','_','0',
                                      0x68, 'F','I','D','O','_','2','_','1'};
    const uint8_t cred_protect[] = {0x81, 0x6b, 'c','r','e','d','P','r','o','t','e','c','t'};
    const uint8_t protocols[] = {0x82, 1, 2};
    const uint8_t usb[] = {0x81, 0x63, 'u','s','b'};
    const uint8_t packed[] = {0x81, 0x66, 'p','a','c','k','e','d'};
    for (size_t i = 0; i < sizeof(fields); ++i) {
        int key;
        assert(cbor_value_is_integer(&item) && !cbor_value_get_int_checked(&item, &key) && key == fields[i]);
        assert(!cbor_value_advance(&item));
        const uint8_t *start = cbor_value_get_next_byte(&item);
        CborValue value = item;
        assert(!cbor_value_advance(&item));
        size_t len = cbor_value_get_next_byte(&item) - start;
#define MATCH(v) assert(len == sizeof(v) && !memcmp(start, v, len))
        switch (key) {
        case 1: MATCH(versions); break;
        case 2: MATCH(cred_protect); break;
        case 3: assert(len == 17 && start[0] == 0x50 && !memcmp(start + 1, zero_guid, 16)); break;
        case 4: {
            const char *names[] = {"rk", "alwaysUv", "credMgmt", "clientPin", "pinUvAuthToken", "makeCredUvNotRqd"};
            const bool expected[] = {true, false, true, false, true, true};
            size_t count;
            assert(cbor_value_is_map(&value) && !cbor_value_get_map_length(&value, &count));
            assert(count == sizeof(names) / sizeof(*names));
            for (size_t j = 0; j < count; ++j) {
                CborValue option;
                bool enabled;
                assert(!cbor_value_map_find_value(&value, names[j], &option));
                assert(cbor_value_is_boolean(&option) && !cbor_value_get_boolean(&option, &enabled));
                assert(enabled == expected[j]);
            }
            break;
        }
        case 6: MATCH(protocols); break;
        case 9: MATCH(usb); break;
        case 10: MATCH(params); break;
        case 22: MATCH(packed); break;
        default: {
            int v;
            assert(cbor_value_is_integer(&value) && !cbor_value_get_int_checked(&value, &v));
            if (key == 5) assert(v == 1308);
            if (key == 7) assert(v == 16);
            if (key == 8) assert(v == 70);
            if (key == 13) assert(v == 4);
            if (key == 14) assert(v == 0);
            if (key == 20) assert(v > 0);
            if (key == 29) assert(v == 63);
        }
        }
#undef MATCH
    }
    assert(cbor_value_at_end(&item) && cbor_value_get_next_byte(&item) == p + n);
}

static void card(const uint8_t *req, size_t len, const uint8_t *expected, size_t size) {
    uint8_t out[2048];
    assert(lab_apdu(req, len, out) == size && !memcmp(out, expected, size));
}

void check_discovery(void) {
    const uint8_t piv[] = {0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 16, 0, 1, 0, 0};
    const uint8_t templ[] = {0x61, 17, 0x4f, 6, 0, 0, 16, 0, 1, 0, 0x79, 7, 0x4f, 5,
                             0xa0, 0, 0, 3, 8, 0x90, 0};
    const uint8_t discovery[] = {0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0};
    const uint8_t app[] = {0x7e, 18, 0x4f, 11, 0xa0, 0, 0, 3, 8, 0, 0, 16, 0, 1, 0,
                           0x5f, 0x2f, 2, 0x40, 0x10, 0x90, 0};
    const uint8_t cert[] = {0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 10, 0};
    const uint8_t version[] = {0, 0xfd, 0, 0, 0}, lab[] = {0, 0, 0, 0x90, 0};
    const uint8_t attest[] = {0, 0xf9, 0x9c, 0, 0}, serial[] = {0, 0xf8, 0, 0, 0}, denied[] = {0x6d, 0};
    const uint8_t pgp[] = {0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1, 0}, ok[] = {0x90, 0};
    const uint8_t read_aid[] = {0, 0xca, 0, 0x4f, 0};
    const uint8_t test_aid[] = {0xd2, 0x76, 0, 1, 0x24, 1, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0x90, 0};
    const uint8_t alias[] = {0, 0xa4, 4, 0, 8, 0xf0, 'C','A','N','O','F','I','D', 0};
    const uint8_t absent[] = {0x6a, 0x82};
#define CARD(req, response) card(req, sizeof(req), response, sizeof(response))
    CARD(piv, templ);
    CARD(discovery, app);
    CARD(cert, absent);
    CARD(version, lab);
    CARD(attest, denied);
    CARD(serial, denied);
    CARD(pgp, ok);
    CARD(read_aid, test_aid);
    CARD(alias, absent);
#undef CARD

    uint8_t out[2048], again[2048];
    const uint8_t reset[] = {7};
    size_t n = lab_cbor(info, sizeof(info), out, false);
    check_info(out, n);
    assert(lab_cbor(reset, sizeof(reset), again, false) == 1 && again[0] == 0xf1);
    assert(lab_cbor(info, sizeof(info), again, false) == n && !memcmp(out, again, n));
}

void check_identity(void) {
    check_discovery();
    // Single non-discoverable credential. Use an isolated, reserved RP.
    const uint8_t start[] = {1, 0xa4, 1, 0x58, 32, [37] = 2,
        0xa1, 0x62, 'i','d', 0x6b, 'l','a','b','.','i','n','v','a','l','i','d',
        3, 0xa1, 0x62, 'i','d', 0x41, 1, 4};
    uint8_t req[sizeof(start) + sizeof(params)], out[2048];
    memcpy(req, start, sizeof(start));
    memcpy(req + sizeof(start), params, sizeof(params));
    uint8_t enterprise[sizeof(req) + 2] = {[sizeof(req)] = 10, 1};
    memcpy(enterprise, req, sizeof(req));
    enterprise[1] = 0xa5;
    assert(lab_cbor(enterprise, sizeof(enterprise), out, false) == 1 && out[0] == 2);
    size_t n = lab_cbor(req, sizeof(req), out, true);

    // Check canonical packed self-attestation with no x5c or issuer.
    const uint8_t head[] = {0, 0xa3, 1, 0x66, 'p','a','c','k','e','d', 2, 0x58, 202};
    const uint8_t stmt[] = {3, 0xa2, 0x63, 'a','l','g', 0x26, 0x63, 's','i','g', 0x58};
    const uint8_t ec2[] = {0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32};
    assert(n > sizeof(head) + 202 + sizeof(stmt) + 1 && !memcmp(out, head, sizeof(head)));
    const uint8_t *auth = out + sizeof(head);
    uint8_t digest[32], point[65] = {4};
    sha256_raw((const uint8_t *)"lab.invalid", 11, digest);
    assert(!memcmp(auth, digest, 32) && auth[32] == 0x41);
    assert(!memcmp(auth + 37, zero_guid, 16) && !auth[53] && auth[54] == 70);
    const uint8_t *cose = auth + 55 + 70;
    assert(!memcmp(cose, ec2, sizeof(ec2)) && cose[42] == 0x22 && cose[43] == 0x58 && cose[44] == 32);
    memcpy(point + 1, cose + 10, 32);
    memcpy(point + 33, cose + 45, 32);
    assert(!memcmp(auth + 202, stmt, sizeof(stmt)));
    const uint8_t *len = auth + 202 + sizeof(stmt);
    assert(*len <= 72 && (size_t)(len + 1 - out) + *len == n);

    sha256_ctx_t hash;
    sha256_init(&hash);
    sha256_update(&hash, auth, 202);
    sha256_update(&hash, req + 5, 32);
    sha256_final(&hash, digest);
    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);
    assert(!mbedtls_ecp_group_load(&ctx.grp, MBEDTLS_ECP_DP_SECP256R1));
    assert(!mbedtls_ecp_point_read_binary(&ctx.grp, &ctx.Q, point, sizeof(point)));
    assert(!mbedtls_ecp_check_pubkey(&ctx.grp, &ctx.Q));
    assert(!mbedtls_ecdsa_read_signature(&ctx, digest, 32, len + 1, *len));
    digest[0] ^= 1;
    assert(mbedtls_ecdsa_read_signature(&ctx, digest, 32, len + 1, *len) == MBEDTLS_ERR_ECP_VERIFY_FAILED);
    mbedtls_ecdsa_free(&ctx);
}
