// SPDX-License-Identifier: MPL-2.0
// Host simulation only, on a fresh synthetic filesystem. No transport to a device.
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#define check_selection check_selection_only
#include "check_selection.c"
#undef check_selection
#include <aes.h>
#include <key.h>
#include <mbedtls/private/ecdsa.h>
#include <openpgp.h>
#include <piv.h>
#include "applets/ctap/cose-key.h"
#include "applets/ctap/ctap-errors.h"
#include "applets/ctap/ctap-parser.h"
#include "applets/ctap/secret.h"

// Both PIV and OpenPGP encode their public point in the same 7F49 template.
static void point(uint8_t public_key[65]) {
    const uint8_t header[] = {0x7f, 0x49, 67, 0x86, 65, 4};
    CHECK(memcmp(reply, header, sizeof(header)) == 0);
    memcpy(public_key, reply + 5, 65);
}

// Verify independently of Core's signing helpers. A modified digest must fail.
static void verify(const uint8_t public_key[65], const uint8_t digest[32],
                   const uint8_t *der, size_t len) {
    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);
    CHECK(mbedtls_ecp_group_load(&ctx.grp, MBEDTLS_ECP_DP_SECP256R1) == 0);
    CHECK(mbedtls_ecp_point_read_binary(&ctx.grp, &ctx.Q, public_key, 65) == 0);
    CHECK(mbedtls_ecp_check_pubkey(&ctx.grp, &ctx.Q) == 0);
    CHECK(mbedtls_ecdsa_read_signature(&ctx, digest, 32, der, len) == 0);
    uint8_t changed[32];
    memcpy(changed, digest, sizeof(changed));
    changed[0] ^= 1;
    CHECK(mbedtls_ecdsa_read_signature(&ctx, changed, 32, der, len) == MBEDTLS_ERR_ECP_VERIFY_FAILED);
    mbedtls_ecdsa_free(&ctx);
}

static void check_piv(void) {
    SELECT(piv);
    const uint8_t disabled[] = {PIV_INS_IMPORT_ASYMMETRIC_KEY, PIV_INS_ALGORITHM_EXTENSION,
        PIV_INS_MOVE_DELETE_KEY, PIV_INS_ATTEST, PIV_INS_RESET, PIV_INS_SET_PIN_RETRIES};
    for (size_t i = 0; i < sizeof(disabled); ++i)
        CHECK(exchange(disabled[i], 0, 0, NULL, 0, SW_INS_NOT_SUPPORTED) == 0);

    enum { GENERATE = 0x47, AUTH = 0x87, MANAGEMENT = 0x9b, SIGN = 0x9c, AES = 0x0a, P256 = 0x11 };
    uint8_t request[] = {0xac, 3, 0x80, 1, P256};
    CHECK(exchange(GENERATE, 0, SIGN, request, sizeof(request), SW_SECURITY_STATUS_NOT_SATISFIED) == 0);
    // Answer the management challenge using the synthetic installation's public fixture.
    const uint8_t ask[] = {0x7c, 2, 0x81, 0};
    uint8_t proof[20] = {0x7c, 18, 0x82, 16}, fixture[24];
    for (unsigned i = 0; i < sizeof(fixture); ++i) fixture[i] = 1 + i % 8;
    CHECK(exchange(AUTH, AES, MANAGEMENT, ask, sizeof(ask), SW_NO_ERROR) == sizeof(proof));
    CHECK(reply[0] == 0x7c && reply[1] == 18 && reply[2] == 0x81 && reply[3] == 16);
    CHECK(aes192_enc(reply + 4, proof + 4, fixture) == 0);
    CHECK(exchange(AUTH, AES, MANAGEMENT, proof, sizeof(proof), SW_NO_ERROR) == 0);

    CHECK(exchange(GENERATE, 0, 0x9a, request, sizeof(request), SW_WRONG_P1P2) == 0);
    const uint8_t weaker[] = {0xac, 6, 0x80, 1, P256, 0xaa, 1, PIN_POLICY_NEVER};
    CHECK(exchange(GENERATE, 0, SIGN, weaker, sizeof(weaker), SW_WRONG_DATA) == 0);
    for (unsigned id = 0; id <= 255; ++id) {
        if (id == P256) continue;
        request[4] = id;
        CHECK(exchange(GENERATE, 0, SIGN, request, sizeof(request), SW_WRONG_DATA) == 0);
        CHECK(exchange(AUTH, id, SIGN, ask, sizeof(ask), SW_WRONG_P1P2) == 0);
    }
    request[4] = P256;
    CHECK(exchange(GENERATE, 0, SIGN, request, sizeof(request), SW_NO_ERROR) == 70);
    uint8_t public_key[65];
    point(public_key);
    uint8_t sign[38] = {0x7c, 36, 0x82, 0, 0x81, 32, 1};
    CHECK(exchange(AUTH, P256, SIGN, sign, sizeof(sign), SW_SECURITY_STATUS_NOT_SATISFIED) == 0);
    verify_fresh_user(PIV_USER);
    size_t len = exchange(AUTH, P256, SIGN, sign, sizeof(sign), SW_NO_ERROR);
    CHECK(len > 4 && len <= 76 && reply[0] == 0x7c && reply[1] == len - 2 &&
          reply[2] == 0x82 && reply[3] == len - 4);
    verify(public_key, sign + 6, reply + 4, len - 4);
    CHECK(exchange(AUTH, P256, SIGN, sign, sizeof(sign), SW_SECURITY_STATUS_NOT_SATISFIED) == 0);
    CHECK(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID) == 0);
}

static void check_openpgp(void) {
    SELECT(pgp);
    CHECK(exchange(OPENPGP_INS_IMPORT_KEY, 0, 0, NULL, 0, SW_INS_NOT_SUPPORTED) == 0);
    CHECK(exchange(OPENPGP_INS_TERMINATE, 0, 0, NULL, 0, SW_INS_NOT_SUPPORTED) == 0);
    CHECK(exchange(OPENPGP_INS_GET_DATA, 0, 0xfa, NULL, 0, SW_NO_ERROR) == 35);
    CHECK(reply[0] == 0xfa && reply[1] == 33);
    const uint8_t oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
    for (unsigned i = 0; i < 3; ++i) {
        const uint8_t *attr = reply + 2 + i * 11;
        CHECK(attr[0] == 0xc1 + i && attr[1] == 9 && attr[2] == (i == 1 ? 18 : 19));
        CHECK(memcmp(attr + 3, oid, sizeof(oid)) == 0);
    }
    uint8_t fixture[8];
    for (unsigned i = 0; i < sizeof(fixture); ++i) fixture[i] = '1' + i;
    CHECK(exchange(OPENPGP_INS_VERIFY, 0, 0x83, fixture, 8, SW_NO_ERROR) == 0);
    const uint8_t rsa[] = {1, 8, 0, 0, 32, 2};
    CHECK(exchange(OPENPGP_INS_PUT_DATA, 0, 0xc1, rsa, sizeof(rsa), SW_WRONG_P1P2) == 0);
    // A verified administrator can toggle touch, but cannot make it permanent.
    const uint8_t tags[] = {TAG_UIF_SIG, TAG_UIF_DEC, TAG_UIF_AUT};
    const char *paths[] = {"pgp-sigk", "pgp-deck", "pgp-autk"};
    const uint8_t on[] = {1, 0x20}, permanent[] = {2, 0x20}, off[] = {0, 0x20};
    for (size_t i = 0; i < sizeof(tags); ++i) {
        key_meta_t meta;
        CHECK(exchange(OPENPGP_INS_PUT_DATA, 0, tags[i], on, sizeof(on), SW_NO_ERROR) == 0);
        CHECK(ck_read_key_metadata(paths[i], &meta) >= 0 && meta.touch_policy == TOUCH_POLICY_CACHED);
        CHECK(exchange(OPENPGP_INS_PUT_DATA, 0, tags[i], permanent, sizeof(permanent), SW_WRONG_DATA) == 0);
        CHECK(ck_read_key_metadata(paths[i], &meta) >= 0 && meta.touch_policy == TOUCH_POLICY_CACHED);
        CHECK(exchange(OPENPGP_INS_PUT_DATA, 0, tags[i], off, sizeof(off), SW_NO_ERROR) == 0);
        CHECK(ck_read_key_metadata(paths[i], &meta) >= 0 && meta.touch_policy == TOUCH_POLICY_DEFAULT);
    }
    const uint8_t slots[][2] = {{0xb6, 0}, {0xb8, 0}, {0xa4, 0}};
    uint8_t keys[3][65];
    for (unsigned i = 0; i < 3; ++i) {
        CHECK(exchange(OPENPGP_INS_GENERATE_ASYMMETRIC_KEY_PAIR, 0x80, 0, slots[i], 2, SW_NO_ERROR) == 70);
        point(keys[i]);
    }
    uint8_t digest[32] = {3}, der[72];
    CHECK(exchange(OPENPGP_INS_VERIFY, 0, 0x81, fixture, 6, SW_NO_ERROR) == 0);
    CHECK(exchange(OPENPGP_INS_PSO, 0x9e, 0x9a, digest, sizeof(digest), SW_NO_ERROR) == 64);
    verify(keys[0], digest, der, ecdsa_sig2ansi(32, reply, der));
    CHECK(exchange(OPENPGP_INS_VERIFY, 0, 0x82, fixture, 6, SW_NO_ERROR) == 0);
    CHECK(exchange(OPENPGP_INS_INTERNAL_AUTHENTICATE, 0, 0, digest, sizeof(digest), SW_NO_ERROR) == 64);
    verify(keys[2], digest, der, ecdsa_sig2ansi(32, reply, der));
    ecc_key_t peer;
    uint8_t cipher[72] = {0xa6, 70, 0x7f, 0x49, 67, 0x86, 65, 4}, shared[64];
    CHECK(ecc_generate(SECP256R1, &peer) == 0);
    CHECK(ecdh(SECP256R1, peer.pri, keys[1] + 1, shared) == 0);
    memcpy(cipher + 8, peer.pub, 64);
    CHECK(exchange(OPENPGP_INS_PSO, 0x80, 0x86, cipher, sizeof(cipher), SW_NO_ERROR) == 32);
    CHECK(memcmp(reply, shared, 32) == 0);
    CHECK(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID) == 0);
}

// Parse the actual streamed CBOR, including key order and exact descriptor lengths.
static void check_info(void) {
    uint8_t cmd = CTAP_GET_INFO, scratch[256], info[512];
    CTAPHID_TxSource src;
    CHECK(ctap_process_cbor_stream_with_src(&cmd, 1, scratch, sizeof(scratch), &src, CTAP_SRC_HID) == 1);
    CHECK(src.total_len > 1 && src.total_len <= sizeof(info));
    size_t off = 0;
    while (off < src.total_len) {
        size_t count = 0;
        CHECK(src.read(src.ctx, info + off, MIN(31, sizeof(info) - off), &count) == 0);
        CHECK(count && count <= 31 && count <= src.total_len - off);
        off += count;
    }
    if (src.close) src.close(src.ctx);
    CborParser parser;
    CborValue map, item;
    CHECK(info[0] == 0 && cbor_parser_init(info + 1, off - 1, 0, &parser, &map) == 0);
    CHECK(cbor_value_is_map(&map) && cbor_value_enter_container(&map, &item) == 0);
    const uint8_t fields[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14, 20, 22, 29};
    const uint8_t usb[] = {0x81, 0x63, 'u', 's', 'b'};
    const uint8_t ext[] = {0x81, 0x6b, 'c','r','e','d','P','r','o','t','e','c','t'};
    const uint8_t none[17] = {0x50};
    for (size_t i = 0; i < sizeof(fields); ++i) {
        int key;
        CHECK(cbor_value_is_integer(&item) && cbor_value_get_int_checked(&item, &key) == 0 && key == fields[i]);
        CHECK(cbor_value_advance(&item) == 0);
        CborValue value = item;
        const uint8_t *start = cbor_value_get_next_byte(&item);
        CHECK(cbor_value_advance(&item) == 0);
        size_t len = cbor_value_get_next_byte(&item) - start;
        if (key == GI_RESP_TRANSPORTS) CHECK(len == sizeof(usb) && !memcmp(start, usb, len));
        if (key == GI_RESP_EXTENSIONS) CHECK(len == sizeof(ext) && !memcmp(start, ext, len));
        if (key == GI_RESP_AAGUID) CHECK(len == sizeof(none) && !memcmp(start, none, len));
        if (key == GI_RESP_ALGORITHMS) {
            size_t entries;
            int32_t alg;
            CHECK(cbor_value_is_array(&value) && cbor_value_get_array_length(&value, &entries) == 0 && entries == 1);
            CHECK(parse_verify_pub_key_cred_params(&value, &alg) == 0 && alg == COSE_ALG_ES256);
        }
        if (key == GI_RESP_OPTIONS) {
            const char *names[] = {"rk", "alwaysUv", "credMgmt", "clientPin", "pinUvAuthToken", "makeCredUvNotRqd"};
            size_t count;
            CHECK(cbor_value_is_map(&value) && cbor_value_get_map_length(&value, &count) == 0);
            CHECK(count == sizeof(names) / sizeof(*names));
            for (size_t j = 0; j < count; ++j) {
                CborValue option;
                CHECK(cbor_value_map_find_value(&value, names[j], &option) == 0 && cbor_value_is_boolean(&option));
            }
        }
    }
    CHECK(cbor_value_at_end(&item) && cbor_value_get_next_byte(&item) == info + off);
}

// Core links these two parser functions but omits their prototypes from the header.
extern uint8_t parse_mc_extensions(CTAP_make_credential *, CborValue *);
extern uint8_t parse_ga_extensions(CTAP_get_assertion *, CborValue *);

static void check_extensions(void) {
    CborParser parser;
    CborValue map;
    CTAP_make_credential mc = {0};
    CTAP_get_assertion ga = {0};
    const uint8_t protect[] = {0xa1, 0x6b, 'c','r','e','d','P','r','o','t','e','c','t',
                               CRED_PROTECT_VERIFICATION_REQUIRED};
    CHECK(cbor_parser_init(protect, sizeof(protect), 0, &parser, &map) == 0);
    CHECK(parse_mc_extensions(&mc, &map) == 0 && mc.ext_cred_protect == CRED_PROTECT_VERIFICATION_REQUIRED);
    const char *disabled[] = {"largeBlobKey", "credBlob", "hmac-secret", "hmac-secret-mc",
                              "minPinLength", "thirdPartyPayment"};
    for (size_t i = 0; i < sizeof(disabled) / sizeof(*disabled); ++i) {
        // A single short text key with a boolean value. Reject the name before decoding its value.
        uint8_t entry[26] = {0xa1};
        size_t len = strlen(disabled[i]);
        CHECK(len < 24);
        entry[1] = 0x60 + len;
        memcpy(entry + 2, disabled[i], len);
        entry[2 + len] = 0xf5;
        CHECK(cbor_parser_init(entry, 3 + len, 0, &parser, &map) == 0);
        CHECK(parse_mc_extensions(&mc, &map) == CTAP2_ERR_UNSUPPORTED_OPTION);
        CHECK(cbor_parser_init(entry, 3 + len, 0, &parser, &map) == 0);
        CHECK(parse_ga_extensions(&ga, &map) == CTAP2_ERR_UNSUPPORTED_OPTION);
    }
}

static void check_ctap(void) {
    device_applet_session_prepare(DEVICE_APPLET_SESSION_CTAPHID);
    check_info();
    check_extensions();
    uint8_t disabled[] = {CTAP_RESET, CTAP_CONFIG, CTAP_LARGE_BLOBS, CTAP_CRED_MANAGE_LEGACY};
    for (size_t i = 0; i < sizeof(disabled); ++i) {
        size_t len = sizeof(reply);
        CHECK(ctap_process_cbor_with_src(&disabled[i], 1, reply, &len, CTAP_SRC_HID) == 0);
        CHECK(len == 1 && reply[0] == CTAP2_ERR_UNHANDLED_REQUEST);
    }
    const int32_t blocked[] = {COSE_ALG_EDDSA, COSE_ALG_ES384, COSE_ALG_ML_DSA_65,
                               -54, -257, INT32_MIN, INT32_MAX};
    uint8_t pub[65] = {4}, der[72], digest[32];
    credential_id id = {0};
    ecc_key_t key;
    for (size_t i = 0; i < sizeof(blocked) / sizeof(*blocked); ++i) {
        CHECK(!ctap_credential_algorithm_supported(blocked[i]));
        CHECK(cose_alg_to_key_type(blocked[i]) == KEY_TYPE_PKC_END);
        CHECK(generate_key_handle(&id, pub + 1, blocked[i], 0, 1, false) < 0);
    }
    // A real unsupported-only MakeCredential parameters list, decoded by Core.
    uint8_t eddsa[] = {0x81, 0xa2, 0x63, 'a','l','g', 0x27, 0x64, 't','y','p','e',
                       0x6a, 'p','u','b','l','i','c','-','k','e','y'};
    CborParser parser;
    CborValue value;
    int32_t alg;
    CHECK(cbor_parser_init(eddsa, sizeof(eddsa), 0, &parser, &value) == 0);
    CHECK(parse_verify_pub_key_cred_params(&value, &alg) == CTAP2_ERR_UNSUPPORTED_ALGORITHM);
    CHECK(generate_key_handle(&id, pub + 1, COSE_ALG_ES256, 0, 1, false) == 0);
    CHECK(verify_key_handle(&id, &key) == 0);
    const uint8_t data[] = {1, 2, 3};
    int len = sign_with_private_key(COSE_ALG_ES256, &key, data, sizeof(data), der);
    CHECK(len > 0 && (size_t)len <= sizeof(der));
    sha256_raw(data, sizeof(data), digest);
    verify(pub, digest, der, len);
    id.alg_type = COSE_ALG_EDDSA;
    CHECK(verify_key_handle(&id, &key) != 0);
    CHECK(device_applet_session_reset(DEVICE_APPLET_SESSION_CTAPHID) == 0);
}

static void check_backend(void) {
    ck_key_t key;
    uint8_t in[32] = {0}, out[64];
    for (key_type_t type = 0; type <= AES192; ++type) {
        if (type == SECP256R1) continue;
        ck_key_init_empty(&key, type, SIGN, PIN_POLICY_ALWAYS, TOUCH_POLICY_DEFAULT);
        CHECK(ck_encoded_public_key_length(type, true) < 0);
        CHECK(ck_sign(&key, in, sizeof(in), out) < 0);
        CHECK(ck_generate_key(&key) < 0);
        CHECK(ecc_generate(type, &key.ecc) < 0 && ecc_complete_key(type, &key.ecc) < 0);
        CHECK(ecc_sign(type, &key.ecc, in, sizeof(in), out) < 0);
        CHECK(ecdh(type, in, key.ecc.pub, out) < 0);
    }
    CHECK(ecc_complete_key(SECP256R1, &key.ecc) < 0);
    CHECK(ecc_sign(SECP256R1, &key.ecc, in, sizeof(in), out) < 0);
    CHECK(ecc_generate(SECP256R1, &key.ecc) == 0);
    CHECK(ecc_sign(SECP256R1, &key.ecc, in, sizeof(in) - 1, out) < 0);
    uint8_t invalid[64] = {0};
    CHECK(ecdh(SECP256R1, key.ecc.pri, invalid, out) < 0);
}

void check_selection(void) {
    check_selection_only();
    const uint8_t admin[] = {0xf0, 0, 0, 0, 0};
    CHECK(exchange(0xa4, 4, 0, admin, sizeof(admin), SW_FILE_NOT_FOUND) == 0);
    SELECT(oath);
    CHECK(exchange(OATH_INS_PUT, 0x10, 0, NULL, 0, SW_WRONG_P1P2) == 0);
    CHECK(exchange(OATH_INS_SET_DEFAULT, 0, 0, NULL, 0, SW_INS_NOT_SUPPORTED) == 0);
    CHECK(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID) == 0);
    check_piv();
    check_openpgp();
    check_ctap();
    check_backend();
}
