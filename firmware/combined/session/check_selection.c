// SPDX-License-Identifier: MPL-2.0
// Host only. Call once after applets_install() on a fresh, disposable filesystem.
#include <apdu.h>
#include <device.h>
#include <hmac.h>
#include <oath.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(TEST) || defined(FUZZ) || defined(DEBUG_OUTPUT) || defined(BYPASS_USER_PRESENCE)
#error "Use normal applet authorization and disable data tracing"
#endif

static _Noreturn void failed(unsigned line) {
    fprintf(stderr, "Applet selection check failed at line %u\n", line);
    exit(1);
}
#define CHECK(expr) do { if (!(expr)) failed(__LINE__); } while (0)

static const uint8_t piv[] = {0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0};
static const uint8_t pgp[] = {0xd2, 0x76, 0, 1, 0x24, 1};
static const uint8_t oath[] = {0xa0, 0, 0, 5, 0x27, 0x21, 1};
static uint8_t reply[APDU_BUFFER_SIZE];

// Exercise the router with parsed short commands and the CCID workspace.
// Copy results before yielding the workspace. Never log the payload or status.
static size_t exchange(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data,
                       size_t len, uint16_t expected) {
    CHECK(len <= 255 && len <= APDU_BUFFER_SIZE && shared_io_buffer);
    CHECK(acquire_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID) == 0);
    device_applet_session_prepare(DEVICE_APPLET_SESSION_CCID);
    CAPDU cmd = {.ins = ins, .p1 = p1, .p2 = p2, .data = shared_io_buffer, .lc = len, .le = 256};
    RAPDU out = {.data = shared_io_buffer};
    if (len) memcpy(cmd.data, data, len);
    process_apdu_from(&cmd, &out, APDU_TRANSPORT_CCID);
    CHECK(out.sw == expected && out.len <= sizeof(reply));
    memcpy(reply, out.data, out.len);
    release_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID);
    return out.len;
}

#define SELECT(aid) exchange(0xa4, 4, 0, (aid), sizeof(aid), SW_NO_ERROR)

enum { PIV_USER = 0x80, PGP_USER = 0x81, UNVERIFIED = SW_PIN_RETRIES + 3 };

static void status(uint8_t ref, uint16_t expected) {
    CHECK(exchange(0x20, 0, ref, NULL, 0, expected) == 0);
}

static void verify_fresh_user(uint8_t ref) {
    // Public factory fixtures from these two synthetic installations.
    uint8_t value[8] = {0};
    for (unsigned i = 0; i < 6; ++i) value[i] = '1' + i;
    value[6] = value[7] = 0xff;  // PIV pads the same six digits.
    status(ref, UNVERIFIED);
    CHECK(exchange(0x20, 0, ref, value, ref == PIV_USER ? 8 : 6, SW_NO_ERROR) == 0);
    status(ref, SW_NO_ERROR);
}

static void list_empty(uint16_t expected) {
    CHECK(exchange(OATH_INS_LIST, 0, 0, NULL, 0, expected) == 0);
}

// A fresh OATH applet needs no code. Install a public all-zero test code so
// LIST can distinguish an authorized session from one requiring VALIDATE.
static const uint8_t code[KEY_LEN] = {0};
static const uint8_t challenge[MAX_CHALLENGE_LEN] = {1};

static void protect_oath(void) {
    enum { CHAL = 3 + KEY_LEN, MAC = CHAL + 2 + MAX_CHALLENGE_LEN };
    uint8_t request[MAC + 2 + SHA1_DIGEST_LENGTH] = {
        OATH_TAG_KEY, KEY_LEN + 1, OATH_TYPE_TOTP | OATH_ALG_SHA1,
        [CHAL] = OATH_TAG_CHALLENGE, MAX_CHALLENGE_LEN,
        [MAC] = OATH_TAG_FULL_RESPONSE, SHA1_DIGEST_LENGTH,
    };
    memcpy(request + 3, code, sizeof(code));
    memcpy(request + CHAL + 2, challenge, sizeof(challenge));
    hmac_sha1(code, sizeof(code), challenge, sizeof(challenge), request + MAC + 2);
    CHECK(exchange(OATH_INS_SET_CODE, 0, 0, request, sizeof(request), SW_NO_ERROR) == 0);
    list_empty(SW_SECURITY_STATUS_NOT_SATISFIED);
}

static void unlock_oath(void) {
    enum { NONCE = 7 + HANDLE_LEN, CHAL = 2 + SHA1_DIGEST_LENGTH };
    CHECK(SELECT(oath) == NONCE + 5 + MAX_CHALLENGE_LEN);
    CHECK(reply[NONCE] == OATH_TAG_CHALLENGE && reply[NONCE + 1] == MAX_CHALLENGE_LEN);
    uint8_t request[CHAL + 2 + MAX_CHALLENGE_LEN] = {
        OATH_TAG_FULL_RESPONSE, SHA1_DIGEST_LENGTH,
        [CHAL] = OATH_TAG_CHALLENGE, MAX_CHALLENGE_LEN,
    };
    hmac_sha1(code, sizeof(code), reply + NONCE + 2, MAX_CHALLENGE_LEN, request + 2);
    memcpy(request + CHAL + 2, challenge, sizeof(challenge));
    list_empty(SW_SECURITY_STATUS_NOT_SATISFIED);
    CHECK(exchange(OATH_INS_VALIDATE, 0, 0, request, sizeof(request), SW_NO_ERROR) == CHAL);
    CHECK(reply[0] == OATH_TAG_FULL_RESPONSE && reply[1] == SHA1_DIGEST_LENGTH);
    uint8_t expected[SHA1_DIGEST_LENGTH];
    hmac_sha1(code, sizeof(code), challenge, sizeof(challenge), expected);
    CHECK(memcmp(reply + 2, expected, sizeof(expected)) == 0);
    list_empty(SW_NO_ERROR);
}

void check_selection(void) {
    list_empty(SW_FILE_NOT_FOUND);
    CHECK(SELECT(oath) == 7 + HANDLE_LEN);
    list_empty(SW_NO_ERROR);
    protect_oath();

    SELECT(piv);
    verify_fresh_user(PIV_USER);
    SELECT(piv);  // Re-selecting PIV must preserve its own authorization.
    status(PIV_USER, SW_NO_ERROR);
    unlock_oath();
    SELECT(pgp);
    verify_fresh_user(PGP_USER);
    SELECT(oath);
    list_empty(SW_SECURITY_STATUS_NOT_SATISFIED);
    SELECT(piv);
    status(PIV_USER, UNVERIFIED);
    SELECT(pgp);
    status(PGP_USER, UNVERIFIED);

    unlock_oath();
    CHECK(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID) == 0);
    list_empty(SW_FILE_NOT_FOUND);
    unlock_oath();
    // Restore the fresh fixture for subsequent OATH checks.
    CHECK(exchange(OATH_INS_SET_CODE, 0, 0, NULL, 0, SW_NO_ERROR) == 0);
    CHECK(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID) == 0);
    CHECK(SELECT(oath) == 7 + HANDLE_LEN);
    list_empty(SW_NO_ERROR);
    CHECK(device_applet_session_reset(DEVICE_APPLET_SESSION_CCID) == 0);
}
