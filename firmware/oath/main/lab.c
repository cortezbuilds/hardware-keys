// SPDX-License-Identifier: MPL-2.0
#include "lab.h"

#include <string.h>

#include "apdu.h"
#include "fs.h"
#include "memzero.h"
#include "oath.h"

typedef struct {
    const char *name;
    uint8_t type;
    uint8_t digits;
    uint8_t seed_size;
} fixture_t;

// Public RFC 4226 Appendix D and RFC 6238 Appendix A/B fixtures only.
static const fixture_t fixtures[] = {
    {"LAB-HOTP",     OATH_TYPE_HOTP | OATH_ALG_SHA1,   6, 20},
    {"LAB-TOTP-1",   OATH_TYPE_TOTP | OATH_ALG_SHA1,   8, 20},
    {"LAB-TOTP-256", OATH_TYPE_TOTP | OATH_ALG_SHA256, 8, 32},
    {"LAB-TOTP-512", OATH_TYPE_TOTP | OATH_ALG_SHA512, 8, 64},
};
enum { FIXTURES = sizeof(fixtures) / sizeof(fixtures[0]), HOTP_COUNT = 10 };

typedef struct {
    bool present[FIXTURES];
    uint64_t counter;
} inventory_t;

static bool ready;
static bool selected;

void lab_fault(void) {
    ready = false;
}

void lab_poweroff(void) {
    selected = false;
    oath_poweroff();
}

static uint64_t moving_factor(const uint8_t *bytes) {
    uint64_t n = 0;
    for (size_t i = 0; i < 8; ++i) n = (n << 8) | bytes[i];
    return n;
}

static bool test_factor(uint64_t factor) {
    // Six published timestamps plus the two rollover/rollback windows.
    static const uint64_t allowed[] = {
        59 / 30, 1111111109 / 30, 1111111111 / 30, 1234567890 / 30,
        2000000000 / 30, UINT64_C(20000000000) / 30,
        0, UINT32_MAX, UINT64_C(1) << 32,
    };
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); ++i)
        if (allowed[i] == factor) return true;
    return false;
}

static int fixture_index(const uint8_t *name, size_t len) {
    for (int i = 0; i < FIXTURES; ++i)
        if (strlen(fixtures[i].name) == len && memcmp(fixtures[i].name, name, len) == 0)
            return i;
    return -1;
}

static bool valid_key(const fixture_t *fixture, const uint8_t *key, size_t len) {
    if (len != 2u + fixture->seed_size || key[0] != fixture->type || key[1] != fixture->digits)
        return false;
    for (size_t i = 0; i < fixture->seed_size; ++i)
        if (key[2 + i] != "1234567890"[i % 10]) return false;
    return true;
}

// Check stored data as well as wire input. Neither an unrecognized applet
// record nor its name may reach LIST, CALCULATE or DELETE.
static bool inventory(inventory_t *items) {
    int size = get_file_size("oath");
    if (size < 0 || size > (int)(FIXTURES * sizeof(OATH_RECORD)) || size % sizeof(OATH_RECORD))
        return false;
    *items = (inventory_t){0};
    for (size_t offset = 0; offset < (size_t)size; offset += sizeof(OATH_RECORD)) {
        OATH_RECORD record;
        if (read_file("oath", &record, offset, sizeof(record)) != sizeof(record)) return false;
        if (record.name_len == 0) continue;  // CanoKey deletion tombstone
        int i = fixture_index(record.name, record.name_len);
        if (i < 0 || items->present[i] || record.prop != 0 ||
            !valid_key(&fixtures[i], record.key, record.key_len))
            return false;
        items->present[i] = true;
        uint64_t n = moving_factor(record.challenge);
        if ((fixtures[i].type & OATH_TYPE_MASK) == OATH_TYPE_HOTP) {
            if (n > HOTP_COUNT) return false;
            items->counter = n;
        } else if (n != 0) {
            return false;
        }
    }
    return true;
}

bool lab_init(void) {
    lab_poweroff();
    inventory_t items;
    ready = true;
    if (!lab_storage_init() || !inventory(&items)) lab_fault();
    return ready;
}

static bool valid_put(const fixture_t *fixture, const uint8_t *data, size_t len) {
    static const uint8_t initial_counter[] = {OATH_TAG_COUNTER, 4, 0, 0, 0, 0};
    if (len < 2 || data[0] != OATH_TAG_KEY || data[1] > len - 2 ||
        !valid_key(fixture, data + 2, data[1]))
        return false;
    size_t end = 2u + data[1];
    if ((fixture->type & OATH_TYPE_MASK) == OATH_TYPE_TOTP) return len == end;
    return len == end + sizeof(initial_counter) &&
           memcmp(data + end, initial_counter, sizeof(initial_counter)) == 0;
}

static bool allowed(const CAPDU *cmd, size_t length, const inventory_t *items) {
    static const uint8_t aid[] = {0xa0, 0, 0, 5, 0x27, 0x21, 1};
    if (cmd->cla != 0 || cmd->extended || cmd->le != 256) return false;
    // Case 4S for SELECT and CALCULATE, 2S for LIST, 3S for PUT and DELETE.
    // INS A4/P1=00 would calculate all. INS 01/P1!=00 can select legacy APIs.
    if (cmd->ins == OATH_INS_SELECT)
        return cmd->p1 == 4 && cmd->p2 == 0 && cmd->lc == sizeof(aid) &&
               length == 6 + sizeof(aid) && memcmp(cmd->data, aid, sizeof(aid)) == 0;
    if (!selected || cmd->p1 != 0) return false;
    if (cmd->ins == OATH_INS_LIST) return length == 5 && cmd->p2 == 0;

    const bool calc = cmd->ins == OATH_INS_CALCULATE;
    if ((!calc && cmd->ins != OATH_INS_PUT && cmd->ins != OATH_INS_DELETE) ||
        cmd->p2 != (calc ? 1 : 0) || length != 5u + cmd->lc + calc ||
        cmd->lc < 2 || cmd->data[0] != OATH_TAG_NAME)
        return false;
    size_t name_len = cmd->data[1];
    if (2 + name_len > cmd->lc) return false;
    int i = fixture_index(cmd->data + 2, name_len);
    if (i < 0) return false;
    const uint8_t *rest = cmd->data + 2 + name_len;
    size_t len = cmd->lc - 2 - name_len;
    if (cmd->ins == OATH_INS_PUT)
        return !items->present[i] && valid_put(&fixtures[i], rest, len);
    if (!items->present[i]) return false;
    if (cmd->ins == OATH_INS_DELETE) return len == 0;
    if (len != 10 || rest[0] != OATH_TAG_CHALLENGE || rest[1] != 8) return false;
    uint64_t factor = moving_factor(rest + 2);
    if ((fixtures[i].type & OATH_TYPE_MASK) == OATH_TYPE_HOTP)
        return factor == 0 && items->counter < HOTP_COUNT;
    return test_factor(factor);
}

static size_t reject(uint8_t *out, uint16_t status) {
    lab_poweroff();
    out[0] = status >> 8;
    out[1] = status & 0xff;
    return 2;
}

size_t lab_apdu(const uint8_t *input, size_t length, uint8_t *out, size_t capacity) {
    if (!out || capacity < 2) {
        lab_poweroff();
        return 0;
    }
    if (!ready) return reject(out, SW_UNABLE_TO_PROCESS);
    if (!input || capacity < 258 || length < 5 || length > 261 ||
        (length > 5 && input[4] == 0))
        return reject(out, SW_WRONG_LENGTH);

    uint8_t data[APDU_INCOMING_DATA_SIZE];
    CAPDU cmd = {.data = data};
    if (build_capdu(&cmd, input, length) != 0) return reject(out, SW_WRONG_LENGTH);
    inventory_t items;
    if (!inventory(&items)) lab_fault();
    if (!ready || !allowed(&cmd, length, &items)) {
        memzero(data, sizeof(data));
        return reject(out, ready ? SW_CONDITIONS_NOT_SATISFIED : SW_UNABLE_TO_PROCESS);
    }

    RAPDU reply = {.data = out};
    int result = oath_process_apdu(&cmd, &reply);
    memzero(data, sizeof(data));
    if (!ready || result != 0 || reply.sw != SW_NO_ERROR || reply.len > 256) {
        lab_fault();
        memzero(out, 258);
        return reject(out, SW_UNABLE_TO_PROCESS);
    }
    if (cmd.ins == OATH_INS_SELECT) selected = true;
    out[reply.len] = reply.sw >> 8;
    out[reply.len + 1] = reply.sw & 0xff;
    return reply.len + 2;
}
