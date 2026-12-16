// SPDX-License-Identifier: MPL-2.0
#include <string.h>

#include "ccid.h"
#include "lab.h"

// USB CCID 1.10, sections 6.1 and 6.2. No TPDU, extended APDU or chaining.
enum {
    SET_PARAMS = 0x61, POWER_ON = 0x62, POWER_OFF = 0x63, GET_STATUS = 0x65,
    GET_PARAMS = 0x6c, RESET_PARAMS = 0x6d, XFR_BLOCK = 0x6f, ABORT_CMD = 0x72,
    DATA_BLOCK = 0x80, SLOT_STATUS = 0x81, PARAMETERS = 0x82,
    UNSUPPORTED = 0, BAD_LENGTH = 1, BAD_SLOT = 5, BAD_PARAMETER = 7,
    HARDWARE_ERROR = 0xfb, ICC_MUTE = 0xfe, ABORTED = 0xff,
};

static uint8_t command[CCID_MAX_MESSAGE];
static size_t received;
static bool active;
static bool abort_pending;
static uint8_t abort_sequence;

void ccid_reset(void) {
    lab_poweroff();
    active = false;
    abort_pending = false;
    received = 0;
    memset(command, 0, sizeof(command));
}

void ccid_abort(uint8_t sequence) {
    // Drop partial input and invalidate selection. Only a matching bulk Abort
    // completes this handshake. Synchronous APDUs already completed cannot be undone.
    ccid_reset();
    abort_pending = true;
    abort_sequence = sequence;
}

static size_t fail(uint8_t *reply, uint8_t error) {
    // Transport errors also revoke the applet selection. A subsequent APDU
    // must SELECT again, even if the integrated card remains powered.
    lab_poweroff();
    reply[7] = 0x40 | (error == BAD_SLOT ? 2 : !active);
    reply[8] = error;
    return CCID_HEADER;
}

static size_t dispatch(uint8_t *reply, uint32_t length) {
    // Direct convention, TD1 with T=1, no historical bytes, TCK.
    static const uint8_t atr[] = {0x3b, 0x80, 0x01, 0x81};
    // Fi/Di, LRC, guard time, BWI/CWI, clock stop, IFSC, NAD.
    static const uint8_t t1[] = {0x11, 0x10, 0, 0x4d, 0, 32, 0};
    uint8_t *data = reply + CCID_HEADER;
    size_t size = 0;
    const uint8_t op = command[0];

    memset(reply, 0, CCID_REPLY_BUFFER);
    reply[0] = SLOT_STATUS;
    if (op == POWER_ON || op == XFR_BLOCK) reply[0] = DATA_BLOCK;
    if (op == SET_PARAMS || op == GET_PARAMS || op == RESET_PARAMS) reply[0] = PARAMETERS;
    reply[5] = command[5];
    reply[6] = command[6];
    if (command[5] != 0) return fail(reply, BAD_SLOT);
    if (length != received - CCID_HEADER) return fail(reply, BAD_LENGTH);
    if (op != XFR_BLOCK && op != SET_PARAMS && length != 0) return fail(reply, BAD_LENGTH);
    if (command[8] || command[9]) return fail(reply, command[8] ? 8 : 9);
    if (op != POWER_ON && op != SET_PARAMS && command[7]) return fail(reply, BAD_PARAMETER);
    if (abort_pending && op != ABORT_CMD) return fail(reply, ABORTED);

    switch (op) {
    case POWER_ON:
        if (command[7] > 3) return fail(reply, BAD_PARAMETER);
        lab_poweroff();
        active = true;
        memcpy(data, atr, sizeof(atr));
        size = sizeof(atr);
        break;
    case POWER_OFF:
        lab_poweroff();
        active = false;
        break;
    case GET_STATUS:
        break;
    case ABORT_CMD:
        if (!abort_pending || command[6] != abort_sequence) return fail(reply, ABORTED);
        abort_pending = false;
        break;
    case GET_PARAMS:
    case RESET_PARAMS:
    case SET_PARAMS:
        if (!active) return fail(reply, ICC_MUTE);
        if (op == SET_PARAMS) {
            if (length != sizeof(t1)) return fail(reply, BAD_LENGTH);
            if (command[7] != 1 || memcmp(command + CCID_HEADER, t1, sizeof(t1)))
                return fail(reply, BAD_PARAMETER);
        }
        reply[9] = 1; // T=1
        memcpy(data, t1, sizeof(t1));
        size = sizeof(t1);
        break;
    case XFR_BLOCK:
        if (!active) return fail(reply, ICC_MUTE);
        if (length < 4) return fail(reply, BAD_LENGTH);
        if (length > 5) {
            uint32_t lc = command[CCID_HEADER + 4];
            if (!lc || (length != 5 + lc && length != 6 + lc)) return fail(reply, BAD_LENGTH);
        }
        size = lab_apdu(command + CCID_HEADER, length, data, CCID_REPLY_BUFFER - CCID_HEADER);
        if (size < 2 || size > 258) {
            active = false;
            memset(data, 0, CCID_REPLY_BUFFER - CCID_HEADER);
            return fail(reply, HARDWARE_ERROR);
        }
        break;
    default:
        return fail(reply, UNSUPPORTED);
    }

    reply[1] = (uint8_t)size;
    reply[2] = (uint8_t)(size >> 8);
    reply[7] = !active;
    return CCID_HEADER + size;
}

size_t ccid_receive(const uint8_t *packet, size_t count, uint8_t reply[static CCID_REPLY_BUFFER]) {
    if ((!packet && count) || count > CCID_PACKET || count > sizeof(command) - received) {
        ccid_reset();
        return 0;
    }
    if (count) memcpy(command + received, packet, count);
    received += count;
    if (received < CCID_HEADER) {
        // Ignore an optional terminating ZLP. A truncated header has no safe echo.
        if (received) ccid_reset();
        return 0;
    }

    const uint32_t length = command[1] | ((uint32_t)command[2] << 8) |
                            ((uint32_t)command[3] << 16) | ((uint32_t)command[4] << 24);
    // Exact multiples of 64 can end without a ZLP. A short packet always ends
    // the transfer, even if the header advertised more data.
    if (count == CCID_PACKET && length <= sizeof(command) - CCID_HEADER &&
        length > received - CCID_HEADER) return 0;

    size_t size = dispatch(reply, length);
    memset(command, 0, sizeof(command));
    received = 0;
    return size;
}
