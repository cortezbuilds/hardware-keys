// SPDX-License-Identifier: MPL-2.0
#pragma once
#include "bank.h"

// Offline lab vocabulary. No arbitrary APDUs, imports, blanket reset or device backend.
enum app { PGP, PIV, FIDO, OTP, APPS };
enum action { PROVISION, CHANGE, RESET_ONE, ADVANCE, DELETE_ONE, RECOVER, BAD_USER };
enum channel { LOCAL, CCID, HID };
struct command { enum action action; enum app target; enum channel channel; };
struct authority {
    uint8_t key[32];
    unsigned remaining;
};
struct challenge {
    uint8_t nonce[32];
    bool live;
};
bool permitted(struct command c);
bool challenge_begin(struct challenge *q, const struct authority *a);
void challenge_cancel(struct challenge *q);
void prove(const uint8_t key[32], const struct challenge *q, const struct witness *w,
           struct command c, uint8_t tag[32]);
bool consume(struct authority *a, struct challenge *q, const struct witness *w,
             struct command c, const uint8_t tag[32]);
