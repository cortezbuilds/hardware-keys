// SPDX-License-Identifier: MPL-2.0
// Test-only verifier. The operator and verifier are simulated in one process.
#include "grant.h"
#include <hmac.h>
#include <memzero.h>
#include <rand.h>
#include <string.h>

#if !defined(__linux__) || defined(ESP_PLATFORM)
#error "No manufacturing or device administration"
#endif

bool permitted(struct command c) {
    if (c.channel != LOCAL) return false;
    switch (c.action) {
    case PROVISION:
    case RECOVER: return c.target == APPS;
    case CHANGE:
    case RESET_ONE: return (unsigned)c.target < APPS;
    case ADVANCE:
    case DELETE_ONE: return c.target == OTP;
    case BAD_USER: return c.target == PGP || c.target == PIV;
    default: return false;
    }
}

void challenge_cancel(struct challenge *q) {
    memzero(q, sizeof(*q));
}

static bool nonzero(const uint8_t *p) {
    uint8_t any = 0;
    for (unsigned i = 0; i < 32; ++i) any |= p[i];
    return any != 0;
}

bool challenge_begin(struct challenge *q, const struct authority *a) {
    challenge_cancel(q);
    if (!a->remaining || a->remaining > 3 || !nonzero(a->key)) return false;
    random_buffer(q->nonce, sizeof(q->nonce));
    q->live = nonzero(q->nonce);
    return q->live;
}

void prove(const uint8_t key[32], const struct challenge *q, const struct witness *w,
           struct command c, uint8_t tag[32]) {
    uint8_t msg[16 + 32 * 3] = {'H','K','L','B',1,c.action,c.target,c.channel};
    for (unsigned i = 0; i < 8; ++i) msg[8+i] = w->generation >> (8*i);
    memcpy(msg + 16, w->digest, 32);
    memcpy(msg + 48, w->pending, 32);
    memcpy(msg + 80, q->nonce, 32);
    hmac_sha256(key, 32, msg, sizeof(msg), tag);
    memzero(msg, sizeof(msg));
}

bool consume(struct authority *a, struct challenge *q, const struct witness *w,
             struct command c, const uint8_t tag[32]) {
    bool admitted = q->live && nonzero(q->nonce) && a->remaining && a->remaining <= 3 &&
                    nonzero(a->key) && permitted(c) && tag;
    uint8_t expected[32];
    if (admitted) prove(a->key, q, w, c, expected);
    challenge_cancel(q);
    if (!admitted) return false;
    --a->remaining;
    uint8_t diff = 0;
    for (unsigned i = 0; i < sizeof(expected); ++i) diff |= tag[i] ^ expected[i];
    bool verified = !diff && nonzero(expected);
    memzero(expected, sizeof(expected));
    if (verified) a->remaining = 3;
    return verified;
}
