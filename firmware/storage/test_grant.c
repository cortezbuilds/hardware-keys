// SPDX-License-Identifier: MPL-2.0
#include "grant.h"
#include <assert.h>
#include <rand.h>

void check_grants(void) {
    struct challenge q;
    struct authority a = {.remaining = 3};
    struct witness w = {0};
    uint8_t tag[32];
    const struct command reset = {RESET_ONE, OTP, LOCAL};
    assert(!challenge_begin(&q, &a));
    random_buffer(a.key, sizeof(a.key));
    for (int action = PROVISION; action <= BAD_USER; ++action) {
        for (int target = PGP; target <= APPS; ++target) {
            for (int link = CCID; link <= HID; ++link) {
                struct command remote = {action, target, link};
                assert(challenge_begin(&q, &a));
                prove(a.key, &q, &w, remote, tag);
                assert(!consume(&a, &q, &w, remote, tag) && !q.live && a.remaining == 3);
            }
        }
    }
    assert(!permitted((struct command){RESET_ONE, APPS, LOCAL}));
    assert(!permitted((struct command){RESET_ONE, -1, LOCAL}));
    assert(!permitted((struct command){PROVISION, PIV, LOCAL}));
    assert(!permitted((struct command){99, OTP, LOCAL}));
    assert(challenge_begin(&q, &a));
    prove(a.key, &q, &w, reset, tag);
    challenge_cancel(&q);
    assert(!consume(&a, &q, &w, reset, tag) && a.remaining == 3);
    assert(challenge_begin(&q, &a));
    prove(a.key, &q, &w, reset, tag);
    assert(consume(&a, &q, &w, reset, tag));
    assert(!consume(&a, &q, &w, reset, tag));
    for (unsigned i = 0; i < 3; ++i) {
        assert(challenge_begin(&q, &a));
        prove(a.key, &q, &w, reset, tag);
        struct command changed = reset;
        if (!i) changed.target = PIV;
        if (i == 1) changed.action = CHANGE;
        if (i == 2) ++w.generation;
        assert(!consume(&a, &q, &w, changed, tag) && a.remaining == 2 - i);
        assert(!consume(&a, &q, &w, reset, tag));
    }
    assert(!challenge_begin(&q, &a));
}
