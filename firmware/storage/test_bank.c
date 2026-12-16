// SPDX-License-Identifier: MPL-2.0
#include "bank.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#if !defined(__linux__) || defined(NDEBUG) || defined(ESP_PLATFORM)
#error "Use the Linux-only assertion harness"
#endif

static struct medium flash, saved, denied;
static struct snapshot input, output;
static const struct snapshot zero;
static struct witness trusted;

static void virgin(void) {
    memset(&flash, 0xff, sizeof(flash));
    memset(&trusted, 0, sizeof(trusted));
    assert(bank_load(&flash, &trusted, NULL) == BLANK);
}

static void rejected(enum health expected, bool sealed) {
    const struct witness prior = trusted;
    denied = flash;
    memset(&output, 0xaa, sizeof(output));
    assert(bank_load(&flash, &trusted, &output) == expected);
    assert(!memcmp(&output, &zero, sizeof(output)));
    assert(!bank_commit(&flash, &trusted, &input, true, 0));
    assert(!bank_commit(&flash, &trusted, &input, false, 0));
    if (!sealed) assert(!bank_recover(&flash, &trusted));
    assert(!memcmp(&prior, &trusted, sizeof(prior)));
    assert(!memcmp(&denied, &flash, sizeof(flash)));
}

static void published(uint64_t generation) {
    assert(trusted.generation == generation);
    assert(bank_load(&flash, &trusted, &output) == INITIALIZED);
    assert(!memcmp(&output, &input, sizeof(input)));
    assert(!bank_commit(&flash, &trusted, &input, true, 0));
    assert(!bank_recover(&flash, &trusted));
}

// Test virgin media, first reuse, and replacement of a real older bank.
static void cuts(void) {
    virgin();
    for (unsigned round = 0; round < 3; ++round) {
        memset(input.bytes, 0x31 + round, sizeof(input.bytes));
        memset(input.config, 0xa0 + round, sizeof(input.config));
        const struct witness old = trusted;
        saved = flash;
        for (unsigned step = CUT_INTENT; step <= CUT_WITNESS; ++step) {
            flash = saved;
            trusted = old;
            assert(!bank_commit(&flash, &trusted, &input, !round, step));
            assert(trusted.generation == old.generation);
            unsigned untouched = (round & 1) ^ 1;
            assert(!memcmp(&saved.slot[untouched], &flash.slot[untouched], sizeof(struct bank)));
            rejected(PARTIAL, step == CUT_WITNESS);
            if (step == CUT_WITNESS) {
                // Both the pending digest and the complete readback matter.
                trusted.pending[0] ^= 1;
                rejected(PARTIAL, false);
                trusted.pending[0] ^= 1;
                flash.slot[round & 1].image.config[511] ^= 1;
                rejected(PARTIAL, false);
                flash.slot[round & 1].image.config[511] ^= 1;
                if (round) {
                    flash.slot[untouched].image.bytes[1][2] ^= 1;
                    rejected(PARTIAL, false);
                    flash.slot[untouched].image.bytes[1][2] ^= 1;
                }
                assert(bank_recover(&flash, &trusted));
                published(round + 1);
            }
        }
        flash = saved;
        trusted = old;
        assert(bank_commit(&flash, &trusted, &input, !round, 0));
        published(round + 1);
    }
}

static void tamper(void) {
    saved = flash;
    for (unsigned i = 0; i < 2; ++i) {
        struct bank *b = &flash.slot[i];
        b->header[8]++;
        rejected(FOREIGN, false);
        flash = saved;
        b->header[16] ^= 1;
        rejected(CORRUPT, false);
        flash = saved;
        b->header[256] ^= 1;
        rejected(CORRUPT, false);
        flash = saved;
        b->header[511] ^= 1;
        rejected(PARTIAL, false);
        flash = saved;
        b->header[512] ^= 1;
        rejected(CORRUPT, false);
        flash = saved;
        b->image.bytes[63][4095] ^= 1;
        rejected(CORRUPT, false);
        flash = saved;
        b->image.config[0] ^= 1;
        rejected(CORRUPT, false);
        flash = saved;
        b->spare[sizeof(b->spare) - 1] = 0;
        rejected(CORRUPT, false);
        flash = saved;
        memset(b, 0xff, sizeof(*b));
        rejected(ROLLBACK, false);
        flash = saved;
    }
}

static void rollback(void) {
    saved = flash;
    const struct witness before = trusted;
    input.config[0]++;
    assert(bank_commit(&flash, &trusted, &input, false, 0));
    const struct witness after = trusted;
    flash = saved;
    rejected(ROLLBACK, false);
    trusted = before;
    input.config[0]++;
    assert(bank_commit(&flash, &trusted, &input, false, 0));
    assert(trusted.generation == after.generation);
    trusted = after;
    rejected(ROLLBACK, false);
    memset(&flash, 0xff, sizeof(flash));
    rejected(ROLLBACK, false);
    trusted.generation = 0;
    rejected(CORRUPT, false);
}

void check_bank(void) {
    virgin();
    assert(!bank_commit(&flash, &trusted, &input, false, 0));
    assert(!bank_commit(&flash, &trusted, &input, true, CUT_WITNESS + 1));
    flash.slot[1].spare[0] = 0;
    rejected(FOREIGN, false);
    virgin();
    flash.slot[0].image.bytes[0][0] = 0;
    rejected(FOREIGN, false);
    virgin();
    assert(bank_commit(&flash, &trusted, &input, true, 0));
    flash.slot[1].image.config[0] = 0;
    rejected(FOREIGN, false);
    cuts();
    tamper();
    rollback();
    puts("Bank witness, isolation, rollback and 21 publication cuts passed.");
}
