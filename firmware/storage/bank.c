// SPDX-License-Identifier: MPL-2.0
#include "bank.h"
#include <sha.h>
#include <stddef.h>
#include <string.h>

// The manifest and final seal each occupy one 256-byte programming page.
// The fixed prefix includes version, block count and the two size exponents.
enum { PAGE = 256, GENERATION = 16, PREVIOUS = 24, PAYLOAD = 56, END = 88 };
static const uint8_t profile[GENERATION] = {
    'C', 'B', 'L', 'A', 'B', 'F', 'S', 0, 1, 64, 12, 9, 0, 0, 0, 0
};
_Static_assert(SHA256_DIGEST_LENGTH == 32, "seal digest");
_Static_assert(sizeof(struct snapshot) == 64 * 4096 + 512, "fixed payload");
_Static_assert(sizeof(struct bank) == 66 * 4096, "fixed slot");

static bool uniform(const void *p, size_t n, uint8_t byte) {
    const uint8_t *b = p;
    for (size_t i = 0; i < n; ++i)
        if (b[i] != byte) return false;
    return true;
}

// PSA can copy input into the fixed 32 KiB arena. Bound each call.
static void hash_image(const struct snapshot *image, uint8_t digest[32]) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    for (unsigned i = 0; i < 64; ++i)
        for (unsigned off = 0; off < 4096; off += 1024)
            sha256_update(&ctx, image->bytes[i] + off, 1024);
    sha256_update(&ctx, image->config, sizeof(image->config));
    sha256_final(&ctx, digest);
}

static const struct bank *current(const struct medium *m, uint64_t generation) {
    return &m->slot[(generation - 1) & 1];
}

static void manifest(uint8_t page[PAGE], const struct witness *w, const struct snapshot *image) {
    memset(page, 0xff, PAGE);
    memcpy(page, profile, sizeof(profile));
    uint64_t next = w->generation + 1;
    for (unsigned i = 0; i < 8; ++i) page[GENERATION + i] = next >> (i * 8);
    memcpy(page + PREVIOUS, w->digest, 32);
    hash_image(image, page + PAYLOAD);
}

static enum health check(const struct bank *b, uint64_t generation, const uint8_t digest[32]) {
    const uint8_t *p = b->header;
    if (uniform(b, sizeof(*b), 0xff)) return ROLLBACK;
    if (memcmp(p, profile, sizeof(profile))) return FOREIGN;
    if (!uniform(p + PAGE + 32, PAGE - 32, 0)) return PARTIAL;
    if (!uniform(p + END, PAGE - END, 0xff) ||
        !uniform(p + 2 * PAGE, sizeof(b->header) - 2 * PAGE, 0xff) ||
        !uniform(b->spare, sizeof(b->spare), 0xff)) return CORRUPT;
    uint8_t actual[32];
    sha256_raw(p, PAGE, actual);
    if (memcmp(actual, p + PAGE, sizeof(actual))) return CORRUPT;
    hash_image(&b->image, actual);
    if (memcmp(actual, p + PAYLOAD, sizeof(actual))) return CORRUPT;
    uint64_t stored = 0;
    for (unsigned i = 0; i < 8; ++i) stored |= (uint64_t)p[GENERATION + i] << (i * 8);
    if (stored != generation || memcmp(digest, p + PAGE, 32)) return ROLLBACK;
    if ((stored == 1) != uniform(p + PREVIOUS, 32, 0)) return CORRUPT;
    return INITIALIZED;
}

enum health bank_load(const struct medium *m, const struct witness *w, struct snapshot *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!m || !w || (!w->generation != uniform(w->digest, 32, 0))) return CORRUPT;
    if (!uniform(w->pending, 32, 0)) return PARTIAL;
    if (!w->generation) {
        if (uniform(m, sizeof(*m), 0xff)) return BLANK;
        return memcmp(m->slot[0].header, profile, sizeof(profile)) ? FOREIGN : ROLLBACK;
    }
    const struct bank *live = current(m, w->generation);
    enum health state = check(live, w->generation, w->digest);
    if (state != INITIALIZED) return state;
    // Do not reclaim an unexpected inactive slot on the next update.
    if (w->generation == 1) {
        if (!uniform(&m->slot[1], sizeof(m->slot[1]), 0xff)) return FOREIGN;
    } else {
        state = check(current(m, w->generation - 1), w->generation - 1, live->header + PREVIOUS);
        if (state != INITIALIZED) return state;
    }
    if (out) memcpy(out, &live->image, sizeof(*out));
    return INITIALIZED;
}

bool bank_recover(const struct medium *m, struct witness *w) {
    if (!m || !w || w->generation == UINT64_MAX || uniform(w->pending, 32, 0)) return false;
    const struct bank *next = current(m, w->generation + 1);
    if (memcmp(next->header + PREVIOUS, w->digest, 32)) return false;
    struct witness proposed = {.generation = w->generation + 1};
    memcpy(proposed.digest, w->pending, sizeof(proposed.digest));
    if (bank_load(m, &proposed, NULL) != INITIALIZED) return false;
    *w = proposed;
    return true;
}

bool bank_commit(struct medium *m, struct witness *w, const struct snapshot *image,
                 bool first, unsigned cut) {
    if (!image || cut > CUT_WITNESS || bank_load(m, w, NULL) != (first ? BLANK : INITIALIZED) ||
        w->generation == UINT64_MAX) return false;
    uint8_t page[PAGE], seal[PAGE] = {0};
    manifest(page, w, image);
    sha256_raw(page, sizeof(page), seal);
    if (uniform(seal, 32, 0)) return false;
    memcpy(w->pending, seal, 32);
    if (cut == CUT_INTENT) return false;

    // Model NOR on the inactive copy only. Each span goes from erased
    // to programmed once, in order. Faults stop partway through a span.
    struct bank *dest = &m->slot[w->generation & 1];
    if (cut == CUT_ERASE) {
        memset(dest, 0xff, sizeof(*dest) / 2);
        return false;
    }
    memset(dest, 0xff, sizeof(*dest));
    memcpy(dest->header, page, cut == CUT_HEADER ? END / 2 : PAGE);
    if (cut == CUT_HEADER) return false;
    memcpy(dest->image.bytes, image->bytes, sizeof(image->bytes) / (cut == CUT_BODY ? 2 : 1));
    if (cut == CUT_BODY) return false;
    memcpy(dest->image.config, image->config, sizeof(image->config) / (cut == CUT_CONFIG ? 2 : 1));
    if (cut == CUT_CONFIG) return false;
    memcpy(dest->header + PAGE, seal, cut == CUT_SEAL ? PAGE / 2 : PAGE);
    if (cut) return false;
    return bank_recover(m, w);
}
