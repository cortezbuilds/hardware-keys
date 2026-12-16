// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

// Offline model. The two slots have no device address or hardware binding.
struct snapshot {
    uint8_t bytes[64][4096];
    uint8_t config[512];
};

struct bank {
    uint8_t header[4096];
    struct snapshot image;
    uint8_t spare[3584];
};

struct medium {
    struct bank slot[2];
};

// Separate trusted fixture state. Each update is atomic in the model.
struct witness {
    uint64_t generation;
    uint8_t digest[32], pending[32];
};

enum health { BLANK, INITIALIZED, PARTIAL, CORRUPT, FULL, FOREIGN, ROLLBACK };
enum bank_cut {
    CUT_INTENT = 1, CUT_ERASE, CUT_HEADER, CUT_BODY, CUT_CONFIG, CUT_SEAL, CUT_WITNESS
};

// Single owner, disjoint arguments. A NULL output only probes the envelope.
// The caller validates the filesystem, configuration and reserve separately.
enum health bank_load(const struct medium *, const struct witness *, struct snapshot *);
bool bank_commit(struct medium *, struct witness *, const struct snapshot *, bool first, unsigned cut);
// Explicitly complete only the fully sealed, witnessed update. No fallback.
bool bank_recover(const struct medium *, struct witness *);
