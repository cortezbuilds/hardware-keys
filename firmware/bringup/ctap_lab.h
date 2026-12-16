// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

// A single resident credential for the disposable localhost RP.
enum { LAB_CTAP_LIMIT = 1 };
bool lab_ctap_valid(void);
bool lab_rp(const uint8_t digest[32], bool resident);
