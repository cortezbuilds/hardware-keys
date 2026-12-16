// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

#if !defined(__linux__) || defined(ESP_PLATFORM) || defined(NDEBUG) || defined(BYPASS_USER_PRESENCE)
#error "This self-attestation fixture is restricted to the native lab"
#endif

enum { LAB_CTAP_LIMIT = 16 };

// Direct inspection requires exclusive access to a mounted disposable copy.
bool lab_ctap_valid(void);
bool observe_ctap(uint8_t digest[32], unsigned *resident, unsigned *retries);
void check_ctap_incomplete(void); // Corrupt a populated copy and discard it.

// Run on the simulated USB link with the worker available.
void seed_ctap(unsigned index);
