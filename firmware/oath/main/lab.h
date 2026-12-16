// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// One owner. Initialize once at boot, then serialize card resets and APDUs
// in the transport task. Power-off abandons the selection, preserving flash.
bool lab_init(void);
void lab_poweroff(void);

// Short command APDUs only. Allow 258 bytes for response data and SW1/SW2.
// A return of zero indicates that even the status word would not fit.
size_t lab_apdu(const uint8_t *input, size_t length, uint8_t *out, size_t capacity);

// Internal platform hooks. Any ambiguous write or backend failure stops this
// boot, including crypto primitives whose upstream signatures return void.
bool lab_storage_init(void);
void lab_fault(void);
