// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Worker task only. Message 3 revokes all session state. No result bytes.
bool presence_dispatch(uint32_t token, const uint8_t *in, size_t n, uint8_t *out, size_t *written);

// A status observation for the USB task, never an authorization signal.
bool presence_waiting(uint32_t token);

// The binding samples the current BOOT button level. No edge queue.
bool link_pressed(void);
