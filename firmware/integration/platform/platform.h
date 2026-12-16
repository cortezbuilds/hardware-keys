// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

// Once, in task context before any crypto or dispatch. A fault requires reset.
bool platform_init(void);
bool platform_ready(void);
uint64_t platform_now_ms(void);
// Service the single Core timeout on the same task as device_set_timeout.
void platform_poll_timeout(void);
