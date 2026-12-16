// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>

// Boot once, before USB. The worker exclusively owns all subsequent calls.
// Do not release an applet response until volume_finish() succeeds.
bool volume_boot(void);
bool volume_begin(void);
bool volume_finish(void);
bool volume_cancel(void);
