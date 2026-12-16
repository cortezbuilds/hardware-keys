// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>

// USB task only, after PHY and worker setup. No target startup calls these yet.
bool composite_init(void);
void composite_poll(void);
bool composite_online(void);
