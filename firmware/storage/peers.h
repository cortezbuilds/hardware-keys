// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

// No active dispatcher during validation or direct littlefs observations.
bool card_valid(void);
bool observe_card(bool piv, uint8_t digest[32], unsigned *retries);

// These synthetic checks require an active simulated USB session.
void seed_card(bool piv, unsigned index);
void exercise_card_retries(bool piv);
void check_card_locked(bool piv, unsigned retries);
