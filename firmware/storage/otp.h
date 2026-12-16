// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stdint.h>

struct otp_view {
    uint8_t handle[8], digest[32];
    unsigned next, active;
    bool deleted;
};

bool otp_valid(void);
bool observe_otp(struct otp_view *view);
void seed_otp(unsigned index);
void advance_otp(unsigned next);
void delete_otp(void);
void check_otp_deleted(void);
