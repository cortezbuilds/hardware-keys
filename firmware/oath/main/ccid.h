// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool lab_usb_start(void);

// Called serially by the TinyUSB task. One slot, one command at a time.
enum {
    CCID_PACKET = 64,
    CCID_HEADER = 10,
    CCID_MAX_MESSAGE = CCID_HEADER + 261, // ISO 7816 short command with Le
    CCID_REPLY_BUFFER = CCID_HEADER + 300,
};

void ccid_reset(void);
void ccid_abort(uint8_t sequence);
// Zero means receive another OUT packet. Otherwise send this many bytes on IN.
size_t ccid_receive(const uint8_t *packet, size_t count, uint8_t reply[static CCID_REPLY_BUFFER]);
