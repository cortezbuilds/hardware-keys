// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { MUX_CARD_COMMAND = 271, MUX_CARD_REPLY = 268, MUX_CBOR_LIMIT = 1308 };

// Serial, task-context entry points. Reset drops the configured connection.
// The controller must discard outstanding transfers before a new mount.
void mux_reset(void);
void mux_mount(void);
void mux_poll(uint32_t now_ms);
void mux_rx(uint8_t ep, const uint8_t *packet, size_t n, uint32_t now_ms);
void mux_sent(uint8_t ep);
bool mux_abort(uint8_t sequence, uint32_t now_ms);

// Non-reentrant. The link copies the bytes before it returns success.
// One completion per submission, including any required CCID terminating ZLP.
bool link_send(uint8_t ep, const uint8_t *data, size_t n);
bool presence_waiting(uint32_t token);
