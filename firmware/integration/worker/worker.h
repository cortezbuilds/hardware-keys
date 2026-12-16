// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    WORKER_CAPACITY = 2048,
    WORKER_TIMEOUT_MS = 60000,
    WORKER_STACK_BYTES = 32768,
    WORKER_STACK_FLOOR = 4096,
    WORKER_HEAP_FLOOR = 32768
};

struct worker_metrics {
    size_t stack_free_min;
    size_t heap_free_min;
};

enum worker_result { WORKER_PENDING, WORKER_OK, WORKER_FAILED, WORKER_STALE };

// Synchronous, task-only callback. Input and output belong to the mailbox
// until return. Write at most WORKER_CAPACITY bytes. Never retain pointers.
typedef bool (*worker_fn)(uint32_t token, const uint8_t *request, size_t n,
                          uint8_t *response, size_t *written);

// All calls are task-context only. No waiting for a job, PIN or USB transfer.
bool worker_start(worker_fn fn);
bool worker_budget(struct worker_metrics *out);
// Zero means rejected. A token is unique for this boot.
uint32_t worker_submit(const uint8_t *request, size_t n, uint32_t timeout_ms);
// True at cancellation points if the worker must stop the current operation.
bool worker_cancelled(uint32_t token);
bool worker_cancel(uint32_t token);
// Only WORKER_OK yields bytes. A terminal result can be collected once.
// FAILED and STALE both require discarding the transaction without replay.
enum worker_result worker_collect(uint32_t token, uint8_t *response,
                                  size_t capacity, size_t *written);
