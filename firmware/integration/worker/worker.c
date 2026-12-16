// SPDX-License-Identifier: MPL-2.0
#include "worker.h"
#include <string.h>

#if defined(ESP_PLATFORM)
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#elif !defined(__linux__) || !defined(WORKER_HOST_TEST)
#error "This worker requires the ESP-IDF port or the private Linux fixture"
#endif

_Static_assert(sizeof(StackType_t) == 1, "ESP32-S3 stack units must be bytes");
_Static_assert(configTICK_RATE_HZ <= 1000 && sizeof(TickType_t) >= 4, "Check timeout conversion");

static portMUX_TYPE guard = portMUX_INITIALIZER_UNLOCKED;
static StaticTask_t control;
static StackType_t stack[WORKER_STACK_BYTES] __attribute__((aligned(16)));
static TaskHandle_t task;
static worker_fn dispatch;
static bool measured, fault;
static struct worker_metrics minima;

enum phase { IDLE, QUEUED, RUNNING, READY, FAILED };
static struct {
    enum phase phase;
    uint32_t token;
    uint64_t start_us;
    uint32_t limit_us;
    bool aborted;
    size_t n, written;
    uint8_t request[WORKER_CAPACITY], response[WORKER_CAPACITY];
} slot;

static void clear_bytes(void *buf, size_t n) {
    volatile uint8_t *p = buf;
    while (n--) *p++ = 0;
}

// Locked. The worker alone can release ownership of a running job.
static void release(void) {
    clear_bytes(slot.request, sizeof(slot.request));
    clear_bytes(slot.response, sizeof(slot.response));
    slot.n = slot.written = 0;
    slot.aborted = false;
    slot.phase = IDLE;
}

static uint64_t elapsed_us(void) {
    return (uint64_t)esp_timer_get_time() - slot.start_us;
}

static bool stopped(void) {
    return fault || slot.aborted || elapsed_us() >= slot.limit_us;
}

static bool owns(uint32_t token) {
    return slot.phase != IDLE && token == slot.token;
}

static size_t low_heap(void) {
    return heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

// Only the worker samples its own stack. Both readings are historical lows.
static void sample(void) {
    size_t spare = uxTaskGetStackHighWaterMark(NULL);
    size_t heap = low_heap();
    portENTER_CRITICAL(&guard);
    if (!measured || spare < minima.stack_free_min) minima.stack_free_min = spare;
    if (!measured || heap < minima.heap_free_min) minima.heap_free_min = heap;
    measured = true;
    if (spare < WORKER_STACK_FLOOR || heap < WORKER_HEAP_FLOOR) fault = true;
    portEXIT_CRITICAL(&guard);
}

bool worker_budget(struct worker_metrics *out) {
    portENTER_CRITICAL(&guard);
    if (out) *out = minima;
    bool ok = task && measured && !fault;
    portEXIT_CRITICAL(&guard);
    return ok;
}

bool worker_cancelled(uint32_t token) {
    portENTER_CRITICAL(&guard);
    bool stop = slot.phase != RUNNING || token != slot.token || stopped();
    portEXIT_CRITICAL(&guard);
    return stop;
}

bool worker_cancel(uint32_t token) {
    portENTER_CRITICAL(&guard);
    bool match = owns(token);
    if (match) {
        if (slot.phase == READY || slot.phase == FAILED) release();
        else slot.aborted = true;
    }
    portEXIT_CRITICAL(&guard);
    return match;
}

// Locked. Expire even an unclaimed reply. The clock, not the RTOS wakeup,
// determines expiry. No busy loop if less than one tick remains.
static TickType_t next_wait(void) {
    if (slot.phase != READY && slot.phase != FAILED) return portMAX_DELAY;
    uint64_t elapsed = elapsed_us();
    if (elapsed >= slot.limit_us) {
        release();
        return portMAX_DELAY;
    }
    return (TickType_t)((slot.limit_us - elapsed) * configTICK_RATE_HZ / 1000000) + 1;
}

// A notification has no authority of its own. Only an unclaimed live
// request can enter RUNNING. No consumer accesses the buffers in RUNNING.
static TickType_t service(void) {
    portENTER_CRITICAL(&guard);
    if (slot.phase == QUEUED && stopped()) release();
    if (slot.phase != QUEUED) {
        TickType_t wait = next_wait();
        portEXIT_CRITICAL(&guard);
        return wait;
    }
    slot.phase = RUNNING;
    uint32_t token = slot.token;
    portEXIT_CRITICAL(&guard);

    sample();
    size_t written = 0;
    bool ok = !worker_cancelled(token) &&
              dispatch(token, slot.request, slot.n, slot.response, &written);
    sample();
    clear_bytes(slot.request, sizeof(slot.request));

    portENTER_CRITICAL(&guard);
    slot.n = 0;
    if (stopped()) {
        release();
    } else if (ok && written <= sizeof(slot.response)) {
        slot.written = written;
        slot.phase = READY;
    } else {
        clear_bytes(slot.response, sizeof(slot.response));
        slot.phase = FAILED;
    }
    TickType_t wait = next_wait();
    portEXIT_CRITICAL(&guard);
    return wait;
}

static void worker_main(void *arg) {
    (void)arg;
    sample();
    TickType_t wait = portMAX_DELAY;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, wait);
        wait = service();
    }
}

bool worker_start(worker_fn fn) {
    portENTER_CRITICAL(&guard);
    bool first = fn && !dispatch;
    if (first) dispatch = fn;
    portEXIT_CRITICAL(&guard);
    if (!first) return false;

    TaskHandle_t created = NULL;
    if (low_heap() >= WORKER_HEAP_FLOOR)
        created = xTaskCreateStatic(worker_main, "crypto", sizeof(stack), NULL,
                                    4, stack, &control);
    portENTER_CRITICAL(&guard);
    task = created;
    if (!task) fault = true;
    bool ok = !fault;
    portEXIT_CRITICAL(&guard);
    return ok;
}

uint32_t worker_submit(const uint8_t *request, size_t n, uint32_t timeout_ms) {
    if (!request || !n || n > WORKER_CAPACITY || !timeout_ms || timeout_ms > WORKER_TIMEOUT_MS)
        return 0;
    uint32_t token = 0;
    portENTER_CRITICAL(&guard);
    if (task && !fault && slot.phase == IDLE && slot.token < UINT32_MAX) {
        token = ++slot.token;
        slot.start_us = (uint64_t)esp_timer_get_time();
        slot.limit_us = timeout_ms * 1000u;
        memcpy(slot.request, request, n);
        slot.n = n;
        slot.phase = QUEUED;
    }
    portEXIT_CRITICAL(&guard);
    if (token) xTaskNotifyGive(task);
    return token;
}

enum worker_result worker_collect(uint32_t token, uint8_t *response,
                                  size_t capacity, size_t *written) {
    if (written) *written = 0;
    enum worker_result result = WORKER_STALE;
    portENTER_CRITICAL(&guard);
    if (owns(token)) {
        if (slot.phase == RUNNING || slot.phase == QUEUED) {
            if (stopped()) slot.aborted = true;
            result = slot.aborted ? WORKER_FAILED : WORKER_PENDING;
        } else {
            result = WORKER_FAILED;
            if (slot.phase == READY && !stopped() && response && written && capacity >= slot.written) {
                memcpy(response, slot.response, slot.written);
                *written = slot.written;
                result = WORKER_OK;
            }
            release();
        }
    }
    portEXIT_CRITICAL(&guard);
    return result;
}
