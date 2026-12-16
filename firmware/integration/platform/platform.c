// SPDX-License-Identifier: MPL-2.0
#include <stdlib.h>
#include <string.h>
#include "platform.h"
#include "backend.h"
#include "device.h"
#include "rand.h"
#include "mbedtls/platform_time.h"
#include "psa/crypto.h"

#if !defined(MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG) || !defined(MBEDTLS_PLATFORM_MS_TIME_ALT) || \
    defined(MBEDTLS_PSA_BUILTIN_GET_ENTROPY) || defined(MBEDTLS_PSA_DRIVER_GET_ENTROPY) || \
    defined(MBEDTLS_PSA_ITS_FILE_C)
#error "Expected the radio-free S3 platform configuration"
#endif

_Static_assert(__atomic_always_lock_free(sizeof(uint32_t), 0), "Native 32-bit CAS required");

int device_atomic_compare_and_swap(volatile uint32_t *var, uint32_t expect, uint32_t update) {
    return __atomic_compare_exchange_n(var, &expect, update, false, __ATOMIC_ACQ_REL,
                                       __ATOMIC_ACQUIRE) ? 0 : -1;
}

static uint64_t now_us(void) {
    int64_t us = clock_us();
    if (us < 0) abort();
    return (uint64_t)us;
}

uint64_t platform_now_ms(void) { return now_us() / 1000; }
mbedtls_ms_time_t mbedtls_ms_time(void) { return (mbedtls_ms_time_t)platform_now_ms(); }
uint32_t device_get_tick(void) { return (uint32_t)platform_now_ms(); }

// Caller is a task. Independent tick budget also bounds a stopped clock.
void device_delay(int ms) {
    if (ms <= 0) return;
    if (ms > 30000) abort();
    uint64_t begin = now_us();
    uint64_t previous = begin;
    for (int i = 0; i < ms + 2; ++i) {
        sleep_tick();
        uint64_t current = now_us();
        if (current < previous || (i > 0 && current == previous)) abort();
        previous = current;
        if (current - begin >= (uint64_t)ms * 1000) return;
    }
    abort();
}

int device_spinlock_lock(volatile uint32_t *lock, uint32_t blocking) {
    const uint32_t begin = device_get_tick();
    for (unsigned i = 0; i < 100; ++i) {
        if (device_atomic_compare_and_swap(lock, 0, 1) == 0) return 0;
        if (!blocking) return -1;
        sleep_tick();
        if (device_get_tick() - begin >= 100) break;
    }
    return -1;
}

void device_spinlock_unlock(volatile uint32_t *lock) {
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
}

// Cooperative one-shot. No pending task or timer callback after disarming.
static void (*pending)(void);
static uint32_t started;
static uint16_t interval;

void device_set_timeout(void (*callback)(void), uint16_t timeout) {
    started = device_get_tick();
    interval = timeout;
    pending = callback;
}

void platform_poll_timeout(void) {
    if (!pending || device_get_tick() - started < interval) return;
    void (*callback)(void) = pending;
    pending = NULL;
    callback();
}

enum { COLD, STARTING, READY, READING, FAILED };
static uint32_t state;
static uint8_t previous_probe[16];
enum { MAX_REQUEST = 4096 };

static void wipe(void *ptr, size_t count) {
    volatile uint8_t *p = ptr;
    while (count--) *p++ = 0;
}

static bool fault(void) {
    __atomic_store_n(&state, FAILED, __ATOMIC_RELEASE);
    return false;
}

// Do not return early at the first differing byte of key material.
static bool differs(const uint8_t *a, const uint8_t *b, size_t count) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < count; ++i) diff |= a[i] ^ b[i];
    return diff != 0;
}

// A fresh probe and payload for every block. Only the unused probe persists.
// Detect constant and repeating blocks, without claiming to measure entropy.
static bool sample(uint8_t *dst, size_t count) {
    uint8_t pair[32] = {0};
    uint8_t *payload = pair + 16;
    bool ok = source_read(pair, sizeof(pair)) &&
              differs(pair, pair + 8, 8) && differs(payload, payload + 8, 8) &&
              differs(pair, payload, 16) && differs(pair, previous_probe, 16);
    if (ok) {
        memcpy(previous_probe, pair, 16);
        if (count) memcpy(dst, payload, count);
    }
    wipe(pair, sizeof(pair));
    return ok;
}

bool platform_init(void) {
    if (device_atomic_compare_and_swap(&state, COLD, STARTING)) return false;
    if (!source_start() || !sample(NULL, 0) || !sample(NULL, 0)) return fault();
    return device_atomic_compare_and_swap(&state, STARTING, READY) == 0;
}

bool platform_ready(void) {
    return __atomic_load_n(&state, __ATOMIC_ACQUIRE) == READY;
}

static bool fill(uint8_t *dst, size_t count) {
    if (count > MAX_REQUEST || (!dst && count)) return fault();
    if (!device_atomic_compare_and_swap(&state, READY, READING)) {
        size_t used = 0;
        while (used < count) {
            size_t n = count - used;
            if (n > 16) n = 16;
            if (!sample(dst + used, n)) break;
            used += n;
        }
        if (used == count && !device_atomic_compare_and_swap(&state, READING, READY))
            return true;
    }
    wipe(dst, count);
    return fault();
}

psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
                                             uint8_t *dst, size_t size, size_t *written) {
    (void)context;
    if (!written) return PSA_ERROR_INVALID_ARGUMENT;
    *written = 0;
    if (size > MAX_REQUEST || (!dst && size)) return PSA_ERROR_INVALID_ARGUMENT;
    if (!fill(dst, size)) return PSA_ERROR_INSUFFICIENT_ENTROPY;
    *written = size;
    return PSA_SUCCESS;
}

// Core's void interfaces cannot signal failure. Some ECC call sites also
// ignore library error returns. Never let them consume a partial result.
void random_buffer(uint8_t *buf, size_t len) {
    if (!fill(buf, len)) abort();
}

uint32_t random32(void) {
    uint32_t word;
    random_buffer((uint8_t *)&word, sizeof(word));
    return word;
}

int mbedtls_rnd(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    random_buffer(buf, len);
    return 0;
}
