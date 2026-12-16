// SPDX-License-Identifier: MPL-2.0
// Local simulator only. The target never includes synthetic scheduler code.
#define main scheduler_suite
#include "worker/test_worker.c"
#undef main
#include "platform/backend.h"
#include "platform/platform.h"
#include "mbedtls/memory_buffer_alloc.h"
#include "psa/crypto.h"
#include "device.h"
#include <sys/random.h>

bool core_dispatch(uint32_t, const uint8_t *, size_t, uint8_t *, size_t *);
bool source_start(void) { return true; }
bool source_read(uint8_t *block, size_t size) {
    return getrandom(block, size, 0) == (ssize_t)size;
}
static int64_t tick_us;
int64_t clock_us(void) { return tick_us += 1000; }
void sleep_tick(void) { tick_us += 1000; }

void start_provider(void) {
    static _Alignas(16) unsigned char pool[32768];
    assert(platform_init());
    mbedtls_memory_buffer_alloc_init(pool, sizeof(pool));
    assert(psa_crypto_init() == PSA_SUCCESS);
}

static size_t exchange(const uint8_t *req, size_t len, uint8_t *out, enum worker_result expected) {
    uint32_t token = worker_submit(req, len, 5000);
    assert(token && !worker_submit(req, len, 5000));
    run_job(NORMAL);
    size_t written;
    assert(worker_collect(token, out, WORKER_CAPACITY, &written) == expected);
    clean(true);
    return written;
}

void start_dispatch(void) {
    assert(worker_start(core_dispatch));
    assert(pthread_barrier_init(&rendezvous, NULL, 2) == 0);
    assert(pthread_create(&runner, NULL, launch, NULL) == 0);
    meet();
    assert(worker_budget(NULL));
    uint8_t response[WORKER_CAPACITY];
    const uint8_t invalid[] = {7, 4};
    const uint8_t short_apdu[] = {1, 0, 0};
    const uint8_t info[] = {2, 4};
    assert(!exchange(invalid, sizeof(invalid), response, WORKER_FAILED));
    assert(!exchange(short_apdu, sizeof(short_apdu), response, WORKER_FAILED));
    assert(exchange(info, sizeof(info), response, WORKER_OK) > 40 && response[0] == 0);
    assert(worker_budget(NULL));
}

size_t card_exchange(const uint8_t *cmd, size_t len, uint8_t *out) {
    uint8_t req[256] = {1}, resp[WORKER_CAPACITY];
    assert(len <= sizeof(req) - 1);
    memcpy(req + 1, cmd, len);
    size_t n = exchange(req, len + 1, resp, WORKER_OK);
    assert(n >= 2 && n <= 257 && resp[n-2] == 0x90 && !resp[n-1]);
    memcpy(out, resp, n - 2);
    return n - 2;
}

void end_dispatch(void) {
    assert(worker_budget(NULL) && platform_ready());
    quit = true;
    meet();
    assert(pthread_join(runner, NULL) == 0);
    assert(pthread_barrier_destroy(&rendezvous) == 0);
}
