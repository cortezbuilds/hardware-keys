// SPDX-License-Identifier: MPL-2.0
// Deterministic host-only fault injection. Never part of the target link.
#ifdef ESP_PLATFORM
#error "Host tests must stay off the device"
#endif
#include "platform.h"
#include "backend.h"
#include "device.h"
#include "rand.h"
#include "mbedtls/platform_time.h"
#include "psa/crypto.h"

#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed at line %d\n", __LINE__); _Exit(2); } } while (0)

static unsigned reads, fail_at, sleeps, callbacks;
static bool missing, stuck, repeat, reenter, frozen;
static int64_t us;

bool source_start(void) { return !missing; }
bool source_read(uint8_t *block, size_t size) {
    ++reads;
    if (reenter) {
        size_t written = 1;
        reenter = false;
        CHECK(mbedtls_psa_external_get_random(NULL, block, size, &written)
              == PSA_ERROR_INSUFFICIENT_ENTROPY && !written);
    }
    for (size_t i = 0; i < size; i++)
        block[i] = stuck ? 0xff : (uint8_t)(i + (repeat ? 0 : reads));
    return reads != fail_at;
}

int64_t clock_us(void) { return us; }
void sleep_tick(void) {
    ++sleeps;
    if (!frozen) us += 1000;
}

static void denied(void) {
    uint8_t bytes[33];
    memset(bytes, 0x55, sizeof(bytes));
    size_t written = 1;
    CHECK(mbedtls_psa_external_get_random(NULL, bytes, sizeof(bytes), &written)
          == PSA_ERROR_INSUFFICIENT_ENTROPY);
    CHECK(!written && !platform_ready() && !platform_init());
    for (size_t i = 0; i < sizeof(bytes); ++i) CHECK(bytes[i] == 0);
}

static void unavailable(void) {
    missing = true;
    CHECK(!platform_init() && !reads);
    denied();
}

static void constant(void) {
    stuck = true;
    CHECK(!platform_init() && reads == 1);
    denied();
}

static void replay(void) {
    repeat = true;
    CHECK(!platform_init() && reads == 2);
    denied();
}

static void interrupted(void) {
    CHECK(platform_init());
    fail_at = reads + 2;
    denied();
    denied();
    CHECK(reads == fail_at);
}

static void overlap(void) {
    CHECK(platform_init());
    reenter = true;
    denied();
    denied();
}

static void limits(void) {
    CHECK(platform_init());
    uint8_t bytes[4097];
    size_t written = 1;
    CHECK(mbedtls_psa_external_get_random(NULL, bytes, sizeof(bytes), &written)
          == PSA_ERROR_INVALID_ARGUMENT && !written && reads == 2);
    CHECK(mbedtls_psa_external_get_random(NULL, NULL, 1, &written)
          == PSA_ERROR_INVALID_ARGUMENT && !written && reads == 2);
    CHECK(mbedtls_psa_external_get_random(NULL, bytes, sizeof(bytes) - 1, &written)
          == PSA_SUCCESS && written == 4096 && reads == 258);
}

static void exhausted(void) {
    CHECK(platform_init());
    fail_at = reads + 1;
    (void)random32();
}

static void lost_midway(void) {
    uint8_t bytes[17];
    CHECK(platform_init());
    fail_at = reads + 2;
    random_buffer(bytes, sizeof(bytes));
}

static void lost_callback(void) {
    uint8_t bytes[32];
    CHECK(platform_init());
    stuck = true;
    (void)mbedtls_rnd(NULL, bytes, sizeof(bytes));
}

static void stopped(void) {
    frozen = true;
    device_delay(1);
}

static void fire(void) {
    ++callbacks;
    if (callbacks == 1) device_set_timeout(fire, 1);
}

static void timing(void) {
    us = (UINT32_MAX - 2LL) * 1000;
    device_set_timeout(fire, 4);
    device_delay(3);
    CHECK(device_get_tick() == 0 && mbedtls_ms_time() == (1LL << 32));
    platform_poll_timeout();
    CHECK(!callbacks);
    device_delay(1);
    platform_poll_timeout();
    CHECK(callbacks == 1);
    device_delay(1);
    platform_poll_timeout();
    platform_poll_timeout();
    CHECK(callbacks == 2);
    device_set_timeout(fire, 1);
    device_set_timeout(NULL, 0);
    device_delay(2);
    platform_poll_timeout();
    CHECK(callbacks == 2);
    uint32_t lock = 0;
    CHECK(!device_spinlock_lock(&lock, 0));
    CHECK(device_spinlock_lock(&lock, 0) == -1);
    CHECK(device_atomic_compare_and_swap(&lock, 0, 3) == -1 && lock == 1);
    unsigned start = sleeps;
    frozen = true;
    CHECK(device_spinlock_lock(&lock, 1) == -1 && sleeps - start == 100);
    device_spinlock_unlock(&lock);
    CHECK(!device_spinlock_lock(&lock, 1));
}

// Each child starts with a fresh process image of the cold platform.
// A failed CHECK exits with 2 and cannot satisfy an expected SIGABRT.
static void run(void (*test)(void), bool fatal) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        alarm(5);
        test();
        _Exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    if (fatal) CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    else CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

#if defined(PLATFORM_CRYPTO_TESTS)
#include "ecc.h"
#include "mbedtls/memory_buffer_alloc.h"

static void crypto_start(void) {
    static _Alignas(16) unsigned char pool[32768];
    CHECK(platform_init());
    mbedtls_memory_buffer_alloc_init(pool, sizeof(pool));
    CHECK(psa_crypto_init() == PSA_SUCCESS);
}

static void generate(psa_key_type_t type, unsigned bits) {
    crypto_start();
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, type);
    psa_set_key_bits(&attributes, bits);
    mbedtls_svc_key_id_t key = 0;
    CHECK(psa_generate_key(&attributes, &key) == PSA_SUCCESS && key != 0);
    CHECK(psa_destroy_key(key) == PSA_SUCCESS);
    fail_at = reads + 1;
    CHECK(psa_generate_key(&attributes, &key) != PSA_SUCCESS);
    CHECK(key == 0 && !platform_ready() && reads == fail_at);
}

static void psa_aes(void) { generate(PSA_KEY_TYPE_AES, 128); }
#if defined(PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_GENERATE)
static void psa_ec(void) { generate(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256); }
#endif

static void core_ec(void) {
    crypto_start();
    ecc_key_t key = {0};
    CHECK(ecc_generate(SECP256R1, &key) == 0);
    CHECK(ecc_verify_private_key(SECP256R1, &key) == 1);
    fail_at = reads + 1;
    (void)ecc_generate(SECP256R1, &key);
}
#endif

int main(void) {
#if defined(PLATFORM_CRYPTO_TESTS)
    run(psa_aes, false);
#if defined(PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_GENERATE)
    run(psa_ec, false);
#endif
    run(core_ec, true);
    puts("Native crypto key generation and injected failure checks passed.");
#endif
    run(denied, false);
    run(unavailable, false);
    run(constant, false);
    run(replay, false);
    run(interrupted, false);
    run(overlap, false);
    run(limits, false);
    run(exhausted, true);
    run(lost_midway, true);
    run(lost_callback, true);
    run(stopped, true);
    run(timing, false);
    CHECK(platform_init() && reads == 2 && platform_ready());
    CHECK(!platform_init());
    uint8_t bytes[17];
    size_t written = 0;
    CHECK(mbedtls_psa_external_get_random(NULL, bytes, sizeof(bytes), &written) == PSA_SUCCESS);
    CHECK(written == sizeof(bytes) && bytes[0] == 19 && bytes[16] == 20);
    CHECK(mbedtls_rnd(NULL, bytes, sizeof(bytes)) == 0 && bytes[0] == 21);
    CHECK(random32() != 0 && platform_ready());
    puts("Host platform checks passed. Synthetic source and tick only.");
}
