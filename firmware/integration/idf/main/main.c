// SPDX-License-Identifier: MPL-2.0
// Link and resource probe only. No transport producer and no storage.
#include "platform.h"
#include "worker.h"
#include "mbedtls/memory_buffer_alloc.h"
#include "psa/crypto.h"
#include "device.h"
#include "platform-config.h"
#include <stdlib.h>

static _Alignas(16) unsigned char arena[32768];

void led_on(void) {}
void led_off(void) {}
uint8_t device_usb_ready(void) { return 0; }

int platform_config_page_read(size_t off, void *buf, size_t len) { return -1; }
int platform_config_page_write(const void *page, size_t len) { return -1; }

bool core_dispatch(uint32_t token, const uint8_t *input, size_t n, uint8_t *output, size_t *written);

static bool execute(uint32_t token, const uint8_t *input, size_t n, uint8_t *output, size_t *written) {
    return platform_ready() && core_dispatch(token, input, n, output, written) && platform_ready();
}

void app_main(void) {
    if (!platform_init()) abort();
    mbedtls_memory_buffer_alloc_init(arena, sizeof(arena));
    if (psa_crypto_init() != PSA_SUCCESS || !platform_ready() || !worker_start(execute)) abort();
}
