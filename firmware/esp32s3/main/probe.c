// SPDX-License-Identifier: MPL-2.0
// Build and link probe only. No peripherals, credentials, storage or applet dispatch.
#include <stdlib.h>
#include "sdkconfig.h"
#include "apdu.h"
#include "device.h"

#if !defined(CONFIG_IDF_TARGET_ESP32S3) || !defined(CONFIG_EFUSE_VIRTUAL) || \
    defined(CONFIG_EFUSE_VIRTUAL_KEEP_IN_FLASH) || defined(CONFIG_SECURE_BOOT) || \
    defined(CONFIG_SECURE_FLASH_ENC_ENABLED) || defined(DEBUG_OUTPUT) || \
    defined(BYPASS_USER_PRESENCE) || defined(TEST)
#error "Unexpected probe configuration"
#endif

void app_main(void) {
    // Only the generic command and length parsers survive section collection.
    const uint8_t input[] = {0, 0, 0, 0, 2, 1, 0};
    uint8_t data[APDU_INCOMING_DATA_SIZE];
    CAPDU parsed = {.data = data};
    int failed = 0;
    size_t width = 0;
    volatile uint32_t lock = 0;
    if (device_spinlock_lock(&lock, 0) != 0) abort();
    if (build_capdu(&parsed, input, sizeof(input)) != 0 || parsed.lc != 2 ||
        tlv_get_length_safe(data, parsed.lc, &failed, &width) != 1 || failed || width != 1)
        abort();
    device_spinlock_unlock(&lock);
    if (device_atomic_compare_and_swap(&lock, 0, 1) != 0) abort();
    device_spinlock_unlock(&lock);

    uint32_t start = device_get_tick();
    device_delay(1);
    if ((uint32_t)(device_get_tick() - start) < 1) abort();
}
