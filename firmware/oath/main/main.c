// SPDX-License-Identifier: MPL-2.0
#include "sdkconfig.h"
#include "ccid.h"
#include "lab.h"
#include <stdio.h>

#if !defined(CONFIG_IDF_TARGET_ESP32S3) || !defined(CONFIG_EFUSE_VIRTUAL) || \
    defined(CONFIG_EFUSE_VIRTUAL_KEEP_IN_FLASH) || defined(CONFIG_SECURE_BOOT) || \
    defined(CONFIG_SECURE_FLASH_ENC_ENABLED) || defined(DEBUG_OUTPUT) || \
    defined(BYPASS_USER_PRESENCE) || defined(TEST)
#error "Unexpected OATH lab configuration"
#endif

void app_main(void) {
    if (!lab_init()) {
        puts("OATH lab: storage unavailable");
        return;
    }
    if (!lab_usb_start()) {
        puts("OATH lab: USB unavailable");
        return;
    }
    puts("OATH lab: ready");
}
