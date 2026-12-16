// SPDX-License-Identifier: MPL-2.0
// QEMU only. No standalone build target or physical board support.
#ifndef HK36_QEMU
#error This fixture requires the disposable emulator.
#endif

#include <stdio.h>
#include <string.h>
#include "esp_ota_ops.h"
#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_secure_boot.h"
#include "esp_flash_encrypt.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static void report(const char *state) {
    printf("PROBE %s floor=%u\n", state, (unsigned)esp_efuse_read_secure_version());
    fflush(stdout);
}

static bool storage(void) {
    const esp_partition_t *dummy = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x41, "dummy");
    if (!dummy || dummy->address != 0x300000 || dummy->size != 0x100000 ||
        dummy->encrypted != esp_flash_encryption_enabled()) {
        return false;
    }
    uint8_t input[32], output[32];
    memset(input, 0x55, sizeof(input));
    ESP_ERROR_CHECK(esp_partition_erase_range(dummy, 0, 4096));
    ESP_ERROR_CHECK(esp_partition_read(dummy, 0, output, sizeof(output)));
    bool blank = true;
    for (size_t i = 0; i < sizeof(output); i++) {
        blank = blank && output[i] == 0xff;
    }
    report(blank ? "erased-ff" : "erased-other");
    ESP_ERROR_CHECK(esp_partition_write(dummy, 0, input, sizeof(input)));
    ESP_ERROR_CHECK(esp_partition_read(dummy, 0, output, sizeof(output)));
    return memcmp(input, output, sizeof(input)) == 0;
}

void app_main(void) {
    if (esp_secure_boot_enabled() != HK36_SIGNED ||
        esp_flash_encryption_enabled() != HK36_ENCRYPTED ||
        !esp_efuse_read_field_bit(ESP_EFUSE_DIS_PAD_JTAG) ||
        !esp_efuse_read_field_bit(ESP_EFUSE_DIS_USB_JTAG) ||
        !esp_efuse_read_field_bit(ESP_EFUSE_ENABLE_SECURITY_DOWNLOAD)) {
        report("protection-mismatch");
        return;
    }
    if (!HK36_SIGNED) {
        report(storage() ? "storage" : "failed");
        return;
    }
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *other = esp_ota_get_next_update_partition(NULL);
    esp_ota_img_states_t state;
    if (!running || !other || running->size != 0xf0000 || other->size != 0xf0000) {
        report("missing");
        return;
    }
    if (running->address == 0x20000 && other->address == 0x110000) {
        if (esp_ota_get_state_partition(other, &state) == ESP_OK && state == ESP_OTA_IMG_ABORTED) {
            report("rollback");
        } else {
            esp_err_t err = esp_ota_set_boot_partition(other);
            report(err == ESP_OK ? "staged" :
                   err == ESP_ERR_OTA_VALIDATE_FAILED ? "refused" : "unexpected");
        }
        return;
    }
    if (running->address != 0x110000 || other->address != 0x20000 ||
        esp_ota_get_state_partition(running, &state) != ESP_OK) {
        report("invalid");
        return;
    }
    if (state == ESP_OTA_IMG_PENDING_VERIFY) {
        report("trial");
        vTaskDelay(pdMS_TO_TICKS(1600));  // Host can terminate this branch before confirmation.
        ESP_ERROR_CHECK(esp_ota_mark_app_valid_cancel_rollback());
        report("accepted");
    } else if (state == ESP_OTA_IMG_VALID && storage()) {
        report("confirmed");
        // Disposable copy only. IDF can erase the older slot when rejecting it.
        esp_err_t err = esp_ota_set_boot_partition(other);
        report(err == ESP_ERR_OTA_SMALL_SEC_VER ? "downgrade" : "unexpected");
    } else {
        report("unconfirmed");
    }
}
