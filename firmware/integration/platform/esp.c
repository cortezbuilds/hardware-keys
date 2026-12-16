// SPDX-License-Identifier: MPL-2.0
#include "backend.h"
#include "bootloader_random.h"
#include "esp_private/periph_ctrl.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/clk_gate_ll.h"
#include "soc/apb_saradc_reg.h"
#include "soc/rtc_cntl_reg.h"
#include "soc/sens_reg.h"
#include "soc/system_reg.h"

#if !defined(CONFIG_IDF_TARGET_ESP32S3) || defined(CONFIG_ESP_WIFI_ENABLED) || \
    defined(CONFIG_BT_ENABLED) || defined(CONFIG_PM_ENABLE) || \
    defined(CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH) || defined(CONFIG_ESP_COREDUMP_ENABLE_TO_UART)
#error "Expected an ESP32-S3 with exclusive SAR use, no RF, power management or dumps"
#endif

_Static_assert(configTICK_RATE_HZ > 0 && configTICK_RATE_HZ <= 1000, "Review task delay budget");

int64_t clock_us(void) { return esp_timer_get_time(); }
void sleep_tick(void) { vTaskDelay(1); }

// ESP-IDF v5.5 bootloader_random_esp32s3.c has no success result. Require
// the clock, power, digital SAR and continuous trigger configuration too.
static bool enabled(void) {
    return periph_ll_periph_enabled(PERIPH_SARADC_MODULE) &&
           REG_GET_BIT(SYSTEM_WIFI_CLK_EN_REG, SYSTEM_WIFI_CLK_RNG_EN) &&
           REG_GET_BIT(RTC_CNTL_CLK_CONF_REG, RTC_CNTL_DIG_CLK8M_EN) &&
           REG_GET_BIT(APB_SARADC_APB_ADC_CLKM_CONF_REG, APB_SARADC_CLK_EN) &&
           REG_GET_BIT(APB_SARADC_CTRL_REG, APB_SARADC_SAR_CLK_GATED) &&
           REG_GET_FIELD(SENS_SAR_POWER_XPD_SAR_REG, SENS_FORCE_XPD_SAR) == 3 &&
           REG_GET_BIT(SENS_SAR_MEAS1_MUX_REG, SENS_SAR1_DIG_FORCE) &&
           REG_GET_BIT(APB_SARADC_CTRL2_REG, APB_SARADC_TIMER_SEL) &&
           REG_GET_BIT(APB_SARADC_CTRL2_REG, APB_SARADC_TIMER_EN);
}

bool source_start(void) {
    // The S3 bootloader holds SAR in reset on handoff. Claim it until
    // restart. No other ADC/RF users are allowed in this build.
    bool claimed = false;
    PERIPH_RCC_ACQUIRE_ATOMIC(PERIPH_SARADC_MODULE, refs) {
        (void)__DECLARE_RCC_RC_ATOMIC_ENV;
        if (refs == 0) {
            periph_ll_enable_clk_clear_rst(PERIPH_SARADC_MODULE);
            claimed = true;
        }
    }
    if (!claimed) {
        periph_module_disable(PERIPH_SARADC_MODULE); // Drop only our reference.
        return false;
    }
    bootloader_random_enable();
    // IDF pulses the bus clock during setup. Keep it enabled for readback.
    PERIPH_RCC_ATOMIC() {
        (void)__DECLARE_RCC_ATOMIC_ENV;
        periph_ll_enable_clk_clear_rst(PERIPH_SARADC_MODULE);
    }
    sleep_tick();
    return enabled();
}

bool source_read(uint8_t *block, size_t size) {
    if (!enabled()) return false;
    esp_fill_random(block, size);
    return enabled();
}
