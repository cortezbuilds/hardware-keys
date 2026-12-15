/* N04. Volatile ESP32-S3 wiring diagnostic only. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "sdkconfig.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_private/periph_ctrl.h"
#include "esp_rom_gpio.h"
#include "hal/rmt_hal.h"
#include "hal/rmt_ll.h"
#include "soc/gpio_sig_map.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "button.h"
#include "pixel.h"

#if !CONFIG_IDF_TARGET_ESP32S3 || !CONFIG_APP_BUILD_TYPE_RAM || !CONFIG_APP_BUILD_TYPE_PURE_RAM_APP
#error "Only the ESP32-S3 pure RAM build is supported"
#endif
#if CONFIG_XTAL_FREQ != 40
#error "The RMT pixel clock requires a 40 MHz crystal"
#endif
#if CONFIG_APP_BUILD_BOOTLOADER || CONFIG_APP_BUILD_USE_FLASH_SECTIONS || CONFIG_SECURE_BOOT || CONFIG_SECURE_FLASH_ENC_ENABLED
#error "Unexpected build configuration"
#endif

// ESP-IDF provides RMTMEM in the ESP32-S3 peripheral linker script.
// Only TX channel 0 is used. One complete frame fits in its first block.
extern volatile uint32_t RMTMEM[];
_Static_assert(SOC_RMT_MEM_WORDS_PER_CHANNEL >= 25, "short RMT block");

static void event(const char *message) {
    puts(message);
    fflush(stdout);
}

static void pixel(uint8_t red, uint8_t green, uint8_t blue) {
    rmt_ll_tx_reset_pointer(&RMT, 0);
    rmt_ll_clear_interrupt_status(&RMT, RMT_LL_EVENT_TX_DONE(0) | RMT_LL_EVENT_TX_ERROR(0));
    encode_pixel(RMTMEM, red, green, blue);
    rmt_ll_tx_start(&RMT, 0);
    const int64_t deadline = esp_timer_get_time() + 10000;
    for (;;) {
        uint32_t status = rmt_ll_tx_get_interrupt_status_raw(&RMT, 0);
        if ((status & RMT_LL_EVENT_TX_ERROR(0)) || esp_timer_get_time() >= deadline) {
            rmt_ll_tx_stop(&RMT, 0);
            ESP_ERROR_CHECK(ESP_FAIL);
        }
        if (status & RMT_LL_EVENT_TX_DONE(0)) {
            break;
        }
    }
    // Keep the output low for the WS2812 latch interval.
    vTaskDelay(pdMS_TO_TICKS(20));
}

static void init(void) {
    const gpio_config_t input = {
        .pin_bit_mask = 1ULL << GPIO_NUM_0,
        .mode = GPIO_MODE_INPUT, .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&input));
    // The full IDF RMT driver links cache/DMA services excluded by pure RAM.
    PERIPH_RCC_ATOMIC() {
        rmt_ll_enable_bus_clock(0, true);
        rmt_ll_reset_register(0);
    }
    rmt_hal_context_t hal = {0};
    rmt_hal_init(&hal);
    rmt_ll_set_group_clock_src(&RMT, 0, RMT_CLK_SRC_XTAL, 1, 1, 0);
    rmt_ll_enable_group_clock(&RMT, true);
    rmt_ll_tx_set_channel_clock_div(&RMT, 0, 4); // 40 MHz crystal / 4
    rmt_hal_tx_channel_reset(&hal, 0);
    rmt_ll_tx_set_mem_blocks(&RMT, 0, 1);
    rmt_ll_tx_enable_carrier_modulation(&RMT, 0, false);
    rmt_ll_tx_fix_idle_level(&RMT, 0, 0, true);
    const gpio_config_t led = {.pin_bit_mask = 1ULL << GPIO_NUM_48, .mode = GPIO_MODE_OUTPUT};
    ESP_ERROR_CHECK(gpio_config(&led));
    esp_rom_gpio_connect_out_signal(GPIO_NUM_48, RMT_SIG_OUT0_IDX, false, false);
    pixel(0, 0, 0);
}

static bool wait_go(void) {
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_0, 256, 0, 0, NULL, 0));
    event("N04 READY");
    const int64_t end = esp_timer_get_time() + 300000000;
    const char command[] = "GO\n";
    unsigned index = 0;
    while (esp_timer_get_time() < end) {
        uint8_t ch;
        if (uart_read_bytes(UART_NUM_0, &ch, 1, pdMS_TO_TICKS(100)) != 1) {
            continue;
        }
        if (ch != command[index++]) {
            return false;
        }
        if (!command[index]) {
            return true;
        }
    }
    return false;
}

static bool pressed(void) {
    return gpio_get_level(GPIO_NUM_0) == 0;
}

static bool trial(void) {
    pixel(30, 12, 0);
    event("N04 QUIET");
    int64_t start = esp_timer_get_time();
    while (esp_timer_get_time() - start < 5000000) {
        if (pressed()) {
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    event("N04 TIMEOUT");
    for (int i = 0; i < 3; i++) {
        pixel(0, 0, 30);
        vTaskDelay(pdMS_TO_TICKS(300));
        pixel(0, 0, 0);
        vTaskDelay(pdMS_TO_TICKS(300));
    }
    if (pressed()) {
        return false;
    }
    pixel(22, 22, 22);
    event("N04 WHITE");
    start = esp_timer_get_time();
    button_t state = {0};
    for (;;) {
        int64_t elapsed = (esp_timer_get_time() - start) / 1000;
        switch (sample_button(&state, pressed(), elapsed)) {
            case EXPIRED: return false;
            case DOWN: event("N04 DOWN"); break;
            case UP: event("N04 UP"); return true;
            case WAITING: break;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}

void app_main(void) {
    if (!wait_go()) {
        event("N04 STOP");
        return;
    }
    init();
    bool ok = trial();
    pixel(ok ? 0 : 30, ok ? 30 : 0, 0);
    vTaskDelay(pdMS_TO_TICKS(2000));
    pixel(0, 0, 0);
    event(ok ? "N04 DONE" : "N04 FAIL");
}
