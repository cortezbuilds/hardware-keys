// SPDX-License-Identifier: MPL-2.0
// Standalone disposable target. The build-only probes never include this file.
#include "platform.h"
#include "worker.h"
#include "usb.h"
#include "presence.h"
#include "volume.h"
#include "driver/gpio.h"
#include "esp_private/usb_phy.h"
#include "driver/uart.h"
#include "hal/uart_ll.h"
#include "soc/uart_pins.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/memory_buffer_alloc.h"
#include "psa/crypto.h"
#include "device.h"
#include "apdu.h"
#include <stdlib.h>

#if !defined(CONFIG_IDF_TARGET_ESP32S3) || !defined(CONFIG_EFUSE_VIRTUAL) || \
    defined(CONFIG_EFUSE_VIRTUAL_KEEP_IN_FLASH) || defined(CONFIG_SECURE_BOOT) || \
    defined(CONFIG_SECURE_FLASH_ENC_ENABLED) || !defined(CONFIG_ESP_CONSOLE_NONE) || \
    defined(BYPASS_USER_PRESENCE) || defined(DEBUG_OUTPUT) || defined(TEST)
#error "Unexpected combined lab configuration"
#endif

static _Alignas(16) unsigned char arena[32768];
static usb_phy_handle_t phy;

// No external wiring or assumed RGB pin. Use the private host guide for BOOT.
void led_on(void) {}
void led_off(void) {}
uint8_t device_usb_ready(void) { return composite_online(); }
bool link_pressed(void) { return gpio_get_level(GPIO_NUM_0) == 0; }

static bool execute(uint32_t token, const uint8_t *input, size_t n, uint8_t *output, size_t *written) {
    if (!platform_ready() || !volume_begin()) return false;
    bool ok = presence_dispatch(token, input, n, output, written);
    if (!ok || worker_cancelled(token) || !platform_ready()) {
        volume_cancel();
        *written = 0;
        return false;
    }
    // Never return a result before the store has committed. An uncertain
    // completion (including disconnect after this check) is not replayable.
    if (!volume_finish() || worker_cancelled(token)) {
        *written = 0;
        return false;
    }
    return true;
}

// UART0 output only. No command handler, per-operation traces or identifiers.
// Once every five seconds emit historical minima in bytes as three hex words.
static __attribute__((noinline)) bool diagnostics(void) {
    const uart_config_t cfg = {
        .baud_rate = 115200, .data_bits = UART_DATA_8_BITS, .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1, .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_XTAL,
    };
    return uart_param_config(UART_NUM_0, &cfg) == ESP_OK &&
           uart_set_pin(UART_NUM_0, U0TXD_GPIO_NUM, UART_PIN_NO_CHANGE,
                        UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE) == ESP_OK;
}

// One writer. All startup and status lines together fit in one FIFO.
// Never stall the USB loop waiting on a serial client.
static void output(uint8_t c) {
    uart_dev_t *hw = UART_LL_GET_HW(UART_NUM_0);
    if (!uart_ll_get_txfifo_len(hw)) abort();
    uart_ll_write_txfifo(hw, &c, 1);
}

static void emit(const char *s) {
    while (*s) output((uint8_t)*s++);
}

static void field(size_t value) {
    static const char digits[] = "0123456789abcdef";
    output(' ');
    for (int i = 28; i >= 0; i -= 4)
        output(digits[(value >> i) & 15]);
}

void app_main(void) {
    if (!diagnostics()) return;
    emit("HK4 start\r\n");
    if (!platform_init()) { emit("HK4 platform stop\r\n"); return; }
    mbedtls_memory_buffer_alloc_init(arena, sizeof(arena));
    if (psa_crypto_init() != PSA_SUCCESS || !platform_ready()) return;
    device_init();
    init_apdu_buffer();
    if (!volume_boot() || !platform_ready()) { emit("HK4 store stop\r\n"); return; }
    const gpio_config_t boot = {.pin_bit_mask = 1ULL << GPIO_NUM_0, .mode = GPIO_MODE_INPUT,
                                .pull_up_en = GPIO_PULLUP_ENABLE};
    if (gpio_config(&boot) != ESP_OK || link_pressed() || !worker_start(execute)) return;
    vTaskDelay(1);
    const usb_phy_config_t config = {.controller = USB_PHY_CTRL_OTG, .target = USB_PHY_TARGET_INT,
                                     .otg_mode = USB_OTG_MODE_DEVICE};
    if (!worker_budget(NULL) || usb_new_phy(&config, &phy) != ESP_OK || !composite_init()) return;
    emit("HK4 ready\r\n");
    uint64_t last = 0;
    for (;;) {
        composite_poll();
        uint64_t now = platform_now_ms();
        if (now - last >= 5000) {
            struct worker_metrics m;
            size_t stack = uxTaskGetStackHighWaterMark(NULL);
            if (!worker_budget(&m) || stack < WORKER_STACK_FLOOR) abort();
            emit("HK4 min");
            field(m.stack_free_min);
            field(m.heap_free_min);
            field(stack);
            emit("\r\n");
            last = now;
        }
        vTaskDelay(1);
    }
}
