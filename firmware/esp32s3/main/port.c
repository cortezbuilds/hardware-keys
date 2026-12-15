// SPDX-License-Identifier: MPL-2.0
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "device.h"

// Core passes aligned 32-bit words. Keep them in internal RAM on ESP32-S3.
_Static_assert(__atomic_always_lock_free(sizeof(uint32_t), 0), "Native 32-bit CAS required");

uint32_t device_get_tick(void) {
    // Core timeouts use wrapping 32-bit milliseconds, independent of the RTOS tick.
    return (uint32_t)(esp_timer_get_time() / 1000);
}

// Task context only. A single scheduler tick can end almost immediately.
void device_delay(int ms) {
    if (ms <= 0) return;
    const int64_t start = esp_timer_get_time();
    const TickType_t ticks = (TickType_t)((uint64_t)ms * configTICK_RATE_HZ / 1000);
    vTaskDelay(ticks ? ticks : 1);
    while (esp_timer_get_time() - start < (int64_t)ms * 1000) {
        vTaskDelay(1);
    }
}

int device_atomic_compare_and_swap(volatile uint32_t *var, uint32_t expect, uint32_t update) {
    return __atomic_compare_exchange_n(var, &expect, update, false, __ATOMIC_ACQ_REL,
                                       __ATOMIC_ACQUIRE) ? 0 : -1;
}

int device_spinlock_lock(volatile uint32_t *lock, uint32_t blocking) {
    while (device_atomic_compare_and_swap(lock, 0, 1) != 0) {
        if (!blocking) return -1;
        // Only tasks may block. Let a lower-priority owner run before retrying.
        vTaskDelay(1);
    }
    return 0;
}

void device_spinlock_unlock(volatile uint32_t *lock) {
    __atomic_store_n(lock, 0, __ATOMIC_RELEASE);
}
