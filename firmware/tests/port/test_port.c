// SPDX-License-Identifier: MPL-2.0
// Host simulation of the scheduler and microsecond timer. Use the real Core ABI.
#include <assert.h>
#include <limits.h>

#include "esp_timer.h"
#include "freertos/task.h"
#include "device.h"

enum { TICK_US = 1000000 / configTICK_RATE_HZ };
static int64_t now_us;
static unsigned sleeps;
static volatile uint32_t *held_lock;

int64_t esp_timer_get_time(void) { return now_us; }

void vTaskDelay(TickType_t ticks) {
    assert(ticks > 0 && ++sleeps <= 3);
    // The first tick ends at the next scheduler boundary.
    now_us -= now_us % TICK_US;
    now_us += (int64_t)ticks * TICK_US;
    if (held_lock) {
        assert(*held_lock == 1);
        device_spinlock_unlock(held_lock);
        held_lock = NULL;
    }
}

static void check_delay(int ms) {
    sleeps = 0;
    now_us = TICK_US - 1; // Only one microsecond left in the current tick.
    const int64_t start = now_us;
    device_delay(ms);
    const int64_t elapsed = now_us - start;
    const int64_t requested = (int64_t)ms * 1000;
    assert(elapsed >= requested && elapsed < requested + TICK_US);
}

int main(void) {
    now_us = 999;
    assert(device_get_tick() == 0);
    now_us = 1000;
    assert(device_get_tick() == 1);
    now_us = (int64_t)UINT32_MAX * 1000 + 999;
    assert(device_get_tick() == UINT32_MAX);
    ++now_us;
    assert(device_get_tick() == 0);

    device_delay(0);
    device_delay(-1);
    assert(sleeps == 0);
    check_delay(1);
    check_delay(10);
    check_delay(23);
    check_delay(INT_MAX);

    volatile uint32_t owner = UINT32_MAX;
    assert(device_atomic_compare_and_swap(&owner, 0, 7) == -1);
    assert(owner == UINT32_MAX);
    assert(device_atomic_compare_and_swap(&owner, UINT32_MAX, 7) == 0);
    assert(owner == 7);

    sleeps = 0;
    volatile uint32_t lock = 0;
    assert(device_spinlock_lock(&lock, false) == 0);
    assert(device_spinlock_lock(&lock, false) == -1);
    assert(lock == 1 && sleeps == 0);
    held_lock = &lock; // The owner will release when the waiter yields.
    assert(device_spinlock_lock(&lock, true) == 0);
    assert(lock == 1 && !held_lock && sleeps == 1);
    device_spinlock_unlock(&lock);
    assert(lock == 0);
    return 0;
}
