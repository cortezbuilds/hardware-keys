// SPDX-License-Identifier: MPL-2.0
// Reuse the pinned simulated controller. No USB device is opened.
#include "test_transport.c"

void cycle_usb(void) {
    unplug();
    bus_reset();
    channels();
}

void led_on(void) {}
void led_off(void) {}

void check_cancelled_selection(void) {
    uint8_t out[2048];
    pause_selection();
    hid_send(0x91, NULL, 0);
    assert(hid_read(0x90, out) == 1 && out[0] == 0x2d);
    run_job(NORMAL);
    drain_jobs();
    assert(!ep[HID_IN].pending);
}
