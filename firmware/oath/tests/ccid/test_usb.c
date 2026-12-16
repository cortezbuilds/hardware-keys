// SPDX-License-Identifier: MPL-2.0
#include <assert.h>
#include <string.h>

#include "ccid.h"
#include "lab.h"
#include "tinyusb.h"
#include "device/dcd.h"

static const uint8_t *configuration;
static const tusb_desc_device_t *device;
static uint8_t *control;
static uint16_t control_size;
static int opened;
static uint8_t address, *buffer;
static uint16_t size;
static int poweroffs, apdus;
static bool valid_mac, fail_submission;

int esp_efuse_mac_get_default(uint8_t *mac) {
    // Synthetic locally administered address, including leading and interior zeroes.
    if (valid_mac) memcpy(mac, (uint8_t[]){2, 0x0b, 0xcd, 0, 0xe9, 0xfa}, 6);
    return ESP_OK;
}

void lab_poweroff(void) {
    ++poweroffs;
}

size_t lab_apdu(const uint8_t *data, size_t length, uint8_t *out, size_t capacity) {
    assert(length == 5 && data[4] == 0 && capacity >= 54);
    ++apdus;
    memset(out, 0x55, 54);
    return 54; // Exactly one USB packet including CCID header.
}

esp_err_t tinyusb_driver_install(const tinyusb_config_t *config) {
    const tusb_desc_device_t *dev = config->device_descriptor;
    assert(dev->idVendor == 0xcafe && dev->idProduct == 0x4031 && dev->bcdDevice == 0x0100);
    assert(!dev->bDeviceClass && dev->bNumConfigurations == 1 && dev->bMaxPacketSize0 == 64);
    assert(config->string_descriptor_count == 4);
    assert(!strcmp(config->string_descriptor[dev->iManufacturer], "Cortez Builds"));
    assert(!strcmp(config->string_descriptor[dev->iProduct], "OATH Lab"));
    assert(!strcmp(config->string_descriptor[dev->iSerialNumber], "020BCD00E9FA"));
    const uint8_t *cfg = config->configuration_descriptor;
    assert(!memcmp(cfg, (uint8_t[]){9, 2, 86, 0, 1, 1, 0, 0x80, 50}, 9));
    assert(!memcmp(cfg + 9, (uint8_t[]){9, 4, 0, 0, 2, 11, 0, 0, 0}, 9));
    assert(!memcmp(cfg + 18, (uint8_t[]){54, 0x21, 0x10, 1, 0, 7, 2, 0, 0, 0}, 10));
    assert(!memcmp(cfg + 58, (uint8_t[]){0x7a, 4, 2, 0, 15, 1, 0, 0}, 8));
    assert(cfg[71] == 1);
    assert(!memcmp(cfg + 72, (uint8_t[]){7, 5, 1, 2, 64, 0, 0, 7, 5, 0x81, 2, 64, 0, 0}, 14));
    configuration = cfg;
    device = dev;
    return ESP_OK;
}

// Run the actual TinyUSB device stack with a synthetic controller and IDF callbacks.
const uint8_t *tud_descriptor_configuration_cb(uint8_t index) {
    assert(!index);
    return configuration;
}
const uint8_t *tud_descriptor_device_cb(void) { return (const uint8_t *)device; }
const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t lang) {
    (void)index;
    (void)lang;
    return NULL;
}
uint32_t tusb_time_millis_api(void) { return 0; }
bool dcd_init(uint8_t port, const tusb_rhport_init_t *init) {
    return !port && init->role == TUSB_ROLE_DEVICE;
}
void dcd_int_enable(uint8_t port) { assert(!port); }
void dcd_int_disable(uint8_t port) { assert(!port); }
void dcd_set_address(uint8_t port, uint8_t addr) { assert(!port && addr); }
void dcd_remote_wakeup(uint8_t port) { assert(!port); }
void dcd_sof_enable(uint8_t port, bool on) { assert(!port && !on); }
void dcd_edpt_close_all(uint8_t port) { assert(!port); }
void dcd_edpt_stall(uint8_t port, uint8_t ep) { assert(!port && !(ep & 0x7f)); }
void dcd_edpt_clear_stall(uint8_t port, uint8_t ep) { assert(!port && (ep & 0x7f)); }
bool dcd_edpt_open(uint8_t port, const tusb_desc_endpoint_t *ep) {
    assert(!port && (ep->bEndpointAddress == 1 || ep->bEndpointAddress == 0x81));
    ++opened;
    return true;
}

bool dcd_edpt_xfer(uint8_t port, uint8_t ep, uint8_t *buf, uint16_t len, bool is_isr) {
    assert(!port && !is_isr);
    if (!(ep & 0x7f)) {
        control = buf;
        control_size = len;
        return true;
    }
    assert(!address);
    if (fail_submission) return false;
    address = ep;
    size = len;
    buffer = buf;
    return true;
}

static void done(uint8_t ep, uint16_t count, xfer_result_t result) {
    dcd_event_xfer_complete(0, ep, count, result, false);
    tud_task_ext(0, false);
}

static void setup(uint8_t type, uint8_t code, uint8_t value, uint8_t len) {
    const uint8_t req[] = {type, code, value, 0, 0, 0, len, 0};
    dcd_event_setup_received(0, req, false);
    tud_task_ext(0, false);
    assert(control_size == len);
}

static void configure(void) {
    address = 0;
    opened = 0;
    dcd_event_bus_reset(0, TUSB_SPEED_FULL, false);
    tud_task_ext(0, false);
    assert(!tud_mounted());
    setup(0, TUSB_REQ_SET_CONFIGURATION, 1, 0);
    done(0x80, 0, XFER_RESULT_SUCCESS);
    assert(tud_mounted() && opened == 2 && address == 1 && size == 64);
}

static void complete(xfer_result_t result, uint16_t count) {
    uint8_t ep = address;
    address = 0;
    done(ep, count, result);
}

static void request(uint8_t op, uint8_t len) {
    assert(address == 1 && size == 64);
    memset(buffer, 0, size);
    buffer[0] = op;
    buffer[1] = len;
    complete(XFER_RESULT_SUCCESS, 10 + len);
}

int main(void) {
    assert(!lab_usb_start());
    valid_mac = true;
    assert(lab_usb_start());
    tusb_rhport_init_t init = {.role = TUSB_ROLE_DEVICE, .speed = TUSB_SPEED_FULL};
    assert(tud_rhport_init(0, &init));
    configure();
    for (uint8_t code = 2; code <= 3; ++code) {
        setup(0xa1, code, 0, 4);
        assert(!control[2] && !control[3]);
        assert(control[0] + control[1] * 256 == (code == 2 ? 4000 : 10752));
        done(0x80, 4, XFER_RESULT_SUCCESS);
        done(0, 0, XFER_RESULT_SUCCESS);
    }

    request(0x62, 0);
    assert(address == 0x81 && size == 14 && buffer[10] == 0x3b);
    complete(XFER_RESULT_SUCCESS, size);
    request(0x6f, 5);
    assert(address == 0x81 && size == 64 && apdus == 1);
    complete(XFER_RESULT_SUCCESS, size);
    assert(address == 0x81 && !size && !buffer);
    complete(XFER_RESULT_SUCCESS, 0);
    int before = poweroffs;
    complete(XFER_RESULT_FAILED, 0);
    assert(poweroffs == before + 1);
    request(0x6f, 5);
    assert(buffer[7] == 0x41 && apdus == 1);
    complete(XFER_RESULT_SUCCESS, size);

    // Control and bulk halves of the CCID Abort handshake.
    setup(0x21, 1, 0, 0);
    done(0x80, 0, XFER_RESULT_SUCCESS);
    request(0x72, 0);
    assert(address == 0x81 && size == 10 && buffer[7] == 1 && !buffer[8]);
    complete(XFER_RESULT_SUCCESS, size);

    request(0x62, 0);
    dcd_event_bus_signal(0, DCD_EVENT_UNPLUGGED, false);
    tud_task_ext(0, false);
    assert(!buffer[10] && !tud_mounted());
    configure();
    request(0x6f, 5);
    assert(buffer[7] == 0x41 && apdus == 1);
    complete(XFER_RESULT_SUCCESS, size);
    fail_submission = true;
    request(0x62, 0);
    assert(!address);
}
