// SPDX-License-Identifier: MPL-2.0
// Native full-speed simulation. TinyUSB owns dispatch and both transfer paths.
// The controller, IDF, APDU handler and single-frame CTAPHID_PING echo are
// fixtures. No board, applet, channel allocation or credential is exercised.
#include <assert.h>
#include <string.h>

#include "ccid.h"
#include "lab.h"
#include "tinyusb.h"
#include "device/dcd.h"
#include "device/usbd_pvt.h"

enum {
    CARD_OUT = 1, CARD_IN = 0x81, HID_OUT = 2, HID_IN = 0x82,
    CARD_LEN = 77, LAB_LEN = TUD_CONFIG_DESC_LEN + CARD_LEN,
};
static const uint8_t report[] = {TUD_HID_REPORT_DESC_FIDO_U2F(64)};
static const uint8_t hid[] = {
    TUD_HID_INOUT_DESCRIPTOR(1, 0, HID_ITF_PROTOCOL_NONE, sizeof(report), HID_OUT, HID_IN, 64, 5)
};
static uint8_t config[LAB_LEN + sizeof(hid)];
static const tusb_desc_device_t *device;
static const usbd_class_driver_t *card;
static unsigned apdus, busy, echoes, poweroffs;

int esp_efuse_mac_get_default(uint8_t *mac) {
    mac[0] = 2;
    return ESP_OK;
}

esp_err_t tinyusb_driver_install(const tinyusb_config_t *lab) {
    device = lab->device_descriptor;
    const uint8_t *cfg = lab->configuration_descriptor;
    assert(cfg[2] == LAB_LEN && cfg[3] == 0 && cfg[4] == 1);
    memcpy(config, cfg, LAB_LEN);
    config[2] = sizeof(config);
    config[4] = 2;
    memcpy(config + LAB_LEN, hid, sizeof(hid));
    return ESP_OK;
}

// TinyUSB passes the whole remaining configuration to open(). The original
// driver requires exactly one interface. Only narrow this fixture's known pair.
static uint16_t open_card(uint8_t port, const tusb_desc_interface_t *desc, uint16_t len) {
    if (len != CARD_LEN + sizeof(hid) || memcmp((const uint8_t *)desc + CARD_LEN, hid, sizeof(hid)))
        return 0;
    return card->open(port, desc, CARD_LEN);
}

const usbd_class_driver_t *ccid_driver_cb(uint8_t *count);
const usbd_class_driver_t *usbd_app_driver_get_cb(uint8_t *count) {
    static usbd_class_driver_t adapter;
    card = ccid_driver_cb(count);
    assert(*count == 1);
    adapter = *card;
    adapter.open = open_card;
    return &adapter;
}

const uint8_t *tud_descriptor_configuration_cb(uint8_t index) {
    assert(!index);
    return config;
}
const uint8_t *tud_descriptor_device_cb(void) { return (const uint8_t *)device; }
const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t lang) {
    (void)index;
    (void)lang;
    return NULL;
}
const uint8_t *tud_hid_descriptor_report_cb(uint8_t instance) {
    assert(!instance);
    return report;
}
uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t id, hid_report_type_t type,
                               uint8_t *buf, uint16_t len) {
    (void)instance;
    (void)id;
    (void)type;
    (void)buf;
    (void)len;
    return 0;
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t id, hid_report_type_t type,
                           const uint8_t *buf, uint16_t len) {
    assert(!instance && !id && type == HID_REPORT_TYPE_OUTPUT);
    assert(len == 64 && buf[4] == 0x81 && !buf[5] && buf[6] == 1);
    // Deliberately no queue or retry in this transport fixture.
    if (!tud_hid_ready()) {
        ++busy;
        return;
    }
    assert(tud_hid_report(0, buf, len));
    ++echoes;
}

void lab_poweroff(void) { ++poweroffs; }
size_t lab_apdu(const uint8_t *data, size_t length, uint8_t *out, size_t capacity) {
    assert(length == 5 && !data[4] && capacity >= 2);
    ++apdus;
    out[0] = 0x90;
    out[1] = 0;
    return 2;
}

// One active transfer per endpoint address, including direction and EP0 status.
static struct {
    bool open, pending;
    uint8_t *buf;
    uint16_t len;
} ep[256];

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
void dcd_edpt_stall(uint8_t port, uint8_t addr) { (void)port; (void)addr; assert(false); }
void dcd_edpt_clear_stall(uint8_t port, uint8_t addr) { (void)port; (void)addr; assert(false); }

bool dcd_edpt_open(uint8_t port, const tusb_desc_endpoint_t *desc) {
    uint8_t addr = desc->bEndpointAddress;
    assert(!port && !ep[addr].open && desc->wMaxPacketSize == 64);
    assert(((addr & 0x7f) == 1 && desc->bmAttributes.xfer == TUSB_XFER_BULK) ||
           ((addr & 0x7f) == 2 && desc->bmAttributes.xfer == TUSB_XFER_INTERRUPT));
    ep[addr].open = true;
    return true;
}

bool dcd_edpt_xfer(uint8_t port, uint8_t addr, uint8_t *buf, uint16_t len, bool is_isr) {
    assert(!port && !is_isr && !ep[addr].pending);
    assert(!(addr & 0x7f) || ep[addr].open);
    ep[addr].pending = true;
    ep[addr].buf = buf;
    ep[addr].len = len;
    return true;
}

static void done(uint8_t addr, uint16_t len) {
    assert(ep[addr].pending && len <= ep[addr].len);
    ep[addr].pending = false;
    dcd_event_xfer_complete(0, addr, len, XFER_RESULT_SUCCESS, false);
    tud_task_ext(0, false);
}

static void send_out(uint8_t addr, const uint8_t *buf, uint16_t len) {
    assert(ep[addr].pending && ep[addr].len == 64 && len <= 64);
    memcpy(ep[addr].buf, buf, len);
    done(addr, len);
}

static void expect_in(uint8_t addr, const uint8_t *buf, uint16_t len) {
    assert(ep[addr].pending && ep[addr].len == len && !memcmp(ep[addr].buf, buf, len));
    done(addr, len);
}

static void bus_reset(void) {
    // The simulated controller discards outstanding transfers on reset.
    memset(ep, 0, sizeof(ep));
    dcd_event_bus_reset(0, TUSB_SPEED_FULL, false);
    tud_task_ext(0, false);
    assert(!tud_mounted() && !tud_hid_ready());
    const uint8_t setup[] = {0, TUSB_REQ_SET_CONFIGURATION, 1, 0, 0, 0, 0, 0};
    dcd_event_setup_received(0, setup, false);
    tud_task_ext(0, false);
    done(0x80, 0);
    assert(tud_mounted() && tud_hid_ready());
    assert(ep[CARD_OUT].pending && ep[HID_OUT].pending);
    assert(!ep[CARD_IN].pending && !ep[HID_IN].pending);
}

static void control_read(const uint8_t setup[8], const uint8_t *expected) {
    dcd_event_setup_received(0, setup, false);
    tud_task_ext(0, false);
    expect_in(0x80, expected, setup[6]);
    done(0, 0);
}

int main(void) {
    assert(lab_usb_start());
    tusb_rhport_init_t init = {.role = TUSB_ROLE_DEVICE, .speed = TUSB_SPEED_FULL};
    assert(tud_rhport_init(0, &init));
    bus_reset();
    control_read((uint8_t[]){0x81, TUSB_REQ_GET_DESCRIPTOR, 0, HID_DESC_TYPE_REPORT,
                             1, 0, sizeof(report), 0}, report);
    control_read((uint8_t[]){0xa1, 2, 0, 0, 0, 0, 4, 0}, (uint8_t[]){0xa0, 0x0f, 0, 0});

    const uint8_t power[10] = {0x62}, xfr[15] = {0x6f, 5};
    const uint8_t atr[14] = {0x80, 4, [10] = 0x3b, 0x80, 1, 0x81};
    const uint8_t inactive[10] = {0x80, [7] = 0x41, 0xfe};
    const uint8_t ping[64] = {0, 0, 0, 1, 0x81, 0, 1, 42};
    const uint8_t other[64] = {0, 0, 0, 2, 0x81, 0, 1, 43};

    // Keep both IN transfers outstanding. The second ping cannot overwrite
    // the first. CCID still processes an APDU before HID IN completes.
    send_out(CARD_OUT, power, sizeof(power));
    send_out(HID_OUT, ping, sizeof(ping));
    assert(!ep[CARD_OUT].pending && !tud_hid_ready());
    send_out(HID_OUT, other, sizeof(other));
    assert(busy == 1 && echoes == 1);
    expect_in(CARD_IN, atr, sizeof(atr));
    send_out(CARD_OUT, xfr, sizeof(xfr));
    expect_in(HID_IN, ping, sizeof(ping));
    assert(tud_hid_ready() && !ep[HID_IN].pending && apdus == 1);
    expect_in(CARD_IN, (uint8_t[12]){0x80, 2, [10] = 0x90}, 12);

    // Remove with both replies pending. Observe driver reset before the
    // controller is reinitialized. TinyUSB clears HID interface state on
    // reset. The test checks for stale transfers. HID data may remain in RAM.
    send_out(HID_OUT, other, sizeof(other));
    send_out(CARD_OUT, xfr, sizeof(xfr));
    assert(ep[HID_IN].pending && ep[CARD_IN].pending && ep[CARD_IN].buf[10] == 0x90);
    unsigned before = poweroffs;
    dcd_event_bus_signal(0, DCD_EVENT_UNPLUGGED, false);
    tud_task_ext(0, false);
    assert(!tud_mounted() && !tud_hid_ready());
    assert(poweroffs == before + 1 && !ep[CARD_IN].buf[10]);
    bus_reset();
    send_out(CARD_OUT, xfr, sizeof(xfr));
    expect_in(CARD_IN, inactive, sizeof(inactive));

    // Reset without unplug while a CCID frame is incomplete and HID is busy.
    send_out(CARD_OUT, power, sizeof(power));
    expect_in(CARD_IN, atr, sizeof(atr));
    send_out(CARD_OUT, (uint8_t[64]){0x6f, 60, [14] = 55}, 64);
    assert(ep[CARD_OUT].pending && !ep[CARD_IN].pending);
    send_out(HID_OUT, other, sizeof(other));
    assert(!tud_hid_ready());
    bus_reset();
    send_out(HID_OUT, ping, sizeof(ping));
    send_out(CARD_OUT, xfr, sizeof(xfr));
    expect_in(CARD_IN, inactive, sizeof(inactive));
    expect_in(HID_IN, ping, sizeof(ping));
    assert(apdus == 2 && echoes == 4 && busy == 1);
}
