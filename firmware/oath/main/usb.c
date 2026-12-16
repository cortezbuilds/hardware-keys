// SPDX-License-Identifier: MPL-2.0
#include <string.h>

#include "esp_attr.h"
#include "esp_mac.h"
#include "tinyusb.h"
#include "device/usbd_pvt.h"

#include "ccid.h"

#if CFG_TUSB_DEBUG || TUD_OPT_HIGH_SPEED || CONFIG_TINYUSB_NO_DEFAULT_TASK || \
    CFG_TUD_CDC || CFG_TUD_MSC || CFG_TUD_HID || CFG_TUD_MIDI || CFG_TUD_VENDOR || \
    CFG_TUD_ECM_RNDIS || CFG_TUD_NCM || CFG_TUD_DFU || CFG_TUD_DFU_RUNTIME || CFG_TUD_BTH
#error "Expected only the lab CCID driver, full speed, default task and no USB tracing"
#endif

enum {
    EP_OUT = 0x01, EP_IN = 0x81,
    CLOCK_KHZ = 4000, DATA_RATE = 10752,
    FUNCTIONAL_LEN = 54,
    INTERFACE_LEN = 9 + FUNCTIONAL_LEN + 2 * 7,
    CONFIG_LEN = TUD_CONFIG_DESC_LEN + INTERFACE_LEN,
};

static const tusb_desc_device_t device = {
    .bLength = sizeof(tusb_desc_device_t), .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = 0x0200, .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor = 0xcafe, .idProduct = 0x4031, .bcdDevice = 0x0100,
    .iManufacturer = 1, .iProduct = 2, .iSerialNumber = 3, .bNumConfigurations = 1,
};

static const uint8_t configuration[] = {
    TUD_CONFIG_DESCRIPTOR(1, 1, 0, CONFIG_LEN, 0, 100),
    9, TUSB_DESC_INTERFACE, 0, 0, 2, TUSB_CLASS_SMART_CARD, 0, 0, 0,

    // CCID 1.10 section 5. One integrated slot with fixed T=1 parameters.
    FUNCTIONAL_LEN, 0x21, U16_TO_U8S_LE(0x0110), 0, 7,
    U32_TO_U8S_LE(2),
    U32_TO_U8S_LE(CLOCK_KHZ), U32_TO_U8S_LE(CLOCK_KHZ), 1,
    U32_TO_U8S_LE(DATA_RATE), U32_TO_U8S_LE(DATA_RATE), 1,
    U32_TO_U8S_LE(254), U32_TO_U8S_LE(0), U32_TO_U8S_LE(0), // IFSD, sync, mechanical
    U32_TO_U8S_LE(0x0002047a), // short APDU, automatic parameters and IFSD
    U32_TO_U8S_LE(CCID_MAX_MESSAGE),
    0, 0, 0, 0, 0, 1, // no LCD or PIN pad, one busy slot

    7, TUSB_DESC_ENDPOINT, EP_OUT, TUSB_XFER_BULK, U16_TO_U8S_LE(CCID_PACKET), 0,
    7, TUSB_DESC_ENDPOINT, EP_IN, TUSB_XFER_BULK, U16_TO_U8S_LE(CCID_PACKET), 0,
};
_Static_assert(sizeof(configuration) == CONFIG_LEN, "Invalid CCID descriptor length");

CFG_TUD_MEM_SECTION static struct {
    TUD_EPBUF_DEF(packet, CCID_PACKET);
    TUD_EPBUF_DEF(reply, CCID_REPLY_BUFFER);
} buffers;

static void clear_session(void) {
    ccid_reset();
    memset(&buffers, 0, sizeof(buffers));
}

// TinyUSB invokes reset for bus reset, unplug and deconfiguration.
static void reset(uint8_t port) {
    (void)port;
    clear_session();
}

static bool deinit(void) {
    clear_session();
    return true;
}

static bool submit(uint8_t port, uint8_t endpoint, uint8_t *buffer, uint16_t size) {
    if (usbd_edpt_xfer(port, endpoint, buffer, size, false)) return true;
    clear_session(); // No retries. Re-enumerate after a failed submission.
    return false;
}

static bool receive(uint8_t port) {
    return submit(port, EP_OUT, buffers.packet, CCID_PACKET);
}

static uint16_t open_interface(uint8_t port, const tusb_desc_interface_t *desc, uint16_t length) {
    if (length != INTERFACE_LEN ||
        memcmp(desc, configuration + TUD_CONFIG_DESC_LEN, INTERFACE_LEN)) return 0;
    const uint8_t *eps = (const uint8_t *)desc + sizeof(*desc) + FUNCTIONAL_LEN;
    uint8_t out, in;
    if (!usbd_open_edpt_pair(port, eps, 2, TUSB_XFER_BULK, &out, &in) ||
        out != EP_OUT || in != EP_IN || !receive(port)) return 0;
    return INTERFACE_LEN;
}

static bool control(uint8_t port, uint8_t stage, const tusb_control_request_t *request) {
    if (stage != CONTROL_STAGE_SETUP) return true;
    if (request->wIndex != 0) return false;
    if (request->bmRequestType == 0x21 && request->bRequest == 1 &&
        !(request->wValue & 0xff) && request->wLength == 0) {
        ccid_abort(request->wValue >> 8);
        return tud_control_status(port, request);
    }
    if (request->bmRequestType != 0xa1 || request->wValue || request->wLength < 4)
        return false;
    static uint8_t clock[] = {U32_TO_U8S_LE(CLOCK_KHZ)};
    static uint8_t rate[] = {U32_TO_U8S_LE(DATA_RATE)};
    if (request->bRequest == 2) return tud_control_xfer(port, request, clock, sizeof(clock));
    if (request->bRequest == 3) return tud_control_xfer(port, request, rate, sizeof(rate));
    return false;
}

// Keep one transfer outstanding. A complete reply, including any terminating
// ZLP, must leave the IN endpoint before the next request can enter.
static bool transfer(uint8_t port, uint8_t ep, xfer_result_t result, uint32_t count) {
    if (result != XFER_RESULT_SUCCESS) {
        clear_session();
        return receive(port);
    }
    if (ep == EP_IN) {
        memset(buffers.reply, 0, sizeof(buffers.reply));
        if (count && count % CCID_PACKET == 0) return submit(port, EP_IN, NULL, 0);
        return receive(port);
    }
    if (ep != EP_OUT) return false;
    size_t size = ccid_receive(buffers.packet, count, buffers.reply);
    memset(buffers.packet, 0, sizeof(buffers.packet));
    return size ? submit(port, EP_IN, buffers.reply, size) : receive(port);
}

const usbd_class_driver_t *usbd_app_driver_get_cb(uint8_t *count) {
    static const usbd_class_driver_t driver = {
        .name = "CCID", .init = clear_session, .deinit = deinit, .reset = reset,
        .open = open_interface, .control_xfer_cb = control, .xfer_cb = transfer,
    };
    *count = 1;
    return &driver;
}

bool lab_usb_start(void) {
    static char serial[13];
    static const char *strings[] = {"\x09\x04", "Cortez Builds", "OATH Lab", serial};
    static const char hex[] = "0123456789ABCDEF";
    uint8_t mac[6] = {0};
    if (esp_efuse_mac_get_default(mac) != ESP_OK || (mac[0] & 1) ||
        !memcmp(mac, (uint8_t[6]){0}, sizeof(mac))) return false;
    for (size_t i = 0; i < sizeof(mac); ++i) {
        serial[2 * i] = hex[mac[i] >> 4];
        serial[2 * i + 1] = hex[mac[i] & 15];
    }
    const tinyusb_config_t config = {
        .device_descriptor = &device,
        .configuration_descriptor = configuration,
        .string_descriptor = strings,
        .string_descriptor_count = sizeof(strings) / sizeof(*strings),
    };
    return tinyusb_driver_install(&config) == ESP_OK;
}
