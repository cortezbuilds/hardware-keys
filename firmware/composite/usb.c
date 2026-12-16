// SPDX-License-Identifier: MPL-2.0
#include "usb.h"
#include "mux.h"
#include "platform.h"
#include "tusb.h"
#include "device/dcd.h"
#include "device/usbd_pvt.h"

#if CFG_TUSB_DEBUG || TUD_OPT_HIGH_SPEED || CFG_TUD_HID != 1 || CFG_TUD_CDC || CFG_TUD_MSC || \
    CFG_TUD_MIDI || CFG_TUD_VENDOR || CFG_TUD_DWC2_DMA_ENABLE || CFG_TUD_HID_EP_BUFSIZE != 64
#error "Expected full speed CCID and FIDO HID, no DMA, logging or extra classes"
#endif

enum {
    EP_OUT = 0x01, EP_IN = 0x81, HID_IN = 0x82, HID_OUT = 2,
    CCID_PACKET = 64, CCID_MAX_MESSAGE = MUX_CARD_COMMAND, CCID_REPLY_BUFFER = MUX_CARD_REPLY,
    CLOCK_KHZ = 4000, DATA_RATE = 10752,
    FUNCTIONAL_LEN = 54,
    INTERFACE_LEN = 9 + FUNCTIONAL_LEN + 2 * 7,
    CONFIG_LEN = TUD_CONFIG_DESC_LEN + INTERFACE_LEN + TUD_HID_INOUT_DESC_LEN,
};

// https://pid.codes/1209/0001/ is shared, non-unique and private test only.
// Never manufacture, distribute or sell devices with these IDs.
static const tusb_desc_device_t device = {
    .bLength = sizeof(tusb_desc_device_t), .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = 0x0200, .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor = 0x1209, .idProduct = 0x0001, .bcdDevice = 0,
    .iManufacturer = 1, .iProduct = 2, .iSerialNumber = 0, .bNumConfigurations = 1,
};

static const uint8_t report[] = {TUD_HID_REPORT_DESC_FIDO_U2F(64)};
static const uint8_t configuration[] = {
    TUD_CONFIG_DESCRIPTOR(1, 2, 0, CONFIG_LEN, 0, 100),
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
    TUD_HID_INOUT_DESCRIPTOR(1, 0, HID_ITF_PROTOCOL_NONE, sizeof(report), HID_OUT, HID_IN, 64, 5)
};
_Static_assert(sizeof(configuration) == CONFIG_LEN, "Invalid CCID descriptor length");

CFG_TUD_MEM_SECTION static struct {
    TUD_EPBUF_DEF(packet, CCID_PACKET);
    TUD_EPBUF_DEF(reply, CCID_REPLY_BUFFER);
} buffers;

// Pinned DWC2 FS, slave mode, seven controller slots, no bulk double buffering.
enum { RX_WORDS = 13 + 1 + 2 * (64 / 4 + 1) + 2 * 7, TX_WORDS = 3 * (64 / 4) };
_Static_assert(RX_WORDS + TX_WORDS <= 256, "S3 shared FIFO exhausted");
_Static_assert(CFG_TUD_ENDPOINT0_SIZE == 64 && TUP_DCD_ENDPOINT_MAX >= 3, "endpoint layout");

const uint8_t *tud_descriptor_device_cb(void) { return (const uint8_t *)&device; }
const uint8_t *tud_descriptor_configuration_cb(uint8_t index) { return index ? NULL : configuration; }
const uint8_t *tud_hid_descriptor_report_cb(uint8_t instance) { return instance ? NULL : report; }

const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t lang) {
    static const uint16_t language[] = {0x0304, 0x0409};
    static uint16_t encoded[32];
    static const char *const labels[] = {"", "Cortez Builds", "Composite Lab"};
    if (!index) return language;
    if (lang != 0x0409 || index >= TU_ARRAY_SIZE(labels)) return NULL;
    size_t n = strlen(labels[index]);
    if (n >= TU_ARRAY_SIZE(encoded)) return NULL;
    encoded[0] = (TUSB_DESC_STRING << 8) | (2 * n + 2);
    for (size_t i = 0; i < n; ++i) encoded[i + 1] = (unsigned char)labels[index][i];
    return encoded;
}

// Invalidate readiness when the DCD queues a loss event. Only the USB task
// may mutate the mux, buffers and endpoint ownership.
static uint32_t online;
static bool failed, card_pending, hid_pending, suspended, detached;
static uint32_t detached_at;
static uint16_t card_length;

bool composite_online(void) {
    return __atomic_load_n(&online, __ATOMIC_ACQUIRE) != 0;
}

void tud_event_hook_cb(uint8_t port, uint32_t event, bool is_isr) {
    (void)port;
    (void)is_isr;
    if (event == DCD_EVENT_BUS_RESET || event == DCD_EVENT_UNPLUGGED || event == DCD_EVENT_SUSPEND)
        __atomic_store_n(&online, 0, __ATOMIC_RELEASE);
}

static void clear_session(void) {
    __atomic_store_n(&online, 0, __ATOMIC_RELEASE);
    failed = suspended = false;
    card_pending = hid_pending = false;
    card_length = 0;
    memset(&buffers, 0, sizeof(buffers));
    mux_reset();
}

static void reset(uint8_t port) { (void)port; clear_session(); }
static bool deinit(void) { clear_session(); return true; }

void tud_mount_cb(void) {
    if (failed || detached || tud_suspended()) return;
    mux_mount();
    __atomic_store_n(&online, 1, __ATOMIC_RELEASE);
}

// A suspend can be the only indication of cable loss on a powered board.
// Never resume an armed IN transfer. Require fresh enumeration in that case.
void tud_suspend_cb(bool remote_wakeup_en) {
    (void)remote_wakeup_en;
    if (!tud_mounted() || detached) return;
    __atomic_store_n(&online, 0, __ATOMIC_RELEASE);
    mux_reset();
    if (card_pending || hid_pending) {
        tud_disconnect();
        detached = true;
        detached_at = (uint32_t)platform_now_ms();
        suspended = false;
    } else {
        suspended = true;
    }
}

// Defer resetting the mux if submission failed inside one of its callbacks.
static void fault(void) {
    __atomic_store_n(&online, 0, __ATOMIC_RELEASE);
    failed = true;
}

bool link_send(uint8_t ep, const uint8_t *p, size_t n) {
    if (!composite_online() || !p || !n) return false;
    if (ep == HID_IN && !hid_pending && n == 64) {
        hid_pending = tud_hid_ready() && tud_hid_report(0, p, n);
        if (!hid_pending) fault();
        return hid_pending;
    }
    if (ep != EP_IN || card_pending || n > sizeof(buffers.reply)) return false;
    memcpy(buffers.reply, p, n);
    card_length = n;
    card_pending = usbd_edpt_xfer(0, EP_IN, buffers.reply, n, false);
    if (!card_pending) fault();
    return card_pending;
}

static bool receive(uint8_t port) {
    if (usbd_edpt_xfer(port, EP_OUT, buffers.packet, CCID_PACKET, false)) return true;
    fault();
    return false;
}

void tud_resume_cb(void) {
    if (!suspended || !tud_mounted() || failed || detached || tud_suspended()) return;
    suspended = false;
    // The DCD can queue an OUT completion and suspend before the task
    // wakes up. Discard that last packet, then replace the lost receive.
    if (!usbd_edpt_busy(0, EP_OUT)) {
        memset(buffers.packet, 0, sizeof(buffers.packet));
        if (!receive(0)) return;
    }
    tud_mount_cb();
}

static uint16_t open_interface(uint8_t port, const tusb_desc_interface_t *desc, uint16_t length) {
    if (port || length != CONFIG_LEN - TUD_CONFIG_DESC_LEN ||
        memcmp(desc, configuration + TUD_CONFIG_DESC_LEN, length)) return 0;
    const uint8_t *eps = (const uint8_t *)desc + sizeof(*desc) + FUNCTIONAL_LEN;
    uint8_t out, in;
    if (!usbd_open_edpt_pair(port, eps, 2, TUSB_XFER_BULK, &out, &in) ||
        out != EP_OUT || in != EP_IN || !receive(port)) return 0;
    return INTERFACE_LEN;
}

static bool control(uint8_t port, uint8_t stage, const tusb_control_request_t *request) {
    if (stage != CONTROL_STAGE_SETUP) return true;
    if (request->wIndex != 0 || !composite_online()) return false;
    if (request->bmRequestType == 0x21 && request->bRequest == 1 &&
        !(request->wValue & 0xff) && request->wLength == 0) {
        if (!mux_abort(request->wValue >> 8, (uint32_t)platform_now_ms())) return false;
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

static bool transfer(uint8_t port, uint8_t ep, xfer_result_t result, uint32_t count) {
    if (!composite_online()) return false;
    if (result != XFER_RESULT_SUCCESS) { fault(); return false; }
    if (ep == EP_IN && card_pending && count == card_length) {
        memset(buffers.reply, 0, sizeof(buffers.reply));
        card_length = 0;
        if (count && count % CCID_PACKET == 0) {
            if (usbd_edpt_xfer(port, ep, NULL, 0, false)) return true;
            fault();
            return false;
        }
        card_pending = false;
        mux_sent(ep);
        return true;
    }
    if (ep != EP_OUT || count > CCID_PACKET) { fault(); return false; }
    mux_rx(ep, buffers.packet, count, (uint32_t)platform_now_ms());
    memset(buffers.packet, 0, sizeof(buffers.packet));
    return composite_online() && receive(port);
}

const usbd_class_driver_t *usbd_app_driver_get_cb(uint8_t *count) {
    static const usbd_class_driver_t driver = {
        .name = "CCID", .init = clear_session, .deinit = deinit, .reset = reset,
        .open = open_interface, .control_xfer_cb = control, .xfer_cb = transfer,
    };
    *count = 1;
    return &driver;
}

uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t id, hid_report_type_t type,
                               uint8_t *p, uint16_t n) {
    (void)instance; (void)id; (void)type; (void)p; (void)n;
    return 0;
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t id, hid_report_type_t type,
                           const uint8_t *p, uint16_t n) {
    if (instance || id || type != HID_REPORT_TYPE_OUTPUT || n != 64 || !composite_online()) return;
    mux_rx(HID_OUT, p, n, (uint32_t)platform_now_ms());
}

void tud_hid_report_complete_cb(uint8_t instance, const uint8_t *p, uint16_t n) {
    (void)p;
    if (!composite_online()) return;
    if (instance || !hid_pending || n != 64) { fault(); return; }
    hid_pending = false;
    mux_sent(HID_IN);
}

void tud_hid_report_failed_cb(uint8_t instance, hid_report_type_t type,
                             const uint8_t *p, uint16_t n) {
    (void)instance; (void)type; (void)p; (void)n;
    fault();
}

bool composite_init(void) {
    tusb_rhport_init_t init = {.role = TUSB_ROLE_DEVICE, .speed = TUSB_SPEED_FULL};
    return tud_rhport_init(0, &init);
}

void composite_poll(void) {
    tud_task_ext(0, false);
    if (failed) {
        failed = false;
        mux_reset();
    }
    uint32_t now = (uint32_t)platform_now_ms();
    if (detached && now - detached_at >= 25) {
        detached = false;
        tud_connect(); // Offline until reset plus SET_CONFIGURATION.
    }
    mux_poll(now);
}
