// SPDX-License-Identifier: MPL-2.0
// Real TinyUSB, worker, Core, software PSA and temporary littlefs.
// Linux supplies the controller, BOOT level, time and scheduler barriers.
#define main scheduler_suite
#include "worker/test_worker.c"
#undef main
#include "platform/backend.h"
#include "platform/platform.h"
#include "presence.h"
#include "mux.h"
#include "usb.h"
#include "mbedtls/memory_buffer_alloc.h"
#include "psa/crypto.h"
#include "tusb.h"
#include "device/dcd.h"
#include "device/usbd_pvt.h"
#include <sys/random.h>
#include <stdio.h>

void check_identity(void);
void check_discovery(void);
void cp_begin_using_uv_auth_token(bool);
bool cp_get_user_verified_flag_value(void);
bool cp_get_user_present_flag_value(void);

enum { CARD_OUT = 1, CARD_IN = 0x81, HID_OUT = 2, HID_IN = 0x82 };
static uint8_t cid[4], sequence;
static unsigned polls;
static enum { RELEASED, GESTURE, HOLD_FOR_USB, HELD } gesture;

bool link_pressed(void) {
    ++polls;
    if (gesture == HOLD_FOR_USB && polls == 8) {
        meet();  // Leave the worker waiting while the USB task runs.
        meet();
    }
    return gesture == HELD || ((gesture == GESTURE || gesture == HOLD_FOR_USB) &&
                               polls > 6 && polls <= 12);
}

uint8_t device_usb_ready(void) { return composite_online(); }
bool source_start(void) { return true; }
bool source_read(uint8_t *block, size_t size) {
    return getrandom(block, size, 0) == (ssize_t)size;
}
int64_t clock_us(void) { return now; }
void sleep_tick(void) { now += 1000; }

void start_provider(void) {
    static _Alignas(16) unsigned char pool[32768];
    assert(platform_init());
    mbedtls_memory_buffer_alloc_init(pool, sizeof(pool));
    assert(psa_crypto_init() == PSA_SUCCESS);
}

// One active transfer per endpoint address, including direction and EP0 status.
static struct {
    bool open, pending;
    uint8_t *buf;
    uint16_t len;
} ep[256];

uint32_t tusb_time_millis_api(void) { return (uint32_t)(now / 1000); }
bool dcd_init(uint8_t port, const tusb_rhport_init_t *init) {
    return !port && init->role == TUSB_ROLE_DEVICE;
}
static bool disconnected;
void dcd_disconnect(uint8_t port) {
    assert(!port && !disconnected);
    disconnected = true;
}
void dcd_connect(uint8_t port) {
    assert(!port && disconnected);
    disconnected = false;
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
    composite_poll();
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
    composite_poll();
    assert(!tud_mounted() && !tud_hid_ready() && !composite_online());
    const uint8_t setup[] = {0, TUSB_REQ_SET_CONFIGURATION, 1, 0, 0, 0, 0, 0};
    dcd_event_setup_received(0, setup, false);
    composite_poll();
    done(0x80, 0);
    assert(tud_mounted() && tud_hid_ready());
    assert(ep[CARD_OUT].pending && ep[HID_OUT].pending);
    assert(!ep[CARD_IN].pending && !ep[HID_IN].pending);
}

static void drain_jobs(void) {
    for (unsigned i = 0; i < 4; ++i) {
        composite_poll();
        if (!signals) {
            assert(slot.phase == IDLE);
            clean(true);
            return;
        }
        run_job(NORMAL);
    }
    assert(false);
}

static void unplug(void) {
    dcd_event_bus_signal(0, DCD_EVENT_UNPLUGGED, false);
    assert(!composite_online());
    composite_poll();
    assert(!tud_mounted() && !tud_hid_ready());
    for (int i = 0; i < 256; ++i) {
        if (ep[i].pending && (i == CARD_IN || i == HID_IN || i == HID_OUT || i == CARD_OUT)) {
            for (size_t j = 0; j < ep[i].len; ++j) assert(!ep[i].buf[j]);
        }
    }
    memset(ep, 0, sizeof(ep));
}

static void control_read(const uint8_t setup[8], const uint8_t *expected) {
    dcd_event_setup_received(0, setup, false);
    composite_poll();
    for (size_t left = setup[6]; left;) {
        size_t n = left < 64 ? left : 64;
        expect_in(0x80, expected, n);
        expected += n;
        left -= n;
    }
    done(0, 0);
}

static void descriptors(void) {
    // Shared private-test ID only. No products or distributed devices.
    const uint8_t device[] = {18,1,0,2,0,0,0,64,9,0x12,1,0,0,0,1,2,0,1};
    const uint8_t config[] = {
        9,2,118,0,2,1,0,128,50, 9,4,0,0,2,11,0,0,0,
        54,33,16,1,0,7,2,0,0,0,160,15,0,0,160,15,0,0,1,0,42,0,0,0,42,0,0,1,
        254,0,0,0,0,0,0,0,0,0,0,0,122,4,2,0,15,1,0,0,0,0,0,0,0,1,
        7,5,1,2,64,0,0, 7,5,129,2,64,0,0, 9,4,1,0,2,3,0,0,0,
        9,33,17,1,0,1,34,34,0, 7,5,2,3,64,0,5, 7,5,130,3,64,0,5
    };
    const uint8_t report[] = {
        6,208,241,9,1,161,1,9,32,21,0,38,255,0,117,8,149,64,129,2,
        9,33,21,0,38,255,0,117,8,149,64,145,2,192
    };
    _Static_assert(sizeof(config) == 118 && sizeof(report) == 34, "descriptor sizes");
    control_read((uint8_t[]){128,6,0,1,0,0,18,0}, device);
    control_read((uint8_t[]){128,6,0,2,0,0,118,0}, config);
    control_read((uint8_t[]){129,6,0,34,1,0,34,0}, report);
    control_read((uint8_t[]){161,2,0,0,0,0,4,0}, (uint8_t[]){160,15,0,0});
    assert(!tud_descriptor_string_cb(3, 0x409));
    const char *names[] = {"Cortez Builds", "Composite Lab"};
    for (unsigned i = 0; i < 2; ++i) {
        uint8_t string[64] = {2 * strlen(names[i]) + 2, 3};
        for (size_t j = 0; names[i][j]; ++j) string[2*j + 2] = names[i][j];
        control_read((uint8_t[]){128,6,i+1,3,9,4,string[0],0}, string);
    }
}

static void channels(void) {
    drain_jobs();
    descriptors();
    send_out(CARD_OUT, (uint8_t[10]){0x62}, 10);
    expect_in(CARD_IN, (uint8_t[14]){0x80,4,[10]=0x3b,0x80,1,0x81}, 14);
    uint8_t init[64] = {255,255,255,255,0x86,0,8,2,4,6,8,10,12,14,16};
    send_out(HID_OUT, init, 64);
    assert(ep[HID_IN].pending && ep[HID_IN].len == 64);
    assert(memcmp(cid, ep[HID_IN].buf + 15, 4));
    memcpy(cid, ep[HID_IN].buf + 15, 4);
    init[6] = 17;
    memcpy(init + 15, cid, 4);
    init[19] = 2;
    init[23] = 0x0c;
    expect_in(HID_IN, init, 64);
}

static void card_send(const uint8_t *cmd, size_t n) {
    uint8_t packet[MUX_CARD_COMMAND] = {0x6f, n, n >> 8, [6] = ++sequence};
    assert(n <= sizeof(packet) - 10);
    memcpy(packet + 10, cmd, n);
    for (size_t offset = 0; offset < n + 10; offset += 64) {
        size_t left = n + 10 - offset;
        send_out(CARD_OUT, packet + offset, left > 64 ? 64 : left);
    }
}

size_t lab_apdu(const uint8_t *cmd, size_t n, uint8_t out[2048]) {
    card_send(cmd, n);
    drain_jobs();
    assert(ep[CARD_IN].pending && ep[CARD_IN].len >= 12);
    size_t size = ep[CARD_IN].len - 10;
    const uint8_t header[] = {0x80,size,size >> 8,[6]=sequence,0,0,0};
    assert(!memcmp(ep[CARD_IN].buf, header, 10));
    memcpy(out, ep[CARD_IN].buf + 10, size);
    done(CARD_IN, size + 10);
    if ((size + 10) % 64 == 0) done(CARD_IN, 0);
    return size;
}

size_t card_exchange(const uint8_t *cmd, size_t n, uint8_t *out) {
    uint8_t bytes[2048];
    size_t len = lab_apdu(cmd, n, bytes);
    assert(len >= 2 && len <= 257 && bytes[len-2] == 0x90 && !bytes[len-1]);
    memcpy(out, bytes, len-2);
    return len - 2;
}

static void hid_send(uint8_t command, const uint8_t *p, size_t n) {
    size_t offset = 0;
    uint8_t seq = 0;
    do {
        uint8_t frame[64] = {0};
        memcpy(frame, cid, 4);
        size_t h = offset ? 5 : 7;
        frame[4] = offset ? seq++ : command;
        if (!offset) {
            frame[5] = n >> 8;
            frame[6] = n;
        }
        size_t count = n - offset < 64 - h ? n - offset : 64 - h;
        if (count) memcpy(frame + h, p + offset, count);
        send_out(HID_OUT, frame, 64);
        offset += count;
    } while (offset < n);
}

static size_t hid_read(uint8_t command, uint8_t *out) {
    size_t total = 0, offset = 0;
    uint8_t seq = 0;
    do {
        uint8_t *frame = ep[HID_IN].buf;
        assert(ep[HID_IN].pending && ep[HID_IN].len == 64);
        assert(!memcmp(frame, cid, 4) && frame[4] == (offset ? seq++ : command));
        size_t h = offset ? 5 : 7;
        if (!offset) total = frame[5] * 256u + frame[6];
        assert(total <= WORKER_CAPACITY);
        size_t count = total - offset < 64 - h ? total - offset : 64 - h;
        memcpy(out + offset, frame + h, count);
        for (size_t i = h + count; i < 64; ++i) assert(!frame[i]);
        offset += count;
        done(HID_IN, 64);
    } while (offset < total);
    return total;
}

size_t lab_cbor(const uint8_t *cmd, size_t n, uint8_t out[2048], bool press) {
    polls = 0;
    gesture = press ? GESTURE : RELEASED;
    hid_send(0x90, cmd, n);
    drain_jobs();
    if (press) assert(polls >= 15);
    else assert(!polls);
    return hid_read(0x90, out);
}

void start_dispatch(void) {
    assert(worker_start(presence_dispatch));
    assert(!pthread_barrier_init(&rendezvous, NULL, 2));
    assert(!pthread_create(&runner, NULL, launch, NULL));
    meet();
    assert(worker_budget(NULL));
    assert(composite_init());
    bus_reset();
    channels();
}

void end_dispatch(void) {
    unplug();
    drain_jobs();
    assert(worker_budget(NULL) && platform_ready());
    quit = true;
    meet();
    assert(!pthread_join(runner, NULL));
    assert(!pthread_barrier_destroy(&rendezvous));
}

static const uint8_t piv[] = {0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 16, 0, 1, 0, 0};
static const uint8_t status[] = {0, 0x20, 0, 0x80, 0};
static const uint8_t select_ctap[] = {0x0b};

static void check_clear(void) {
    uint8_t out[2048];
    assert(!cp_get_user_present_flag_value() && !cp_get_user_verified_flag_value());
    assert(lab_apdu(status, sizeof(status), out) == 2 && out[0] == 0x6a && out[1] == 0x82);
    assert(card_exchange(piv, sizeof(piv), out) > 0);
    assert(lab_apdu(status, sizeof(status), out) == 2 && out[0] == 0x63 && out[1] == 0xc3);
}

static void check_revoke(void) {
    uint8_t out[2048];
    assert(card_exchange(piv, sizeof(piv), out) > 0);
    // Verify only the synthetic factory installation in anonymous memory.
    uint8_t verify[13] = {0, 0x20, 0, 0x80, 8, [11] = 255, 255};
    for (size_t i = 0; i < 6; ++i) verify[5+i] = '1' + i;
    assert(!card_exchange(verify, sizeof(verify), out));
    assert(!card_exchange(status, sizeof(status), out));
    cp_begin_using_uv_auth_token(true);
    assert(cp_get_user_present_flag_value() && cp_get_user_verified_flag_value());
    // Drop a real, authorized response with an auxiliary HID busy reply pending.
    card_send(status, sizeof(status));
    drain_jobs();
    assert(ep[CARD_IN].pending);
    hid_send(0x90, select_ctap, 1);
    assert(ep[HID_IN].pending && ep[HID_IN].buf[4] == 0xbf && ep[HID_IN].buf[7] == 6);
    unplug();
    bus_reset();
    drain_jobs();
    hid_send(0x90, select_ctap, 1);  // CID from the previous connection.
    assert(hid_read(0xbf, out) == 1 && out[0] == 11);
    channels();
    check_clear();
    check_discovery();
}

static void check_progress(void) {
    uint8_t out[2048];
    now = ((int64_t)UINT32_MAX - 100) * 1000;
    card_send(piv, sizeof(piv));
    assert(signals && !ep[CARD_IN].pending);
    now += 250000;
    composite_poll();
    uint8_t extension[10] = {0x80, [6] = sequence, 0x80, 1};
    run_job(NORMAL);  // A real result arrives while the extension still owns IN.
    composite_poll();
    expect_in(CARD_IN, extension, 10);
    assert(ep[CARD_IN].pending && ep[CARD_IN].len == 31 && ep[CARD_IN].buf[6] == sequence);
    done(CARD_IN, 31);

    // Cancel a queued card request via the CCID class request and bulk Abort.
    card_send(status, sizeof(status));
    uint8_t abort_request[8] = {0x21, 1, 0, 77};
    dcd_event_setup_received(0, abort_request, false);
    composite_poll();
    done(0x80, 0);
    send_out(CARD_OUT, (uint8_t[10]){0x72, [6]=77}, 10);
    expect_in(CARD_IN, (uint8_t[10]){0x81, [6]=77}, 10);
    drain_jobs();
    check_clear();

    // Hold a fragmented PING and refuse the competing card request.
    uint8_t frame[64] = {[4] = 0x81, 0, 99};
    memcpy(frame, cid, 4);
    send_out(HID_OUT, frame, 64);
    card_send(piv, sizeof(piv));
    expect_in(CARD_IN, (uint8_t[10]){0x80, [6]=sequence,0x40,0xe0}, 10);
    now += 800000;
    composite_poll();
    assert(hid_read(0xbf, out) == 1 && out[0] == 5);
    drain_jobs();
    uint8_t data[MUX_CBOR_LIMIT];
    for (size_t i = 0; i < sizeof(data); ++i) data[i] = i;
    hid_send(0x81, data, sizeof(data));
    assert(hid_read(0x81, out) == sizeof(data) && !memcmp(data, out, sizeof(data)));
}

static void pause_selection(void) {
    polls = 0;
    gesture = HOLD_FOR_USB;
    hid_send(0x90, select_ctap, 1);
    assert(signals);
    meet();
    meet();
    assert(slot.phase == RUNNING && presence_waiting(slot.token));
    now += 100000;
    composite_poll();
    uint8_t out[2048];
    assert(hid_read(0xbb, out) == 1 && out[0] == 2);
}

static void check_cancellation(void) {
    uint8_t out[2048];
    pause_selection();
    cid[0] ^= 1;
    hid_send(0x91, NULL, 0);
    cid[0] ^= 1;
    assert(presence_waiting(slot.token));
    hid_send(0x91, NULL, 0);
    assert(hid_read(0x90, out) == 1 && out[0] == 0x2d);
    assert(!presence_waiting(slot.token));
    run_job(NORMAL); // Late completion cannot expose a second reply.
    drain_jobs();
    assert(!ep[HID_IN].pending);
    pause_selection();
    unplug();
    bus_reset();  // Reconnect before the old callback can return.
    send_out(CARD_OUT, (uint8_t[10]){0x62}, 10);
    assert(ep[CARD_IN].pending && ep[CARD_IN].buf[8] == 0xe0);
    done(CARD_IN, 10);
    run_job(NORMAL);
    channels();
    check_clear();

    gesture = HELD;
    polls = 0;
    hid_send(0x90, select_ctap, 1);
    drain_jobs();
    assert(hid_read(0x90, out) == 1 && out[0] == 0x2f && polls > 5000);
    assert(lab_cbor(select_ctap, 1, out, true) == 1 && !out[0]);
    gesture = RELEASED;
    hid_send(0x90, select_ctap, 1);
    drain_jobs();
    assert(hid_read(0x90, out) == 1 && out[0] == 0x2f);
}


static void check_suspend(void) {
    pause_selection();
    // Complete a competing CCID request but defer processing until
    // suspend has also been queued. Neither request may survive.
    assert(ep[CARD_OUT].pending);
    ep[CARD_OUT].pending = false;
    memcpy(ep[CARD_OUT].buf, (uint8_t[10]){0x62, [6] = 77}, 10);
    dcd_event_xfer_complete(0, CARD_OUT, 10, XFER_RESULT_SUCCESS, false);
    dcd_event_bus_signal(0, DCD_EVENT_SUSPEND, false);
    assert(!composite_online());
    composite_poll();
    assert(!presence_waiting(slot.token) && !disconnected);
    dcd_event_bus_signal(0, DCD_EVENT_RESUME, false);
    composite_poll();
    assert(ep[CARD_OUT].pending && !ep[CARD_IN].pending);
    for (size_t i = 0; i < 64; ++i) assert(!ep[CARD_OUT].buf[i]);
    run_job(NORMAL);
    channels();
    check_clear();

    card_send(status, sizeof(status));
    drain_jobs();
    assert(ep[CARD_IN].pending);
    now = ((int64_t)UINT32_MAX - 5) * 1000;
    dcd_event_bus_signal(0, DCD_EVENT_SUSPEND, false);
    composite_poll();
    assert(disconnected && !composite_online());
    dcd_event_bus_signal(0, DCD_EVENT_RESUME, false);
    now += 24000;
    composite_poll();
    assert(disconnected && !composite_online());
    now += 1000;
    composite_poll();
    assert(!disconnected && !composite_online());
    bus_reset();
    channels();
    check_clear();
}

static void check_card_touch(void) {
    // Deliberately public synthetic TOTP fixture. A 49-byte name makes
    // the LIST reply exactly one bulk packet, requiring a terminating ZLP.
    uint8_t out[2048];
    const uint8_t oath[] = {0,0xa4,4,0,7,0xa0,0,0,5,0x27,0x21,1,0};
    uint8_t put[82] = {0,1,0,0,77,0x71,49,[56]=0x73,22,0x21,6,[80]=0x78,2};
    memset(put + 7, 'T', 49);
    uint8_t calculate[66] = {0,0xa2,0,1,61,[56]=0x74,8};
    uint8_t erase[56] = {0,2,0,0,51};
    memcpy(calculate + 5, put + 5, 51);
    memcpy(erase + 5, put + 5, 51);
    assert(card_exchange(oath, sizeof(oath), out) > 0);
    assert(!card_exchange(put, sizeof(put), out));
    assert(card_exchange((uint8_t[]){0,0xa1,0,0,0}, 5, out) == 52);

    gesture = HOLD_FOR_USB;
    polls = 0;
    card_send(calculate, sizeof(calculate));
    meet();
    meet();
    assert(presence_waiting(slot.token));
    now += 250000;
    composite_poll();
    expect_in(CARD_IN, (uint8_t[10]){0x80,[6]=sequence,0x80,1}, 10);
    hid_send(0x90, select_ctap, 1);
    assert(hid_read(0xbf, out) == 1 && out[0] == 6);
    run_job(NORMAL);
    drain_jobs();
    assert(ep[CARD_IN].pending && ep[CARD_IN].len == 19);
    assert(ep[CARD_IN].buf[10] == 0x76 && ep[CARD_IN].buf[17] == 0x90 && !ep[CARD_IN].buf[18]);
    done(CARD_IN, 19);
    gesture = RELEASED;
    assert(lab_apdu(calculate, sizeof(calculate), out) == 2 && out[0] == 0x69 && out[1] == 0x82);
    assert(!card_exchange(erase, sizeof(erase), out));
}

void check_transport(void) {
    check_identity();
    check_revoke();
    check_progress();
    check_cancellation();
    check_suspend();
    check_card_touch();
}
