// SPDX-License-Identifier: MPL-2.0
// Deterministic host simulation. Never link the fake transport or handlers into firmware.
#include <admin.h>
#include <ccid.h>
#include <ctap.h>
#include <ctap-errors.h>
#include <device.h>
#include <device-config.h>
#include <oath.h>
#include <openpgp.h>
#include <piv.h>
#include <rand.h>
#include <stdio.h>
#include <usbd_ccid.h>
#include <usbd_ctaphid.h>

#if defined(TEST) || defined(BYPASS_USER_PRESENCE) || defined(DEBUG_OUTPUT)
#error "Session tests require the ordinary presence loop with tracing disabled"
#endif

static _Noreturn void fail(unsigned line) {
    fprintf(stderr, "Session fixture failed at line %u\n", line);
    exit(1);
}
#define CHECK(expr) do { if (!(expr)) fail(__LINE__); } while (0)
#define BYTES(array) (array), sizeof(array)

USBD_HandleTypeDef usb_device;
static uint32_t now;
static bool connected = true, cleanup;
static uint8_t sequence;
static ccid_bulkin_data_t response;
static bool awaiting_ack;
static CTAPHID_FRAME report;
static unsigned replies, keepalives, calls, slot_polls, foreign_busy, dropped;

uint8_t device_usb_ready(void) { return connected; }
uint32_t device_get_tick(void) { return now; }
void device_delay(int ms) { now += ms; }
void led_off(void) {}
void led_on(void) {}
void device_set_timeout(void (*callback)(void), uint16_t ms) {
    CHECK(callback ? callback == CCID_TimeExtensionLoop && ms == TIME_EXTENSION_PERIOD : ms == 0);
}
int device_atomic_compare_and_swap(volatile uint32_t *p, uint32_t old, uint32_t value) {
    return __atomic_compare_exchange_n(p, &old, value, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? 0 : -1;
}

uint8_t device_config_is_led_normally_on(void) { return 0; }
uint8_t device_config_is_openpgp_ccid_enabled(void) { return 1; }
uint8_t device_config_is_piv_ccid_enabled(void) { return 1; }
uint8_t device_config_is_webauthn_enabled(void) { return 1; }
uint8_t device_config_is_piv_nfc_enabled(void) { return 0; }
uint8_t device_config_is_openpgp_nfc_enabled(void) { return 0; }
void random_buffer(uint8_t *buf, size_t len) { fail(__LINE__); }
int ctap_wink(void) { fail(__LINE__); }

// Feed short requests through the two class engines. Delay Bulk IN completion
// until the test explicitly acknowledges the response.
void USBD_CCID_ServiceReceive(void) {}
uint8_t CCID_Response_IsIdle(void) { return !awaiting_ack; }
uint8_t CCID_Response_SendData(USBD_HandleTypeDef *dev, const uint8_t *data, uint16_t len, uint8_t kind) {
    CHECK(connected && dev == &usb_device && kind == CCID_TX_RESPONSE && !awaiting_ack);
    CHECK(len >= CCID_CMD_HEADER_SIZE && len <= sizeof(response));
    memcpy(&response, data, len);
    CHECK(len == CCID_CMD_HEADER_SIZE + ccid_get_le32(response.dwLength));
    CHECK(response.bSeq == sequence && response.bSlot == 0);
    awaiting_ack = true;
    return USBD_OK;
}

static void submit(uint8_t command, const uint8_t *data, size_t len) {
    uint8_t buf[64] = {command};
    CHECK(connected && !awaiting_ack && len <= sizeof(buf) - CCID_CMD_HEADER_SIZE);
    buf[6] = ++sequence;
    ccid_put_le32(buf + 1, len);
    if (len) memcpy(buf + CCID_CMD_HEADER_SIZE, data, len);
    CHECK(CCID_OutEvent(buf, CCID_CMD_HEADER_SIZE + len) == USBD_OK);
}

static void ack(uint8_t error) {
    CHECK(awaiting_ack && response.bError == error);
    CHECK((response.bStatus >> BM_COMMAND_STATUS_OFFSET) == (error != SLOT_NO_ERROR));
    awaiting_ack = false;
    CCID_InFinished(0);
}

static void apdu(const uint8_t *data, size_t len, uint16_t expected) {
    submit(PC_TO_RDR_XFRBLOCK, data, len);
    device_loop();
    ack(SLOT_NO_ERROR);
    size_t n = ccid_get_le32(response.dwLength);
    CHECK(response.bMessageType == RDR_TO_PC_DATABLOCK && n >= 2);
    CHECK(response.abData[n - 2] == HI(expected) && response.abData[n - 1] == LO(expected));
}

static void power(uint8_t command, uint8_t error) {
    submit(command, NULL, 0);
    device_loop();
    ack(error);
}

uint8_t USBD_CTAPHID_IsIdle(void) { return connected ? USBD_OK : USBD_BUSY; }
uint8_t USBD_CTAPHID_WaitIdle(void) { return USBD_CTAPHID_IsIdle(); }
static uint8_t send_report(USBD_HandleTypeDef *dev, uint8_t *data, uint16_t len) {
    CHECK(dev == &usb_device && len == sizeof(report));
    CTAPHID_FRAME frame;
    memcpy(&frame, data, len);
    if (!connected) {
        CHECK(frame.init.cmd == CTAPHID_ERROR && frame.init.data[0] == ERR_OTHER);
        ++dropped;  // A fallback error report may still reach the port.
        return USBD_BUSY;
    }
    if (frame.cid == 2) {
        CHECK(frame.init.cmd == CTAPHID_ERROR && MSG_LEN(frame) == 1 && frame.init.data[0] == ERR_CHANNEL_BUSY);
        ++foreign_busy;
    } else if (frame.init.cmd == CTAPHID_KEEPALIVE) {
        CHECK(frame.cid == 1 && MSG_LEN(frame) == 1 && frame.init.data[0] == KEEPALIVE_STATUS_UPNEEDED);
        ++keepalives;
    } else {
        report = frame;
        ++replies;
    }
    return USBD_OK;
}

static void queue_hid(uint32_t cid, uint8_t command, uint16_t length) {
    CTAPHID_FRAME f = {.cid = cid, .init = {.cmd = command, .bcnth = HI(length), .bcntl = LO(length)}};
    f.init.data[0] = 0x0b;  // authenticatorSelection for CBOR, synthetic bytes otherwise
    CHECK(connected && CTAPHID_RxCanAccept() && CTAPHID_OutEvent((uint8_t *)&f));
}

static void expect_report(uint8_t command, uint8_t value) {
    CHECK(replies == 1 && report.cid == 1 && report.init.cmd == command);
    CHECK(MSG_LEN(report) == 1 && report.init.data[0] == value);
    replies = 0;
}

// A port must invalidate the endpoint generation before requesting cleanup.
// Model that policy here. Never release a live handler's memory from a callback.
static void detach(void) {
    connected = false;
    cleanup = true;
}

void device_usb_service(void) {
    if (!cleanup) return;
    CHECK(!connected && !device_is_blinking());
    awaiting_ack = false;
    CHECK(CTAPHID_Init(send_report) == 0 && CCID_Init() == 0);
    device_applet_session_clear();
    set_touch_result(TOUCH_NO);
    cleanup = false;
}

// One event at the first presence poll. Advance the clock only inside a
// wait, so the 30 s presence and 800 ms fragment deadlines are independent.
static enum { NOTHING, TOUCH, CANCEL, OTHER_CANCEL, DETACH, COMPETE } event;
static uint8_t presence;

void USBD_CTAPHID_ServiceReceive(void) {
    if (!device_is_blinking()) return;
    if (awaiting_ack) {
        CHECK(response.bMessageType == RDR_TO_PC_SLOTSTATUS);
        ack(SLOT_NO_ERROR);
        ++slot_polls;
    }
    now += 100;
    switch (event) {
    case NOTHING: return;
    case TOUCH: set_touch_result(TOUCH_SHORT); break;
    case CANCEL: queue_hid(1, CTAPHID_CANCEL, 0); break;
    case OTHER_CANCEL:
        queue_hid(2, CTAPHID_CANCEL, 0);
        event = TOUCH;
        return;
    case DETACH: detach(); break;
    case COMPETE:
        CHECK(wait_for_user_presence(WAIT_ENTRY_CTAPHID) == USER_PRESENCE_TIMEOUT);
        queue_hid(1, CTAPHID_CBOR, 1);
        event = TOUCH;
        return;
    }
    event = NOTHING;
}

// Mock handlers can mark a SELECT or enter a presence wait. No credentials,
// verification, signing or storage. Exercise Core's real poweroff fan-out.
enum app { NONE, PIV, OPENPGP, OATH };
static enum app marker, pending;
int openpgp_session_can_yield(void) { return pending != OPENPGP; }
int piv_session_can_yield(void) { return pending != PIV; }
static void clear_marker(enum app app) {
    if (marker == app) marker = NONE;
    if (pending == app) pending = NONE;
}
void piv_poweroff(void) { clear_marker(PIV); }
void openpgp_poweroff(void) { clear_marker(OPENPGP); }
void oath_poweroff(void) { clear_marker(OATH); }
void admin_poweroff(void) {}
void ctap_poweroff(void) {}
void ctap_deselect(void) {}

static int select_mock(enum app app, const CAPDU *cmd, RAPDU *out) {
    CHECK(device_applet_session_owner() == DEVICE_APPLET_SESSION_CCID);
    CHECK(cmd->ins == 0xa4 && marker == NONE);
    marker = app;
    out->len = 0;
    out->sw = SW_NO_ERROR;
    return 0;
}
int openpgp_process_apdu(const CAPDU *cmd, RAPDU *out) { return select_mock(OPENPGP, cmd, out); }
int piv_process_apdu(const CAPDU *cmd, RAPDU *out) { return select_mock(PIV, cmd, out); }
int oath_process_apdu(const CAPDU *cmd, RAPDU *out) {
    if (cmd->ins == 0xa4) return select_mock(OATH, cmd, out);
    CHECK(marker == OATH && cmd->ins == 0xfe);
    presence = wait_for_user_presence(WAIT_ENTRY_CCID);
    out->len = 0;
    out->sw = SW_CONDITIONS_NOT_SATISFIED;
    return 0;
}
int openpgp_process_apdu_message(RAPDU_CHAINING *chain, CAPDU *cmd, RAPDU *out) { fail(__LINE__); }
int piv_process_apdu_message(RAPDU_CHAINING *chain, CAPDU *cmd, RAPDU *out) { fail(__LINE__); }
int admin_process_apdu(const CAPDU *cmd, RAPDU *out) { fail(__LINE__); }
int ctap_process_apdu_with_src(const CAPDU *cmd, RAPDU *out, ctap_src_t src) { fail(__LINE__); }
int ctap_process_apdu_source_with_src(const CAPDU *cmd, const ctap_req_src_t *req, RAPDU *out,
                                      ctap_src_t src) { fail(__LINE__); }
int ctap_process_cbor_stream_source_with_src(const ctap_req_src_t *req, uint8_t *buf, size_t size,
                                             CTAPHID_TxSource *out, ctap_src_t src) { fail(__LINE__); }

static int deny(void *ctx, uint8_t *data, size_t length, size_t *written) {
    CHECK(length == 1);
    data[0] = CTAP2_ERR_OPERATION_DENIED;
    *written = 1;
    return 0;
}
int ctap_process_cbor_stream_with_src(uint8_t *req, size_t length, uint8_t *buf, size_t size,
                                      CTAPHID_TxSource *out, ctap_src_t src) {
    CHECK(src == CTAP_SRC_HID && length == 1 && req[0] == 0x0b);
    CHECK(device_applet_session_owner() == DEVICE_APPLET_SESSION_CTAPHID);
    ++calls;
    // The presence loop may serve slot discovery without running an APDU.
    submit(PC_TO_RDR_GETSLOTSTATUS, NULL, 0);
    presence = wait_for_user_presence(WAIT_ENTRY_CTAPHID);
    CHECK(slot_polls == calls);
    CHECK(device_applet_session_owner() == DEVICE_APPLET_SESSION_CTAPHID);
    CHECK(!device_is_blinking() && get_touch_result() == TOUCH_NO);
    *out = (CTAPHID_TxSource){.total_len = 1, .read = deny};
    return 1;
}

static const uint8_t piv[] = {0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8};
static const uint8_t openpgp[] = {0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1};
static const uint8_t oath[] = {0, 0xa4, 4, 0, 7, 0xa0, 0, 0, 5, 0x27, 0x21, 1};
static const uint8_t fido[] = {0, 0xa4, 4, 0, 8, 0xf0, 'C', 'A', 'N', 'O', 'F', 'I', 'D', 2};
static const uint8_t get_response[] = {0, 0xc0, 0, 0, 0};
static const uint8_t wait_cmd[] = {0, 0xfe, 0, 0};

static void expect_busy(void) {
    unsigned before = calls;
    queue_hid(1, CTAPHID_CBOR, 1);
    device_loop();
    expect_report(CTAPHID_ERROR, ERR_CHANNEL_BUSY);
    CHECK(calls == before && device_applet_session_owner() == DEVICE_APPLET_SESSION_CCID);
}

static void presence_request(uint8_t expected) {
    unsigned before = calls;
    queue_hid(1, CTAPHID_CBOR, 1);
    device_loop();
    CHECK(calls == before + 1 && presence == expected && event == NOTHING);
    CHECK(device_applet_session_owner() == DEVICE_APPLET_SESSION_NONE);
}

static void test_selection_and_waits(void) {
    apdu(BYTES(wait_cmd), SW_FILE_NOT_FOUND);
    apdu(BYTES(piv), SW_NO_ERROR);
    CHECK(marker == PIV);
    pending = PIV;
    now += 60000;
    expect_busy();  // No idle expiry of a mock continuation.
    pending = NONE;

    submit(PC_TO_RDR_XFRBLOCK, BYTES(openpgp));
    device_loop();
    CHECK(awaiting_ack && marker == OPENPGP);
    expect_busy();  // Bulk IN still owns the APDU buffer.
    ack(SLOT_NO_ERROR);
    pending = OPENPGP;
    expect_busy();
    pending = NONE;

    event = TOUCH;
    presence_request(USER_PRESENCE_OK);
    expect_report(CTAPHID_CBOR, CTAP2_ERR_OPERATION_DENIED);
    CHECK(marker == OPENPGP);
    apdu(BYTES(oath), SW_NO_ERROR);
    CHECK(marker == OATH);
    unsigned before = calls;
    event = COMPETE;
    apdu(BYTES(wait_cmd), SW_CONDITIONS_NOT_SATISFIED);
    CHECK(presence == USER_PRESENCE_OK && calls == before && get_touch_result() == TOUCH_NO);
    expect_report(CTAPHID_ERROR, ERR_CHANNEL_BUSY);

    event = CANCEL;
    presence_request(USER_PRESENCE_CANCEL);
    expect_report(CTAPHID_CBOR, CTAP2_ERR_KEEPALIVE_CANCEL);
    queue_hid(1, CTAPHID_CANCEL, 0);  // An idle duplicate must not cancel the next wait.
    event = OTHER_CANCEL;
    presence_request(USER_PRESENCE_OK);
    CHECK(foreign_busy == 1);
    expect_report(CTAPHID_CBOR, CTAP2_ERR_OPERATION_DENIED);
    uint32_t start = now = UINT32_MAX - 1000;
    keepalives = 0;
    presence_request(USER_PRESENCE_TIMEOUT);
    CHECK(now - start == 30000 && keepalives == 299 && marker == OATH);
    expect_report(CTAPHID_CBOR, CTAP2_ERR_OPERATION_DENIED);
    power(PC_TO_RDR_ICCPOWEROFF, SLOT_NO_ERROR);
    CHECK(marker == NONE);
    power(PC_TO_RDR_ICCPOWERON, SLOT_NO_ERROR);
    apdu(BYTES(wait_cmd), SW_FILE_NOT_FOUND);
}

static void test_apdu_chains(void) {
    // Limit the real USB FIDO SELECT reply to two bytes. HID cannot take the
    // workspace between that reply and GET RESPONSE, even after a long gap.
    apdu(BYTES(fido), 0x6106);
    CHECK(apdu_fido_selected() && memcmp(response.abData, "FI", 2) == 0);
    now += 60000;
    expect_busy();
    apdu(BYTES(get_response), SW_NO_ERROR);
    CHECK(ccid_get_le32(response.dwLength) == 8 && memcmp(response.abData, "DO_2_0", 6) == 0);
    event = TOUCH;
    presence_request(USER_PRESENCE_OK);
    expect_report(CTAPHID_CBOR, CTAP2_ERR_OPERATION_DENIED);
    CHECK(apdu_fido_selected());
    const uint8_t invalid_select[] = {0, 0xa4, 4, 1, 0};
    apdu(BYTES(invalid_select), SW_WRONG_P1P2);
    CHECK(!apdu_fido_selected());

    const uint8_t fragment[] = {0x90, 0x10, 0, 0, 1, 0x0b};
    apdu(BYTES(fragment), SW_FILE_NOT_FOUND);
    apdu(BYTES(fido), 0x6106);
    apdu(BYTES(fragment), SW_NO_ERROR);
    CHECK(ctap_apdu_chain_pending());
    expect_busy();
    power(PC_TO_RDR_ICCPOWERON, SLOT_NO_ERROR);
    CHECK(!ctap_apdu_chain_pending() && !apdu_fido_selected());
    apdu(BYTES(get_response), SW_COMMAND_NOT_ALLOWED);
    apdu(BYTES(fragment), SW_FILE_NOT_FOUND);
}

static void test_hid_fragments(void) {
    apdu(BYTES(oath), SW_NO_ERROR);
    now = UINT32_MAX - 200;
    queue_hid(1, CTAPHID_PING, CTAPHID_INLINE_BUFSIZE + 1);
    device_loop();
    CHECK(device_applet_session_owner() == DEVICE_APPLET_SESSION_CTAPHID);
    CHECK(pke_buffer_acquire(PKE_BUFFER_OWNER_PIV) < 0);
    power(PC_TO_RDR_ICCPOWERON, SLOTERROR_CMD_SLOT_BUSY);
    apdu(BYTES(piv), SW_ERR_NOT_PERSIST);
    CHECK(marker == OATH && device_applet_session_owner() == DEVICE_APPLET_SESSION_CTAPHID);
    now += CTAPHID_TRANS_TIMEOUT;
    device_loop();
    CHECK(!replies);
    ++now;
    device_loop();
    expect_report(CTAPHID_ERROR, ERR_MSG_TIMEOUT);
    CHECK(device_applet_session_owner() == DEVICE_APPLET_SESSION_NONE);
    CHECK(pke_buffer_acquire(PKE_BUFFER_OWNER_PIV) == 0);
    uint8_t first;
    CHECK(pke_buffer_read(0, &first, 1) == 0 && first == 0);
    CHECK(pke_buffer_release(PKE_BUFFER_OWNER_PIV) == 0);
}

static void test_disconnect(void) {
    apdu(BYTES(oath), SW_NO_ERROR);
    event = DETACH;
    presence_request(USER_PRESENCE_CANCEL);
    CHECK(!connected && !replies && dropped == 1 && cleanup && marker == OATH);
    CHECK(device_applet_session_acquire(DEVICE_APPLET_SESSION_CCID) < 0);
    device_loop();
    CHECK(!cleanup && marker == NONE && apdu_session_can_preempt());
    connected = true;
    apdu(BYTES(wait_cmd), SW_FILE_NOT_FOUND);

    apdu(BYTES(fido), 0x6106);
    queue_hid(1, CTAPHID_CBOR, 1);  // Queued before detach, never dispatched.
    unsigned before = calls;
    detach();
    device_loop();
    connected = true;
    apdu(BYTES(get_response), SW_COMMAND_NOT_ALLOWED);
    CHECK(!apdu_fido_selected() && calls == before && !replies);
    apdu(BYTES(piv), SW_NO_ERROR);
    CHECK(marker == PIV);
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    device_init();
    init_apdu_buffer();
    CHECK(CCID_Init() == 0 && CTAPHID_Init(send_report) == 0);
    power(PC_TO_RDR_ICCPOWERON, SLOT_NO_ERROR);
    if (!strcmp(argv[1], "presence")) test_selection_and_waits();
    else if (!strcmp(argv[1], "chains")) test_apdu_chains();
    else if (!strcmp(argv[1], "fragments")) test_hid_fragments();
    else if (!strcmp(argv[1], "disconnect")) test_disconnect();
    else fail(__LINE__);
    CHECK(!awaiting_ack && !replies && connected && !cleanup && !device_is_blinking());
    return 0;
}
