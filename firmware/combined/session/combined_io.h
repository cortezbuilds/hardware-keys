// SPDX-License-Identifier: MPL-2.0
#pragma once
// Linux fixture for native.c. Only the USB binding and timer are synthetic.
#include <ccid.h>
#include <ctaphid.h>

USBD_HandleTypeDef usb_device;
static bool checking_io, refused;
static const uint8_t *bulk_in;
static uint8_t sequence;
static CTAPHID_FRAME ping[4];
static unsigned echoed;

void device_set_timeout(void (*callback)(void), uint16_t ms) {
    if (callback) assert(checking_io && callback == CCID_TimeExtensionLoop && ms == TIME_EXTENSION_PERIOD);
    else assert(ms == 0);
}
void USBD_CCID_ServiceReceive(void) {}
void USBD_CTAPHID_ServiceReceive(void) {}
uint8_t USBD_CTAPHID_IsIdle(void) { return USBD_OK; }
uint8_t USBD_CTAPHID_WaitIdle(void) { return USBD_OK; }
uint8_t CCID_Response_IsIdle(void) { return bulk_in == NULL; }
uint8_t CCID_Response_SendData(USBD_HandleTypeDef *d, const uint8_t *p, uint16_t n, uint8_t kind) {
    assert(checking_io && d == &usb_device && kind == CCID_TX_RESPONSE && !bulk_in);
    assert(n >= CCID_CMD_HEADER_SIZE + 2 && n <= 64 && ccid_get_le32(p + 1) == n - CCID_CMD_HEADER_SIZE);
    assert(p[0] == RDR_TO_PC_DATABLOCK && !p[5] && p[6] == sequence);
    assert(p[7] == BM_ICC_PRESENT_ACTIVE && p[8] == SLOT_NO_ERROR);
    bulk_in = p;  // Hold the real backing until simulated IN completion.
    return USBD_OK;
}

static void xfr(const uint8_t *apdu, size_t len, uint8_t body, uint16_t sw) {
    uint8_t request[64] = {PC_TO_RDR_XFRBLOCK};
    assert(!bulk_in && len <= sizeof(request) - CCID_CMD_HEADER_SIZE);
    request[6] = ++sequence;
    ccid_put_le32(request + 1, len);
    memcpy(request + CCID_CMD_HEADER_SIZE, apdu, len);
    assert(CCID_OutEvent(request, CCID_CMD_HEADER_SIZE + len) == USBD_OK);
    device_loop();
    assert(bulk_in && ccid_get_le32(bulk_in + 1) == body + 2u);
    const uint8_t *trailer = bulk_in + CCID_CMD_HEADER_SIZE + body;
    assert(trailer[0] == HI(sw) && trailer[1] == LO(sw));
}

static void finish_in(void) {
    assert(bulk_in);
    bulk_in = NULL;
    CCID_InFinished(0);
}

static uint8_t check_ping(USBD_HandleTypeDef *d, uint8_t *data, uint16_t len) {
    assert(checking_io && d == &usb_device && len == sizeof(CTAPHID_FRAME));
    CTAPHID_FRAME f;
    memcpy(&f, data, len);
    if (!refused) {
        assert(bulk_in && f.cid == 1 && f.init.cmd == CTAPHID_ERROR);
        assert(MSG_LEN(f) == 1 && f.init.data[0] == ERR_CHANNEL_BUSY);
        refused = true;
    } else {
        assert(!bulk_in && echoed < 4 && !memcmp(data, &ping[echoed], len));
        ++echoed;
    }
    return USBD_OK;
}

static void check_combined_io(void) {
    static const uint8_t select[] = {0, OATH_INS_SELECT, 4, 0, 7, 0xa0, 0, 0, 5, 0x27, 0x21, 1, 0};
    static const uint8_t list[] = {0, OATH_INS_LIST, 0, 0, 0};
    enum { BODY = 7 + HANDLE_LEN, PING_LEN = 57 + 3 * 59 };
    _Static_assert(PING_LEN > CTAPHID_INLINE_BUFSIZE, "PING must acquire the shared workspace");
    checking_io = true;
    assert(CCID_Init() == 0 && CTAPHID_Init(check_ping) == 0);

    // Keep SELECT in flight. A large PING must fail without changing its reply.
    xfr(select, sizeof(select), BODY, SW_NO_ERROR);
    uint8_t snapshot[CCID_CMD_HEADER_SIZE + BODY + 2];
    memcpy(snapshot, bulk_in, sizeof(snapshot));
    assert(snapshot[CCID_CMD_HEADER_SIZE] == OATH_TAG_VERSION);
    ping[0] = (CTAPHID_FRAME){.cid = 1, .init = {.cmd = CTAPHID_PING, .bcntl = PING_LEN}};
    assert(CTAPHID_OutEvent((uint8_t *)&ping[0]));
    device_loop();
    assert(refused && !memcmp(snapshot, bulk_in, sizeof(snapshot)));
    finish_in();

    // A different channel now owns a fragmented PING. LIST must be refused
    // until the echo completes, without losing the selected OATH applet.
    ping[0].cid = 2;
    memset(ping[0].init.data, 1, sizeof(ping[0].init.data));
    assert(CTAPHID_OutEvent((uint8_t *)&ping[0]));
    device_loop();
    assert(device_applet_session_owner() == DEVICE_APPLET_SESSION_CTAPHID);
    xfr(list, sizeof(list), 0, SW_ERR_NOT_PERSIST);
    finish_in();
    assert(!echoed && device_applet_session_owner() == DEVICE_APPLET_SESSION_CTAPHID);
    for (unsigned i = 1; i < 4; ++i) {
        ping[i].cid = 2;
        ping[i].cont.seq = i - 1;
        memset(ping[i].cont.data, i + 1, sizeof(ping[i].cont.data));
        assert(CTAPHID_OutEvent((uint8_t *)&ping[i]));
    }
    device_loop();
    assert(echoed == 4 && !CTAPHID_TxBusy() && device_applet_session_owner() == DEVICE_APPLET_SESSION_NONE);
    xfr(list, sizeof(list), 0, SW_NO_ERROR);
    finish_in();
    assert(apdu_session_can_preempt() && device_applet_session_reset(DEVICE_APPLET_SESSION_CCID) == 0);
    xfr(list, sizeof(list), 0, SW_FILE_NOT_FOUND);
    finish_in();
    assert(CTAPHID_Init(NULL) == 0 && CCID_Init() == 0);
    device_applet_session_clear();
    assert(apdu_session_can_preempt() && device_applet_session_owner() == DEVICE_APPLET_SESSION_NONE);
    checking_io = false;
}
