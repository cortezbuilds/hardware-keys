// SPDX-License-Identifier: MPL-2.0
// USB task owns all state below. Core state is touched only on the worker.
#include "mux.h"
#include "worker.h"
#include <string.h>

enum {
    CARD = 1, HID = 2, CLEAR = 3, CARD_IN = 0x81, HID_IN = 0x82,
    FRAGMENT_MS = 800, JOB_MS = 45000, EXTEND_MS = 250, KEEP_MS = 100,
    BLOCK = 0x80, SLOT = 0x81, PARAMS = 0x82, HEADER = 10,
    SET_PARAMS = 0x61, POWER_ON = 0x62, POWER_OFF = 0x63, STATUS = 0x65,
    GET_PARAMS = 0x6c, RESET_PARAMS = 0x6d, XFR = 0x6f, ABORT = 0x72,
    SLOT_BUSY = 0xe0, HARDWARE = 0xfb, MUTE = 0xfe, ABORTED = 0xff,
    PING = 0x81, INIT = 0x86, CBOR = 0x90, CANCEL = 0x91, KEEPALIVE = 0xbb, ERROR = 0xbf,
    BAD_CMD = 1, BAD_LEN = 3, BAD_SEQ = 4, TIMEOUT = 5, BUSY = 6, BAD_CID = 11,
};
_Static_assert(MUX_CBOR_LIMIT + 1 <= WORKER_CAPACITY, "worker payload");

static struct {
    enum { IDLE, PARTIAL, RUNNING, SENDING, FINAL } phase;
    uint8_t lane, command, seq;
    uint32_t token, cid, start, stamp;
    size_t size, offset;
    uint8_t buf[HEADER + WORKER_CAPACITY];
} op;

static struct {
    bool mounted, powered, card_in, hid_in, repower;
    enum { NONE, CONTROL, BULK, PAIRED } abort;
    uint8_t seq;
    uint32_t cid, abort_at;
    size_t discard;
} bus;

static uint32_t allocated; // Never reuse a previous connection's channel in this boot.
static bool dirty, fault;
static uint32_t reset_token;

static void wipe(void *dst, size_t n) {
    volatile uint8_t *p = dst;
    while (n--) *p++ = 0;
}

static void drop(void) {
    if (op.phase == RUNNING) worker_cancel(op.token);
    wipe(&op, sizeof(op));
    dirty = true;
}

void mux_reset(void) {
    drop();
    memset(&bus, 0, sizeof(bus));
}

void mux_mount(void) {
    mux_reset();
    bus.mounted = true;
}

// Repeated detach during cleanup cannot admit a second operation. If the
// old callback has not returned, the mailbox refuses even this barrier.
static void cleanup(void) {
    if (!dirty || fault) return;
    if (!reset_token) {
        uint8_t command = CLEAR;
        reset_token = worker_submit(&command, 1, 2000);
        return;
    }
    uint8_t byte = 0;
    size_t n = 0;
    enum worker_result rc = worker_collect(reset_token, &byte, 1, &n);
    if (rc == WORKER_PENDING) return;
    if (rc != WORKER_OK || n != 0) fault = true;
    reset_token = 0;
    dirty = fault;
}

static bool send_in(uint8_t ep, const uint8_t *data, size_t n) {
    bool *pending = ep == CARD_IN ? &bus.card_in : &bus.hid_in;
    if (*pending || !link_send(ep, data, n)) return false;
    *pending = true;
    return true;
}

static void encode(uint8_t *p, uint32_t cid) {
    p[0] = cid >> 24;
    p[1] = cid >> 16;
    p[2] = cid >> 8;
    p[3] = cid;
}

static bool signal_hid(uint32_t cid, uint8_t cmd, uint8_t code) {
    uint8_t frame[64] = {[4] = cmd, [6] = 1, [7] = code};
    encode(frame, cid);
    return send_in(HID_IN, frame, sizeof(frame));
}

// Auxiliary replies never consume or overwrite the owner's response.
static void card_error(uint8_t type, uint8_t slot, uint8_t seq, uint8_t code) {
    uint8_t frame[HEADER] = {type, [5] = slot, seq, 0x40 | (slot ? 2 : !bus.powered), code};
    send_in(CARD_IN, frame, sizeof(frame));
}

static void flush(void) {
    if (bus.abort == PAIRED) {
        uint8_t ack[HEADER] = {SLOT, [6] = bus.seq, !bus.powered};
        if (send_in(CARD_IN, ack, sizeof(ack))) bus.abort = NONE;
    }
    if (op.phase != SENDING) return;
    if (op.lane == CARD) {
        if (send_in(CARD_IN, op.buf, HEADER + op.size)) op.phase = FINAL;
        return;
    }
    if (bus.hid_in) return;
    uint8_t frame[64] = {0};
    encode(frame, op.cid);
    size_t header = op.offset ? 5 : 7;
    frame[4] = op.offset ? op.seq : op.command;
    if (!op.offset) {
        frame[5] = op.size >> 8;
        frame[6] = op.size;
    }
    size_t count = op.size - op.offset;
    if (count > sizeof(frame) - header) count = sizeof(frame) - header;
    memcpy(frame + header, op.buf + op.offset, count);
    bool sent = send_in(HID_IN, frame, sizeof(frame));
    wipe(frame, sizeof(frame));
    if (!sent) return;
    if (op.offset) ++op.seq;
    op.offset += count;
    if (op.offset == op.size) op.phase = FINAL;
}

void mux_sent(uint8_t ep) {
    if (!bus.mounted || (ep != CARD_IN && ep != HID_IN)) return;
    bool *pending = ep == CARD_IN ? &bus.card_in : &bus.hid_in;
    if (!*pending) return;
    *pending = false;
    if (op.phase == FINAL && ep == (0x80 | op.lane)) wipe(&op, sizeof(op));
    flush();
}

static void hid_reply(uint32_t cid, uint8_t cmd, size_t bytes) {
    op.lane = HID;
    op.cid = cid;
    op.command = cmd;
    op.seq = 0;
    op.offset = 0;
    op.size = bytes;
    op.phase = SENDING;
}

static void start_job(uint32_t now) {
    op.token = worker_submit(op.buf, op.size + 1, JOB_MS);
    wipe(op.buf, sizeof(op.buf));
    op.start = op.stamp = now;
    op.phase = RUNNING;
    // A refused submission has no token and will fail in service().
}

// A valid long command can lose admission at the first packet. Consume
// the rest as opaque data, even if the worker has since become available.
// A short packet or a matching control abort terminates this bulk message.
static void drain(size_t count, size_t remaining) {
    bus.discard = count == 64 && remaining > count ? remaining - count : 0;
}

static void fail_job(bool timeout) {
    uint8_t lane = op.lane, seq = op.seq;
    uint32_t cid = op.cid;
    if (lane == CARD && op.phase == PARTIAL)
        bus.discard = HEADER + op.size - op.offset;
    drop();
    if (lane == CARD) {
        op.lane = CARD;
        op.buf[0] = BLOCK;
        op.buf[6] = seq;
        op.buf[7] = 0x40;
        op.buf[8] = timeout ? MUTE : HARDWARE;
        op.phase = SENDING;
    } else {
        op.buf[0] = timeout ? TIMEOUT : 0x7f;
        hid_reply(cid, ERROR, 1);
    }
}

static void service(uint32_t now) {
    if (op.phase == PARTIAL && now - op.stamp >= FRAGMENT_MS) {
        fail_job(true);
        return;
    }
    if (op.phase != RUNNING) return;
    bool card = op.lane == CARD;
    size_t n = 0;
    if (!op.token || now - op.start >= JOB_MS) {
        fail_job(op.token != 0);
        return;
    }
    enum worker_result rc = worker_collect(op.token, op.buf + (card ? HEADER : 0), WORKER_CAPACITY, &n);
    if (rc == WORKER_PENDING) {
        if (card && now - op.stamp >= EXTEND_MS) {
            uint8_t ext[HEADER] = {BLOCK, [6] = op.seq, 0x80, 1};
            if (send_in(CARD_IN, ext, sizeof(ext))) op.stamp = now;
        }
        if (!card && now - op.stamp >= KEEP_MS &&
            signal_hid(op.cid, KEEPALIVE, presence_waiting(op.token) ? 2 : 1)) op.stamp = now;
        return;
    }
    if (rc != WORKER_OK || !n || n > WORKER_CAPACITY ||
        (card && (n < 2 || n > MUX_CARD_REPLY - HEADER))) {
        fail_job(false);
        return;
    }
    if (card) {
        op.buf[0] = BLOCK;
        op.buf[1] = n;
        op.buf[2] = n >> 8;
        op.buf[6] = op.seq;
        op.size = n;
        op.phase = SENDING;
    } else {
        hid_reply(op.cid, CBOR, n);
    }
}

// A lost half must not reserve both lanes forever. Require a new power
// command before accepting more aborts, so a late half cannot pair up.
static void expire_abort(uint32_t now) {
    if ((bus.abort == CONTROL || bus.abort == BULK) && now - bus.abort_at >= FRAGMENT_MS) {
        bus.abort = NONE;
        bus.repower = true;
        bus.powered = false;
    }
}

void mux_poll(uint32_t now) {
    expire_abort(now);
    if (bus.mounted) {
        service(now);
        flush();
    }
    cleanup();
}

// CCID 1.10 section 5.3.1. The abort pair shares its own bSeq, independent
// of the XfrBlock sequence. Accept either callback first.
static bool abort_part(uint8_t seq, bool control, uint32_t now) {
    expire_abort(now);
    if (bus.repower || !bus.mounted || op.lane == HID || bus.abort == PAIRED) return false;
    if (control) bus.discard = 0;
    if (bus.abort == NONE) {
        bus.abort = control ? CONTROL : BULK;
        bus.seq = seq;
        bus.abort_at = now;
        drop();
    } else {
        if (bus.seq != seq) return false;
        if ((bus.abort == CONTROL) != control) bus.abort = PAIRED;
    }
    flush();
    return true;
}

bool mux_abort(uint8_t sequence, uint32_t now) {
    return abort_part(sequence, true, now);
}

static uint8_t response_type(uint8_t cmd) {
    if (cmd == POWER_ON || cmd == XFR || cmd == 0x69) return BLOCK;
    if (cmd == GET_PARAMS || cmd == SET_PARAMS || cmd == RESET_PARAMS) return PARAMS;
    if (cmd == 0x6b) return 0x83;
    if (cmd == 0x73) return 0x84;
    return SLOT;
}

static int card_dispatch(uint32_t now) {
    static const uint8_t atr[] = {0x3b, 0x80, 1, 0x81};
    static const uint8_t t1[] = {0x11, 0x10, 0, 0x4d, 0, 32, 0};
    uint8_t *p = op.buf, *body = p + HEADER, cmd = p[0];
    if (cmd != XFR && cmd != SET_PARAMS && op.size) return 1;
    if (cmd != POWER_ON && cmd != SET_PARAMS && p[7]) return 7;
    if (p[8] || p[9]) return p[8] ? 8 : 9;
    switch (cmd) {
    case POWER_ON:
        if (p[7] > 3) return 7;
        if (bus.powered) dirty = true;
        bus.repower = false;
        bus.powered = true;
        memcpy(body, atr, sizeof(atr));
        op.size = sizeof(atr);
        break;
    case POWER_OFF:
        bus.powered = false;
        dirty = true;
        break;
    case STATUS:
        break;
    case SET_PARAMS:
    case GET_PARAMS:
    case RESET_PARAMS:
        if (!bus.powered) return MUTE;
        if (cmd == SET_PARAMS) {
            if (op.size != sizeof(t1)) return 1;
            if (p[7] != 1 || memcmp(body, t1, sizeof(t1))) return 7;
        }
        memcpy(body, t1, sizeof(t1));
        op.size = sizeof(t1);
        p[9] = 1;
        break;
    case XFR:
        if (!bus.powered) return MUTE;
        if (op.size < 4 || (op.size > 5 &&
            (!body[4] || (op.size != 5u + body[4] && op.size != 6u + body[4])))) return 1;
        memmove(p + 1, body, op.size);
        p[0] = CARD;
        start_job(now);
        return -1;
    default:
        return 0; // CMD_NOT_SUPPORTED
    }
    p[0] = response_type(cmd);
    p[1] = op.size;
    p[7] = !bus.powered;
    op.phase = SENDING;
    return -1;
}

static void card_rx(const uint8_t *p, size_t n, uint32_t now) {
    if (bus.discard) {
        drain(n, bus.discard);
        return;
    }
    bool cont = op.phase == PARTIAL && op.lane == CARD;
    if (!cont) {
        if (n < HEADER) {
            if (n && op.phase == IDLE) dirty = true;
            return; // Optional ZLP or no safe header to echo.
        }
        uint8_t type = response_type(p[0]), seq = p[6];
        size_t length = p[1] | ((size_t)p[2] << 8);
        bool invalid = p[3] || p[4] || length > MUX_CARD_COMMAND - HEADER;
        drain(n, invalid ? SIZE_MAX : HEADER + length);
        if (p[5]) {
            card_error(type, p[5], seq, 5);
            return;
        }
        if (p[0] == ABORT && n == HEADER && !(p[1] | p[2] | p[3] | p[4] | p[7] | p[8] | p[9])) {
            if (!abort_part(seq, false, now)) card_error(SLOT, 0, seq, ABORTED);
            return;
        }
        if (bus.abort || op.phase != IDLE || dirty || bus.card_in) {
            card_error(type, 0, seq, bus.abort ? ABORTED : SLOT_BUSY);
            return;
        }
        op.lane = CARD;
        op.command = p[0];
        op.seq = seq;
        if (invalid) goto bad_length;
        bus.discard = 0;
        op.size = length;
    }
    if (n > HEADER + op.size - op.offset) {
        drain(n, SIZE_MAX);
        goto bad_length;
    }
    if (n) memcpy(op.buf + op.offset, p, n);
    op.offset += n;
    if (op.offset < HEADER + op.size) {
        if (n != 64) goto bad_length;
        op.stamp = now;
        op.phase = PARTIAL;
        return;
    }
    int error = card_dispatch(now);
    if (error < 0) return;
    card_error(response_type(op.command), 0, op.seq, error);
    if (error == MUTE) wipe(&op, sizeof(op)); // Inactive slot, no session touched.
    else drop();
    return;
bad_length:
    card_error(response_type(op.command), 0, op.seq, 1);
    drop();
}

static void initialize(uint32_t cid, const uint8_t *nonce) {
    if (cid == UINT32_MAX && allocated == UINT32_MAX - 1) {
        signal_hid(cid, ERROR, 0x7f);
        return;
    }
    if (bus.cid) drop();
    if (cid == UINT32_MAX) bus.cid = ++allocated;
    memcpy(op.buf, nonce, 8);
    encode(op.buf + 8, bus.cid);
    op.buf[12] = 2;
    op.buf[16] = 0x0c; // CTAP2 CBOR, no MSG. Lab version 0.0.0.
    hid_reply(cid, INIT, 17);
}

static void hid_rx(const uint8_t *p, uint32_t now) {
    uint32_t cid = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    uint8_t cmd = p[4];
    size_t n = ((size_t)p[5] << 8) | p[6];
    bool own = cid && cid == bus.cid;
    if (cmd == CANCEL) {
        if (own && !n && op.lane == HID && op.phase == RUNNING) {
            drop();
            op.buf[0] = 0x2d; // CTAP2_ERR_KEEPALIVE_CANCEL for the original request.
            hid_reply(cid, CBOR, 1);
        }
        return;
    }
    if (!(cmd & 0x80)) {
        if (!own || op.phase != PARTIAL || op.lane != HID) return;
        if (cmd != op.seq++) {
            drop();
            signal_hid(cid, ERROR, BAD_SEQ);
            return;
        }
    } else {
        bool sync = own && cmd == INIT && n == 8 && op.lane == HID;
        if (!cid || (cid == UINT32_MAX && cmd != INIT)) {
            signal_hid(cid, ERROR, BAD_CID);
            return;
        }
        if (!sync && (dirty || bus.abort || op.phase != IDLE || bus.hid_in)) {
            signal_hid(cid, ERROR, BUSY);
            return;
        }
        if (!own && cid != UINT32_MAX) {
            signal_hid(cid, ERROR, BAD_CID);
            return;
        }
        if (cmd == INIT) {
            if (n == 8) initialize(cid, p + 7);
            else signal_hid(cid, ERROR, BAD_LEN);
            return;
        }
        if (cmd != CBOR && cmd != PING) {
            signal_hid(cid, ERROR, BAD_CMD);
            return;
        }
        if (n > MUX_CBOR_LIMIT || (cmd == CBOR && !n)) {
            signal_hid(cid, ERROR, BAD_LEN);
            return;
        }
        op.lane = HID;
        op.command = cmd;
        op.size = n;
        op.cid = cid;
    }
    size_t header = (cmd & 0x80) ? 7 : 5;
    size_t count = op.size - op.offset;
    if (count > 64 - header) count = 64 - header;
    memcpy(op.buf + 1 + op.offset, p + header, count);
    op.offset += count;
    if (op.offset < op.size) {
        op.phase = PARTIAL;
        op.stamp = now;
    } else if (op.command == PING) {
        memmove(op.buf, op.buf + 1, op.size);
        hid_reply(cid, PING, op.size);
    } else {
        op.buf[0] = HID;
        start_job(now);
    }
}

void mux_rx(uint8_t ep, const uint8_t *packet, size_t n, uint32_t now) {
    if (!bus.mounted || n > 64 || (!packet && n)) return;
    if (op.phase == PARTIAL && now - op.stamp >= FRAGMENT_MS) {
        fail_job(true);
        flush();
    }
    expire_abort(now);
    if (ep == CARD) card_rx(packet, n, now);
    if (ep == HID && n == 64) hid_rx(packet, now);
    flush();
}
