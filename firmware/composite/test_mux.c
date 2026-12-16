// SPDX-License-Identifier: MPL-2.0
// Deterministic clock, mailbox and endpoint doubles. Real protocol engine.
#include "mux.h"
#include "worker.h"
#include <assert.h>
#include <string.h>

static struct {
    uint8_t bytes[MUX_CARD_REPLY];
    size_t n;
} card, hid;

static uint32_t now, next, active, channel;
static uint8_t job;
static bool complete, cancelled, failed, waiting;

bool link_send(uint8_t ep, const uint8_t *p, size_t n) {
    if (ep == 0x81) {
        assert(!card.n && n >= 10 && n <= MUX_CARD_REPLY);
        assert(n == 10u + p[1] + p[2] * 256u && !p[3] && !p[4]);
        card.n = n;
        memcpy(card.bytes, p, n);
    } else {
        assert(ep == 0x82 && !hid.n && n == 64);
        hid.n = n;
        memcpy(hid.bytes, p, n);
    }
    return true;
}

bool presence_waiting(uint32_t token) {
    assert(token && token == active);
    return waiting;
}

uint32_t worker_submit(const uint8_t *p, size_t n, uint32_t timeout) {
    assert(timeout && timeout <= WORKER_TIMEOUT_MS);
    if (active) {
        assert(cancelled && p[0] == 3);
        return 0;
    }
    job = p[0];
    assert((job == 3 && n == 1) || (job == 1 && n >= 5 && n <= 262) ||
           (job == 2 && n == 2 && p[1] == 4));
    complete = cancelled = false;
    return active = ++next;
}

bool worker_cancel(uint32_t token) {
    assert(token);
    if (token != active) return false;
    cancelled = true;
    return true;
}

enum worker_result worker_collect(uint32_t token, uint8_t *p, size_t limit, size_t *written) {
    assert(active == token && !cancelled);
    if (!complete) return WORKER_PENDING;
    active = 0;
    *written = job == 1 ? 2 : job == 2 ? 120 : 0;
    assert(*written <= limit);
    for (size_t i = 0; i < *written; ++i) p[i] = (uint8_t)i;
    return failed ? WORKER_FAILED : WORKER_OK;
}

static void finish(void) {
    assert(active && !cancelled);
    complete = true;
    mux_poll(now);
    assert(!active || job == 3);
}

static void clear(void) {
    mux_poll(now);
    assert(job == 3);
    finish();
}

static void card_done(uint8_t seq, uint8_t status, uint8_t error) {
    assert(card.n && card.bytes[6] == seq && card.bytes[7] == status && card.bytes[8] == error);
    card.n = 0;
    mux_sent(0x81);
}

static void hid_done(uint8_t cmd, uint8_t first) {
    assert(hid.n && hid.bytes[4] == cmd && hid.bytes[cmd & 0x80 ? 7 : 5] == first);
    hid.n = 0;
    mux_sent(0x82);
}

static void send_hid(uint32_t cid, uint8_t cmd, uint16_t n, uint8_t first) {
    uint8_t raw[64] = {cid >> 24, cid >> 16, cid >> 8, cid, cmd, n >> 8, n, first};
    if (!(cmd & 0x80)) raw[5] = first;
    mux_rx(2, raw, sizeof(raw), now);
}

static void init(void) {
    send_hid(UINT32_MAX, 0x86, 8, 77);
    assert(hid.bytes[6] == 17 && hid.bytes[19] == 2 && hid.bytes[23] == 0x0c);
    assert(hid.bytes[18] == ++channel);
    hid_done(0x86, 77);
}

static void send_card(uint8_t cmd, uint8_t seq) {
    uint8_t raw[14] = {cmd, [6] = seq};
    if (cmd == 0x6f) raw[1] = 4;
    mux_rx(1, raw, 10 + raw[1], now);
}

static void fragments(void) {
    now = UINT32_MAX - 100;
    send_hid(channel, 0x81, 117, 5);
    send_card(0x6f, 90);
    card_done(90, 0x40, 0xe0);
    now += 799;
    send_hid(channel, 0, 0, 42);
    send_hid(channel, 1, 0, 43);
    hid_done(0x81, 5);
    hid_done(0, 42);
    hid_done(1, 43);
    send_hid(channel, 0x81, 120, 0);
    send_hid(channel, 1, 0, 0);
    hid_done(0xbf, 4);
    clear();
    now = UINT32_MAX - 100;
    send_hid(channel, 0x81, 120, 0);
    now += 800;
    mux_poll(now);
    hid_done(0xbf, 5);
    clear();
    send_hid(channel, 0x81, MUX_CBOR_LIMIT + 1, 0);
    hid_done(0xbf, 3);
    send_hid(channel, 0x83, 1, 0);
    hid_done(0xbf, 1);

    uint8_t part[64] = {0x6f, 60, [6] = 19, [14] = 55};
    mux_rx(1, part, 64, now);
    send_hid(channel, 0x90, 1, 4);
    hid_done(0xbf, 6);
    mux_rx(1, part + 1, 6, now);
    finish();
    card_done(19, 0, 0);
    mux_rx(1, part, 64, now);
    now += 800;
    mux_poll(now);
    card_done(19, 0x40, 0xfe);
    clear();
    // The tail is itself a valid power command. It belongs to the expired
    // request and must neither power the card off nor submit anything.
    send_card(0x63, 24);
    assert(!card.n && !active);
    send_card(0x65, 25);
    card_done(25, 0, 0);

    // Competing fragmented card transfer while the HID operation runs.
    send_hid(channel, 0x90, 1, 4);
    part[1] = 68;
    mux_rx(1, part, 64, now);
    card_done(19, 0x40, 0xe0);
    finish();
    hid_done(0x90, 0);
    hid_done(0, 57);
    hid_done(1, 116);
    send_card(0x6f, 27);
    assert(!card.n && !active);
    send_card(0x65, 28);
    card_done(28, 0, 0);
}

static void cancellation(void) {
    now = UINT32_MAX - 50;
    send_hid(channel, 0x90, 1, 4);
    assert(job == 2);
    now += 100;
    mux_poll(now);
    hid_done(0xbb, 1);
    waiting = true;
    now += 100;
    mux_poll(now);
    send_hid(channel + 1, 0x91, 0, 0);
    send_hid(channel, 0x91, 1, 0);
    assert(!cancelled && !mux_abort(5, now));
    send_hid(channel, 0x91, 0, 0);
    assert(cancelled);
    hid_done(0xbb, 2);
    hid_done(0x90, 0x2d);
    mux_poll(now);
    send_card(0x6f, 8);
    card_done(8, 0x40, 0xe0);
    active = 0; // Late callback has finally relinquished the mailbox.
    waiting = false;
    clear();

    send_hid(channel, 0x90, 1, 4);
    finish();
    send_hid(channel, 0x91, 0, 0); // No effect on committed reply.
    hid_done(0x90, 0);
    hid_done(0, 57);
    hid_done(1, 116);
    assert(!hid.n && !active);

    send_card(0x6f, 11);
    now += 250;
    mux_poll(now);
    assert(mux_abort(9, now) && cancelled);
    card_done(11, 0x80, 1);
    send_card(0x72, 10);
    card_done(10, 0x40, 0xff);
    send_card(0x72, 9);
    card_done(9, 0, 0);
    active = 0;
    clear();
    send_card(0x72, 12); // Bulk callback arrives before the control callback.
    assert(!card.n && mux_abort(12, now));
    card_done(12, 0, 0);
    clear();

    for (unsigned first = 0; first < 2; ++first) {
        now = UINT32_MAX - 3;
        if (first) assert(mux_abort(13, now));
        else send_card(0x72, 13);
        clear();
        now += 799;
        send_hid(channel, 0x81, 1, 4);
        hid_done(0xbf, 6);
        now++;
        if (first) {
            send_card(0x72, 13);
            card_done(13, 0x41, 0xff);
        } else {
            assert(!mux_abort(13, now));
        }
        send_hid(channel, 0x81, 1, 4);
        hid_done(0x81, 4);
        send_card(0x62, 14);
        card_done(14, 0, 0);
    }
}

int main(void) {
    mux_mount();
    send_card(0x62, 1);
    card_done(1, 0x41, 0xe0);
    clear();
    send_card(0x62, 2);
    card_done(2, 0, 0);
    init();
    fragments();
    cancellation();

    send_card(0x6f, 3);
    now += 45000;
    mux_poll(now);
    assert(cancelled);
    card_done(3, 0x40, 0xfe);
    active = 0;
    clear();
    send_card(0x6f, 4);
    mux_reset();
    mux_mount();
    assert(cancelled);
    mux_poll(now);
    active = 0;
    clear();
    assert(!hid.n && !card.n);
    send_hid(channel, 0x90, 1, 4);
    hid_done(0xbf, 11);
    init();

    // A failed reset leaves even subsequent mounts closed to work.
    mux_reset();
    failed = true;
    clear();
    mux_mount();
    mux_poll(now);
    send_card(0x62, 5);
    card_done(5, 0x41, 0xe0);
    assert(!active);
}
