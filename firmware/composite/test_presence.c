// SPDX-License-Identifier: MPL-2.0
// Isolated worker callback tests. All Core entry points, inputs and time are synthetic.
#include "presence.h"
#include "worker.h"
#include <assert.h>
#include <device.h>
#include <applet-scratch.h>
#include <applets/ctap/secret.h>
#include <memzero.h>
#include <pke.h>

enum script { PRESS, MISS, HELD, EARLY, GLITCH, STUCK, CANCEL, DETACH, LATE };
static enum script script;
static uint32_t token, tick;
static unsigned sample, resets;
static uint8_t touch;
static device_applet_session_owner_t owner;
static bool cancelled, online, lit, rotate_fail;
static bool authorized, more, cached;
static uint8_t buffer[APDU_COMMAND_BUFFER_SIZE];
uint8_t *shared_io_buffer = buffer;
applet_session_scratch_t applet_session_scratch;

void memzero(void *p, size_t n) { memset(p, 0, n); }
int pke_buffer_clear(void) { return 0; }
int apdu_session_can_preempt(void) { return !owner; }
void set_touch_result(uint8_t result) { touch = result; }
device_applet_session_owner_t device_applet_session_owner(void) { return owner; }
void device_applet_session_clear(void) { owner = DEVICE_APPLET_SESSION_NONE; }
void cp_stop_using_pin_uv_auth_token(void) { authorized = false; }
void ctap_deselect(void) { more = false; }
void ctap_kh_cache_reset(void) { cached = false; }
int cp_initialize(bool force) {
    assert(force && !authorized && !more && !cached);
    ++resets;
    return rotate_fail ? -1 : 0;
}
uint8_t device_usb_ready(void) { return online; }
bool worker_cancelled(uint32_t t) { return cancelled || token != t; }
uint32_t device_get_tick(void) { return tick; }
void device_delay(int ms) { assert(ms == 5); tick += ms; }
void start_blinking_interval(uint8_t sec, uint32_t interval) {
    assert(!lit && sec == 0 && interval);
    lit = true;
}
void stop_blinking(void) { lit = false; }

bool link_pressed(void) {
    assert(lit && presence_waiting(token));
    assert(!presence_waiting(0) && !presence_waiting(token - 1));
    unsigned i = sample++;
    if (i == 6) {
        // A nested waiter cannot consume this request's press.
        assert(wait_for_user_presence(owner == DEVICE_APPLET_SESSION_CCID ?
               WAIT_ENTRY_CCID : WAIT_ENTRY_CTAPHID) == USER_PRESENCE_CANCEL);
        assert(presence_waiting(token));
    }
    if (script == MISS) return false;
    if (script == HELD) return true;
    if (script == EARLY) return i < 10;
    if (script == GLITCH) return i == 7;
    if (script == STUCK) return i >= 6;
    if (script == CANCEL && i == 8) cancelled = true;
    if (script == DETACH && i == 8) online = false;
    if (script == LATE && i == 16) cancelled = true; // final release sample
    return i >= 6 && i < 12;
}

bool core_dispatch(uint32_t t, const uint8_t *in, size_t n, uint8_t *out, size_t *written) {
    assert(t == token && n == 2);
    owner = in[0] == 1 ? DEVICE_APPLET_SESSION_CCID : DEVICE_APPLET_SESSION_CTAPHID;
    uint8_t entry = in[0] == 1 ? WAIT_ENTRY_CCID : WAIT_ENTRY_CTAPHID;
    assert(wait_for_user_presence(entry ^ 1) == USER_PRESENCE_CANCEL);
    out[0] = wait_for_user_presence(entry);
    assert(wait_for_user_presence(entry) == USER_PRESENCE_CANCEL);
    assert(!presence_waiting(token) && !touch && !lit);
    *written = 1;
    return true;
}

static void reset(bool fail) {
    size_t written = 1;
    uint8_t reply;
    authorized = cached = more = true;
    touch = TOUCH_SHORT;
    rotate_fail = fail;
    unsigned before = resets;
    cancelled = false;
    online = false;
    memset(buffer, 1, sizeof(buffer));
    memset(&applet_session_scratch, 1, sizeof(applet_session_scratch));
    assert(presence_dispatch(++token, (uint8_t[]){3}, 1, &reply, &written) == !fail);
    assert(!written && !touch && !lit && !owner && resets == before + 1);
    assert(!authorized && !cached && !more && !presence_waiting(token));
    for (size_t i = 0; i < sizeof(buffer); ++i) assert(!buffer[i]);
    for (size_t i = 0; i < sizeof(applet_session_scratch); ++i)
        assert(!((uint8_t *)&applet_session_scratch)[i]);
}

static void run(enum script scenario, uint8_t lane, uint8_t expect) {
    size_t written;
    uint8_t out;
    script = scenario;
    sample = 0;
    tick = UINT32_MAX - 40;
    touch = TOUCH_SHORT; // pre-existing Core state must be ignored
    online = true;
    cancelled = false;
    bool ok = presence_dispatch(++token, (uint8_t[]){lane, 0}, 2, &out, &written);
    if (expect == USER_PRESENCE_CANCEL) {
        assert(!ok && !written && sample < 20);
        reset(false);
    } else {
        assert(ok && written == 1 && out == expect);
        assert(tick < 30000);
        if (expect == USER_PRESENCE_TIMEOUT) assert(sample == 6000);
        else assert(sample == 17);
    }
}

static void blocked(void) {
    size_t written = 1;
    uint8_t out;
    online = true;
    assert(!presence_dispatch(++token, (uint8_t[]){1, 0}, 2, &out, &written));
    assert(!written && !presence_waiting(token));
}

int main(void) {
    blocked();
    reset(true);
    blocked();
    reset(false);
    run(PRESS, 2, USER_PRESENCE_OK);
    rotate_fail = true;
    authorized = cached = more = true;
    blocked();  // Switching to CCID fails while rotating token material.
    assert(!authorized && !cached && !more);
    rotate_fail = false;
    blocked();  // No implicit rearming after the failed switch.
    reset(false);
    for (uint8_t lane = 1; lane <= 2; ++lane) {
        run(PRESS, lane, USER_PRESENCE_OK);
        for (int s = MISS; s <= STUCK; ++s) run(s, lane, USER_PRESENCE_TIMEOUT);
        for (int s = CANCEL; s <= LATE; ++s) run(s, lane, USER_PRESENCE_CANCEL);
        run(PRESS, lane, USER_PRESENCE_OK);
    }
}
