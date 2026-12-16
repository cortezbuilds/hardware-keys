// SPDX-License-Identifier: MPL-2.0
#include "presence.h"
#include "worker.h"
#include "mux.h"
#include <device.h>
#include <applet-scratch.h>
#include <applets/ctap/secret.h>
#include <memzero.h>
#include <pke.h>

#if ENABLE_NFC || ENABLE_IFACE_CCID || ENABLE_IFACE_CTAPHID || defined(BYPASS_USER_PRESENCE) || defined(TEST)
#error "Use the composite worker alone with the normal Core presence requirement"
#endif

_Static_assert(PKE_BUFFER_SIZE == MUX_CBOR_LIMIT, "Keep GetInfo and transport limits aligned");
bool core_dispatch(uint32_t token, const uint8_t *in, size_t n, uint8_t *out, size_t *written);
enum { CARD = 1, CBOR = 2, RESET = 3, POLL_MS = 5, STABLE_MS = 20, WAIT_MS = 30000 };

// The worker alone owns Core and calls the synchronous presence hook.
// Only the waiting token is published to the USB task.
static uint32_t active, waiting;
static uint8_t transport, previous;
static bool armed, asked;
_Static_assert(__atomic_always_lock_free(sizeof(waiting), 0), "Native token loads required");

bool presence_waiting(uint32_t token) {
    return token && __atomic_load_n(&waiting, __ATOMIC_ACQUIRE) == token && !worker_cancelled(token);
}

static bool live(void) {
    return active && device_usb_ready() && !worker_cancelled(active);
}

uint8_t wait_for_user_presence(uint8_t entry) {
    device_applet_session_owner_t owner = device_applet_session_owner();
    bool card = transport == CARD && entry == WAIT_ENTRY_CCID && owner == DEVICE_APPLET_SESSION_CCID;
    bool hid = transport == CBOR && entry == WAIT_ENTRY_CTAPHID && owner == DEVICE_APPLET_SESSION_CTAPHID;
    if ((!card && !hid) || asked || !live()) return USER_PRESENCE_CANCEL;

    asked = true;
    set_touch_result(TOUCH_NO);
    const uint32_t start = device_get_tick();
    uint32_t since = start;
    unsigned phase = 0, samples = 0;
    uint8_t result = USER_PRESENCE_TIMEOUT;
    __atomic_store_n(&waiting, active, __ATOMIC_RELEASE);
    start_blinking(0);
    // Each phase needs a stable level. A held press cannot count as a
    // fresh edge. A short pulse between samples never grants presence.
    for (unsigned poll = 0; poll < WAIT_MS / POLL_MS; ++poll) {
        if (!live()) {
            result = USER_PRESENCE_CANCEL;
            break;
        }
        bool down = link_pressed();
        uint32_t now = device_get_tick();
        if (now - start >= WAIT_MS) break;
        if (down != (phase == 1)) {
            samples = 0;
        } else {
            if (samples == 0) since = now;
            ++samples;
            if (samples >= 3 && now - since >= STABLE_MS) {
                if (++phase == 3) {
                    result = live() ? USER_PRESENCE_OK : USER_PRESENCE_CANCEL;
                    break;
                }
                samples = 0;
            }
        }
        device_delay(POLL_MS);
    }
    __atomic_store_n(&waiting, 0, __ATOMIC_RELEASE);
    set_touch_result(TOUCH_NO);
    stop_blinking();
    return result;
}

static void revoke(void) {
    device_applet_session_clear();
    // Core poweroff intentionally preserves CTAP cursors and PIN tokens.
    // Revoke them explicitly without resetting retries or writing storage.
    ctap_deselect();
    cp_stop_using_pin_uv_auth_token();
    ctap_kh_cache_reset();
    memzero(&applet_session_scratch, sizeof(applet_session_scratch));
    if (shared_io_buffer) memzero(shared_io_buffer, APDU_COMMAND_BUFFER_SIZE);
    set_touch_result(TOUCH_NO);
    stop_blinking();
}

bool presence_dispatch(uint32_t token, const uint8_t *in, size_t n, uint8_t *out, size_t *written) {
    if (!token || active || !in || !n || !out || !written) return false;
    *written = 0;
    bool reset = n == 1 && in[0] == RESET;
    // A real operation on the other interface ends the prior session.
    // Busy replies and transport-only messages never reach this worker.
    if (reset || (armed && previous && in[0] != previous)) {
        previous = 0;
        armed = false;
        revoke();
        if (worker_cancelled(token) || pke_buffer_clear() || !apdu_session_can_preempt() ||
            cp_initialize(true) || worker_cancelled(token)) return false;
        armed = true;
        if (reset) return true;
    }
    if (!armed) return false;
    previous = in[0];
    active = token;
    transport = in[0];
    asked = false;
    bool ok = live() && core_dispatch(token, in, n, out, written) && live();
    active = 0;
    transport = 0;
    if (!ok) {
        armed = false;
        *written = 0;
        revoke();
    }
    return ok;
}
