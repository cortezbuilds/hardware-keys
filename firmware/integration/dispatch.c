// SPDX-License-Identifier: MPL-2.0
// Internal worker messages only. The probe has no transport producer.
#include "worker.h"
#include "apdu.h"
#include "ctap.h"
#include "device.h"
#include "memzero.h"
#include <string.h>

enum { CARD = 1, CBOR = 2 };

static bool card(uint32_t token, const uint8_t *input, size_t n,
                 uint8_t *output, size_t *written) {
    uint8_t payload[APDU_INCOMING_DATA_SIZE];
    CAPDU command = {.data = payload};
    RAPDU reply = {.data = output};
    _Static_assert(APDU_COMMAND_BUFFER_SIZE + 2 <= WORKER_CAPACITY, "card response");
    if (n > APDU_COMMAND_BUFFER_SIZE ||
        acquire_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID)) return false;
    bool ok = false;
    device_applet_session_prepare(DEVICE_APPLET_SESSION_CCID);
    if (!build_capdu(&command, input, n) && !worker_cancelled(token)) {
        process_apdu_from(&command, &reply, APDU_TRANSPORT_CCID);
        if (reply.len <= APDU_COMMAND_BUFFER_SIZE && !worker_cancelled(token)) {
            output[reply.len] = HI(reply.sw);
            output[reply.len + 1] = LO(reply.sw);
            *written = reply.len + 2;
            ok = true;
        }
    }
    memzero(payload, sizeof(payload));
    release_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID);
    return ok;
}

struct request {
    uint32_t token;
    const uint8_t *bytes;
    size_t len;
};

static int cancelled(void *ctx) {
    return worker_cancelled(((struct request *)ctx)->token);
}

static int read_cbor(void *ctx, size_t off, uint8_t *dst, size_t len) {
    struct request *req = ctx;
    if (off > req->len || len > req->len - off || cancelled(ctx)) return -1;
    memcpy(dst, req->bytes + off, len);
    return 0;
}

static bool cbor(uint32_t token, const uint8_t *input, size_t n,
                 uint8_t *output, size_t *written) {
    if (n > CTAP_MAX_REQUEST_SIZE || device_applet_session_acquire(DEVICE_APPLET_SESSION_CTAPHID))
        return false;
    struct request req = {token, input, n};
    ctap_req_src_t source = {.ctx = &req, .len = n, .read = read_cbor, .cancelled = cancelled};
    CTAPHID_TxSource reply = {0};
    uint8_t scratch[WORKER_CAPACITY] = {0};
    int rc = ctap_process_cbor_stream_source_with_src(&source, scratch, sizeof(scratch), &reply,
                                                      CTAP_SRC_HID);
    bool ok = rc == 1 && reply.read && reply.total_len && reply.total_len <= WORKER_CAPACITY;
    size_t total = 0;
    while (ok && total < reply.total_len) {
        size_t used = 0;
        size_t want = reply.total_len - total;
        if (want > 57) want = 57;
        ok = !worker_cancelled(token) && !reply.read(reply.ctx, output + total, want, &used)
             && used == want;
        if (ok) total += used;
    }
    if (reply.close) reply.close(reply.ctx);
    memzero(scratch, sizeof(scratch));
    device_applet_session_release(DEVICE_APPLET_SESSION_CTAPHID);
    if (ok) *written = total;
    return ok;
}

bool core_dispatch(uint32_t token, const uint8_t *input, size_t n,
                   uint8_t *output, size_t *written) {
    if (n < 2 || n > WORKER_CAPACITY || worker_cancelled(token)) return false;
    bool ok = false;
    switch (input[0]) {
    case CARD: ok = card(token, input + 1, n - 1, output, written); break;
    case CBOR: ok = cbor(token, input + 1, n - 1, output, written); break;
    default: return false;
    }
    if (ok && !worker_cancelled(token)) return true;
    device_applet_session_clear();
    return false;
}
