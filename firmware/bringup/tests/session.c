// SPDX-License-Identifier: MPL-2.0
// Test-only subprocess protocol. One fork per boot, only NOR survives.
#define _GNU_SOURCE
#define presence_dispatch test_transaction
#include "test_transport.c"
#undef presence_dispatch
#include "nor.h"
#include "volume.h"
#undef htobe32
#undef htobe16
#undef htole32
#undef be32toh
#include <device.h>
#include <apdu.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

void led_on(void) {}
void led_off(void) {}
bool presence_dispatch(uint32_t, const uint8_t *, size_t, uint8_t *, size_t *);
bool test_transaction(uint32_t t, const uint8_t *in, size_t n, uint8_t *out, size_t *written) {
    assert(volume_begin());
    if (!presence_dispatch(t, in, n, out, written)) {
        assert(volume_cancel());
        return false;
    }
    assert(volume_finish());
    return true;
}

static int session(uint8_t *persistent) {
    alarm(120);
    memcpy(nor, persistent, sizeof(nor));
    start_provider();
    device_init();
    init_apdu_buffer();
    assert(volume_boot());
    start_dispatch();
    // A repeat power-on and a second broadcast INIT invalidate the old
    // session. Neither success may reach the host before the worker clears it.
    send_out(CARD_OUT, (uint8_t[10]){0x62}, 10);
    assert(!ep[CARD_IN].pending);
    drain_jobs();
    composite_poll();
    expect_in(CARD_IN, (uint8_t[14]){0x80,4,[10]=0x3b,0x80,1,0x81}, 14);
    uint8_t init[64] = {255,255,255,255,0x86,0,8,2,4,6,8,10,12,14,16};
    send_out(HID_OUT, init, 64);
    assert(!ep[HID_IN].pending);
    drain_jobs();
    composite_poll();
    assert(ep[HID_IN].pending && memcmp(cid, ep[HID_IN].buf + 15, 4));
    memcpy(cid, ep[HID_IN].buf + 15, 4);
    init[6] = 17;
    memcpy(init + 15, cid, 4);
    init[19] = 2;
    init[23] = 0x0c;
    expect_in(HID_IN, init, 64);
    int flags;
    while ((flags = getchar()) != EOF && flags != 4) {
        assert(flags >= 0 && flags < 4);
        int hi = getchar(), lo = getchar();
        assert(hi >= 0 && lo >= 0);
        unsigned length = 256 * hi + lo;
        uint8_t cmd[1308], out[2048];
        assert(length && length <= sizeof(cmd) && fread(cmd, 1, length, stdin) == length);
        gesture = (flags & 1) ? GESTURE : RELEASED;
        polls = 0;
        size_t body;
        if (flags & 2) {
            assert(length <= 261);
            body = lab_apdu(cmd, length, out);
        } else {
            hid_send(0x90, cmd, length);
            drain_jobs();
            body = hid_read(0x90, out);
        }
        putchar(polls ? 1 : 0);
        putchar(body >> 8);
        putchar(body & 255);
        assert(fwrite(out, 1, body, stdout) == body);
        fflush(stdout);
    }
    end_dispatch();
    memcpy(persistent, nor, sizeof(nor));
    return flags == 4;
}

void check_volume(void);
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "volume")) { check_volume(); return 0; }
    assert(argc == 1);
    setbuf(stdin, NULL);
    uint8_t *persistent = mmap(NULL, sizeof(nor), PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    assert(persistent != MAP_FAILED);
    nor_mark();
    memcpy(persistent, nor, sizeof(nor));
    for (unsigned i = 0; i < 4; ++i) {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) _exit(session(persistent));
        int status;
        assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
        if (WEXITSTATUS(status) == 0) return 0;
        assert(WEXITSTATUS(status) == 1);
    }
    return 1;
}
