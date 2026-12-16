// SPDX-License-Identifier: MPL-2.0
// Cold-start tests with the actual applet installers over the simulated NOR.
#include "nor.h"
#include "volume.h"
#include <apdu.h>
#include <assert.h>
#include <device.h>
#include <fs.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__linux__) || defined(ESP_PLATFORM) || defined(NDEBUG)
#error "Use the Linux-only tests with assertions"
#endif

void start_provider(void);

enum mode { DENIED, BOOT, SPEND, LOCK, UNEXPECTED, PENDING, BAD_OTP, REMOUNT, FAILED_INSTALL, FAILED_WRITE };
struct result {
    uint8_t bytes[sizeof(nor)];
    size_t writes;
};

static void attempt(enum mode mode, const uint8_t *image, size_t fault, struct result *out) {
    alarm(45);
    start_provider();
    device_init();
    init_apdu_buffer();
    if (image != nor) memcpy(nor, image, sizeof(nor));
    programs = erases = 0;
    cut = fault;
    bool ok = volume_boot();
    if (mode == DENIED) {
        assert(!ok && !programs && !erases && !memcmp(nor, image, sizeof(nor)));
        assert(!volume_begin() && !volume_boot());
        return;
    }
    if (mode == FAILED_INSTALL) {
        assert(!ok && programs == cut && !volume_begin());
    } else {
        assert(ok);
        if (mode == BOOT) {
            assert(programs && erases);
        } else {
            assert(!programs && !erases);
            assert(volume_begin() && volume_cancel() && volume_begin());
            uint8_t remaining;
            assert(read_attr("pgp-pw1", 0, &remaining, 1) == 1);
            if (mode == REMOUNT) {
                assert(remaining == 2 && volume_finish());
                assert(!programs && !erases && !memcmp(nor, image, sizeof(nor)));
                return;
            }
            assert(remaining == 3);
            --remaining;
            if (mode == UNEXPECTED || mode == PENDING || mode == BAD_OTP) {
                if (mode == UNEXPECTED) assert(!write_file("foreign", &remaining, 0, 1, 1));
                if (mode == PENDING) {
                    const uint8_t pending[9] = {[8] = 1};
                    assert(!write_attr("ctap_dc", 0, pending, sizeof(pending)));
                }
                if (mode == BAD_OTP) assert(!write_file("oath", &remaining, 0, 1, 1));
                assert(!volume_finish() && !volume_begin());
            } else {
                int rc = write_attr("pgp-pw1", 0, &remaining, 1);
                if (mode == FAILED_WRITE) {
                    assert(!volume_finish() && programs == (cut ? cut : corrupt) && !volume_begin());
                } else {
                    assert(!rc);
                    if (mode == LOCK) assert(!volume_cancel() && !volume_begin());
                    else assert(mode == SPEND && volume_finish());
                }
            }
        }
    }
    memcpy(out->bytes, nor, sizeof(nor));
    out->writes = programs;
}

static void cold(enum mode mode, const uint8_t *image, size_t fault, struct result *out) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        attempt(mode, image, fault, out);
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

void check_volume(void) {
    struct result *out = mmap(NULL, sizeof(*out), PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    assert(out != MAP_FAILED);
    memset(nor, 255, sizeof(nor));
    cold(DENIED, nor, 0, out);
    nor_mark();
    read_fault = true;
    cold(DENIED, nor, 0, out);
    read_fault = false;
    nor_geometry.encrypted = true;
    cold(DENIED, nor, 0, out);
    nor_geometry.encrypted = false;
    nor_geometry.address -= 4096;
    cold(DENIED, nor, 0, out);
    nor_geometry.address += 4096;
    const size_t damage[] = {0, 32, 63, 64, 4095, 4096, 4352, 4608,
                             191 * 4096, 192 * 4096, sizeof(nor)-1};
    for (unsigned i = 0; i < sizeof(damage) / sizeof(*damage); ++i) {
        nor[damage[i]] ^= 1;
        cold(DENIED, nor, 0, out);
        nor[damage[i]] ^= 1;
    }
    cold(BOOT, nor, 0, out);
    size_t count = out->writes;
    assert(count > 3);
    const size_t interrupted[] = {1, count / 2, count};
    for (unsigned i = 0; i < sizeof(interrupted) / sizeof(*interrupted); ++i) {
        cold(FAILED_INSTALL, nor, interrupted[i], out);
        cold(DENIED, out->bytes, 0, out);
    }
    cold(BOOT, nor, 0, out);
    memcpy(nor, out->bytes, sizeof(nor));
    for (unsigned i = 0; i < sizeof(damage) / sizeof(*damage); ++i) {
        nor[damage[i]] ^= 1;
        cold(DENIED, nor, 0, out);
        nor[damage[i]] ^= 1;
    }
    cold(LOCK, nor, 0, out);
    cold(DENIED, out->bytes, 0, out);
    const enum mode malformed[] = {UNEXPECTED, PENDING, BAD_OTP};
    for (size_t i = 0; i < sizeof(malformed) / sizeof(*malformed); ++i) {
        cold(malformed[i], nor, 0, out);
        cold(DENIED, out->bytes, 0, out);
    }
    cold(SPEND, nor, 0, out);
    cold(REMOUNT, out->bytes, 0, out);
    count = out->writes;
    assert(count >= 3);
    for (size_t i = 1; i <= count; ++i) {
        // A driver reporting success with incorrect readback must also fail.
        corrupt = i;
        cold(FAILED_WRITE, nor, 0, out);
        cold(DENIED, out->bytes, 0, out);
        corrupt = 0;
        cold(FAILED_WRITE, nor, i, out);
        cold(DENIED, out->bytes, 0, out);
    }
    memset(out, 0, sizeof(*out));
    assert(!munmap(out, sizeof(*out)));
    memset(nor, 0, sizeof(nor));
    puts("Volume identity, readback, cold install, cuts, cancellation and spent retry passed.");
}
