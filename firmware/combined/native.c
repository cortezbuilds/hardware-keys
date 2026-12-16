// SPDX-License-Identifier: MPL-2.0
// Linux-only application simulation. The parent never initializes an applet.
// Each child inherits the mapped flash and config page, no prior applet RAM.
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Core supplies endian helpers with these names.
#undef htobe32
#undef htobe16
#undef htole32
#undef be32toh
#include "admin.h"
#include "openpgp.h"
#include "pass.h"
#include "applets.h"
#include "apdu.h"
#include "ctap.h"
#include "device.h"
#include "fs.h"
#include "oath.h"
#include "piv.h"
#include "platform-config.h"
#include "rand.h"
#include "usbd_ccid.h"
#include "usbd_ctaphid.h"

#if !defined(__linux__) || defined(NDEBUG) || defined(TEST) || defined(FUZZ) || defined(BYPASS_USER_PRESENCE)
#error "Host-only checks require assertions and unmodified policy"
#endif

void check_selection(void);
enum { BLOCK = 4096, BLOCKS = 256 };
static struct store {
    uint8_t bytes[BLOCKS][BLOCK];
    uint8_t config[PLATFORM_CONFIG_PAGE_SIZE];
} *store;

static int load(const struct lfs_config *c, lfs_block_t b, lfs_off_t off, void *p, lfs_size_t n) {
    assert(b < BLOCKS && off <= BLOCK && n <= BLOCK - off);
    memcpy(p, store->bytes[b] + off, n);
    return 0;
}
static int program(const struct lfs_config *c, lfs_block_t b, lfs_off_t off, const void *p, lfs_size_t n) {
    assert(b < BLOCKS && off <= BLOCK && n <= BLOCK - off);
    for (size_t i = 0; i < n; ++i) {
        uint8_t v = ((const uint8_t *)p)[i];
        assert((store->bytes[b][off + i] & v) == v);
        store->bytes[b][off + i] = v;
    }
    return 0;
}
static int erase(const struct lfs_config *c, lfs_block_t b) {
    assert(b < BLOCKS);
    memset(store->bytes[b], 0xff, BLOCK);
    return 0;
}
static int flush(const struct lfs_config *c) { return 0; }
static uint8_t rd[LFS_CACHE_SIZE], wr[LFS_CACHE_SIZE], lookahead[BLOCKS / 8];
static const struct lfs_config cfg = {
    .read = load, .prog = program, .erase = erase, .sync = flush, .read_size = 16, .prog_size = 256,
    .block_size = BLOCK, .block_count = BLOCKS, .block_cycles = 500, .cache_size = sizeof(rd),
    .lookahead_size = sizeof(lookahead), .read_buffer = rd, .prog_buffer = wr, .lookahead_buffer = lookahead,
};

int platform_config_page_read(size_t off, void *buf, size_t n) {
    assert(off <= sizeof(store->config) && n <= sizeof(store->config) - off);
    memcpy(buf, store->config + off, n);
    return 0;
}
int platform_config_page_write(const void *p, size_t n) {
    assert(n == sizeof(store->config));
    memcpy(store->config, p, n);
    return 0;
}
void random_buffer(uint8_t *p, size_t n) {
    while (n) {
        ssize_t got = getrandom(p, n, 0);
        assert(got > 0);
        n -= got;
        p += got;
    }
}
uint32_t random32(void) {
    uint32_t v;
    random_buffer((uint8_t *)&v, sizeof(v));
    return v;
}

static uint32_t tick;
uint32_t device_get_tick(void) { return ++tick; }
void device_delay(int ms) { assert(ms >= 0); tick += ms; }
int device_atomic_compare_and_swap(volatile uint32_t *p, uint32_t before, uint32_t after) {
    return __atomic_compare_exchange_n(p, &before, after, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? 0 : -1;
}
void led_on(void) {}
void led_off(void) {}
#include "combined_io.h"

static void exchange(void) {
    int length;
    while ((length = getchar()) != 0) {
        uint8_t request[255], input[APDU_INCOMING_DATA_SIZE], output[APDU_COMMAND_BUFFER_SIZE];
        assert(length >= 5 && fread(request, 1, length, stdin) == (size_t)length);
        assert(request[0] == 0);
        assert(request[1] == OATH_INS_SELECT || request[1] == OATH_INS_LIST ||
               request[1] == OATH_INS_PUT || request[1] == OATH_INS_CALCULATE || request[1] == OATH_INS_DELETE);
        CAPDU cmd = {.data = input};
        RAPDU reply = {.data = output};
        assert(build_capdu(&cmd, request, length) == 0);
        assert(acquire_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID) == 0);
        device_applet_session_prepare(DEVICE_APPLET_SESSION_CCID);
        process_apdu_from(&cmd, &reply, APDU_TRANSPORT_CCID);
        assert(reply.sw == SW_NO_ERROR && reply.len <= 255);
        assert(putchar(reply.len) != EOF && fwrite(output, 1, reply.len, stdout) == reply.len);
        release_apdu_interface(DEVICE_APPLET_SESSION_CCID, BUFFER_OWNER_CCID);
    }
}

static void usage(const char *label) {
    int used = get_fs_usage_bytes();
    assert(used > 0);
    FILE *f = fopen("storage.txt", "a");
    assert(f && fprintf(f, "%s %d\n", label, used) > 0 && fclose(f) == 0);
}

static void boot(int phase) {
    alarm(20);
    device_init();
    init_apdu_buffer();
    if (phase <= 0) assert(fs_format(&cfg) == 0);
    assert(fs_mount(&cfg) == 0);
    if (phase < 0) {
        // Same order as Core's applets_install, omitting OATH.
        assert(openpgp_install(0) == 0 && piv_install(0) == 0);
        assert(ctap_install(0) == 0 && admin_install(0) == 0 && pass_install(0) == 0);
        assert(get_file_size("oath") < 0);
        usage("three_empty");
        return;
    }
    if (phase == 1) assert(get_file_size("ctap_dc") == 5);
    assert(applets_install() == 0);
    if (phase == 0) {
        usage("four_empty");
        check_selection();
        check_combined_io();
    }
    // Incomplete CTAP provisioning must be visible in the feasibility result.
    if (phase == 1) assert(get_file_size("ctap_dc") == 0);
    exchange();
    if (phase == 0) usage("four_populated");
    if (phase == 2) usage("four_deleted");
    if (phase == 0) {
        uint8_t records[564], after[564];
        assert(read_file("oath", records, 0, sizeof(records)) == sizeof(records));
        // Scoped applet reset *implementations*, not authenticated reset commands.
        assert(piv_install(1) == 0);
        assert(read_file("oath", after, 0, sizeof(after)) == sizeof(after));
        assert(memcmp(records, after, sizeof(records)) == 0);
        assert(ctap_install(1) == 0);
        // No attestation provisioning. A marker, never a credential.
        assert(get_file_size("ctap_dc") == 0);
        assert(write_file("ctap_dc", "probe", 0, 5, 1) >= 0);
        assert(get_file_size("ctap_dc") == 5);
        assert(read_file("oath", after, 0, sizeof(after)) == sizeof(after));
        assert(memcmp(records, after, sizeof(records)) == 0);
    }
}

int main(void) {
    store = mmap(NULL, sizeof(*store), PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_SHARED, -1, 0);
    assert(store != MAP_FAILED);
    memset(store, 0xff, sizeof(*store));
    setbuf(stdin, NULL);
    setbuf(stdout, NULL);
    for (int phase = -1; phase < 3; ++phase) {
        if (phase == 0) memset(store, 0xff, sizeof(*store));
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            boot(phase);
            _exit(0);
        }
        int status;
        assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    return munmap(store, sizeof(*store));
}
