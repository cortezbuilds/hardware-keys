// SPDX-License-Identifier: MPL-2.0
// Host-only littlefs fixture writer. Reuse the memfd checks, partition operations
// and geometry from Phase B. The unmodified applet runs in a separate binary.
#include "../../oath/tests/host/simulator.c"
// The GNU host headers and Core both define these endian helpers.
#undef htobe32
#undef htobe16
#undef htole32
#undef be32toh
#include "../../oath/main/storage.c"

void lab_fault(void) { exit(3); }

size_t ccid_receive(const uint8_t *packet, size_t count, uint8_t reply[static CCID_REPLY_BUFFER]) {
    (void)packet;
    (void)count;
    (void)reply;
    exit(3);  // No card commands belong in the fixture writer.
}

static bool marker(const char *path) {
    uint8_t value;
    return read_file(path, &value, 0, 1) == 1 && value == 1;
}

// The simulator calls this hook after validating and mapping one memfd.
bool lab_init(void) {
    partition = &part;
    bool card = !strcmp(scenario, "new-card");
    bool hid = !strcmp(scenario, "new-hid");
    if (card || hid) {
        if (!uniform(flash, part.size, 0xff) || fs_format(&config)) return false;
    }
    if (fs_mount(&config)) return false;
    const uint8_t value = 1;
    if (card)
        return !write_file("pgp", &value, 0, 1, 1) && !write_file("piv", &value, 0, 1, 1);
    if (hid || !strcmp(scenario, "inject"))
        return !write_file("ctap_dc", &value, 0, 1, 1);
    if (!strcmp(scenario, "reset-pgp"))
        return marker("pgp") && marker("piv") && !remove_file("pgp");
    if (!strcmp(scenario, "reset-hid"))
        return marker("ctap_dc") && !remove_file("ctap_dc");
    if (!strcmp(scenario, "check-card"))
        return get_file_size("pgp") == LFS_ERR_NOENT && marker("piv");
    if (!strcmp(scenario, "check-hid"))
        return get_file_size("ctap_dc") == LFS_ERR_NOENT;
    if (!strcmp(scenario, "mixed"))
        return marker("ctap_dc") && get_file_size("oath") > 0;
    if (!strcmp(scenario, "usage")) {
        int used = get_fs_usage_bytes(), payload = get_file_size("oath");
        return used > 0 && payload >= 0 && printf("%d %d\n", used, payload) > 0;
    }
    return false;
}
