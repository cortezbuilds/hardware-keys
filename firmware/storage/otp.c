// SPDX-License-Identifier: MPL-2.0
#include "otp.h"
#include <assert.h>
#include <fs.h>
#include <oath.h>
#include <sha.h>
#include <string.h>

// The only records accepted are the public RFC 4226/6238 SHA-1 fixtures.
enum { RECORDS = 2 };
_Static_assert(sizeof(OATH_RECORD) == 141 && HANDLE_LEN == 8, "review OATH geometry");
size_t card_exchange(const uint8_t *, size_t, uint8_t *);

static OATH_RECORD fixture(unsigned index) {
    OATH_RECORD r = {.name_len = 1, .name = {index ? 't' : 'h'}, .key_len = 22,
                     .key = {index ? 0x21 : 0x11, index ? 8 : 6}};
    for (unsigned i = 0; i < 20; ++i) r.key[i+2] = '0' + (i+1) % 10;
    return r;
}

bool observe_otp(struct otp_view *view) {
    uint8_t byte;
    int n = get_file_size("oath");
    if (n < 0 || n > RECORDS * sizeof(OATH_RECORD) || n % sizeof(OATH_RECORD) ||
        read_attr("oath", ATTR_HANDLE, view->handle, HANDLE_LEN) != HANDLE_LEN ||
        read_attr("oath", ATTR_KEY, &byte, 1) != 0) return false;
    bool varied = false;
    for (int i = 1; i < HANDLE_LEN; ++i) varied |= view->handle[i] != view->handle[0];
    if (!varied) return false;
    for (unsigned i = 0; i <= UINT8_MAX; ++i)
        if (i != ATTR_HANDLE && i != ATTR_KEY && read_attr("oath", i, &byte, 1) != LFS_ERR_NOATTR)
            return false;
    OATH_RECORD r[RECORDS] = {0};
    if (n && read_file("oath", r, 0, n) != n) return false;
    view->deleted = n && !r[0].name_len;
    view->active = view->next = 0;
    for (unsigned i = 0; i < n / sizeof(*r); ++i) {
        OATH_RECORD match = fixture(i);
        if (!r[i].name_len) {
            if (n != sizeof(*r)) return false;
            match.name_len = 0;
        } else ++view->active;
        if (!i) {
            view->next = r[i].challenge[7];
            if (view->next > 10) return false;
            match.challenge[7] = view->next;
        }
        if (memcmp(&match, &r[i], sizeof(match))) return false;
    }
    sha256_raw((const uint8_t *)r, sizeof(r), view->digest);
    return true;
}

bool otp_valid(void) {
    struct otp_view view;
    return observe_otp(&view);
}

static void select_otp(void) {
    const uint8_t aid[] = {0,0xa4,4,0,7,0xa0,0,0,5,0x27,0x21,1,0};
    uint8_t out[2048];
    assert(card_exchange(aid, sizeof(aid), out) == 15);
}

void seed_otp(unsigned index) {
    assert(index < RECORDS);
    OATH_RECORD r = fixture(index);
    uint8_t cmd[32] = {0,1,0,0,27,0x71,1,r.name[0],0x73,22}, out[2048];
    memcpy(cmd+10, r.key, 22);
    select_otp();
    assert(!card_exchange(cmd, sizeof(cmd), out));
}

void advance_otp(unsigned next) {
    static const unsigned published[] = {755224,287082,359152,969429,338314,
                                         254676,287922,162583,399871,520489};
    const uint8_t cmd[] = {0,0xa2,0,1,3,0x71,1,'h'};
    uint8_t out[2048];
    select_otp();
    assert(next < 10 && card_exchange(cmd, sizeof(cmd), out) == 7);
    assert(out[0] == 0x76 && out[1] == 5 && out[2] == 6);
    uint32_t v = 0;
    for (int i = 3; i < 7; ++i) v = (v << 8) | out[i];
    assert(v % 1000000 == published[next]);
}

void check_otp_deleted(void) {
    const uint8_t list[] = {0,0xa1,0,0,0};
    uint8_t out[2048];
    select_otp();
    assert(!card_exchange(list, sizeof(list), out));
}

void delete_otp(void) {
    const uint8_t cmd[] = {0,2,0,0,3,0x71,1,'h'};
    uint8_t out[2048];
    select_otp();
    assert(!card_exchange(cmd, sizeof(cmd), out));
    check_otp_deleted();
}
