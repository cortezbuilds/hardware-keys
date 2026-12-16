// SPDX-License-Identifier: MPL-2.0
// Observe actual peer state in RAM. Never export identifiers, keys or digests.
#include "store.h"
#include "otp.h"
#include "peers.h"
#include "ctap_lab.h"
#include <apdu.h>
#include <assert.h>
#include <device.h>
#include <fs.h>
#include <key.h>
#include <memzero.h>
#include <rand.h>
#include <sha.h>
#include <string.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__linux__) || defined(ESP_PLATFORM) || defined(NDEBUG) || defined(BYPASS_USER_PRESENCE)
#error "Use isolated native fixtures and unmodified presence policy"
#endif

void check_bank(void);
void check_grants(void);
void start_provider(void);
void start_dispatch(void);
void end_dispatch(void);
void check_cancelled_selection(void);
bool cp_get_user_verified_flag_value(void);
bool cp_get_user_present_flag_value(void);
size_t lab_apdu(const uint8_t *, size_t, uint8_t *);
size_t lab_cbor(const uint8_t *, size_t, uint8_t *, bool);

struct state {
    uint8_t card[2][32], ctap[32];
    unsigned tries[3], resident;
    bool keys[2];
    struct otp_view otp;
};

// The parent holds no applet globals. This region and the simulated
// external witness are the only state passed between cold boots.
struct lab {
    struct medium disk;
    struct witness w;
    struct authority admin;
    bool inflight;
    struct state last;
};

static struct lab *lab;
static struct snapshot work;

static void observe(struct state *v) {
    memset(v, 0, sizeof(*v));
    assert(!cp_get_user_verified_flag_value() && !cp_get_user_present_flag_value());
    assert(device_applet_session_owner() == DEVICE_APPLET_SESSION_NONE);
    for (unsigned i = 0; i < 2; ++i) assert(observe_card(i, v->card[i], &v->tries[i]));
    key_meta_t key;
    assert(ck_read_key_metadata("pgp-sigk", &key) == sizeof(key));
    v->keys[PGP] = key.origin == KEY_ORIGIN_GENERATED;
    v->keys[PIV] = get_file_size("piv-k9c") > 0;
    assert(observe_ctap(v->ctap, &v->resident, &v->tries[FIDO]));
    assert(observe_otp(&v->otp));
}

static bool same(const struct state *a, const struct state *b, enum app id) {
    if (id == OTP) return !memcmp(&a->otp, &b->otp, sizeof(a->otp));
    if (a->tries[id] != b->tries[id]) return false;
    if (id == FIDO) return a->resident == b->resident && !memcmp(a->ctap, b->ctap, 32);
    return a->keys[id] == b->keys[id] && !memcmp(a->card[id], b->card[id], 32);
}

static void compare(const struct state *a, const struct state *b, struct command c) {
    enum app id = c.target;
    for (enum app i = PGP; i < APPS; ++i) assert(same(a,b,i) == (i != id));
    if (id == FIDO) {
        assert(b->tries[FIDO] == 8 && memcmp(a->ctap, b->ctap, 32));
        assert(b->resident == (c.action == RESET_ONE ? 0 : a->resident + 1));
    } else if (id == OTP) {
        assert((memcmp(a->otp.handle, b->otp.handle, 8) != 0) == (c.action == RESET_ONE));
        if (c.action == RESET_ONE) assert(!b->otp.active && !b->otp.next && !b->otp.deleted);
        if (c.action == ADVANCE) assert(b->otp.next == a->otp.next+1 && b->otp.active == a->otp.active);
        if (c.action == CHANGE) assert(b->otp.next == a->otp.next && b->otp.active == a->otp.active+1);
        if (c.action == DELETE_ONE) assert(b->otp.deleted && !b->otp.active && b->otp.next == a->otp.next);
    } else if (id < FIDO) {
        if (c.action == BAD_USER) {
            assert(a->tries[id] == b->tries[id]+1 && !memcmp(a->card[id],b->card[id],32));
        } else {
            assert(b->keys[id] == (c.action == CHANGE));
            assert(b->tries[id] == (c.action == RESET_ONE ? 3 : a->tries[id]));
            assert(memcmp(a->card[id], b->card[id], 32));
        }
    }
}

static void locked(const struct state *v) {
    // All four applets must start without inherited privilege.
    uint8_t out[2048];
    const uint8_t admin[] = {0,0xa4,4,0,5,0xf0,0,0,0,0,0};
    const uint8_t list[] = {0,0xa1,0,0,0};
    const uint8_t reset[] = {7};
    start_dispatch();
    assert(lab_apdu(list, sizeof(list), out) == 2 && out[0] == 0x6a && out[1] == 0x82);
    assert(lab_apdu(admin, sizeof(admin), out) == 2 && out[0] == 0x6a && out[1] == 0x82);
    check_card_locked(false, v->tries[PGP]);
    check_card_locked(true, v->tries[PIV]);
    assert(lab_cbor(reset, sizeof(reset), out, false) == 1 && out[0] == 0xf1);
    check_cancelled_selection();
    if (!v->otp.active) check_otp_deleted();
    end_dispatch();
    assert(validate_store() == INITIALIZED);
}

// None of these test-only transactions accepts an external payload. The
// loopback operator proves one exact intent for this snapshot and epoch.
static enum health open_existing(void) {
    if (lab->inflight) return PARTIAL;
    enum health state = bank_load(&lab->disk, &lab->w, &work);
    return state == INITIALIZED ? inspect(&work) : state;
}

static bool allowed_change(struct command c, const struct state *v) {
    switch (c.action) {
    case CHANGE:
        if (c.target == FIDO) return v->resident < LAB_CTAP_LIMIT;
        if (c.target == OTP) return !v->otp.deleted && v->otp.active < 2;
        return true;
    case RESET_ONE: return c.target >= FIDO || v->keys[c.target];
    case ADVANCE: return v->otp.active && v->otp.next < 10;
    case DELETE_ONE: return v->otp.active == 1;
    case BAD_USER: return v->keys[c.target] && v->tries[c.target] == 3;
    default: return false;
    }
}

static void change(struct command c, const struct state *v) {
    staging_writes(true);
    start_dispatch();
    switch (c.action) {
    case CHANGE:
        if (c.target == OTP) seed_otp(v->otp.active);
        else if (c.target == FIDO) seed_ctap(v->resident);
        else seed_card(c.target == PIV, v->keys[c.target]);
        break;
    case BAD_USER: exercise_card_retries(c.target == PIV); break;
    case ADVANCE: advance_otp(v->otp.next); break;
    case DELETE_ONE: delete_otp(); break;
    default: assert(false);
    }
    end_dispatch();
    staging_writes(false);
}

static bool transaction(struct command c, struct challenge *q, const uint8_t tag[32], unsigned cut) {
    if (!consume(&lab->admin, q, &lab->w, c, tag)) return false;
    if (c.action == RECOVER) {
        struct witness proposed = lab->w;
        if (!lab->inflight || !bank_recover(&lab->disk, &proposed) ||
            bank_load(&lab->disk, &proposed, &work) != INITIALIZED ||
            inspect(&work) != INITIALIZED) return false;
        lab->w = proposed;
        lab->inflight = false;
        return true;
    }
    bool first = c.action == PROVISION;
    if (open_existing() != (first ? BLANK : INITIALIZED)) return false;
    struct state before, after;
    if (!first) {
        observe(&before);
        if (!allowed_change(c, &before)) return false;
    }
    // A failed attempt from this point quarantines the copy. A response
    // inside the USB double is never a successful transaction result.
    lab->inflight = true;
    if (first) {
        memset(&work, 255, sizeof(work));
        if (!provision(&work)) return false;
    } else if (c.action == RESET_ONE) {
        if (!reset_applet(c.target)) return false;
    } else {
        change(c, &before);
    }
    if (validate_store() != INITIALIZED) return false;
    observe(&after);
    if (!first) compare(&before, &after, c);
    if (!bank_commit(&lab->disk, &lab->w, &work, first, cut)) return false;
    lab->inflight = false;
    return true;
}

static bool authorize(struct command c, unsigned cut) {
    struct challenge q;
    uint8_t tag[32];
    if (!challenge_begin(&q, &lab->admin)) return false;
    prove(lab->admin.key, &q, &lab->w, c, tag);
    bool ok = transaction(c, &q, tag, cut);
    assert(!q.live && !transaction(c, &q, tag, 0));
    memzero(tag, sizeof(tag));
    return ok;
}

enum scenario { INIT, EXECUTE, VERIFY, INTERRUPTED, DENY, CANCEL, LOCK, MALFORMED, PRESSURE, UNIT };
static void run(enum scenario scenario, struct command c, unsigned cut) {
    alarm(45);
    start_provider();
    device_init();
    init_apdu_buffer();
    if (scenario == UNIT) {
        check_bank();
        check_grants();
        return;
    }
    if (scenario == INIT) {
        assert(open_existing() == BLANK);
        random_buffer(lab->admin.key, sizeof(lab->admin.key));
        lab->admin.remaining = 3;
        assert(authorize(c, cut) == !cut);
    } else if (scenario == EXECUTE) {
        assert(authorize(c, cut) == !cut);
    } else if (scenario == DENY) {
        assert(!authorize(c, 0));
    } else if (scenario == CANCEL || scenario == LOCK) {
        struct challenge q;
        uint8_t tag[32];
        assert(challenge_begin(&q, &lab->admin));
        prove(lab->admin.key, &q, &lab->w, c, tag);
        if (scenario == CANCEL) challenge_cancel(&q);
        else tag[0] ^= 1;
        assert(!transaction(c, &q, tag, 0));
    } else if (scenario == INTERRUPTED) {
        assert(open_existing() == PARTIAL);
        assert(!authorize(c, 0));
    } else {
        assert(open_existing() == INITIALIZED);
        if (scenario == MALFORMED) check_damage(&work);
        else if (scenario == PRESSURE) check_exhaustion();
        else {
            assert(scenario == VERIFY);
            observe(&lab->last);
            locked(&lab->last);
            struct state after;
            observe(&after);
            for (enum app i = PGP; i < APPS; ++i) assert(same(&lab->last, &after, i));
        }
    }
}

static void cold(enum scenario scenario, struct command c, unsigned cut) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        run(scenario, c, cut);
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static struct state verify(void) {
    cold(VERIFY, (struct command){0}, 0);
    return lab->last;
}

static void commit(enum action action, enum app id) {
    cold(EXECUTE, (struct command){action, id, LOCAL}, 0);
}

static struct lab populated, saved;
static const struct command first = {PROVISION, APPS, LOCAL};
static const struct command recover = {RECOVER, APPS, LOCAL};

static void independent(enum scenario test, struct command c) {
    saved = *lab;
    cold(test, c, 0);
    assert(!memcmp(&saved, lab, sizeof(saved)));
}

static void interruptions(struct command c, unsigned cut) {
    *lab = populated;
    cold(EXECUTE, c, cut);
    independent(INTERRUPTED, c);
    if (cut == CUT_WITNESS) {
        cold(EXECUTE, recover, 0);
        independent(DENY, recover);
        struct state after = verify();
        compare(&populated.last, &after, c);
    } else {
        independent(DENY, recover);
    }
}

int main(void) {
    setbuf(stdout, NULL);
    lab = mmap(NULL, sizeof(*lab), PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_SHARED, -1, 0);
    assert(lab != MAP_FAILED);
    cold(UNIT, first, 0);
    memset(&lab->disk, 255, sizeof(lab->disk));
    cold(INIT, first, CUT_WITNESS);
    independent(INTERRUPTED, first);
    cold(EXECUTE, recover, 0);
    struct state initial = verify();
    assert(!initial.keys[0] && !initial.keys[1] && !initial.resident && !initial.otp.active);
    memset(lab, 0, sizeof(*lab));
    memset(&lab->disk, 255, sizeof(lab->disk));
    cold(INIT, first, 0);
    independent(DENY, first);
    independent(DENY, (struct command){BAD_USER, PGP, LOCAL});
    independent(DENY, (struct command){BAD_USER, PIV, LOCAL});
    independent(DENY, recover);
    for (enum app id = PGP; id < APPS; ++id) commit(CHANGE, id);
    commit(BAD_USER, PGP);
    commit(BAD_USER, PIV);
    for (unsigned i = 0; i < 5; ++i) commit(ADVANCE, OTP);
    struct state before = verify();
    assert(before.keys[0] && before.keys[1] && before.tries[0] == 2 && before.tries[1] == 2);
    assert(before.resident == 1 && before.tries[FIDO] == 8);
    assert(before.otp.active == 1 && before.otp.next == 5);
    populated = *lab;
    independent(MALFORMED, first);
    independent(PRESSURE, first);
    puts("Cold four-applet installation, invalid stores and actual littlefs exhaustion passed.");

    for (enum action a = CHANGE; a <= RESET_ONE; ++a) {
        for (enum app id = PGP; id < APPS; ++id) {
            struct command c = {a, id, LOCAL};
            *lab = populated;
            independent(CANCEL, c);
            independent(DENY, (struct command){a, id, CCID});
            independent(DENY, (struct command){a, id, HID});
            commit(a, id);
            struct state after = verify();
            compare(&before, &after, c);
            interruptions(c, CUT_BODY);
            interruptions(c, CUT_WITNESS);
        }
    }
    puts("Both 4 by 4 matrices passed after restart, cancellation, torn writes and sealed recovery.");

    for (unsigned cut = CUT_INTENT; cut <= CUT_WITNESS; ++cut) {
        interruptions((struct command){ADVANCE, OTP, LOCAL}, cut);
    }
    assert(lab->last.otp.next == 6);
    for (unsigned i = 6; i < 10; ++i) commit(ADVANCE, OTP);
    assert(verify().otp.next == 10);
    independent(DENY, (struct command){ADVANCE, OTP, LOCAL});
    commit(DELETE_ONE, OTP);
    struct state deleted = verify();
    assert(!deleted.otp.active && deleted.otp.next == 10);
    assert(deleted.otp.deleted);
    independent(DENY, (struct command){CHANGE, OTP, LOCAL});
    independent(DENY, (struct command){ADVANCE, OTP, LOCAL});
    independent(DENY, (struct command){DELETE_ONE, OTP, LOCAL});
    commit(RESET_ONE, OTP);
    commit(CHANGE, OTP);
    commit(DELETE_ONE, OTP);
    assert(verify().otp.deleted);
    independent(DENY, (struct command){CHANGE, OTP, LOCAL});
    for (unsigned id = PGP; id <= PIV; ++id) {
        *lab = populated;
        commit(RESET_ONE, id);
        commit(CHANGE, id);
        cold(EXECUTE, (struct command){BAD_USER, id, LOCAL}, CUT_WITNESS);
        independent(INTERRUPTED, (struct command){BAD_USER, id, LOCAL});
        cold(EXECUTE, recover, 0);
        assert(verify().tries[id] == 2);
    }
    *lab = populated;
    for (unsigned i = before.resident; i < LAB_CTAP_LIMIT; ++i) commit(CHANGE, FIDO);
    assert(verify().resident == LAB_CTAP_LIMIT);
    independent(DENY, (struct command){CHANGE, FIDO, LOCAL});
    *lab = populated;
    struct command reset = {RESET_ONE, FIDO, LOCAL};
    for (unsigned i = 0; i < 3; ++i) {
        cold(LOCK, reset, 0);
        assert(lab->admin.remaining == 2 - i);
    }
    independent(DENY, reset);
    assert(!memcmp(&lab->disk, &populated.disk, sizeof(lab->disk)));
    puts("HOTP continuity, tombstones, retry persistence and locked administration passed.");
    memzero(lab, sizeof(*lab));
    assert(!munmap(lab, sizeof(*lab)));
}
