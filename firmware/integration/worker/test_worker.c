// SPDX-License-Identifier: MPL-2.0
// Linux-only scheduler. Two barriers per cycle let the test force the order
// of admission, completion, cancellation and synthetic timer wakeups.
#define _POSIX_C_SOURCE 200809L
#if !defined(__linux__) || defined(ESP_PLATFORM) || defined(NDEBUG)
#error "Host test only, assertions required"
#endif
#include "worker.h"
#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <string.h>

typedef pthread_mutex_t portMUX_TYPE;
#define portMUX_INITIALIZER_UNLOCKED PTHREAD_MUTEX_INITIALIZER
#define portENTER_CRITICAL(p) assert(pthread_mutex_lock(p) == 0)
#define portEXIT_CRITICAL(p) assert(pthread_mutex_unlock(p) == 0)
typedef uint32_t TickType_t;
typedef uint8_t StackType_t;
typedef unsigned StaticTask_t;
typedef StaticTask_t *TaskHandle_t;
#define portMAX_DELAY UINT32_MAX
#define pdTRUE 1
#define MALLOC_CAP_INTERNAL 1
#define MALLOC_CAP_8BIT 2

static pthread_barrier_t rendezvous;
static pthread_t runner;
static size_t spare = WORKER_STACK_BYTES, heap = 2 * WORKER_HEAP_FLOOR;
static int64_t now;
static bool quit, creation_failure;
static unsigned signals, calls;
static TickType_t scheduled;
static void (*entry)(void *);

static void meet(void) {
    int result = pthread_barrier_wait(&rendezvous);
    assert(result == 0 || result == PTHREAD_BARRIER_SERIAL_THREAD);
}

static int64_t esp_timer_get_time(void) { return now; }
static size_t heap_caps_get_minimum_free_size(unsigned caps) {
    assert(caps == (MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    return heap;
}
static size_t uxTaskGetStackHighWaterMark(TaskHandle_t h) {
    assert(!h && pthread_equal(pthread_self(), runner));
    return spare;
}
static TaskHandle_t xTaskCreateStatic(void (*fn)(void *), const char *name, size_t depth,
                                      void *arg, unsigned prio, StackType_t *buf, StaticTask_t *tcb) {
    assert(fn && name && depth == WORKER_STACK_BYTES && !arg && prio && buf && tcb);
    if (creation_failure) return NULL;
    assert(!entry);
    entry = fn;
    return tcb;
}
static void xTaskNotifyGive(TaskHandle_t t) {
    assert(t && ++signals == 1);
}
static uint32_t ulTaskNotifyTake(int consume, TickType_t ticks) {
    assert(consume == pdTRUE && ticks);
    scheduled = ticks;
    meet();  // Idle. The test owns the clock and the scheduler until the next barrier.
    meet();
    if (quit) pthread_exit(NULL);
    uint32_t pending = signals;
    signals = 0;
    return pending;
}

#define WORKER_HOST_TEST
#include "worker.c" // Observe private buffers without adding target test hooks.

enum action { NORMAL, HOLD, FAIL_JOB, BAD_LENGTH, LOW_HEAP, LOW_STACK };
static enum action action;
static const uint8_t payload[] = {7, 9, 11};

static bool perform(uint32_t token, const uint8_t *input, size_t n,
                    uint8_t *output, size_t *written) {
    ++calls;
    assert(pthread_equal(pthread_self(), runner));
    assert(!worker_cancelled(token) && worker_cancelled(token + 1));
    assert(n == sizeof(payload) && memcmp(input, payload, n) == 0);
    assert(*written == 0);
    memset(output, 0xab, WORKER_CAPACITY);
    *written = WORKER_CAPACITY;
    if (action == HOLD) {
        meet();
        meet();
        assert(worker_cancelled(token));
        assert(memcmp(input, payload, n) == 0 && output[0] == 0xab);
    }
    if (action == LOW_HEAP) heap = WORKER_HEAP_FLOOR - 1;
    if (action == LOW_STACK) spare = WORKER_STACK_FLOOR - 1;
    if (action == BAD_LENGTH) ++*written;
    return action != FAIL_JOB;
}

static void *launch(void *arg) {
    entry(arg);
    return NULL;
}

static void run_job(enum action what) {
    action = what;
    meet();
    meet();
}

static uint32_t submit(void) {
    return worker_submit(payload, sizeof(payload), 10);
}

static void clean(bool idle) {
    assert(slot.phase == (idle ? IDLE : FAILED));
    assert(!slot.n && !slot.written);
    for (size_t i = 0; i < WORKER_CAPACITY; i++)
        assert(!slot.request[i] && !slot.response[i]);
}

static void check_result(uint32_t token, enum worker_result expected) {
    uint8_t bytes[WORKER_CAPACITY] = {0};
    size_t written = SIZE_MAX;
    assert(worker_collect(token, bytes, sizeof(bytes), &written) == expected);
    assert(written == (expected == WORKER_OK ? WORKER_CAPACITY : 0));
    for (size_t i = 0; i < sizeof(bytes); ++i)
        assert(bytes[i] == (expected == WORKER_OK ? 0xab : 0));
}

static void check_normal(void) {
    uint8_t buf[WORKER_CAPACITY] = {0};
    size_t n;
    assert(!worker_submit(NULL, 1, 1) && !worker_submit(buf, 0, 1));
    assert(!worker_submit(buf, sizeof(buf) + 1, 1));
    assert(!worker_submit(buf, 1, 0) && !worker_submit(buf, 1, WORKER_TIMEOUT_MS + 1));
    memcpy(buf, payload, sizeof(payload));
    uint32_t first = worker_submit(buf, sizeof(payload), WORKER_TIMEOUT_MS);
    memset(buf, 0, sizeof(buf));
    assert(first && !submit() && !worker_cancel(0));
    check_result(first, WORKER_PENDING);
    run_job(NORMAL);
    assert(calls == 1 && scheduled != portMAX_DELAY && !slot.n);
    for (size_t i = 0; i < WORKER_CAPACITY; ++i) assert(!slot.request[i]);
    run_job(NORMAL);  // Spurious wake while the caller owns a pending reply.
    assert(calls == 1 && !submit() && !worker_cancel(first + 1));
    check_result(first + 1, WORKER_STALE);
    check_result(first, WORKER_OK);
    clean(true);
    check_result(first, WORKER_STALE);

    uint32_t id = submit();
    assert(id && id != first && !worker_cancel(first));
    assert(worker_cancel(id) && !submit());
    run_job(NORMAL);
    assert(calls == 1);
    clean(true);
    id = submit();
    run_job(NORMAL);
    assert(worker_cancel(id));
    clean(true);
    check_result(id, WORKER_STALE);

    for (enum action a = FAIL_JOB; a <= BAD_LENGTH; a++) {
        id = submit();
        run_job(a);
        clean(false);
        check_result(id, WORKER_FAILED);
        clean(true);
    }
    id = submit();
    run_job(NORMAL);
    assert(worker_collect(id, buf, sizeof(buf) - 1, &n) == WORKER_FAILED && !n);
    clean(true);
}

static pthread_barrier_t race;

static void *contender(void *ticket) {
    int r = pthread_barrier_wait(&race);
    assert(r == 0 || r == PTHREAD_BARRIER_SERIAL_THREAD);
    *(uint32_t *)ticket = submit();
    return NULL;
}

static void check_race(void) {
    pthread_t contenders[2];
    uint32_t ids[2];
    unsigned before = calls;
    assert(pthread_barrier_init(&race, NULL, 2) == 0);
    for (unsigned i = 0; i < 2; i++)
        assert(pthread_create(&contenders[i], NULL, contender, &ids[i]) == 0);
    for (unsigned i = 0; i < 2; i++)
        assert(pthread_join(contenders[i], NULL) == 0);
    assert(pthread_barrier_destroy(&race) == 0);
    assert((ids[0] == 0) != (ids[1] == 0));
    run_job(NORMAL);
    assert(calls == before + 1);
    check_result(ids[0] | ids[1], WORKER_OK);
    clean(true);
}

static void check_abort(bool expire) {
    now = (int64_t)UINT32_MAX * 1000;
    uint32_t id = submit();
    assert(id);
    run_job(HOLD);  // Paused inside the callback with partially written output.
    assert(!submit() && !worker_cancel(id - 1));
    now += 9999;
    check_result(id, WORKER_PENDING);
    if (expire) ++now;
    else assert(worker_cancel(id));
    check_result(id, WORKER_FAILED);
    assert(!submit());
    meet();  // Callback returns a late success.
    meet();
    clean(true);
    check_result(id, WORKER_STALE);
    uint32_t next = submit();
    assert(next && next != id && !worker_cancel(id));
    check_result(id, WORKER_STALE);
    run_job(NORMAL);
    check_result(next, WORKER_OK);
}

static void check_timeout(void) {
    unsigned before = calls;
    uint32_t id = submit();
    now += 10000;
    run_job(NORMAL);
    assert(calls == before);
    clean(true);
    check_result(id, WORKER_STALE);
    id = submit();
    run_job(NORMAL);
    now += ((int64_t)UINT32_MAX + 1) * 1000;
    check_result(id, WORKER_FAILED);
    clean(true);
    id = submit();
    run_job(NORMAL);
    assert(scheduled != portMAX_DELAY);
    now += 10000;
    run_job(NORMAL);  // Timer wake, no collection.
    clean(true);
    check_result(id, WORKER_STALE);
}

static void check_limits(enum action breach) {
    uint32_t id = submit();
    if (breach == NORMAL) heap = WORKER_HEAP_FLOOR - 1;
    run_job(breach);
    assert(calls == (breach == NORMAL ? 0u : 1u));
    clean(true);
    check_result(id, WORKER_STALE);
    struct worker_metrics m;
    assert(!worker_budget(&m));
    assert(m.heap_free_min == heap && m.stack_free_min == spare);
    heap = 2 * WORKER_HEAP_FLOOR;
    spare = WORKER_STACK_BYTES;
    assert(!submit() && !worker_start(perform) && !worker_budget(NULL));
}

int main(int argc, char **argv) {
    assert(argc == 2 && !worker_start(NULL) && !submit() && !worker_budget(NULL));
    if (!strcmp(argv[1], "startup") || !strcmp(argv[1], "creation")) {
        creation_failure = !strcmp(argv[1], "creation");
        if (!creation_failure) heap = 0;
        assert(!worker_start(perform) && !worker_start(perform) && !submit() && !entry);
        return 0;
    }
    assert(worker_start(perform) && !worker_start(perform));
    assert(pthread_barrier_init(&rendezvous, NULL, 2) == 0);
    assert(pthread_create(&runner, NULL, launch, NULL) == 0);
    meet();
    assert(worker_budget(NULL) && scheduled == portMAX_DELAY);
    if (!strcmp(argv[1], "normal")) {
        check_normal();
        check_race();
        check_abort(false);
        check_abort(true);
        check_timeout();
        slot.token = UINT32_MAX - 1;
        assert(submit() == UINT32_MAX);
        run_job(NORMAL);
        check_result(UINT32_MAX, WORKER_OK);
        assert(!submit()); // Never alias an earlier token.
    } else if (!strcmp(argv[1], "preflight")) check_limits(NORMAL);
    else if (!strcmp(argv[1], "heap")) check_limits(LOW_HEAP);
    else if (!strcmp(argv[1], "stack")) check_limits(LOW_STACK);
    else assert(0);
    quit = true;
    meet();
    assert(pthread_join(runner, NULL) == 0);
    assert(pthread_barrier_destroy(&rendezvous) == 0);
    return 0;
}
