#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool raw;
    bool down;
    int64_t change_ms;
} button_t;

typedef enum { WAITING, DOWN, UP, EXPIRED } button_event_t;

static inline button_event_t sample_button(button_t *state, bool pressed, int64_t elapsed_ms) {
    if (elapsed_ms >= 90000) {
        return EXPIRED;
    }
    if (pressed != state->raw) {
        state->raw = pressed;
        state->change_ms = elapsed_ms;
    }
    if (state->down == pressed || elapsed_ms - state->change_ms < 40) {
        return WAITING;
    }
    state->down = pressed;
    return pressed ? DOWN : UP;
}
