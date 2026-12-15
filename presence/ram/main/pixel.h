#pragma once
#include <stdint.h>

// ESP32-S3 RMT words have two 15-bit durations, each followed by a level bit.
// Channel 0 runs at 10 MHz. Send GRB, high bit first, then a zero terminator.
static inline void encode_pixel(volatile uint32_t *words, uint8_t red, uint8_t green, uint8_t blue) {
    uint32_t grb = (green << 16) | (red << 8) | blue;
    for (int bit = 23; bit >= 0; --bit) {
        uint32_t high = grb & (1u << bit) ? 8 : 4;
        *words++ = high | (1u << 15) | ((13 - high) << 16);
    }
    *words = 0;
}
