// SPDX-License-Identifier: MPL-2.0
#include <assert.h>
#include <string.h>

#include "ccid.h"
#include "lab.h"

static uint8_t input[CCID_MAX_MESSAGE], reply[CCID_REPLY_BUFFER];
static size_t calls, poweroffs, answer_size = 2;

void lab_poweroff(void) {
    ++poweroffs;
}

size_t lab_apdu(const uint8_t *data, size_t length, uint8_t *out, size_t capacity) {
    assert(length >= 4 && length <= 261 && capacity >= 300);
    assert(!memcmp(data, input + CCID_HEADER, length));
    ++calls;
    memset(out, 0x55, capacity);
    if (answer_size >= 2 && answer_size <= capacity) {
        out[answer_size - 2] = 0x90;
        out[answer_size - 1] = 0;
    }
    return answer_size;
}

static void prepare(uint8_t op, size_t length) {
    memset(input, 0, sizeof(input));
    input[0] = op;
    input[1] = (uint8_t)length;
    input[2] = (uint8_t)(length >> 8);
    input[6] = 0xa5;
    if (length > 5) input[14] = (uint8_t)(length - 6);
}

static void exchange(size_t length, uint8_t kind, uint8_t status, uint8_t error, size_t size) {
    size_t left = length + CCID_HEADER;
    const uint8_t *packet = input;
    while (left > CCID_PACKET) {
        assert(!ccid_receive(packet, CCID_PACKET, reply));
        packet += CCID_PACKET;
        left -= CCID_PACKET;
    }
    assert(ccid_receive(packet, left, reply) == CCID_HEADER + size);
    assert(reply[0] == kind && reply[1] == (size & 255) && reply[2] == (size >> 8));
    assert(!reply[3] && !reply[4] && reply[5] == input[5] && reply[6] == input[6]);
    assert(reply[7] == status && reply[8] == error);
    assert(reply[9] == (kind == 0x82 && !status));
}

static void power_on(void) {
    prepare(0x62, 0);
    size_t before = poweroffs;
    exchange(0, 0x80, 0, 0, 4);
    assert(poweroffs == before + 1);
    assert(!memcmp(reply + 10, (uint8_t[]){0x3b, 0x80, 1, 0x81}, 4));
}

int main(void) {
    ccid_reset();
    prepare(0x65, 0);
    exchange(0, 0x81, 1, 0, 0);
    prepare(0x6f, 4);
    exchange(4, 0x80, 0x41, 0xfe, 0);
    power_on();
    prepare(0x65, 0);
    exchange(0, 0x81, 0, 0, 0);
    prepare(0x6c, 0);
    exchange(0, 0x82, 0, 0, 7);
    assert(!memcmp(reply + 10, (uint8_t[]){0x11, 0x10, 0, 0x4d, 0, 32, 0}, 7));
    prepare(0x61, 7);
    input[7] = 1;
    memcpy(input + 10, reply + 10, 7);
    exchange(7, 0x82, 0, 0, 7);
    input[10]++;
    exchange(7, 0x82, 0x40, 7, 0);

    prepare(0x6f, 4);
    input[5] = 1;
    exchange(4, 0x80, 0x42, 5, 0);
    input[5] = 0;
    input[8] = 1;
    exchange(4, 0x80, 0x40, 8, 0);
    prepare(0x6f, 3);
    exchange(3, 0x80, 0x40, 1, 0);
    prepare(0x6f, 7);
    input[14] = 0; // Extended APDU marker.
    size_t before = poweroffs;
    exchange(7, 0x80, 0x40, 1, 0);
    assert(poweroffs == before + 1);
    input[14] = 3; // Truncated short APDU.
    exchange(7, 0x80, 0x40, 1, 0);
    prepare(0x6f, 5);
    exchange(4, 0x80, 0x40, 1, 0);
    memset(input + 1, 0xff, 4);
    exchange(4, 0x80, 0x40, 1, 0);
    prepare(0xff, 0);
    exchange(0, 0x81, 0x40, 0, 0);
    assert(!calls);

    // Every short APDU size, including exact packet multiples and 5 packets.
    for (size_t n = 4; n <= 261; ++n) {
        prepare(0x6f, n);
        if (n == 6) input[14] = 1;
        input[6] = (uint8_t)n;
        answer_size = n > 258 ? 258 : n;
        exchange(n, 0x80, 0, 0, answer_size);
        assert(reply[answer_size + 8] == 0x90 && !reply[answer_size + 9]);
        assert(!ccid_receive(NULL, 0, reply));
    }
    assert(calls == 258);
    prepare(0x6f, 261);
    assert(!ccid_receive(input, 64, reply));
    ccid_reset();
    prepare(0x6f, 5);
    exchange(5, 0x80, 0x41, 0xfe, 0);
    power_on();
    ccid_abort(0xa5);
    prepare(0x62, 0);
    exchange(0, 0x80, 0x41, 0xff, 0);
    prepare(0x72, 0);
    input[6] = 0;
    exchange(0, 0x81, 0x41, 0xff, 0);
    input[6] = 0xa5;
    exchange(0, 0x81, 1, 0, 0);
    power_on();
    prepare(0x63, 0);
    exchange(0, 0x81, 1, 0, 0);
    assert(!ccid_receive(input, 9, reply));
    assert(!ccid_receive(input, 65, reply));
    power_on();
    prepare(0x6f, 261);
    for (int i = 0; i < 4; ++i) assert(!ccid_receive(input + i * 64, 64, reply));
    assert(!ccid_receive(input, 16, reply)); // One byte over the command buffer.
    assert(calls == 258);

    power_on();
    prepare(0x6f, 5);
    answer_size = 259;
    exchange(5, 0x80, 0x41, 0xfb, 0);
    for (size_t i = 10; i < sizeof(reply); ++i) assert(!reply[i]);
    exchange(5, 0x80, 0x41, 0xfe, 0);
    assert(calls == 259);
}
