#include <assert.h>
#include "ram/main/button.h"
#include "ram/main/pixel.h"

static void test_grb(void) {
    uint32_t words[26] = {0};
    words[24] = words[25] = UINT32_MAX;
    encode_pixel(words, 0x01, 0x80, 0x04);
    for (unsigned i = 0; i < 24; ++i) {
        bool one = i == 0 || i == 15 || i == 21;
        // 0.8 us high / 0.5 us low for one, 0.4 us / 0.9 us for zero.
        assert(words[i] == (one ? 0x00058008u : 0x00098004u));
    }
    assert(words[24] == 0);
    assert(words[25] == UINT32_MAX);
}

int main(void) {
    test_grb();
    button_t b = {0};
    assert(sample_button(&b, false, 0) == WAITING);
    assert(sample_button(&b, true, 10) == WAITING);
    assert(sample_button(&b, false, 20) == WAITING);
    assert(sample_button(&b, true, 50) == WAITING);
    assert(sample_button(&b, true, 89) == WAITING);
    assert(sample_button(&b, true, 90) == DOWN);
    assert(sample_button(&b, true, 1000) == WAITING);
    assert(sample_button(&b, false, 1200) == WAITING);
    assert(sample_button(&b, true, 1205) == WAITING);
    assert(sample_button(&b, false, 1220) == WAITING);
    assert(sample_button(&b, false, 1260) == UP);

    button_t late = {0};
    assert(sample_button(&late, true, 89960) == WAITING);
    assert(sample_button(&late, true, 90000) == EXPIRED);
    button_t idle = {0};
    assert(sample_button(&idle, false, 89999) == WAITING);
    assert(sample_button(&idle, false, 90000) == EXPIRED);
    return 0;
}
