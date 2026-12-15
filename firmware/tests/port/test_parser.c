// SPDX-License-Identifier: MPL-2.0
// Exercise the real linked parser on synthetic data without any application.
#include <assert.h>
#include "apdu.h"

int main(void) {
    uint8_t bytes[APDU_INCOMING_DATA_SIZE];
    CAPDU parsed = {.data = bytes};
    const uint8_t input[] = {0, 0, 0, 0, 2, 1, 0};
    assert(build_capdu(&parsed, input, sizeof(input)) == 0);
    assert(parsed.lc == 2 && parsed.le == 256 && !parsed.extended);
    assert(memcmp(bytes, input + 5, parsed.lc) == 0);
    int failed = 0;
    size_t width = 0;
    assert(tlv_get_length_safe(bytes, parsed.lc, &failed, &width) == 1);
    assert(!failed && width == 1);

    // Incomplete payload, then a length with no associated value.
    assert(build_capdu(&parsed, input, sizeof(input) - 1) != 0);
    tlv_get_length_safe(input + 5, 1, &failed, &width);
    assert(failed);
    return 0;
}
