# ESP32-S3 platform checks

This port uses the S3 and ESP-IDF v5.5 only. It has no USB or provisioning
entry point. A successful build or injected fault test cannot establish
the quality of entropy on a physical device.

## Entropy through restart

1. The default [second-stage bootloader](https://github.com/espressif/esp-idf/blob/8c750b088c7cd857d079c0eeb495da199b359461/components/bootloader_support/src/bootloader_utility.c)
   temporarily enables SAR entropy, then disables it before handing over.
   The [S3 implementation](https://github.com/espressif/esp-idf/blob/8c750b088c7cd857d079c0eeb495da199b359461/components/bootloader_support/src/bootloader_random_esp32s3.c)
   leaves SAR in reset. On every boot, call `platform_init()` once before
   PSA initialization, Core or worker admission. A false result stops startup.
2. [esp.c](esp.c) claims the SAR controller, releases reset, calls
   `bootloader_random_enable()` and keeps the bus clock on for readback.
   The lab reserves the SAR source until reset. Exclude all other ADC,
   Wi-Fi, Bluetooth, power management and sleep users. A change to this
   contract requires a new review. The previous boot's seed and the
   secondary oscillator alone are insufficient under the
   [S3 RNG contract](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-reference/system/random.html).
3. Two discarded samples precede readiness. During key generation both
   the external PSA RNG and Core use the same serialized
   [ESP-IDF random interface](https://github.com/espressif/esp-idf/blob/8c750b088c7cd857d079c0eeb495da199b359461/components/esp_hw_support/hw_random.c).
   Every 32-byte read brackets the hardware call with checks of clock,
   power and sampling controls. The first 16 bytes are a probe, never
   returned as key material. The next 16 can supply caller bytes. Equal
   eight-byte halves, identical probe and payload, or a repeated probe
   fail the read. These checks detect some stuck sources. The IDF APIs
   lack a physical noise health result and a changing output by itself
   proves no entropy level. No seed is stored in flash.
4. Requests are limited to 4096 bytes. Pre-init access, competing reads
   and failed samples latch a fault. PSA reports insufficient entropy
   with zero length and wipes the full in-range destination. The Core
   buffer, word and legacy ECC callbacks abort on failure because callers
   cannot reliably propagate errors. Never retry a key operation after
   a fault. Check power, source ownership and state after restart.

## Time and ownership

The clock is `esp_timer_get_time()` in microseconds since boot. PSA sees
64-bit milliseconds. Core sees the low 32 bits. One-shot timeouts use
unsigned elapsed milliseconds across wrap. Poll and arm on the same
worker, more often than one full wrap. A callback can rearm itself.
Real transport scheduling and disconnection remain separate work.
Aligned 32-bit words in internal RAM use native acquire/release atomics.
Task lock acquisition is nonblocking or stops after 100 attempts or
100 ms plus scheduler latency. Task delays cap at 30 s. Clock failure
or exhaustion of the independent tick budget aborts the caller.

## Native checks

Use the pinned Core, littlefs, CanoKey Crypto and TF-PSA-Crypto inputs
from [Phase C](../../combined/README.md). Run from the repository root.

```bash
bash firmware/integration/platform/run.sh "$CORE" "$DEPS/psa"
CC=clang SANITIZE=1 bash firmware/integration/platform/run.sh "$CORE" "$DEPS/psa"
```

Expect synthetic clock wrap, timeout cancellation and rearming, lock
contention, missing and repeating sources, interrupted fills, concurrent
entry and fail-stop child tests to pass. With `PLATFORM_CRYPTO_TESTS`,
the linked host test also exercises PSA AES and Core P-256 creation
before and after fault injection, plus PSA EC generation when enabled.
The fake source in [tests.c](tests.c) is deterministic, Linux-only and
excluded from device builds. Physical tests in #60–62 must confirm source
ownership, enablement and recovery across boots before relying on keys.
