# N04 · ESP32-S3 button and LED

The pinned SDK configures [BOOT on GPIO0](https://github.com/polhenarejos/pico-keys-sdk/blob/c9a722795cc8ded53738fd5a7d2a854c4d2d7e48/src/button.h#L24-L26)
as [active low](https://github.com/polhenarejos/pico-keys-sdk/blob/c9a722795cc8ded53738fd5a7d2a854c4d2d7e48/src/button.c#L54-L59)
and defaults to [one NeoPixel on GPIO48](https://github.com/polhenarejos/pico-keys-sdk/blob/c9a722795cc8ded53738fd5a7d2a854c4d2d7e48/src/led/led_neopixel.c#L60-L76).
Stored hardware settings can override the LED. The offline profile matches the
M01 sources and binaries, compile metadata and linked driver symbols. A passing
profile alone cannot establish physical wiring or runtime settings.

Run from the repository root with Python 3.11+, Git and a C11 compiler.
Use a trusted M01 source tree containing its original build directory.

```sh
python3 -B -m unittest discover -s presence -v
python3 -B -m presence.check profile "$M01_SOURCE"
```

## Build the RAM probe offline

Use the exported [M01 ESP-IDF environment](../prep/README.md) with no devices
attached to the build. Work in a fresh directory. The diagnostic uses
ESP-IDF v5.5's RMT HAL directly. Its 40 MHz crystal feeds a 10 MHz transmitter
on channel 0. One GRB frame and its terminator fit in a single RMT memory
block. This avoids the full driver's dependency on DMA cache services that
pure RAM builds omit.

```sh
set -eu
umask 077
test "$(git -C "$IDF_PATH" rev-parse HEAD)" = 8c750b088c7cd857d079c0eeb495da199b359461
work=$(mktemp -d)
cp -R presence/ram "$work/"
cd "$work/ram"
export IDF_COMPONENT_MANAGER=0 SOURCE_DATE_EPOCH=1796655698
idf.py -D IDF_TARGET=esp32s3 build
grep -qx 'CONFIG_APP_BUILD_TYPE_RAM=y' sdkconfig
grep -qx 'CONFIG_APP_BUILD_TYPE_PURE_RAM_APP=y' sdkconfig
sha256sum build/presence_probe.bin
esptool.py --chip esp32s3 image_info build/presence_probe.bin
```

Ignore the generic flash instructions printed by the build tool. Verify that
the image contains only internal DRAM, IRAM and RTC fast RAM segments, with
its entry point in IRAM. Stop on any other destination.

## Two supervised trials

Only the lead may operate the approved disposable board. Confirm the board's
schematic permits driving one WS2812 on GPIO48. Stop if uncertain. Before each
load, recheck [M02–M03 identity and protections](../prep/README.md), including
the original ports and expected lock state. Stop for unexpected protections,
ambiguous identity or any unresolved startup writes. Keep the signing key
separate. Release BOOT before every reset.

Use the identified serial adapter and ESP32-S3 ROM RAM loader only, with the
stub disabled. Verify the reviewed probe digest and RAM segments before loading
`presence_probe.bin`. Keep the UART0 connection open at 115200 baud without
resetting after the load. Never erase, flash, program fuses or change protections.
The probe has no storage or card operations. Normal USB service is interrupted
until a reset restores the installed firmware.

1. Wait for `N04 READY`. Once the observer is ready, send exactly `GO\n`
   (ASCII with LF) within five minutes.
2. Leave BOOT released for `QUIET` (amber, five seconds). Expect `TIMEOUT`
   and three blue flashes.
3. At `WHITE` (steady white), press BOOT once for about 300 ms and release.
   Both edges must be stable for 40 ms and finish within 90 seconds. Expect
   `DOWN`, `UP`, two seconds of green, then darkness and `DONE`.
4. Stop on red, `STOP`, `FAIL`, missing or unexpected events, or incorrect
   colors. Reset with BOOT released and confirm the same OpenPGP device and
   keys return. Repeat the full trial after reset.

## Validate observations

Keep the lead's JSON outside the repository. See [sample()](test_presence.py)
for its synthetic shape. Retain all `N04` event names in order without the prefix.
Use monotonic UART receipt times in milliseconds for `quiet_ms` (QUIET to
TIMEOUT), `press_ms` (WHITE to DOWN) and `held_ms` (DOWN to UP). Set
`led_sequence_seen` only after independent visual confirmation for that run.
Require both trials, board continuity, an intervening reset and final recovery.

```sh
python3 -B -m presence.check trials "$PRIVATE_RECORD"
```

A passing record validates the supplied observations. The probe uses its own
timing and colors. OpenPGP presence enforcement needs separate N05 evidence.

## N05 · Supervised OpenPGP interaction checks

Follow the [existing-card procedure](../piv_lab/README.md#existing-card-openpgp-regression-procedure)
using the [combined lab build](../piv_lab/build.md). The button window in
`openpgp-window.patch` applies only when the corresponding OpenPGP User
Interaction Flag (UIF) is enabled. The SDK supplies a nominal 12-second
window. Start with BOOT released. Use a separate host deadline for every
request. The test does not establish protection against pre-held buttons.

1. Match the M1 certificate, reader, three card references and full counters
   in an isolated GnuPG home. Read back the three UIFs and the signature
   counter. Only start from all three flags off on an approved disposable
   board with working administrator access.
2. With the board's administrator credential, set the three reversible flags
   using GnuPG's `uif N on` for N = 1, 2 and 3. Check each update and
   confirm `uif:1:1:1:` in a fresh `gpg --with-colons --card-status`.
   Never select a permanent mode. Handle PIN verification separately before
   timing each request. Disable GUI prompts while timing.
3. Exercise M12 detached signing, M13 binary decryption and M14 local
   SSH signing with BOOT released. Use a fresh private agent for each
   negative trial. Check empty output, a smart-card daemon timeout on the
   GnuPG path or agent refusal on SSH, elapsed time, unchanged signing
   counter, matching reader, references and retries. Reject host timeouts,
   PIN failures, disconnections and immediate host errors as inconclusive.
4. Repeat with a press and release for each yellow request. Require public
   signature verification and tamper rejection, an exact 320-byte
   decryption match, a verified local SSH signature and exactly one
   increment of the OpenPGP signature counter.
5. Restore each reversible flag with `uif N off` and check its value.
   Confirm `uif:0:0:0:` in a fresh session and repeat all three positive
   checks with no press. On interruption inspect the current flags and
   restore only changes made in this run after matching the same board.
   Stop on uncertain credential state. Never reset a card for this test.

Use the shape in [test_policy.py](test_policy.py) and the actual observations
to make a private record. The offline checker validates this record only.
Times are integer milliseconds from the host monotonic clock around each
operation. The acceptance range is specific to this lab.

```sh
python3 -B -m presence.policy "$PRIVATE_RECORD"
```

This covers the three M1 OpenPGP operations. Permanent and cached policies
are outside this profile. The separate PIV 9C signing key has PIN-always
and firmware-default touch. Its login is not evidence of physical presence.
