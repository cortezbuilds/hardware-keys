# CanoKey Core on ESP32-S3 · Phase A

This is a **build probe**. Do not install it. The build compares artifacts
in temporary directories and discards them. It makes no USB, serial, PC/SC,
credential or signing requests.

## Port boundary

[ESP-IDF](https://github.com/espressif/esp-idf/tree/8c750b088c7cd857d079c0eeb495da199b359461)
provides the ESP32-S3 target, timer and FreeRTOS scheduler. The
[port](esp32s3/main/port.c) implements the five CanoKey hooks for
millisecond ticks, delay, spinlock acquisition and release, and atomic
compare-and-swap. Time wraps at 32 bits. Delays and blocking acquisition
require a task context. Use aligned lock words in internal RAM. The target
compiler must support lock-free 32-bit atomics.

The [probe](esp32s3/main/probe.c) links the upstream command parser
`build_capdu` and length decoder `tlv_get_length_safe`. The IDF linker
discards unused sections of the Core sources. Headers describing other
applications enter the C type graph. No applet implementations, USB stack,
filesystem or CanoKey cryptographic backend are linked. The device profile
has [no enabled host operations](../device_profiles/README.md).

Hardware timing, task contention, entropy, storage and key protection,
timeouts, presence, LEDs, USB lifecycle and transport binding all remain
unverified. Do not replace missing functions with success stubs. The
[upstream porting contract](https://github.com/canokeys/canokey-core/blob/e8a919b3ccc92316ea5bff0e29797d8593e7e032/README.md#porting)
and [source inventory](../docs/third-party.md) explain the remaining
boundaries. In particular, keep the separately licensed ST USB core out
of the ESP32-S3 target.

## Prepare dependencies once

Use Linux x86-64, Python 3.11+, a recent Git supporting `--no-lazy-fetch`,
GCC, GNU ld, coreutils and Docker. From the repository root, prepare a
fresh external checkout and cache the image. Only this step needs network
access. Review the referenced objects and licenses before using a new pin.

```bash
set -euo pipefail
export CORE="$(mktemp -d)/canokey-core"
git init -q "$CORE"
git -C "$CORE" fetch --depth=1 https://github.com/canokeys/canokey-core.git e8a919b3ccc92316ea5bff0e29797d8593e7e032
git -C "$CORE" checkout -q --detach FETCH_HEAD
git -C "$CORE" -c protocol.file.allow=never submodule update --init --depth 1 -- canokey-crypto littlefs
docker pull espressif/idf@sha256:00e94c6ff8bc1f7bd22b234ff43db3f3056cb33dedac6819df9fbedbcb5c6ebb
```

[sources.json](sources.json) records the three gitlinks and SHA-256 for
each of the 28 staged upstream files. TinyCBOR is a gitlink check only.
Core's pinned revision was not marked verified by GitHub at selection.
A content pin makes changes detectable. It does not authenticate the
upstream author. The checker uses the local Git revisions and file
digests. It ignores other files and does not run upstream build scripts.

## Offline verification

Run with the same `CORE` variable. The scheduler simulation uses fake
time. The parser runs as native host code with synthetic input.

```bash
set -euo pipefail
python3 -B -m unittest discover -s firmware
bash firmware/tests/port/run.sh "$CORE"
python3 -B firmware/build.py "$CORE"
```

The [builder](build.py) stages only the selected inputs in fresh directories
and runs two network-disabled containers with the same mounted path, fixed
epoch and project version. It checks ESP-IDF v5.5 at
`8c750b088c7cd857d079c0eeb495da199b359461`, the target, both compiler
databases, translation units, linked symbols, image headers and hashes.
All hardware operations stay outside this procedure. The reviewed scripts
and pinned image are trust inputs. A change to a digest needs independent
review of the underlying difference before updating the reference.

Expected results are passing host checks and matching hashes for both
builds and [expected.json](expected.json). A mismatch stops the check.
The generated 2 MiB default layout applies only to this probe. It does
not describe the 16 MiB board or a deployable partition plan. Both
configurations use RAM-only virtual eFuses. Secure boot and flash
encryption are off.

## Observed on 16 December 2026

All 11 build tests passed. Host delay, wraparound, lock and atomic checks
passed at 100 and 1,000 Hz. The parser accepted a complete synthetic
command and rejected a truncated payload and invalid length. The host
parser uses Core's `-Wall` setting. With `-Wextra`, GCC also warns about
signedness in the unused upstream `apdu_output` path. Revisit that path
before using it for transport.

Both clean builds matched all four reference SHA-256 values.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `bootloader/bootloader.bin` | 21536 | `6b9fe4ce038841cd84b18ceca3b9499fb03af4138ff163fe04f60d32c1d6f63e` |
| `partition_table/partition-table.bin` | 3072 | `7f00b6c042a89b15b0cac534f82ed988caf29278ff5700b0c511eb1b5bb7c820` |
| `ck_port_probe.bin` | 180576 | `fc2c3406d2c16ec23391c41861cb4878d23281ceb87c2b7bc7f991f82fcb8bfc` |
| `ck_port_probe.elf` | 3052520 | `1c2d7c9ab01abc35a6d63f85daf20a655eac08420d71a0f41d5ff232430d98a3` |

No device was connected for validation of this port. Neither the ELF
entry point nor any ESP32-S3 operation was exercised on silicon.
