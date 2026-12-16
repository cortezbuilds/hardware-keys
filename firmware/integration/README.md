# ESP32-S3 integration · Batch 1

This is a build-only check for [#54](https://github.com/cortezbuilds/hardware-keys/issues/54)
and [#55](https://github.com/cortezbuilds/hardware-keys/issues/55). Keep
the three reference boards separate. The probe has no installation command,
USB producer, host profile or credentials. All functional results below
come from Linux simulations. No board is needed.

## Reproduce

Use the [Phase C inputs](../combined/README.md#inputs) for `CORE`, `DEPS`,
the eight hashed generator wheels and the cached [ESP-IDF image](../build.py).
The TinyUSB packages in `COMPONENTS` are only needed for the separate
Phase C USB simulation. Use a disposable Linux x86-64 build environment
with GCC, Clang, sanitizer runtimes, Docker, Python, Git and GNU timeout.
Run from the repository root.

```bash
set -euo pipefail
python3 -B -m unittest discover -s firmware
bash firmware/integration/platform/run.sh "$CORE" "$DEPS/psa"
CC=clang SANITIZE=1 bash firmware/integration/platform/run.sh "$CORE" "$DEPS/psa"
bash firmware/integration/worker/run.sh
CC=clang bash firmware/integration/worker/run.sh --sanitize
python3 -B firmware/integration/check.py "$CORE" "$DEPS"
```

[check.py](check.py) uses two new temporary directories. It verifies
the staged input digest before invoking [build.sh](build.sh) with
network and image pulls disabled. Both runs must match every field in
[expected.json](expected.json), including compiler plans, the complete
map, ELF, three binary images and frame counts. The script removes the
temporary builds on exit. Stop on any difference. Recheck input revisions,
patches, options and symbols before considering a new baseline. Keep raw
build logs private. No device recovery is needed for a failed build.

## What runs

- **Linux** exercises the [platform](platform/README.md) with synthetic
  clock and source failures, then tests the [worker](worker/README.md)
  under contention and cancellation at 100 and 1,000 Hz. The container
  also links the restricted provider and checks key creation with a
  working source and with injected failures. The [policy tests](policy/README.md)
  exercise PIV 9C, the three OpenPGP roles and ES256 credential operations.
  The [threaded fixture](test_dispatch.c) passes GetInfo and public OATH
  requests through the worker. All 94 OATH checks matched. Only the native
  fixture supplies synthetic USB readiness and a temporary filesystem.
- **ESP32-S3** compiles [startup](idf/main/main.c) with the actual timer,
  radio-free entropy source and FreeRTOS worker. On each boot it would
  claim the SAR peripheral, check two discarded samples, initialize the
  fixed PSA arena and start an idle worker. Failed initialization aborts.
  Virtual eFuses are RAM-only in the app and bootloader. Secure boot and
  flash encryption are off. No provisioner, radio, sleep, console or
  core dump is enabled. No applet is installed and no store is mounted
  or formatted. Configuration page reads and writes fail. USB readiness
  always returns false, which blocks Core sessions. No target code calls
  `worker_submit`. The [link roots](idf/main/CMakeLists.txt) keep otherwise
  unused operations for inspection.
- **Future binding** must pass complete requests to [dispatch.c](dispatch.c)
  through the worker. Byte one selects a card APDU (1) or CTAP CBOR (2).
  There is no wire protocol for these internal messages. Keep one owner
  through reply delivery. On a lost reply, abort, timeout or detach,
  discard the transport state and clear Core authorization on the owning
  task before permitting reuse, including cancellations after the callback
  returns. Cancellation cannot undo an operation. Never replay a write.
  USB scheduling, presence, identity, persistence and provisioning need
  separate review in #56–#59.

## Effective build

The [input inventory](../../docs/third-party.md#integration-batch-1)
covers Core `e8a919b3`, CanoKey Crypto `265d668d`, TF-PSA-Crypto
`0ef26791` and ESP-IDF v5.5 `8c750b08`. Xtensa GCC 14.2.0 uses size
optimization and section garbage collection. The final Core build
disables CCID and CTAPHID class engines, NFC, NDEF, keyboard, WebUSB
and PASS. The separate comparison and native builds include both class
engines. None use the ST device stack or Pico code.

[Crypto inputs](crypto.cmake) explicitly select nine CanoKey wrapper
sources. [minimal.h](minimal.h) and [PSA options](platform/psa_config.h)
select software P-256 ECDSA and ECDH, AES, HMAC and SHA-1/256/384/512,
eight volatile key slots, a 32 KiB allocator and external random and
time callbacks. The restrictive [command policy](policy/README.md)
also applies to advertising and dispatch. The build skips the upstream
Ed25519 patch and excludes the optional PIV extension.

The [audit](audit.py) checks strong entry points and their map origins.
The selected TF-PSA-Crypto archive precedes ESP-IDF's crypto libraries.
IDF can build unused archives and PSA compiles conditional wrappers.
No object from IDF's competing crypto archives may enter the link.
The executable must exclude host fixtures, weak random fallbacks, radio,
USB and unsupported algorithm implementations. The three undefined
symbol-table entries are IDF's unreferenced linker roots
`__cxx_fatal_exception`, `start_app` and `start_app_other_cores`.
The audit checks the generated link instructions for all three.

## Measured limits

The [Phase C comparison](../../docs/combined.md#resource-comparison)
uses a relocatable link with the same four applets, class engines and
roots. It leaves controller, platform and runtime references unresolved.
These byte counts exclude the IDF runtime and worker allocations.

| Partial link | Phase C | Batch 1 |
| --- | ---: | ---: |
| Text and read-only data | 292,780 | 133,667 |
| Initialized writable data | 98 | 102 |
| Zero-initialized data | 24,231 | 17,156 |

The following counts come from the complete probe and the
[Phase B comparison layout](../oath/partitions.csv) on 4 MiB flash.
They include the worker and arena. The reserved 1 MiB store at
`0x200000` remains unused. A transport-enabled image needs a new review.

| Probe measurement | Bytes | Stop above |
| --- | ---: | ---: |
| Bootloader at 0, 11,472 bytes to partition table | 21,296 | 28,672 |
| Partition table at 0x8000 | 3,072 | Exact digest required |
| Factory app at 0x20000, 769,584 bytes free | 278,992 | 786,432 |
| Static DRAM, 10,144 data plus 88,696 BSS | 98,840 | 131,072 |
| IRAM payload, excluding linker padding and overlapping views | 51,200 | 65,536 |
| Largest reviewed frame, CBOR adapter | 2,144 | 4,096 |
| Traced PIV 9C signing frames | 3,360 | 8,192 |

Phase C retained an 18,224-byte pair of nested optional frames on a
16,384-byte USB task. Both functions are absent here. GCC reports 755
retained frame names across the applets, provider, worker and port.
The 9C trace follows the worker callback through the classic dispatcher
(1,424 bytes), ECDSA, point multiplication and a nested MPI cleanup path.
The first 2,512 bytes reach the multiplication entry point. The remaining
848 bytes come from a possible direct call chain. This sum cannot establish
a worst case. Indirect calls, interrupts, recursion, other branches and
the system runtime can change actual usage.

The static worker stack and PSA arena each reserve 32,768 bytes. The
single 4,128-byte mailbox holds two 2,048-byte buffers and control state.
For #60–#62 record stack and heap minima at startup, under load and after
aborts and restarts. Stop below 4,096 stack bytes or 32,768 internal heap
bytes, on missing measurements, a source fault, stalled callback or a
missed deadline. Do not retry a credential operation. Inspect the cause
and restart only on an approved disposable target. No physical entropy,
high-water, boot, latency or interoperability result is claimed here.
