# OATH lab build for ESP32-S3

This is the separate Phase B image for [#31](https://github.com/cortezbuilds/hardware-keys/issues/31).
The [Phase A probe](../README.md) is still build-only. The lab image
accepts only the four published test fixtures. It has no production
provisioning, access code, user-presence policy, secret storage or updater.
Do not install it on a reference board or use it for an account.

## Reproduce the inputs

Follow [Prepare dependencies once](../README.md#prepare-dependencies-once)
for the pinned Core checkout including littlefs and CanoKey Crypto, and
the digest-pinned ESP-IDF v5.5 container. Keep `CORE` exported. The upstream
Core revision did not have a verified GitHub signature when selected.
See the [source inventory](../../docs/third-party.md) before distribution.

The only extra components are [esp_tinyusb 1.7.6~2](https://components.espressif.com/components/espressif/esp_tinyusb/versions/1.7.6~2)
and [tinyusb 0.21.0~6](https://components.espressif.com/components/espressif/tinyusb/versions/0.21.0~6).
Use an existing ESP-IDF component cache with the exact two registry
directories or resolve them once in a disposable project. This fetch step
uses the network and runs third-party configuration scripts. Use a
separate build environment with no devices, credentials or other mounts.

```bash
set -euo pipefail
export FETCH="$(mktemp -d)"
mkdir "$FETCH/main"
printf '%s\n' 'cmake_minimum_required(VERSION 3.16)' \
  'include($ENV{IDF_PATH}/tools/cmake/project.cmake)' 'project(usb_inputs)' > "$FETCH/CMakeLists.txt"
printf '%s\n' 'idf_component_register(SRCS "empty.c")' > "$FETCH/main/CMakeLists.txt"
printf '%s\n' 'void app_main(void) {}' > "$FETCH/main/empty.c"
printf '%s\n' 'dependencies:' '  espressif/esp_tinyusb: "==1.7.6~2"' \
  '  espressif/tinyusb: "==0.21.0~6"' > "$FETCH/main/idf_component.yml"
docker run --rm --pull=never --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$FETCH:/project" -w /project \
  espressif/idf@sha256:00e94c6ff8bc1f7bd22b234ff43db3f3056cb33dedac6819df9fbedbcb5c6ebb \
  bash -ec 'git config --global --add safe.directory /opt/esp/idf
            idf.py -D IDF_TARGET=esp32s3 reconfigure'
export COMPONENTS="$FETCH/managed_components"
```

[inputs.json](inputs.json) pins both registry CHECKSUMS.json files.
The builder verifies each selected file against its manifest, including
the component CMake files. It stages selected upstream files from
[the common lock](../sources.json) and the extra OATH inputs. It checks
the patched applet digest. The build has no Pico project or SDK dependency.
It omits the upstream ST USB stack and prebuilt applets.

## Verify offline

Use Linux with a C11 compiler, GNU ld, Mbed TLS 3 development files
and Python 3.11+. The native harness uses memfd and the system
`libmbedcrypto`. On Arch it also searches the mbedtls3 subdirectories.
From the repository root with `CORE` and `COMPONENTS` set above, run

```bash
set -euo pipefail
python3 -B -m unittest discover -s firmware
python3 -B -m unittest device_profiles.test_canokey
python3 -B -m unittest discover -s oath_lab -t .
bash firmware/oath/tests/ccid/run.sh "$COMPONENTS"
python3 -B firmware/oath/tests/native.py "$CORE"
ASAN_OPTIONS=detect_leaks=0 CC=clang python3 -B firmware/oath/tests/native.py --sanitize "$CORE"
export OUT="$(mktemp -d)/builds"
python3 -B firmware/oath/build_lab.py "$CORE" "$COMPONENTS" "$OUT"
```

The packet tests simulate the USB controller and application, including
the real TinyUSB stack when given both registry components. The native
test runs the real applet, CCID receiver, littlefs and Mbed TLS HMAC
through an emulated partition. Separate processes share only simulated
flash. Tests cover insufficient authority, malformed requests and records,
a nonblank partition, failed reads, a torn counter write and cold recovery.
Neither harness establishes that a physical device works.

The builder stages two empty trees. In each, a network-disabled container
builds the bootloader, partition table, app and ELF at the same in-container
path with a fixed source date. It checks both compiler databases, the
image map, SDK flags, required and excluded symbols, image headers and
all four [reference digests](expected.json). Expect a match for both
trees. Inspect a mismatch before changing pins. Both trees are retained
under `OUT`. The builder never opens a device.

## What runs

- One full-speed CCID 1.10 interface, one T=1 slot and short APDUs.
  [usb.c](main/usb.c) supplies an application class driver to TinyUSB.
  [ccid.c](main/ccid.c) handles packet assembly, power, parameters,
  status and transfer. A bus reset clears selection. An abort cannot
  undo a completed operation. This is a limited lab reader, without a
  PIN pad, extended APDUs, a WebCCID endpoint or additional applets.
- [lab.c](main/lab.c) parses each command with the Core parser and permits
  an exact SELECT, LIST, public PUT, single truncated CALCULATE or named
  DELETE. The firmware checks names, seed bytes, algorithms, counters,
  supplied factors and record metadata independently of the host.
  There is no general key import, reset, change-code or login path.
- [The Core patch](counter.patch) clears reused records, uses `offsetof`
  for the counter field and copies the current counter before advancing
  storage. Upstream would hash the incremented value. The patch preserves
  the successor before sending a reply, so a dropped reply can consume a
  counter. The firmware stops at ten. Never retry an uncertain calculation.
- [storage.c](main/storage.c) requires the exact unencrypted 1 MiB
  partition at `0x200000` with 4 KiB sectors. The first format requires a
  successful all-erased scan. Existing stores require the expected root,
  format marker, empty access-code attribute and eight-byte handle.
  A mount or I/O failure does not authorize formatting. The random handle
  correlates boots and conveys no authority.

See the [hardware procedure and risks](../../docs/oath.md) before considering
an installation. The lab image and its USB identifiers are for a controlled
bench only.
