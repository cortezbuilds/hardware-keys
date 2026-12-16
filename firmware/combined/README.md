# Phase C offline checks

[Decision and measurements](../../docs/combined.md) for #33 and #34.
These checks produce temporary Linux test programs and relocatable Xtensa
objects. There is no flash or device command. Leave hardware disconnected.

## Inputs

Use a disposable Linux x86-64 build environment. Follow
[Phase A preparation](../README.md#prepare-dependencies-once) for `CORE`
and the cached ESP-IDF image. Follow [Phase B preparation](../oath/README.md#reproduce-the-inputs)
for `COMPONENTS`. Use the [native prerequisites](../oath/README.md#verify-offline)
plus Clang, sanitizer runtimes and pip. See the [source inventory](../../docs/third-party.md#phase-c-offline-measurements).
Keep credentials and devices outside the build environment.

The following one-time network step fetches TinyCBOR and the nested crypto
gitlinks. Start from the fresh Phase A checkout. Use a new directory for the
eight generator wheels targeting the container's CPython 3.12.

```bash
set -euo pipefail
export DEPS="$(mktemp -d)"
git -C "$CORE" -c protocol.file.allow=never submodule update --init --depth 1 -- tinycbor
fetch_dependency() {
    git init -q "$DEPS/$1"
    git -C "$DEPS/$1" -c fetch.fsckObjects=true fetch --depth=1 --no-tags "https://github.com/$2.git" "$3"
    git -C "$DEPS/$1" checkout -q --detach FETCH_HEAD
    test "$(git -C "$DEPS/$1" rev-parse HEAD)" = "$3"
}
fetch_dependency psa Mbed-TLS/TF-PSA-Crypto 0ef26791ceb1445b0563c40b8e2c073000245a7d
fetch_dependency kem pq-code-package/mlkem-native d2cae2be522a67bfae26100fdb520576f1b2ef90
fetch_dependency dsa Mbed-TLS/mldsa-native 5772b4f4a0105694b1203abb582273f78fa951b7
fetch_dependency framework Mbed-TLS/mbedtls-framework e79f4fdd4877e79a92e6b1e5965132ff0c5cc729
python3 -m pip --isolated download --disable-pip-version-check --no-deps --only-binary=:all: \
    --platform manylinux_2_17_x86_64 --python-version 3.12 --implementation cp --abi cp312 \
    --dest "$DEPS/wheels" --require-hashes -r firmware/combined/requirements.txt
```

## Offline checks

Run from the repository root with the three variables still set.

```bash
set -euo pipefail
python3 -B -m unittest discover -s firmware
python3 -B -m unittest device_profiles.test_profiles device_profiles.test_canokey
python3 -B -m unittest discover -s oath_lab -t .
bash firmware/combined/usb/run.sh "$COMPONENTS"
python3 -B firmware/combined/session/run.py "$CORE"
python3 -B firmware/combined/session/run.py "$CORE" --sanitize
python3 -B firmware/combined/storage/check.py "$CORE"
CC=clang python3 -B firmware/combined/storage/check.py "$CORE" --sanitize
for run in 1 2; do
    python3 -B firmware/combined/measure.py "$CORE" "$DEPS"
done
```

Expect passing unit tests, composite transport and [session](session/README.md)
checks, and matching [storage](storage/README.md) rows. Each measurement
must pass applet selection, scoped resets and all 94 OATH checks and match
[expected.json](expected.json). Stop on a mismatch. Review the inputs,
compiler plan, missing hooks and measured values before updating any pin.
Use a fresh scratch directory after an interruption. Keep raw logs private.

## How it works

- [inputs.py](inputs.py) checks Core, littlefs, CanoKey Crypto and TinyCBOR
  revisions and hashes the selected paths and file contents. It applies
  only the Phase B OATH counter change and checks the resulting digest.
- [measure.py](measure.py) checks four more gitlinks, exports committed
  sources and verifies the crypto tree and wheels. It runs the digest-pinned
  ESP-IDF v5.5 container as the caller with networking off. Its only bind
  mount is a fresh working directory. Pinned upstream generators and
  CanoKey Crypto CMake run inside the container. That CMake applies its
  Ed25519 patch to the staged copy. The top-level Core build never runs.
- [build.sh](build.sh) compiles both class engines, applets, parser,
  crypto and storage. The Xtensa pass uses GCC 14.2.0, `-Os`, long calls,
  function and data sections, stack reports and restricted CTAP algorithms.
  We check the 104-entry crypto compile plan, linkage, retained symbols,
  relocation and static frames. The unmodified generic crypto configuration
  needs platform time and entropy. [platform.h](platform.h) selects
  alternative interfaces without implementing them. The generic partial
  link deliberately permits unresolved symbols.
- The second target is native Linux. [native.c](native.c) uses
  `getrandom`, an anonymous 1 MiB littlefs image, a simulated config page
  and a synthetic tick source. Each child starts without prior applet RAM.
  The parent clears storage after the three-app comparison. Subsequent
  children share the four-app store. [exercise.py](exercise.py) drives the
  existing [public vectors](../../oath_lab/flow.py) through pipes. There
  is no serial, PC/SC, HID device or USB controller access.
- GCC reports upstream packing macro and unused static declaration
  warnings in this experiment. Resolve those and the separate session
  warning before considering a deployable port. Compiler output remains
  local. Matching the metrics does not establish a reproducible final ELF.
