# ESP32-S3 preparation

The lead establishes the M17 baseline before M01 and owns every device operation.
`check.py` validates local build artifacts and the lead's observations offline.
It cannot discover a board, authorize a write, erase flash or program eFuses.
Only use trusted, freshly created build directories. Run from the repository root
with Git, Python 3.11+ and PyYAML.

```sh
python3 -m unittest discover -s prep -v
```

Commands emit JSON lines. A zero exit means the specified check ran successfully.
Check the **gate status** separately. Both the source preflight and the dry run
leave their gate blocked pending the remaining work. An invalid input stops the
run at its gate with a nonzero exit. Never use a fixture result as hardware evidence.

## M01 · Two clean builds

[M01 evidence](m01.json) records the source revisions, component versions,
offsets, byte counts and SHA-256 digests. Two fresh workspaces were built at
`/project` in separate containers from
`espressif/idf@sha256:00e94c6ff8bc1f7bd22b234ff43db3f3056cb33dedac6819df9fbedbcb5c6ebb`.
The environment used Python 3.12.3, xtensa-esp-elf-gcc esp-14.2.0_20241119,
esptool.py v4.9.0 and `SOURCE_DATE_EPOCH=1796655698`. The first run resolved
the [component lock](dependencies.lock) and the second reused it. Each ran
`idf.py -D IDF_TARGET=esp32s3 reconfigure` then `ninja -C build -j 6`. All three
binary pairs matched with `cmp`. This is build evidence only.

Use [ESP-IDF v5.5](https://github.com/espressif/esp-idf/tree/8c750b088c7cd857d079c0eeb495da199b359461)
with its exported environment. Check the IDF commit inside the build environment,
including when using a container. Retain the toolchain versions and image digest
with the run notes. Use full history because the firmware embeds the Git commit
count. The following Bash recipe uses two new checkouts. The dependency marker
format comes from the SDK's `cmake/deps.cmake`. Its `REF=main` for libcvc is a
cache label only. The detached commit below pins the code. A recursive submodule
update would revert the SDK and lose the endpoint fix. The deliberate SDK gitlink
override made `git describe --tags --dirty` report `nightly-main-dirty` during
the builds. The repeat recipe sets the same application version explicitly
so later tag changes cannot alter the image. Both builds reuse the checked-in
lock. To match the container paths, mount each project at `/project` for its
configure and compile steps.

```bash
set -euo pipefail
umask 077
test "$(git -C "$IDF_PATH" rev-parse HEAD)" = 8c750b088c7cd857d079c0eeb495da199b359461
idf.py --version
xtensa-esp-elf-gcc --version
export SOURCE_DATE_EPOCH=1796655698
work=$(mktemp -d)
for name in a b; do
    project="$work/$name"
    git clone --no-checkout https://github.com/polhenarejos/pico-openpgp.git "$project"
    git -C "$project" checkout --detach 9b232765dc32859ff5ba59856aa13562be18e51c
    sdk="$project/pico-keys-sdk"
    git clone --no-checkout https://github.com/polhenarejos/pico-keys-sdk.git "$sdk"
    git -C "$sdk" checkout --detach c9a722795cc8ded53738fd5a7d2a854c4d2d7e48
    python3 prep/check.py pins "$project"
    while read -r dep remote ref sha; do
        directory="$sdk/third-party/$dep"
        url="https://github.com/$remote.git"
        git clone --no-checkout "$url" "$directory"
        git -C "$directory" checkout --detach "$sha"
        printf 'REPO=%s\nREF=%s\n' "$url" "$ref" > "$directory/.picokeys_dep_source"
    done <<'PINS'
mbedtls Mbed-TLS/mbedtls v3.6.8 82e69999f91126589a28b70dd75b69fbcabe2711
libcvc polhenarejos/libcvc main 54562afc4d620c8bdb118183c0db49048baa0b2c
PINS
    cp prep/dependencies.lock "$project/dependencies.lock"
    printf 'CONFIG_APP_REPRODUCIBLE_BUILD=y\n' > "$project/sdkconfig"
    (cd "$project" &&
        idf.py -D IDF_TARGET=esp32s3 -D PROJECT_VER=nightly-main-dirty reconfigure &&
        ninja -C build -j 6)
done
for image in bootloader/bootloader.bin partition_table/partition-table.bin pico_openpgp.bin; do
    cmp "$work/a/build/$image" "$work/b/build/$image"
done
builds=("$work/a" "$work/a/build" "$work/b/build" --second-source "$work/b")
python3 prep/check.py build "${builds[@]}" > "$work/m01.json"
```

The validator requires the accepted component lock hash and application version.
Compare the new result to the original M01 evidence before use. The SDK
defaults select a 4 MiB layout even on larger flash. The generated esptool header
settings are DIO, 4 MB and 80 MHz. The validator checks the generated file set,
offsets, image headers and limits against the pinned SDK configuration. It rejects
encrypted images, unexpected options, shared files and any difference in the two
manifests. If blocked, compare the locks, toolchains and SHA-256 digests of the
three images locally. Check [reproducible build settings](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-guides/reproducible-builds.html)
and document the cause before rebuilding. Keep raw builds and logs private.
Identical files alone cannot prove two clean builds or their provenance.

## M02–M04 · Lead observations

Use a private JSON object on stdin. The lead supplies these observations in
order and stops on a failed check. Retain device identifiers only in memory
for local comparisons. Do not pipe raw USB, serial or fuse output into the tool.

- **identity** contains `chip` (ESP32-S3), `revision` (for example `v0.2`) and
  `flash_mib` from the identified serial device. `serial` and `native` are arrays
  of candidate counts before, during and after a single reset via that adapter.
  Require one WCH 1a86:55d3 throughout and one Pico Key 2e8a:10ff that disappears
  and returns. Set `same_ports` and `new_enumeration` only after independently
  matching both physical ports and observing a new native enumeration. Reject
  ambiguous devices or concurrent reconnects. Never probe the signing token.
- **protections** contains only the named integer protection flags shown below.
  Use the identified ESP32-S3's read-only [filtered eFuse summary](https://docs.espressif.com/projects/esptool/en/latest/esp32s3/espefuse/summary-cmd.html).
  Extract numeric field values locally. Reject unavailable, masked or erroneous
  values. Never request key blocks or save a raw dump. Stop on any unexpected
  protection. The validator allows the factory identity/calibration write locks
  and requires the expected existing write locks on both Pico key blocks and
  their USER purposes. It rejects other locks and enabled security features.
- **plan** contains booleans `approved_disposable` and `same_target`, integer
  `prior_erases` for this run, and `accepted_images` copied from the original
  M01 `evidence.images`. Check the board is disposable and target identity is
  continuous before any write. Any prior erase attempt requires recovery review.

```bash
PYTHONPATH=prep python3 -c 'from check import ZERO_FLAGS; print(*sorted(ZERO_FLAGS | {"WR_DIS"}))'
python3 prep/check.py plan "${builds[@]}" --observed < "$work/observations.json"
```

The pinned [SDK startup](https://github.com/polhenarejos/pico-keys-sdk/blob/c9a722795cc8ded53738fd5a7d2a854c4d2d7e48/src/otp/otp_esp32.c#L286-L342)
can permanently initialize unused key blocks 3 and 4 and write-protect them
and their purposes. The [IDF unused-block check](https://github.com/espressif/esp-idf/blob/v5.5/components/efuse/src/efuse_controller/keys/with_key_purposes/esp_efuse_api_key.c)
uses these [write protection bits](https://github.com/espressif/esp-idf/blob/v5.5/components/efuse/esp32s3/esp_efuse_table.csv).
Locks alone cannot prove the contents or provenance of a key. Stop before
flashing if first boot could program eFuses or the state is unclear. Never
program or change locks to satisfy this check. SPI erase destroys flash data
and leaves eFuses intact.

A plan is a dry run. The lead must separately recheck target continuity and
permissions, record the attempt **before** one full erase, write the approved
images at the generated offsets, verify each against its source before app
startup, then observe serial startup for reset loops. If interrupted, preserve
the attempt record, keep the target in download mode when possible and
reconcile what was written and verified before resuming. Never repeat the
full erase automatically.

For completed physical work, retain the original preflight data and add an
**outcome** object with `same_target`, `full_erases`, `verified_images`
(the matching M01 entries only for images actually verified), `serial_app_started`
and `reset_loop`. Record the boot observation interval separately. Use
`--observed` only for actual lead observations. Without it, device checks use
fixture mode. The report validates those observations and cannot replace them.

```bash
python3 prep/check.py verify "${builds[@]}" --observed < "$work/observations.json"
```
