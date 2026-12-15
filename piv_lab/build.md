# ESP32-S3 software AES lab build

This additional profile uses the [M01 source pins and toolchain](../prep/README.md)
with software AES and GCM throughout the application. It keeps the original
authentication policy. The steps below build and test files locally. They never
access a device or install software.

## Reproduce the software AES profile

Follow the M01 two-build recipe in fresh directories with its component lock,
full Git history, pinned ESP-IDF v5.5 image, `/project` mount and
`SOURCE_DATE_EPOCH=1796655698`. In each checkout replace the recipe's
`sdkconfig` creation and configure/build commands with this Bash block.
The two compiler options override the SDK's AES and GCM definitions in both
C and C++. Run the block inside the firmware checkout.

```bash
set -euo pipefail
printf '%s\n' CONFIG_APP_REPRODUCIBLE_BUILD=y '# CONFIG_MBEDTLS_HARDWARE_AES is not set' > sdkconfig
flags='-UMBEDTLS_AES_ALT -UMBEDTLS_GCM_ALT'
idf.py -D IDF_TARGET=esp32s3 -D PROJECT_VER=nightly-main-dirty \
    -D "CMAKE_C_FLAGS=$flags" -D "CMAKE_CXX_FLAGS=$flags" reconfigure
ninja -C build -j 6
```

From the repository root with M01's `work` variable, compare the two builds
and check the linked functions. The 571,232-byte intermediate application has a separate
digest. The bootloader and partition table match [M01](../prep/m01.json).
Keep the original M01 evidence unchanged.

```bash
set -euo pipefail
python3 prep/check.py build "$work/a" "$work/a/build" "$work/b/build" --second-source "$work/b"
(
    cd "$work/a/build"
    sha256sum --check <<'HASHES'
7658f0bdad0e95394e926c477f15e926821f40c0d471b2bc3552746bade2c85e  pico_openpgp.bin
50d7ac8fdd8ebe411aa4a173736834cdb5fd97c18390d91874cca9b264a32a18  bootloader/bootloader.bin
477e4a5053a75f3528aacbf9e6951ee61f5fec4b6fc58656c7102076192c5953  partition_table/partition-table.bin
HASHES
    symbols=$(readelf -Ws pico_openpgp.elf | awk '$4 == "FUNC" && $7 != "UND" {print $8}')
    for name in aes_setkey_enc aes_crypt_ecb gcm_setkey gcm_crypt_and_tag gcm_auth_decrypt
    do
        grep -Fx "mbedtls_$name" <<< "$symbols"
    done
    if grep '^esp_aes_' <<< "$symbols"
    then
        exit 1
    fi
)
```

## Run the offline known-answer tests

On Linux with Bash, Git, a C11 compiler and GNU-compatible linker, run
`bash piv_lab/kat.sh "$work/a/pico-keys-sdk"` from the repository root.
Both tests passed on the host using the pinned SDK configuration and Mbed TLS
sources. The first checks AES-192 ECB encryption and decryption. The second
checks AES-256 GCM ciphertext and tag with associated data, then verifies
decryption and rejects changes to the IV, associated data, ciphertext and tag.

These public test vectors cannot establish that an existing board can still
open its encrypted records. Software AES also affects key storage. The factory
application and `part0` storage occupy separate partitions, but a full erase
destroys stored keys. Follow the [device boundaries](../SECURITY.md) and verify
the original OpenPGP keys and operations separately on any updated lab board.

## Combined image used for N05 through N08

The software AES profile above is an intermediate build. For the final image,
start with two more clean copies of the same pinned M01 inputs. Check the
unmodified source pins first. In each copy apply both reviewed overlays before
configuring with the same software AES options. Keep the Git checkouts on the
same underlying commits. Run this from the lab repository with `project`
pointing to the fresh firmware checkout.

```bash
set -euo pipefail
python3 prep/check.py pins "$project"
git -C "$project" apply --check "$PWD/presence/openpgp-window.patch" "$PWD/piv_lab/opensc-identity.patch"
git -C "$project" apply --whitespace=error "$PWD/presence/openpgp-window.patch" "$PWD/piv_lab/opensc-identity.patch"
git -C "$project" diff --check --ignore-submodules=all HEAD
git -C "$project" diff --ignore-submodules=all HEAD
```

The expected diff is limited to the OpenPGP lab button window and the PIV
application property and Discovery data in three C files. Review the diff
against the two overlays. M01's clean-source check intentionally rejects
modified trees. Keep the M01 manifests and apply the following additional
checks after the combined builds, using `work` for their parent directory.

```bash
set -euo pipefail
for file in pico_openpgp.bin pico_openpgp.elf bootloader/bootloader.bin partition_table/partition-table.bin
do
    cmp "$work/a/build/$file" "$work/b/build/$file"
done
(
    cd "$work/a/build"
    sha256sum --check <<'HASHES'
13d12b4ac7e033859f34149a58465db0a7cba910654035eff86372eed978becc  pico_openpgp.bin
50d7ac8fdd8ebe411aa4a173736834cdb5fd97c18390d91874cca9b264a32a18  bootloader/bootloader.bin
477e4a5053a75f3528aacbf9e6951ee61f5fec4b6fc58656c7102076192c5953  partition_table/partition-table.bin
HASHES
    esptool.py --chip esp32s3 image_info pico_openpgp.bin
)
```

Repeat the linked symbol and known-answer checks above. The combined application
is 571,360 bytes. The two overlays modify
[Pico OpenPGP](https://github.com/polhenarejos/pico-openpgp/tree/9b232765dc32859ff5ba59856aa13562be18e51c),
copyright 2022 Pol Henarejos. Both patches are distributed under
[GNU AGPL version 3](AGPL-3.0.txt). Changes dated 2026-12-15.

The PIV reply uses the six-byte PIX in tag 4F and the nested RID in tag 79.
Discovery returns the complete 7E object once. Certificate data retains the
53 wrapper. See [SP 800-73 Part 1, §2.2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt1-5.pdf)
and [Part 2, Application Property Template](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt2-5.pdf).
