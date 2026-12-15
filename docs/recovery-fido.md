# Two-board recovery and passkey results

On 15 December 2026 the lab recovered one local account after disconnecting
its PIV primary. A separate ESP32-S3 proved possession of its own FIDO key.
In a second exercise Chromium created a discoverable credential on that
board. Chromium and Brave both signed in without a username.

## Hardware and separation

The primary kept its existing [OpenPGP and PIV image](presence-piv.md).
The operator approved a separate, bare ESP32-S3 revision 0.2 with 16 MiB
flash for erasure. We matched its new UART bridge and native USB path
against the ROM identity, checked flash protections and existing key locks,
then rechecked the bindings before the single erase. The signing YubiKey
was physically absent during all FIDO operations.

Only the second board received firmware. Both builds matched byte for byte.
All three image ranges matched readback before boot. After boot the board
enumerated as Pico FIDO and the protection inventory matched. We initialized
its FIDO PIN once. The devices and PINs are disposable lab fixtures. Keep them
away from real accounts.

## Reproduce the FIDO build

Use two clean checkouts at the following revisions. Follow the
[M01 build environment](../prep/README.md) for the managed components,
container mount at `/project` and offline build. Use the same component
lock in both trees. The SHA-256 of `dependencies.lock` was
`0428a950670c89ae43329cb719fb5a909fddc6f18a8c5a8c8c477edc9c0d17c9`.

| Input | Revision or location |
| --- | --- |
| [Pico FIDO v8.0](https://github.com/polhenarejos/pico-fido/tree/6ffcb81191c7f4e44337e0eaecc788ba6db03b75) | `6ffcb81191c7f4e44337e0eaecc788ba6db03b75` |
| [Pico Keys SDK](https://github.com/polhenarejos/pico-keys-sdk/tree/7c5f4d9b95d5c17531a45c74c673822242d4d376) | `7c5f4d9b95d5c17531a45c74c673822242d4d376` at `pico-keys-sdk` |
| [TinyCBOR v0.6.1](https://github.com/intel/tinycbor/tree/c0aad2fb2137a31b9845fbaae3653540c410f215) | `c0aad2fb2137a31b9845fbaae3653540c410f215` at `pico-keys-sdk/third-party/tinycbor` |
| ESP-IDF v5.5 | `8c750b088c7cd857d079c0eeb495da199b359461` |
| Container | `espressif/idf@sha256:00e94c6ff8bc1f7bd22b234ff43db3f3056cb33dedac6819df9fbedbcb5c6ebb` |

Run inside each fresh source root in that container. These steps build
files only. Review [first-boot risks](../SECURITY.md) independently before
any hardware change.

```bash
set -euo pipefail
export SOURCE_DATE_EPOCH=1787518681
printf 'REPO=https://github.com/intel/tinycbor.git\nREF=v0.6.1\n' > pico-keys-sdk/third-party/tinycbor/.picokeys_dep_source
cat > sdkconfig <<'CONFIG'
CONFIG_APP_REPRODUCIBLE_BUILD=y
CONFIG_EFUSE_VIRTUAL=y
# CONFIG_EFUSE_VIRTUAL_KEEP_IN_FLASH is not set
CONFIG_ESP_COREDUMP_ENABLE_TO_NONE=y
# CONFIG_ESP_COREDUMP_ENABLE_TO_UART is not set
# CONFIG_MBEDTLS_HARDWARE_AES is not set
# CONFIG_MBEDTLS_HARDWARE_GCM is not set
CONFIG
flags="-DFORCE_BUTTON_WAIT=1 -UMBEDTLS_AES_ALT -UMBEDTLS_GCM_ALT"
idf.py -D IDF_TARGET=esp32s3 -D PROJECT_VER=m5-lab-8.0 \
    -D ENABLE_OATH_APP=OFF -D ENABLE_OTP_APP=OFF -D ENABLE_PQC=OFF \
    -D FORCE_BUTTON_WAIT=ON -D "CMAKE_C_FLAGS=$flags" -D "CMAKE_CXX_FLAGS=$flags" reconfigure
ninja -C build -j 6
sha256sum build/{bootloader/bootloader.bin,partition_table/partition-table.bin,pico_fido.bin}
```

Check the generated bootloader and application configuration for
[RAM-only virtual eFuses](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/efuse.html#virtual-efuses).
Secure boot, flash encryption and virtual eFuse persistence were off.
Check the FIDO compile command for forced button waits. Compare both sets
of binaries and the generated flash layout. The lab used the 4 MiB image
layout, DIO at 80 MHz.

| Image | Offset | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Bootloader | `0x0` | 22976 | `dbe8658ef39d24abc82c1cc49ddc4f1d7a24d4b5d82da426292b323064b15e99` |
| Partition table | `0x8000` | 3072 | `477e4a5053a75f3528aacbf9e6951ee61f5fec4b6fc58656c7102076192c5953` |
| Application | `0x20000` | 592528 | `919e2790fe5d9d1d4f90a5ca10df34e20effafedb47a95835841225128f96d70` |

## Physical checks

Use the [supervised commands and prerequisites](../passkey_lab/README.md).
The run used their Python operations through a temporary desktop guide,
with isolated browser profiles and local PIN handling. The guide paced
the operator's BOOT presses. No hardware-only key was exported.

| Issue and command | Expected | Observed |
| --- | --- | --- |
| #28 · `python -B -m passkey_lab` | Verify two distinct identities. Deny the absent primary and recover with the backup. | PIV 9C signed the enrollment and login challenges. The FIDO board proved a distinct key. The primary's native port disappeared while both serial paths stayed present. Primary login failed, recovery succeeded, and a fresh backup login succeeded with the primary still absent. The local service rejected the revoked primary. |
| #29 · same run with libfido2 1.17.0 and python-fido2 2.3.0 | Require physical presence and PIN verification on the second board. | A no-press registration failed with CTAP operation denied after about 30.5 seconds. The successful run verified a packed ES256 registration and three fresh signed assertions for localhost. All had UP and UV. The resident store was empty afterward. |
| #30 · `python -B -m passkey_lab.browser` | Create one discoverable credential, identify the account from the response and verify the signature without an allow-list. | Chromium 159.0.8154.58 registered and signed in. Brave 159.0.8154.59 signed in using the same passkey in a new profile. Both sign-ins verified UP and UV. CTAP credential management matched the sole resident entry by RP, account, credential ID and public key. |
| #30 · targeted deletion in the same session | Remove only the verified entry. Recheck the device and try signing in again. | The count fell from one to zero. RP and credential enumeration confirmed absence. Brave indicated the security key was unregistered. Closing that dialog returned cancellation. The service retained exactly two verified logins. A separate inspection confirmed an empty store and eight remaining PIN attempts. |

The initial attempts included missed presses and a press on the idle board.
Tracing its native cable distinguished the two. One later assertion failed
after 18 seconds. In the pinned [button handler](https://github.com/polhenarejos/pico-keys-sdk/blob/7c5f4d9b95d5c17531a45c74c673822242d4d376/src/button.c#L105-L166)
the release deadline is 15 seconds from the request start even though
the initial wait lasts 30 seconds. Press and release promptly. All four
operations in the final recovery run completed within eight seconds each.

After reconnection, all three OpenPGP fingerprints and the primary's PIV
key and certificate still matched. PIV had all three tries left. The
temporary serial permissions were removed. The host isolation and global
Git configuration checks matched their starting values.

## Fixtures and limits

Run `python -B -m unittest discover -s passkey_lab` and
`node --check passkey_lab/client.js`. Offline tests cover replay, different
origins, changed targets, missing presence or verification, wrong handles,
PIN cleanup and deletion refusal. Separate virtual CTAP2 tests in both
browsers also completed registration and login. The physical passes above
used real USB with virtual authenticators disabled.

The two browsers share Chromium code. Only Chromium created the physical
passkey and only Brave ran the post-deletion attempt. The test service
kept its state in memory. Revocation applied only to that account.
The run did not evaluate persistence through a second-board cold boot,
attestation chain trust, production key protection or a combined firmware.
