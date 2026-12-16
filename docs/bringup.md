# Batch 4 · Combined ESP32-S3 acceptance

The scope is sequential use of four independent applets on a single
disposable ESP32-S3. [#60](https://github.com/cortezbuilds/hardware-keys/issues/60)
covers OpenPGP and PIV. [#61](https://github.com/cortezbuilds/hardware-keys/issues/61)
uses the same installation for FIDO2 and OATH. The [supervisor procedure](../combined_lab/README.md)
defines the operation order, readiness gates and fail-stop conditions.

## Build and simulation

The [reproduction commands](../firmware/bringup/README.md#build-and-simulate-offline)
use CanoKey Core e8a919b3, CanoKey Crypto 265d668d, TF-PSA-Crypto
0ef26791 and ESP-IDF v5.5. See the [complete pins and patch terms](third-party.md)
and [manifest](../firmware/bringup/expected.json). Both clean offline runs
matched the inputs, compiler plans, map, images and ELF. The reviewed
application contains no Pico firmware. The Linux controller and NOR
simulations passed in optimized and sanitizer builds, including two
simulated reboots. Fault injection tested interrupted writes on copies only.

| Verified payload | Start | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Bootloader | `0` | 21,296 | `e36e2f1288654b88ca70fcfaeff0e78c6992271531d94bae073ae921c922c50b` |
| Table | `0x8000` | 3,072 | `d6018c301adf399cfe670ab2fd5c53bfa549b1808e82cc23155ef12d44dfc2e4` |
| Application | `0x20000` | 316,592 | `ecc6980bebbeb8fbe2a91038866d117257dfa4e4bd40daebe6fd34276fdeefc7` |
| First-install marker | `0x300000` | 64 | `d3269723327cfdb310e4cd8add54d1a771eafedbbd1aeec1030c5edda9174bb7` |

## Hardware preparation

A supervisor used esptool 5.7.0 and the [read-only layout checks](../combined_lab/layout.py)
on the separately authorized disposable device. Other native token
cables and the Git signing key were absent. Serial bridges alone gave
the reference boards no card or authenticator path.

The original standalone OATH interface matched the stored binding. The ROM and
native identities agreed, the expected ESP32-S3 revision and 16 MiB
flash were present, and protection checks found no unexpected locks,
encrypted download, active secure boot or populated user or key blocks.
The installed bootloader, table, application and erased padding matched
both recovery builds. The entire new 1 MiB region was blank.

The first selective installation passed readback and exposed both USB
interfaces. Read-only discovery worked, but ROM output did not provide
the required memory reports. Enrollment stopped. After a second approval,
the supervisor verified the single initial journal entry, replaced the
application, reinitialized only the combined partition and installed the
new marker. Explicit UART0 TX configuration produced the expected reports.
The first capture ended before readiness. A longer recovery check verified
one start, one ready indication and recurring samples. A host check initially
compared process-local object representations. Repeating the read-only
binding with stable device fields passed before any credentials were used.

The supervisor used `read_flash`, bounded `write_flash` with full erase
disabled and `verify_flash`, followed by complete sector comparisons.
No physical fuse programming was requested. The separate OATH region
at `[0x200000, 0x300000)` matched its private digest after both installs.
Restoring standalone operation requires separate approval and the
verified [Phase B images](oath.md). Keep both data regions out of that
write and verify the original digest and identity again. The combined
lab and standalone OATH stores have different handles.

## Physical operations

All card connections used an isolated user PC/SC service and one
private CCID reader. The system service and socket stayed inactive.
During reader discovery the original idle check misclassified an
established private stream as a host listener. The updated check
distinguishes these cases and rejects listeners throughout the run.

| Step | Expected | Measured |
| --- | --- | --- |
| [Card enrollment](../combined_lab/cards.md) | Empty slots, independent P-256 keys and correct certificate bindings | Three OpenPGP keys and one separate 9C key generated on device. Public certificate and origin checks passed. Enrollment took 8.319 s. |
| Git objects and detached signature | Exact signatures accepted and altered input rejected | GnuPG verified a fresh message, the temporary Git commit and annotated tag. Tamper controls failed as expected. The card signed the object payloads. No user Git configuration or remote was used. |
| Decryption and SSH | Match original bytes and accept only the signed challenge | All 320 bytes recovered. Local SSH verification passed and a changed challenge failed. |
| OpenPGP presence | No press must refuse, then one press must succeed | Refused after 30.01 s with counter 6. One BOOT press verified, counter 7. Original touch policy restored. |
| [OpenSC](../combined_lab/cards.py) | Select only the 9C certificate, sign with PKCS#11 and reject altered input | Signature and negative check passed in 0.438 s including session setup. Card points, certificate, counter and retry checks passed. |

| FIDO and OATH step | Expected | Measured |
| --- | --- | --- |
| [Direct CTAP](../combined_lab/fido.md) | Match the HID profile and GetInfo, refuse without presence, verify packed ES256 self-attestation | Denial after 30.03 s with a presence keepalive. One BOOT press verified the disposable nonresident credential and the altered challenge failed. The credential key authenticated the result, with no manufacturer attestation. |
| PIN and discoverable registration | Configure the development PIN once, match an empty slot and require a resident credential | Authenticated inventory was empty. Chromium created a localhost passkey in a fresh profile with user presence and verification. |
| Username-free sign-in | Request no username or allow-list | A second fresh Chromium profile signed in. The account handle, credential, signature, user presence and verification matched. |
| Complete power loss | Both board cables absent, all peers persist | Both USB paths stayed absent together for over six seconds. The operator confirmed no remaining power source. The ROM, images, preserved region, card keys, combined OATH handle and resident credential matched after reconnection. |
| Second username-free sign-in | The same passkey must still work in another fresh profile | Signed in again with presence and verification. The direct credential, registration and two browser assertions yielded counters 1 through 4 in order. |
| [OATH flow](../oath_lab/flow.py) | Verify all 94 results with the original combined handle | Matched 47 before and 47 after the cut. The first subsequent HOTP result matched counter 5. HOTP 0–9, all three TOTP algorithms, boundaries, rollover and rollback passed. |
| Scoped cleanup | Remove only the test fixtures and matched passkey | Empty OATH inventory under the same handle. Zero resident entries, both enumerations empty. Verified-PIN assertions failed with NO_CREDENTIALS both with and without the deleted credential ID. Card peers, OpenPGP counter 7 and retry budgets unchanged. |

The first browser registration timed out at the confirmation step. A
second attempt ended before a confirmed press and the USB enumeration
changed. Sign-in did not start. No cause was established. The supervisor
identified the device again by ROM, checked the images and separate
OATH region, matched all card peers, verified full retries and confirmed
the resident inventory was empty before starting a new ceremony. Only
the new ceremony counts toward the browser results.

The supervisor used a temporary on-screen cue for BOOT and isolated
Chromium profiles in a private virtual display. The RP ran on loopback.
No PIN was submitted through the RP. No hosted account, synced profile
or emulated authenticator participated in the physical tests. Browser
attestation can be stripped. The packed result above came from CTAP.

After cleanup the supervisor returned to ROM and rechecked the full
standalone OATH digest, application, bootloader, table, marker and
protections. All matched. After another boot the FIDO slot was free
with eight tries, the combined OATH inventory was empty and all four
card keys and certificates still matched. The standalone app was not
reinstalled or exercised on this final boot.

## Resources and limits

The physical run used Linux x86-64, PC/SC Lite 2.5.5, libccid 1.8.4,
pyscard 2.3.2, GnuPG 2.4.9, Git 2.56.1, the [isolated OpenSC
libraries](../combined_lab/cards.md), python-fido2 2.3.0 and Chromium
159.0.8154.58. Timings are single observations including host overhead.

| Smallest observed free space in bytes | Worker stack | Internal heap | Main stack |
| --- | ---: | ---: | ---: |
| Required floor | 4,096 | 32,768 | 4,096 |
| Enrollment and first browser trials | 27,104 | 272,552 | 30,040 |
| Registration through first 47 OATH results | 26,640 | 272,552 | 29,976 |
| After power loss through scoped cleanup | 26,640 | 272,552 | 30,008 |

The UART reports historical minima for each boot. They do not measure
the largest available allocation, the crypto arena's peak use or worst-case
interrupt nesting. The [build report](../firmware/bringup/README.md#resource-limits)
also bounds static RAM, individual frames and a traced signing call path.

The lab retains the disposable OpenPGP and PIV keys and development
PINs. Logical removal can leave old pages readable. The finite journal
cannot detect whole-image rollback. There is no secure boot, encrypted
flash, production attestation or supported desktop profile. One
successful sequence cannot establish simultaneous operation, removal
during a command, reset isolation or a reliable host recovery policy.
See [Batch 5](coexistence.md) for subsequent contention, removal,
recovery and isolated reset evidence.
