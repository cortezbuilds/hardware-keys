# Phase C · Combined ESP32-S3 feasibility

For subsequent platform and worker measurements, see
[Integration Batch 1](../firmware/integration/README.md). The results
below describe the original Phase C assessment.

**Keep the three boards separate.** A CCID interface and a FIDO HID
interface fit the controller. Core handled several competing requests in
simulation. The independent port still lacks the platform services,
storage policy and measured runtime margins needed to put credentials on
one board. There is no combined firmware image, installation path or
enabled host profile. No board, signing token or host smart-card service participated
in the following experiments.

This is the blocked integration outcome for
[#33](https://github.com/cortezbuilds/hardware-keys/issues/33) and
[#34](https://github.com/cortezbuilds/hardware-keys/issues/34).
[Reproduction commands](../firmware/combined/README.md) include source
preparation, the native checks and two clean offline measurements.
[Source and license inventory](third-party.md#phase-c-offline-measurements)
covers the selected code. We excluded the ST device stack, Pico sources
and upstream USB bindings. The active Phase B port is unchanged.

## Comparison with the hardware baselines

The middle column summarizes earlier physical runs on separate devices.
The right column records the combined candidate only. **All combined
hardware checks are blocked**, including simultaneous operations after
removal and full power loss.

| Scope | Reference to recover | Combined evidence and missing test |
| --- | --- | --- |
| OpenPGP, board 1 | [Sign and reject changed input, decrypt exact bytes, verify local SSH](presence-piv.md), both with and without a press | Native selection and user authorization only. No combined private-key operation, press or retry-counter evidence. |
| Git, board 1 | [Commit and annotated tag](https://github.com/cortezbuilds/hardware-keys/pull/42), two counter increments, reject both modified payloads | No GnuPG transport. A future test needs a fresh disposable certificate and an isolated local repository. |
| PIV, board 1 | [Separate P-256 9C, certificate, OpenSC PKCS#11 signature, altered data rejected, removed token unusable](presence-piv.md) | Simulated user authorization and applet reinitialization. No independent 9C key, certificate, signature or OpenSC session. |
| FIDO2, board 2 | [Deny on no press, verify registration and three assertions, discoverable credential in Chromium and Brave, scoped deletion](recovery-fido.md) | HID framing and contention only. No CTAP credential or user verification, resident recovery, browser login or deletion. |
| OATH, board 3 | [94 public-vector calculations and HOTP restart at 5 after power loss](oath.md) | All 94 matched in native Core with a fresh process between stages. No physical cold restart of the combined candidate. |
| Desktop | [Explicit target, cancellation, reversible touch settings and firmware comparison](desktop-acceptance.md) | [Negative tests](../device_profiles/test_profiles.py) keep an unknown combined profile outside card discovery, PIN prompts, readback, HID and OATH inventory. No combined GUI discovery. |

## Resource comparison

Two clean runs of the pinned ESP-IDF v5.5 toolchain agreed with the
[recorded measurements](../firmware/combined/expected.json). Values are
bytes. The first three rows use the same Xtensa objects and link roots
with section garbage collection. The last row uses separate fresh native
filesystems with the same applet initialization order.

| Measurement | OpenPGP + PIV + FIDO | Add OATH | Change |
| --- | ---: | ---: | ---: |
| Retained text and read-only data | 288,102 | 292,780 | +4,678 |
| Initialized writable data | 98 | 98 | 0 |
| Zero-initialized data | 24,205 | 24,231 | +26 |
| Empty littlefs including metadata | 20,480 | 20,480 | 0 |

Core always references OATH. The three-app partial link omits the OATH
object, leaving its four entry points unresolved. The four-app link
resolves them. This isolates the incremental object cost while retaining
the shared dispatcher. Both include the Admin and PASS initialization
routines even with the PASS interface disabled. Both retain 3,160 bytes of applet scratch and
1,308 bytes of public-key workspace, already counted above. Neither
object includes a complete ESP-IDF runtime, controller, task stacks or
partition image. The [Phase B layout](../firmware/oath/partitions.csv)
reserves 1 MiB each for app and store. Final flash fit, heap under load,
DMA use and stack high-water marks remain unknown.

**Stack constraint.** The largest OATH compiler frame was 272 bytes.
An optional PIV ML-KEM-768 operation survives the restricted CTAP build.
The caller's 5,024-byte frame and a nested 13,200-byte frame total 18,224
bytes before other callers. The estimate uses GCC stack reports, the
retained call reference and the
[call site](https://github.com/pq-code-package/mlkem-native/blob/d2cae2be522a67bfae26100fdb520576f1b2ef90/mlkem/src/kem.c#L416).
It exceeds the [existing 16,384-byte TinyUSB task](../firmware/oath/sdkconfig.defaults)
by 1,840 bytes. This path is separate from ordinary P-256 9C signing.
Exclude unsupported operations or move work off the USB task and measure
each retained path with margin. No overflow or high-water mark was
measured on a board.

## What the simulations establish

| Fixture | Expected behavior | Observed |
| --- | --- | --- |
| [TinyUSB](../firmware/combined/usb/test_composite.c) | Two interfaces with independent full-speed transfers, no stale reply after reset | A card APDU completed while HID IN was outstanding. A second PING could not overwrite the first. Unplug with both replies pending and reset during a partial CCID frame discarded transfers. |
| [Core with real applets](../firmware/combined/session/combined_io.h) | Contention cannot overwrite a reply or lose selection | While OATH SELECT awaited IN completion, a 234-byte HID PING got busy and the card reply was unchanged. During another channel's fragmented PING, LIST was refused. Four frames echoed exactly, LIST then succeeded, and a session reset required reselection. |
| [Core with synthetic applet handlers](../firmware/combined/session/README.md) | A touch belongs to one operation. Abort, expiry and detach release state. | Matching cancellation interrupted the wait. Wrong-channel and late cancellation did not. Simulated 30 s presence and 800 ms fragment timeouts crossed tick wrap. Incomplete chains blocked HID. Reconnection required fresh selection. |
| [Real applet authorization](../firmware/combined/session/check_selection.c) | Independent user state across selections | Re-selecting PIV retained its own authorization. Switching away cleared PIV and OpenPGP user state. OATH required a new challenge response after a switch and after CCID session reset. The fixture removed its temporary access code. |
| [Shared store](../firmware/combined/native.c) | PIV and CTAP reinitialization leave populated OATH records intact | Calling each applet's install-with-reset function left all 564 OATH bytes unchanged. The next process resumed HOTP at 5. Named deletion left an empty inventory on a further restart. Allocation rose to 24,576 bytes with the fixtures and stayed there after deletion. |
| [Separate stores](../firmware/combined/storage/README.md) | Scoped changes preserve peers and a foreign file blocks Phase B | Removing synthetic peer markers preserved other stores byte for byte. The standalone OATH store used 8,192 bytes empty and 12,288 populated or deleted. Phase B refused a mixed copy without changing it. |

The TinyUSB controller, timers and presence signals were simulated. The
TinyUSB adapter narrows the descriptor span for the unchanged Phase B
driver and drops a second busy echo. The Core tests use a different,
synthetic USB binding. No run joins both layers on silicon. The reset
tests use disposable memory and internal functions. They do not establish
authorization for a reset command, all pairwise key survival, behavior on
interrupted writes or secure erasure. The disposable store held temporary CTAP and factory management
material. We provisioned no OpenPGP signing key, PIV 9C key or resident
credential.

## Why installation stops here

1. **USB and presence.** EP0, bulk OUT/IN 0x01/0x81 and interrupt OUT/IN
   0x02/0x82 with 64-byte data packets fit the
   [S3 endpoint budget](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-reference/peripherals/usb_device.html).
   The [lab driver](../firmware/oath/main/usb.c) explicitly excludes HID.
   Core still needs real send, receive, timeout and disconnect bindings.
   A worker must service cancellation while waiting for presence, attribute
   each press to just one request and invalidate pending work on disconnect.
2. **Platform services.** Generic TF-PSA-Crypto configuration stopped on
   missing time and entropy support. Selecting alternate hooks permits
   measurement. The partial link still needs an entropy provider. Core
   random and configuration-page hooks still resolve to weak defaults.
   Phase A timing and atomic primitives cover only part of the port.
   Verify entropy at initialization and during key creation under the
   [ESP-IDF RNG conditions](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-reference/system/random.html).
   Keep the host simulation's random source and timer doubles off devices.
3. **Storage and identity.** The OATH-only partition admits one file.
   Core needs multiple records and a separate 512-byte configuration page.
   Without complete CTAP provisioning, [Core initialization](https://github.com/canokeys/canokey-core/blob/e8a919b3ccc92316ea5bff0e29797d8593e7e032/applets/ctap/ctap.c#L1011)
   reinitialized a synthetic marker on remount. A real resident credential
   was never used. Require explicit first provisioning, fail closed on
   incomplete existing state and test power interruption and recovery.
   Review and restrict administrative and reset commands before exposing
   the router. Replace upstream attestation identities and the
   [generated NFC and USB claims](https://github.com/canokeys/canokey-core/blob/e8a919b3ccc92316ea5bff0e29797d8593e7e032/scripts/gen_ctap_get_info.py#L178)
   with truthful lab identities and capabilities before enumeration.

## Split-device design and return criteria

Keep board 1 on the OpenPGP/PIV reference, board 2 on the independent
FIDO reference and board 3 on the standalone CanoKey OATH lab. Only the
third firmware is Pico-free. Route by the explicit board and firmware
[profile](../device_profiles/README.md), verify the selected device again
at the operation and stop on ambiguity or removal. Never try the next
reader or authenticator. Each board owns its storage and presence policy.
Loss of board 1 still affects both OpenPGP and PIV. An independently
enrolled recovery method must work without that board. OATH is limited to
public fixtures and supplies no backup credential.

Before reconsidering a combined profile, resolve the above blockers,
review the full link map and input licenses, and authorize a separate
disposable target. Run every row concurrently with both interfaces active.
Repeat after native USB removal and after complete power loss. Require
negative tests for cancellation, missed and overlapping presses, pending
replies, identity changes and scoped resets in both directions. Check
unchanged peer keys, counters and credentials before and after each reset.
On failure quarantine the candidate and keep the three reference stores
intact. Never autoformat, auto-migrate or retry a destructive operation.
