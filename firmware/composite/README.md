# Composite USB and application identities · Batch 2

[#56](https://github.com/cortezbuilds/hardware-keys/issues/56) and
[#57](https://github.com/cortezbuilds/hardware-keys/issues/57) connect the
[Batch 1 worker](../integration/worker/README.md) to TinyUSB on Linux and
link the same transport into an ESP32-S3 probe. **Keep the three boards
separate.** The probe has no USB startup, store, provisioner, host profile
or installation command. All functional results here are simulated.

## Reproduce

Use the [Phase C inputs](../combined/README.md#inputs) including the cached
ESP-IDF container, hashed wheels and both registry packages. See the
[component inventory](../../docs/third-party.md#integration-batch-2).
Use a disposable Linux x86-64 build environment with no device access.
Run from the repository root with the host test dependencies installed.

```bash
set -euo pipefail
python3 -B -m unittest discover -s firmware
python3 -B -m unittest device_profiles.test_profiles device_profiles.test_canokey passkey_lab.test_target
python3 -B firmware/combined/session/run.py "$CORE"
python3 -B firmware/combined/session/run.py "$CORE" --sanitize
python3 -B firmware/composite/verify.py "$CORE" "$DEPS" "$COMPONENTS"
```

[verify.py](verify.py) requires the Batch 1 input digest before layering
the pinned USB components and local patches in each new directory. It
checks the final digest before running [build.sh](build.sh) with network
and image pulls disabled. Expect two passes matching [expected.json](expected.json)
including the compiler plans, map, ELF, app, partition table, bootloader
and resource checks. Stop on any difference. Keep the logs private, check
inputs and review the diff before changing any baseline. Discard the
temporary build on failure. No device recovery is needed.

## USB identity and budget

[usb.c](usb.c) uses the **shared, non-unique** [pid.codes private test
pair](https://pid.codes/1209/0001/) `1209:0001`. Never manufacture, sell
or distribute devices with this pair. Obtain a suitable assigned pair
before distribution. The strings are `Cortez Builds` and `Composite Lab`
with no USB serial. Neither descriptors nor zero-valued application
identities authenticate a device. Tests use synthetic USB and HID trees
to confirm that the reference card, passkey and OATH adapters reject the
candidate and ambiguous matches. Their production paths are unchanged.

The 118-byte full-speed configuration uses 64-byte EP0, bulk OUT/IN
`01/81` for CCID and interrupt OUT/IN `02/82` for FIDO. The HID report
descriptor has 34 bytes, no report ID and 64-byte input and output.
Only interrupt OUT supplies requests. The [HID change](hid.patch)
rejects control SET_REPORT and clears report buffers on reset.

For the [S3 USB controller](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-reference/peripherals/usb_device.html)
the pinned TinyUSB DWC2 port counts seven endpoint slots for the RX
calculation and permits five concurrent IN endpoints. This layout uses
three including EP0. With slave mode, DMA off and no bulk double buffering,
`calc_device_grxfsiz` needs 13 + 1 + 2 × (16 + 1) + 2 × 7 = 62 words.
Three TX FIFOs need 48 words. The total is 110 of 256 words. This is
a static budget. It does not measure throughput or physical FIFO behavior.

## Application identities

Apply [identity.patch](identity.patch) to the exact staged Batch 1 sources.
It changes the GetInfo generator, Core CTAP response, APDU router,
OpenPGP identity and PIV extensions under the existing Apache-2.0 terms.
The independent test code uses MPL-2.0.

- **FIDO** uses CTAPHID only. The APDU router rejects the upstream private
  FIDO alias. GetInfo names USB, ES256, `credProtect`, PIN protocols 1 and
  2 and a 1,308-byte message limit. The two version strings are
  `FIDO_2_0` and `FIDO_2_1`, including [Selection](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#authenticatorSelection).
  These are protocol targets without certification. Reset is disabled.
  GetInfo omits the long-touch and reset transport fields. The optional
  [reset transport list](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html#authenticatorGetInfo)
  cannot be empty when present.
- **Attestation** uses a zero AAGUID in both GetInfo and authenticator
  data. The [packed self-attestation](https://www.w3.org/TR/webauthn-3/#sctn-packed-attestation)
  signs with the disposable credential's own key. There is no device
  signing key, certificate chain or issuer claim in the response. This
  proves possession of a credential key only. Enterprise attestation is
  disabled. The simulation makes one non-discoverable credential for
  `lab.invalid` in anonymous storage. Never reuse this store. The upstream
  install check still requires certificate and key markers for a complete
  store and can reinitialize incomplete state on startup. Persistent
  identity, recovery and provisioning remain separate work.
- **PIV** returns its standard application identifiers and version 0.0.0.
  Serial and attestation commands are denied. No trust anchor or issued
  certificate is supplied. Any later 9C certificate must use a separate
  disposable lab issuer and identity.
- **OpenPGP** reports the reserved test manufacturer `0000` and a zero
  serial in both forms of the application identifier. See the
  [OpenPGP card specification, page 16](https://gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.pdf#page=16).
  Other test cards can match. Never use these values to authorize access.

[test_identity.c](test_identity.c) checks encoded discovery data, the
rejected reset and unchanged GetInfo response. It checks the AAGUID,
RP hash, presence flag, credential format, public point and exact set
of attestation fields. The public key must verify the signature over
authenticator data and the client data hash and reject a changed digest.

## Composite protocol arbiter

Only the USB task calls the [arbiter](mux.c). One request may own the
worker from the first input fragment through the final IN completion.
A CCID zero-length terminator counts as part of that completion. The
endpoint adapter must copy bytes on submission, discard old transfers
on controller reset and reset the arbiter on any transfer failure.
Concurrent traffic can get a busy response when its IN endpoint is
available. No auxiliary queue can replace a pending reply.

- [CCID 1.10](https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf)
  uses one integrated T=1 slot and short APDUs. Commands fit 271 bytes,
  replies 268. While processing, the arbiter requests a time extension
  every 250 ms. Section 5.3.1 pairs control and bulk Abort by their own
  sequence number. The first half cancels the slot and the second must
  match within 800 ms. An incomplete pair leaves the card inactive and
  releases HID once cleanup finishes. Power the slot on again. Drain
  remaining bytes of a rejected or expired multi-packet transfer before
  sending another command, or reset the link.
- CTAPHID uses 64-byte reports, one live channel and a 1,308-byte
  request limit. INIT returns interface version 2, lab version 0.0.0
  and CBOR plus NMSG. There is no legacy MSG command. A new broadcast
  INIT replaces the previous channel. Channel numbers are never reused
  during a boot. A matching INIT can resynchronize a busy channel.
  PING stays local. CBOR keepalives report processing or presence needed
  every 100 ms. CANCEL only interrupts a running CBOR job on its own
  channel. Its cancellation status belongs to that original request.
- An 800 ms inter-fragment gap expires an incomplete message. A worker
  job expires after 45 seconds. Both comparisons use unsigned elapsed
  milliseconds. A missing IN completion prevents reuse. Stop and reset
  the transport on a stalled transfer. Never replay a credential request.
- On mount, detach, power cycle, abort, timeout or channel replacement,
  a worker barrier clears authorization before further admission.
  A running callback may finish after cancellation. Its token cannot
  deliver a reply, and cleanup cannot enter the one-entry mailbox until
  that callback exits. A failed cleanup latches the gate until reboot.
  Clearing session state cannot undo a completed write.

[test_mux.c](test_mux.c) simulates time, endpoints and the mailbox.
It covers tick wrap, late cancellation, both Abort callback orders,
competing fragments, discarded tails, stale channels and a failed reset.
It exercises no physical device.

## Presence and revocation

The USB task reports progress and requests cancellation. Only the worker
enters Core. A wait must match both the command transport and Core's current
owner. The worker publishes the unique job token for progress reporting.
A nested or second wait in the same operation fails. Core's old touch flag
and prior OpenPGP or PIV touch times cannot grant a new gesture. OpenPGP
rejects nonzero cache durations and reports zero. The change leaves the
configured choice of whether to require touch in place.

While waiting, sample BOOT every 5 ms, subject to scheduling. Require
release, press and release in that order. Each level must last at least
20 ms over at least three samples. A press that starts early must be
released before a new press can count. A missed pulse, stuck button or
timeout grants nothing. Unsigned elapsed time covers tick wrap. Stop
after 30 seconds or 6,000 polls, whichever comes first. The worker
checks cancellation and USB readiness while polling and again before
accepting the final release. A late cancellation discards the reply.
Cancellation cannot roll back an operation already performed.

The internal one-byte message 3 is mandatory after mount and before
reusing a revoked session. It runs on the worker after earlier callbacks
return. It clears card selection and authorization, response chains,
working buffers, CTAP assertion and management cursors, handle cache and
PIN token permissions. It rotates volatile CTAP key agreement and token
material without reinstallation, persistent writes or replenishing PIN
attempts. An unsuccessful reset must block access. The USB task must
discard old transfers and await this barrier, even if reconnection was
immediate. No hardware button or timing result is claimed here.

Since [Batch 3](../storage/README.md), the first worker operation on a
different interface performs the same cleanup before dispatch. A CCID
client must select and authenticate again after a CTAPHID operation.
A failed rotation blocks both interfaces until an explicit reset succeeds.
Busy replies and transport-only messages do not dispatch an applet.

## Transport evidence

[test_transport.c](test_transport.c) drives the TinyUSB device stack
and HID class through a Linux controller double. The CCID class, arbiter,
worker, applets, software crypto and littlefs implementation are real.
The controller, scheduler barriers, clock, GPIO level and storage medium
are simulated. The native run passed at `-O2` and with AddressSanitizer
and UndefinedBehaviorSanitizer on Core, transport and the fixture. The
software PSA library stays uninstrumented in both passes.

- The fixture reads the wire descriptors, exercises a full-size fragmented
  PING, times out a partial request and checks that one owner can wait for
  a press while the other interface receives busy. A card time extension
  crosses clock wrap. A 64-byte OATH reply requires the terminating ZLP.
  All 94 OATH checks passed through the worker and USB stack.
- Matching cancellation during a real CTAP Selection wait discards late
  completion. Detach with both IN endpoints pending wipes buffers. Immediate
  reconnect while the old worker is blocked returns busy until cleanup.
  A stale HID channel is rejected. PIV requires selection and verification
  again. The fixture checks that the CTAP presence and verification flags
  it set before detach are clear.
- The event hook drops readiness on suspend, unplug and bus reset. Suspend
  revokes the operation even when a card OUT completion was already queued.
  Resume replaces a dropped receive and starts a fresh session. With IN
  pending, the adapter requests soft disconnect for at least 25 ms and
  requires reset and configuration again. Never replay a lost response.

## ESP32-S3 link and limits

The [binding](binding.patch) compiles Core `e8a919b3`, CanoKey Crypto
`265d668d`, TF-PSA-Crypto `0ef26791`, TinyUSB `0.21.0~6` and ESP-IDF
v5.5 `8c750b08` with Xtensa GCC 14.2.0. The Core class engines stay off.
The [link audit](../integration/audit.py) checks callback origins, the
DWC2 driver, startup calls, provider and exclusions. Unused handlers for
disabled features are excluded in the [Core patch](diagnostics.patch).
The [older session test](../combined/session/README.md) now uses a
full-sized CCID response object. Both test paths compile Core with
`-Wall -Werror`. The original OATH-only driver is unchanged.

| Compiled measurement | Bytes |
| --- | ---: |
| App / free in 1 MiB | 294,752 / 753,824 |
| Bootloader / free before partition table | 21,296 / 11,472 |
| Static DRAM data / BSS | 10,836 / 91,544 |
| IRAM | 51,456 |
| Largest of 867 measured frames | 2,144 |
| Traced PIV 9C call sequence | 3,408 |

Frame sums exclude untraced calls and interrupts. Measure runtime stack
and heap margins under load before accepting a device. Startup keeps the
idle worker and RAM-only virtual fuses. It neither enables a PHY nor calls
`composite_init` or `composite_poll`. There is no physical USB, credential,
timing or persistence result. The simulated controller discards outstanding
transfers at reset. Before enabling USB, verify VBUS detection on a board
with separate power, endpoint teardown and stale completion handling,
suspend and re-enumeration, BOOT wiring and task scheduling. Keep the Linux
storage and provisioning fixtures out of any device build.
