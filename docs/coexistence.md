# Batch 5 · Four applets sharing one USB device

[Issue #62](https://github.com/cortezbuilds/hardware-keys/issues/62)
tests the unchanged [Batch 4 application](bringup.md#build-and-simulation)
on one disposable ESP32-S3. The USB interfaces can compete for one worker.
The worker executes one request at a time. The [supervised procedure](../combined_lab/coexistence.md)
describes the exact operation order, stop conditions and physical steps.

## Reproduction and build evidence

Start from the reviewed [Batch 4 revision](https://github.com/cortezbuilds/hardware-keys/commit/039cece8d4cfc268d635f32a6b5580f1071d32d1)
with the Batch 5 acceptance changes. Use the [pinned inputs](third-party.md)
and [offline environment](../firmware/bringup/README.md#build-and-simulate-offline).
These commands use no USB devices.

```bash
set -euo pipefail
umask 077
ulimit -c 0
OUT="$(mktemp -d)/build"
python3 -B firmware/bringup/reproduce.py "$CORE" "$DEPS" "$COMPONENTS" "$OUT"
python3 -B -m unittest discover -s combined_lab -t .
python3 -B -m unittest discover -s firmware
for tree in one two; do
    python3 -B -m combined_lab.simulate "$OUT/$tree"
done
python3 -B firmware/storage/check_store.py "$CORE" "$DEPS" "$COMPONENTS"
```

Both clean builds matched the exact inputs, map, compiler plans, bootloader,
partition table, application, ELF and marker in the [manifest](../firmware/bringup/expected.json).
The app SHA-256 remained
`ecc6980bebbeb8fbe2a91038866d117257dfa4e4bd40daebe6fd34276fdeefc7`.
The optimized and ASan/UBSan Linux runs passed the populated reset refusal
checks and two simulated cold starts on each build. The separate storage
suite passed both 4 × 4 matrices, exhaustion, interruption and recovery
in optimized and sanitized runs. Software crypto is outside the sanitizer
coverage of the combined simulation. USB controller doubles cannot
establish hardware timing or real browser interoperability.

## Physical preparation

The operator approved replacement of the prior disposable identities
on the same board. After matching the private ROM binding, protection
state, revision, 16 MiB geometry, both store digests and installed sector
contents, the supervisor erased only the combined partition
`[0x300000, 0x400000)` and wrote its 64-byte first-install marker.
Only that range was eligible for installation. Readback verified the
marker, erased padding, bootloader, table, application and the separate
standalone OATH store. Two normal starts and empty applet checks preceded
fresh enrollment. No firmware or physical fuse change was required.

The host used Linux x86-64, PC/SC Lite 2.5.5, libccid 1.8.4, pyscard
2.3.2, esptool 5.7.0, GnuPG 2.4.9, Git 2.56.1, python-fido2 2.3.0, Chromium
159.0.8154.58 and the [pinned OpenSC libraries](../combined_lab/cards.md).
The signing key and reference native interfaces were absent. All card,
browser and Git tests used private clients, disposable credentials and
local data only.

## Physical contention

| Owner and challenge | Required result | Observed on the repeated run |
| --- | --- | --- |
| OpenPGP signing with BOOT released | Refuse without changing the counter | Refusal in 30.02 s, counter stayed at 6. A separate press produced a valid signature and counter 7. |
| Signing in progress, GetInfo at the first CCID time extension | Exact HID CHANNEL_BUSY, no hidden second job | Busy in 7.164 ms. Signing refused after 30.02 s. Counter stayed at 7 and touch returned to its original state. |
| CTAP Selection waiting, CCID GetSlotStatus | Exact SLOT_BUSY for the pending sequence | Busy in 9.267 ms. Another keepalive confirmed that Selection still owned the slot. |
| Cancel the waiting Selection on its own channel | One cancellation, no extra or stale output | Selection through cancellation took 215 ms. The nonce echo, subsequent discovery and card status all matched. |
| MakeCredential without BOOT | Request presence and deny | Denial after 30.027 s. |
| MakeCredential with one press, then Selection | Valid packed self-attestation, altered challenge rejected, require fresh presence | Counter 1. The next request on that channel timed out after 30.007 s. |

The initial overlap checks also passed. Their measured busy times were
8.555 ms for HID and 9.268 ms for CCID. An earlier guide signaled a
press before receiving UPNEEDED. That registration failed after about
31 seconds. The cause of the missed press is unknown. The supervisor
stopped, verified the image and used the pinned read-only littlefs
reader in memory to check just the test signing counter. It was still
zero. No PIN had been set and the only resident slot remained empty.
The same peers and retry budgets matched after restart. The guide now
waits for the first UPNEEDED report before the cue. A fresh, separately
supervised trial passed after repeating both contention directions.
The host also enforces a one-second busy cutoff before proceeding with
another job. Timings exclude the additional 150 ms quiet check.

## Removal and credential continuity

Chromium registered one discoverable localhost credential at counter 2.
Three new browser profiles required user presence and verification on
the same account. Each sign-in omitted the username and credential list.
The relying party stayed in memory across both interruptions.

| Checkpoint | OpenPGP counter | WebAuthn counter | OATH |
| --- | ---: | ---: | --- |
| Before native removal | 7 | 3 | First 47 answers, next HOTP at 5 |
| After native recovery | 10 | 4 | Same handle, four records and 42 time checks |
| After cold recovery | 13 | 5 | Same handle, four records and 42 time checks before cleanup |

Native USB was removed with a read-only Selection waiting for presence.
The HID handle hung up without a terminal result, usbfs stopped working
and the serial bridge remained at its original enumeration. The old
binding failed throughout six seconds of absence. On return the same
serial bridge, continuous low-water readings, new USB and HID bindings
and public peers matched. No ROM restart was requested for that recovery.
There is no cryptographic device identity in these USB descriptors.

For full power loss the operator disconnected both cables and confirmed
there was no other power source. Both old handles retired and both paths
stayed absent together for six seconds. After reconnection the supervisor
matched the ROM, protection state, marker, image and standalone store
and observed a fresh normal boot before any credential request.
This includes an additional serial reset for readback.

At all three stages Git verified the temporary commit and annotated tag,
the detached signature passed, all 320 decrypted bytes matched, local SSH
verified and OpenSC signed with a distinct P-256 key in PIV 9C. Altered
challenges failed. The complete card identities, retry state and restored
touch policy matched at the expected counters. The same resident public
key, credential and account matched before each recovery sign-in.

The original 94 public OATH calculations passed, including rollover,
rollback and HOTP resumption at 5 after power loss. The two additional
42-answer time checks brought the total to 178 without extra HOTP
increments. The four test records and one matching browser credential
were removed. Both discovery and explicit-ID assertion attempts failed
as expected. A final ROM comparison verified the standalone digest and
firmware. A fresh boot showed the same card keys, counter 13, full retry
budgets, empty OATH list and one free resident slot.

## Observed resource margins

| Smallest observed free bytes | Worker stack | Internal heap | Main stack |
| --- | ---: | ---: | ---: |
| [Required floor](../firmware/integration/worker/README.md#memory-gates) | 4,096 | 32,768 | 4,096 |
| Initial first-install boot | 30,960 | 272,576 | 28,872 |
| Enrollment, touch and initial contention | 28,016 | 272,552 | 30,024 |
| Repeated contention through native recovery | 26,640 | 272,552 | 29,944 |
| Cold recovery through cleanup | 26,496 | 272,552 | 30,072 |
| Smallest margin above floor | 22,400 | 239,784 | 24,776 |

Fourteen samples covered the final two workload boots. UART values are
historical minima within one boot. They cannot establish interrupt stack
usage, peak arena demand or the largest contiguous allocation.

The [worker](../firmware/integration/worker/README.md) has one mailbox,
two 2,048-byte buffers and no waiting slots once occupied. In both
contention directions the first request held the sole slot. One
competitor per window received busy and no deferred result appeared.
This is the observed saturation boundary. Queue depth was inferred from
responses and the compiled limit, without internal queue telemetry.

The longest timed exchange was the 30.027 s FIDO refusal, leaving
14.973 s against the [45 s mux deadline](../firmware/composite/mux.c).
The slowest busy response across both runs was 9.268 ms, leaving
990.732 ms against the host limit. The complete repeated card verification
bundles took 2.537 s and 2.661 s. The corresponding OpenSC checks took
482 ms and 470 ms. These include client work. They describe this
workload only. Hard real-time guarantees remain unverified. Neither operator
readiness nor browser startup counts as worker time.

## Reset evidence for #62

Native USB removal ends a session while serial power can keep the worker
running. Full power loss forces a cold boot from the committed volume.
A scoped applet reset destroys that applet’s state. This last operation is only
available inside the [#59 Linux fixture](../firmware/storage/README.md#observed-change-and-reset-matrices).
The [combined firmware](../firmware/bringup/README.md#storage-and-recovery)
has no reset grant, external witness, second bank or recovery command.
Do not send applet reset probes to a board.

| Target | #59 change in a private copy | #59 scoped reset in a private copy | Combined target running on Linux |
| --- | --- | --- | --- |
| OpenPGP | Replace three keys, retain two user tries | Clear keys, restore three tries | Refuse Terminate after administrator authentication |
| PIV | Replace 9C, retain two user tries | Clear 9C, restore three tries | Refuse Reset after management authentication |
| CTAP | Add a second resident | Rotate storage secrets and clear residents | Refuse Reset with the single resident present |
| OATH | Add TOTP, keep handle and HOTP position | Rotate handle and clear records | Reject selection of Admin, the only Core reset route for OATH |

Run [both #59 matrices](../firmware/storage/README.md#reproduce) and the
[combined simulation](../firmware/bringup/README.md#build-and-simulate-offline)
in optimized and sanitized builds. In #59 only the named applet may
change. Compare the three peers on fresh processes after normal publication
and recovery of a fully sealed pending update. A torn write must block use.

In the combined simulation, require refusal without a button request.
After each row compare all three OpenPGP keys and the signature counter,
PIV identity, 9C key and certificate, card and CTAP retries, the sole
resident’s RP, user handle, ID and public key, and OATH handle and list.
The next cold boot checks HOTP continuity at 5 and a signed login checks
the next CTAP counter. No reset of the persistent applets is measured on
hardware. Refusal, scoped fixture deletion and session revocation each
test a different property.

Only interrupt a request known to be free of persistent changes. Keep
BOOT released during cancellation. Discard old clients and wait for
cleanup before testing a fresh session. Record worker, heap and main
stack minima for each workload, abort and restart. Stop on any peer
drift, missed deadline, uncertain result or host change. Never replay a
credential request. A canceled write can leave this volume unusable.

## Remaining limits

The board retains disposable card keys, test PINs and readable storage.
Logical deletion leaves possible remnants. The independent OATH area
remains reserved for the previous standalone image. Recovery of that
profile would require its original firmware and separate permission.
No production credentials, simultaneous successful jobs, interrupted
physical writes, arbitrary host workloads, hardware rollback resistance
or desktop support were tested. Keep the independent devices as references.
The [next desktop gate](https://github.com/cortezbuilds/hardware-keys/issues/63)
requires a separate decision and a verifiable binding for this serial-less
USB profile.
