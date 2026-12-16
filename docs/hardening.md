# Verified updates and production hardening

[Issue #36](https://github.com/cortezbuilds/hardware-keys/issues/36) ·
[Classical reference](https://github.com/cortezbuilds/hardware-keys/commit/caf415d89a627bef04ef34bd2f4f4113f94045a7) ·
[Experiment plan](#physical-experiment-plan)

**Decision — retain the reference and block production provisioning.**
This is a design with synthetic tests. The signed update trial ran on
an emulated ESP32-S3. Neither encrypted configuration reached the probe
after restart. Hardware boot, encrypted storage, lockout behavior and an
independent freshness mechanism remain open. No board, account, desktop
adapter or device profile changed. Do not install an emulator artifact.

## Why this needs a new profile

- The [current layout](../firmware/bringup/idf/partitions.csv) has one
  factory application. Its [settings](../firmware/bringup/idf/sdkconfig.defaults)
  use virtual fuses, plaintext storage and no Secure Boot. A secured
  bootloader can outgrow its reserved space. Repartitioning could also
  destroy data or remove the only recovery path.
- The [volume](../firmware/bringup/volume.c) seeds its chain from an
  installation marker tied to the ELF digest, refuses encrypted partitions,
  expects erased bytes and can initialize blank storage at boot. Replacing
  the marker invalidates the chain. Retain the old image with its store.
  Start on fresh media with a new schema. No in-place conversion or silent
  reformat is authorized.
- The [desktop comparison](../combined_lab/compare.py) depends on the
  unprotected ROM. Keep its checks intact. A protected device needs a
  separate authenticated protocol. Until that exists the desktop must
  refuse it. A USB identifier, device-supplied digest or shared test
  certificate cannot establish a trusted identity.

## Threats and trust boundaries

Assume a lost token, physical access to both USB connectors and external
flash, unreliable power, untrusted host software and an untrusted update
mirror. Protect credentials, PIN retries, presence, counters, release
identity and recovery. Availability and confidentiality can conflict.
Prefer a locked device to silently restoring older authorization state.

| Scenario | Required behavior | Residual risk or evidence needed |
| --- | --- | --- |
| Flash removed, copied, replaced or replayed | Per-device encryption, authenticated records and a freshness check outside replaceable flash | Encryption alone admits same-address replay. A full snapshot can also restore retries. |
| Host supplies another product's image, replays a release or changes cables | Signed package, authenticated session, fresh owner approval and device-side policy on every transition | A compromised UI can mislead the owner. Require a trusted way to verify target and release independently. |
| Unauthorized firmware, changed partition table or exposed debug interface | ROM trust chain, bootloader-enforced layout, no production debug or unrestricted downloader | A partition table checksum detects accidents. It cannot authorize destinations. |
| Faulty signed release or power interruption | Keep the prior app until health succeeds. Withhold credential access until confirmation and freshness agree. | Recovery can be lost when an epoch rises. Test with a separate recovery image or replace the device. |
| Lost or compromised signing authority | Independent offline roots, audited release approval, tested rotation and revocation | A fully compromised root or malicious authorized bootloader may require replacement. |
| Invasive extraction, fault injection, side channels, physical button manipulation | Minimize exposed signals and secrets in RAM, keep external recovery credentials and limit use | No claim of tamper resistance, secure erasure, fault tolerance or certification. Independent physical evaluation remains necessary. |

## Proposed trust and provisioning policy

1. **Separate authorities.** Git signatures identify reviewed source.
   Keep the development signing token out of every firmware operation.
   An isolated release process checks the exact source, dependencies,
   effective flags, partition map and two independent unsigned builds.
   Compare content before randomized signing. Record digests of the
   actual signed bytes. Require separate release approval and boot keys,
   offline custody, tested recovery and an auditable release record.
   Publish source, build instructions, public verification keys and
   signed metadata. Decide who controls the roots before provisioning.
   An owner-managed variant can choose its own roots on a fresh target.
   Keep its trust domain separate.
2. **Boot chain.** Use [ESP32-S3 Secure Boot V2](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/security/secure-boot-v2.html).
   ROM verifies the second stage, which verifies the selected application
   with RSA-3072/PSS. Check the layout against a compiled allowlist before
   trusting offsets. Keep bootloader and table outside app updates.
   Plan up to three public-key digests, including an offline successor
   already represented on the bootloader. Verify every surviving boot and
   recovery path under a successor before any separately approved retirement.
   Require a signed monotonic trust policy for package-key rotation.
   Never revoke the last viable key. Quarantine if continuity is uncertain.
3. **Storage.** Plan unique device-generated flash keys and
   [release-mode flash encryption](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/security/flash-encryption.html).
   Protect secret blocks against reads and changes while keeping public
   boot digests readable and write-protected. Inventory block purposes and
   read-protection locks together before Secure Boot closes further changes.
   Account for automatic first-boot key generation, in-place encryption
   and permanent locks even in some development modes. A virtual fuse
   setting cannot establish physical protection. Never interrupt initial
   encryption or use an unreviewed boot to inspect a target.
4. **Interfaces.** Check both pad and USB JTAG paths. Keep development
   unlock policies outside the locked profile. Disable production consoles,
   UART telemetry, memory dumps and diagnostic commands. The
   [restricted ROM downloader](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/security/security.html)
   still permits some writes. The proposed final profile closes it entirely
   only after a recovery decision. The simulator checks restricted mode.
   ROM USB-OTG serial emulation and DFU are unavailable under these
   protections. Test the application's native USB separately.
5. **Enrollment.** Inventory the exact target and locks before any
   destructive step. Use a protected station, stable power, no other
   tokens and a per-device record. Require separate approval for every
   irreversible transition and its first-boot effects. Reject unexpected
   key purposes, partial provisioning, defaults, disabled protections,
   mismatched software or missing readback. Enroll credentials only after
   independent checks on a cold boot.

## Proposed four MiB map

Addresses are half-open. This is a new image contract, irrespective of
additional physical flash. The SDK generates the test table in memory-backed
temporary storage.

| Region | Start | End | Rule |
| --- | ---: | ---: | --- |
| Bootloader reservation | 0x000000 | 0x010000 | Signed second stage, fixed at provisioning |
| Partition table | 0x010000 | 0x011000 | Validate all entries and flags |
| Update selection data | 0x011000 | 0x013000 | Two separate 4 KiB sectors |
| Reserved gap | 0x013000 | 0x020000 | No writes in this experiment |
| Application A | 0x020000 | 0x110000 | 960 KiB |
| Application B | 0x110000 | 0x200000 | 960 KiB |
| Separate OATH range | 0x200000 | 0x300000 | Unassigned, exclude from erase and update |
| New credential range | 0x300000 | 0x400000 | Encrypted dummy partition only in simulation |

No factory or test app. Validate every sector-rounded range and the full
signed length before erasing. With 64 KiB application padding and one
4 KiB signature sector, at most 917,504 unpadded bytes fit. The existing
786,432-byte application budget still fits arithmetically. A synthetic
316,592-byte input needed 11,088 bytes of padding plus 4,096 bytes for
signatures. Neither number predicts the final protected build.

## Admission, trial and recovery

**Two independent version checks.** Use a strictly increasing release
sequence for every update. Reserve the [hardware security version](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-reference/system/ota.html)
for retiring vulnerable generations. The full S3 field has 16 one-way
increments. A lower configured limit leaves fewer. Equal epochs pass
the SDK check, so the floor alone cannot prevent same-epoch replay.
Allow only the current or next epoch. Refuse jumps, wrap and exhaustion.
Keep a viable replacement plan before consuming the last increment.

**One transaction.** Quiesce applets, finish or cancel pending work, drop
sessions and bind approval to one target, its current confirmed state,
the exact release and a fresh session. Require deliberate owner presence
separate from applet requests. Recheck on the device. Any disconnect,
timeout, identity change or ambiguous result ends the attempt. Inspect
durable state and require fresh approval before any further write.

1. Parse a bounded envelope with a fixed domain, hardware profile,
   layout, boot contract and store schema. Verify a pinned independent
   signature and compare sequence, image length, SHA-256, embedded epoch
   and signing policy. Reject unsupported fields and trailing data.
   No bundle-specified erase address or key can grant authority.
2. Write only the inactive slot. Keep an authenticated transport, verify
   the complete readback and native image signature, then request trial.
   Preflight the descriptor before asking IDF to select a partition.
   A rejected downgrade [can erase the requested partition](https://github.com/espressif/esp-idf/blob/8c750b088c7cd857d079c0eeb495da199b359461/components/app_update/esp_ota_ops.c#L599-L635).
3. In trial, check boot state, protections, device identity, entropy,
   memory, both USB functions and all four applet schemas read-only.
   Do not sign, change retries, increment counters or migrate credentials.
   A reset before confirmation must return to the last eligible slot or
   quarantine. If rollback fails, never treat the trial as confirmed.
4. Require a tested recovery route at the **new** epoch before committing.
   A compatible off-device release is useful only if a trusted loader
   can still install it. Otherwise require independently enrolled backup
   access and accept device replacement. A second slot alone is insufficient.
   Evict stale manifests and reject revoked signers in every recovery path.

**The confirmation gap matters.** ESP-IDF v5.5 [persists a valid selection
before updating the floor](https://github.com/espressif/esp-idf/blob/8c750b088c7cd857d079c0eeb495da199b359461/components/app_update/esp_ota_ops.c#L899-L952).
Its [bootloader](https://github.com/espressif/esp-idf/blob/8c750b088c7cd857d079c0eeb495da199b359461/components/bootloader_support/src/bootloader_utility.c#L392-L470)
can advance the floor on a subsequent valid selection. Missing or damaged
selection data can lead to slot scanning and automatic initialization.
Separate approval must precede any operation that could trigger a floor
increase, including confirmation or a restart. Do not rely on a prompt
between these SDK operations.

A production implementation needs a durable intent and a trusted gate
before applet service. Bind the confirmed slot and signed manifest to
an independent, non-replayable record (the **witness**) outside external
flash. Track credential state separately, including the latest authorized
generation and root. Keep both records consistent across recovery.

| Observed state | Permitted action |
| --- | --- |
| Partial candidate or interrupted trial, confirmed slot still valid | Reauthenticate the confirmed slot and its store. Discard trial authority. No automatic retry. |
| New selection confirmed, floor still behind | Block service. Reconcile only the exact authorized transition. Recheck the new floor after restart. |
| Floor ahead of both images, missing witness, changed layout, corrupt selection or inconsistent root | Quarantine. Do not scan for a lower release, clear counters or initialize media. |
| Lost device, lost roots, no eligible recovery image or persistent boot failure | Use an independent authenticator, revoke affected credentials, replace and re-enroll. Never restore an older retry budget or blindly repeat provisioning. |

**Storage remains a separate engineering problem.** A signed app does
not authenticate mutable data. Design a versioned store with device-bound
authenticated records covering schema, applet, generation, position and
content. Use reviewed authenticated encryption with unique nonces and
a separate secret. Validate all records and peer applets before admitting
requests. Keep the prior schema readable through trial. Exclude irreversible
migrations from ordinary updates. Test power cuts around every credential
publication and release results only after durable confirmation, following
the [bank and witness simulations](../firmware/storage/README.md).
[Encrypted writes](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-reference/storage/partition.html)
require 16-byte aligned offsets and lengths. A raw erased sector need not
read as logical all-ones through the decrypting API. Require explicit
provisioning with a virgin witness. A trusted freshness component, its
atomicity, endurance, availability and recovery policy remain unproven.

## Experimental evidence

### Host checks

Use a disposable Linux environment with Python 3.14, cryptography 51.0.1
and esptool 5.7.0. Run from the repository root with devices disconnected.
The host tests accept no keys, device names, network endpoints or firmware files.

```bash
set -euo pipefail
umask 077
ulimit -c 0
python3 -B -m unittest hardening_lab.test_model firmware.test_hardening
python3 -IB hardening_lab/esp_fixture.py
```

- The [policy model](../hardening_lab/model.py) uses a fixed big-endian
  header (8-byte domain, 32-byte profile hash, 8-byte release number,
  1-byte epoch, 4-byte length and 32-byte image hash), followed by an
  Ed25519 signature from an ephemeral software key. The profile hash
  names a simulated layout and store contract. Separate, known image
  hashes and epochs stand in for the boot verifier. Inputs are synthetic
  snapshots. The single-writer model assumes atomic witness publication,
  a fresh external session per attempt and trusted protection evidence.
  It cannot enforce those properties on a real device.
- The [tests](../hardening_lab/test_model.py) passed admission and restart
  checks for a same-epoch release and a higher epoch. Each covered one
  logical erase, 81 sector-complete writes and three selection checkpoints.
  The prior service remained recoverable until confirmation. A new epoch
  blocked service pending a separate simulated floor step. Malformed or
  altered envelopes, unexpected signers, missing bindings, swapped sessions,
  failed trials, bad readback, replayed slots and changed credentials
  were refused. Replaying the witness too restored the old state in the
  negative control. Torn individual writes and real metadata atomicity
  are outside this model.
- The [espsecure fixture](../hardening_lab/esp_fixture.py) checked a real V2
  RSA-PSS signature sector over non-executable bytes. A wrong public key,
  changed payload, missing block and truncated input failed. AES-XTS
  round-tripped at the original address. Moving ciphertext or changing
  the key changed plaintext. Alteration failed signature verification.
  An older signed ciphertext at its original address still verified.
  Decrypting a synthetic erased sector did not return all-ones.
  No protected hardware or stored secret was involved.

### ESP32-S3 QEMU experiment

Use the [cached ESP-IDF v5.5 image](../firmware/README.md) on Linux
x86-64 with local Docker. The [runner](../firmware/hardening/qemu.py)
streams the [guest harness](../firmware/hardening/guest.py) and
[test application](../firmware/hardening/probe.c) to a disposable,
network-disabled, read-only container. Its writable build directory is
a private tmpfs. No host paths, serial devices or signing keys are
mounted. Temporary flash, eFuses, test binaries and generated keys stay
inside it. Use a disposable host with protected swap. No secure deletion
guarantee is implied. Never build this guest for a board. Its startup
settings could cause permanent changes on real silicon.

Run each case independently. A passing run exits 0. A recognized encrypted
restart refusal exits 2 and reports **UNRESOLVED**. Other failures stop
the experiment. Never suppress a failure or switch to hardware automatically.

```bash
python3 -IB firmware/hardening/qemu.py signed
python3 -IB firmware/hardening/qemu.py encrypted
python3 -IB firmware/hardening/qemu.py combined
```

The optional comparison uses Espressif's
[second pin](https://github.com/espressif/esp-idf/blob/05292317af3423a7f2d678148793f2cca701fc45/tools/tools.json#L999-L1003).
Prepare the [x86-64 archive](https://github.com/espressif/qemu/releases/download/esp-develop-9.2.2-20260417/qemu-xtensa-softmmu-esp_develop_9.2.2_20260417-x86_64-linux-gnu.tar.xz)
offline as `QEMU_ARCHIVE`. Use the original compressed file. Both sides
require 15,619,396 bytes and SHA-256
`0eecb2a34a5586c0e59110f77b9343b7b336e82fdb0e1a30e1dc1bab8a547e35`.
The SDK, probe source, settings and virtual chip revision stay fixed.
Each run creates fresh keys. The emulator, ROM files, memory and eFuse
controller binding follow each Espressif distribution.

```bash
python3 -IB firmware/hardening/qemu.py signed --comparison < "$QEMU_ARCHIVE"
python3 -IB firmware/hardening/qemu.py encrypted --comparison < "$QEMU_ARCHIVE"
python3 -IB firmware/hardening/qemu.py combined --comparison < "$QEMU_ARCHIVE"
```

| Mode | Required outcome | SDK QEMU 9.0.0 (20240606) | Comparison QEMU 9.2.2 (20260417) |
| --- | --- | --- | --- |
| Signed only | Enforce image trust, rollback and epoch retirement | Passed | Passed |
| Encryption only | Boot from encrypted flash and exercise the dummy store | Unresolved, loader stopped | Unresolved, app checksum refused |
| Signed and encrypted | Repeat the signed sequence after encrypted restart | Unresolved, boot verification refused | Unresolved, boot verification refused |

**Signed control.** The SDK loaded a signed slot A at epoch zero with
B prewritten. The guest checked its protection flags, pad and USB JTAG
disable bits and restricted download bit. Changed B and B signed with an
unrelated key were each refused. Exiting during pending verification
returned to A with B marked aborted and the virtual floor unchanged.
Resuming a separate copy of the pre-trial state allowed B to confirm,
raise the floor to one and survive restart. Asking IDF to select A
then returned the lower-version error and erased the entire old slot.
B and the reserved OATH range retained their expected contents. The
storage probe used a synthetic pattern in a disposable partition.
These cases exercise SDK verification and selection of preloaded images.
They do not measure transport, mid-write power cuts or physical debug access.

**Encrypted controls.** Both requested release mode and AES-XTS with
two 128-bit keys. The runner required the encryption completion and reset
messages, changed virtual eFuses, changed first sectors of the bootloader,
table, app A and dummy volume, and an unchanged reserved OATH range.
The older emulator stalled at reset during bring-up. Its ROM loader
reported different source line numbers on different cold boots. Both
are classified as loader stops. The harness allows
an orderly termination only after those messages on that version.
The comparison exited at guest reset. A fresh process then used the same
virtual flash and eFuses. The encrypted paths did not reach a successful
application check. Do not infer the cause or physical boot outcome.
Espressif documents [ESP32-S3 emulator limitations](https://github.com/espressif/esp-toolchain-docs/blob/main/qemu/esp32s3/README.md#run-qemu)
including incomplete Secure Boot support. No ROM trust guarantee follows
even from a passing SDK control.

**Regression.** The [unchanged reference build and simulations](../firmware/bringup/README.md#build-and-simulate-offline)
matched the reviewed manifest twice. The four applets passed optimized
and instrumented tests on both builds. The standard host and native
checks passed. The two encrypted modes remain outside that pass count.
No token or desktop configuration was changed.

## Physical experiment plan

Keep the existing three boards as references. Reserve **one additional
matching, replaceable board** for the following sequence if the measured
question cannot be resolved in software. Do not order a batch. Record
revision, flash geometry and power paths privately. Use a clean power
supply, a controllable and measurable power cut on all supplies, a USB
host that cannot back-power the target and a separate observer. Use only
public fixtures, distinct disposable roots and independent backup access.

| Stage | Question and method | Decision and stop rule |
| --- | --- | --- |
| R0 · Reversible control | On a fresh target verify both USB paths, image and protections before and after a separately reviewed reversible build. Exercise the same slots with virtual fuses. Check native USB, dummy storage, reset and recovery before enrollment. | Require repeatable returns to the exact approved state and unchanged physical protections. Any mismatch stops the series. Virtual fuses cannot demonstrate the ROM policy. |
| R1 · Power-loss control | With virtual fuses, interrupt ordinary updates at inactive erase, partial write, completed readback, pending trial and post-confirmation. Repeat on both slot directions. Confirm both supplies actually fall. | At least three cuts per point per direction. Each must return to the expected release or documented quarantine with unchanged credential fixtures and no repeated presence or counter use. One discrepancy blocks permanent testing. |
| P1 · Encrypted boot | After separate approval of a revision-specific key and lock plan, compare the encryption-only probe on a fresh board with both emulator results. If the end goal requires joint provisioning, skip the encryption-only transition on this board and use the combined probe directly. | First boot on uninterrupted power only. Require three cold starts, verified lock status, aligned encrypted write and readback, correct logical blank handling, unchanged reserved range and application USB. Record the last confirmed stage if it stops. No automatic retry. |
| P2 · Combined trust | With a separately approved compatible starting state and independently signed recovery plan, verify authenticated app selection, tamper rejection, restricted service paths and both USB interfaces. Check actual availability of pad JTAG, USB JTAG, ROM download and ordinary app-level update separately. | Require the signed control results at a constant epoch before any retirement. Distinguish the effect of ROM restrictions from loss of the native application interface. If the path is incompatible, stop. Never relax the profile on a reference board. |
| P3 · Retirement and recovery | Only after a further approval for one specific epoch transition, test a confirmed advance, cold recovery and refusal of the older disposable image. Exercise recovery at the new epoch before considering permanent downloader closure. | Keep an independently enrolled alternate authenticator. No cuts during fuse changes. Never depend on retaining a lower slot. Quarantine failures. Test root retirement on a separate target only if a real rotation decision depends on it. |

**Go/no-go.** First answer whether a properly provisioned chip can
cold-boot the combined probe, preserve USB and operate an encrypted test
volume. That changes the feasibility decision. Use another board only to
separate incompatible irreversible configurations, reproduce an ambiguous
first failure against a known-good control or validate a different silicon
revision. No experiment here establishes a production failure rate.
Before any write, provide the exact board, reviewed artifact hashes, affected
ranges and first-boot effects, power plan, evidence, loss budget and recovery
limits for approval. Retire a compromised sample from credential use.
