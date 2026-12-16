# Storage and scoped provisioning · Batch 3

[#58](https://github.com/cortezbuilds/hardware-keys/issues/58) and
[#59](https://github.com/cortezbuilds/hardware-keys/issues/59) exercise the
four CanoKey applets on disposable Linux copies. The [Batch 2 ESP32-S3
probe](../composite/README.md) remains build-only. Nothing here opens a
device, mounts a previous volume, provisions a board or changes protection
settings. Keep the three reference boards and their stores separate.

## Reproduce

Use the [Phase C inputs](../combined/README.md#inputs), including the cached
ESP-IDF container, hashed wheels and the two registry packages. See the
[component inventory](../../docs/third-party.md#integration-batch-3). From
the root of the checkout on Linux x86-64, run the following offline.

```bash
set -euo pipefail
python3 -B -m unittest discover -s firmware
python3 -B firmware/storage/check_store.py "$CORE" "$DEPS" "$COMPONENTS"
python3 -B firmware/composite/verify.py "$CORE" "$DEPS" "$COMPONENTS"
```

[check_store.py](check_store.py) checks the Batch 2 input digest before
applying the three local patches in a fresh directory. It verifies the
[resulting inputs](inputs.sha256) before [building](build.sh) with network
and image pulls disabled. The Linux tests use the real applet handlers,
littlefs, the restricted software crypto provider and the TinyUSB test
controller. The second pass instruments the applets, filesystem, transport
and lab code with ASan and UBSan. Both passes use the same optimized
crypto library. Expect both storage passes and two separate composite
builds matching [the reviewed baseline](../composite/expected.json).
The [map and symbol checks](../integration/audit.py) exclude the storage
fixtures from those target builds. Stop on any mismatch. Review the
inputs before changing a digest and keep all raw logs private.

## Storage envelope and interruption policy

[bank.c](bank.c) models two independent NOR slots in anonymous host
memory. No address on a board is assigned. Each slot spans 66 sectors
of 4,096 bytes. Together they occupy 540,672 bytes.

| Sector within slot | Version 1 content |
| --- | --- |
| 0 | Manifest in the first 256 bytes and publication seal in the next 256 |
| 1 through 64 | 256 KiB littlefs snapshot shared by four applets |
| 65 | Separate 512-byte configuration page, followed by erased space |

The caller checks littlefs allocation, reserve, file inventory, applet
semantics and configuration before publication and after envelope load.
The second slot is exclusively for the next generation. It adds no usable
filesystem capacity. No existing reference volume is a valid input.

A manifest binds the profile, version, geometry, little-endian 64-bit
generation, previous manifest digest and SHA-256 of the entire snapshot.
The payload hash includes unused filesystem bytes and configuration.
SHA-256 input chunks are capped at 1 KiB to fit the fixed PSA arena.
The seal contains the manifest digest and a zero-filled completion suffix.
All remaining space outside the snapshot must stay erased. An external
test witness holds the current generation, manifest digest and any
pending digest. Its updates are atomic in this simulation.

Only completely erased media with a virgin witness admit explicit first
publication. An update validates both slots against the witness before
erasing the inactive slot. The first generation requires the unused slot
to be erased. The caller stages changes privately. Publication records
intent, erases the inactive bank, programs the manifest, filesystem and
configuration once, writes the seal, verifies both banks and finally
advances the witness. Do not expose a result before publication succeeds.

[test_bank.c](test_bank.c) interrupts each of three successive publications
at seven positions. The previous active slot stays byte-identical.
Every interrupted publication blocks load and overwrite. Only the cut
after a complete seal but before advancing the witness permits explicit
roll-forward via `bank_recover`. Verify the pending digest, predecessor
and readback on a copy of the witness. The caller checks the candidate
filesystem and all four applets before adopting that witness.
Quarantine earlier cuts and unexpected media. Discard disposable copies
and start with fresh fixtures if required. Never retry a credential
operation or select an older generation automatically. The tests also
reject a restored old image, a different image of the same generation,
unexpected version, changed padding, damaged payload and lost seal.

Whole-image rollback detection depends on the external witness. This
model offers no protection if the witness can also be rolled back or
replaced. SHA-256 detects changes relative to the witness and provides
no encryption. The old bank, filesystem free space and tombstones can
retain deleted material. Do not use real credentials. Any new layout
needs an explicit transition plan. There is no auto-format, migration,
hardware power-loss measurement or physical endurance result.

## Admission and capacity

[store.c](store.c) opens existing storage with writes disabled. It checks
the page header, loader word, CRC, feature flags, reserved bytes and
three distinct configuration TLVs. The applet checks constrain their
values. Only first provisioning can format blank media. It creates an
initialized configuration with OpenPGP and PIV on CCID, WebAuthn enabled
and NFC disabled, installs the four applets and validates the result.
The [control changes](control.patch) avoid reconstructing damaged pages or
missing OATH state. The [card changes](peers.patch) prevent implicit
reinstallation and legacy management-key migration.

The filesystem admits 21 required files and the optional PIV 9C key.
No other filename or directory is accepted. Require 32 KiB of reserve
plus 16 KiB of free space for growth on admission and again before
publication. All applets share this budget. The check uses littlefs
allocation accounting and cannot promise a particular future write will
fit. The lab fills a disposable copy to actual allocation failure and
checks refusal on remount.

| Classification | Decision |
| --- | --- |
| Blank | Require an explicit first-install grant and a virgin witness. |
| Initialized | Require envelope, inventory, configuration, reserve and applet checks on every boot. |
| Partial | Block use and reset. Only a complete witnessed pending publication can be recovered. |
| Corrupt | Quarantine. A missing CTAP attribute or malformed resident record never triggers initialization. |
| Full | Refuse further operations, including reset. Discard the disposable test copy. |
| Foreign | Reject other layouts, unexpected files and unsupported versions. |
| Rollback | Refuse stale generations or a different snapshot with the same generation. |

## Authorization and reset scope

[grant.c](grant.c) models an operator and verifier **inside the same
test process**. There is no independent security boundary between them.
A random per-lab key authenticates a fresh single-use challenge with
HMAC-SHA256. The proof covers the action, target applet, local channel,
generation and both current and pending digests. The only global actions
are first installation and recovery of a specific pending snapshot.
Other actions change or reset one applet, advance or delete the HOTP
fixture, or exercise one failed user check on a populated card applet.
There is no arbitrary command input, blanket reset, factory authorization
or remote management path.

[Grant tests](test_grant.c) reject unknown commands, switched targets,
stale generations, cancellation, replay and both USB channels. Three
bad proofs lock the lab operator across child restarts. A successful
proof restores the operator's budget. This is separate from all applet
retry counters. The [transaction harness](matrix.c) marks a mutation in
flight before changing a private copy. Any failure after that point
blocks ordinary use, even if the previous bank still looks valid.
The in-flight flag and operator state share the witness's trust
assumption. The harness returns success only after publication. USB
responses inside the test controller are private intermediate results.

[Card tests](peers.c) use the synthetic initial credentials from Core.
They check OpenPGP administrator verification and PIV management
authentication, refusal of reset and retry commands, loss of privilege
on applet switches and USB reconnect, and user retry persistence across
restart. After authenticating each card, the test sends CTAPHID GetInfo.
The first CCID status query must fail before reselecting the card. A
synthetic CTAP authorization flag must also be clear on return to CCID.
Same-length edits to the PIV cardholder identifier and the OpenPGP
signature counter must each change the measured peer digest. [Transport checks](link.c) exercise cancellation during a
pending selection. Each boot starts with no inherited selection, user
verification or presence. No real credentials or authorized sessions
are imported.

### CTAP self-attestation storage

The [native patch](ctap.patch) keeps the composite profile's self-attestation
and zero AAGUID. The old certificate file is a zero-length attribute
container. Provisioning creates two distinct random 32-byte secrets, a
signature counter, an empty PIN attribute and eight retry slots. There
is no attestation certificate, device signing key, enrolled PIN or
manufacturing path. The validator checks the empty large-blob encoding,
empty minimum-PIN RP list, fixed configuration values and exactly the
reviewed attributes. Missing, unexpected or pending state prevents use.
Opening a store cannot create files or roll back an incomplete update.

[CTAP fixtures](ctap_lab.c) create resident credentials over the simulated
CTAPHID path with a fresh press per registration. CTAP reset over HID is
denied. Up to 16 distinct reserved RPs each own one synthetic user. A
300-byte resident record and 70-byte RP record must agree, the credential
tag must verify under the persisted key and the signature counter must
equal the registration count. This deliberately excludes GetAssertion,
replacement, user edits, PIN enrollment and credential removal. The
counter rule must change before any such operation can become supported.
An authorized scoped reset rotates both storage secrets and clears resident
state. It gives no assurance of physical erasure.

## Observed change and reset matrices

Each row starts from an independent copy with three generated OpenPGP
P-256 keys, one PIV 9C P-256 key, one resident credential and the next
HOTP counter at 5. Both card user retry budgets start at 2 of 3.
CTAP has all eight tries. The parent starts a fresh child for each boot.
The tests compare keys, PIN state and retry counts, CTAP identity and
resident records, and OATH handle, records and position in memory.
They also check that privileges are absent after restart. **Same** means
the measured state for that peer matched before and after the operation.

| Change | OpenPGP | PIV | CTAP | OATH |
| --- | --- | --- | --- | --- |
| OpenPGP | Rotate all three keys, retain 2 tries | Same | Same | Same |
| PIV | Same | Rotate 9C, retain 2 tries | Same | Same |
| CTAP | Same | Same | Add second resident | Same |
| OATH | Same | Same | Same | Add TOTP, retain handle and counter 5 |

| Scoped reset | OpenPGP | PIV | CTAP | OATH |
| --- | --- | --- | --- | --- |
| OpenPGP | Clear keys, restore 3 tries | Same | Same | Same |
| PIV | Same | Clear 9C, restore 3 tries | Same | Same |
| CTAP | Same | Same | Rotate secrets, clear residents | Same |
| OATH | Same | Same | Same | Rotate handle and clear records |

Both optimized and sanitized runs passed all eight rows after normal
publication and explicit recovery of a sealed update. A torn filesystem
write blocked each row. Cancellation and requests via CCID or HID left
the original copy unchanged. Recovery also preserved each card's spent
user attempt. The resident limit passed at 16 and refused a seventeenth.

[OATH tests](otp.c) admit only two 141-byte public RFC fixtures. All
ten published HOTP answers matched. Across the seven interruption
positions at counter 5, only sealed recovery resumed at 6. The test
stops at 10. Deletion hides the sole HOTP entry from listing but retains
the record body and counter. Reuse requires a separate OATH reset.

## Before any hardware work

This copy-based lab uses more RAM than a device implementation can
assume. It provides no physical flash driver, trusted monotonic storage,
power-fail guarantee, wear budget, secure deletion or confidentiality.
Before moving to hardware, review a bounded-memory design, a durable
witness and retry policy, and when a real transport may release a
response. Measure actual flash and power behavior separately. Never
install these fixtures, import a reference store or use a failed mount
as permission to initialize a device.
