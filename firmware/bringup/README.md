# Four-applet ESP32-S3 lab · Batch 4

[#60](https://github.com/cortezbuilds/hardware-keys/issues/60) and
[#61](https://github.com/cortezbuilds/hardware-keys/issues/61) use a
separate CanoKey Core image for one disposable board. It connects the
[platform and worker](../integration/README.md), [composite USB](../composite/README.md)
and [applet storage checks](../storage/README.md). The earlier probes
remain build-only. Keep real credentials, production hosts and the Git
signing key out of the lab. Flash contents are readable.

## Build and simulate offline

Prepare the [Phase C inputs](../combined/README.md#inputs) on disposable
Linux x86-64, including the cached ESP-IDF container, hashed wheels and
registry components. For the host checks install the [card](../../combined_lab/cards.md)
and [FIDO](../../combined_lab/fido.md) dependencies, including the native
sanitizer runtimes. Keep devices disconnected. Run from the checkout
root with Python assertions enabled.

```bash
set -euo pipefail
umask 077
ulimit -c 0
OUT="$(mktemp -d)/build"
python3 -B -m unittest discover -s firmware
python3 -B -m unittest discover -s combined_lab -t .
python3 -B firmware/bringup/reproduce.py "$CORE" "$DEPS" "$COMPONENTS" "$OUT"
python3 -B -m combined_lab.simulate "$OUT/one"
```

[reproduce.py](reproduce.py) requires a new output directory. It verifies
the Batch 2 inputs, stages the Batch 3 patches and this target, then checks
the resulting digest before executing [build.sh](build.sh) twice in fresh
trees. The pinned container runs without networking, image pulls or device
access. Both runs must match [expected.json](expected.json), including
compiler plans, bootloader, partition table, application, ELF, link map,
resource report and installation marker digest. The [audit](../integration/audit.py)
checks effective flags, symbol origins and startup calls. Stop on any
difference. Keep logs private and use a new directory after a failure.

Each build exercises [volume faults](tests/test_volume.c) against simulated
NOR flash. The tests interrupt installation and individual writes of a
retry update, inject bad readback and reject altered or incomplete stores.
The [host simulation](../../combined_lab/simulate.py) then runs the four
applets from one verified build in optimized and ASan/UBSan variants.
The software crypto library stays uninstrumented. Only simulated NOR
survives between child processes. The USB controller, button, clock and
browser client are simulated. These checks cannot establish electrical
behavior, entropy quality, physical presence or power-loss durability.

## Resource limits

The [partition table](idf/partitions.csv) uses a 4 MiB layout with one
1 MiB factory application at `0x20000`. The old OATH range from `0x200000`
up to `0x300000` is unassigned. The standalone [OATH image](../oath/README.md) can only
access its own store. Keep that range out of every erase and programming
operation. Compare the full region digest privately before replacement,
before the first combined boot and after the tests. See the [sector and
readback checks](../../combined_lab/layout.py). A full erase would destroy
both stores.

| Build check | Reviewed bytes | Maximum bytes |
| --- | ---: | ---: |
| Bootloader | 21,296 | 28,672 |
| Application | 316,592 | 786,432 |
| Static DRAM data plus BSS | 106,052 | 131,072 |
| IRAM | 53,504 | 65,536 |
| Largest measured frame | 2,144 | 4,096 |
| Traced PIV 9C call sequence | 3,408 | 8,192 |

Frame reports exclude untraced calls and interrupts. The main and
[worker](../integration/worker/README.md) tasks each have 32 KiB of stack.
The software crypto arena uses 32 KiB. One 4,128-byte mailbox holds
separate 2,048-byte input and output buffers plus metadata.

[Startup](idf/main/main.c) configures UART0 TX on GPIO43 at 115200 baud using the crystal clock. The console stays disabled. Every five seconds
`HK4 min` reports three hexadecimal low-water readings in bytes, in order
of worker stack, internal 8-bit heap and main stack. Require at least
4,096 bytes on each stack and 32,768 bytes of heap. Record minima per
boot and after each workload. Stop on missing readings, a restart or
a breached limit. Watermarks cannot guarantee a contiguous allocation.

## First boot and device policy

Require separate authorization for the exact board and destructive
installation. Confirm the ROM identity, serial and native USB port pairing,
flash geometry, protection state, reviewed images and readback independently.
The [settings](idf/sdkconfig.defaults) use RAM-only virtual eFuses, with
secure boot and flash encryption disabled. Never alter physical fuses.
The public marker, shared private-test USB IDs, missing USB serial and
zero lab identities cannot authenticate a board. Never distribute devices
with these IDs. Remove other tokens and use a [fresh binding](../../combined_lab/target.py)
for each enumeration.

1. Reserve the SAR source for [entropy](../integration/platform/README.md)
   on every boot. Exclude other ADC users, radios and sleep. Initialize
   the software PSA provider before opening the volume.
2. First boot **writes storage before USB starts**. It requires the
   matching installation marker on otherwise erased media, journals
   intent, formats littlefs, sets the feature flags, installs the four
   applets with disposable defaults and commits the validated state.
   Later boots validate the existing volume before admitting requests.
3. Keep BOOT released and GPIO0 free of external wiring. The worker must
   start and satisfy the memory gates before USB startup. `HK4 ready`
   indicates local initialization only. Verify enumeration independently.
   Use the host cue for presence. There is no LED cue. Each requested
   gesture needs a fresh release, press and release within 30 seconds.

Full-speed USB offers one CCID slot and one CTAPHID channel. A single
worker owns each operation. Changing interfaces clears applet authorization
before dispatch. Select and authenticate afresh after a switch or reconnect.
Never reuse an old channel, reader handle or pending reply. The
[reset barrier](barrier.patch) delays a successful repeat INIT or CCID
power reply until the worker has cleared the previous session.

| Applet | Lab scope |
| --- | --- |
| OpenPGP | P-256 signing, ECDH and authentication in separate slots. Touch can be enabled temporarily without caching. |
| PIV | AES-192 management authentication in 9B and an independent P-256 key and disposable certificate in 9C. Each signature consumes a PIN verification. |
| OATH | Only the ordered [public fixtures](../../docs/oath.md) may advance the stored record sequence. Deleted records cannot be reused. |
| FIDO2 | HID only, ES256 and packed self-attestation. One discoverable credential for `localhost` with a 32-byte user handle. `lab.invalid` is for the nonresident fixture only. The FIDO PIN starts unset. |

See the [command restrictions](../integration/policy/README.md),
[USB identity changes](../composite/README.md#application-identities) and
[resident checks](resident.c). The device excludes the manufacturing
installer, general reset, private key import and device attestation keys.

## Storage and recovery

[volume.c](volume.c) owns the unencrypted 1 MiB `combined` partition,
subtype `0x41` at `0x300000`. The dual-bank model and external witness
from the Linux storage experiment stay out of this target.

| Relative sector (4 KiB) | Contents |
| --- | --- |
| 0 | 64-byte [layout and ELF marker](marker.py) followed by erased padding |
| 1–190 | Append-only journal with 1,520 pairs of 256-byte pages |
| 191 | Core configuration in the first 512 bytes |
| 192–255 | 256 KiB littlefs with a 32 KiB reserve and 16 KiB growth margin |

An erased partition without its marker cannot initialize. A later boot
checks the entire chain, storage digest, configuration, file inventory,
retry bounds, resident state and OATH records. The 9C key and certificate
files appear on demand. A partial store cannot trigger automatic repair.

After boot only the worker writes. The first change records intent bound
to the previous chain. Every program requires immediate readback and every
erase requires an erased sector check. Before releasing a result the worker
validates changes, rehashes affected sectors in 512-byte chunks and commits
the SHA-256 root over all 65 storage sector digests. First installation
uses one entry. Read-only operations consume none. The journal never wraps.

**Stop on a lost response.** Cancellation before mutation can discard a
request. A canceled write, incomplete journal entry, validation failure
or exhausted journal blocks further use. A lost response can also follow
a successful commit. Never replay a credential operation. Isolate the
board and inspect privately. An unusable store requires another separately
authorized destructive installation with fresh disposable identities.

The journal cannot detect restoration of an entire matching image or
deliberate rewriting by someone with flash access. Old pages and deleted
records can retain data. This lab provides no hardware rollback protection,
secure deletion or physical tamper resistance.
