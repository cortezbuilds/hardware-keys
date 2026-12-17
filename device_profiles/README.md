# Host profiles

A `Board` describes the lab hardware. The `esp32s3` entry records the ROM chip
ID, the WCH serial bridge and the measured 16 MiB physical flash. The reviewed
Pico application's 4 MiB layout is an image constraint. A board family, USB
port or serial bridge alone cannot select firmware.

A `Profile` pairs a board with an exact firmware name. The two reference
pairs use [adapters/pico.py](adapters/pico.py). The [OATH lab
adapter](adapters/canokey.py) has a separate USB identity and capability.

| Firmware on the lab board | Host path | Further checks |
| --- | --- | --- |
| `pico-openpgp` | OpenPGP, combined-build PIV, touch and image comparison | USB descriptors, serial binding, sole reader, ATR, applet identity and operation-specific checks |
| `pico-fido` | FIDO2 lab | Selected HID node, exact report, USB parent, competing devices, binding and PIN retries |
| `canokey-core` | Build only | No adapter or host operations |
| `canokey-oath-lab` | [OATH public fixtures only](../docs/oath.md) | Matched ROM digest, USB descriptors, UART and native ports, exclusive PC/SC, ATR, applet, store and inventory |
| `canokey-combined-lab` | [Read-only desktop](../docs/combined-desktop.md) | Explicit ports and ROM digest, pinned image and marker, sole private reader, same-device HID and four public profiles |

The existing commands still expect their designated reference profile.
The [combined adapter](adapters/combined.py) grants only `combined-compare`
and `combined-overview`. It cannot open any reference guide. The generic
`canokey-combined` test name and the Phase C probe remain unsupported.
The default Pico OpenPGP desktop opens guides only after a complete passing health report and
a unique matching enumeration. Each guide independently checks its target.
PIV still requires the expected OpenPGP key fingerprints. The OpenPGP AID
contains only half the USB serial, so it cannot replace the full USB binding.
These checks limit accidental selection and detect observed changes. They
cannot attest firmware or distinguish a perfect clone.

## Reference adapter decision

Keep both Pico Keys profiles for comparison under the operations in the
table above. Maintain the [Pico adapter](adapters/pico.py) against the
[reviewed reference builds](../docs/third-party.md#separate-pico-reference-builds).
Reproduce regressions on their pinned revisions with dummy inputs. For
ordinary upstream bugs, reduce the case to public inputs and separate local
patches from upstream behavior. Coordinate suspected security issues
privately under [SECURITY.md](../SECURITY.md). Review every new pin, patch,
license and change to the operation list before adopting it.

The [independent firmware](../firmware/README.md) owns its port, build,
update policy, release artifacts and recovery procedure. Exclude Pico Keys
firmware, SDK, patches and proprietary management tools from those paths.
Choosing RP2350 silicon would require a new port with its own evidence and
zero initial permissions. It would confer no Pico Keys compatibility.

The [Linux fixture experiment](../experiments/host-core/README.md#linux-identity-fixtures)
checks continuity on a simulated combined target. It adds no host profile
and cannot unlock any operation in this table.

## Versioned simulation records

The Rust [profile catalog](../experiments/host-core/src/profiles.rs)
describes the five rows above. Record version 2 replaces the placeholder
`synthetic-v1` with four exact markings from a visual inspection of one
lab board. The worker protocol and trace format remain at version 1.

| Location | Model | Additional marking |
| --- | --- | --- |
| PCB underside | `HW678` | `V0.0.0` |
| Module shield | [`XH-S3E`](https://sparkleiot.com/en/products/xh-s3e) | `N16R8` |

Treat `V0.0.0` as printed text. It establishes no revision ordering.
Keep the ESP32-S3 silicon revision (v0.2) and measured flash capacity
(16 MiB) separate. The module suffix alone cannot verify usable PSRAM,
the USB bridge or the pinout. A retail description cannot substitute
another module with the same advertised memory.

The worker simulates these labels. It cannot read them from a device.
A missing or changed marking fails the exact record check even when
the chip, flash and application digest match. Matching labels are
shared by many units and grant no live operations. The build probe
still has no adapter or allowed operations.

Each simulated target identifies its protocol, required transports, exact
operation set and the SHA-256 digest of **one application image**. Match
the application pin to the corresponding source when reviewing changes.

| Profile | Application pin |
| --- | --- |
| Pico OpenPGP | [Reviewed OpenPGP and PIV build](adapters/pico.py) |
| Pico FIDO | [FIDO application](../docs/recovery-fido.md#reproduce-the-fido-build) |
| OATH lab | [`ck_oath_lab.bin`](../firmware/oath/expected.json) |
| Combined lab | [`ck_platform.bin`](../firmware/bringup/expected.json) |
| Core build probe | None. Build-only evidence grants no operations. |

Keep a catalog lookup separate from an operation check. The worker must
choose the expected record independently and require exactly one matching
candidate. Reject changed fields, a substituted profile and unsupported
actions. A refusal clears the selection. See the [fault traces](../contracts/host/client-sessions.json).

These checks exercise policy on synthetic data. Comparing a digest field
does not measure a running image or verify its bootloader, partition table
or marker. The [live lab](../docs/combined-desktop.md) still requires its
own ROM binding, readback and interface checks. A release would need a
way to bind the actual target to a supported board revision and a
signed manifest covering every required component. Keep that decision
outside the simulation.

## Add a target

1. Record physical facts in a board entry. Declare a new board and firmware
   pair without changing `Profile.adapter`. The default grants no operations.
   A build needs no host adapter or import of the host tools.
2. Keep any future identification rules in a dedicated adapter. Review USB
   and protocol signatures, full identity binding, removal, replacement,
   unsupported operations and redaction before enabling a host path. Never
   fall back to another adapter or probe candidates to guess a profile.
3. For each validated pair, register the exact combination explicitly.
   Enable only reviewed operations and check them at the backend as well as
   the UI. Retain the individual command's authorization and preflights.
   A successful build or an offline fixture supplies no hardware evidence.

Run the profile fixtures from the repository root with Python 3.11 or later.

```sh
python3 -B -m unittest device_profiles.test_profiles device_profiles.test_canokey
```

With PySide6 installed, also run `python3 -B -m unittest device_profiles.test_combined`
to check command-line routing and explicit target selection.

The fixtures use synthetic descriptors and block real discovery. They also
load the build-only profile in an interpreter where host adapters are absent.
