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

The existing commands still expect their designated reference profile.
The desktop opens guides only after a complete passing health report and
a unique matching enumeration. Each guide independently checks its target.
PIV still requires the expected OpenPGP key fingerprints. The OpenPGP AID
contains only half the USB serial, so it cannot replace the full USB binding.
These checks limit accidental selection and detect observed changes. They
cannot attest firmware or distinguish a perfect clone.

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

The fixtures use synthetic descriptors and block real discovery. They also
load the build-only profile in an interpreter where host adapters are absent.
