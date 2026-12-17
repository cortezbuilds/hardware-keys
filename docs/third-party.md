# Third-party sources and notices

## Linux preview

The [preview package](../pyproject.toml) uses
[PySide6 Essentials 6.12.1](https://pypi.org/project/PySide6-Essentials/6.12.1/)
and cryptography 51.0.1 from the existing dependency set below. It imports the Qt
widgets and Ed25519 verification APIs. The wheel contains the host preview,
launcher, icon, metadata and GPL text. It does not redistribute the runtime
libraries, lab tools or any firmware. Build tooling uses
[setuptools 84.2.1](https://pypi.org/project/setuptools/84.2.1/) (MIT).
The [build entry point](../setup.py) gives each build a fresh temporary
directory so the wheel cannot inherit files left in `build/lib`. Review
the full dependency closure and redistribution terms before packaging a
runtime or publishing a candidate.

## Offline Rust host experiment

The [crate](../experiments/host-core/Cargo.toml) is GPL-3.0-only and
unpublished. The [Cargo lockfile](../experiments/host-core/Cargo.lock)
records registry sources, exact versions and checksums. No Rust artifact
enters the Python wheel or an embedded build.

| Direct source | Use and terms |
| --- | --- |
| [ed25519-dalek 3.0.0](https://docs.rs/crate/ed25519-dalek/3.0.0) | BSD-3-Clause. Verify one public example with default features disabled. |
| [serde 1.0.228](https://docs.rs/crate/serde/1.0.228) and [serde_json 1.0.150](https://docs.rs/crate/serde_json/1.0.150) | MIT or Apache-2.0. Test-only decoding of shared fixtures, including Serde derive. |

On x86-64 Linux, `cargo tree --locked --offline -e normal,build` under
`experiments/host-core` selects 20 third-party packages, including build tools.
Tests add seven. The selected graph includes BSD-3-Clause for ed25519-dalek,
curve25519-dalek and subtle, MIT or Apache-2.0 options for most helpers, Unicode-3.0
terms alongside the code license for unicode-ident, an MIT option for
memchr and MIT for zmij. Inspect the package declarations with
`cargo metadata --locked --offline --format-version 1 --filter-platform x86_64-unknown-linux-gnu`.
The lockfile also covers conditional fiat-crypto and libc packages outside
that selection. Inspect the graph, compiler runtime, native libraries and
source notices for each target before any distribution.

## Phase A ESP32-S3 build probe

The [component definition](../firmware/esp32s3/main/CMakeLists.txt) selects
`src/apdu.c` and `src/common.c` from CanoKey Core alongside the local port
and probe. It targets command and length parsing. It excludes applet
implementations, USB transports, CanoKey crypto primitives and filesystem
implementations. Each revision below links to its upstream license.

| Input | Upstream terms and use |
| --- | --- |
| [CanoKey Core e8a919b3](https://github.com/canokeys/canokey-core/blob/e8a919b3ccc92316ea5bff0e29797d8593e7e032/LICENSE) | Apache-2.0 for the selected C files and the CTAPHID declaration header. |
| [CanoKey Crypto 265d668d](https://github.com/canokeys/canokey-crypto/blob/265d668d59105586a7c683f4412a4d262a7812be/LICENSE) | Apache-2.0 at the root. Only algorithm and type headers enter the probe. Other files carry their own terms, including the unused [MIT-licensed rand.h](https://github.com/canokeys/canokey-crypto/blob/265d668d59105586a7c683f4412a4d262a7812be/include/rand.h). |
| [littlefs 6cb4e865](https://github.com/littlefs-project/littlefs/blob/6cb4e86540eca0d9ba62500a298385c9d863c8be/LICENSE.md) | BSD-3-Clause. `common.h` includes `fs.h`, which pulls in `lfs.h` and `lfs_util.h`. |
| [TinyCBOR 6442e749](https://github.com/intel/tinycbor/blob/6442e749ca811e24afad1551338a45c75e09808f/LICENSE) | MIT. Pinned by Core, unused by this probe. |
| [ESP-IDF v5.5 · 8c750b08](https://github.com/espressif/esp-idf/blob/8c750b088c7cd857d079c0eeb495da199b359461/LICENSE) | Apache-2.0 for Espressif's original code. Check [component notices](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/COPYRIGHT.html), including FreeRTOS and Xtensa headers (MIT) and [Newlib](https://github.com/espressif/esp-idf/blob/8c750b088c7cd857d079c0eeb495da199b359461/components/newlib/COPYING.NEWLIB) (multiple notices). |

Seven files under [`interfaces/USB/core`](https://github.com/canokeys/canokey-core/blob/e8a919b3ccc92316ea5bff0e29797d8593e7e032/interfaces/USB/core/inc/usbd_core.h)
cite the MCD-ST Liberty SW License Agreement V2. The probe includes
`interfaces/USB/class/ctaphid/ctaphid.h` outside that directory. This
inventory establishes no right to reuse the ST stack on an ESP32-S3.

### Nested revisions outside the probe

CanoKey Crypto pins [TF-PSA-Crypto 0ef26791](https://github.com/Mbed-TLS/TF-PSA-Crypto/blob/0ef26791ceb1445b0563c40b8e2c073000245a7d/LICENSE)
and [mlkem-native d2cae2be](https://github.com/pq-code-package/mlkem-native/blob/d2cae2be522a67bfae26100fdb520576f1b2ef90/LICENSE).
TF-PSA-Crypto in turn pins [mbedtls-framework e79f4fdd](https://github.com/Mbed-TLS/mbedtls-framework/blob/e79f4fdd4877e79a92e6b1e5965132ff0c5cc729/LICENSE)
and [mldsa-native 5772b4f4](https://github.com/Mbed-TLS/mldsa-native/blob/5772b4f4a0105694b1203abb582273f78fa951b7/LICENSE).
TF-PSA-Crypto and its framework offer Apache-2.0 or GPL-2.0-or-later.
The two native libraries offer Apache-2.0, ISC or MIT for their main
implementations and list exceptions for tests. The probe omits all four
trees and CanoKey Crypto's Ed25519 patch.

Verify the pins with `git ls-tree -r HEAD | grep '^160000 '` inside Core
and CanoKey Crypto. Core has three gitlinks. Its `test-real/shunit2`
directory is an ordinary tree despite the entry in `.gitmodules`.

## Phase B OATH lab

The [OATH builder](../firmware/oath/build_lab.py) adds the following to the
Phase A source set. See the [additional pins](../firmware/oath/inputs.json)
and [device results](oath.md).

- CanoKey Core at the same revision supplies `src/fs.c`, the OATH applet
  and `pass.h` under Apache-2.0. The [local patch](../firmware/oath/counter.patch)
  changes record initialization, structure offset calculation and HOTP order.
  Keep the [upstream license and notice](../LICENSES/CanoKey-Apache-2.0.txt)
  and mark these changes in any distributed patched source.
- CanoKey Crypto headers `crypto-util.h` and `memzero.h` carry Apache-2.0.
  [hmac.h](https://github.com/canokeys/canokey-crypto/blob/265d668d59105586a7c683f4412a4d262a7812be/include/hmac.h)
  and `rand.h` carry MIT notices. Keep the notices for Tomas Dzetkulic and
  Pavol Rusnak. The implementation uses ESP-IDF's Mbed TLS and RNG.
  The two littlefs C files use the BSD-3-Clause terms linked above.
- Espressif registry packages [esp_tinyusb 1.7.6~2](https://components.espressif.com/components/espressif/esp_tinyusb/versions/1.7.6~2)
  and [tinyusb 0.21.0~6](https://components.espressif.com/components/espressif/tinyusb/versions/0.21.0~6)
  supply the Apache-2.0 wrapper and MIT stack respectively.
  The CCID class driver is local. No ST USB core or Pico SDK is staged.
- The private PC/SC mapping is generated locally from the host's installed
  libccid metadata. The host supplies pcsc-lite, libccid, pyscard and
  bubblewrap. No driver, generated mapping or firmware image is bundled.

## Phase C offline measurements

[Input staging](../firmware/combined/inputs.py) reuses the Phase A pins and
Phase B OATH patch. It selects Core applets and CCID and CTAPHID protocol
sources (Apache-2.0), littlefs (BSD-3-Clause) and the TinyCBOR parser and
encoder (MIT). The session tests supply local controller bindings. The USB
simulation uses Phase B's TinyUSB packages. The ST USB core, upstream USB
device bindings and Pico sources stay outside the measurement build.

CanoKey Crypto's Apache-2.0 tree includes MIT notices in `src/hmac.c`,
`src/rand.c` and `src/sm3.c` and an XKCP CC0-1.0 waiver in
[`src/keccak_p1600.c`](https://github.com/canokeys/canokey-crypto/blob/265d668d59105586a7c683f4412a4d262a7812be/src/keccak_p1600.c).
Its [Ed25519 patch](https://github.com/canokeys/canokey-crypto/blob/265d668d59105586a7c683f4412a4d262a7812be/tf-psa-crypto-ed25519.patch)
changes TF-PSA-Crypto's `ecp.h`, `ecp.c` and `ecp_curves.c`. Preserve the
notices and identify modified files. The [four nested pins](#nested-revisions-outside-the-probe)
each have a root `LICENSE` with an Apache-2.0 option for the implementation.
The native libraries' test exceptions and mlkem-native's CC-BY-4.0 README
files have separate terms.

The offline build tools include Jinja2 3.1.6 and MarkupSafe 3.0.2
(BSD-3-Clause), attrs 25.3.0, jsonschema 4.23.0, jsonschema-specifications
2025.4.1, referencing 0.36.2 and rpds-py 0.25.1 (MIT), and
typing-extensions 4.13.2 (PSF-2.0). Their wheels carry `LICENSE.txt`,
`LICENSE` or `COPYING` under `.dist-info`. Phase C distributes the
measurement scripts and results without upstream source trees, wheels or
compiled binaries.

## Integration Batch 1

The [S3 integration probe](../firmware/integration/README.md) reuses the
Phase A revisions, Phase B OATH counter change and Phase C gitlinks,
TinyCBOR, littlefs and generator wheels above. Use the Apache-2.0 option
for TF-PSA-Crypto and its framework. The [source list](../firmware/integration/crypto.cmake)
omits the upstream Ed25519 patch and the weak random implementation.
Preserve the MIT notices in `rand.h` and `src/hmac.c`. The post-quantum
gitlinks remain pinned inputs. No post-quantum operation enters the probe.

The [policy patch](../firmware/integration/policy/core.patch) edits
CanoKey Core and Crypto. The [memory patch](../firmware/integration/memory.patch)
edits Crypto's SHA and block cipher wrappers. The [fixture patch](../firmware/integration/harness.patch)
adjusts Core's packing guard and two local Phase C test files. All modified
upstream files retain their notices and Apache-2.0 terms with dated change
markers. Original port and test code remains MPL-2.0. Keep the
[Apache license](../LICENSES/CanoKey-Apache-2.0.txt) and the component
notices above. This change distributes patches, port code and measurements.
Upstream trees, wheels, firmware and test executables stay local.

## Integration Batch 2

The [composite probe](../firmware/composite/README.md) adds the two pinned
[Phase B registry inputs](#phase-b-oath-lab) to the Batch 1 tree. It builds
TinyUSB directly. The Espressif wrapper is staged only. The
[HID patch](../firmware/composite/hid.patch) changes reset buffering and
disables control output reports. Retain the [TinyUSB MIT license](../LICENSES/TinyUSB-MIT.txt)
and the source file's notice, Copyright (c) 2019 Ha Thach (tinyusb.org).

The [identity](../firmware/composite/identity.patch),
[presence](../firmware/composite/presence.patch) and
[diagnostic](../firmware/composite/diagnostics.patch) patches modify
Apache-2.0 Core sources in the temporary build. The separate
[response patch](../firmware/combined/session/response.patch) changes
the Apache-2.0 Core CCID implementation only in the Linux session test.
Preserve the upstream notices and the dated change markers. The
[binding](../firmware/composite/binding.patch), original port and firmware
tests use MPL-2.0. Host adapter tests use GPL-3.0-only. The shared USB
test pair is restricted to [private tests](https://pid.codes/1209/0001/).
Never manufacture, sell or distribute a device using this pair.

## Integration Batch 3

The [Linux storage lab](../firmware/storage/README.md) reuses the Batch 2
components and version pins. The [configuration and OATH](../firmware/storage/control.patch),
[card](../firmware/storage/peers.patch) and [CTAP](../firmware/storage/ctap.patch)
patches modify Apache-2.0 CanoKey Core sources only in the temporary
Linux build. Retain the dated change markers, upstream notices and
[Apache license](../LICENSES/CanoKey-Apache-2.0.txt). Original storage
fixtures and the shared worker changes use MPL-2.0. No new dependency,
credential material or target provisioning tool is distributed.

## Integration Batch 4

The [combined lab](../firmware/bringup/README.md) applies the three Batch 3
patches to the same pinned source in disposable host and ESP32-S3 builds.
The [RP and PIN patch](../firmware/bringup/rp.patch) modifies the same
Apache-2.0 Core CTAP file. Retain the change notice and upstream license.
The [reset barrier](../firmware/bringup/barrier.patch) modifies the
MPL-2.0 lab multiplexer. The original port and firmware tests use MPL-2.0.
The [host checks](../combined_lab/README.md) use GPL-3.0-only and the
existing lab dependencies. The private-use restrictions for the shared
USB pair still apply. Keep firmware, profiles and device data local.

## Separate Pico reference builds

The [button](../presence/openpgp-window.patch) and [PIV](../piv_lab/opensc-identity.patch)
patches modify [Pico OpenPGP 9b232765](https://github.com/polhenarejos/pico-openpgp/blob/9b232765dc32859ff5ba59856aa13562be18e51c/LICENSE).
Keep the [dated attribution](../piv_lab/build.md#combined-image-used-for-n05-through-n08)
and [AGPLv3 text](../piv_lab/AGPL-3.0.txt) with both. The two patched files
in `src/openpgp` specify v3. [`src/piv/cmd_get_data.c`](https://github.com/polhenarejos/pico-openpgp/blob/9b232765dc32859ff5ba59856aa13562be18e51c/src/piv/cmd_get_data.c)
allows v3 or later.

The [M01](../prep/README.md) and [Pico FIDO v8.0](recovery-fido.md#reproduce-the-fido-build)
recipes record separate SDK pins. [Pico FIDO](https://github.com/polhenarejos/pico-fido/blob/6ffcb81191c7f4e44337e0eaecc788ba6db03b75/LICENSE),
the Pico Keys SDK for [OpenPGP](https://github.com/polhenarejos/pico-keys-sdk/blob/c9a722795cc8ded53738fd5a7d2a854c4d2d7e48/LICENSE)
and [FIDO](https://github.com/polhenarejos/pico-keys-sdk/blob/7c5f4d9b95d5c17531a45c74c673822242d4d376/LICENSE),
and [libcvc](https://github.com/polhenarejos/libcvc/blob/54562afc4d620c8bdb118183c0db49048baa0b2c/LICENSE)
carry AGPLv3 license files. [Mbed TLS 3.6.8](https://github.com/Mbed-TLS/mbedtls/blob/82e69999f91126589a28b70dd75b69fbcabe2711/LICENSE)
offers Apache-2.0 or GPL-2.0-or-later. FIDO uses [TinyCBOR v0.6.1](https://github.com/intel/tinycbor/blob/c0aad2fb2137a31b9845fbaae3653540c410f215/LICENSE) (MIT).
The [Pico component lock](../prep/dependencies.lock) records esp_tinyusb
1.7.6~2 (Apache-2.0), TinyUSB 0.21.0~6 and neopixel 1.0.10 (both MIT).

## Separately installed host software

These versions come from [desktop](desktop-acceptance.md), [PIV](../piv_lab/README.md)
and [passkey](../passkey_lab/README.md) lab records. They describe the
tested environments. The repository does not bundle these packages.

| Host path | Dependencies and upstream terms |
| --- | --- |
| Desktop | [PySide6 6.12.1](https://pypi.org/project/PySide6/6.12.1/) offers LGPL-3.0-only, GPL-2.0-only or GPL-3.0-only. Check [Qt module notices](https://doc.qt.io/qtforpython-6/licenses.html) separately. Live readback imports [esptool 5.7.0](https://pypi.org/project/esptool/5.7.0/) (GPL-2.0-or-later). |
| USB and card access | [PyUSB 1.3.1](https://github.com/pyusb/pyusb/blob/v1.3.1/LICENSE) (BSD-3-Clause), [pyscard 2.3.2](https://github.com/LudovicRousseau/pyscard/blob/2.3.2/src/smartcard/System.py) (LGPL-2.1-or-later). |
| PIV and passkeys | [yubikit from yubikey-manager 5.9.2](https://github.com/Yubico/yubikey-manager/blob/5.9.2/COPYING) and [libfido2 1.17.0](https://github.com/Yubico/libfido2/blob/1.17.0/LICENSE) (BSD-2-Clause), [cryptography](https://pypi.org/project/cryptography/) (Apache-2.0 or BSD-3-Clause). [Python fido2 2.3.0](https://github.com/Yubico/python-fido2/blob/2.3.0/README.adoc) uses BSD-2-Clause with Apache-2.0 HID code and an MPL-2.0 public suffix list. |
| Preparation | [PyYAML](https://pypi.org/project/PyYAML/) (MIT). |

Python, libusb, PC/SC, CCID drivers, OpenSC, GnuPG, Git, OpenSSH and the
browser also come from the host.

### Isolated login lab

The [diskless guest](../desktop_login/README.md) is assembled locally.
The launcher uses distribution packages. No kernel, package archive,
guest image, font or generated mapping is part of this repository.

| Component | Tested inputs and terms from package metadata |
| --- | --- |
| Virtualization | QEMU 11.1.4 with the USB host module and SeaBIOS 1.17.0 have multiple component licenses. Consult the package notices for each binary. Bubblewrap 0.13.1 uses LGPL-2.1-or-later. |
| Authentication | Linux-PAM 1.7.3, [pam-u2f 1.4.0](https://github.com/Yubico/pam-u2f/tree/pam_u2f-1.4.0) including pamu2fcfg (BSD-2-Clause), libfido2 1.17.0 (BSD-2-Clause). |
| Display | XDM 1.1.17 (MIT), Xvfb 21.1.26 (MIT and GPL-2.0-only package), twm 1.0.13.1 (LicenseRef-twm), xdotool 4.20260303.1 (BSD-3-Clause) and xmessage 1.0.7 (X11). |

The Linux kernel, BusyBox, util-linux, GNU core utilities, cpio, X
libraries, keyboard data and fonts have separate notices. See the
[image builder](../desktop_login/image.py) for the runtime selection.
Any image redistribution would need its own full inventory and review.

## Before distributing source or binaries

1. Compare the package contents, compiler dependencies and application and
   bootloader link maps against the pins. Review file headers, bundled data
   and generated or prebuilt components. This inventory does not certify a release.
2. Supply the [Apache-2.0 license](https://www.apache.org/licenses/LICENSE-2.0),
   mark changed files and retain applicable attribution and NOTICE content.
   Keep MIT permission and copyright notices. Preserve BSD notices, conditions
   and disclaimers in source and accompanying binary materials. Observe
   non-endorsement clauses.
3. For bundled host software, check license compatibility, source availability
   and any [LGPL replacement or relinking requirements](https://spdx.org/licenses/LGPL-3.0-only.html).
   For the Pico patches, preserve modification dates and notices. Check
   AGPLv3 §§4–6 for Corresponding Source and applicable installation information,
   and §13 for modified software supporting remote network interaction.

## Experimental cryptography

The [#35 evaluation](post-quantum.md) reuses the [Phase C inputs](#phase-c-offline-measurements)
and [nested crypto revisions](#nested-revisions-outside-the-probe). The host
runner compiles CanoKey Crypto's ML-KEM-768 and ML-DSA-65 wrappers and
the ML-DSA stream cache against those pinned native sources. Its two local
headers adapt only allocation and zeroization to the test process. The
Xtensa partial links use the Phase C build and also measure the smaller
parameter sets. Preserve the existing Apache-2.0 and per-file notices,
including the MIT notice in `rand.h`.

The host experiments use locally installed OpenSSL, OpenSSH, GnuPG,
python-fido2 and cryptography. No upstream code, binary, generated
credential or data capture is bundled here. [Project license scopes](../LICENSE)
apply to the original host fixtures and firmware measurement tooling.

## Hardening simulation

The [update tests](hardening.md) use the existing ESP-IDF v5.5 SDK
and Espressif's [bundled](https://github.com/espressif/qemu/tree/esp-develop-9.0.0-20240606)
and [comparison](https://github.com/espressif/qemu/tree/esp-develop-9.2.2-20260417)
QEMU versions as external programs. Keep QEMU and ROM components under
their own terms. The [host fixture](../hardening_lab/esp_fixture.py) uses
[esptool and espsecure](https://github.com/espressif/esptool) 5.7.0
and [cryptography](https://github.com/pyca/cryptography) 51.0.1. No SDK,
tool binary, ROM, upstream source or generated image is bundled here.
The [existing scopes](../LICENSE) cover original firmware test tooling
and host experiments.
