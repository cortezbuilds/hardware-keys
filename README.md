# Hardware Keys

Can a low-cost ESP32-S3 sign a document, decrypt a file and authenticate SSH through standard Linux tools after a cold boot? This lab tracks each test from source selection to evidence on the device.

[Delivery board](https://github.com/users/cortezbuilds/projects/2/views/2) · [Roadmap](docs/roadmap.md) · [Lab guide](https://github.com/cortezbuilds/hardware-keys/wiki) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Platform support

The [host profiles](device_profiles/README.md) pair board hardware with a
reviewed firmware adapter. Pico identification rules live in the
[Pico adapter](device_profiles/adapters/pico.py). The two reference
firmwares remain separate from the [independent ESP32-S3 port](firmware/README.md).

The original CanoKey Core probe remains build-only. The separate
[OATH lab image](firmware/oath/README.md) runs on a third ESP32-S3.
[Physical checks](docs/oath.md) cover CCID, isolated PC/SC, public
HOTP and TOTP answers, cold recovery and logical cleanup. This is a
fixture-only command-line target.

The [combined firmware assessment](docs/combined.md) keeps these three
roles separate. The [Batch 1 probe](firmware/integration/README.md) links
the restricted crypto provider and worker for ESP32-S3. The
[Batch 2 probe](firmware/composite/README.md) connects both USB interfaces
to real applet handlers in simulation. The ESP32-S3 build leaves USB
startup disabled. The [Batch 3 lab](firmware/storage/README.md) tests
storage recovery, provisioning and independent resets for all four applets
on disposable Linux copies. The separate [Batch 4 image](firmware/bringup/README.md)
connects all four applets on a disposable ESP32-S3. Its [supervised checks](combined_lab/README.md)
use private USB test IDs and a dedicated storage region. The [hardware
results](docs/bringup.md) cover sequential use. [Batch 5](docs/coexistence.md)
verified predictable busy responses, cancellation and credential recovery
after native USB removal and full power loss. Destructive applet resets
were tested only on isolated copies. [Batch 6](docs/combined-desktop.md)
adds an explicit, read-only desktop mode for that initialized image.
It checks both cables and compares firmware before displaying the four
applets. It requires a private ROM identity recorded in advance.

See the [milestone 6 plan](docs/roadmap.md#milestone-6) and
[third-party inventory](docs/third-party.md). Original host software uses
GPL-3.0-only and the original firmware port uses MPL-2.0. See the
[license scopes and exceptions](LICENSE).

## Hardening and updates

The [verified update design and emulator evidence](docs/hardening.md)
cover signed application selection, interrupted trials, rollback and
recovery. Encrypted restart remains unresolved. The existing lab firmware
has no production update path. Keep the emulator fixtures off physical
boards.

## Experimental cryptography

The [hybrid and post-quantum evaluation](docs/post-quantum.md) covers
disposable host interoperability and ESP32-S3 compiler measurements.
The combined board remains on its classical profile. Current stack,
memory, storage and response limits preclude enabling the measured
implementations unchanged.

## Current evidence

The [Linux login lab](desktop_login/README.md) runs XDM in a diskless
VM with a separate recovery account. It uses the FIDO reference board
for a second factor. All login configuration stays inside the guest.

The ESP32-S3 lab runs [OpenPGP acceptance checks](acceptance/README.md) and [PIV signing through OpenSC](piv_lab/README.md). The [combined build](piv_lab/build.md) adds two lab patches to the pinned inputs below. The [button and LED guide](presence/README.md) separates the RAM wiring test from the OpenPGP interaction checks. See the [redacted hardware results](docs/presence-piv.md) for what was measured.

The [two-board recovery lab](passkey_lab/README.md) pairs that PIV identity with a separate Pico FIDO board. The [hardware results](docs/recovery-fido.md) cover loss of the primary, username-free sign-in in Chromium and Brave, and deletion of the test passkey.

## Build history

On the original image, Linux found both native USB interfaces. Standard CCID accepted a ten-byte slot-status request but timed out after three seconds. WebCCID answered. The [upstream report](https://github.com/polhenarejos/pico-openpgp/issues/57) and [SDK patch](https://github.com/polhenarejos/pico-keys-sdk/pull/43) explain how replies reached the wrong endpoint.

The [reproduced baseline](prep/m01.json) pairs the following revisions. No firmware binaries or production credentials are distributed here.

| Component | Pinned input |
| --- | --- |
| Pico OpenPGP | [9b232765dc32859ff5ba59856aa13562be18e51c](https://github.com/polhenarejos/pico-openpgp/tree/9b232765dc32859ff5ba59856aa13562be18e51c) |
| Pico Keys SDK | [c9a722795cc8ded53738fd5a7d2a854c4d2d7e48](https://github.com/polhenarejos/pico-keys-sdk/tree/c9a722795cc8ded53738fd5a7d2a854c4d2d7e48) |
| ESP-IDF | v5.5, matching the upstream ESP32 build workflow |

The OpenPGP revision pins SDK a2f0a51. A recursive submodule update can restore that older revision. Verify the SDK checkout and ancestry of 44f657c before building.

## How to read the results

Use the serial adapter for boot diagnostics and native USB for the smart-card path. Test raw CCID before handing the reader to PC/SC, then run GnuPG and SSH against disposable keys. Compare operations with the device present, absent and cold-booted. Start with [M01](https://github.com/cortezbuilds/hardware-keys/issues/1) and establish the isolation baseline in M17 before any change.

For the Pico OpenPGP reference board, the [diagnostic CLI](device_health/README.md) and [desktop app](key_overview/README.md) share read-only health checks. The desktop app also guides reversible OpenPGP touch changes and compares installed firmware with the reviewed build. See the [desktop acceptance results](docs/desktop-acceptance.md). Protocol support does not establish physical tamper resistance. Do not rely on this experimental setup as the only way into an account.
