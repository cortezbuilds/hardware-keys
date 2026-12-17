# Hardware Keys

An open-source desktop application and experimental firmware for hardware keys.
Try signature verification on Linux with no hardware attached. Follow the
[developer alpha](https://github.com/users/cortezbuilds/projects/2/views/3)
for work on guided installation, two hardware families and recovery.

**Pre-alpha** · The installable preview verifies a disposable software example.
The ESP32-S3 firmware is for supervised experiments only. Keep real credentials,
production accounts and sole recovery keys off these boards.

## Try it in a minute

With Python 3.11 or later and the [preview dependencies](pyproject.toml)
available, run these from the checkout.

```sh
python3 -m hardware_keys --check-sample
python3 -m hardware_keys
```

Choose **Verify signature**, then **Change time** and verify again. The same
signature fails when the room announcement changes by thirty minutes. Restore
the original and check it again. The preview has no device, signing or flashing
path. [Build and install the Linux preview](docs/preview.md).

## What can I use?

| Goal | Current boundary | Start here |
| --- | --- | --- |
| Understand a signature | Offline Linux desktop and CLI | [First run](docs/preview.md) |
| Inspect the four applets | Read-only checks on an already initialized, paired ESP32-S3. Verification restarts the board. | [Combined desktop](docs/combined-desktop.md) |
| Compare the Pico Keys references | Separate OpenPGP/PIV and FIDO2 lab profiles | [Supported pairs](device_profiles/README.md) |
| Build project firmware | Pinned ESP32-S3 experiments with different safety limits. No general installer. | [Firmware](firmware/README.md) |
| Check a claim | Physical tests, simulations and host measurements have separate records | [Evidence index](docs/lab-index.md) |

## Work on the project

- [Alpha plan and repository map](docs/alpha.md) · [Release criteria](https://github.com/cortezbuilds/hardware-keys/issues/73) · [Follow-up work](https://github.com/users/cortezbuilds/projects/2/views/4)
- [Device safety and private reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Review checklist](AGENTS.md)
- [Host and firmware license boundaries](LICENSE) · [Third-party inventory](docs/third-party.md) · [Original acceptance roadmap](docs/roadmap.md)

## Lab evidence

The [lab index](docs/lab-index.md) preserves the original results and build notes.

- <a name="platform-support"></a>[Platform support](docs/lab-index.md#platform-support)
- <a name="hardening-and-updates"></a>[Hardening and updates](docs/lab-index.md#hardening-and-updates)
- <a name="experimental-cryptography"></a>[Experimental cryptography](docs/lab-index.md#experimental-cryptography)
- <a name="current-evidence"></a>[Current evidence](docs/lab-index.md#current-evidence)
- <a name="build-history"></a>[Build history](docs/lab-index.md#build-history)
- <a name="how-to-read-the-results"></a>[How to read the results](docs/lab-index.md#how-to-read-the-results)

Original host software uses GPL-3.0-only. The original firmware port uses
MPL-2.0. Upstream components retain their own terms.
