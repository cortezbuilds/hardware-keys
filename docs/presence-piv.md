# ESP32-S3 presence and PIV lab results

15 December 2026 · Single disposable board · Linux, PC/SC and OpenSC 0.27.1

The [build record](../piv_lab/build.md) distinguishes the original M01
inputs, the software AES profile and the combined image. Two independent
combined builds produced identical application binaries and ELF files.
The lead verified the expected device, protections and installed firmware
before each application update. Only application sectors were replaced.
The bootloader and partition table matched M01 before and after the
updates. Startup, USB correlation, readback and protection checks passed.
No full erase, deliberate eFuse programming or credential reset was part
of this run.

## Physical observations

| Issue | Exercise | Observed result |
| --- | --- | --- |
| #21 | RAM-only diagnostic with independent resets | Two 5,010 ms quiet intervals, then stable active-low GPIO0 presses and releases. GPIO48 showed amber, three blue flashes, white and green in both trials. The observer confirmed the colors. |
| #22 | OpenPGP signing, decryption and authentication | With reversible interaction enabled, all three refused unpressed requests, then succeeded with separate presses. All succeeded without a press after restoration. |
| #23 | Generate a separate P-256 key in empty PIV 9C, then sign | Generated origin and public key matched the card certificate. A fresh challenge verified and its altered copy failed. The three original OpenPGP references and all three operations passed before and after PIV. |
| #24 | Import and export a one-day leaf from an ephemeral local CA | The host rejected a different key before import. Fresh readback matched the intended DER. OpenSSL strict verification passed at run time and reported leaf expiry at a simulated future time. |
| #25 | Enumerate and sign with the installed OpenSC code in an isolated process | One token, certificate and signing key under ID 02. OpenSSL verified the signature and rejected altered input. With native USB out and serial present, there were no PC/SC readers or tokens and the existing session could no longer initialize signing. |

The first wiring attempt stopped before the white stage. It was excluded.
The two completed runs both returned to the installed application and
matched all three OpenPGP keys. The wiring test ran separately from the
[interaction checks](../presence/README.md) on the combined firmware.

### Timing and verification

| Operation | Enabled, no press | Enabled, supervised press | Restored off, no press |
| --- | ---: | ---: | ---: |
| Detached signature | 12.06 s | 4.484 s | 1.025 s |
| Binary decryption | 12.05 s | 9.121 s | 1.005 s |
| Local SSH challenge | 12.05 s | 4.346 s | 1.022 s |

These are elapsed host operation times. Both GnuPG refusals reported
a smart-card daemon timeout. SSH reported agent refusal. No unpressed
operation with the flag enabled returned a result or advanced the signature
counter. One immediate host error was discarded and that negative trial
repeated with a fresh agent. Two incomplete positive attempts were excluded
and the affected operations repeated individually. Authentication used
the isolated agent with GUI prompts disabled. Successful rounds required
signature verification, altered-message rejection, exact plaintext,
local SSH verification and one signature-counter increment. All three
flags and full retry counts were checked again at the end.

### Key continuity

The [PIV procedure](../piv_lab/README.md) used the same 9C key and
certificate across the second firmware update and native USB removal.
After reconnection, another direct PIV signature verified, and the original
OpenPGP signing, binary decryption and local SSH checks passed. The PIV
key uses PIN-always with default touch. There is no claim of PIV touch
enforcement, production trust, device tamper resistance or interoperability
on other host or board versions.

## Offline evidence

The Python suites in `prep`, `usb_checks`, `acceptance`, `git_signing`,
`device_health`, `key_overview`, `presence` and `piv_lab` run individually
with `python -B -m unittest discover -s DIRECTORY`. All 123 tests passed,
including simulated card errors, cached slot lists, incorrect certificates,
removal checks and the host C button fixture. The separate pinned Mbed TLS
known-answer tests passed. These checks complement the hardware observations
above. The repository excludes raw logs, local identifiers and lab certificates.
