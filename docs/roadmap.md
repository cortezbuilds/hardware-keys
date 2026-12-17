# Hardware Keys roadmap

Start with the [developer alpha](alpha.md) and its
[delivery board](https://github.com/users/cortezbuilds/projects/2/views/3).
The [release tracker](https://github.com/cortezbuilds/hardware-keys/issues/73)
defines the acceptance criteria. The original bring-up sequence below is
preserved for reproducing experiments. Use the current dependency links
when choosing new work.

[Board](https://github.com/users/cortezbuilds/projects/2/views/2) · [Security boundaries](../SECURITY.md)

## One fail-fast run

Establish M17 isolation first. Run the required gates in order and stop at the first failure. A passing fixture cannot establish hardware behavior.

### [M01 · Pin the ESP32-S3 build](https://github.com/cortezbuilds/hardware-keys/issues/1)

**Medium** · Build twice from clean directories with ESP-IDF v5.5. Record source and SDK revisions, dependency versions, flash offsets and hashes. Explain differences. Verify SDK fix 44f657c is an ancestor.

### [M02 · Identify the development board](https://github.com/cortezbuilds/hardware-keys/issues/2)

**Easy** · Correlate serial reset with native USB re-enumeration. Confirm chip revision and flash size. Refuse ambiguous targets. Keep unique identifiers local.

### [M03 · Inventory boot protections](https://github.com/cortezbuilds/hardware-keys/issues/3)

**Medium** · Inspect protection flags read-only. Report only protection states. Stop on unexpected locks. Document automatic first-boot key initialization and the limits of flash erase.

### [M04 · Install clean firmware](https://github.com/cortezbuilds/hardware-keys/issues/4)

**Medium** · Use the approved disposable target only. Erase SPI flash once, write the M01 image at generated offsets and verify it. Check serial boot for reset loops.

### [M05 · Check USB enumeration](https://github.com/cortezbuilds/hardware-keys/issues/5)

**Easy** · Confirm standard CCID and WebCCID descriptors, endpoint types and stable enumeration after reconnection. Record USB errors separately.

### [M06 · Regress upstream CCID issue 57](https://github.com/cortezbuilds/hardware-keys/issues/6)

**Easy** · With PC/SC released, obtain ten consecutive standard GetSlotStatus responses within three seconds each. Validate sequence, length and status. Compare WebCCID. See https://github.com/polhenarejos/pico-openpgp/issues/57 and https://github.com/polhenarejos/pico-keys-sdk/pull/43.

### [M07 · Select the OpenPGP application](https://github.com/cortezbuilds/hardware-keys/issues/7)

**Easy** · Power on via standard CCID, validate ATR and require SELECT status 9000. Release USB handles even on failure.

### [M08 · Verify PC/SC discovery](https://github.com/cortezbuilds/hardware-keys/issues/8)

**Medium** · Install compatible CCID middleware and verify that PC/SC finds the reader and card after reconnection. Avoid broad USB permission changes.

### [M09 · Verify GnuPG over PC/SC](https://github.com/cortezbuilds/hardware-keys/issues/9)

**Medium** · Use an isolated home and agent. Repeat gpg --card-status via PC/SC three times and confirm the same test card without exposing its identifier.

### [M10 · Check user and administrator PINs](https://github.com/cortezbuilds/hardware-keys/issues/10)

**Medium** · Inspect retries first. Change both disposable PINs through local protected prompts and verify each. Stop on unexpected counters. Never guess or log a PIN.

### [M11 · Generate disposable on-card keys](https://github.com/cortezbuilds/hardware-keys/issues/11)

**Medium** · Create signing, encryption and authentication keys on the development card. Record algorithms and confirm there are no host private-key copies.

### [M12 · Verify a detached signature](https://github.com/cortezbuilds/hardware-keys/issues/12)

**Easy** · Sign a fixture on the token. Verify with a public-only keyring and reject a modified fixture.

### [M13 · Round-trip encrypted data](https://github.com/cortezbuilds/hardware-keys/issues/13)

**Easy** · Encrypt a binary fixture to the test key and decrypt on the token. Compare the output byte for byte.

### [M14 · Authenticate a local SSH challenge](https://github.com/cortezbuilds/hardware-keys/issues/14)

**Medium** · Use the isolated gpg-agent SSH socket and an ephemeral local challenge. Verify against the card public key with no fallback identity or remote account changes.

### [M15 · Exclude software fallback](https://github.com/cortezbuilds/hardware-keys/issues/15)

**Medium** · Clear the test session and remove the device. Confirm signing, decryption and SSH authentication fail. Reconnect and verify recovery.

### [M16 · Test persistence after cold boot](https://github.com/cortezbuilds/hardware-keys/issues/16)

**Medium** · Disconnect both power paths. Reconnect, compare all three public fingerprints locally and repeat M12 through M14.

### [M17 · Audit host isolation](https://github.com/cortezbuilds/hardware-keys/issues/17)

**Easy** · Establish an isolation baseline before M01. At completion verify existing keyrings, Git identity and SSH configuration are unchanged. Remove temporary agents and sensitive fixtures.

## One optional milestone per iteration

Keep a working OpenPGP reference device throughout. Reassess feasibility after each result.

### [N01 · Sign Git commits and tags](https://github.com/cortezbuilds/hardware-keys/issues/18)

**Easy** · Use the disposable OpenPGP identity in a temporary repository. Verify both signatures independently and leave global Git settings unchanged.

### [N02 · Generate a device health report](https://github.com/cortezbuilds/hardware-keys/issues/19)

**Easy** · Distinguish USB, CCID, PC/SC, applet and agent failures. Test redaction with synthetic sensitive fields and provide JSON output.

### [N03 · Build a read-only desktop overview](https://github.com/cortezbuilds/hardware-keys/issues/20)

**Medium** · Share a backend with the CLI. Show connection state, detected capabilities, retries and diagnostics. Test empty, disconnected and multiple-token states with fixtures.

### [N04 · Validate button and LED behavior](https://github.com/cortezbuilds/hardware-keys/issues/21)

**Medium** · Identify the board wiring. Test press, timeout and LED feedback across resets without changing boot protections.

### [N05 · Verify touch policies](https://github.com/cortezbuilds/hardware-keys/issues/22)

**Medium** · Test each supported operation with and without presence. Document unsupported policies and distinguish firmware enforcement from host prompts.

### [N06 · Exercise PIV on a disposable slot](https://github.com/cortezbuilds/hardware-keys/issues/23)

**Medium** · Generate a test key and certificate in a free PIV slot. Verify a challenge and rerun OpenPGP checks for isolation.

### [N07 · Manage X.509 certificates](https://github.com/cortezbuilds/hardware-keys/issues/24)

**Medium** · Test certificate import, export, chain validation and expiry reporting against a local test CA. Reject mismatched keys.

### [N08 · Integrate OpenSC and PKCS#11](https://github.com/cortezbuilds/hardware-keys/issues/25)

**Medium** · Enumerate the test slot, sign through PKCS#11 and verify externally. Confirm removal interrupts access.

### [N09 · Add guided GUI provisioning](https://github.com/cortezbuilds/hardware-keys/issues/26)

**Medium** · Require explicit target selection and show effects before changes. Use protected PIN prompts and test cancellation without logging secrets.

### [N10 · Add firmware verification to the GUI](https://github.com/cortezbuilds/hardware-keys/issues/27)

**Medium** · Show source, digest and target compatibility. Reject altered images and mismatched targets. Exercise a simulated install before a lab device.

### [N11 · Rehearse backup-token recovery](https://github.com/cortezbuilds/hardware-keys/issues/28)

**Medium** · Use separate test identities on two boards. Demonstrate enrollment, loss and recovery on a local service without exporting hardware-only secrets.

### [N12 · Validate FIDO2 on a second board](https://github.com/cortezbuilds/hardware-keys/issues/29)

**Hard** · Identify a separately approved disposable board and open firmware. Use libfido2 and a local WebAuthn relying party to register and authenticate with presence.

### [N13 · Check resident passkeys in browsers](https://github.com/cortezbuilds/hardware-keys/issues/30)

**Hard** · Create a discoverable test credential and authenticate without a username. Record browser support, user verification and deletion behavior.

## Milestone 6

Keep the existing OpenPGP/PIV and FIDO boards as independent references.
Work from the [host profiles](../device_profiles/README.md) and the
[ESP32-S3 build probe](../firmware/README.md). Progression between phases
requires a separate decision. N15 remains an independent VM exercise.

### Phase A · Establish the independent target

1. [#48](https://github.com/cortezbuilds/hardware-keys/issues/48) · Record source rights and license boundaries, preserve private disclosure and add actionable review rules.
2. [#49](https://github.com/cortezbuilds/hardware-keys/issues/49) · Separate board identity from firmware adapters. Keep unvalidated pairs ineligible for operations. Test the reference profiles offline.
3. [#50](https://github.com/cortezbuilds/hardware-keys/issues/50) · Cross-compile pinned CanoKey Core parsing code with ESP32-S3 platform hooks twice offline. Check inputs, effective flags and matching outputs. Stop before USB bring-up or installation.

### [N14 · Evaluate OATH TOTP and HOTP](https://github.com/cortezbuilds/hardware-keys/issues/31)

**Phase B · Hard** · After Phase A, use a separately authorized third board. Verify the independent OATH port through CCID and PC/SC, public RFC vectors, time handling, HOTP continuity after complete power loss and targeted cleanup. Document storage and provisioning risks. Keep real seeds out of the lab.

[Phase B hardware results and limits](oath.md) · [Standalone build](../firmware/oath/README.md)

### [N15 · Test Linux desktop login integration](https://github.com/cortezbuilds/hardware-keys/issues/32)

**Hard** · Use a disposable VM with recovery access. Verify success, removal and fallback without editing workstation PAM configuration.

[Diskless XDM lab, commands and evidence](../desktop_login/README.md)

### [N16 · Assess combined OpenPGP, PIV and FIDO2](https://github.com/cortezbuilds/hardware-keys/issues/33)

**Phase C · Very hard** · After N14, evaluate the independent port with N17 in one PR. Check source rights, USB endpoint budget, memory, persistence and isolation. Require simultaneous regression results or document blockers and a split-device design.

### [N17 · Assess OATH in the combined image](https://github.com/cortezbuilds/hardware-keys/issues/34)

**Phase C · Very hard** · In the same PR as N16, extend the integration matrix with the N14 OATH checks. Check applet separation, reset boundaries and concurrent USB behavior. Record resource changes.

**Phase C result** · [Keep three separate devices](combined.md). The
offline assessment measured resource costs and tested USB contention
and applet boundaries. Platform services, stack margins and persistent
state still block a combined device. No hardware parity claim.

### Independent integration follow-up

The [integration backlog](https://github.com/cortezbuilds/hardware-keys/milestone/3)
groups the Phase C blockers into six proposed review batches. Follow the
dependencies and stop conditions in each issue. Scheduling a batch does
not authorize hardware changes.

| Batch | Issues | Decision |
| --- | --- | --- |
| 1 | [#54](https://github.com/cortezbuilds/hardware-keys/issues/54), [#55](https://github.com/cortezbuilds/hardware-keys/issues/55) | Establish time and entropy sources, supported operations and memory limits. |
| 2 | [#56](https://github.com/cortezbuilds/hardware-keys/issues/56), [#57](https://github.com/cortezbuilds/hardware-keys/issues/57) | Assign distinct lab identities and connect USB and presence handling. |
| 3 | [#58](https://github.com/cortezbuilds/hardware-keys/issues/58), [#59](https://github.com/cortezbuilds/hardware-keys/issues/59) | Separate stored state, provisioning and reset boundaries. |
| 4 | [#60](https://github.com/cortezbuilds/hardware-keys/issues/60), [#61](https://github.com/cortezbuilds/hardware-keys/issues/61) | Check OpenPGP, PIV, FIDO2 and OATH on a disposable board. |
| 5 | [#62](https://github.com/cortezbuilds/hardware-keys/issues/62) | Exercise coexistence, removal, reset and cold recovery. |
| 6 | [#63](https://github.com/cortezbuilds/hardware-keys/issues/63) | Validate the combined desktop adapter and GUI. |

[Batch 1 results](../firmware/integration/README.md) cover the platform
services, restricted command set, worker and two matching offline builds.
[Batch 2 results](../firmware/composite/README.md) cover independent lab
identities, simulated CCID and CTAPHID traffic, presence, revocation
and a reproducible ESP32-S3 link. Keep the three boards separate.
[Batch 3 results](../firmware/storage/README.md) cover a versioned store,
explicit provisioning, interrupted writes and two four-by-four matrices
for changes and scoped resets. The shared worker revokes authorization
on interface changes. Storage and administration run only in simulation.
[Batch 4](../firmware/bringup/README.md) adds a separate, bounded
disposable target for [sequential acceptance](../combined_lab/README.md).
The [physical run](bringup.md) verified all four applets, two browser
sign-ins around a power cut and 94 public OATH results.
[Batch 5](coexistence.md) observed both busy responses, canceled a waiting
request and verified credentials after native USB removal during Selection
and again after full power loss. Scoped reset evidence is limited to
isolated copies. Keep the independent devices as references. Whole-image
rollback remains possible. [Batch 6](combined-desktop.md) binds the
serial-less target to the approved ROM, firmware, reader and HID paths
for a read-only desktop session. Removal clears the display. Reconnection
requires explicit selection and a fresh firmware comparison.

## Later optional work

### [N18 · Evaluate hybrid and post-quantum support](https://github.com/cortezbuilds/hardware-keys/issues/35)

**Evaluated offline** · [Measurements and decision](post-quantum.md).
ML-KEM-768 and ML-DSA-65 interoperated with OpenSSL on disposable data.
Host hybrid TLS, OpenSSH, GnuPG and software FIDO fixtures passed.
The ESP32-S3 compiler results and current worker limits rule out enabling
those implementations unchanged. No PQ operation is enabled on hardware.

### [N19 · Design production hardening and verified updates](https://github.com/cortezbuilds/hardware-keys/issues/36)

**Designed and simulated** · [Policy, results and hardware gates](hardening.md).
The signed trial passed on two ESP32-S3 emulator versions. Encrypted
restart remains unresolved. Preserve the reference devices. Any physical
transition needs its own review and approval.

### [N20 · Prototype a compact PCB and enclosure](https://github.com/cortezbuilds/hardware-keys/issues/37)

**Very hard** · Specify USB, power, ESD, button, LED, thermal and mechanical constraints. Review schematics and fit before fabrication.

### [N21 · Evaluate NFC hardware](https://github.com/cortezbuilds/hardware-keys/issues/38)

**Very hard** · Compare suitable controllers, antenna constraints, power budget and protocol support. Document a prototype test plan and additional threat model.
