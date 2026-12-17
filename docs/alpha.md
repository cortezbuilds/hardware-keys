# Developer alpha

[Release tracker](https://github.com/cortezbuilds/hardware-keys/issues/73) · [Board](https://github.com/users/cortezbuilds/projects/2/views/3) · [Current evidence](lab-index.md)

The goal for **v0.1.0-alpha.1** is an independent tester completing a
recoverable workflow with disposable data. They should be able to install the
Linux app on a clean machine, identify the board, verify the proposed firmware,
sign a sample, check the result with another tool, and recover after an
interruption. Repeat the common workflow on ESP32-S3 and a second MCU family.
Require one independently verified experimental ML-DSA signature produced on
a physical target. The current preview meets only the offline introduction.

## One project, different trust boundaries

| Area | Source today | Direction |
| --- | --- | --- |
| App and CLI | [hardware_keys](../hardware_keys/) | One portable verification model with platform-specific access to devices. The preview packages only this module. |
| Offline Rust experiment | [Results and reproduction](../experiments/host-core/README.md), [Qt session demo](../experiments/host-core/session-demo.md), [shared cases](../contracts/host/README.md) | Rust owns the simulated session. Keep the experiment outside the preview package. |
| Desktop labs | [key_overview](../key_overview/README.md), [device_health](../device_health/README.md) | Preserve explicit selection and existing lab safeguards. Bring reviewed features into the app one by one. |
| Device policy | [device_profiles](../device_profiles/README.md) | Identify the exact board and firmware pair. Revoke session state on a disconnect or identity change. No automatic fallback. |
| Firmware | [firmware](../firmware/README.md) | Own the port, build, releases and update policy. Pin audited upstream code. Separate board-specific I/O, boot and recovery from applet logic. |
| Distribution | [Package manifest](../pyproject.toml), [Linux launcher](../packaging/linux/) | Match versioned host packages, signed target manifests, images, checksums, licenses and documentation. |
| Verification | [Preview tests](../tests/test_preview.py), [lab evidence](lab-index.md) | Keep tests close to the path they exercise. Preserve the exact build and test history during moves. |

Keep both Pico Keys firmware profiles as comparison targets in isolated
adapters. A future RP2350 silicon port would be a separate decision. Building
our firmware must not require the Pico Keys SDK or management GUI. See
[the reference adapter decision](../device_profiles/README.md#reference-adapter-decision)
and [remaining profile work](https://github.com/cortezbuilds/hardware-keys/issues/75).

Use one versioned repository for code, clients, packaging and technical
guides. Keep the current commands and manifest locations working while moving
one component at a time. Exercise imports, resource loading, clean builds,
profile denials and recovery before removing any compatibility path.

See the [host language decision](host-architecture.md), [sensitive data
inventory](security-boundaries.md) and [refactoring guide](clean-code.md).

## Hardware and cryptography

The [on-board evidence](bringup.md) covers a classical four-applet image on
one ESP32-S3. Target selection for a second family is [open](https://github.com/cortezbuilds/hardware-keys/issues/76).
Compare [STM32U5A5](https://www.st.com/en/evaluation-tools/nucleo-u5a5zj-q.html)
and [RP2350](https://www.raspberrypi.com/products/raspberry-pi-pico-2/) using
the same linked workload, available internal RAM, entropy, USB endpoints,
recovery, tooling, source rights and actual board availability. Neither
candidate is supported today.

The [post-quantum measurements](post-quantum.md) show why a new target and
profile need separate tests. One signing frame exceeded the S3 limit, the
host signing wrapper peaked at 86,160 bytes and a simulated assertion exceeded
the response buffer. The alpha needs a bounded implementation and a real
signature checked by a separate host implementation. Keep the existing
classical profile unchanged. ML-KEM key establishment and hybrid negotiation
have a [separate experiment](https://github.com/cortezbuilds/hardware-keys/issues/92).

## Cross-platform path

Linux is the reference client. Start with the same message, verification
result and cancellation behavior on each platform. Use the [desktop and compact Qt layouts](../experiments/host-core/session-demo.md)
to test the same offline session. Keep [policy portable](host-architecture.md#client-decision)
and plan platform-specific USB, smart-card, serial, entitlement and distribution
work separately. A mobile sign-in test cannot establish device management.

| Experiment | First proof |
| --- | --- |
| [Windows](https://github.com/cortezbuilds/hardware-keys/issues/89) | Read-only detection, removal and driver coexistence on an identified Windows build |
| [Android](https://github.com/cortezbuilds/hardware-keys/issues/90) | Offline verification plus USB host permission, detach and lifecycle checks |
| [iOS](https://github.com/cortezbuilds/hardware-keys/issues/91) | Offline verification and a documented distinction between system sign-in and direct device access |

## Release decision

Use [signed pull requests](../CONTRIBUTING.md#signed-pull-requests) into
protected `main`. Rehearse the full candidate on a fresh machine before
tagging the verified revision as `v<version>` (for example, `v0.1.0-alpha.1`).
Record physical, simulated and blocked results separately.

Use the guide at that same tag. Compare `hardware-keys --version` with
the app version in the signed release manifest, then match the schema
version, board revision and image digest for the selected target. Include
build inputs, verification steps, supported operations and recovery in
the release record. Stop on a missing or mismatched entry. The current
`0.1.0.dev0` preview has no matching firmware release or update schema.

Hold for missing device evidence, an ambiguous write, leakage, fallback or
failed recovery. No release should include emulator probes, unknown target
pairs or a path to permanent lock changes. [Encrypted restart](hardening.md)
remains unresolved. A developer alpha does not clear production hardening.
See [SECURITY.md](../SECURITY.md) before any lab work.
