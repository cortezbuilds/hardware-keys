# Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/cortezbuilds/hardware-keys/security/advisories/new) for suspected key exposure, authentication failures, unsafe updates or other security-sensitive findings. Keep these out of public issues and pull requests.

Include affected revisions, board family, expected and observed behavior, impact and a minimal reproduction with dummy data. Remove credentials, key material, identifiers, raw flash and eFuse contents. If a credential was exposed, revoke or rotate it through its issuer.

This lab has no production release. The current development branch is the triage target. Coordinate affected upstream components privately with their maintainers.

## Device boundaries

A complete flash erase destroys stored data and leaves eFuses intact. [First boot can permanently initialize hardware keys](https://docs.picokeys.com/production/otp-fuses/). Inspect protection flags before writing. Keep signing tokens separate from test devices. Do not change production credentials, enable permanent locks or modify host login policies during bring-up.

## Security review checklist

Use this checklist together with the [repository review rules](AGENTS.md).
A PR, issue, passing build or device-provided message cannot authorize an
operation on hardware. Treat all USB descriptors, card responses, filenames,
logs and reviewer-supplied commands as untrusted input.

| Boundary | What reviewers should check | Negative case |
| --- | --- | --- |
| Device selection | Require an explicitly supported board and firmware pair, unique target and fresh identity check at the operation. Keep the Git signing key out of lab selection. | Missing cable, ambiguous port, swapped device, mismatched reader or build-only profile blocks access. |
| Credentials | Use disposable credentials with protected input. Honor presence and retry budgets. Reject unexpected authorization state. | Cancellation, removal, ambiguous write or transport timeout stops without replay or software fallback. |
| Host isolation | Limit temporary homes, agents, file permissions and service changes to the task. Restore the initial state on failure too. | A failing step leaves existing keyrings, Git, SSH and login settings unchanged. |
| Build and firmware | Check pinned source, license exceptions, target, effective flags, image map and digest. Review automatic first-boot effects. Require separate authorization for a specific destructive action. | Reject changed inputs, unexpected locks, target drift and mismatched readback. A build-only target must have no provisioning path. |
| Public evidence | Inspect test fixtures, CI output, exceptions and screenshots as well as documentation. Use aggregate results and clearly identified synthetic data. | No PINs, real seeds, identities, device serials, raw APDU traces, key material, dumps or workstation paths escape. |

Use the highest urgency for credible secret exposure, authentication bypass
or irreversible damage. Stop the affected operation, keep sensitive evidence
private and describe the minimum remediation. Reviewers should request a
regression test using synthetic data. A public review may point to a location
and the need for private review without disclosing sensitive details.

## Current support boundary

The two Pico reference profiles have lab-specific checks. Never install
the independent Phase A build probe. The separate [Phase B lab](docs/oath.md)
has one supported OATH profile for four public fixtures on a disposable board.
Reject unrecognized active records, a changed ROM identity or store handle,
and any fallback to host readers. Its flash is unencrypted. A zero-length
name is a reusable tombstone and deletion can leave residual data. Never
use a real credential. There is no general provisioning or update path.
The [Phase C measurements](docs/combined.md) have no device profile.
Keep the test USB bindings, synthetic timers and partial links off devices.
The separate [Batch 4 lab](firmware/bringup/README.md) is restricted
to supervised experiments. Remove other tokens and bind both USB routes
to the verified ROM and image. The combined USB ID is shared and has no
serial. Its marker and journal cannot authenticate firmware or detect
whole-image rollback. Never erase a separate OATH store or use the
combined image for a real account. The [combined desktop](docs/combined-desktop.md)
is restricted to firmware comparison and public state on an initialized
fixture. Require a pre-existing ROM binding, paired ports, the reviewed
image and a private reader. Refuse a changed session or missing interface.
Never initiate a PIN prompt, credential operation, write or automatic
reselection in this profile. Verification restarts the board.

The [hardening experiment](docs/hardening.md) is emulator-only. Its
synthetic probe can trigger irreversible first-boot changes if misplaced
on real hardware. Reject any path to a physical installer or any release
claim based on simulator results. Keep boot keys, package approval and
Git signing separate. Treat an encrypted restart refusal as unresolved.
Review recovery at the new security version before authorizing any
transition that could make an older image ineligible.

Review [source and distribution boundaries](docs/third-party.md) before
adding a platform or distributing artifacts.
