# Host core decision

**Provisional decision for [R01](https://github.com/cortezbuilds/hardware-keys/issues/96).**
Use Rust for the offline host experiment. Retain the Python Qt preview,
Python tools, supervised labs and embedded C. The [experiment report](../experiments/host-core/README.md)
records the evidence and the remaining conditions for a production port.

## Starting point

The [wheel](../pyproject.toml) packages only `hardware_keys`. The Qt desktop
and headless `--check-sample` share [Ed25519 verification](../hardware_keys/verification.py)
of exact UTF-8 bytes through `cryptography`. The sample grants no release trust.
The [source desktop](../key_overview/__main__.py) also starts offline without
arguments. Its lab routes use explicit targets and separate backends.

## Options for the same core

| Option | Risk | Maintenance | Integration | Deployment | Portability |
| --- | --- | --- | --- | --- | --- |
| Retain Python | Session checks rely on runtime validation | Reuse host tests and tooling | Reuse Qt and adapters directly | Pin interpreter and binary wheels | Check wheel and runtime availability per OS |
| Rust | Safe code checks ownership. Unsafe bindings need review | Add Cargo and Rust reviewers | Typed policy library behind a CLI | Build and audit each target binary | Share policy across targets with separate OS bindings |
| C/C++ | Manual buffer and lifetime checks at parser boundaries | Maintain sanitizers and ABI compatibility | Direct C APIs and C++ Qt integration | Track compiler runtimes and shared libraries | Port build flags and driver bindings |
| Go | Managed memory with native risks at cgo calls | Add Go modules and binding expertise | CLI fits Qt, C libraries need wrappers | Ship runtime in binary and resolve native libraries | Cross-build pure logic, validate cgo toolchains per target |

The useful distinction here is ownership of a decision in progress. Rust can
make an inspection handle single-use and catch a second completion at compile
time. A physical swap still needs a fresh identity check. Python can enforce
the same policy at runtime. Both need tests for removal and late replies.

The preview sees only public text. Its verification library is appropriate
for this exercise. Where PINs enter the lab, Python's immutable byte copies
[cannot be reliably wiped](https://cryptography.io/en/51.0.1/limitations/).
Moving just the final call to Rust would leave those earlier copies intact.
Any future secret path needs a reviewed owner from input through cleanup,
including [native library calls](https://doc.rust-lang.org/nomicon/ffi.html).

## Proposed boundary

Apply the [review checklist](../SECURITY.md) to the [data flows](security-boundaries.md)
and [contracts](../contracts/host/README.md). Start with an unprivileged,
offline [CLI](../experiments/host-core/src/main.rs) outside the wheel.
Keep parsing, policy and verification independent of Qt and drivers.
Use reviewed crypto libraries.
Accept bounded, versioned requests over private pipes. Reject malformed or
unknown input. Treat device and tool responses as untrusted. Return only
fixed outcomes and allowlisted public fields. Keep secrets,
raw device data and subprocess output out of arguments, diagnostics and artifacts.

Any later device adapter needs separate review. Follow the [combined worker](../combined_lab/desktop.py)
pattern for blocking native calls. Give each job a fresh process and let the
supervisor enforce deadlines, discard late results and clean up private homes,
agents and readers on every exit. Leave host keyrings and login policy alone.
Inventory Qt, crypto, libusb, HID, PC/SC, CCID, serial tools and GnuPG by
operation against the [dependency inventory](third-party.md).

Enforce [profile capabilities](../device_profiles/__init__.py) in the backend.
Recheck the unique board, firmware and binding at use. Reject ambiguity,
replacement and build-only targets. Removal invalidates selection. Never
select another reader or key. Keep Pico references separate, OATH limited to
public fixtures and the combined desktop limited to comparison and public
state. Comparison restarts the board. Preserve protected input, presence
and retry limits. Stop on cancellation, timeout or uncertain writes without
replay or software fallback.

## Platform and firmware limits

Keep the policy core portable. A shared Qt/QML client could reuse layouts,
interaction tests and translations. It would still need platform bindings,
a review of the distributed Qt modules and accessibility checks with each
screen reader. Thin native clients can use platform controls and permission
flows directly, at the cost of separate UI implementations and bindings.
Start with the existing Linux Qt client. Compare both options against the
same traces before choosing a mobile UI. The Linux subprocess protocol
does not establish that either mobile platform can ship this worker.

Test clean installation and removal on Linux. Other platforms are
unverified. Windows needs driver coexistence and detach tests. Android needs
USB permission, detach and lifecycle tests. iOS needs entitlement and direct
access evidence. Start mobile with offline vectors. System sign-in proves
no management capability. Reassess process isolation on each OS.

Keep the independent ESP32-S3 build free of Pico reference code. A second
MCU needs its own boot, USB, storage and recovery evidence and a separately
reviewed profile with zero initial permissions. Check source pins, effective
flags, linked inputs, image map, digest and [license scopes](../LICENSE).
Any future installer also needs signature checks, protection and first-boot
review, explicit destructive authorization and readback. Exclude permanent locks.

## Go/no-go and rollback

1. Compare Python and Rust offline on identical synthetic inputs. Extend
   [preview](../tests/test_preview.py) and [profile](../device_profiles/test_profiles.py)
   cases with malformed requests, simulated swaps, cancellation and worker failure.
   Assert exact outcomes, zero forbidden calls, cleanup and redacted output.
2. Advance one offline operation only after parity, a clean Linux package
   rehearsal and review of dependency pins, licenses and maintenance ownership.
   Compare build time, installed size and review effort against Python.
   Keep the compile-fail test for reuse of a completed inspection.
   Hold for any unexplained difference or unclear benefit.
3. Keep existing commands and formats stable. Roll back by withdrawing the
   candidate and restoring the previous offline package between sessions.
   Never resume a device operation during rollback. Record simulation,
   reproducible builds and physical observations separately. Require a new
   decision with [device and recovery evidence](alpha.md) before expanding scope.
