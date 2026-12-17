# Offline Rust host experiment

**Decision for [R04](https://github.com/cortezbuilds/hardware-keys/issues/100)**

Continue evaluating Rust for the small part of the host that owns device
identity and decisions in progress. Hold the production port. A completed
inspection cannot be submitted twice, and both implementations agreed on
the shared examples. The experiment leaves the Python Qt app, its installed
CLI and all firmware unchanged.

The [Qt simulation](session-demo.md) runs selection and cancellation
through a responsive Qt client with a supervised Rust worker. It includes
local Linux staging, timing and process failure tests.

## Run the demonstration

From the repository root, use a stable Rust toolchain supporting edition
2024. The commands below assume a populated Cargo cache. On a new machine,
`cargo fetch --locked --manifest-path experiments/host-core/Cargo.toml`
can populate it with network access. The demonstration itself runs offline.

```sh
manifest=experiments/host-core/Cargo.toml
cargo run --locked --offline --manifest-path "$manifest" --release --example offline
```

The [example](examples/offline.rs) checks the original public message and
its edit. Independently, it selects a synthetic board, checks the profile,
models a restart and refresh, then rejects a replacement on the same port.
Returning the original still requires explicit selection. No USB, card,
credential, image or network access occurs. A successful sample signature
confers no device permissions.

The [verifier CLI](src/main.rs) reads up to 4,096 bytes from standard input
without trimming. It returns 0 for a match, 1 for a mismatch and 2 for bad
usage, oversized input or read failure. It prints nothing. Only the fixed
public sample key and signature from the [preview](../../hardware_keys/verification.py)
are supported. The [library](src/lib.rs) uses
[strict Ed25519 verification](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict).

## What matched

Both adapters read [the same JSON](../../contracts/host/cases.json).
Expected results are specified independently of either implementation.

| Cases | Python | Rust |
| --- | --- | --- |
| 7 messages | Verify exact UTF-8 bytes | Same decisions in the library and across the CLI pipe |
| 19 capabilities | Ask the current board and firmware profiles | Match all eight allowed cases and eleven refusals |
| 10 sessions, 62 steps | Real combined desktop session with fake capture and worker | Match selection, verification, refresh and refusal outcomes |
| 4 changes to a simulated card | Check authentication, single write, logout, readback and uncertain results | No writing API |
| 5 synthetic firmware files | Check the pinned digest, header, size and target | No image parser. The shared session simulates a worker refusal |

The [session](src/session.rs) keeps the first verified peer summary across
invalidation. A comparison needs fresh native and HID nodes with a stable
board, port, bridge and serial endpoint. Refresh needs an unchanged binding.
Each inspection consumes a single-use token on completion. The session
also checks that a reply belongs to the current job. Stale or foreign
replies retire the selection, including any newer pending inspection.

This is a single-threaded model. Numeric identities stand in for OS handles.
The capability lookup covers a family and firmware name. It cannot attest
to a board or prove which image is running. The model tests decisions after
a simulated failure, without exercising actual transports, timing or the
Python worker's process isolation. No secret entered the Rust path.

## Reproduce the checks

Use the [Linux preview environment](../../docs/preview.md) with Python 3.11+
and the checkout on the import path. Run these commands at the project root.

```sh
manifest=experiments/host-core/Cargo.toml
python3 -B -m unittest discover -s tests
cargo fmt --manifest-path "$manifest" --check
cargo clippy --locked --offline --manifest-path "$manifest" --all-targets -- -D warnings
cargo test --locked --offline --manifest-path "$manifest"
cargo test --locked --offline --manifest-path "$manifest" --release
cargo build --locked --offline --manifest-path "$manifest" --release
python3 -B -m unittest discover -s experiments/host-core -p test_preview_bridge.py
```

The [test bridge](test_preview_bridge.py) temporarily replaces the public
verifier in the test process. It drives the existing CLI self-test and Qt
buttons offscreen, including clearing the result after edits and restoring
the original. It distinguishes a mismatch from a failed or timed-out child.
The installed app never looks for the experimental executable.

## Offline checks on 17 December 2026

Base revision `6c03252b2f9a` plus the offline host experiment.
Linux x86-64, Rust and Cargo 1.99.0, Python 3.14.10, cryptography 51.0.1,
Qt for Python 6.12.1 and setuptools 84.2.1.

- All 20 Rust tests passed in both profiles, including a compile-fail example.
  A separate compiler check confirmed E0382 for a second completion and
  accepted the same example with one completion. Formatting and Clippy passed.
- All 542 Python tests across 17 suites passed. Five tests exercised the
  45 contract cases. Another 29 experiment tests passed, including three
  opt-in preview bridge tests.
  In a separate copy, flipping one expected result per shared group made
  each adapter fail the corresponding case.

| Local build with dependencies available | Elapsed | Artifact |
| --- | --- | --- |
| Python preview wheel, no build isolation or dependency resolution | 0.74 s | 18,118 bytes compressed, 43,782 unpacked |
| Rust release verifier, empty target directory, locked and offline | 2.91 s | 526,672 bytes, 410,368 after stripping a copy |

These are single observations of different deliverables. The wheel excludes
Python, Qt and cryptography. With the same `SOURCE_DATE_EPOCH`, the
whole wheel matched the base revision byte for byte. The executable
contains the verifier and needs the system
loader, libc and libgcc. It includes no GUI. Shipping it alongside the
preview would add a per-platform build and packaging work. No clean-machine
install, cross-platform result or overall size saving is established.

See the [host decision](../../docs/host-architecture.md), [data flows](../../docs/security-boundaries.md),
[contract definitions](../../contracts/host/README.md) and
[dependency inventory](../../docs/third-party.md).
