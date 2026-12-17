# A simulated key session with Qt and Rust

The [Qt window](demo.py) sends requests to a persistent [Rust worker](src/bin/host-session.rs).
Rust owns the selection, capability check, simulated identities and inspection
token. Qt owns the controls, deadlines and cancellation requests. This
experiment runs separately from the [installed preview](../../docs/preview.md).
It cannot enumerate hardware, read firmware files or use credentials.

## Run on Linux

Use the Rust toolchain and dependency cache described in the [original
experiment](README.md) and a Python environment with PySide6 Essentials.
Run these commands from the repository root. The staging command creates a
new private directory and refuses an existing destination.

```sh
crate=experiments/host-core
cargo build --locked --offline --release --manifest-path "$crate/Cargo.toml"
stage=$(mktemp -d)/session
python3 -B "$crate/package_demo.py" "$stage"
python3 -B "$stage/demo.py"
```

For a phone-sized window on the same Linux machine, run
`python3 -B "$stage/demo.py" --compact`. Both layouts use the same
Rust worker, Qt supervisor and controls. The compact layout uses two
rows of actions and keeps Cancel in place as the result wraps.

1. Choose **Select** and **Compare**. Click **Cancel** as the comparison
   starts or while it is pending. Only **Select** should become available
   again.
2. Select and compare again. Let this comparison finish. The window shows
   a simulated match. **Refresh** checks continuity.
3. Use **Replace** or **Remove**. The old result disappears. Even a return
   to the original simulated key requires an explicit new selection.
4. Close the window to end the worker. A worker failure requires a new
   window. The client never switches to another worker on its own.

## Protocol and limits

The [supervisor](qt_session.py) runs the absolute sibling executable with
no arguments. The process receives no device paths. Each line contains
`v1`, a consecutive decimal request number starting at 1, and one fixed
verb or result, separated by single spaces and terminated by LF. The limit
is 64 bytes including LF. The final request number is 2,147,483,647.

| Request | Expected response |
| --- | --- |
| `select` | `selected` or `refused` |
| `compare` or `refresh` | `pending` or `refused` |
| `complete` following `pending` | `verified` or `refused` |
| `abort` following `pending` | `refused` |
| `cancel`, `remove`, `replace`, `invalid-image`, `stale`, `changed-peer` | `refused` and selection retired |
| `ambiguous`, `wrong-board`, `wrong-revision`, `wrong-module`, `wrong-image`, `swap-profile`, `missing-interface`, `unsupported` | `refused` before an inspection can proceed |

Exactly one continuation reuses the pending request number. Rust consumes
the inspection token. The window gives the user 1.5 seconds to cancel by
delaying completion on a Qt timer. If completion has already left the client,
it suppresses the late result and requests invalidation. The first peer
reference survives cancellation and reselection for the worker lifetime.

The [profile catalog](src/profiles.rs) is compiled into the worker.
[Fault scenarios](../../contracts/host/client-sessions.json) change a
synthetic observation or requested operation inside the worker. Clients
send only fixed verbs. They cannot supply a profile, path or digest.
The [client tests](test_client_traces.py) exercise 18 traces and 126 steps
through the command line and both window layouts. The board cases change
one [marking](../../device_profiles/README.md#versioned-simulation-records)
at a time while the silicon, memory and application digest stay the same.
Each change blocks comparison and refresh before `pending`. Recovery
requires a new selection and comparison.

Each reply has a two-second deadline. Bad framing or sequence, unexpected
output, stderr, child exit and timeout close the session. A refusal permits
manual reselection. A failed worker cannot continue. These checks cover
the simulation protocol. Authenticating a release and interrupting real
native I/O remain separate work.

## Checks and measurements

Run the following after building both release binaries. Use the preview
environment for the signature bridge tests.

```sh
crate=experiments/host-core
cargo fmt --manifest-path "$crate/Cargo.toml" --check
cargo clippy --locked --offline --manifest-path "$crate/Cargo.toml" --all-targets -- -D warnings
cargo test --locked --offline --manifest-path "$crate/Cargo.toml"
cargo test --locked --offline --release --manifest-path "$crate/Cargo.toml"
python3 -B -m unittest discover -s "$crate"
python3 -B "$crate/measure_cancel.py"
```

The [compact tests](test_compact.py) exercise 360 × 640 and 390 × 844
logical pixels on Linux with Qt offscreen. They check control geometry,
keyboard focus, accessible names, cancellation and worker cleanup.
[Shared traces](test_client_traces.py) check each displayed result and
enabled action against the same CLI expectations. This leaves touch,
screen readers, translated text and mobile packaging unverified.
See the [client decision](../../docs/host-architecture.md#client-decision).

### Original session experiment

On 17 December 2026 the Rust library, worker and Qt client agreed on all
10 [shared session traces](../../contracts/host/cases.json) covering 62
steps. Tests also exercised late success, malformed replies, startup failure,
worker death, deadlines, cancellation during comparison and refresh, and
closing during startup or a pending check. A reply queued for the GUI
was discarded when extra output, a process exit or cancellation arrived
before delivery. The exit test uses Linux process descriptors. All 20 Rust
tests passed in both profiles and all 29 experiment tests passed in Python.

The [staging helper](package_demo.py) copied the release worker, two Python
files and GPL text. The four files totaled 511,535 bytes, including 462,912
bytes for the worker. The package was exercised offscreen in a separate
Linux namespace with a fresh home, no project checkout, no network and
no hardware passthrough. It used the host's read-only system runtime,
including Python 3.14.10 and PySide6 6.12.1. This was a local staging
rehearsal. Distribution and a fresh OS installation remain untested.

With that staged worker, [30 cancellation trials](measure_cancel.py) took
a median of 0.195 ms and a maximum of 0.475 ms from the programmatic
click during a confirmed pending check until manual selection became
available again. These figures measure local
event handling and pipe traffic. They exclude screen repaint and physical
device latency.

Keep the production port on hold. The next decision is whether the same
supervision can handle a slow or interrupted read-only adapter while
preserving selection and cleanup guarantees. See [the security boundaries](../../docs/security-boundaries.md).
