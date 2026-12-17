# Offline host contracts

`cases.json` holds version 1 examples with independently specified expectations.
Keep each lowercase, hyphen-separated case ID stable and unique across groups.
All five arrays must be nonempty. The Python adapter rejects duplicate fields,
extra fields, missing fields, wrong types, unknown trace events and unknown
image variants or results.

Rust runs only the three groups shared with Python (36 cases).

- `signatures` checks the exact UTF-8 message against the fixed public sample
  in `hardware_keys.verification`. Preserve whitespace and embedded NULs.
- `capabilities` checks a board family, firmware name and operation together.
  An allowed operation describes profile support only.
- `sessions` starts each trace with a fresh, unselected combined session.
  Each event produces one outcome in order, either `selected`, `verified`
  or `refused`. A failed inspection requires explicit selection again.

| Event | Simulated action |
| --- | --- |
| `select` | Restore the original board and select it. Keep the session's first verified peer reference. |
| `compare` | Inspect with a healthy worker. The first comparison changes both native and HID nodes. |
| `refresh` | Inspect again with stable nodes after verification. |
| `cancel` | Cancel the inspection before the worker starts. |
| `remove` | Unplug before inspection. |
| `replace` | Substitute a different device on the same port before inspection. |
| `invalid-image` | Simulate a worker refusal without reading an image file. |
| `stale` | Invalidate the selection before the worker returns its reply. |
| `changed-peer` | Return a different, well-formed peer digest. |

[Client scenarios](client-sessions.json) add eight version 1 traces for the
Rust worker and its Qt client. Keep these separate from the Python lab
session, which has no versioned Rust profile input. Use the same event
and outcome arrays. A mismatch retires the selection without returning
`pending`. A later request cannot revive the old session.

| Event | Fault in the simulated combined profile |
| --- | --- |
| `ambiguous` | Selection has no unique target. |
| `wrong-board` | Only the PCB model differs. |
| `wrong-revision` | Only the printed PCB revision differs. |
| `wrong-module` | Only the module model differs. The memory marking still matches. |
| `wrong-image` | The application digest differs on the selected board. |
| `swap-profile` | A different reviewed profile replaces the selected one. |
| `missing-interface` | A required interface is absent. |
| `unsupported` | The requested action is outside the profile. |

The [client tests](../../experiments/host-core/test_client_traces.py)
feed both sets of traces to the command-line worker and the desktop and
compact Qt windows. On a fault, the window sends the corresponding event
in place of its next request.
The test leaves worker replies and the normal UI state transitions intact.
It also dispatches deliberately out-of-order requests behind disabled
controls. See [the reproduction steps](../../experiments/host-core/session-demo.md#checks-and-measurements).

Only Python consumes `writes`. Each case requests one touch change on a
synthetic card. The `fault` input selects normal operation (`none`), rejected
authentication (`auth-refused`), a timeout after applying the change
(`lost-reply`) or an acknowledged change with unchanged state (`unchanged`).
The adapter checks `result`, authentication `attempts`, write commands
(`puts`) and fresh post-write inspections (`readbacks`). A lost reply must
remain a `readback` error even when the new state is visible. Never replay it.

The Python-only `images` group calls `key_overview.firmware.verify` on temporary
files built with `key_overview.test_firmware.image`. The test pins the SHA-256
digest of the complete valid synthetic image for all five cases. It checks the
returned bytes on success and the exact error code for a wrong target,
truncation, a header mismatch or a changed payload. The changed payload has
a valid recomputed appended hash but fails the pinned digest check.
These checks use no real firmware, flash simulator or hardware.

Run all 45 Python cases from the project root.

```sh
python3 -B -m unittest discover -s tests -p test_host_contracts.py
```

With dependencies pre-cached, run the shared Rust cases offline.

```sh
cargo test --locked --offline --manifest-path experiments/host-core/Cargo.toml
```
