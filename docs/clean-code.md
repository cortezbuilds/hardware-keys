# Clean code in Hardware Keys

Use Robert C. Martin’s guidance on names and small functions as a starting
point. Prefer the shortest version that makes the decision, its consequences
and its failure cases easy to follow.

## Make the next change easy

- Name values by meaning and unit (`timeout_ms`), predicates by the question
  they answer (`matches_sample`) and commands by their effect. Use an enum
  when several flags could describe impossible states.
- Give a function one job at one level of detail. A workflow can select,
  verify and display a result. Keep byte decoding inside the parser. Extract
  a helper when its name saves the reader from reconstructing a rule.
- Keep policy independent of widgets, transports and subprocesses. Pass in
  the narrow operation the caller needs. Keep the preview and the
  [Rust experiment](../experiments/host-core/README.md) offline.
- Handle errors where the caller can decide what to do. Distinguish a
  mismatch from an incomplete check. Report a safe reason without copying
  device data or subprocess output into exceptions, logs or fixtures.
- Comment on constraints a reader cannot infer, such as why a timeout
  forbids replay. Delete comments that just repeat the code.

## Use the language

- **Python** — Use a frozen dataclass for a validated record, catch specific
  exceptions and use context managers for temporary resources.
- **Rust** — Borrow input as `&[u8]`, return `Result` for fallible parsing and
  match every state explicitly when deciding whether to proceed.
- **C** — Pass buffer lengths with pointers. Check bounds before indexing,
  use fixed-width integers for wire fields and check each status before
  consuming output.

## Refactor in small steps

First write a characterization test that records current outputs and visible
effects for synthetic success and failure cases. Run it before and after each
step. Keep intentional behavior changes separate. For shared host behavior,
run the same [synthetic cases](../contracts/host/README.md) in Python and Rust.

### Illustrative refactor of [`Preview.toggle`](../hardware_keys/desktop.py)

Before, the reader has to follow the same condition across three updates.

```python
edited = self.message.text() == verification.ORIGINAL
self.message.setText(verification.EDITED if edited else verification.ORIGINAL)
self.edit.setText("Restore original" if edited else "Change time")
self.result.setStyleSheet("")
self.result.setText("Message changed. Verify again." if edited else
                    "Original restored. Verify again.")
```

After, each branch groups the text for one destination. Both transitions
still clear the previous verdict in the same order.

```python
if self.message.text() == verification.ORIGINAL:
    message, action = verification.EDITED, "Restore original"
    notice = "Message changed. Verify again."
else:
    message, action = verification.ORIGINAL, "Change time"
    notice = "Original restored. Verify again."
self.message.setText(message)
self.edit.setText(action)
self.result.setStyleSheet("")
self.result.setText(notice)
```

[`test_change_and_restore_invalidate_the_result`](../tests/test_preview.py)
checks both transitions. Also compare the button text and cleared style
after each click when changing this code.

## Review the boundaries

Apply [the review rules](../AGENTS.md) and [security checklist](../SECURITY.md).

- Does the backend recheck a unique, supported target at the operation?
  Test missing, ambiguous, swapped, removed and build-only targets with
  fakes. Assert zero writes and no fallback selection.
- Are presence, retry limits, signature checks and readback preserved?
  Simulate cancellation and uncertain writes. Assert no replay and verify
  that temporary host changes are undone on failure.
- For new dependencies, record pins and [license scope](../LICENSE) in the
  [inventory](third-party.md). Check effective flags and compiled inputs.
  Keep Pico reference code out of independent firmware.
- State what the checks establish. Distinguish simulation, reproducible
  builds and physical observations. Identify any untested behavior.
