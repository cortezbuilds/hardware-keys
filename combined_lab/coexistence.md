# Batch 5 · Competing requests and two kinds of removal

Use only the unchanged [four-applet lab image](../firmware/bringup/README.md)
and one separately approved disposable device. This procedure has no
automatic discovery, credential retry or flash command. The only supported
raw CCID host here is unprivileged x86-64 Linux. The interface claim uses
the Linux usbfs ABI and leaves the kernel HID driver attached.

## Before enrollment

1. Apply the [sequential safeguards](README.md#supervised-procedure),
   including both build comparisons, independent ROM binding, readback,
   recovery boot and host isolation. Verify two blank inventories, fresh
   card profiles, counters and full retries. The previous run's empty
   OATH list can contain permanent tombstones. An empty list or a free
   resident slot alone cannot authorize enrollment.
2. Require specific approval for any reinitialization of the combined
   store. It destroys **all** identities there. Compare a fresh full
   measurement to the authorized state immediately before the change.
   Check the entire standalone store, firmware sector envelopes and
   the complete blank combined volume with its marker before first boot.
   Require the same installed image throughout. Stop if anything differs.
3. Disable core dumps and client debugging. Follow [cards.md](cards.md)
   through enrollment, an unpressed refusal, one separately cued signature
   and PKCS#11. Confirm counter 7 and restored touch policy. Retain the
   public peers privately. End the exclusive connection and private daemon.

## Interleave the interfaces

Use the [FIDO dependencies and browser controls](fido.md). Start each
operation with the same verified binding. The example uses supervisor
inputs in memory. Keep the PIN callback isolated and single-use per
request. Leave BOOT released for both contention windows.

```python
from combined_lab import concurrent_fido, contention, repeat_cards

with contention.card(board) as raw, concurrent_fido.busy_probe(board.guard) as probe:
    card_result = repeat_cards.busy(raw.send, peers, pin, admin, 7, probe)
    meter.busy(probe.seconds)
    meter.job(card_result["presence_refusal_seconds"])

ceremony = concurrent_fido.Ceremony(board.guard, pin_callback)
with contention.card(board) as raw:
    meter.job(ceremony.deny(raw.probe))
    meter.busy(raw.seconds)
    meter.job(ceremony.cancel_seconds)
```

- The first CCID time extension triggers **one** competing GetInfo.
  Expect CHANNEL_BUSY for its exact channel, followed by card refusal
  after the untouched window. Compare all peers, restore touch and
  challenge the HID channel with a new random ping and fresh GetInfo.
- Reverse the roles. On Selection's first UPNEEDED send GetSlotStatus.
  Expect SLOT_BUSY for its exact sequence. After another UPNEEDED send
  a single CANCEL. Require one KEEPALIVE_CANCEL for the original request,
  quiet input, the nonce echo and discovery. Check MakeCredential refusal
  without a press, followed by a fresh active card status and power-off.
- Feed [Margins](margins.py) complete UART samples at baseline and after
  each workload, abort and restart. Keep the same boot for native-only
  removal. Start a new series only after independently establishing a
  reboot. Check the [memory floors](../firmware/bringup/README.md#resource-limits),
  45-second mux limit and a separate one-second host bound for busy
  responses. Use the actual probe time, excluding the deliberate quiet
  interval. Track human readiness separately from device execution.
- After operator readiness, call `ceremony.attest(cue)`. The first
  UPNEEDED shows the cue for exactly one press. Check the packed signature,
  altered challenge rejection and counter 1. Leave BOOT released for
  the immediately following Selection. It must time out on the same
  channel. Then use `ceremony.set_pin()` and check all peers again.

## Removal and recovery

Call [coexistence.recover](coexistence.py) within a new private service
context. A single in-memory loopback server and credential span three
username-free sign-ins. Their expected counters are 3, 4 and 5 following
the browser registration at 2. Each `browser(origin, action, board)`
must run one supervised request, gate any press, close its disposable
profile and return only after local verification. Never persist a
restartable credential session. The first 47 OATH answers leave HOTP at 5.

1. `removed(False)` returns a guide context that waits for operator
   readiness and yields a callback. Only when the non-writing CTAP
   Selection reports UPNEEDED may the callback request removal of
   native USB. Leave serial power on and BOOT alone. Expect HID hangup
   within the window, no terminal response, an unusable usbfs handle
   and six seconds of absence with the same serial bridge. Close both
   handles before requesting reconnection.
2. `rebind(False)` requires the same ports, uninterrupted serial power,
   consistent UART minima and a new native connection. Keep the original
   binding retired. Match the public card peers, counters, OATH handle
   and inventory. Repeat the 42 time-based checks without advancing HOTP.
   Compare the resident credential using its protected inventory. Repeat
   the card operations, then sign in again.
3. At `removed(True)` no credential operation can be outstanding.
   Return true only after independent confirmation of no power. Require
   both old handles unusable and both paths absent together for six
   seconds. For `rebind(True)` recheck the same physical device, ROM,
   firmware, marker, standalone digest, startup and new USB paths before
   any credentials. Repeat peer checks, time vectors, card operations and
   the third browser sign-in.
4. `confirm_cleanup()` must explicitly approve deletion of just the
   four known OATH fixtures and one matching resident. Check HOTP from
   counter 5, the final time vectors, inventory changes and both forms
   of assertion refusal. Compare peers, counters and the standalone
   digest again. Verify temporary permissions, host services and Git
   settings against the baseline. Retain only redacted results.

Any ambiguous response, stale handle, competing device, unexpected
counter, changed peer or budget breach stops the run. Never interrupt a
write to demonstrate removal. Never retry a credential operation after
a timeout. Inspect read-only evidence and require separate authorization
for recovery that changes state. The [storage limits](../firmware/bringup/README.md#storage-and-recovery)
still apply.
