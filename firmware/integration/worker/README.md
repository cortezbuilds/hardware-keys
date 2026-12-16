# Single-owner crypto worker

The ESP32-S3 port reserves one static task, a 32,768-byte stack and a
one-entry mailbox with separate 2,048-byte input and output buffers.
The task control block, lock and mailbox metadata also count against RAM.
The worker itself makes no dynamic allocations. Budget any callback
workspace and cryptographic library allocations separately. The payload
limit covers the 288-byte APDU and 1,308-byte PKE buffer sizes measured
in Phase C. It does not expand any protocol limit.

## Task contract

- Call `worker_start` once from a task after platform initialization.
  The priority-4 worker runs a synchronous callback. It cannot run two
  jobs concurrently. Call from tasks only, never from an ISR.
- Hand over one complete request via `worker_submit`. A nonzero
  token identifies that boot's transaction. Keep it with the original
  channel and session. The mailbox lock protects admission and response
  collection. A notification only wakes the worker. A full slot,
  invalid size, invalid deadline, exhausted token counter or latched
  fault blocks admission. Never replay a rejected operation automatically.
- The absolute budget starts at admission and includes queue time,
  work and reply collection. A 64-bit microsecond clock avoids 32-bit
  millisecond rollover. Choose 1 to 60,000 ms and use the protocol's
  tighter bound where applicable. A timer wake discards an abandoned
  reply. Even if wakeup is delayed, collection checks the clock again.
- On abort or detach, cancel the original token and drop the caller's
  session. The callback must check `worker_cancelled` at safe points,
  including before side effects. Cancellation cannot roll back a write
  or interrupt an opaque crypto call. The worker retains exclusive
  ownership until return, suppresses late replies and wipes both mailbox
  buffers before reuse. A stuck callback leaves the slot unavailable.
  Stop the test in that case. Do not force-unlock or start a second task.
- Only a successful `worker_collect` copies bytes. Use caller-owned
  storage and discard it after the transfer. Callback buffers must never
  escape into an asynchronous transfer. The worker cannot erase copies
  on a caller's stack, inside the crypto library or in a transport.

## Memory gates

`worker_budget` returns the last observed stack and internal 8-bit heap
minima in bytes. Wait for the worker's first sample before recording a
baseline. Samples run at task entry and before and after each job. The
ESP-IDF heap low-water reading includes earlier allocations on the
system. A stack margin below 4,096 bytes or heap margin below 32,768
bytes blocks further admission and suppresses the current response.
Creation failure also requires a fresh boot. These are lab stop limits,
not evidence of safe worst-case usage. A watermark cannot prevent an
overflow or guarantee a contiguous allocation.

For #60–#62 record the minima at startup and after each workload, abort
and restart, including P-256 9C signing and competing transports.
Stop on missing readings, rejected budgets, missed deadlines or
unexpected ownership. USB task measurements, physical cancellation
and actual host transfers require the later hardware binding.
No physical watermark has been measured here.

## Linux checks

Run from the repository root with a C11 compiler, POSIX threads, GNU
timeout and optionally Clang with AddressSanitizer and UBSan.

```bash
bash firmware/integration/worker/run.sh
CC=clang bash firmware/integration/worker/run.sh --sanitize
```

Expect successes at 100 and 1,000 Hz. The fixture runs the worker loop
on a separate thread, gates each wake with barriers and races two
submitters. It simulates the clock, scheduler and memory readings.
It tests saturation, stale tokens, queued and running aborts, late
completion, wrap, abandoned replies, invalid lengths, buffer clearing,
token exhaustion and sticky budget faults. No USB device is opened.
