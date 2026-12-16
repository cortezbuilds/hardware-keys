# SPDX-License-Identifier: GPL-3.0-only
"""Aggregate private measurements from one supervised combined-board run.

The caller handles boot identity, startup markers, five-second sampling and
serial timeouts. Feed every complete measurement unchanged, including CRLF.
Use a fresh sample before work, after each workload or abort and before
moving to a new boot. Pass elapsed monotonic seconds per host exchange.
"""
import re


_LINE = re.compile(rb"HK4 min ([0-9a-f]{8}) ([0-9a-f]{8}) ([0-9a-f]{8})\r\n")
# Worker and main stacks are both 32 KiB. Bound heap by total S3 internal SRAM.
_STACK = 32 * 1024
_JOB = 45  # composite/mux.c is stricter than the worker's 60-second maximum.
_BUSY = 1  # Host lab timeout, independent of the worker deadline.


class Margins:
    """Single supervisor. Once a check fails, discard the run."""

    def __init__(self):
        self._failed = self._pending = False
        self._last = self._low = None
        self._boots = self._samples = self._jobs = self._busy = 0
        self._job_max = self._busy_max = 0

    def _require(self, ok, reason):
        if self._failed:
            raise ValueError("measurement-run-stopped")
        if not ok:
            self._failed = True
            raise ValueError(reason)

    def sample(self, line: bytes, *, new_boot: bool = False):
        """Set new_boot only after independent confirmation of a fresh boot."""
        self._require(type(new_boot) is bool and not (new_boot and self._pending),
                      "missing-final-sample")
        match = _LINE.fullmatch(line) if type(line) is bytes else None
        self._require(match is not None, "invalid-uart-sample")
        current = tuple(int(field, 16) for field in match.groups())
        worker, heap, main = current
        self._require(4096 <= worker <= _STACK and 4096 <= main <= _STACK
                      and 32768 <= heap <= 512 * 1024, "memory-budget")
        if self._last is None or new_boot:
            self._boots += 1
        else:
            self._require(all(a <= b for a, b in zip(current, self._last)),
                          "increased-watermark")
        self._low = current if self._low is None else tuple(map(min, self._low, current))
        self._last = current
        self._samples += 1
        self._pending = False

    def _elapsed(self, seconds, limit):
        self._require(self._samples, "missing-baseline")
        self._require(type(seconds) in (int, float) and 0 < seconds < limit,
                      "invalid-or-late-response")
        self._pending = True

    def job(self, seconds):
        self._elapsed(seconds, _JOB)
        self._jobs += 1
        self._job_max = max(self._job_max, seconds)

    def busy(self, seconds):
        self._elapsed(seconds, _BUSY)
        self._busy += 1
        self._busy_max = max(self._busy_max, seconds)

    def report(self):
        self._require(self._jobs and self._busy and not self._pending, "incomplete-measurements")
        worker, heap, main = self._low
        return dict(boots=self._boots, samples=self._samples,
                    worker_stack_min_bytes=worker, internal_heap_min_bytes=heap,
                    main_stack_min_bytes=main, jobs=self._jobs, busy_responses=self._busy,
                    job_max_ms=self._job_max * 1000, busy_max_ms=self._busy_max * 1000)
