# SPDX-License-Identifier: GPL-3.0-only
import unittest

from .margins import Margins


def line(worker=16384, heap=65536, main=24576):
    return f"HK4 min {worker:08x} {heap:08x} {main:08x}\r\n".encode("ascii")


class MarginTest(unittest.TestCase):
    def test_multiple_boots_and_boundaries(self):
        m = Margins()
        m.sample(line())
        m.job(0.25)
        m.busy(0.005)
        m.sample(line(4096, 48000, 11000))
        m.sample(line(), new_boot=True)
        m.busy(0.012)
        m.job(30.125)
        m.sample(line(13000, 32768, 4096))
        self.assertEqual(m.report(), dict(
            boots=2, samples=4, worker_stack_min_bytes=4096,
            internal_heap_min_bytes=32768, main_stack_min_bytes=4096,
            jobs=2, busy_responses=2, job_max_ms=30125, busy_max_ms=12))

    def test_raw_lines_and_latched_failure(self):
        valid = line()
        for bad in (b"", None, valid.decode(), bytearray(valid), valid[:-2], valid[:-1],
                    valid.replace(b"\r", b""), valid + b"\0", valid * 2,
                    valid.replace(b"0000", b"000"), line(12345).upper(),
                    b"HK4 start\r\n", b"HK4 ready\r\n", b"HK4 store stop\r\n",
                    b"sensitive text\n" + valid):
            m = Margins()
            with self.assertRaisesRegex(ValueError, "^invalid-uart-sample$"):
                m.sample(bad)
            with self.assertRaisesRegex(ValueError, "^measurement-run-stopped$"):
                m.sample(valid, new_boot=True)

    def test_memory_limits_and_unexpected_restarts(self):
        for bad in (line(4095), line(heap=32767), line(main=4095),
                    line(32769), line(heap=0xffffffff), line(main=32769)):
            with self.assertRaisesRegex(ValueError, "memory-budget"):
                Margins().sample(bad)
        for increased in (line(16385), line(heap=65537), line(main=24577)):
            m = Margins()
            m.sample(line())
            with self.assertRaisesRegex(ValueError, "increased-watermark"):
                m.sample(increased)

    def test_deadlines_and_invalid_durations(self):
        for record, limit in ((Margins.job, 45), (Margins.busy, 1)):
            for bad in (True, None, "1", 0, -1, float("nan"), float("inf"), limit, limit + 1):
                m = Margins()
                m.sample(line())
                with self.assertRaises(ValueError):
                    record(m, bad)
                with self.assertRaisesRegex(ValueError, "measurement-run-stopped"):
                    m.report()

    def test_require_complete_evidence(self):
        for record in (Margins.job, Margins.busy):
            with self.assertRaisesRegex(ValueError, "missing-baseline"):
                record(Margins(), 0.1)
            m = Margins()
            m.sample(line())
            record(m, 0.1)
            m.sample(line())
            with self.assertRaisesRegex(ValueError, "incomplete-measurements"):
                m.report()
        for end in (lambda m: m.report(), lambda m: m.sample(line(), new_boot=True)):
            m = Margins()
            m.sample(line())
            m.job(0.1)
            m.busy(0.1)
            with self.assertRaises(ValueError):
                end(m)
