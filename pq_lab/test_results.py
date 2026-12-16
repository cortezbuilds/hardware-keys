# SPDX-License-Identifier: GPL-3.0-only
"""Pure fixtures. Never create an SSH key or open a device."""
import unittest
from unittest.mock import patch

from pq_lab import run, ssh_fixture


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.pq = {"samples": 31, "arena_refused": 1}
        for op in run.OPERATIONS:
            heap = None if op.startswith("evp_") else 2400 if op == "kem_decap_seed" else 40000
            self.pq[op] = dict(median_ns=10, p95_ns=20, wrapper_heap_bytes=heap)
        self.tls = dict(samples=31, mismatch_rejections=2,
                        X25519=dict(median_ns=4, client_bytes=300, server_bytes=500),
                        X25519MLKEM768=dict(median_ns=5, client_bytes=1484, server_bytes=1588))
        run.validate(self.pq, self.tls)

    def test_private_or_malformed_fields_rejected(self):
        for obj, bad in ((self.pq, {"extra": "private"}), (self.pq, {"samples": 0}),
                         (self.pq["kem_public"], {"p95_ns": 9}),
                         (self.pq["dsa_verify"], {"median_ns": True}),
                         (self.tls["X25519"], {"client_bytes": "300"})):
            with patch.dict(obj, bad), self.assertRaises(ValueError):
                run.validate(self.pq, self.tls)

    def test_budgets_and_controls(self):
        for key, value in (("kem_decap_seed", 0), ("dsa_stream", 32768),
                           ("dsa_mu", 1024), ("evp_p256", 0)):
            with patch.dict(self.pq[key], wrapper_heap_bytes=value), self.assertRaises(ValueError):
                run.validate(self.pq, self.tls)
        for value in (0, True):
            with self.assertRaises(ValueError):
                run.validate(self.pq | {"arena_refused": value}, self.tls)

    def test_negotiation_requires_both_rejections_and_exact_deltas(self):
        with self.assertRaises(ValueError):
            run.validate(self.pq, self.tls | {"mismatch_rejections": 1})
        for key in ("client_bytes", "server_bytes"):
            with patch.dict(self.tls["X25519MLKEM768"], {key: 1}), self.assertRaises(ValueError):
                run.validate(self.pq, self.tls)

    def test_ssh_length_delimited_fields(self):
        self.assertEqual(list(ssh_fixture.fields(b"\0\0\0\2ab\0\0\0\0")), [b"ab", b""])
        for bad in (b"\0", b"\0\0\0\2a", b"\0\0\0\0!"):
            with self.assertRaises(RuntimeError):
                list(ssh_fixture.fields(bad))
