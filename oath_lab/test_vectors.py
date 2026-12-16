# SPDX-License-Identifier: GPL-3.0-only
"""Known-answer and boundary checks without a device or system clock."""

import unittest
from unittest.mock import patch

from oath_lab import vectors


class VectorTests(unittest.TestCase):
    def test_published_answers(self):
        self.assertEqual(len(vectors.HOTP), 10)
        self.assertEqual(len(vectors.TOTP), 6)
        self.assertIsNone(vectors.validate())
        self.assertEqual(vectors.hotp("sha1", 0, 6), "755224")
        self.assertEqual(vectors.hotp("sha1", 0x023523EC, 8), "07081804")
        self.assertEqual(vectors.hotp("sha512", 0x27BC86AA, 8), "47863826")

    def test_rfc_6238_seed_lengths(self):
        for algorithm, length in (("sha1", 20), ("sha256", 32), ("sha512", 64)):
            key = vectors.seed(algorithm)
            self.assertIs(type(key), bytes)
            self.assertEqual(len(key), length)
            self.assertEqual(key, bytes(48 + i % 10 for i in range(1, length + 1)))

    def test_unix_step_edges_and_clock_rollback(self):
        self.assertEqual(vectors.moving_factor(0), 0)
        for step in (1, 2, 0x023523ED, 1 << 32, 1 << 53, (1 << 64) - 1):
            boundary = 30 * step
            for delta in (-1, 0, 1, -1):
                expected = step - 1 if delta < 0 else step
                self.assertEqual(vectors.moving_factor(boundary + delta), expected)

    def test_only_rfc_and_boundary_time_steps_are_enabled(self):
        self.assertEqual(vectors.FACTORS, {
            0, 1, 37_037_036, 37_037_037, 41_152_263, 66_666_666, 666_666_666,
            (1 << 32) - 1, 1 << 32,
        })

    def test_2038_and_later(self):
        for seconds, expected in ((2_147_483_647, 71_582_788), (2_147_483_648, 71_582_788),
                                  (20_000_000_000, 0x27BC86AA)):
            self.assertEqual(vectors.moving_factor(seconds), expected)

    def test_dynamic_truncation_and_zero_padding(self):
        # The low nibble selects offset 15. Mask the sign bit before truncating.
        digest = bytes(15) + bytes.fromhex("80000007af")
        with patch.object(vectors.hmac, "digest", return_value=digest) as fake:
            self.assertEqual(vectors.hotp("sha1", (1 << 64) - 1, 6), "000007")
            self.assertEqual(fake.call_args.args[1], b"\xff" * 8)
            self.assertEqual(vectors.hotp("sha1", 1, 8), "00000007")
            self.assertEqual(fake.call_args.args[1], bytes(7) + b"\x01")

    def test_reject_unsuitable_time_and_counter(self):
        for value in (True, False, None, -1, 1.0, 59.9, float("inf"), float("nan"),
                      "59", b"59", 30 << 64):
            with self.assertRaises(ValueError):
                vectors.moving_factor(value)
            with self.assertRaises(ValueError):
                vectors.hotp("sha1", value, 6)
        with self.assertRaises(ValueError):
            vectors.hotp("sha1", 1 << 64, 6)

    def test_only_named_fixtures_and_widths(self):
        for algorithm in ("md5", "SHA1", "sha1 ", b"sha256", None, []):
            with self.assertRaises(ValueError):
                vectors.seed(algorithm)
            with self.assertRaises(ValueError):
                vectors.hotp(algorithm, 0, 6)
        for width in (True, "6", 6.0, 7, 9):
            with self.assertRaises(ValueError):
                vectors.hotp("sha1", 0, width)

    def test_validation_detects_corruption_or_missing_vectors(self):
        with patch.object(vectors, "HOTP", ("000000",) + vectors.HOTP[1:]):
            with self.assertRaises(ValueError):
                vectors.validate()
        with patch.object(vectors, "TOTP", vectors.TOTP[:-1]):
            with self.assertRaises(ValueError):
                vectors.validate()
        row = vectors.TOTP[-1][:-1] + ("00000000",)
        with patch.object(vectors, "TOTP", vectors.TOTP[:-1] + (row,)):
            with self.assertRaises(ValueError):
                vectors.validate()
