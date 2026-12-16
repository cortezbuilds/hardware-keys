# SPDX-License-Identifier: GPL-3.0-only
"""Exercise warm and cold phases against a synthetic in-memory applet only."""

import unittest
from unittest.mock import patch

from oath_lab import flow, vectors


EXPECTED = {b"LAB-HOTP": 0x11, b"LAB-TOTP-1": 0x21,
            b"LAB-TOTP-256": 0x22, b"LAB-TOTP-512": 0x23}


class FakeApplet:
    def __init__(self):
        self.handle = b"FAKE\x00\x80\xff\x0a"
        self.items = {}
        self.counter = None
        self.calls = []
        self.calculations = []
        self.deletions = []

    def select(self):
        self.calls.append("select")

    def inventory(self):
        self.calls.append("inventory")
        return self.items.copy()

    def put(self, name, algorithm, *, counter=None):
        self.calls.append("put")
        if name in self.items:
            raise ValueError("unexpected overwrite")
        if counter is not None:
            self.counter = counter
        kind = 0x10 if counter is not None else 0x20
        self.items[name] = kind | {"sha1": 1, "sha256": 2, "sha512": 3}[algorithm]

    def calculate(self, name, factor):
        self.calls.append("calculate")
        self.calculations.append((name, factor))
        if self.items[name] == 0x11:
            result = vectors.HOTP[self.counter]
            self.counter += 1
            return result
        algorithm = {0x21: "sha1", 0x22: "sha256", 0x23: "sha512"}[self.items[name]]
        return vectors.hotp(algorithm, factor, 8)

    def delete(self, name):
        self.calls.append("delete")
        self.deletions.append(name)
        del self.items[name]


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.first = FakeApplet()

    def reconnect(self):
        flow.start(self.first)
        second = FakeApplet()
        second.items = self.first.items.copy()
        second.counter = self.first.counter
        return second

    def test_times_and_counter_across_connections(self):
        second = self.reconnect()
        self.assertEqual(self.first.items, EXPECTED)
        self.assertEqual(second.counter, 5)
        self.assertEqual(self.first.calls.count("put"), 4)
        self.assertFalse(self.first.deletions)
        self.assertIsNone(flow.finish(second, self.first.handle))
        self.assertNotIn("put", second.calls)
        self.assertEqual(second.counter, 10)
        hotp = [(b"LAB-HOTP", None)] * 5
        self.assertEqual(self.first.calculations[-5:], hotp)
        self.assertEqual(second.calculations[:5], hotp)
        self.assertCountEqual(second.deletions, list(EXPECTED))
        self.assertFalse(second.items)
        self.assertEqual(second.calls[-1], "inventory")
        high = 1 << 32
        factors = [t // 30 for t, *_ in vectors.TOTP]
        factors += [0, 1, 1, 0, high - 1, high, high, high - 1]
        for applet in (self.first, second):
            self.assertEqual(applet.calls[:2], ["select", "inventory"])
            self.assertEqual(applet.calls.count("select"), 1)
            self.assertEqual(len(applet.calculations), 47)
            for name in tuple(EXPECTED)[1:]:
                self.assertEqual([f for key, f in applet.calculations if key == name], factors)

    def test_start_never_overwrites_or_resumes(self):
        for entries in ({b"foreign": 0x21}, EXPECTED):
            applet = FakeApplet()
            applet.items.update(entries)
            with self.assertRaises(flow.FlowError):
                flow.start(applet)
            self.assertEqual(applet.calls, ["select", "inventory"])

    def test_invalid_or_changed_inventory_stops_finish(self):
        for entries in ({}, {**EXPECTED, b"foreign": 0x21}, {**EXPECTED, b"LAB-HOTP": 0x21}):
            applet = FakeApplet()
            applet.items.update(entries)
            with self.assertRaises(flow.FlowError):
                flow.finish(applet, self.first.handle)
            self.assertEqual(applet.calls, ["select", "inventory"])

    def test_block_without_valid_handle_in_both_phases(self):
        for handle in (None, b"", b"short", bytes(9), "FAKE1234", bytearray(8), bytes(8), b"\xff" * 8):
            applet = FakeApplet()
            applet.handle = handle
            with self.assertRaises(flow.FlowError):
                flow.start(applet)
            self.assertEqual(applet.calls, ["select"])
            with self.assertRaises(flow.FlowError):
                flow.finish(self.first, handle)
            self.assertFalse(self.first.calls)
            with self.assertRaises(flow.FlowError):
                flow.finish(applet, self.first.handle)
            self.assertEqual(applet.calls, ["select", "select"])

    def test_changed_handle_stops_before_listing_or_advancing_counter(self):
        second = self.reconnect()
        second.handle = b"PRIVATE!"
        with self.assertRaises(flow.FlowError) as error:
            flow.finish(second, self.first.handle)
        self.assertNotIn("PRIVATE", str(error.exception))
        self.assertEqual(second.calls, ["select"])
        self.assertEqual(second.counter, 5)

    def test_stops_after_first_unconfirmed_hotp(self):
        second = self.reconnect()
        with patch.object(second, "calculate", side_effect=OSError("sensitive")) as calculate:
            with self.assertRaises(flow.FlowError) as error:
                flow.finish(second, self.first.handle)
        calculate.assert_called_once_with(b"LAB-HOTP", None)
        self.assertIsNone(error.exception.__context__)
        self.assertNotIn("sensitive", str(error.exception))
        self.assertFalse(second.deletions)

    def test_partial_provisioning_never_retries(self):
        with patch.object(self.first, "put", side_effect=[None, RuntimeError("sensitive")]) as put:
            with self.assertRaises(flow.FlowError) as err:
                flow.start(self.first)
        self.assertEqual(put.call_count, 2)
        self.assertNotIn("sensitive", str(err.exception))
        self.assertIsNone(err.exception.__context__)
        self.assertFalse(self.first.calculations)
        self.assertFalse(self.first.deletions)

    def test_silent_store_failure_detected_before_calculation(self):
        with patch.object(self.first, "put", return_value=None):
            with self.assertRaises(flow.FlowError):
                flow.start(self.first)
        self.assertFalse(self.first.calculations)
        self.assertFalse(self.first.deletions)

    def test_stops_on_first_wrong_totp(self):
        with patch.object(self.first, "calculate", return_value="invalid") as compute:
            with self.assertRaises(flow.FlowError):
                flow.start(self.first)
        self.assertEqual(compute.call_count, 1)
        self.assertEqual(self.first.counter, 0)
        self.assertFalse(self.first.deletions)

    def test_hotp_cannot_increment_before_hashing(self):
        calculate = self.first.calculate

        def preincrement(name, factor):
            if name == b"LAB-HOTP":
                self.first.counter += 1
            return calculate(name, factor)

        with patch.object(self.first, "calculate", side_effect=preincrement):
            with self.assertRaisesRegex(flow.FlowError, "HOTP mismatch"):
                flow.start(self.first)
        self.assertEqual(self.first.calculations.count((b"LAB-HOTP", None)), 1)
        self.assertFalse(self.first.deletions)

    def test_counter_reset_prevents_recovery_and_deletion(self):
        second = self.reconnect()
        second.counter = 0
        with self.assertRaises(flow.FlowError):
            flow.finish(second, self.first.handle)
        self.assertEqual(second.calculations, [(b"LAB-HOTP", None)])
        self.assertFalse(second.deletions)

    def test_wide_factor_cannot_be_truncated(self):
        second = self.reconnect()
        calculate = second.calculate

        def truncate(name, factor):
            return calculate(name, factor if factor is None else factor & 0xFFFFFFFF)

        with patch.object(second, "calculate", side_effect=truncate):
            with self.assertRaises(flow.FlowError):
                flow.finish(second, self.first.handle)
        self.assertFalse(second.deletions)

    def test_no_deletion_after_unexpected_addition(self):
        second = self.reconnect()
        with patch.object(second, "inventory", side_effect=[EXPECTED, {**EXPECTED, b"other": 1}]):
            with self.assertRaises(flow.FlowError):
                flow.finish(second, self.first.handle)
        self.assertFalse(second.deletions)

    def test_unconfirmed_deletion_stops_before_next(self):
        second = self.reconnect()
        with patch.object(second, "delete", return_value=None) as delete:
            with self.assertRaises(flow.FlowError):
                flow.finish(second, self.first.handle)
        self.assertEqual(delete.call_count, 1)

    def test_incomplete_host_fixtures_block_mutation(self):
        with patch.object(vectors, "HOTP", ()):
            with self.assertRaises(ValueError):
                flow.start(self.first)
        self.assertFalse(self.first.calls)
