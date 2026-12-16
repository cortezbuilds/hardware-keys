# SPDX-License-Identifier: GPL-3.0-only
"""Scripted guarded connections only. No devices, signing agents or PIN prompts."""

from contextlib import contextmanager
from time import time
import unittest
from unittest.mock import Mock, patch

from acceptance.isolation import Stop
from . import repeat_cards as run
from .workflow import Peers


class Repeat(unittest.TestCase):
    def setUp(self):
        self.peers = Peers(Mock(timestamp=int(time())), bytes(range(8)))
        self.pin, self.admin = b"0" * 6, b"0" * 8
        self.otp = self.enterContext(patch.object(run.applet, "Applet")).return_value
        self.otp.handle = self.peers.handle
        self.otp.inventory.return_value = dict(run.applet.TYPES)
        self.piv = self.enterContext(patch.object(run.cards, "check_piv"))
        self.pgp = self.enterContext(patch.object(run.cards, "check_pgp"))
        self.module = self.enterContext(patch.object(run.cards, "pkcs11", return_value={}))
        self.in_card = False
        self.expected = 7
        self.send = Mock(side_effect=self.exchange)

    @contextmanager
    def connect(self, board):
        @contextmanager
        def raw():
            self.assertFalse(self.in_card)
            self.in_card = True
            try:
                yield self.send
            finally:
                self.in_card = False

        yield raw, Mock()

    def exchange(self, command):
        self.assertTrue(self.in_card)
        header = command[:4]
        if header == bytes.fromhex("00ca007a"):
            return b"\x7a\5\x93\3" + self.expected.to_bytes(3, "big"), run.cards.OK
        if header == bytes.fromhex("002a9e9a"):
            self.expected += 1
            return bytes(64), run.cards.OK
        if header == bytes.fromhex("002a8086"):
            self.assertEqual(command[5:12], bytes.fromhex("a6467f49438641"))
            return bytes(32), run.cards.OK
        if header == bytes.fromhex("00880000"):
            return bytes(64), run.cards.OK
        self.assertEqual(header[:3], b"\0\x20\0")
        self.assertIn(header[3], (0x81, 0x82))
        return b"", run.cards.OK

    def repeat(self, count):
        return run.repeat(self.connect, object(), self.peers, self.pin, "unused", count)

    def test_native_then_cold(self):
        def suite(points, timestamp, cert, sign, decrypt, authenticate):
            self.assertEqual(sign(bytes(32)), bytes(64))
            self.assertEqual(decrypt(bytes(65)), bytes(32))
            self.assertEqual(authenticate(bytes(32)), bytes(64))
            sign(bytes(32))
            sign(bytes(32))

        def pkcs11(guard, state, pin, module):
            self.assertFalse(self.in_card)
            self.assertIs(state, self.peers.cards)
            return {"pkcs11_signature_verified": True}

        self.module.side_effect = pkcs11
        with patch.object(run.packets, "check", side_effect=suite):
            self.assertEqual(self.repeat(7)["pgp_signatures"], 10)
            result = self.repeat(10)
        self.assertEqual(self.expected, 13)
        self.assertEqual(result["pgp_signatures"], 13)
        self.assertTrue(result["pkcs11_signature_verified"])
        self.assertEqual(self.module.call_count, 2)
        self.assertEqual([c.args[2] for c in self.pgp.call_args_list], [7, 10, 10, 10, 13, 13])
        self.assertEqual(self.otp.inventory.call_count, 6)
        self.otp.calculate.assert_not_called()
        self.otp.put.assert_not_called()
        self.otp.delete.assert_not_called()

    def test_observation_stops_before_pin_or_session(self):
        def blocked():
            with self.assertRaises(Stop):
                self.repeat(7)
            self.send.assert_not_called()
            self.module.assert_not_called()

        self.otp.handle = b"other"
        blocked()
        self.otp.handle = self.peers.handle
        self.otp.inventory.return_value = {}
        blocked()
        self.otp.inventory.return_value = dict(run.applet.TYPES)
        self.piv.side_effect = Stop("wrong-peer")
        blocked()
        self.piv.side_effect = None
        self.pgp.side_effect = Stop("wrong-counter")
        blocked()
        with self.assertRaises(Stop):
            self.repeat(0xFFFFFF - 2)

    def test_stale_certificate_stops_before_transmit(self):
        with patch.object(run, "time", return_value=self.peers.cards.timestamp + 86400):
            with self.assertRaises(Stop):
                self.repeat(7)
        self.otp.select.assert_not_called()

    def test_counter_drift_blocks_signature_and_piv(self):
        self.expected = 8
        with patch.object(run.packets, "check", side_effect=lambda *args: args[3](bytes(32))):
            with self.assertRaises(Stop):
                self.repeat(7)
        self.send.assert_called_once_with(bytes.fromhex("00ca007a00"))
        self.module.assert_not_called()

    def busy(self, *, probes=1, accepted=True, elapsed=30, reply=(b"", 0x6600)):
        self.otp.inventory.return_value = {}
        self.get_info = Mock(return_value=accepted)

        def transmit(command, *, on_extend=None):
            if on_extend is None:
                self.assertIn(command[1], (0x20, 0xda))
                return b"", run.cards.OK
            self.assertEqual(command[:5], bytes.fromhex("002a9e9a20"))
            self.assertEqual(len(command), 38)
            for _ in range(probes):
                self.assertIs(on_extend(), True)
            return reply

        self.send.side_effect = transmit
        samples = [0, .25, .26, elapsed] if probes else [0, elapsed]
        with patch.object(run, "monotonic", side_effect=samples):
            return run.busy(self.send, self.peers, self.pin, self.admin, 7, self.get_info)

    def test_single_probe_on_extension_and_restoration(self):
        result = self.busy()
        self.get_info.assert_called_once_with()
        self.assertTrue(result["channel_busy"])
        self.assertEqual(result["probe_and_quiet_seconds"], .01)
        self.assertEqual(result["pgp_signatures"], 7)
        self.assertEqual([c.args[3] for c in self.pgp.call_args_list], [False, True, True, False])
        self.assertEqual([c.args[0][5] for c in self.send.call_args_list if c.args[0][1] == 0xda], [1, 0])
        callback = next(c.kwargs["on_extend"] for c in self.send.call_args_list if c.kwargs)
        with self.assertRaises(Stop):
            callback()
        self.get_info.assert_called_once_with()

    def test_missing_busy_uncertain_reply_and_early_refusal_stop(self):
        for case in (dict(probes=0), dict(probes=2), dict(accepted=1), dict(elapsed=1),
                     dict(reply=(bytes(64), run.cards.OK)), dict(reply=(b"", 0x6982))):
            with self.subTest(case=case), self.assertRaises(Stop):
                self.send.reset_mock()
                self.busy(**case)
            self.assertLessEqual(self.get_info.call_count, 1)
            self.assertEqual([c.args[0][1] for c in self.send.call_args_list], [0x20, 0xda, 0x20, 0x2a])
