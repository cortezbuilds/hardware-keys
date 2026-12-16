# SPDX-License-Identifier: GPL-3.0-only
"""Scripted HID reports and in-memory browser state. No USB or network."""

from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from combined_lab import concurrent_fido as concurrent, fido


CID = b"\x00\x00\x00\x03"


def frame(command, payload=b""):
    return (CID + bytes([command, 0, len(payload)]) + payload).ljust(64, b"\0")


BUSY = frame(0xbf, b"\x06")
WAIT = frame(0xbb, b"\x02")
CANCELLED = frame(0x90, b"\x2d")
TIMEOUT = frame(0x90, b"\x2f")
GET_INFO = frame(0x90, b"\x04")
SELECT = frame(0x90, b"\x0b")
CANCEL = frame(0x91)


class Reports:
    handle = 123

    def __init__(self):
        self.guard = Mock()
        self.now = 0.0
        self.sent = []
        self.pending = []
        self.replies = {}
        self.echo = True

    def write_packet(self, data):
        self.sent.append(data)
        if data[4] == 0x81:
            self.pending.append(data if self.echo else frame(0x81, bytes(32)))
        else:
            self.pending.extend(self.replies[data])

    def read_packet(self):
        item = self.pending.pop(0)
        if isinstance(item, tuple):
            delay, item = item
            self.now += delay
        self.now += 0.1
        return item

    def select(self, readers, writers, errors, timeout):
        self.now += timeout
        return (readers if self.pending else [], [], [])


class ConcurrentFido(unittest.TestCase):
    def setUp(self):
        self.link = Reports()
        dev = SimpleNamespace(_channel_id=3, _connection=self.link)
        self.ctap = SimpleNamespace(device=dev)
        self.guard, self.ask = Mock(), Mock()
        self.ceremony = concurrent.Ceremony(self.guard, self.ask)
        self.node = (Path("/dev/hidraw7"), 4, 5, 6, 7)
        self.bind = self.enterContext(patch.object(fido, "_binding", return_value=self.node))
        self.opener = self.enterContext(patch.object(fido, "_open", return_value=nullcontext(self.ctap)))
        self.info = self.enterContext(patch.object(fido, "_info"))
        self.make = self.enterContext(patch.object(fido, "_make", return_value=30))
        self.enterContext(patch.object(concurrent, "select", self.link.select))
        self.enterContext(patch.object(concurrent, "monotonic", lambda: self.link.now))

    def test_late_busy_stops_owner(self):
        self.link.replies[GET_INFO] = [(1.2, BUSY)]
        with self.assertRaises(fido.FidoError), concurrent.busy_probe(self.guard) as probe:
            probe()
        self.assertIsNone(probe.seconds)
        self.assertEqual(self.link.sent, [GET_INFO])

    def test_exact_busy_once_with_fresh_response(self):
        self.link.replies[GET_INFO] = [BUSY]
        with concurrent.busy_probe(self.guard) as probe:
            self.assertIs(probe(), True)
            self.assertAlmostEqual(probe.seconds, 0.1)
            with self.assertRaises(fido.FidoError):
                probe()
        self.assertEqual(self.opener.call_args.args[2:], (False, 1))
        self.assertEqual(self.link.sent[0], GET_INFO)
        self.assertEqual(self.link.sent[1][:7], CID + b"\x81\x00\x20")
        self.assertEqual(len(self.link.sent), 2)
        self.info.assert_called_once_with(self.ctap, False, 1)

    def test_busy_rejects_malformed_status_stale_and_extra_replies(self):
        for replies in ([], [BUSY, BUSY], [b"!" + BUSY[1:]], [frame(0x90, b"\x06")],
                        [frame(0xbf, b"\x06\x00")], [BUSY[:-1] + b"!"], [frame(0xbf, b"\x0b")]):
            with self.subTest(replies=replies):
                self.link.pending.clear()
                self.link.sent.clear()
                self.link.replies[GET_INFO] = replies
                with self.assertRaises(fido.FidoError), concurrent.busy_probe(self.guard) as probe:
                    probe()
                self.assertEqual(self.link.sent, [GET_INFO])
        self.link.pending[:] = [BUSY]
        self.link.sent.clear()
        with self.assertRaises(fido.FidoError), concurrent.busy_probe(self.guard) as probe:
            probe()
        self.assertFalse(self.link.sent)
        self.info.assert_not_called()

    def test_expired_unused_callback(self):
        with self.assertRaises(fido.FidoError), concurrent.busy_probe(self.guard) as probe:
            pass
        with self.assertRaises(fido.FidoError):
            probe()
        self.assertFalse(self.link.sent)

    def test_cancel_after_competitor_and_new_press_required(self):
        self.link.replies[SELECT] = [frame(0xbb, b"\x01"), WAIT, WAIT]
        self.link.replies[CANCEL] = [WAIT, CANCELLED]

        def competing():
            self.assertEqual(self.link.sent, [SELECT])
            self.assertEqual(self.link.pending, [WAIT])
            return True

        callback = Mock(side_effect=competing)
        self.assertEqual(self.ceremony.deny(callback), 30)
        callback.assert_called_once_with()
        self.assertGreater(self.ceremony.cancel_seconds, 0)
        self.assertEqual(self.link.sent[:2], [SELECT, CANCEL])
        self.assertEqual(self.link.sent.count(CANCEL), 1)
        self.make.assert_called_once_with(self.ctap, False)
        self.link.replies[SELECT] = [WAIT, (30, frame(0xbb, b"\x01")), TIMEOUT]
        cue = Mock()
        self.assertGreater(self.ceremony.attest(cue), 29)
        self.make.assert_called_with(self.ctap, True, cue)
        self.assertEqual(self.link.sent.count(SELECT), 2)
        self.assertEqual(self.ceremony.phase, "attested")
        self.ask.assert_not_called()

    def test_stale_ping_or_trailing_status_aborts_before_next_command(self):
        self.link.replies[SELECT] = [WAIT, WAIT]
        for extra in (True, False):
            with self.subTest(extra=extra):
                self.link.pending.clear()
                self.link.echo = extra
                self.link.replies[CANCEL] = [CANCELLED, TIMEOUT] if extra else [CANCELLED]
                stage = concurrent.Ceremony(self.guard, self.ask)
                with self.assertRaises(fido.FidoError):
                    stage.deny(lambda: True)
                self.assertEqual(stage.phase, "stopped")
        self.make.assert_not_called()
        self.info.assert_not_called()

    def test_wrong_owner_callback_or_cancel_status_latches_failure(self):
        for frames, code, accepted in (
            ([CANCELLED], CANCELLED, True), ([WAIT, CANCELLED], CANCELLED, True),
            ([WAIT, WAIT], TIMEOUT, True), ([WAIT, WAIT], frame(0xbf, b"\x2d"), True),
            ([WAIT, WAIT], (4, CANCELLED), True), ([WAIT, WAIT], CANCELLED, 1),
        ):
            with self.subTest(code=code, accepted=accepted):
                self.link.pending.clear()
                self.link.replies = {SELECT: frames, CANCEL: [code]}
                stage = concurrent.Ceremony(self.guard, self.ask)
                with self.assertRaisesRegex(fido.FidoError, "^deny$") as caught:
                    stage.deny(lambda: accepted)
                self.assertIsNone(caught.exception.__context__)
                with self.assertRaises(fido.FidoError):
                    stage.deny(lambda: True)
        self.make.assert_not_called()

    def test_prior_presence_cannot_satisfy_selection(self):
        for response in ([WAIT, frame(0x90, b"\0")], [WAIT, TIMEOUT],
                         [(30, TIMEOUT)], [WAIT, (30, CANCELLED)]):
            with self.subTest(response=response):
                self.link.replies[SELECT] = response
                stage = concurrent.Ceremony(self.guard, self.ask)
                stage.phase = "denied"
                with self.assertRaises(fido.FidoError):
                    stage.attest(Mock())
                self.assertEqual(stage.phase, "stopped")

    def _logged_in(self):
        stage = self.ceremony
        lab = stage._lab = fido._BrowserLab("http://localhost:9000", self.guard)
        stage.phase = "browser"
        stage._node, stage._retired = self.node, set()
        self._advance(1)
        return lab

    def _advance(self, count):
        lab = self.ceremony._lab
        lab.allowed = "pause"
        lab.logins = count
        lab.verified_count = count + 1
        lab.counter = count + 2

    def test_scoped_cleanup_only_after_both_recoveries(self):
        lab = self._logged_in()
        stage = self.ceremony
        with patch.object(fido, "_store") as store, patch.object(fido, "_absent") as absent:
            stage.before_native_loss()
            self.bind.return_value = (self.node[0], 4, 8, 6, 9)
            stage.reconnect_native(self.guard)
            self.assertEqual(lab.allowed, "login")
            self._advance(2)
            with self.assertRaisesRegex(fido.FidoError, "out-of-sequence"):
                stage.delete()
            stage.before_power_loss()
            self.bind.return_value = (self.node[0], 4, 10, 6, 11)
            stage.reconnect(self.guard)
            self.assertEqual(lab.allowed, "login")
            self._advance(3)
            stage.delete()
            self.assertEqual(stage.phase, "deleted")
            self.assertIsNone(lab.allowed)
            self.assertEqual([x.kwargs["delete"] for x in store.call_args_list], [False] * 4 + [True])
            self.assertTrue(all(x.args[-1] is lab for x in store.call_args_list))
            absent.assert_called_once_with(self.ctap, self.ask, lab)
            with self.assertRaises(fido.FidoError):
                stage.delete()

    def test_previously_retired_inode_cannot_confirm_cold_recovery(self):
        self._logged_in()
        stage = self.ceremony
        with patch.object(fido, "_store") as store:
            stage.before_native_loss()
            self.bind.return_value = (self.node[0], 4, 8, 6, 9)
            stage.reconnect_native(self.guard)
            self._advance(2)
            stage.before_power_loss()
            self.bind.return_value = self.node
            with self.assertRaises(fido.FidoError):
                stage.reconnect(self.guard)
            self.assertEqual(store.call_count, 3)
            self.assertEqual(stage.phase, "stopped")

    def test_wrong_credential_on_new_inode_aborts_before_unlocking_login(self):
        lab = self._logged_in()
        stage = self.ceremony
        with patch.object(fido, "_store", side_effect=[None, ValueError("private")]):
            stage.before_native_loss()
            self.bind.return_value = (self.node[0], 4, 8, 6, 9)
            with self.assertRaisesRegex(fido.FidoError, "^reconnect_native$") as caught:
                stage.reconnect_native(self.guard)
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(lab.allowed, "pause")
            self.assertEqual(stage.phase, "stopped")
            with self.assertRaises(fido.FidoError):
                stage.delete()

    def test_wrong_counter_blocks_even_a_third_login(self):
        self._logged_in()
        stage = self.ceremony
        self._advance(3)
        stage.phase = "cold-returned"
        stage._lab.counter = 4
        with self.assertRaises(fido.FidoError):
            stage.delete()
        self.opener.assert_not_called()
        self.ask.assert_not_called()
