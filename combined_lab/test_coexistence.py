# SPDX-License-Identifier: GPL-3.0-only
from contextlib import contextmanager, nullcontext
import select
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from acceptance.isolation import Stop
from . import coexistence as run
from .target import Binding, _Node


def board(a, b, c):
    def node(n):
        return _Node(str(n), 1, n, 2)
    return Binding("1-2", "1-3", node(a), node(b), node(c))


class Recovery(unittest.TestCase):
    def setUp(self):
        self.first = board(1, 2, 3)
        self.warm = board(4, 2, 5)
        self.cold = board(6, 7, 8)
        self.enterContext(patch.object(Binding, "check"))

    def test_native_selection_must_be_waiting_at_disconnect(self):
        from . import fido, concurrent_fido
        from fido2.hid import CTAPHID
        from fido2.ctap import STATUS

        channel = Mock()
        channel.link.handle = 9
        channel.send.return_value = 0
        channel.frame.side_effect = lambda cmd, data: data
        self.enterContext(patch.object(fido, "_binding"))
        self.enterContext(patch.object(fido, "_open", return_value=nullcontext(Mock())))
        self.enterContext(patch.object(concurrent_fido, "_Channel", return_value=channel))
        self.enterContext(patch.object(run, "sleep"))
        self.enterContext(patch.object(run, "monotonic", return_value=1))
        poll = self.enterContext(patch.object(run.select, "poll")).return_value.poll
        read = self.enterContext(patch.object(run.os, "read"))
        event = [(9, select.POLLIN)]
        gone = [(9, select.POLLHUP | select.POLLERR)]
        cue = Mock()
        poll.side_effect = [event, event, event, gone]
        read.side_effect = [bytes([s]) for s in (STATUS.PROCESSING, STATUS.UPNEEDED, STATUS.UPNEEDED)]
        self.assertTrue(run._interrupt(self.first, cue))
        cue.assert_called_once_with()
        channel.send.assert_called_once_with(CTAPHID.CBOR, b"\x0b")
        for events in ([gone], [[]], [event, gone]):
            cue.reset_mock()
            poll.side_effect = events
            read.side_effect = [b"\x00"]
            with self.assertRaises(Stop):
                run._interrupt(self.first, cue)
            cue.assert_not_called()

    def test_connections(self):
        run._new(self.first, self.warm, False)
        run._new(self.warm, self.cold, True)
        for candidate, cold in [(self.first, False), (self.warm, True), (self.cold, False),
                                (board(1, 2, 5), False), (board(4, 2, 3), False)]:
            with self.assertRaises(Stop):
                run._new(self.first, candidate, cold)

    def test_both_handles_must_retire_and_stay_retired(self):
        poller = self.enterContext(patch.object(run.select, "poll")).return_value
        self.enterContext(patch.object(run.os, "open", side_effect=lambda path, _: int(path)))
        self.enterContext(patch.object(run.os, "fstat", side_effect=lambda fd: SimpleNamespace(
            st_mode=stat.S_IFCHR, st_dev=1, st_ino=fd, st_rdev=2)))
        close = self.enterContext(patch.object(run.os, "close"))
        gone = self.enterContext(patch.object(run, "_gone"))
        self.enterContext(patch.object(run, "sleep"))
        clock = self.enterContext(patch.object(run, "monotonic"))
        expected = [(1, select.POLLERR | select.POLLHUP), (3, select.POLLHUP)]
        for bad in ([], expected[:1], [(1, select.POLLIN | select.POLLHUP), expected[1]]):
            clock.side_effect = [0, 1, 6]
            poller.poll.side_effect = [[], expected, bad]
            with self.assertRaises(Stop):
                run.loss(self.first, True, lambda _: True)
        clock.side_effect = [0, 1, 6]
        poller.poll.side_effect = [[], expected, expected]
        run.loss(self.first, True, lambda _: True)
        self.assertEqual(close.call_count, 8)
        self.assertEqual(gone.call_count, 8)

    def test_removal_requires_positive_evidence(self):
        with patch.object(run, "_missing", return_value=False), self.assertRaises(Stop):
            run._gone(self.first, True)
        with patch.object(run, "_missing", return_value=True), \
                patch.object(run.target, "_usb_node", return_value=self.cold._bridge), \
                patch.object(run.target, "BUS"), self.assertRaises(Stop):
            run._gone(self.first, False)

    def test_two_cuts_one_rp_and_guarded_cleanup(self):
        for stop in ("first", "warm", "peer", "cold", "login", "cleanup", None):
            audit = []

            @contextmanager
            def connect(current):
                yield lambda: nullcontext(Mock()), Mock()

            client = Mock(logins=0, registered=False)
            client.browser.return_value = nullcontext("origin")

            def browser(url, action, current):
                self.assertEqual(url, "origin")
                if action == "register":
                    client.registered = True
                elif stop != "login" or client.logins < 2:
                    client.logins += 1
                audit.append(action)

            def rebind(cold):
                if cold:
                    return self.warm if stop == "cold" else self.cold
                return self.cold if stop == "warm" else self.warm

            peers = Mock(handle=bytes(range(8)))
            with patch.object(run, "loss"), patch.object(run.repeat_cards, "observe"), \
                    patch.object(run.applet, "Applet") as build, patch.object(run.flow, "start"), \
                    patch.object(run.flow, "_time_checks") as time_checks, \
                    patch.object(run.flow, "finish") as finish, \
                    patch.object(run.repeat_cards, "repeat", side_effect=lambda *a: a[-1]):
                otp = build.return_value
                otp.handle = None if stop == "peer" else peers.handle
                otp.inventory.return_value = run.flow.TYPES
                if stop == "first":
                    client.logins = 1
                args = (connect, self.first, peers, b"", None, client, browser, Mock(),
                        rebind, lambda: stop != "cleanup")
                if stop:
                    with self.assertRaises(Stop):
                        run.recover(*args)
                    finish.assert_not_called()
                    client.delete.assert_not_called()
                    if stop in ("first", "warm", "peer"):
                        client.reconnect_native.assert_not_called()
                else:
                    self.assertEqual(run.recover(*args), (self.cold, [7, 10]))
                    self.assertEqual(audit, ["register", "login", "login", "login"])
                    self.assertEqual(time_checks.call_count, 2)
                    finish.assert_called_once_with(otp, peers.handle)
                    client.delete.assert_called_once()
