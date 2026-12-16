# SPDX-License-Identifier: GPL-3.0-only
"""In-memory usbfs and CCID frames only. Never open a USB device."""

import ctypes as c
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from acceptance.isolation import Stop
from . import contention as cc
from .target import Binding, _Node


def frame(kind, seq, body=b"", status=bytes(3)):
    return bytes([kind]) + len(body).to_bytes(4, "little") + bytes([0, seq]) + status + body


ATR = bytes.fromhex("3b800181")
WAIT = bytes.fromhex("800100")
BUSY = bytes.fromhex("40e000")
SIGN = bytes.fromhex("002a9e9a20") + bytes(33)
READ = bytes.fromhex("00ca006e00")


class Contention(unittest.TestCase):
    def setUp(self):
        node = _Node(Path("/synthetic"), 11, 12, 13)
        self.board = Binding("1-1", "1-2", node, None, None)
        self.os = self.enterContext(patch.object(cc, "os"))
        self.os.O_RDWR, self.os.O_CLOEXEC, self.os.O_NOFOLLOW = 2, 4, 8
        self.os.uname.return_value = SimpleNamespace(sysname="Linux", machine="x86_64")
        self.os.geteuid.return_value = 1000
        self.os.open = Mock(return_value=7)
        self.os.close = Mock()
        self.st = SimpleNamespace(st_mode=stat.S_IFCHR, st_dev=11, st_ino=12, st_rdev=13)
        self.os.fstat = Mock(return_value=self.st)
        self.enterContext(patch.object(cc.resource, "getrlimit", return_value=(0, 0)))
        self.enterContext(patch.object(cc.service, "_check"))
        self.idle = self.enterContext(patch.object(cc.service.pc, "_host_is_idle", return_value=True))
        self.ioctl = self.enterContext(patch.object(cc, "_ioctl", side_effect=self.transfer))
        self.incoming = [frame(0x80, 0, ATR), frame(0x81, 1)]
        self.outgoing = []
        self.interfaces = []

    def transfer(self, fd, request, arg):
        self.assertEqual(fd, 7)
        if request in (cc._CLAIM, cc._RELEASE):
            self.interfaces.append((request, arg.value))
            return 0
        self.assertEqual(request, cc._BULK)
        self.assertTrue(0 < arg.timeout <= 3000)
        if arg.ep == 1:
            self.outgoing.append(c.string_at(arg.data, arg.length))
            return arg.length
        self.assertEqual(arg.ep, 0x81)
        self.assertEqual(arg.length, 320)
        data = self.incoming.pop(0)
        self.assertLessEqual(len(data), arg.length)
        c.memmove(arg.data, data, len(data))
        return len(data)

    def complete(self, seq):
        self.incoming += [frame(0x81, seq), frame(0x81, seq + 1, status=b"\1\0\0")]

    def test_owner_multiple_extensions_one_probe_and_terminating_zlp(self):
        probe = Mock(return_value=True)
        self.incoming += [frame(0x80, 2, status=WAIT)] * 3
        self.incoming += [frame(0x80, 2, b"\x66\0"), frame(0x80, 3, bytes(52) + b"\x90\0"),
                          frame(0x80, 4, bytes(256) + b"\x61\1")]
        self.complete(5)
        with cc.card(self.board) as raw:
            self.assertEqual(raw.send(SIGN, on_extend=probe), (b"", 0x6600))
            self.assertEqual(raw.send(READ), (bytes(52), 0x9000))
            self.assertEqual(raw.send(READ), (bytes(256), 0x6101))
        probe.assert_called_once_with()
        self.assertEqual(self.interfaces, [(cc._CLAIM, 0), (cc._RELEASE, 0)])
        self.assertEqual(self.outgoing, [
            frame(0x62, 0), frame(0x65, 1), frame(0x6f, 2, SIGN), frame(0x6f, 3, READ),
            frame(0x6f, 4, READ), frame(0x65, 5), frame(0x63, 6)])
        self.assertFalse(self.incoming)
        with self.assertRaises(Stop):
            raw.send(READ)
        self.os.open.assert_called_once_with(self.board.node, 14)
        self.os.close.assert_called_once_with(7)

    def test_slot_busy_and_fresh_reply_only(self):
        self.incoming.append(frame(0x81, 2, status=BUSY))
        self.complete(3)
        with cc.card(self.board) as raw:
            self.assertIs(raw.probe(), True)
            self.assertGreaterEqual(raw.seconds, 0)
            with self.assertRaises(Stop):
                raw.probe()
        self.assertEqual(self.outgoing[2:], [frame(0x65, 2), frame(0x65, 3), frame(0x63, 4)])

    def test_late_exact_busy_stops_without_another_command(self):
        self.incoming.append(frame(0x81, 2, status=BUSY))
        with self.assertRaises(Stop), cc.card(self.board) as raw:
            with patch.object(cc, "monotonic", side_effect=[0, 0, 0, 0.1, 0.2, 1.1]):
                raw.probe()
        self.assertEqual(self.outgoing[-1], frame(0x65, 2))
        self.assertIsNone(raw.seconds)

    def test_not_busy_or_late_reply(self):
        for result in (frame(0x81, 2), frame(0x81, 2, status=b"\x41\xe0\0"),
                       frame(0x81, 2, status=BUSY, body=b"x"), frame(0x81, 1, status=BUSY)):
            self.incoming = [frame(0x80, 0, ATR), frame(0x81, 1), result]
            with self.assertRaises(Stop), cc.card(self.board) as raw:
                raw.probe()
            self.assertEqual(self.outgoing[-1], frame(0x65, 2))
            self.assertIsNone(raw.seconds)

    def test_malformed_extension_does_not_dispatch(self):
        valid = frame(0x80, 2, status=WAIT)
        for data in (b"", valid[:9], valid + b"x", valid[:5] + b"\1" + valid[6:],
                     frame(0x80, 2, status=WAIT, body=b"x"), frame(0x80, 1, status=WAIT),
                     frame(0x81, 2, status=WAIT), frame(0x80, 2, status=b"\x80\2\0"),
                     frame(0x80, 2, status=b"\x80\1\1"), frame(0x80, 2, b"\x66\0")):
            probe = Mock(return_value=True)
            self.incoming = [frame(0x80, 0, ATR), frame(0x81, 1), data]
            with self.assertRaises(Stop), cc.card(self.board) as raw:
                raw.send(SIGN, on_extend=probe)
            probe.assert_not_called()
            self.assertEqual(self.outgoing[-1], frame(0x6f, 2, SIGN))

    def test_no_retry_after_failed_probe(self):
        self.incoming.append(frame(0x80, 2, status=WAIT))
        with self.assertRaises(Stop), cc.card(self.board) as raw:
            with self.assertRaises(Stop):
                raw.send(SIGN, on_extend=lambda: False)
            raw.send(READ)
        self.assertEqual(len(self.outgoing), 3)
        self.assertEqual(self.interfaces[-1], (cc._RELEASE, 0))

    def test_unknown_apdus_are_rejected(self):
        for cmd in (SIGN, bytes.fromhex("00da00d602022000"), bytes.fromhex("0047800002b60000"),
                    bytes.fromhex("00ca006e000000"), b""):
            self.assertFalse(cc._allowed(cmd, None))
        self.assertFalse(cc._allowed(READ, lambda: True))

    def test_host_or_node_change_blocks_claim(self):
        self.idle.return_value = False
        with self.assertRaises(Stop), cc.card(self.board):
            self.fail()
        self.os.open.assert_not_called()
        self.idle.return_value = True
        self.st.st_ino += 1
        with self.assertRaises(Stop), cc.card(self.board):
            self.fail()
        self.ioctl.assert_not_called()
        self.os.close.assert_called_once_with(7)

    def test_no_replay_after_uncertain_write(self):
        self.ioctl.side_effect = [0, -1, 0]
        with self.assertRaises(Stop), cc.card(self.board):
            self.fail()
        self.assertEqual([x.args[1] for x in self.ioctl.call_args_list], [cc._CLAIM, cc._BULK, cc._RELEASE])

    def test_drift_between_frames_stops_and_releases(self):
        with self.assertRaises(Stop), cc.card(self.board) as raw:
            self.st.st_rdev += 1
            raw.send(READ)
        self.assertEqual(self.outgoing, [frame(0x62, 0), frame(0x65, 1)])
        self.assertEqual(self.interfaces[-1], (cc._RELEASE, 0))

    def test_first_reply_must_be_expected_atr(self):
        self.incoming[0] = frame(0x80, 0, ATR + bytes(1))
        with self.assertRaises(Stop), cc.card(self.board):
            self.fail()
        self.assertEqual(self.outgoing, [frame(0x62, 0)])
        self.assertEqual(self.interfaces[-1], (cc._RELEASE, 0))

    def test_old_reply_fails_exit_before_power_command(self):
        self.incoming += [frame(0x81, 2, status=BUSY)] * 2
        with self.assertRaises(Stop), cc.card(self.board) as raw:
            raw.probe()
        self.assertEqual(self.outgoing[-1], frame(0x65, 3))

    def test_failed_claim_never_releases_another_client(self):
        self.ioctl.side_effect = [-1]
        with self.assertRaises(Stop), cc.card(self.board):
            self.fail()
        self.ioctl.assert_called_once()
        self.os.close.assert_called_once_with(7)
