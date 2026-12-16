# SPDX-License-Identifier: GPL-3.0-only
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from oath_lab.test_transport import pcsc
from . import service as s


class IsolationTest(unittest.TestCase):
    def setUp(self):
        self.card = pcsc()
        self.target = object.__new__(s.Binding)
        self.guard = self.enterContext(patch.object(s.Binding, "check"))
        self.idle = self.enterContext(patch.object(s.pc, "_host_is_idle", return_value=True))

    def test_only_combined_reader(self):
        with self.assertRaises(s.pc.TransportError):
            s._reader(self.card, self.target)
        name = s.NAME + " 00 00"
        self.card.SCardListReaders.return_value = (0, [name])
        self.assertEqual(s._reader(self.card, self.target), name)
        self.card.SCardListReaders.return_value = (0, [name, name])
        with self.assertRaises(s.pc.TransportError):
            s._reader(self.card, self.target)
        self.assertEqual(self.card.SCardReleaseContext.call_count, 3)

    def test_wrong_binding_or_system_socket(self):
        with self.assertRaises(s.pc.TransportError):
            s._reader(self.card, object())
        self.idle.return_value = False
        with self.assertRaises(s.pc.TransportError):
            s._reader(self.card, self.target)
        self.card.SCardEstablishContext.assert_not_called()

    def test_no_inherited_socket(self):
        with patch.dict(os.environ, {s.pc._SOCKET: "/other"}), self.assertRaises(s.pc.TransportError):
            with s.private_service():
                self.fail()

    def test_socket_or_listener_changed_between_transfers(self):
        for changed in ("socket", "listener"):
            self.idle.return_value = True
            exchange = Mock(return_value=(b"", 0x9000))
            with patch.dict(os.environ, {s.pc._SOCKET: "/private"}):
                send = s._guarded(self.target, "/private", exchange)
                self.assertEqual(send(b"a"), (b"", 0x9000))
                if changed == "socket":
                    os.environ[s.pc._SOCKET] = "/other"
                else:
                    self.idle.return_value = False
                with self.assertRaises(s.pc.TransportError):
                    send(b"b")
                exchange.assert_called_once_with(b"a")

    def test_driver_only_lists_composite(self):
        p = s.pc.plistlib
        with tempfile.TemporaryDirectory() as root:
            with patch.object(Path, "read_bytes", return_value=p.dumps({"CFBundleExecutable": "libccid.so"})):
                s.pc._driver(Path(root), s._SHARED, s.NAME)
            info = p.loads(next(Path(root).rglob("Info.plist")).read_bytes())
            self.assertEqual(info["ifdVendorID"], ["0x1209"])
            self.assertEqual(info["ifdProductID"], ["0x0001"])
            self.assertEqual(info["ifdFriendlyName"], [s.NAME])

class SocketTests(unittest.TestCase):
    def test_only_connected_stream_during_private_use(self):
        path = b" /run/pcscd/pcscd.comm\n"
        stream = b"0000: 00000003 00000000 00000000 0001 03 123" + path
        listener = b"0000: 00000002 00000000 00010000 0001 01 345" + path
        with patch.object(Path, "read_bytes", return_value=stream) as table:
            self.assertFalse(s.pc._host_is_idle())
            self.assertTrue(s.pc._host_is_idle(during_private_session=True))
            for table.return_value in (listener, stream + listener, path):
                self.assertFalse(s.pc._host_is_idle(during_private_session=True))
