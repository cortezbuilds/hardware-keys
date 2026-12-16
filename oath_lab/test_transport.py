# SPDX-License-Identifier: GPL-3.0-only
"""No discovery, PC/SC, USB, shell or real credentials in these tests."""

from contextlib import contextmanager, redirect_stdout
import hashlib
import io
import os
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from oath_lab import __main__ as cli, flow, transport as t
from oath_lab.test_flow import FakeApplet


def pcsc():
    return Mock(SCARD_SCOPE_SYSTEM=2, SCARD_E_NO_READERS_AVAILABLE=42, SCARD_PROTOCOL_T1=2,
                SCardEstablishContext=Mock(return_value=(0, 7)),
                SCardListReaders=Mock(return_value=(0, ["Cortez Builds OATH Lab 00 00"])),
                SCardConnect=Mock(return_value=(0, 9, 2)),
                SCardStatus=Mock(return_value=(0, "Cortez Builds OATH Lab 00 00", 0, 2, t._ATR)),
                SCardTransmit=Mock(return_value=(0, [8, 0x90, 0])),
                SCardDisconnect=Mock(return_value=0), SCardReleaseContext=Mock(return_value=0))


class TransportTests(unittest.TestCase):
    def test_inherited_client_or_socket_stops_before_start(self):
        with patch.dict(os.environ, {t._SOCKET: "/other"}), self.assertRaises(t.TransportError), t.private_service():
            self.fail("unexpected inherited socket")
        with patch.dict(sys.modules, {"smartcard.scard": Mock()}), self.assertRaises(t.TransportError), t.private_service():
            self.fail("unexpected cached client")

    def test_failing_import_restores_environment(self):
        with patch.object(t, "_driver"), patch.object(t, "_host_is_idle", return_value=True), \
                patch.object(t.os, "geteuid", return_value=1000), patch.dict(os.environ, clear=True), \
                patch.object(Path, "read_bytes", return_value=b""), patch.dict(sys.modules, {"smartcard": None}):
            sys.modules.pop("smartcard.scard", None)
            with self.assertRaises(ImportError), t.private_service():
                self.fail("unexpected client")
            self.assertNotIn(t._SOCKET, os.environ)

    def test_exact_card(self):
        pc, binding = pcsc(), Mock()
        with t._card(pc, binding) as send:
            self.assertEqual(send(b"fixture"), (bytes([8]), 0x9000))
        pc.SCardConnect.assert_called_once_with(7, t._NAME + " 00 00", pc.SCARD_SHARE_EXCLUSIVE, 2)
        pc.SCardDisconnect.assert_called_once_with(9, pc.SCARD_UNPOWER_CARD)
        pc.SCardReleaseContext.assert_called_once_with(7)
        self.assertEqual(binding.check.call_count, 4)

    def test_wrong_context_reader_card_or_protocol(self):
        for operation, response in (
                ("SCardEstablishContext", (1, 0)), ("SCardListReaders", (0, ["other"])),
                ("SCardListReaders", (0, [t._NAME + " 00 00", "other"])),
                ("SCardConnect", (0, 9, 1)), ("SCardStatus", (0, "other", 0, 2, t._ATR)),
                ("SCardStatus", (0, t._NAME + " 00 00", 0, 2, b"wrong"))):
            with self.subTest(operation=operation):
                pc = pcsc()
                getattr(pc, operation).return_value = response
                with self.assertRaises(t.TransportError), t._card(pc, Mock()):
                    self.fail("unexpected connection")
                pc.SCardTransmit.assert_not_called()

    def test_no_replay_after_failure(self):
        for response in [(1, []), (0, [0]), (0, [0] * 259)]:
            pc = pcsc()
            pc.SCardTransmit.return_value = response
            with self.assertRaises(t.TransportError), t._card(pc, Mock()) as send:
                send(b"fixture")
            pc.SCardTransmit.assert_called_once()
            pc.SCardDisconnect.assert_called_once()
            pc.SCardReleaseContext.assert_called_once()

    def test_swap_before_or_during_command(self):
        for count in (0, 1):
            pc, binding = pcsc(), Mock()
            binding.check.side_effect = [None] * (2 + count) + [cli.TargetError()]
            with self.assertRaises(cli.TargetError), t._card(pc, binding) as send:
                send(b"fixture")
            self.assertEqual(pc.SCardTransmit.call_count, count)
            pc.SCardReleaseContext.assert_called_once()

    def test_only_one_device_and_private_socket(self):
        node = "/dev/bus/usb/006/042"
        args = t._command(Path("/private"), Path(node))
        self.assertEqual(args.count("--dev-bind"), 1)
        i = args.index("--dev-bind")
        self.assertEqual(args[i+1:i+3], [node, node])
        self.assertIn("--unshare-all", args)
        self.assertIn("--clearenv", args)
        self.assertNotIn("/dev/bus/usb", args)
        self.assertIn("/private/socket", args)
        self.assertNotIn("--apdu", args)

    def test_daemon_cleanup_after_startup_failure(self):
        binding = Mock(node=Path("/fixture"))
        with tempfile.TemporaryDirectory() as d, patch.object(t.subprocess, "Popen") as start:
            proc = start.return_value.__enter__.return_value
            proc.poll.return_value = 1
            with self.assertRaises(t.TransportError), t._daemon(Path(d), binding):
                self.fail("unexpected startup")
            proc.terminate.assert_called_once()
            self.assertFalse((Path(d) / "socket").exists())


class RunTests(unittest.TestCase):
    def setUp(self):
        self.initial = self.enterContext(patch.object(cli.Binding, "capture")).return_value
        self.initial.serial = '020000000042'
        self.digest = hashlib.sha256(self.initial.serial.encode()).hexdigest()
        self.second = self.initial.reconnect.return_value
        self.absent = self.enterContext(patch.object(cli, "absent", return_value=True))
        self.enterContext(patch.object(cli.time, "sleep"))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.store = FakeApplet()
        self.connections = []
        self.enterContext(patch.object(cli, "Applet", side_effect=lambda send: self.store))

        @contextmanager
        def connect(binding):
            self.connections.append(binding)
            yield None

        self.service = self.enterContext(patch.object(cli, "private_service"))
        self.service.return_value.__enter__.return_value = connect

    def test_same_profile_different_board_never_starts_reader(self):
        self.initial.serial = '020000000044'
        with self.assertRaises(cli.TargetError):
            cli.run("port", "uart", True, self.digest)
        self.service.assert_not_called()
        self.assertEqual(self.store.calls, [])

    def test_private_identity(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "expected"
            path.write_text(self.digest + "\n")
            path.chmod(0o600)
            self.assertEqual(cli.identity(path), self.digest)
            path.chmod(0o644)
            with self.assertRaises(cli.TargetError):
                cli.identity(path)
            path.chmod(0o600)
            path.write_text(self.digest + "\nextra")
            with self.assertRaises(cli.TargetError):
                cli.identity(path)

    def test_default_no_writes(self):
        cli.run("port", "uart", False, self.digest)
        self.assertEqual(self.store.calls, ["select", "inventory"])
        self.assertEqual(self.connections, [self.initial])

    def test_success_and_empty_reopen(self):
        cli.run("port", "uart", True, self.digest, Mock(side_effect=["OFF", "READY"]))
        self.assertEqual(self.absent.call_count, 21)
        self.assertEqual(self.connections, [self.initial] * 2 + [self.second] * 2)
        self.assertEqual(self.store.counter, 10)
        self.assertEqual(self.store.items, {})
        self.assertEqual(self.store.calls[-2:], ["select", "inventory"])
        self.assertNotIn("LAB-", self.output.getvalue())

    def test_wrong_store_before_start(self):
        with self.assertRaises(flow.FlowError):
            flow.start(self.store, expected_handle=b"DIFFERNT")
        self.assertEqual(self.store.calls, ["select"])

    def test_failure_during_power_loss(self):
        self.absent.side_effect = [True] * 20 + [False]
        with self.assertRaises(cli.TargetError):
            cli.run("port", "uart", True, self.digest, Mock(return_value="OFF"))
        self.assertEqual(self.store.counter, 5)
        self.assertEqual(self.store.deletions, [])
        self.initial.reconnect.assert_not_called()

    def test_reject_partial_confirmation(self):
        with self.assertRaises(cli.TargetError):
            cli.run("port", "uart", True, self.digest, Mock(side_effect=["OFF", "maybe"]))
        self.initial.reconnect.assert_not_called()
        self.assertEqual(self.store.counter, 5)

    def test_no_error_details_on_cli(self):
        with patch.object(cli, "identity", return_value=self.digest), \
                patch.object(cli, "run", side_effect=RuntimeError("private")), \
                patch("sys.argv", ["lab", "--port", "1-1", "--uart", "1-2", "--identity-file", "fixture"]), \
                patch("sys.stderr", new_callable=io.StringIO) as errors, self.assertRaises(SystemExit):
            cli.main()
        self.assertNotIn("private", errors.getvalue())
        self.assertIn("Do not retry", errors.getvalue())
