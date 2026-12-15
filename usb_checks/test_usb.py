"""Synthetic I/O only. No device, service or GnuPG installation required."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import usb_checks as ccid
import usb_checks.__main__ as cli
from usb_checks import CheckFailed, middleware as mw


SERIAL = "0123456789ABCDEF"
READER = "Pol Henarejos Pico OpenPGP (Synthetic) 00 00"
AID = b"D276000124010304FFFE012345670000"
STATUS = b"Reader:" + READER.encode() + b":AID:" + AID + b":openpgp-card:\n"
SLOT = bytes.fromhex("81000000000001010000")


class Interface(list):
    bAlternateSetting = bInterfaceSubClass = bInterfaceProtocol = 0

    def __init__(self, number, kind, size, endpoints):
        super().__init__(SimpleNamespace(bEndpointAddress=address, bmAttributes=attr,
                                         wMaxPacketSize=64) for address, attr in endpoints)
        self.bInterfaceNumber = number
        self.bInterfaceClass = kind
        self.extra_descriptors = bytes([size, 33, 16, 1]) + bytes(size - 4)


def descriptors():
    return [Interface(0, 11, 54, [(1, 2), (129, 2), (130, 3)]),
            Interface(1, 255, 53, [(3, 2), (131, 2)])]


def device():
    dev = Mock(bus=1, port_numbers=(2, 3), serial_number=SERIAL, address=7,
               idVendor=0x2E8A, idProduct=0x10FF)
    dev.get_active_configuration.return_value = descriptors()
    dev.write.side_effect = lambda ep, data, timeout: len(data)
    dev.read.side_effect = [
        *(SLOT[:6] + bytes([i]) + SLOT[7:] for i in range(1, 12)),
        bytes.fromhex("8015000000000c0000003bda18ff81b1fe751f030031f573c001600090001c"),
        bytes.fromhex("8002000000000d0000009000"),
    ]
    return dev


class Protocol(unittest.TestCase):
    def test_reconnect_needs_removal_and_return(self):
        for initially_present in (True, False):
            with contextlib.redirect_stderr(io.StringIO()), patch.object(
                    cli, "devices", return_value=initially_present), patch.object(
                    cli.time, "monotonic", side_effect=[0, 0, 125]):
                with self.assertRaisesRegex(CheckFailed, "unplug_timeout" if initially_present
                                            else "reconnect_timeout"):
                    cli.reconnect()

    def test_bad_layout(self):
        for mutate in (lambda c: c.pop(), lambda c: c[0].pop(),
                       lambda c: setattr(c[0][1], "bmAttributes", 3),
                       lambda c: setattr(c[1], "extra_descriptors", b""),
                       lambda c: setattr(c[1], "bInterfaceClass", 11)):
            config = descriptors()
            mutate(config)
            with self.assertRaises(CheckFailed):
                ccid.check_descriptors(config)

    def test_frames(self):
        dev = device()
        result = ccid.slot_status(dev)
        self.assertEqual(len(result["standard_ms"]), 10)
        ccid.select_openpgp(dev)
        self.assertEqual([c.args[0] for c in dev.read.call_args_list], [129]*10 + [131, 129, 129])
        self.assertEqual([c.args[0] for c in dev.write.call_args_list], [1]*10 + [3, 1, 1])
        self.assertEqual(dev.write.call_args_list[0].args[1], bytes.fromhex("65000000000001000000"))
        self.assertEqual(dev.write.call_args_list[-1].args[1],
                         bytes.fromhex("6f0b000000000d00000000a4040006d27600012401"))

    def test_malformed_status_aborts(self):
        for offset, value in ((0, 128), (1, 1), (5, 1), (6, 2), (7, 2),
                              (7, 0x41), (7, 0x80), (8, 1), (9, 1)):
            dev = device()
            dev.read.side_effect = [SLOT[:offset] + bytes([value]) + SLOT[offset+1:]]
            with self.assertRaises(CheckFailed):
                ccid.slot_status(dev)
            dev.read.assert_called_once()

    def test_transfer_lengths(self):
        for reply in (SLOT[:-1], SLOT+b"X", SLOT[:1]+b"\1"+SLOT[2:]+b"X"):
            dev = device()
            dev.read.side_effect = [reply]
            with self.assertRaises(CheckFailed):
                ccid.slot_status(dev)
        dev = device()
        dev.write.side_effect = [9]
        with self.assertRaisesRegex(CheckFailed, "short_write"):
            ccid.slot_status(dev)
        dev.read.assert_not_called()

    def test_budget_includes_write(self):
        dev = device()
        with patch("usb_checks.time.monotonic", side_effect=[1.0, 2.0, 4.001]):
            with self.assertRaisesRegex(CheckFailed, "reply_timeout"):
                ccid.slot_status(dev)
        self.assertEqual(dev.read.call_args.kwargs["timeout"], 2000)

    def test_power_and_select(self):
        atr, selected = list(device().read.side_effect)[-2:]
        for frames, reason in (([atr[:-1]+b"X"], "unexpected_atr"),
                               ([atr, selected[:-2]+b"\x6a\x82"], "select_status")):
            dev = device()
            dev.read.side_effect = frames
            with self.assertRaisesRegex(CheckFailed, reason):
                ccid.select_openpgp(dev)


class Gates(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name) / "gnupg"
        self.dev = device()
        self.usb = Mock()
        self.usb.core.find.return_value = [self.dev]
        self.enterContext(patch.dict("sys.modules", {"usb": self.usb, "usb.core": self.usb.core,
                                                     "usb.util": self.usb.util}))
        self.enterContext(patch.object(cli, "reconnect"))
        self.output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def raw(self, success=False):
        self.assertEqual(cli.run("raw", "1-2.3", self.home), 0 if success else 1)
        return [json.loads(row) for row in self.output.getvalue().splitlines()]

    def test_full_path(self):
        self.raw(success=True)
        self.usb.util.claim_interface.assert_has_calls([call(self.dev, 0), call(self.dev, 1)])
        self.assertEqual(self.usb.util.dispose_resources.call_count, 2)
        reader = Mock()
        reader.__str__ = Mock(return_value=READER)
        card = reader.createConnection.return_value
        card.getATR.return_value = ccid.ATR
        with patch.object(mw, "readers", return_value=[reader]), patch.object(
                mw.subprocess, "run", return_value=Mock(stdout=STATUS)) as run:
            self.assertEqual(cli.run("middleware", "1-2.3", self.home), 0)
        self.assertEqual(card.release.call_count, 2)
        self.assertEqual(run.call_count, 3)
        for action in run.call_args_list:
            self.assertEqual(action.kwargs["env"]["GNUPGHOME"], str(self.home))
            self.assertNotIn("SSH_AUTH_SOCK", action.kwargs["env"])
            self.assertEqual(action.args[0][-1], "--card-status")
        self.assertEqual((self.home / "scdaemon.conf").read_text(),
                         f"disable-ccid\nreader-port {READER}\n")
        digest = self.home / "m09-card.sha256"
        self.assertEqual(digest.read_text().strip(), hashlib.sha256(AID).hexdigest())
        self.assertEqual(digest.stat().st_mode & 0o777, 0o600)
        lines = self.output.getvalue()
        for private in (READER, AID.decode(), SERIAL, str(self.home)):
            self.assertNotIn(private, lines)
        records = [json.loads(line) for line in lines.splitlines()]
        self.assertEqual([r["gate"] for r in records], ["M05", "M06", "M07", "M08", "M09"])
        self.assertTrue(all(r["status"] == "pass" for r in records))

    def test_timeout_on_standard_never_uses_web_as_fallback(self):
        self.dev.read.side_effect = [TimeoutError(SERIAL), SLOT]
        result = self.raw()
        self.assertEqual(result[-1]["gate"], "M06")
        self.assertNotIn(SERIAL, self.output.getvalue())
        self.dev.read.assert_called_once()
        self.assertEqual(self.usb.util.dispose_resources.call_count, 2)

    def test_usb_error_reported_separately_and_released(self):
        error = type("USBError", (OSError,), {"__module__": "usb.core"})
        self.usb.util.claim_interface.side_effect = [None, error(16, READER)]
        result = self.raw()
        self.assertEqual(result[-1]["evidence"], {"reason": "usb_transport", "libusb_errno": 16})
        self.assertNotIn(READER, self.output.getvalue())
        self.assertEqual(self.usb.util.dispose_resources.call_count, 2)
        self.dev.write.assert_not_called()

    def test_M08_rejects_mismatched_M07_before_opening_reader(self):
        self.raw(success=True)
        self.dev.serial_number = "9876543210ABCDEF"
        with patch.object(mw, "probe_card") as probe:
            self.assertEqual(cli.run("middleware", "1-2.3", self.home), 1)
        probe.assert_not_called()
        self.assertIn("raw_binding_mismatch", self.output.getvalue())

    def test_ambiguous_missing_swapped_or_wrong_port(self):
        for found in (([],), ([self.dev, self.dev],), ([self.dev], [Mock(bus=2)]),
                      ([self.dev], [device()])):
            if len(found) == 2:
                found[-1][0].serial_number = "9876543210ABCDEF"
            self.usb.core.find.side_effect = found
            self.assertEqual(self.raw()[-1]["gate"], "M05")
        self.dev.write.assert_not_called()

    def test_reject_unsafe_reader_and_wrong_atr(self):
        for found in ([], [READER]*2, ["other reader"], [READER + "\nlog-file bogus"]):
            with self.assertRaises(CheckFailed):
                mw.only_reader(found)
        reader = Mock()
        reader.__str__ = Mock(return_value=READER)
        reader.createConnection.return_value.getATR.return_value = b"bad"
        with patch.object(mw, "readers", return_value=[reader]), self.assertRaises(CheckFailed):
            mw.probe_card()
        reader.createConnection.return_value.release.assert_called_once()

    def test_bad_second_card_kills_only_private_agent(self):
        other = STATUS.replace(b"01234567", b"11234567")
        with patch.object(mw, "reader_name", return_value=READER), patch.object(
                mw.subprocess, "run", side_effect=[Mock(stdout=STATUS), Mock(stdout=other),
                                                  Mock(stdout=b"")]) as run:
            with self.assertRaisesRegex(CheckFailed, "gpg_card_mismatch"):
                mw.discover(self.home, READER, SERIAL)
        self.assertEqual(run.call_args.args[0], ["gpgconf", "--homedir", str(self.home),
                                                 "--kill", "all"])
        self.assertFalse((self.home / "m09-card.sha256").exists())

    def test_refuse_existing_and_linked_home(self):
        self.home.mkdir()
        link = self.home.parent / "link"
        link.symlink_to(self.home)
        for path in (self.home, link, link / "child"):
            with self.assertRaises(CheckFailed):
                mw.check_home(path)
