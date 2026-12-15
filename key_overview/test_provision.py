"""Synthetic USB, card and native prompt only. No host services or credentials."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from key_overview import provision as p
from usb_checks.test_usb import AID, READER, SERIAL


PORT, DEVNUM = "1-2.3", "7"
DUMMY = b"9" * 10
GREETING = b"OK Pleased to meet you\nOK\nOK\nOK\n"
ANSWER = GREETING + b"D " + DUMMY + b"\nOK\nOK closing connection\n"


class Reader:
    """Accept only the expected commands, with a new connection per session."""

    def __init__(self):
        self.data = {0x4F: bytes.fromhex(AID.decode()), 0xC5: bytes(range(60)),
                     0xC4: bytes((1, 127, 127, 127, 3, 0, 3)), 0xF9: b"\x81\x01\x00",
                     0xD6: b"\0 ", 0xD7: b"\0 ", 0xD8: b"\0 "}
        self.atr = p.ATR
        self.open = self.closed = self.logouts = self.attempts = 0
        self.writes = []
        self.after_verify = lambda: ([], 0x90, 0)
        self.after_put = lambda: ([], 0x90, 0)

    def __str__(self):
        return READER

    def createConnection(self):
        self.open += 1
        verified = False

        def transmit(cmd):
            nonlocal verified
            if cmd == list(p.SELECT):
                return [], 0x90, 0
            if cmd[:3] == [0, 0xCA, 0]:
                return list(self.data[cmd[3]]), 0x90, 0
            if cmd == [0, 0x20, 0, 0x83, len(DUMMY), *DUMMY]:
                self.attempts += 1
                verified = True
                return self.after_verify()
            if verified and cmd[:3] == [0, 0xDA, 0] and cmd[4] == 2:
                self.writes.append(cmd)
                self.data[cmd[3]] = bytes(cmd[5:])
                return self.after_put()
            if cmd == [0, 0x20, 0xFF, 0x83, 0]:
                self.logouts += 1
                verified = False
                return [], 0x90, 0
            raise AssertionError("Unexpected card command")

        def release():
            self.closed += 1

        return SimpleNamespace(transmit=transmit, getATR=lambda: self.atr, release=release)


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.reader = Reader()
        self.device = SimpleNamespace(address=int(DEVNUM), serial_number=SERIAL)
        self.enterContext(patch.object(p, "usb_target")).return_value.__enter__.return_value = self.device
        self.enterContext(patch.object(p, "_connect"))
        self.readers = self.enterContext(patch.object(p.middleware, "readers", return_value=[self.reader]))
        self.enterContext(patch.dict(os.environ, {"DISPLAY": ":99", "PINENTRY_USER_DATA": "forbidden"}))
        self.prompt = self.enterContext(patch.object(p.subprocess, "run"))
        self.prompt.return_value = SimpleNamespace(returncode=0, stdout=ANSWER)
        self.target = p.inspect_target(PORT, DEVNUM)

    def tearDown(self):
        self.assertEqual(self.reader.open, self.reader.closed)

    def reject(self, code, role=0, enabled=True):
        with self.assertRaises(p.ProvisionError) as err:
            p.apply(self.target, role, enabled)
        self.assertEqual(err.exception.code, code)
        self.assertEqual(str(err.exception), code)

    def test_apply_and_restore_all_roles(self):
        for role in range(3):
            p.apply(self.target, role, True)
            updated = p.inspect_target(PORT, DEVNUM)
            self.assertEqual(updated.touch, tuple(i == role for i in range(3)))
            self.assertFalse(updated.same_card(self.target))
            p.apply(updated, role, False)
            p.recheck(self.target)
        self.assertEqual(self.reader.writes, [[0, 0xDA, 0, tag, 2, flag, 0x20]
                                               for tag in (0xD6, 0xD7, 0xD8) for flag in (1, 0)])
        self.assertEqual(self.reader.logouts, 6)
        self.assertEqual(self.reader.attempts, 6)
        self.assertEqual(self.prompt.call_count, 6)
        self.assertEqual(self.prompt.call_args.args, (["/usr/bin/pinentry-qt"],))
        self.assertNotIn("PINENTRY_USER_DATA", self.prompt.call_args.kwargs["env"])
        self.assertNotIn(DUMMY.decode(), str(self.prompt.call_args))

    def test_target_identity(self):
        self.assertEqual(self.target.chip, "ESP32-S3")
        for value in (SERIAL, READER, PORT, self.target._binding.hex()):
            self.assertNotIn(value, repr(self.target))
        self.device.address += 1
        reconnected = p.inspect_target(PORT, str(self.device.address))
        self.assertTrue(self.target.same_card(reconnected))
        self.assertFalse(self.target.same_card(replace(reconnected, port="2-1")))
        self.assertFalse(self.target.same_card(replace(reconnected, _binding=b"x")))
        self.reject("changed")
        self.prompt.assert_not_called()

    def test_cancel_or_unexpected_response_has_no_side_effects(self):
        for reply, code in ((GREETING + b"ERR 83886179 Operation cancelled\n", "cancelled"),
                            (GREETING + b"ERR 1\n", "pinentry"), (ANSWER * 2, "pinentry"),
                            (ANSWER.replace(DUMMY, b"1"), "pinentry"),
                            (ANSWER.replace(DUMMY, b"x" * 8), "pinentry")):
            self.prompt.return_value.stdout = reply
            self.reject(code)
        self.assertEqual(self.reader.attempts, 0)
        self.assertFalse(self.reader.writes)

    def test_launch_status_only(self):
        for status in (b"S PASSWORD_FROM_CACHE\n", b"S PINENTRY_LAUNCHED 23 qt5\n"):
            self.prompt.return_value.stdout = ANSWER.replace(GREETING, GREETING + status)
            if status.startswith(b"S PINENTRY_LAUNCHED "):
                p.apply(self.target, 0, True)
            else:
                self.reject("pinentry")
        self.assertEqual(self.reader.attempts, 1)

    def test_invalid_operation_never_prompts(self):
        for role, value in ((-1, True), (3, True), (False, True), (1, 2), (0, False)):
            self.reject("unsupported", role, value)
        self.prompt.assert_not_called()

    def test_unknown_or_shared_reader_wrong_card(self):
        for readers in ([], [self.reader, self.reader], ["Other reader"]):
            self.readers.return_value = readers
            self.reject("target")
        self.readers.return_value = [self.reader]
        self.reader.atr = b""
        self.reject("target")
        self.reader.atr = p.ATR
        self.reader.data[0x4F] = bytes(16)
        self.reject("target")
        self.prompt.assert_not_called()

    def test_invalid_state_stops_before_prompt(self):
        for tag, data in ((0xD7, b"\2 "), (0xD8, b"\1"), (0xD6, b"\0\0"),
                          (0xF9, b""), (0xC5, bytes(60)), (0xC5, b"x" * 60),
                          (0xC5, bytes(20) + bytes(range(40))), (0xC4, bytes(7))):
            with patch.dict(self.reader.data, {tag: data}):
                self.reject("retries" if tag == 0xC4 else "unsupported")
        self.prompt.assert_not_called()

    def test_state_change_while_prompt_open(self):
        def prompt(*args, **kwargs):
            self.assertEqual(self.reader.open, self.reader.closed)
            change()
            return self.prompt.return_value

        self.prompt.side_effect = prompt
        for change, code in (
                (lambda: self.reader.data.update({0xD6: b"\1 "}), "changed"),
                (lambda: self.reader.data.update({0xC5: bytes(range(1, 61))}), "changed"),
                (lambda: self.reader.data.update({0xC4: bytes(7)}), "retries"),
                (lambda: self.readers.return_value.append("other"), "target"),
                (lambda: setattr(self.device, "address", 12), "changed")):
            with patch.dict(self.reader.data):
                self.readers.return_value = [self.reader]
                self.reject(code)
        self.assertEqual(self.reader.attempts, 0)
        self.assertFalse(self.reader.writes)

    def test_admin_rejected_no_retry_no_write(self):
        self.reader.after_verify = lambda: ([], 0x63, 0xC2)
        self.reject("auth")
        self.assertEqual(self.reader.attempts, 1)
        self.assertEqual(self.reader.logouts, 1)
        self.assertFalse(self.reader.writes)

    def test_post_verify_change_no_write(self):
        def change():
            self.reader.data[0xD7] = b"\1 "
            return [], 0x90, 0
        self.reader.after_verify = change
        self.reject("changed")
        self.assertEqual(self.reader.logouts, 1)
        self.assertFalse(self.reader.writes)

    def test_uncertain_write_rechecks_without_retry(self):
        self.reader.after_put = lambda: ([], 0x6F, 0)
        self.reject("readback")
        self.assertEqual(self.reader.open, 4)
        self.assertEqual(self.reader.logouts, 1)
        self.assertEqual(len(self.reader.writes), 1)

    def test_readback_includes_other_roles_and_retries(self):
        for tag, data in ((0xD7, b"\1 "), (0xC4, bytes(7))):
            def change():
                self.reader.data[tag] = data
                return [], 0x90, 0
            self.reader.after_put = change
            with patch.dict(self.reader.data):
                self.reject("readback")

    def test_driver_error_redaction_and_wipe(self):
        def fail():
            raise RuntimeError(DUMMY.decode())
        self.reader.after_verify = fail
        pin = bytearray(DUMMY)
        output = StringIO()
        with patch.object(p, "_ask_pin", return_value=pin), redirect_stdout(output), redirect_stderr(output):
            with self.assertRaises(p.ProvisionError) as err:
                p.apply(self.target, 0, True)
        self.assertEqual(str(err.exception), "auth")
        self.assertIsNone(err.exception.__context__)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(pin, bytes(len(DUMMY)))
        self.assertFalse(self.reader.writes)
