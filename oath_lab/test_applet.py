# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic OATH lab responses only. No transport or hardware."""

import unittest
from unittest.mock import Mock, call

from oath_lab.applet import Applet, AppletError


SELECT = bytes.fromhex("00 a4 04 00 07 a0000005272101 00")
HANDLE = b"\x00\xff\x81\nFAKE"
VERSION = bytes.fromhex("79 03 000100 71 08") + HANDLE
LIST = bytes.fromhex("00 a1 00 00 00")
HOTP = b"\x72\x09\x11LAB-HOTP"
TOTP = b"\x72\x0b\x21LAB-TOTP-1"


def ok(data=b""):
    return data, 0x9000


class AppletTests(unittest.TestCase):
    def selected(self, *replies):
        self.exchange = Mock(side_effect=[ok(VERSION), *replies])
        app = Applet(self.exchange)
        app.select()
        self.assertEqual(app.handle, HANDLE)
        self.exchange.assert_called_once_with(SELECT)
        self.exchange.reset_mock()
        return app

    def test_select_rejects_access_code_wrong_version_and_bad_handle_lengths(self):
        for response in (
            VERSION + b"\x74\x08abcdefgh\x7b\x01\x01",
            VERSION + b"\x7b\x01\x01",
            VERSION.replace(b"\x00\x01\x00", b"\x00\x01\x01"),
            VERSION.replace(b"\x71\x08", b"\x71\x07"),
            VERSION[:-1], VERSION + b"Z", b"",
            VERSION[:-8] + bytes(8), VERSION[:-8] + b"\xff" * 8,
        ):
            with self.subTest():
                exchange = Mock(return_value=ok(response))
                app = Applet(exchange)
                with self.assertRaises(AppletError):
                    app.select()
                with self.assertRaises(AppletError):
                    _ = app.handle
                with self.assertRaises(AppletError):
                    app.inventory()
                exchange.assert_called_once_with(SELECT)

    def test_no_access_before_selection_or_reselection(self):
        exchange = Mock()
        app = Applet(exchange)
        with self.assertRaises(AppletError):
            app.inventory()
        exchange.assert_not_called()
        app = self.selected()
        with self.assertRaises(AppletError):
            app.select()
        self.exchange.assert_not_called()

    def test_changed_inventory_stops_before_mutating(self):
        for entries in (TOTP, HOTP + TOTP, b""):
            app = self.selected(ok(HOTP), ok(entries))
            app.inventory().clear()
            with self.assertRaises(AppletError):
                app.delete(b"LAB-HOTP")
            self.assertEqual(self.exchange.call_args_list, [call(LIST), call(LIST)])

    def test_inventory_is_strict_and_does_not_disclose_names(self):
        for bad in (HOTP + HOTP, HOTP[:-1], HOTP + b"\x72", b"\x72\x00", b"\x72\x04\x11OTP",
                    b"\x71" + HOTP[1:], b"\x72\x09\x21LAB-HOTP", b"\x72\x08\x21PRIVATE"):
            with self.subTest():
                app = self.selected(ok(bad))
                with self.assertRaises(AppletError) as error:
                    app.inventory()
                self.assertNotIn("PRIVATE", str(error.exception))

    def test_rejects_unsupported_inputs_before_transport(self):
        app = self.selected()
        for name, algorithm, counter in (
            (b"other", "sha1", None), (bytearray(b"LAB-HOTP"), "sha1", 0),
            (b"LAB-HOTP", "sha1", None), (b"LAB-HOTP", "sha1", 1),
            (b"LAB-HOTP", "sha1", False), (b"LAB-HOTP", "sha256", 0),
            (b"LAB-TOTP-1", "sha1", 0), (b"LAB-TOTP-1", "sha512", None),
            (b"LAB-TOTP-256", b"key", None),
        ):
            with self.assertRaises(AppletError):
                app.put(name, algorithm, counter=counter)
        for factor in (-1, 2, 1 << 64, None, True, 0.5):
            with self.assertRaises(AppletError):
                app.calculate(b"LAB-TOTP-1", factor)
        with self.assertRaises(AppletError):
            app.calculate(b"LAB-HOTP", 0)
        with self.assertRaises(AppletError):
            app.delete(b"other")
        self.exchange.assert_not_called()

    def test_hotp_has_four_byte_imf_and_uses_stored_counter(self):
        app = self.selected(ok(), ok(), ok(HOTP), ok(HOTP), ok(bytes.fromhex("76 05 06 4c93cf18")))
        app.put(b"LAB-HOTP", "sha1", counter=0)
        self.assertEqual(app.calculate(b"LAB-HOTP", None), "755224")
        put = (b"\x00\x01\x00\x00\x28\x71\x08LAB-HOTP\x73\x16\x11\x06"
               b"12345678901234567890\x7a\x04" + bytes(4))
        calculate = b"\x00\xa2\x00\x01\x14\x71\x08LAB-HOTP\x74\x08" + bytes(8) + b"\x00"
        self.assertEqual(self.exchange.call_args_list,
                         [call(LIST), call(put), call(LIST), call(LIST), call(calculate)])

    def test_totp_profiles_and_public_keys(self):
        for name, algorithm, kind, size in (
            (b"LAB-TOTP-1", "sha1", 0x21, 20),
            (b"LAB-TOTP-256", "sha256", 0x22, 32),
            (b"LAB-TOTP-512", "sha512", 0x23, 64),
        ):
            with self.subTest(algorithm=algorithm):
                item = bytes([0x72, len(name) + 1, kind]) + name
                app = self.selected(ok(HOTP), ok(), ok(item + HOTP))
                app.put(name, algorithm)
                body = (bytes([0x71, len(name)]) + name + bytes([0x73, size + 2, kind, 8])
                        + (b"1234567890" * 7)[:size])
                put = b"\x00\x01\x00\x00" + bytes([len(body)]) + body
                self.assertEqual(self.exchange.call_args_list, [call(LIST), call(put), call(LIST)])

    def test_totp_encodes_full_factor_and_pads_after_reduction(self):
        app = self.selected(ok(TOTP), ok(b"\x76\x05\x08" + (100_000_001).to_bytes(4, "big")))
        self.assertEqual(app.calculate(b"LAB-TOTP-1", 1 << 32), "00000001")
        calculate = (b"\x00\xa2\x00\x01\x16\x71\x0aLAB-TOTP-1\x74\x08"
                     b"\x00\x00\x00\x01\x00\x00\x00\x00\x00")
        self.assertEqual(self.exchange.call_args_list, [call(LIST), call(calculate)])

    def test_put_refuses_overwrite(self):
        app = self.selected(ok(HOTP))
        with self.assertRaises(AppletError):
            app.put(b"LAB-HOTP", "sha1", counter=0)
        self.exchange.assert_called_once_with(LIST)

    def test_delete_is_targeted_and_preserves_other_entries(self):
        app = self.selected(ok(HOTP + TOTP), ok(), ok(TOTP))
        app.delete(b"LAB-HOTP")
        delete = b"\x00\x02\x00\x00\x0a\x71\x08LAB-HOTP"
        self.assertEqual(self.exchange.call_args_list, [call(LIST), call(delete), call(LIST)])

    def test_missing_entries_and_unconfirmed_mutations_fail(self):
        app = self.selected(ok())
        with self.assertRaises(AppletError):
            app.delete(b"LAB-HOTP")
        self.exchange.assert_called_once_with(LIST)
        app = self.selected(ok())
        with self.assertRaises(AppletError):
            app.calculate(b"LAB-HOTP", None)
        self.exchange.assert_called_once_with(LIST)
        app = self.selected(ok(), ok(), ok())
        with self.assertRaises(AppletError):
            app.put(b"LAB-HOTP", "sha1", counter=0)
        for replies in ((ok(b"\x00"),), (ok(), ok(HOTP)), (ok(), ok())):
            app = self.selected(ok(HOTP + TOTP), *replies)
            with self.assertRaises(AppletError):
                app.delete(b"LAB-HOTP")

    def test_ambiguous_writes_do_not_retry_or_reselect(self):
        for reply in (ok(b"unexpected"), (b"", 0x61FF), TimeoutError("PRIVATE")):
            for initial in (HOTP, b""):
                app = self.selected(ok(initial), reply)
                with self.assertRaises(AppletError) as err:
                    if initial:
                        app.delete(b"LAB-HOTP")
                    else:
                        app.put(b"LAB-HOTP", "sha1", counter=0)
                self.assertNotIn("PRIVATE", str(err.exception))
                self.assertIsNone(err.exception.__context__)
                with self.assertRaises(AppletError):
                    app.select()
                self.assertEqual(self.exchange.call_count, 2)

    def test_ambiguous_hotp_never_retries_or_reveals_transport_data(self):
        valid = b"\x76\x05\x06" + bytes(4)
        for reply in (
            ok(valid[:-1]), ok(valid + b"\x00"), ok(b"\x75" + valid[1:]),
            ok(b"\x76\x04" + valid[2:]), ok(b"\x76\x05\x08" + bytes(4)),
            ok(b"\x76\x05\x06\x80" + bytes(3)), (valid, 0x6107), (valid, 0x9000, 0),
            (valid, 36864.0), ok(bytearray(valid)), None, OSError("PRIVATE"),
        ):
            with self.subTest():
                app = self.selected(ok(HOTP), reply)
                with self.assertRaises(AppletError) as error:
                    app.calculate(b"LAB-HOTP", None)
                self.assertNotIn("PRIVATE", str(error.exception))
                self.assertIsNone(error.exception.__context__)
                with self.assertRaises(AppletError):
                    app.calculate(b"LAB-HOTP", None)
                self.assertEqual(self.exchange.call_count, 2)
