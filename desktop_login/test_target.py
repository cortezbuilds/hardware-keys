# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic sysfs, hidraw and usbfs fixtures. Never open a host device."""

import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from desktop_login import target as t
from passkey_lab import target as hid


PORT, PATH, SERIAL = "2-1.3", "/dev/hidraw7", "ABCDABCDABCDABCD"
FD = 41


class TargetTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.bus, self.raw = self.root / "devices", self.root / "hidraw"
        self.enterContext(patch.multiple(hid, BUS=self.bus, HIDRAW=self.raw))
        self.board = self.usb(PORT, "2e8a", "10fe")
        for field, value in dict(busnum="2", devnum="7", devpath="1.3", dev="189:134",
                                 authorized="1", serial=SERIAL, speed="12",
                                 bConfigurationValue="1").items():
            (self.board / field).write_text(value + "\n")
        (self.board / "descriptors").write_bytes(t._DESCRIPTORS)
        self.report = self.interface(self.board, 7, hid.REPORT)
        self.keyboard = self.interface(self.board, 9, t._KEYBOARD, index=1)
        self.hidinfo = SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=os.makedev(244, 7), st_ino=93)
        self.enterContext(patch.object(hid, "_node", return_value=self.hidinfo))

        usbfs = self.root / "usbfs"
        self.enterContext(patch.object(t, "USBFS", usbfs))
        self.node = usbfs / "002/007"
        self.node.parent.mkdir(parents=True)
        self.node.touch()
        self.info = SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=os.makedev(189, 134),
                                    st_ino=13, st_dev=42)
        lstat = Path.lstat
        self.enterContext(patch.object(Path, "lstat",
                                       lambda p: self.info if p == self.node else lstat(p)))
        self.open = self.enterContext(patch.object(os, "open", return_value=FD))
        self.fstat = self.enterContext(patch.object(os, "fstat", return_value=self.info))
        self.close = self.enterContext(patch.object(os, "close"))

    def usb(self, port, vendor, product):
        board = self.bus / port
        board.mkdir(parents=True)
        (board / "idVendor").write_text(vendor + "\n")
        (board / "idProduct").write_text(product + "\n")
        return board

    def interface(self, board, number, descriptor, index=0):
        device = board / f"{board.name}:1.{index}" / f"0003:2E8A:10FE.{number:04X}"
        device.mkdir(parents=True)
        report = device / "report_descriptor"
        report.write_bytes(descriptor)
        raw = self.raw / f"hidraw{number}"
        raw.mkdir(parents=True)
        (raw / "device").symlink_to(device)
        (raw / "dev").write_text(f"244:{number}\n")
        return report

    def reject(self, port=PORT, path=PATH):
        with self.assertRaises(t.TargetError) as err:
            with t.usb_fd(port, path):
                self.fail("unexpected guest access")
        self.assertIsNone(err.exception.__context__)
        for text in (PORT, PATH, SERIAL, str(self.node), "PRIVATE"):
            self.assertNotIn(text, str(err.exception))

    def test_explicit_node_opened_once_and_closed(self):
        with t.usb_fd(PORT, PATH) as fd:
            self.assertEqual(fd, FD)
            flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY
            self.open.assert_called_once_with(self.node, flags)
            self.fstat.assert_called_once_with(FD)
            self.close.assert_not_called()
        self.close.assert_called_once_with(FD)

    def test_vm_error_propagates_after_close(self):
        with self.assertRaisesRegex(OSError, "guest"):
            with t.usb_fd(PORT, PATH):
                raise OSError("guest")
        self.close.assert_called_once_with(FD)

    def test_wrong_path_port_descriptor_or_other_token(self):
        for port, path in (("2-1.3/..", PATH), ("1-2", PATH), (PORT, "/dev/hidraw8"),
                           (PORT, "/dev/hidraw07"), (PORT, "/dev/bus/usb/002/007")):
            self.reject(port, path)
        self.report.write_bytes(hid.REPORT[:-1])
        self.reject()
        self.report.write_bytes(hid.REPORT)
        other = self.usb("2-1.4", "2e8a", "10fe")
        self.reject()
        self.open.assert_not_called()

    def test_signing_token_is_never_an_open_candidate(self):
        other = self.usb("2-1.4", "1050", "0402")
        self.interface(other, 8, hid.REPORT)
        self.reject("2-1.4", "/dev/hidraw8")
        self.reject(PORT, "/dev/hidraw8")
        with t.usb_fd(PORT, PATH) as fd:
            self.assertEqual(fd, FD)
        self.assertEqual(self.open.call_count, 1)
        self.assertEqual(self.open.call_args.args[0], self.node)

    def test_non_character_wrong_major_minor_or_symlink_before_open(self):
        for name, value in (("st_mode", stat.S_IFREG), ("st_mode", stat.S_IFLNK),
                            ("st_rdev", os.makedev(188, 134)), ("st_rdev", os.makedev(189, 135))):
            old = getattr(self.info, name)
            setattr(self.info, name, value)
            self.reject()
            setattr(self.info, name, old)
        directory = self.node.parent
        alias = directory.rename(directory.with_name("alias"))
        directory.symlink_to(alias)
        self.reject()
        self.open.assert_not_called()

    def test_opened_fd_must_match_prechecked_node(self):
        for name, value in (("st_mode", stat.S_IFREG), ("st_dev", 99), ("st_ino", 57),
                            ("st_rdev", os.makedev(189, 135))):
            self.fstat.return_value = SimpleNamespace(**(vars(self.info) | {name: value}))
            self.reject()
            self.close.assert_called_once_with(FD)
            self.close.reset_mock()

    def test_malformed_enumeration_or_wrong_configuration(self):
        for name, value in (("busnum", "1"), ("devnum", "007"), ("devnum", "128"),
                            ("devpath", "1.4"), ("authorized", "0"), ("dev", "189:135"),
                            ("speed", "480"), ("bConfigurationValue", "2"),
                            ("serial", SERIAL + " "), ("serial", "0" * 16)):
            with self.subTest(field=name):
                field = self.board / name
                original = field.read_bytes()
                field.write_text(value + "\n")
                self.reject()
                field.write_bytes(original)
        self.open.assert_not_called()

    def test_both_reports_and_whole_usb_configuration_required(self):
        for item in (self.report, self.keyboard, self.board / "descriptors"):
            original = item.read_bytes()
            for bad in (original[:-1], original + b"\0", bytes([original[0] ^ 1]) + original[1:]):
                item.write_bytes(bad)
                self.reject()
            item.write_bytes(original)
        self.keyboard.unlink()
        self.reject()
        self.open.assert_not_called()

    def test_fresh_identity_after_open(self):
        for change in (lambda: setattr(self.info, "st_ino", 14),
                       lambda: setattr(self.hidinfo, "st_ino", 94),
                       lambda: (self.board / "serial").write_text("0123456789ABCDEF"),
                       lambda: self.keyboard.write_bytes(b"malformed"),
                       lambda: self.usb("2-1.5", "2e8a", "10fe")):
            def during_open(*args):
                change()
                return FD

            self.open.side_effect = during_open
            self.reject()
            self.open.assert_called_once()
            self.close.assert_called_once_with(FD)
            self.open.reset_mock()
            self.keyboard.write_bytes(t._KEYBOARD)
            self.close.reset_mock()

    def test_os_failures_redacted_without_retries(self):
        self.open.side_effect = PermissionError("PRIVATE")
        self.reject()
        self.open.assert_called_once()
        self.close.assert_not_called()
        self.open.side_effect = None
        self.fstat.side_effect = OSError("PRIVATE")
        self.reject()
        self.close.assert_called_once_with(FD)
        self.fstat.side_effect = None
        self.close.side_effect = OSError("PRIVATE")
        with self.assertRaises(t.TargetError) as err:
            with t.usb_fd(PORT, PATH):
                pass
        self.assertIsNone(err.exception.__context__)
        self.assertNotIn("PRIVATE", str(err.exception))

    def test_absence_requires_empty_port_and_no_replacement_token(self):
        self.assertFalse(t.absent(PORT))
        (self.raw / "hidraw7").rename(self.root / "gone-hid")
        self.assertFalse(t.absent(PORT))
        (self.raw / "hidraw9").rename(self.root / "gone-keyboard")
        self.board.rename(self.root / "gone-usb")
        self.assertTrue(t.absent(PORT))
        replacement = self.usb(PORT, "abcd", "0001")
        self.assertFalse(t.absent(PORT))
        replacement = replacement.rename(self.bus / "2-1.4")
        self.assertTrue(t.absent(PORT))
        (replacement / "idVendor").write_text("1050")
        self.assertTrue(t.absent(PORT))
        (replacement / "idVendor").write_text("2e8a")
        (replacement / "idProduct").write_text("10fe")
        self.assertFalse(t.absent(PORT))
        (replacement / "idVendor").write_text("1234")
        report = self.interface(replacement, 8, hid.REPORT)
        self.assertFalse(t.absent(PORT))  # stale Pico HID
        other = report.parent.rename(report.parent.with_name("0003:1050:0402.0008"))
        link = self.raw / "hidraw8/device"
        link.unlink()
        link.symlink_to(other)
        (replacement / "idVendor").write_text("1050")
        (replacement / "idProduct").write_text("0402")
        self.assertTrue(t.absent(PORT))
        self.open.assert_not_called()

    def test_absence_never_inferred_from_unreadable_inventory(self):
        with self.assertRaises(t.TargetError):
            t.absent("../")
        self.board.rename(self.root / "gone-usb")
        with self.assertRaises(t.TargetError) as err:
            t.absent(PORT)  # Dangling HID link
        self.assertIsNone(err.exception.__context__)
        self.assertNotIn(PORT, str(err.exception))
        self.open.assert_not_called()
