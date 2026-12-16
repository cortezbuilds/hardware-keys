# SPDX-License-Identifier: GPL-3.0-only
"""Private synthetic sysfs trees only. No host HID, USB or device reads."""

from dataclasses import FrozenInstanceError
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from passkey_lab import target as t


PORT = "1-5.3"
SERIAL = "ABCDABCDABCDABCD"
PATH = "/dev/hidraw73"
REPORT = bytes.fromhex("06d0f10901a1010920150026ff007508954081020921150026ff00750895409102c0")


class TargetTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bus = root / "usb"
        self.hidraw = root / "hidraw"
        self.hidraw.mkdir()
        self.enterContext(patch.multiple(t, BUS=self.bus, HIDRAW=self.hidraw))
        self.info = SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=os.makedev(244, 73), st_ino=91)
        self.original_node = t._node
        self.node = self.enterContext(patch.object(t, "_node", return_value=self.info))
        self.device = self.usb(PORT, "2e8a", "10fe")
        self.report = self.hid("hidraw73", self.device, REPORT)
        self.usb("1-5.2", "2e8a", "10ff")  # First lab board
        self.hid("hidraw31", self.device, bytes.fromhex("05010906a101c0"))  # Keyboard

    def usb(self, port, vendor, product):
        dev = self.bus / port
        dev.mkdir(parents=True)
        for field, value in (("idVendor", vendor), ("idProduct", product),
                             ("serial", SERIAL), ("devnum", "35")):
            (dev / field).write_text(value + "\n")
        return dev

    def hid(self, name, usb, report):
        device = usb / (usb.name + ":1.0") / ("hid-" + name)
        device.mkdir(parents=True)
        raw = self.hidraw / name
        raw.mkdir()
        (raw / "device").symlink_to(device)
        (raw / "dev").write_text("244:73\n")
        descriptor = device / "report_descriptor"
        descriptor.write_bytes(report)
        return descriptor

    def reject(self, port=PORT, path=PATH):
        with self.assertRaises(t.TargetError) as err:
            t.Target.select(port, path)
        for value in (PORT, SERIAL, PATH):
            self.assertNotIn(value, str(err.exception))

    def test_explicit_redacted_target(self):
        selected = t.Target.select(PORT, PATH)
        self.assertEqual((selected.port, selected.path), (PORT, PATH))
        self.assertIsNone(selected.guard(PATH))
        with self.assertRaises(FrozenInstanceError):
            selected.path = "/dev/hidraw0"
        for value in (PORT, SERIAL, PATH):
            self.assertNotIn(value, repr(selected))
        with self.assertRaises(t.TargetError):
            selected.guard("/dev/hidraw31")

    def test_reject_ambiguous_or_malformed_selections(self):
        for port, path in (("1-5.2", PATH), ("1-5.3/..", PATH), (PORT, "/dev/hidraw31"),
                           (PORT, "/dev/hidraw073"), (PORT, "/tmp/hidraw73")):
            self.reject(port, path)
        self.usb("1-5.4", "2e8a", "10fe")
        self.reject()

    def test_never_select_when_yubico_device_present(self):
        self.usb("1-5.1", "1050", "0402")
        self.reject()

    def test_composite_test_id_alone_and_beside_reference_key(self):
        # Shared private-test ID only. Never use on a distributed device.
        (self.device / "idVendor").write_text("1209\n")
        (self.device / "idProduct").write_text("0001\n")
        self.reject()
        self.node.assert_not_called()
        (self.device / "idVendor").write_text("2e8a\n")
        (self.device / "idProduct").write_text("10fe\n")
        other = self.usb("1-5.4", "1209", "0001")
        self.hid("hidraw9", other, REPORT)
        self.reject()
        self.reject("1-5.4", "/dev/hidraw9")

    def test_second_fido_page_even_with_other_vendor_or_usage_encoding(self):
        other = self.usb("1-5.4", "aa11", "1010")
        report = self.hid("hidraw9", other, REPORT)
        self.reject()
        report.write_bytes(bytes.fromhex("0b0100d0f1a101c0"))
        self.reject()

    def test_wrong_interface_parent_or_descriptor(self):
        self.report.write_bytes(REPORT[:-1])
        self.reject()
        self.report.write_bytes(REPORT)
        link = self.hidraw / "hidraw73" / "device"
        link.unlink()
        (self.hidraw / "hidraw73").rename(self.hidraw / "missing")
        self.hid("hidraw73", self.bus / "1-5.2", REPORT)
        self.reject()

    def test_invalid_identity_and_access(self):
        for field, value in (("devnum", "0"), ("serial", "0" * 16),
                             ("serial", "G" * 16), ("serial", "01234")):
            file = self.device / field
            original = file.read_text()
            file.write_text(value)
            self.reject()
            file.write_text(original)
        self.node.side_effect = PermissionError(SERIAL)
        self.reject()

    def test_device_number_node_replacement_and_reenumeration(self):
        original = t.Target.select(PORT, PATH)
        for field, change in (("devnum", "36"), ("serial", "FFEECCDDAABB9988")):
            file = self.device / field
            old = file.read_text()
            file.write_text(change)
            with self.assertRaises(t.TargetError):
                original.guard(PATH)
            file.write_text(old)
        self.info.st_ino += 1
        with self.assertRaises(t.TargetError):
            original.guard(PATH)
        self.info.st_rdev = os.makedev(244, 74)
        self.reject()

    def test_node_must_be_character_device_with_read_and_write_access(self):
        with patch.object(Path, "lstat", return_value=self.info), patch.object(os, "access") as access:
            access.return_value = False
            with self.assertRaises(t.TargetError):
                self.original_node(Path(PATH))
            access.assert_called_once_with(Path(PATH), os.R_OK | os.W_OK)
            access.return_value = True
            for kind in (stat.S_IFLNK, stat.S_IFREG):
                self.info.st_mode = kind
                with self.assertRaises(t.TargetError):
                    self.original_node(Path(PATH))
