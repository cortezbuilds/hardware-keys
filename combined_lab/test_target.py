# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic sysfs and device identities only."""
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from combined_lab import target


def fields(directory, **values):
    directory.mkdir(exist_ok=True)
    for name, value in values.items():
        (directory / name).write_bytes(value if isinstance(value, bytes) else (value + "\n").encode())
    return directory


class TargetTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.multiple(target, **{
            name: fields(root / name) for name in ("BUS", "HID_BUS", "HIDRAW", "USBFS", "DEVICE")
        }))
        self.nodes = {}
        original = Path.lstat
        self.enterContext(patch.object(Path, "lstat", lambda p: self.nodes[p] if p in self.nodes else original(p)))
        self.board = fields(target.BUS / "2-3.2", idVendor="1209", idProduct="0001",
                            manufacturer="Cortez Builds", product="Composite Lab", bcdDevice="0000",
                            speed="12", bConfigurationValue="1", descriptors=target.DESCRIPTORS,
                            busnum="2", devnum="3", devpath="3.2", dev="189:130", authorized="1")
        self.bridge = fields(target.BUS / "2-3.3", idVendor="1a86", idProduct="55d3", busnum="2",
                             devnum="4", devpath="3.3", dev="189:131", authorized="1")
        fields(target.BUS / "2-4", idVendor="1a86", idProduct="55d3")
        for n, code in enumerate(("0b", "03")):
            interface = fields(self.board / f"2-3.2:1.{n}", bInterfaceNumber=f"{n:02}",
                               bInterfaceClass=code, bAlternateSetting=" 0", authorized="1")
            (target.BUS / interface.name).symlink_to(interface)
        self.hid = fields(interface / "0003:1209:0001.0040", report_descriptor=target.REPORT)
        (target.HID_BUS / self.hid.name).symlink_to(self.hid)
        self.keyboard = fields(target.HID_BUS / "other", report_descriptor=b"\x05\x01\x09\x06")
        self.raw = fields(target.HIDRAW / "hidraw7", dev="240:7")
        (self.raw / "device").symlink_to(self.hid)
        self.native = target.USBFS / "002/003"
        self.uart = target.USBFS / "002/004"
        self.node = target.DEVICE / "hidraw7"
        for path, major, minor in ((self.native, 189, 130), (self.uart, 189, 131), (self.node, 240, 7)):
            self.nodes[path] = SimpleNamespace(st_mode=stat.S_IFCHR, st_dev=1, st_ino=10 + minor,
                                               st_rdev=os.makedev(major, minor))
        self.binding = target.Binding.capture(self.board.name, self.bridge.name)

    def test_exact_nodes_and_topology(self):
        self.assertEqual(self.binding.node, self.native)
        self.assertEqual(self.binding.guard(), self.node)
        for port in ("../2-3.2", "2-4", "2-3.3", "2-3.2:1.0", None):
            with self.assertRaises(target.TargetError):
                target.Binding.capture(port, self.bridge.name)

    def test_profile_and_enumeration_drift(self):
        for directory, changes in (
            (self.board, dict(manufacturer=" Cortez Builds", product="Composite Lab ", speed="480",
                              bcdDevice="0001", descriptors=target.DESCRIPTORS[:-1], devpath="3.3",
                              busnum="3", authorized="0", dev="189:131", bConfigurationValue="0")),
            (self.hid.parent, dict(bInterfaceNumber="00", bInterfaceClass="0b", bAlternateSetting=" 1")),
            (self.hid, dict(report_descriptor=target.REPORT + b"\x00")),
            (self.bridge, dict(idVendor="1209", idProduct="55d2", devnum="3")),
            (self.raw, dict(dev="240:8")),
        ):
            for key, value in changes.items():
                with self.subTest(key=key):
                    original = (directory / key).read_bytes()
                    fields(directory, **{key: value})
                    with self.assertRaises(target.TargetError):
                        self.binding.check()
                    (directory / key).write_bytes(original)
        fields(self.board, serial="")
        with self.assertRaises(target.TargetError):
            self.binding.guard()

    def test_competing_devices(self):
        for vendor, product in target._REFERENCE | {("1050", "9999"), ("1209", "0001")}:
            fields(target.BUS / "2-5", idVendor=vendor, idProduct=product)
            with self.assertRaises(target.TargetError):
                self.binding.check()

    def test_second_fido_even_without_hidraw(self):
        fields(self.keyboard, report_descriptor=b"\x0b\x01\x00\xd0\xf1")
        with self.assertRaises(target.TargetError):
            self.binding.guard()

    def test_replug_even_with_identical_address(self):
        for node in self.nodes.values():
            node.st_ino += 1
            with self.assertRaisesRegex(target.TargetError, "^target-changed$"):
                self.binding.check()
            node.st_ino -= 1
            node.st_mode = stat.S_IFREG
            with self.assertRaises(target.TargetError):
                self.binding.guard()
            node.st_mode = stat.S_IFCHR

    def test_wrong_parent_and_extra_interface(self):
        (self.raw / "device").unlink()
        (self.raw / "device").symlink_to(self.keyboard)
        with self.assertRaises(target.TargetError):
            self.binding.guard()
        (self.raw / "device").unlink()
        (self.raw / "device").symlink_to(self.hid)
        fields(self.board / "2-3.2:1.2")
        with self.assertRaises(target.TargetError):
            self.binding.check()

    def test_disappearance_redacts_errors(self):
        (self.bridge / "idVendor").unlink()
        with self.assertRaisesRegex(target.TargetError, "^unavailable$") as exc:
            self.binding.check()
        self.assertIsNone(exc.exception.__context__)
