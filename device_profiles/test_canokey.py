# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic sysfs and usbfs fixtures. Never enumerate or open real devices."""

from dataclasses import replace
import os
from pathlib import Path
import stat
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from device_profiles import CANOKEY_CORE, FIDO, OATH_LAB, OPENPGP
from device_profiles.adapters import canokey
from device_profiles.adapters.canokey import Binding, OathLab, TargetError, absent


PORT, UART = "2-1.3", "2-1.2"
SERIAL = "02ABCDEF1234"


def descriptors():
    device = pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0, 0, 0, 64,
                  0xCAFE, 0x4031, 0x0100, 1, 2, 3, 1)
    config = bytes([9, 2, 86, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 2, 0x0B, 0, 0, 0])
    ccid = pack("<BBHBBIIIBIIBIIIIIBBBBBB", 54, 0x21, 0x0110, 0, 7, 2,
                4000, 4000, 1, 10752, 10752, 1, 254, 0, 0, 0x0002047A, 271,
                0, 0, 0, 0, 0, 1)
    eps = b"".join(bytes([7, 5, addr, 2, 64, 0, 0]) for addr in (1, 0x81))
    return device + config + ccid + eps


class Profiles(unittest.TestCase):
    def test_only_exact_profile_enables_oath_fixtures(self):
        self.assertIs(OATH_LAB.adapter, OathLab)
        self.assertEqual(OathLab.usb.sysfs, ("cafe", "4031"))
        self.assertEqual(OathLab.capabilities, frozenset({"oath-fixtures"}))
        self.assertTrue(OATH_LAB.supports("oath-fixtures"))
        self.assertIsNone(CANOKEY_CORE.adapter)
        other = replace(OATH_LAB, board=replace(OATH_LAB.board, family="other"))
        with patch.object(canokey, "_inventory") as scan:
            for profile in (CANOKEY_CORE, OPENPGP, FIDO, other):
                self.assertFalse(profile.supports("oath-fixtures"))
                with self.assertRaises(TargetError):
                    Binding.capture(PORT, UART, profile=profile)
            scan.assert_not_called()


class Targets(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.bus = self.root / "devices"
        self.bus.mkdir()
        self.usbfs = self.root / "usbfs"
        self.enterContext(patch.object(canokey, "BUS", self.bus))
        self.enterContext(patch.object(canokey, "USBFS", self.usbfs))
        self.nodes = {}
        self.enterContext(patch.object(Path, "lstat", lambda path: self.nodes[path]))
        self.add(PORT, "cafe", "4031")
        self.add(UART, "1a86", "55d3")
        self.enumerate_at(PORT, 7)
        self.enumerate_at(UART, 8)
        self.fields(PORT, manufacturer="Cortez Builds", product="OATH Lab", serial=SERIAL,
                    speed="12", bConfigurationValue="1")
        (self.bus / PORT / "descriptors").write_bytes(descriptors())
        (self.bus / (PORT + ":1.0")).mkdir()
        # The first board and its identical UART may stay plugged in.
        self.add("1-4.1", "2e8a", "10ff")
        self.add("3-7.9", "1a86", "55d3")

    def add(self, port, vendor, product):
        (self.bus / port).mkdir()
        self.fields(port, idVendor=vendor, idProduct=product)

    def fields(self, port, **fields):
        for name, value in fields.items():
            (self.bus / port / name).write_bytes((value + "\n").encode("ascii"))

    def enumerate_at(self, port, number):
        minor = 128 + number - 1
        self.fields(port, devnum=str(number), busnum="2", dev=f"189:{minor}",
                    devpath=port.split("-")[1], authorized="1")
        path = self.usbfs / "002" / f"{number:03d}"
        self.nodes[path] = SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=os.makedev(189, minor),
                                           st_ino=100 + number, st_dev=42)

    def test_binding_and_both_new_addresses_after_observed_removal(self):
        first = Binding.capture(PORT, UART)
        first.check()
        self.assertEqual(first.serial, SERIAL)
        self.assertEqual(first.node, self.usbfs / "002/007")
        self.assertNotIn(SERIAL, repr(first))
        self.assertFalse(absent(PORT, UART))
        (self.bus / PORT).rename(self.root / PORT)
        self.assertFalse(absent(PORT, UART))
        with self.assertRaises(TargetError):
            first.check()
        (self.bus / UART).rename(self.root / UART)
        self.assertTrue(absent(PORT, UART))
        for port, number in ((PORT, 10), (UART, 11)):
            (self.root / port).rename(self.bus / port)
            self.enumerate_at(port, number)
        with self.assertRaises(TargetError):
            first.check()
        second = first.reconnect()
        self.assertEqual(second.node, self.usbfs / "002/010")
        second.check()

    def test_cannot_reconnect_with_either_previous_address(self):
        first = Binding.capture(PORT, UART)
        for card, bridge in ((7, 8), (9, 8), (7, 9), (8, 7), (9, 7)):
            self.enumerate_at(PORT, card)
            self.enumerate_at(UART, bridge)
            with self.assertRaises(TargetError):
                first.reconnect()

    def test_new_addresses_cannot_hide_a_changed_serial(self):
        first = Binding.capture(PORT, UART)
        self.fields(PORT, serial="02ABCDEF9876")
        with self.assertRaises(TargetError):
            first.check()
        self.enumerate_at(PORT, 11)
        self.enumerate_at(UART, 12)
        with self.assertRaises(TargetError):
            first.reconnect()

    def test_no_fallback_to_another_port_or_other_bridge(self):
        first = Binding.capture(PORT, UART)
        (self.bus / UART).rename(self.root / UART)
        with self.assertRaises(TargetError):
            first.check()
        (self.bus / PORT).rename(self.bus / "2-1.4")
        self.assertFalse(absent(PORT, UART))
        with self.assertRaises(TargetError):
            first.reconnect()

    def test_invalid_or_duplicate_ports_rejected_before_io(self):
        with patch.object(Path, "iterdir") as scan:
            for port in (None, b"2-1.3", "", UART, "0-1", "2-1/../3", "2-1:1.0", "2-01", PORT + "\n"):
                with self.assertRaises(TargetError):
                    Binding.capture(port, UART)
                with self.assertRaises(TargetError):
                    absent(port, UART)
            scan.assert_not_called()

    def test_competing_devices_block_a_previously_valid_binding(self):
        first = Binding.capture(PORT, UART)
        self.add("1-5", "cafe", "4031")
        for vendor, product in (("cafe", "4031"), ("1050", "0001"), ("2e8a", "10fe")):
            self.fields("1-5", idVendor=vendor, idProduct=product)
            with self.assertRaises(TargetError):
                first.check()

    def test_composite_test_id_cannot_replace_the_oath_board(self):
        prior = Binding.capture(PORT, UART)
        # Shared private-test ID only. Never use on a distributed device.
        self.fields(PORT, idVendor="1209", idProduct="0001", product="Composite Lab")
        with patch.object(canokey, "_node") as node:
            for count in (1, 2):
                if count == 2:
                    self.add("2-1.6", "1209", "0001")
                with self.subTest(count=count):
                    with self.assertRaises(TargetError):
                        prior.check()
                    with self.assertRaises(TargetError):
                        Binding.capture(PORT, UART)
                    node.assert_not_called()

    def test_wrong_device_strings_and_untrusted_serial(self):
        first = Binding.capture(PORT, UART)
        for key, value in (("manufacturer", "Cortez Builds "), ("product", "OATH Lab\n"),
                           ("speed", "480"), ("bConfigurationValue", "0")):
            field = self.bus / PORT / key
            original = field.read_bytes()
            self.fields(PORT, **{key: value})
            with self.assertRaises(TargetError):
                first.check()
            field.write_bytes(original)
        for value in (SERIAL.lower(), SERIAL[:-1], SERIAL + "0", "0" * 12,
                      "03ABCDEF1234", SERIAL + "\n", "PRIVATE"):
            self.fields(PORT, serial=value)
            with self.assertRaises(TargetError) as err:
                first.check()
            self.assertNotIn(value, str(err.exception))

    def test_full_binary_descriptor_is_required(self):
        first = Binding.capture(PORT, UART)
        path = self.bus / PORT / "descriptors"
        data = descriptors()
        for bad in (data[:-1], data + b"\x00", b""):
            path.write_bytes(bad)
            with self.assertRaises(TargetError):
                first.check()
        for i in range(len(data)):
            path.write_bytes(data[:i] + bytes([data[i] ^ 1]) + data[i + 1:])
            with self.assertRaises(TargetError):
                first.check()

    def test_wrong_enumeration_or_id_on_either_port(self):
        first = Binding.capture(PORT, UART)
        for port in (PORT, UART):
            for key, bad in (("devnum", "0"), ("devnum", "128"), ("devnum", "007"),
                             ("busnum", "1"), ("devpath", "1.5"), ("authorized", "0"),
                             ("dev", "189:9"), ("idVendor", "abcd"), ("idProduct", "abcd")):
                field = self.bus / port / key
                original = field.read_bytes()
                self.fields(port, **{key: bad})
                with self.assertRaises(TargetError):
                    first.check()
                field.write_bytes(original)
        self.enumerate_at(UART, 7)
        with self.assertRaises(TargetError):
            Binding.capture(PORT, UART)

    def test_wrong_type_rdev_or_recreated_node(self):
        first = Binding.capture(PORT, UART)
        for info in self.nodes.values():
            for key, bad in (("st_mode", stat.S_IFREG), ("st_mode", stat.S_IFLNK),
                             ("st_rdev", os.makedev(188, 0)), ("st_rdev", os.makedev(189, 0)),
                             ("st_ino", 999), ("st_dev", 123)):
                original = getattr(info, key)
                setattr(info, key, bad)
                with self.assertRaises(TargetError):
                    first.check()
                setattr(info, key, original)

    def test_failure_does_not_disclose_identifiers_or_exception_context(self):
        path = self.bus / PORT / "serial"
        path.write_bytes(b"\xffPRIVATE")
        for missing in (False, True):
            if missing:
                path.rename(self.root / "gone")
            with self.assertRaises(TargetError) as err:
                Binding.capture(PORT, UART)
            self.assertIsNone(err.exception.__context__)
            self.assertNotIn("PRIVATE", str(err.exception))
            self.assertNotIn(PORT, str(err.exception))
