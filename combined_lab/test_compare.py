# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic USB, ROM and public image data only. No serial or esptool dependency."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, call, patch

from . import compare as lab
from .target import Binding, _Node


MAC = bytes.fromhex("02abcd3456ef")
DIGEST = sha256(b"02ABCD3456EF").digest()
SERIAL = "/dev/ttyACM8"


def node(index):
    return _Node(Path("/synthetic") / str(index), 1, index, 100 + index)


class Comparison(unittest.TestCase):
    def setUp(self):
        self.before = Binding("1-1", "1-2", node(1), node(2), node(3))
        self.after = replace(self.before, _native=node(4), _hid=node(5))
        self.tty = replace(node(6), path=Path(SERIAL))
        self.rom = node(7)
        self.check = self.enterContext(patch.object(Binding, "check"))
        self.capture = self.enterContext(patch.object(Binding, "capture", return_value=self.after))
        self.wire = self.enterContext(patch.object(lab, "_tty", return_value=self.tty))
        self.enterContext(patch.object(lab.os, "geteuid", return_value=1000))
        self.enterContext(patch.object(lab.resource, "getrlimit", return_value=(0, 0)))
        self.access = self.enterContext(patch.object(lab.os, "access", return_value=True))
        self.open = self.enterContext(patch.object(lab.os, "open", side_effect=[2, 6]))
        self.close = self.enterContext(patch.object(lab.os, "close"))
        self.enterContext(patch.object(lab.os, "fstat", side_effect=lambda n: SimpleNamespace(
            st_mode=stat.S_IFCHR, st_dev=1, st_ino=n, st_rdev=100 + n)))
        self.enterContext(patch.object(lab, "sleep"))
        self.enterContext(patch.object(lab, "monotonic", side_effect=range(500)))
        self.pair = self.enterContext(patch.object(lab, "_paired", return_value=self.rom))
        self.route = self.enterContext(patch.object(lab, "_route", side_effect=lambda b:
            lab._ROM if self.enter.called and not self.reset.called else lab.target._SHARED))
        self.port = MagicMock()
        self.port.fileno.return_value = 6
        self.api = SimpleNamespace(serial=SimpleNamespace(Serial=Mock(return_value=self.port)),
                                   detect_flash_size=Mock(return_value="16MB"))
        self.enter, self.reset = Mock(), Mock()
        self.esp = SimpleNamespace(
            get_usb_vid_pid=Mock(return_value=(0x1A86, 0x55D3)), connect=Mock(),
            IS_STUB=False, sync_stub_detected=False, secure_download_mode=False,
            get_chip_id=Mock(return_value=9), get_chip_revision=Mock(return_value=2),
            get_security_info=Mock(return_value=dict(flags=0, flash_crypt_cnt=0)),
            get_secure_boot_enabled=Mock(return_value=0),
            get_flash_encryption_enabled=Mock(return_value=False), read_mac=Mock(return_value=MAC),
            change_baud=Mock(), flash_spi_attach=Mock(), flash_set_parameters=Mock(),
            read_flash=Mock(side_effect=lambda address, size: self.blocks[address]))
        self.enterContext(patch.object(lab, "_dependencies", return_value=(
            self.api, Mock(return_value=self.esp), self.enter, self.reset)))
        self.blocks = {}
        plan = []
        for start, size, used, _ in lab._plan():
            data = bytes([len(plan)]) * used
            plan.append((start, size, used, sha256(data).hexdigest()))
            padded = data.ljust(size, b"\xff")
            for pos in range(0, size, 4096):
                self.blocks[start + pos] = padded[pos:pos + 4096]
        self.enterContext(patch.object(lab, "_plan", return_value=plan))

    def verify(self, cancelled=lambda: False):
        return lab.verify(self.before, SERIAL, DIGEST, cancelled)

    def test_exact_ranges_pins_and_return(self):
        self.assertIs(self.verify(), self.after)
        expected = [call(pos, 4096) for lo, hi in ((0, 0x6000), (0x8000, 0x9000),
                                                    (0x20000, 0x6E000))
                    for pos in range(lo, hi, 4096)]
        self.assertEqual(self.esp.read_flash.call_args_list, expected + [call(0x300000, 64)])
        self.assertEqual(self.port.port, "/proc/self/fd/6")
        self.esp.connect.assert_called_once_with(mode="no-reset", attempts=1, warnings=False)
        self.esp.flash_set_parameters.assert_called_once_with(16 * 1024**2)
        self.reset.return_value.reset.assert_called_once_with()
        self.assertEqual(self.close.call_args_list, [call(6), call(2)])
        self.pair.assert_called_with(self.before, MAC)
        self.capture.assert_called_once_with("1-1", "1-2")

    def test_delayed_permissions_remain_on_the_first_binding(self):
        self.access.side_effect = [True, False, True, True]
        self.assertIs(self.verify(), self.after)
        self.capture.assert_called_once()
        self.assertEqual(self.access.call_args_list, [call(self.after.node, 6),
                         call(self.after._hid.path, 6)] * 2)

    def test_changed_binding_during_permission_wait_is_terminal(self):
        def changed(*args):
            self.check.side_effect = lab.target.TargetError("changed")
            return False
        self.access.side_effect = changed
        with self.assertRaises(lab.CompareError):
            self.verify()
        self.capture.assert_called_once()
        self.access.assert_called_once()

    def test_missing_permissions_expire(self):
        self.access.return_value = False
        with self.assertRaisesRegex(lab.CompareError, "^restart$"):
            self.verify()
        self.capture.assert_called_once()

    def test_invalid_input_never_opens_port(self):
        for path, digest in (("/dev/ttyUSB0", DIGEST), (SERIAL, "wrong"), (SERIAL, b"")):
            with self.assertRaises(lab.CompareError):
                lab.verify(self.before, path, digest, lambda: False)
        for value in (True, None, 0):
            with self.assertRaisesRegex(lab.CompareError, "^cancelled$"):
                self.verify(lambda: value)
        self.check.side_effect = lab.target.TargetError("private")
        with self.assertRaises(lab.CompareError):
            self.verify()
        self.open.assert_not_called()

    def test_open_descriptor_drift_stops_before_reset(self):
        self.port.fileno.return_value = 99
        with self.assertRaisesRegex(lab.CompareError, "bridge"):
            self.verify()
        self.enter.assert_not_called()
        self.reset.assert_not_called()

    def test_connection_error_is_private_and_resets(self):
        self.esp.connect.side_effect = OSError("private")
        with self.assertRaisesRegex(lab.CompareError, "^comparison$") as exc:
            self.verify()
        self.assertIsNone(exc.exception.__context__)
        self.reset.return_value.reset.assert_called_once_with()
        self.esp.read_flash.assert_not_called()

    def test_protection_identity_and_geometry_gates(self):
        for name, value in (("IS_STUB", True), ("sync_stub_detected", True),
                            ("secure_download_mode", True), ("get_chip_id", Mock(return_value=8)),
                            ("get_chip_revision", Mock(return_value=3)),
                            ("get_security_info", Mock(return_value=dict(flags=1, flash_crypt_cnt=0))),
                            ("get_security_info", Mock(return_value=dict(flags=0, flash_crypt_cnt=2))),
                            ("get_secure_boot_enabled", Mock(return_value=1)),
                            ("get_flash_encryption_enabled", Mock(return_value=True)),
                            ("read_mac", Mock(return_value=MAC[::-1]))):
            with self.subTest(name=name), patch.object(self.esp, name, value):
                self.open.side_effect = [2, 6]
                self.enter.reset_mock()
                self.reset.reset_mock()
                with self.assertRaises(lab.CompareError):
                    self.verify()
                self.reset.return_value.reset.assert_called_once_with()
        self.open.side_effect = [2, 6]
        self.enter.reset_mock()
        self.reset.reset_mock()
        self.api.detect_flash_size.return_value = "8MB"
        with self.assertRaisesRegex(lab.CompareError, "^geometry$"):
            self.verify()
        self.esp.read_flash.assert_not_called()

    def test_digest_padding_and_marker_failures(self):
        for pos, index in ((0, 0), (0x5000, -1), (0x8000, 0), (0x8000, -1),
                           (0x20000, 5), (0x6D000, -1), (0x300000, 63)):
            with self.subTest(offset=pos, index=index):
                bad = bytearray(self.blocks[pos])
                bad[index] ^= 1
                self.open.side_effect = [2, 6]
                self.enter.reset_mock()
                self.reset.reset_mock()
                with patch.dict(self.blocks, {pos: bytes(bad)}), self.assertRaises(lab.CompareError):
                    self.verify()
                self.reset.return_value.reset.assert_called_once_with()
        self.capture.assert_not_called()

    def test_cancel_during_read_releases_original_port(self):
        with self.assertRaisesRegex(lab.CompareError, "^cancelled$"):
            self.verify(lambda: self.esp.read_flash.called)
        self.esp.read_flash.assert_called_once_with(0, 4096)
        self.reset.return_value.reset.assert_called_once_with()
        self.port.__exit__.assert_called_once()

    def test_rom_replaced_during_read(self):
        self.pair.side_effect = lambda *_: node(9) if self.esp.read_flash.called else self.rom
        with self.assertRaises(lab.CompareError):
            self.verify()
        self.esp.read_flash.assert_called_once_with(0, 4096)
        self.reset.return_value.reset.assert_called_once_with()

    def test_restart_requires_same_bridge_and_new_native_and_hid(self):
        for wrong in (dict(_bridge=node(8)), dict(_native=self.before._native),
                      dict(_hid=self.before._hid)):
            self.open.side_effect = [2, 6]
            self.enter.reset_mock()
            self.reset.reset_mock()
            self.capture.return_value = replace(self.after, **wrong)
            with self.assertRaisesRegex(lab.CompareError, "^restart$"):
                self.verify()

    def test_expired_reenumeration_wait_stops(self):
        self.route.side_effect = lambda _: None if self.enter.called else lab.target._SHARED
        with self.assertRaisesRegex(lab.CompareError, "^restart$"):
            self.verify()
        self.reset.return_value.reset.assert_called_once_with()
        self.esp.read_flash.assert_not_called()


class Topology(unittest.TestCase):
    def setUp(self):
        self.before = Binding("1-1", "1-2", node(1), node(2), node(3))
        self.bus = self.enterContext(patch.object(lab.target, "BUS"))
        self.usb = (self.bus / "1-1").resolve.return_value
        self.usb.name = "1-1"
        self.field = self.enterContext(patch.object(lab.target, "_field"))
        self.enterContext(patch.object(lab.target, "_usb_node", return_value=node(7)))

    def test_tty_must_be_on_the_pinned_bridge(self):
        self.usb.name = self.before.serial_port
        self.field.side_effect = [*lab.ESP32S3.bridge.sysfs] * 3
        with patch.object(lab, "_TTY") as root, patch.object(lab.target, "_node") as build:
            device = (root / "ttyACM8" / "device").resolve.return_value
            device.parent = self.usb
            with self.assertRaises(lab._Stop):
                lab._tty(self.before, Path(SERIAL))
            with patch.object(lab.target, "_usb_node", return_value=self.before._bridge):
                device.parent = Path("/other")
                with self.assertRaises(lab._Stop):
                    lab._tty(self.before, Path(SERIAL))
                build.assert_not_called()
                device.parent = self.usb
                self.assertIs(lab._tty(self.before, Path(SERIAL)), build.return_value)

    def test_native_rom_serial_matches_mac_exactly(self):
        self.field.return_value = MAC.hex(":")
        self.assertEqual(lab._paired(self.before, MAC), node(7))
        for bad in (MAC.hex(), MAC[::-1].hex(":"), MAC.hex(":") + " "):
            self.field.return_value = bad
            with self.assertRaises(lab._Stop):
                lab._paired(self.before, MAC)

    def test_reject_competing_device(self):
        self.bus.iterdir.return_value = [Path("1-1"), Path("2-1")]
        for pair in (lab._ROM, lab.target._SHARED, ("1050", "0410"), *lab.target._REFERENCE):
            self.field.side_effect = [*lab._ROM, *pair]
            with self.assertRaises(lab._Stop):
                lab._route(self.before)
        self.field.side_effect = [*lab._ROM, *lab.ESP32S3.bridge.sysfs]
        self.assertEqual(lab._route(self.before), lab._ROM)
