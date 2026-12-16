# SPDX-License-Identifier: GPL-3.0-only
"""Offline cross-profile checks. Never enumerate real USB, HID, card or serial devices."""

from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from device_profiles import CANOKEY_CORE, COMBINED_LAB, ESP32S3, FIDO, OPENPGP, Profile
from device_profiles.adapters import canokey
from key_overview import firmware, provision, readback
from passkey_lab import target as hid
from usb_checks import CheckFailed, __main__ as usb
from usb_checks.test_usb import AID, SERIAL, device


COMBINED = Profile(ESP32S3, "canokey-combined")  # Hypothetical test fixture only.
UNKNOWN = Profile(ESP32S3, "unknown")
OTHER_BOARD = Profile(replace(ESP32S3, family="other"), OPENPGP.firmware)


class Profiles(unittest.TestCase):
    def test_build_only_profile_needs_no_adapters(self):
        # A fresh interpreter catches accidental eager imports, including
        # transitive imports from other tests in this process.
        subprocess.run([sys.executable, "-IBS", "-c", """
import sys
sys.path.insert(0, sys.argv[1])
sys.modules['device_profiles.adapters'] = None
from device_profiles import CANOKEY_CORE
assert CANOKEY_CORE.board.family == "esp32s3"
assert CANOKEY_CORE.adapter is None
assert not CANOKEY_CORE.supports("openpgp")
""", str(Path(__file__).resolve().parents[1])], check=True)

    def test_board_identity_does_not_confer_firmware_support(self):
        self.assertEqual(OPENPGP.board, FIDO.board)
        self.assertEqual(OPENPGP.board, CANOKEY_CORE.board)
        self.assertEqual(OPENPGP.board.bridge.sysfs, ("1a86", "55d3"))
        self.assertEqual(OPENPGP.adapter.usb.sysfs, ("2e8a", "10ff"))
        self.assertEqual(FIDO.adapter.usb.sysfs, ("2e8a", "10fe"))
        for profile in (CANOKEY_CORE, COMBINED, UNKNOWN, OTHER_BOARD):
            self.assertIsNone(profile.adapter)
            self.assertFalse(profile.supports("openpgp"))
            self.assertFalse(profile.supports("fido2"))
        self.assertTrue(OPENPGP.supports("openpgp"))
        self.assertFalse(OPENPGP.supports("fido2"))
        self.assertTrue(FIDO.supports("fido2"))
        self.assertFalse(FIDO.supports("touch"))
        self.assertFalse(OPENPGP.supports("flash"))

    def test_no_discovery_or_guided_operation_on_other_profiles(self):
        find = self.enterContext(patch.object(usb, "devices"))
        inspect = self.enterContext(patch.object(provision, "inspect_target"))
        prompt = self.enterContext(patch.object(provision, "_ask_pin"))
        bridge = self.enterContext(patch.object(readback, "bridge"))
        for profile in (FIDO, CANOKEY_CORE, COMBINED_LAB, COMBINED, UNKNOWN, OTHER_BOARD):
            with self.assertRaisesRegex(CheckFailed, "unsupported_profile"):
                with usb.target("1-2.3", profile=profile):
                    self.fail("unexpected USB access")
            card = provision.Target("1-2.3", "7", (False,) * 3, b"fixture", profile)
            with self.assertRaisesRegex(provision.ProvisionError, "unsupported"):
                provision.apply(card, 0, True)
            with self.assertRaisesRegex(firmware.FirmwareError, "target"):
                readback.compare(card, "fixture.bin", "/dev/ttyACM9")
        for operation in (find, inspect, prompt, bridge):
            operation.assert_not_called()

    def test_combined_profile_cannot_select_an_oath_target(self):
        self.assertFalse(COMBINED.supports("oath-fixtures"))
        with patch.object(canokey, "_inventory") as scan:
            for profile in (COMBINED, COMBINED_LAB):
                with self.assertRaisesRegex(canokey.TargetError, "unsupported-profile"):
                    canokey.Binding.capture("1-2.3", "1-2.4", profile=profile)
            scan.assert_not_called()

    def test_only_fido_profile_can_inspect_hid(self):
        with patch.object(hid, "_snapshot") as snapshot:
            for profile in (OPENPGP, CANOKEY_CORE, COMBINED_LAB, COMBINED, UNKNOWN, OTHER_BOARD):
                with self.assertRaisesRegex(hid.TargetError, "unsupported-profile"):
                    hid.Target.select("1-2.3", "/dev/hidraw7", profile=profile)
            snapshot.assert_not_called()

    def test_misreported_device_rejected_before_descriptor_or_protocol_access(self):
        fake = Mock()
        self.enterContext(patch.dict(sys.modules, {"usb": fake, "usb.util": fake.util,
                                                  "usb.core": fake.core}))
        candidate = device()
        candidate.idProduct = FIDO.adapter.usb.product
        fake.core.find.return_value = [candidate]
        with self.assertRaisesRegex(CheckFailed, "invalid_usb_identity"), usb.target("1-2.3"):
            self.fail("wrong USB identity")
        fake.core.find.assert_called_once_with(find_all=True, idVendor=0x2E8A, idProduct=0x10FF)
        candidate.get_active_configuration.assert_not_called()
        fake.util.dispose_resources.assert_called_once_with(candidate)

    def test_shared_composite_test_id_never_reaches_openpgp(self):
        fake = Mock()
        self.enterContext(patch.dict(sys.modules, {"usb": fake, "usb.util": fake.util,
                                                  "usb.core": fake.core}))
        candidate = device()
        # Shared in-house test ID only. No distributed device may use this pair.
        candidate.idVendor, candidate.idProduct = 0x1209, 0x0001
        for found, reason in (([candidate], "invalid_usb_identity"),
                              ([candidate, device()], "multiple_targets")):
            fake.core.find.return_value = found
            with self.assertRaisesRegex(CheckFailed, reason), usb.target("1-2.3"):
                self.fail("unexpected card access")
        candidate.get_active_configuration.assert_not_called()

    def test_identity_validation_preserves_reference_formats(self):
        self.assertEqual(OPENPGP.adapter.aid(SERIAL), bytes.fromhex(AID.decode()))
        self.assertTrue(FIDO.adapter.valid_serial(SERIAL.lower()))
        for serial in ("0" * 16, SERIAL.lower(), SERIAL + "\n", SERIAL[:8], None):
            with self.assertRaisesRegex(ValueError, "invalid_usb_identity"):
                OPENPGP.adapter.aid(serial)
