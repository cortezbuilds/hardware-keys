"""Exercise the serial worker and the GUI handoff entirely in memory."""

from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from key_overview import firmware as fw, provision, readback as rb
from key_overview.test_firmware import image

SERIAL = "/dev/ttyACM9"
BRIDGE = ["1-1", "5", 321]
BEFORE = ["2-1", "7", "060504030201AABB"]
AFTER = ["2-1", "8", BEFORE[2]]
RANGES = [(0, 22480), (0x8000, 3072), (0x20000, 571360)]


class RomTests(unittest.TestCase):
    def setUp(self):
        # Deliberately omit stub, erase, write and eFuse commands from both fakes.
        self.esp = SimpleNamespace(
            connect=Mock(), get_chip_id=Mock(return_value=9),
            secure_download_mode=False, sync_stub_detected=False,
            get_secure_boot_enabled=Mock(return_value=False),
            get_flash_encryption_enabled=Mock(return_value=False),
            read_mac=Mock(return_value=bytes(range(1, 7))),
            change_baud=Mock())
        self.rom = Mock(return_value=nullcontext(self.esp))
        self.api = SimpleNamespace(
            __version__="5.7.0", attach_flash=Mock(), ESPLoader=Mock(),
            detect_flash_size=Mock(return_value="16MB"), read_flash=Mock())
        self.enterContext(patch.dict("sys.modules", {
            "esptool": self.api,
            "esptool.targets.esp32s3": SimpleNamespace(ESP32S3ROM=self.rom),
        }))
        self.enterContext(patch.object(rb, "time", Mock(monotonic=Mock(side_effect=range(500)))))
        self.native = self.enterContext(patch.object(rb, "native"))
        self.bridge = self.enterContext(patch.object(rb, "bridge", return_value=BRIDGE))

        self.blocks = [bytes(22480), bytes(3072), image()]
        self.source = self.enterContext(patch.object(fw, "_read", return_value=self.blocks[2]))
        self.enterContext(patch.object(fw, "DIGEST", sha256(self.blocks[2]).hexdigest()))
        # Substitute only the digests, so a change to the actual addresses fails.
        parts = tuple((start, length, sha256(data).hexdigest())
                      for (start, length, _), data in zip(rb.PARTS, self.blocks))
        self.enterContext(patch.object(rb, "PARTS", parts))

    def worker(self, after=AFTER, blocks=None):
        self.native.side_effect = [BEFORE, None, None, None, None, after]
        self.api.read_flash.side_effect = self.blocks if blocks is None else blocks
        rb._run("image.bin", SERIAL, BRIDGE, BEFORE)

    def test_only_three_public_images_in_rom(self):
        self.worker()
        self.rom.assert_called_once_with(SERIAL)
        self.esp.connect.assert_called_once_with(attempts=1, warnings=False)
        self.api.attach_flash.assert_called_once_with(self.esp)
        self.assertEqual(self.api.read_flash.call_args_list, [
            call(self.esp, start, size, flash_size="16MB", no_progress=True)
            for start, size in RANGES])
        self.api.ESPLoader.hard_reset.assert_called_once_with(self.esp)

    def test_reverify_and_simulate_before_opening_serial(self):
        self.source.return_value = image({300: 1})
        with self.assertRaisesRegex(fw.FirmwareError, "^digest$"):
            self.worker()
        self.source.return_value = self.blocks[2]
        with patch.object(fw, "_program"), self.assertRaisesRegex(fw.FirmwareError, "^readback$"):
            self.worker()
        self.rom.assert_not_called()

    def test_reject_dependency_or_changed_bridge_before_connect(self):
        with patch.object(self.api, "__version__", "unknown"), self.assertRaisesRegex(
                fw.FirmwareError, "^dependency$"):
            self.worker()
        self.bridge.return_value = [*BRIDGE[:2], 999]
        with self.assertRaisesRegex(fw.FirmwareError, "^target$"):
            self.worker()
        self.rom.assert_not_called()

    def test_rom_guards_stop_before_any_flash_read(self):
        for field, value in (("get_chip_id", Mock(return_value=8)),
                             ("secure_download_mode", True), ("sync_stub_detected", True),
                             ("get_secure_boot_enabled", Mock(return_value=True)),
                             ("get_flash_encryption_enabled", Mock(return_value=True)),
                             ("read_mac", Mock(return_value=bytes(range(6))))):
            with self.subTest(field=field), patch.object(self.esp, field, value):
                self.api.ESPLoader.hard_reset.reset_mock()
                with self.assertRaisesRegex(fw.FirmwareError, "^target$"):
                    self.worker()
                self.api.ESPLoader.hard_reset.assert_called_once_with(self.esp)
        self.api.detect_flash_size.return_value = "8MB"
        with self.assertRaisesRegex(fw.FirmwareError, "^layout$"):
            self.worker()
        self.api.read_flash.assert_not_called()

    def test_bad_image_halts_at_first_mismatch_and_resets(self):
        for i, code in enumerate(("layout", "layout", "installed")):
            with self.subTest(index=i):
                blocks = self.blocks.copy()
                blocks[i] = b"!" + blocks[i][1:]
                self.api.read_flash.reset_mock()
                self.api.ESPLoader.hard_reset.reset_mock()
                with self.assertRaisesRegex(fw.FirmwareError, f"^{code}$"):
                    self.worker(blocks=blocks)
                self.assertEqual(self.api.read_flash.call_count, i + 1)
                self.api.ESPLoader.hard_reset.assert_called_once_with(self.esp)

    def test_connection_failure_uses_plain_bridge_reset(self):
        self.esp.connect.side_effect = OSError()
        with self.assertRaises(OSError):
            self.worker()
        self.api.ESPLoader.hard_reset.assert_called_once_with(self.esp)
        self.api.read_flash.assert_not_called()

    def test_read_exception_still_resets(self):
        with self.assertRaises(OSError):
            self.worker(blocks=[OSError()])
        self.api.ESPLoader.hard_reset.assert_called_once_with(self.esp)

    def test_lost_bridge_during_read_prevents_next_read(self):
        self.bridge.side_effect = [BRIDGE, BRIDGE, BRIDGE, None]
        with self.assertRaises(fw.FirmwareError):
            self.worker()
        self.api.read_flash.assert_called_once()
        self.api.ESPLoader.hard_reset.assert_called_once_with(self.esp)

    def test_missing_usb_transition_prevents_reads(self):
        self.native.return_value = BEFORE
        with self.assertRaisesRegex(fw.FirmwareError, "^restart$"):
            rb._compare_rom(self.esp, self.api, SERIAL, BRIDGE, BEFORE)
        self.api.read_flash.assert_not_called()
        self.api.ESPLoader.hard_reset.assert_called_once_with(self.esp)

    def test_new_enumeration_must_match_native_port_and_full_serial(self):
        for after in (BEFORE, ["2-2", "8", BEFORE[2]], ["2-1", "8", "060504030201AABC"]):
            with self.subTest(after=after), self.assertRaisesRegex(fw.FirmwareError, "^restart$"):
                self.worker(after)


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.card = provision.Target(*BEFORE[:2], (False,) * 3, b"binding")
        self.restored = replace(self.card, devnum=AFTER[1])
        self.inspect = self.enterContext(patch.object(provision, "inspect_target"))
        self.enterContext(patch.object(rb, "time", Mock()))
        self.enterContext(patch.object(rb, "bridge", return_value=BRIDGE))
        self.native = self.enterContext(patch.object(rb, "native", side_effect=[BEFORE, AFTER]))
        self.process = self.enterContext(patch.object(rb.subprocess, "run"))
        self.process.return_value.returncode = 0

    def compare(self):
        rb.compare(self.card, "private.bin", SERIAL)

    def test_worker_is_quiet_and_pcsc_can_lag(self):
        self.inspect.side_effect = [self.card, provision.ProvisionError("target"), self.restored]
        self.compare()
        self.assertEqual(self.inspect.call_args_list, [
            call(*BEFORE[:2]), call(*AFTER[:2]), call(*AFTER[:2])])
        args, kwargs = self.process.call_args
        self.assertNotIn("private.bin", args[0])
        self.assertEqual(json.loads(kwargs["input"]), ["private.bin", SERIAL, BRIDGE, BEFORE])
        self.assertEqual(kwargs["stdout"], rb.subprocess.DEVNULL)
        self.assertEqual(kwargs["stderr"], rb.subprocess.DEVNULL)

    def test_stale_selection_never_launches_worker(self):
        self.inspect.return_value = self.card
        self.native.side_effect = [AFTER]
        with self.assertRaisesRegex(fw.FirmwareError, "^target$"):
            self.compare()
        self.process.assert_not_called()

    def test_worker_failure_is_sanitized_and_never_retried(self):
        self.inspect.return_value = self.card
        self.process.return_value.returncode = -9
        with self.assertRaisesRegex(fw.FirmwareError, "^serial$"):
            self.compare()
        self.process.assert_called_once()
        self.inspect.assert_called_once()

    def test_changed_card_or_touch_policy_rejected_after_restart(self):
        for changed in (replace(self.restored, _binding=b"different"),
                        replace(self.restored, touch=(True, False, False))):
            self.native.side_effect = [BEFORE, AFTER]
            self.inspect.side_effect = [self.card, changed]
            with self.assertRaisesRegex(fw.FirmwareError, "^restart$"):
                self.compare()


if __name__ == "__main__":
    unittest.main()
