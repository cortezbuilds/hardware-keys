"""Offline checks with a synthetic image. No device, display or lab files needed."""

from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from key_overview import firmware as fw


def image(changes=None):
    raw = bytearray(fw.SIZE - 32)
    raw[:4] = b"\xe9\x06\x02\x2f"
    raw[12] = 9
    raw[23] = 1
    for index, value in (changes or {}).items():
        raw[index] = value
    return bytes(raw) + sha256(raw).digest()


class FirmwareTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "app.bin"
        self.data = image()
        self.path.write_bytes(self.data)
        self.enterContext(patch.object(fw, "DIGEST", sha256(self.data).hexdigest()))

    def rejects(self, code, function, *args):
        with self.assertRaises(fw.FirmwareError) as caught:
            function(*args)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_simulation_uses_verified_snapshot_and_erases_only_required_sectors(self):
        data = fw.verify(self.path, "ESP32-S3")
        self.assertIs(type(data), bytes)
        self.assertEqual(data, self.data)
        self.path.write_bytes(b"replaced")
        program = fw._program
        with patch.object(fw, "_program", wraps=program) as write:
            self.assertIsNone(fw.simulate(data, fw.TARGET))
        write.assert_called_once()
        flash, _ = write.call_args.args
        self.assertEqual(len(flash), 0x400000)
        self.assertEqual(flash[0x20000:0xAB7E0], self.data)
        self.assertEqual(flash[0xAB7E0:0xAC000], b"\xff" * 0x820)
        self.assertEqual(self.path.read_bytes(), b"replaced")

    def test_wrong_target_prevents_read_and_programming(self):
        with patch.object(fw, "_read") as read, patch.object(fw, "_program") as write:
            for target in ("", "ESP32", "ESP32-S2", "ESP32-S3 "):
                self.rejects("target", fw.verify, self.path, target)
                self.rejects("target", fw.simulate, self.data, target)
            read.assert_not_called()
            write.assert_not_called()

    def test_invalid_headers_even_if_pinned(self):
        for index in (0, 2, 3, 12, 13, 23):
            with self.subTest(index=index):
                bad = image({index: self.data[index] ^ 1})
                self.path.write_bytes(bad)
                with patch.object(fw, "DIGEST", sha256(bad).hexdigest()):
                    self.rejects("header", fw.verify, self.path, fw.TARGET)

    def test_altered_image_with_recomputed_internal_and_adjacent_hashes(self):
        bad = image({500: 1})
        self.path.write_bytes(bad)
        self.path.with_suffix(".sha256").write_text(sha256(bad).hexdigest())
        self.rejects("digest", fw.verify, self.path, fw.TARGET)
        with patch.object(fw, "_program") as write:
            self.rejects("digest", fw.simulate, bad, fw.TARGET)
            write.assert_not_called()

    def test_embedded_hash(self):
        bad = self.data[:-1] + bytes([self.data[-1] ^ 1])
        with patch.object(fw, "DIGEST", sha256(bad).hexdigest()):
            self.rejects("digest", fw.simulate, bad, fw.TARGET)

    def test_invalid_sizes_and_mutable_inputs(self):
        for data in (b"", self.data[:-1], self.data + b"\x00"):
            self.path.write_bytes(data)
            self.rejects("size", fw.verify, self.path, fw.TARGET)
            self.rejects("size", fw.simulate, data, fw.TARGET)
        self.rejects("size", fw.simulate, bytearray(self.data), fw.TARGET)

    def test_reject_links_missing_and_special_files(self):
        shortcut = self.root / "shortcut"
        shortcut.symlink_to(self.path)
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        pipe = self.root / "pipe"
        os.mkfifo(pipe)
        for path in (shortcut, alias / self.path.name, self.root, pipe, self.root / "missing"):
            with self.subTest(name=path.name):
                self.rejects("file", fw.verify, path, fw.TARGET)
        (self.root / "duplicate").hardlink_to(self.path)
        self.rejects("file", fw.verify, self.path, fw.TARGET)

    def test_refuse_wrong_offset_partition_overflow_or_excess_erase(self):
        for field, value in (("OFFSET", 0), ("FACTORY_END", 0xA0000),
                             ("ERASE_END", 0xAD000), ("ERASE_END", 0xAB000)):
            with self.subTest(field=field, value=value), patch.object(fw, field, value):
                self.rejects("layout", fw.simulate, self.data, fw.TARGET)

    def test_readback_covers_prefix_app_erase_padding_and_storage(self):
        program = fw._program
        for offset in (0, 0x8000, 0x20000, 0xABFFF, 0xAC000, 0x200000, 0x3FFFFF):
            def corrupt(flash, data):
                program(flash, data)
                flash[offset] ^= 1

            with self.subTest(offset=offset), patch.object(fw, "_program", corrupt):
                self.rejects("readback", fw.simulate, self.data, fw.TARGET)


if __name__ == "__main__":
    unittest.main()
