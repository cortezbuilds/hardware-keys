# SPDX-License-Identifier: MPL-2.0
"""Exercise the OATH source gates with temporary data and no build tools."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from oath import build_lab as lab


def sha(data):
    return hashlib.sha256(data).hexdigest()


class LabBuildTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.core = self.base / "core"
        self.core.mkdir()
        (self.core / "other.h").write_bytes(b"fixture")
        self.pins = {"other.h": sha(b"fixture")}

    def test_patch_cannot_change_another_source(self):
        lab.verify_core(self.core, self.pins)
        (self.core / "other.h").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            lab.verify_core(self.core, self.pins)

    def test_untracked_source_or_link_fails(self):
        extra = self.core / "extra.c"
        extra.write_bytes(b"")
        with self.assertRaises(ValueError):
            lab.verify_core(self.core, self.pins)
        extra.unlink()
        extra.symlink_to(self.core / "other.h")
        with self.assertRaises(ValueError):
            lab.verify_core(self.core, self.pins)

    def test_registry_manifest_and_selected_file_must_both_match(self):
        registry = self.base / "espressif__tinyusb"
        (registry / "src").mkdir(parents=True)
        payload = registry / "src/test.c"
        payload.write_bytes(b"unit")
        (registry / "unused.c").write_bytes(b"ignored")
        data = {"algorithm": "sha256", "files": [
            {"path": "src/test.c", "hash": sha(b"unit")},
            {"path": "unused.c", "hash": sha(b"ignored")}]}
        manifest = registry / "CHECKSUMS.json"
        manifest.write_text(json.dumps(data))
        pins = {"components": {"tinyusb": {"checksums": sha(manifest.read_bytes())}}}
        with patch.object(lab.base, "read_json",
                          side_effect=lambda path: pins if path.name == "inputs.json"
                          else json.loads(path.read_bytes())):
            lab.stage_usb(self.base, self.base / "ok")
            staged = self.base / "ok/components/tinyusb"
            self.assertEqual((staged / "src/test.c").read_bytes(), b"unit")
            self.assertFalse((staged / "unused.c").exists())
            payload.write_bytes(b"wrong")
            with self.assertRaisesRegex(ValueError, "source digest"):
                lab.stage_usb(self.base, self.base / "bad-unit")
            payload.write_bytes(b"unit")
            manifest.write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "source digest"):
                lab.stage_usb(self.base, self.base / "bad-manifest")

    def test_unexpected_flash_range(self):
        (self.base / "flash_args").write_text("\n".join((*lab.LAYOUT, "0x200000 other.bin")))
        with self.assertRaisesRegex(ValueError, "image map"):
            lab.inspect(self.base)
