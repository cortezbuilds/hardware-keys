# SPDX-License-Identifier: MPL-2.0
"""Negative and positive checks using only temporary files and synthetic build data."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import build


def commands():
    defines = " ".join("-D" + key + "=0" for key in build.DISABLED)
    return [{"file": "/project/" + name, "command": f"cc {defines} -c /project/{name}"}
            for name in sorted(build.SOURCES | build.GENERATED)]


class InputTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.core = self.base / "upstream"
        self.core.mkdir()
        (self.core / "source.h").write_bytes(b"fixture")
        self.digest = hashlib.sha256(b"fixture").hexdigest()
        self.dest = self.base / "dest"

    def test_digest_and_copy(self):
        build.copy_input(self.core, self.dest, "source.h", self.digest)
        self.assertEqual((self.dest / "source.h").read_bytes(), b"fixture")
        with self.assertRaises(FileExistsError):
            build.copy_input(self.core, self.dest, "source.h", self.digest)

    def test_changed_input(self):
        (self.core / "source.h").write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "digest"):
            build.copy_input(self.core, self.dest, "source.h", self.digest)
        self.assertFalse(self.dest.exists())

    def test_no_traversal_or_symlinks(self):
        (self.core / "alias.h").symlink_to(self.core / "source.h")
        for path in ["alias.h", "../upstream/source.h", str(self.core / "source.h")]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                build.copy_input(self.core, self.dest, path)
        self.assertFalse(self.dest.exists())

    def test_only_reviewed_inputs(self):
        lock = {"repositories": {}, "sha256": {"pico-keys-sdk/src/extra.c": self.digest}}
        with patch.object(build, "read_json", return_value=lock), self.assertRaisesRegex(
                ValueError, "unexpected upstream input"):
            build.stage(self.core, self.dest)
        self.assertFalse((self.dest / "core").exists())

    def test_revisions_and_gitlinks(self):
        lock = {"littlefs": {"revision": "a" * 40}}
        link = "160000 commit " + "a" * 40 + "\tlittlefs"
        with patch.object(build, "git", side_effect=[link, "a" * 40]):
            build.revisions(self.core, lock)
        for replies in [[""], [link, "b" * 40]]:
            with patch.object(build, "git", side_effect=replies), self.assertRaises(ValueError):
                build.revisions(self.core, lock)

    def test_compiler_override_breaks_pin(self):
        folder = self.base / "build"
        folder.mkdir()
        db = folder / "compile_commands.json"
        original = commands()
        db.write_text(json.dumps(original))
        pin = hashlib.sha256(db.read_bytes()).hexdigest()
        with patch.dict(build.DATABASES, {"build": pin}):
            build.check_database(folder)
            for flag in ["-D TEST", '"-DTEST"', "-include private.h", "@overrides"]:
                changed = commands()
                changed[0]["command"] += " " + flag
                db.write_text(json.dumps(changed))
                with self.assertRaisesRegex(ValueError, "compiler plan"):
                    build.check_database(folder)


class EvidenceTests(unittest.TestCase):
    def test_config(self):
        build.check_config(build.CONFIG)
        for key in build.CONFIG:
            incomplete = build.CONFIG.copy()
            del incomplete[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                build.check_config(incomplete)
        for key in ("EFUSE_VIRTUAL_KEEP_IN_FLASH", "SECURE_BOOT", "ESP_COREDUMP_ENABLE_TO_UART",
                    "ESP_COREDUMP_ENABLE_TO_FLASH", "SECURE_FLASH_ENC_ENABLED"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                build.check_config({**build.CONFIG, key: True})

    def test_command_set(self):
        build.check_commands(commands())
        for new in [commands()[1:], commands() * 2,
                    commands() + [{"file": "/project/extra.c", "command": "cc extra.c"}]]:
            with self.assertRaises(ValueError):
                build.check_commands(new)

    def test_reference_dependency_and_unsafe_flags(self):
        for flag in ["-I/pico-keys-sdk", "-DDEBUG_OUTPUT", "-DBYPASS_USER_PRESENCE",
                     "-DENABLE_IFACE_CCID=1", "-DTEST"]:
            changed = commands()
            row = next(r for r in changed if r["file"].endswith("probe.c"))
            row["command"] += " " + flag
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                build.check_commands(changed)

    def test_link_evidence(self):
        with TemporaryDirectory() as tmp, patch.object(build, "check_database"), patch.object(
                build, "check_config"), patch.object(build, "read_json"):
            folder = Path(tmp)
            for symbols in [build.SYMBOLS - {"build_capdu"}, build.SYMBOLS | {"device_loop"}]:
                (folder / "symbols").write_text("\n".join(symbols))
                with self.assertRaises(ValueError):
                    build.inspect(folder)

    def test_output_must_match_each_other_and_reference(self):
        expected = build.read_json(build.ROOT / "expected.json")
        self.assertEqual(set(expected), set(build.OUTPUTS))
        build.compare(expected, expected, expected)
        for name in build.OUTPUTS:
            bad = {**expected, name: {"bytes": 0, "sha256": "0" * 64}}
            with self.assertRaisesRegex(ValueError, "outputs differ"):
                build.compare(expected, bad, expected)
            with self.assertRaisesRegex(ValueError, "reviewed reference"):
                build.compare(bad, bad, expected)
