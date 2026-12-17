# SPDX-License-Identifier: GPL-3.0-only
"""Exercise local staging with inert fixture files."""

import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import package_demo


class PackageDemo(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).absolute()
        self.crate = self.root / "experiments" / "host-core"
        self.dest = self.root / "demo"
        self.binary = self.crate / "target" / "release" / "host-session"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"mock release")
        self.binary.chmod(0o700)
        (self.crate / "demo.py").write_bytes(b"demo")
        (self.crate / "qt_session.py").write_bytes(b"ui")
        (self.crate / "extra").touch()
        (self.root / "LICENSES").mkdir()
        (self.root / "LICENSES" / "GPL-3.0-only.txt").write_bytes(b"license")
        self.enterContext(patch.object(package_demo, "CRATE", self.crate))
        self.enterContext(patch.dict(os.environ, {}, clear=True))

    def test_private_contents(self):
        package_demo.stage(self.dest)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o700)
        contents = {
            p.name: (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
            for p in self.dest.iterdir()
        }
        self.assertEqual(contents, {
            "host-session": (b"mock release", 0o700),
            "demo.py": (b"demo", 0o600),
            "qt_session.py": (b"ui", 0o600),
            "COPYING": (b"license", 0o600),
        })

    def test_external_target(self):
        target = self.root / "build"
        (target / "release").mkdir(parents=True)
        binary = target / "release" / "host-session"
        binary.write_bytes(b"alternate")
        binary.chmod(0o700)
        os.environ["CARGO_TARGET_DIR"] = str(target)
        package_demo.stage(self.dest)
        self.assertEqual((self.dest / "host-session").read_bytes(), b"alternate")

    def test_existing_destination_untouched(self):
        self.dest.mkdir()
        (self.dest / "demo.py").write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            package_demo.stage(self.dest)
        self.assertEqual((self.dest / "demo.py").read_bytes(), b"keep")

    def assert_rejected(self):
        with self.assertRaises((ValueError, OSError)):
            package_demo.stage(self.dest)
        self.assertFalse(self.dest.exists())

    def test_linked_destination_parent(self):
        link = self.root / "link"
        link.symlink_to(self.crate)
        self.dest = link / "demo"
        self.assert_rejected()
        self.assertTrue(link.is_symlink())

    def test_invalid_binary(self):
        self.binary.chmod(0o600)
        self.assert_rejected()
        self.binary.unlink()
        self.assert_rejected()
        self.binary.mkdir()
        self.assert_rejected()

    def test_linked_inputs(self):
        original = self.binary.rename(self.binary.with_name("original"))
        self.binary.symlink_to(original)
        self.assert_rejected()
        self.binary.unlink()
        original.rename(self.binary)
        ui = self.crate / "qt_session.py"
        ui.unlink()
        ui.symlink_to(self.crate / "demo.py")
        self.assert_rejected()

    def test_copy_failure_removes_partial_output(self):
        with patch("package_demo.shutil.copyfileobj", side_effect=OSError):
            self.assert_rejected()
