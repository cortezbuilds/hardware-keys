# SPDX-License-Identifier: MPL-2.0
"""Negative checks for Phase C staging. No container, checkout or device."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "combined"))
import inputs
import measure


class MeasurementTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.wheels = self.root / "download"
        self.wheels.mkdir()
        (self.root / "requirements.txt").write_text(
            "example==1 --hash=sha256:e3b0c44298fc1c149afbf4c8996fb924"
            "27ae41e4649b934ca495991b7852b855\n")

    def test_digest_binds_both_paths_and_contents(self):
        p = self.root / "unit.c"
        p.touch()
        initial = inputs.digest(self.root)
        p.rename(self.root / "extra.c")
        self.assertNotEqual(inputs.digest(self.root), initial)
        (self.root / "extra.c").rename(p)
        p.write_text("changed")
        self.assertNotEqual(inputs.digest(self.root), initial)
        (self.root / "alias").symlink_to(p)
        with self.assertRaisesRegex(ValueError, "symlink"):
            inputs.digest(self.root)

    def test_wheels_must_match_exactly_once(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            measure.stage_wheels(self.wheels, self.root)
        a = self.wheels / "one.whl"
        a.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            measure.stage_wheels(self.wheels, self.root)
        a.write_bytes(b"")
        (self.wheels / "two.whl").touch()
        with self.assertRaisesRegex(ValueError, "unexpected"):
            measure.stage_wheels(self.wheels, self.root)

    def test_compiler_plan_covers_defines_and_sources(self):
        command = {"command": "cc -Os -c unit.c", "file": "unit.c", "directory": "/work"}
        digest = measure.plan_digest([command])
        for change in ({"command": "cc -Os -DTEST -c unit.c"}, {"file": "other.c"},
                       {"directory": "/elsewhere"}):
            self.assertNotEqual(measure.plan_digest([command | change]), digest)
