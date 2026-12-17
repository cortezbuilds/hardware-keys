# SPDX-License-Identifier: GPL-3.0-only
"""An explicit choice is required. No USB, card or serial operations."""
from contextlib import redirect_stderr
from dataclasses import replace
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from device_profiles import CANOKEY_CORE, COMBINED_LAB, FIDO, OPENPGP, OATH_LAB
from device_profiles.adapters.combined import CombinedLab, Target, TargetError, _unique_bridge
from key_overview import __main__ as desktop


class Profiles(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root / "synthetic"
        self.path.write_bytes(b"ab" * 32)
        self.path.chmod(0o600)
        self.args = ("2-3", "2-4", "/dev/ttyACM9", self.path)

    def test_only_reviewed_pair_and_capabilities(self):
        self.assertIs(COMBINED_LAB.adapter, CombinedLab)
        self.assertEqual(COMBINED_LAB.adapter.capabilities,
                         frozenset({"combined-overview", "combined-compare"}))
        for cap in ("touch", "flash", "firmware-compare", "oath-fixtures", "openpgp", "fido2"):
            self.assertFalse(COMBINED_LAB.supports(cap))
        wrong = replace(COMBINED_LAB, board=replace(COMBINED_LAB.board, family="other"))
        for profile in (CANOKEY_CORE, FIDO, OPENPGP, OATH_LAB, wrong):
            with self.assertRaises(TargetError):
                Target.load(*self.args, profile=profile)
            self.assertFalse(profile.supports("combined-overview"))

    def test_invalid_topology_or_unsafe_private_record(self):
        target = Target.load(*self.args)
        self.assertNotIn("ttyACM", repr(target))
        self.assertEqual(target.rom_digest, b"\xab" * 32)
        for index, wrong in enumerate(("../2-3", "2-3", "/dev/ttyUSB0", "relative")):
            args = list(self.args)
            args[index] = wrong
            with self.assertRaises(TargetError):
                Target.load(*args)
        self.path.chmod(0o644)
        with self.assertRaises(TargetError):
            Target.load(*self.args)
        self.path.chmod(0o600)
        self.path.write_bytes(b"00" * 32)
        with self.assertRaises(TargetError):
            Target.load(*self.args)

    def test_identity_metadata_precedes_open(self):
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        with patch("builtins.open") as read, self.assertRaises(TargetError):
            Target.load(*self.args)
        read.assert_not_called()

    def test_duplicate_accessible_bridge(self):
        first = Path("/dev/ttyACM9")
        entries = [Path("/sys/class/tty/ttyACM8"), Path("/sys/class/tty/ttyACM9")]
        with patch.object(Path, "glob", return_value=entries), \
                patch.object(Path, "resolve", return_value=self.path), \
                patch.object(Path, "read_text", side_effect=COMBINED_LAB.board.bridge.sysfs), \
                patch("os.access", return_value=False) as access:
            _unique_bridge(first)
            access.return_value = True
            with self.assertRaises(TargetError):
                _unique_bridge(first)

    def test_cli_no_guess_or_fallback(self):
        flags = ["--port", "2-3", "--serial", "/dev/ttyACM9", "--uart", "2-4",
                 "--identity-file", str(self.path)]
        explicit = ["--profile", COMBINED_LAB.firmware]
        with redirect_stderr(io.StringIO()), patch("key_overview.window.Overview") as reference:
            for args in (flags, explicit + flags[:-2], explicit + flags[0:2],
                         ["--profile", "canokey-core"] + flags):
                with self.assertRaises(SystemExit):
                    desktop.parse(args)
            with patch("key_overview.combined.CombinedOverview") as combined:
                desktop.create_window(desktop.parse(explicit + flags))
                combined.assert_called_once()
                reference.assert_not_called()
                desktop.create_window(desktop.parse(flags[:2]))
                reference.assert_called_once_with("2-3", None)
