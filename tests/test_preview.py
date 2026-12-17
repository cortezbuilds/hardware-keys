# SPDX-License-Identifier: GPL-3.0-only
"""Offline contract shared by the client, the CLI and the existing lab entry."""

from functools import partial
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtWidgets import QApplication

from hardware_keys import __version__, verification
from hardware_keys.desktop import Preview

ROOT = Path(__file__).resolve().parents[1]


def run_offline(*command, cwd=ROOT, env=None):
    """Keep subprocess output and local paths out of test failure reports."""
    try:
        result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        raise AssertionError("Offline check timed out") from None
    if result.returncode:
        raise AssertionError(f"Offline check exited with status {result.returncode}")
    return result.stdout


class SampleTests(unittest.TestCase):
    def test_exact_message_only(self):
        self.assertTrue(verification.matches_sample("Room B opens at 19:00."))
        for value in ("Room B opens at 19:30.", "", verification.ORIGINAL + "\n"):
            self.assertFalse(verification.matches_sample(value))
        with patch.object(verification, "SIGNATURE", bytes(64)):
            self.assertFalse(verification.matches_sample(verification.ORIGINAL))

    def test_cli_has_no_gui_or_lab_dependency(self):
        check = """import sys
from hardware_keys.__main__ import main
assert main(['--check-sample']) == 0
assert not {'PySide6', 'device_profiles', 'device_health', 'combined_lab',
            'key_overview', 'usb', 'smartcard'} & sys.modules.keys()
"""
        run_offline(sys.executable, "-B", "-c", check)

    def test_self_test_detects_failure_in_either_direction(self):
        from hardware_keys.__main__ import main
        for result in (True, False):
            with patch.object(verification, "matches_sample", return_value=result), \
                    patch("sys.stderr"):
                self.assertEqual(main(["--check-sample"]), 1)

    def test_unknown_hardware_options_are_refused(self):
        from hardware_keys.__main__ import main
        for args in (["--port", "1-1"], ["--profile", "pico-openpgp"],
                     ["--check-sample", "--serial", "dummy"], ["--check"]):
            with self.subTest(args=args), patch("hardware_keys.desktop.launch") as launch:
                with patch("sys.stderr"), self.assertRaises(SystemExit) as stopped:
                    main(args)
                self.assertEqual(stopped.exception.code, 2)
                launch.assert_not_called()


class OverviewTests(unittest.TestCase):
    def test_no_target_launch_needs_no_lab_modules(self):
        check = """import sys
from unittest.mock import patch
sys.modules.update(dict.fromkeys(("device_profiles", "device_health", "combined_lab",
                                  "key_overview.window", "key_overview.combined",
                                  "usb", "smartcard")))
from key_overview import __main__ as lab
with (patch("hardware_keys.desktop.launch", return_value=17) as preview,
      patch.object(lab, "create_window") as hardware):
    assert lab.main() == 17
    preview.assert_called_once_with()
    hardware.assert_not_called()
"""
        run_offline(sys.executable, "-B", "-c", check)

    def test_explicit_lab_arguments(self):
        from key_overview import __main__ as lab

        port = ["--port", "1-1"]
        default = lab.parse(port)
        self.assertEqual((default.profile, default.port), ("pico-openpgp", "1-1"))
        combined = [*port, "--profile", "canokey-combined-lab", "--serial", "dummy",
                    "--uart", "1-2", "--identity-file", "binding"]
        parsed = lab.parse(combined)
        self.assertEqual((parsed.profile, parsed.serial, parsed.uart, parsed.identity_file),
                         ("canokey-combined-lab", "dummy", "1-2", Path("binding")))

        # Removing any option pair must fail before either window is created.
        invalid = [combined[:i] + combined[i + 2:] for i in range(0, len(combined), 2)]
        invalid.extend(([*port, "--profile", "canokey-core"], [*port, "--uart", "1-2"],
                        [*port, "--identity-file", "binding"], ["--por", "1-1"]))
        for args in invalid:
            with (self.subTest(args=args), patch.object(sys, "argv", ["key_overview", *args]),
                  patch("sys.stderr"), patch("hardware_keys.desktop.launch") as preview,
                  patch.object(lab, "create_window") as hardware):
                with self.assertRaises(SystemExit) as stopped:
                    lab.main()
                self.assertEqual(stopped.exception.code, 2)
                preview.assert_not_called()
                hardware.assert_not_called()


class WheelTests(unittest.TestCase):
    def stage_source(self, source, stale):
        # Build from public inputs only. Never reuse the checkout's build products.
        for path in ("pyproject.toml", "setup.py", "LICENSES/GPL-3.0-only.txt"):
            (source / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, source / path)
        ignore = shutil.ignore_patterns("__pycache__", "build", "dist", "*.egg-info", "private")
        for folder in ("hardware_keys", "packaging/linux"):
            shutil.copytree(ROOT / folder, source / folder, ignore=ignore)
        # Leave automatic package discovery something forbidden to pick up.
        for name in ("key_overview", "device_profiles", "combined_lab", "firmware"):
            (source / name).mkdir()
            (source / name / "__init__.py").touch()
        (source / "firmware/example.bin").touch()
        if stale:
            for path in ("key_overview/__init__.py", "hardware_keys/lab.py", "firmware/old.bin"):
                artifact = source / "build/lib" / path
                artifact.parent.mkdir(parents=True, exist_ok=True)
                artifact.touch()

    def check_contents(self, target):
        metadata, = target.glob("hardware_keys-*.dist-info")
        files = {path.relative_to(target).as_posix() for path in target.rglob("*")
                 if path.is_file()}
        expected = {
            "hardware_keys/__init__.py", "hardware_keys/__main__.py",
            "hardware_keys/desktop.py", "hardware_keys/verification.py",
            "bin/hardware-keys", "share/applications/hardware-keys.desktop",
            "share/icons/hicolor/scalable/apps/hardware-keys.svg",
            f"{metadata.name}/licenses/LICENSES/GPL-3.0-only.txt",
        }
        # Standard metadata varies across pip and setuptools versions.
        metadata_files = {f"{metadata.name}/{name}" for name in (
            "INSTALLER", "METADATA", "RECORD", "REQUESTED", "WHEEL",
            "direct_url.json", "entry_points.txt", "top_level.txt")}
        self.assertTrue(files <= expected | metadata_files, "Unexpected installed files")
        self.assertEqual(expected - files, set())

    def test_installed_preview_only(self):
        pip = [sys.executable, "-B", "-m", "pip", "--isolated", "--no-cache-dir",
               "--disable-pip-version-check", "--no-input"]
        for stale in (False, True):
            with self.subTest(stale=stale), TemporaryDirectory() as temp:
                work = Path(temp)
                source, target = work / "source", work / "installed"
                self.stage_source(source, stale)
                env = dict(os.environ, PYTHONPATH=str(target), PYTHONDONTWRITEBYTECODE="1",
                           PYTHONNOUSERSITE="1", PIP_CONFIG_FILE=os.devnull, TMPDIR=temp)

                run = partial(run_offline, cwd=work, env=env)
                run(*pip, "wheel", "--no-build-isolation", "--no-deps", "--no-index", source)
                wheel, = work.glob("hardware_keys-*.whl")
                run(*pip, "install", "--no-deps", "--no-index", "--no-compile",
                    "--target", target, wheel)
                self.check_contents(target)
                launcher = target / "bin/hardware-keys"
                version = run(launcher, "--version").strip()
                self.assertTrue(version == f"Hardware Keys {__version__}".encode())
                output = run(launcher, "--check-sample")
                self.assertTrue(b"Original accepted, edited message rejected" in output)
                shutil.copyfile(__file__, work / "test_preview.py")
                run(sys.executable, "-B", "-m", "unittest",
                    "test_preview.PreviewTests.check_installed_gui")


class PreviewTests(unittest.TestCase):
    def check_installed_gui(self):
        # Invoked only in the isolated install. Let the launcher create and
        # show the real window, then inspect it in place of the blocking loop.
        self.assertEqual(Path(verification.__file__).resolve().parent,
                         Path("installed/hardware_keys").resolve())

        def inspect_window():
            window, = [w for w in QApplication.topLevelWidgets() if w.isVisible()]
            self.assertIsInstance(window, Preview)
            self.check_window(window)
            return 0

        launcher = "installed/bin/hardware-keys"
        with (patch.object(sys, "argv", [launcher]),
              patch.object(QApplication, "exec", side_effect=inspect_window) as loop,
              self.assertRaises(SystemExit) as stopped):
            runpy.run_path(launcher, run_name="__main__")
        loop.assert_called_once_with()
        self.assertEqual(stopped.exception.code, 0)

    def test_change_and_restore_invalidate_the_result(self):
        self.app = QApplication.instance() or QApplication(["offline-test"])
        window = Preview()
        self.addCleanup(window.close)
        self.check_window(window)

    def check_window(self, window):
        self.assertEqual(window.verify.text(), "Verify signature")
        self.assertEqual(window.edit.text(), "Change time")
        self.assertEqual(window.message.text(), verification.ORIGINAL)
        window.verify.click()
        self.assertIn("Signature matches", window.result.text())
        self.assertTrue(window.result.styleSheet())
        window.edit.click()
        self.assertEqual(window.message.text(), verification.EDITED)
        self.assertEqual(window.edit.text(), "Restore original")
        self.assertEqual(window.result.text(), "Message changed. Verify again.")
        self.assertEqual(window.result.styleSheet(), "")
        window.verify.click()
        self.assertIn("Signature mismatch", window.result.text())
        self.assertTrue(window.result.styleSheet())
        window.edit.click()
        self.assertEqual(window.message.text(), verification.ORIGINAL)
        self.assertEqual(window.edit.text(), "Change time")
        self.assertEqual(window.result.text(), "Original restored. Verify again.")
        self.assertEqual(window.result.styleSheet(), "")
        window.verify.click()
        self.assertIn("Signature matches", window.result.text())
