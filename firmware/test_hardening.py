# SPDX-License-Identifier: MPL-2.0
"""Exercise the status and isolation boundary without starting the emulator."""
from contextlib import redirect_stderr, redirect_stdout
import io
from subprocess import CompletedProcess
import sys
import unittest
from unittest.mock import patch

from firmware.hardening import qemu


class EmulatorTests(unittest.TestCase):
    def invoke(self, mode, result, stdout=b""):
        fake = CompletedProcess([], result, stdout, b"private diagnostics")
        output = io.StringIO()
        with patch.object(sys, "argv", ["qemu.py", mode]), redirect_stdout(output), \
                redirect_stderr(output), patch.object(qemu.subprocess, "run", return_value=fake) as run:
            try:
                status = qemu.main()
            except SystemExit as exc:
                status = exc.code
        self.assertNotIn("private", output.getvalue() + str(status))
        return status, run, output.getvalue()

    def test_isolated_container(self):
        for mode in qemu.MODES:
            result, run, _ = self.invoke(mode, 0, b"private\nHK36 finished\n")
            self.assertEqual(result, 0)
            run.assert_called_once()
            args, = run.call_args.args
            self.assertIn("--network=none", args)
            self.assertIn("--pull=never", args)
            self.assertIn("--read-only", args)
            self.assertIn("--cap-drop=ALL", args)
            self.assertIn("--security-opt=no-new-privileges", args)
            self.assertIn("--tmpfs", args)
            self.assertEqual(args[-3:], ("python3", "-B", "-"))
            self.assertFalse(any(arg.startswith(("--device", "--privileged", "--mount",
                                                 "--volume", "-v")) for arg in args))
            self.assertIn(qemu.SDK, (qemu.HERE.parent / "build.py").read_text())

    def test_unresolved_is_never_success(self):
        for code in (21, 22, 23):
            for mode in ("encrypted", "combined"):
                status, _, text = self.invoke(mode, code, f"private\nHK36 restart {code}\n".encode())
                self.assertEqual(status, 2)
                self.assertIn("UNRESOLVED", text)
                self.assertNotIn("passed", text)
            self.assertNotEqual(self.invoke("signed", code)[0], 0)
            self.assertNotEqual(self.invoke("combined", code)[0], 2)

    def test_unverified_comparison_image_never_runs(self):
        with patch.object(sys, "argv", ["qemu.py", "signed", "--comparison"]), \
                patch.object(sys, "stdin") as stdin, patch.object(qemu.subprocess, "run") as run:
            stdin.buffer.read.return_value = b"untrusted"
            with self.assertRaises(SystemExit):
                qemu.main()
            run.assert_not_called()

    def test_no_arbitrary_arguments(self):
        status, run, _ = self.invoke("unrecognized", 0)
        self.assertNotEqual(status, 0)
        run.assert_not_called()

    def test_missing_result_or_subprocess_failure(self):
        for result, stdout in [(0, b""), (0, b"private"), (0, b"HK36 finished\nprivate\n"),
                               (1, b"HK36 finished\n"), (125, b"private")]:
            status, _, text = self.invoke("signed", result, stdout)
            self.assertNotEqual(status, 0)
            self.assertNotIn("passed", text)
