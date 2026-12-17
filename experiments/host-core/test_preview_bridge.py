# SPDX-License-Identifier: GPL-3.0-only
"""Opt-in Linux experiment. Only the test process swaps the preview verifier."""

import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import call, patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtWidgets import QApplication

from hardware_keys import verification
from hardware_keys.__main__ import main
from hardware_keys.desktop import Preview


CRATE = Path(__file__).resolve().parent
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", CRATE / "target")).resolve()
VERIFIER = TARGET / "release" / "host-core"


def rust_matches_sample(message):
    """Keep process failures distinct from a cryptographic mismatch."""
    result = subprocess.run(
        [VERIFIER, "verify-sample"],
        input=message.encode("utf-8"),
        capture_output=True,
        timeout=5,
    )
    if result.returncode not in (0, 1) or result.stdout or result.stderr:
        raise RuntimeError("Unexpected verifier response")
    return result.returncode == 0


class PreviewBridge(unittest.TestCase):
    def test_exact_bytes_across_process_boundary(self):
        source = CRATE.parents[1] / "contracts" / "host" / "cases.json"
        for case in json.loads(source.read_text(encoding="utf-8"))["signatures"]:
            with self.subTest(case=case["id"]):
                self.assertIs(rust_matches_sample(case["message"]), case["matches"])

    def test_process_errors_do_not_become_verification_results(self):
        with self.assertRaises(RuntimeError):
            rust_matches_sample("x" * 4097)
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("verify", 5)):
            with self.assertRaises(subprocess.TimeoutExpired):
                rust_matches_sample(verification.ORIGINAL)

    def test_cli_and_qt_use_the_same_verifier(self):
        app = QApplication.instance() or QApplication([])
        window = Preview()
        self.addCleanup(window.close)
        with patch.object(verification, "matches_sample", wraps=rust_matches_sample) as verify:
            self.assertEqual(main(["--check-sample"]), 0)
            for expected in ("Signature matches", "Signature mismatch", "Signature matches"):
                window.verify.click()
                app.processEvents()
                self.assertIn(expected, window.result.text())
                window.edit.click()
                self.assertIn("Verify again", window.result.text())
            original = call(verification.ORIGINAL)
            edited = call(verification.EDITED)
            self.assertEqual(verify.call_args_list, [original, edited, original, edited, original])
