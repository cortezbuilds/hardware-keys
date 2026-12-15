"""Supervised desktop flows on synthetic cards and local application fixtures."""

import os
from hashlib import sha256
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel

from key_overview import firmware, provision, window
from key_overview.test_firmware import image
from key_overview.test_window import fixture


class GuideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["desktop-test"])

    def setUp(self):
        self.target = provision.Target("1-2", "7", (False, True, False), b"hidden")
        self.usb = self.enterContext(patch.object(window, "topology", return_value=[("1-2", "7")]))
        self.report = self.enterContext(patch.object(window, "report", return_value=fixture()))
        self.inspect = self.enterContext(patch.object(provision, "inspect_target", return_value=self.target))
        self.apply = self.enterContext(patch.object(provision, "apply"))
        self.compare = self.enterContext(patch("key_overview.readback.compare"))
        self.ui = window.Overview("1-2", "/dev/ttyACM9")
        self.ui.show()
        self.addCleanup(self.close)
        self.wait(self.ui.worker)

    def close(self):
        if self.ui.guide:
            self.ui.guide.reject()
        self.wait(self.ui.worker)
        self.ui.close()

    def wait(self, job):
        self.assertTrue(job.wait(3000))
        QTest.qWait(20)

    def click(self, button):
        QTest.mouseClick(button, Qt.LeftButton)
        if self.ui.guide and self.ui.guide.job:
            self.wait(self.ui.guide.job)

    def open(self, firmware=False):
        self.click(self.ui.firmware if firmware else self.ui.provision)
        guide = self.ui.guide
        self.assertFalse(guide.primary.isEnabled())
        self.inspect.assert_not_called()
        self.click(guide.select)
        self.inspect.assert_called_once_with("1-2", "7")
        self.assertFalse(guide.primary.isEnabled())
        return guide

    def test_select_preview_cancel(self):
        guide = self.open()
        self.click(guide.roles.button(1))
        self.assertIn("Decryption", guide.note.text())
        self.assertIn("On → Off", guide.note.text())
        self.assertIn("wrong PIN", guide.note.text())
        self.assertTrue(guide.primary.isEnabled())
        self.click(guide.cancel)
        self.assertIsNone(self.ui.guide)
        self.apply.assert_not_called()

    def test_apply_requires_selected_role_and_explicit_confirmation(self):
        guide = self.open()
        self.click(guide.roles.button(0))
        self.assertIn("Off → On", guide.note.text())
        self.apply.assert_not_called()
        self.click(guide.primary)
        self.apply.assert_called_once_with(self.target, 0, True)
        self.assertIn("Signing touch is on", guide.note.text())
        self.assertFalse(guide.primary.isVisible())

    def test_reconnected_card_invalidates_preview(self):
        guide = self.open()
        self.click(guide.roles.button(1))
        self.usb.return_value = [("1-2", "8")]
        self.click(guide.primary)
        self.assertIn("changed", guide.note.text())
        self.apply.assert_not_called()

    def test_cancel_native_prompt_stops_and_never_retries(self):
        guide = self.open()
        self.apply.side_effect = provision.ProvisionError("cancelled")
        self.click(guide.roles.button(2))
        self.click(guide.primary)
        self.assertIn("No change", guide.note.text())
        self.assertFalse(guide.primary.isVisible())
        self.apply.assert_called_once()

    def test_worker_error_does_not_expose_details(self):
        self.inspect.side_effect = RuntimeError("PRIVATE")
        guide = self.open()
        self.assertEqual(guide.step.text(), "Stopped")
        self.assertNotIn("PRIVATE", str([item.text() for item in guide.findChildren(QLabel)]))
        self.apply.assert_not_called()

    def test_no_refresh_or_close_during_change(self):
        pending = threading.Event()
        self.apply.side_effect = lambda *a: pending.wait(2)
        guide = self.open()
        self.click(guide.roles.button(2))
        guide.primary.click()
        self.ui.refresh()
        self.assertFalse(guide.close())
        self.assertFalse(self.ui.close())
        self.assertFalse(guide.cancel.isEnabled())
        self.report.assert_called_once()
        pending.set()
        self.wait(guide.job)
        self.assertTrue(guide.cancel.isEnabled())

    def choose(self, data):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "private.bin"
        path.write_bytes(data)
        self.enterContext(patch.object(firmware, "DIGEST", sha256(image()).hexdigest()))
        guide = self.open(True)
        with patch("key_overview.guide.QFileDialog.getOpenFileName", return_value=(str(path), "")):
            self.click(guide.pick)
        self.click(guide.primary)
        return guide

    def test_rejected_application_cannot_restart(self):
        guide = self.choose(image({100: 42}))
        self.assertIn("Digest mismatch", guide.note.text())
        self.assertFalse(guide.primary.isVisible())
        self.compare.assert_not_called()

    def test_simulation_then_separate_restart_confirmation(self):
        guide = self.choose(image())
        self.compare.assert_not_called()
        self.assertIn("Simulation passed", guide.note.text())
        self.assertIn("interrupt", guide.note.text())
        self.assertFalse(guide.primary.isEnabled())
        self.click(guide.primary)
        self.compare.assert_not_called()
        self.click(guide.confirm)
        self.assertTrue(guide.primary.isEnabled())
        self.click(guide.primary)
        self.compare.assert_called_once_with(self.target, guide.path, "/dev/ttyACM9")
        self.assertIn("Installed firmware matches", guide.note.text())

    def test_no_serial_limits_operation_to_simulation(self):
        self.ui.serial = None
        guide = self.choose(image())
        self.assertIn("--serial", guide.note.text())
        self.assertFalse(guide.primary.isVisible())
        self.compare.assert_not_called()
