"""Headless Qt checks with synthetic results. No PC/SC, hardware or display required."""

import os
import threading
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel

from device_health.inventory import inventory
from device_health.test_inventory import SAMPLE, FPR, PRIVATE
from key_overview.window import Overview, LAYERS


def fixture(error=None, layer="usb", card=None):
    if not error:
        return {"status": "pass", "evidence": dict.fromkeys(LAYERS, "pass"),
                "card": card or inventory(SAMPLE)}
    index = list(LAYERS).index(layer)
    return {"evidence": dict(zip(LAYERS, ["pass"] * index + ["fail"] + ["skipped"] * (4-index))),
            "reason": error, "failed_layer": layer}


class OverviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["desktop-test"])

    def setUp(self):
        self.attached = self.enterContext(patch("key_overview.window.topology", return_value=[]))
        self.probe = self.enterContext(patch("key_overview.window.report", return_value=fixture()))
        self.window = Overview("1-2")
        self.window.show()
        self.addCleanup(self.window.close)
        self.wait()

    def wait(self):
        self.assertTrue(self.window.worker.wait(3000))
        QTest.qWait(20)
        self.assertTrue(self.window.button.isEnabled())

    def refresh(self, result):
        self.probe.return_value = result
        QTest.mouseClick(self.window.button, Qt.LeftButton)
        self.wait()

    def test_connected_and_redacted(self):
        self.probe.assert_called_once_with("1-2", details=True)
        self.assertIn("Connected", self.window.state.text())
        self.assertEqual([w.text() for w in self.window.slots.values()],
                         ["RSA 2048", "X25519", "Ed25519"])
        self.assertEqual([w.text() for w in self.window.counts.values()], ["3", "2", "0"])
        self.assertEqual(self.window.summary.text(), "5 of 5 passed")
        text = " ".join(w.text() for w in self.window.findChildren(QLabel))
        for value in (FPR.decode(), PRIVATE.decode(), "1-2"):
            self.assertNotIn(value, text)

    def test_empty_card_and_exhausted_pin(self):
        self.refresh(fixture(card=inventory(b"fpr::::\npinretry:0:0:3:\n")))
        self.assertIn("No keys", self.window.hint.text())
        self.assertEqual(self.window.counts["user"].text(), "0")
        self.assertTrue(all(w.text() == "Empty" for w in self.window.slots.values()))

    def test_disconnect_and_reconnect(self):
        self.probe.return_value = fixture("missing_target")
        self.attached.return_value = [("1-2", "42")]
        self.window.detect_change()
        self.wait()
        self.assertIn("Disconnected", self.window.state.text())
        self.assertTrue(all(w.text() == "—" for w in self.window.counts.values()))
        self.assertEqual(self.window.checks["agent"][1].text(), "Skipped")
        self.refresh(fixture())
        self.assertIn("Connected", self.window.state.text())

    def test_multiple_tokens_and_readers_clear_previous_slots(self):
        for reason, layer in (("multiple_targets", "usb"), ("multiple_readers", "pcsc")):
            self.refresh(fixture(reason, layer))
            self.assertIn("Multiple", self.window.state.text())
            self.assertTrue(all(w.text() == "—" for w in self.window.slots.values()))
            self.assertEqual(self.window.checks[layer][1].text(), "Failed")

    def test_each_layer_reports_the_first_fault(self):
        for layer in LAYERS:
            self.refresh(fixture("timeout", layer))
            self.assertEqual(self.window.checks[layer][1].text(), "Failed")
            self.assertEqual(self.window.counts["user"].text(), "—")

    def test_changed_device_discards_old_result(self):
        self.probe.side_effect = [fixture(), fixture("multiple_targets")]
        self.window.refresh()
        self.attached.return_value = [("1-2", "43")]
        self.assertTrue(self.window.worker.wait(3000))
        QTest.qWait(50)
        self.wait()
        self.assertEqual(self.probe.call_count, 3)
        self.assertIn("Multiple", self.window.state.text())

    def test_incomplete_or_failed_evidence_never_unlocks_guides(self):
        self.attached.return_value = [("1-2", "7")]
        for update in ({"evidence": {"usb": "pass"}}, {"status": "fail"}, {"status": None}):
            self.refresh(fixture() | update)
            self.assertNotIn("Connected", self.window.state.text())
            self.assertFalse(self.window.firmware.isEnabled())
            self.assertFalse(self.window.provision.isEnabled())
            self.window.open_guide(False)
            self.assertIsNone(self.window.guide)

    def test_idle_close_stops_topology_watch(self):
        self.assertTrue(self.window.timer.isActive())
        self.assertTrue(self.window.close())
        self.assertFalse(self.window.timer.isActive())
        self.assertFalse(self.window.worker.isRunning())

    def test_slow_probe_prevents_overlap_and_finishes_before_close(self):
        pending = threading.Event()
        self.probe.side_effect = lambda *a, **kw: (pending.wait(2), fixture())[1]
        self.window.refresh()
        self.window.refresh()
        self.assertFalse(self.window.button.isEnabled())
        self.assertEqual(self.window.slots["sign"].text(), "—")
        self.assertFalse(self.window.close())
        pending.set()
        self.assertTrue(self.window.worker.wait(3000))
        QTest.qWait(30)
        self.assertFalse(self.window.isVisible())
        self.assertEqual(self.probe.call_count, 2)
