# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the release worker through Qt, using only simulated events."""

import json
import os
from pathlib import Path
import select
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from demo import SessionWindow
from measure_cancel import measure
from qt_session import SessionClient
from test_qt_session import spin_until


CRATE = Path(__file__).resolve().parent
TARGET = Path(os.environ.get("CARGO_TARGET_DIR") or CRATE / "target").resolve()
WORKER = TARGET / "release" / "host-session"


def retire(client):
    stopped = []
    client.when_stopped(lambda: stopped.append(True))
    client.close()
    spin_until(lambda: stopped)


class LiveSessionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_shared_session_traces_through_qt(self):
        path = CRATE.parents[1] / "contracts" / "host" / "cases.json"
        cases = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(cases["version"], 1)
        self.assertTrue(cases["sessions"])
        for trace in cases["sessions"]:
            with self.subTest(trace=trace["id"]):
                client = SessionClient(WORKER, delay_ms=0)
                events = []
                client.status.connect(events.append)
                results = []
                try:
                    for verb in trace["events"]:
                        events.clear()
                        self.assertTrue(client.request(verb))
                        spin_until(lambda: events and events[-1] != "pending")
                        if events[-1] == "verified":
                            self.assertEqual(events, ["pending", "verified"])
                        else:
                            self.assertEqual(len(events), 1)
                        results.append(events[-1])
                    self.assertEqual(results, trace["outcomes"])
                finally:
                    retire(client)

    def window(self, worker=WORKER, delay=20):
        client = SessionClient(worker, delay_ms=delay)
        self.addCleanup(retire, client)
        window = SessionWindow(client)
        self.addCleanup(window.close)
        window.show()
        return window

    def test_window_retires_selection_on_replacement_or_removal(self):
        window = self.window()
        for button in (window.replace, window.remove):
            window.select.click()
            spin_until(window.compare.isEnabled)
            window.compare.click()
            spin_until(window.refresh.isEnabled)
            window.refresh.click()
            self.assertFalse(window.refresh.isEnabled())
            spin_until(window.refresh.isEnabled)
            button.click()
            self.assertNotIn("match", window.result.text())
            spin_until(window.select.isEnabled)
            self.assertFalse(window.refresh.isEnabled())
            self.assertFalse(window.compare.isEnabled())

    def test_cancel_before_pending_retires_compare_and_refresh(self):
        window = self.window()
        events = []
        window._client.status.connect(events.append)
        for action in (window.compare, window.refresh):
            window.select.click()
            spin_until(window.compare.isEnabled)
            if action is window.refresh:
                window.compare.click()
                spin_until(window.refresh.isEnabled)
            events.clear()
            action.click()
            self.assertTrue(window.cancel.isEnabled())
            window.cancel.click()
            self.assertFalse(window.cancel.isEnabled())
            spin_until(lambda: events)
            self.assertEqual(events, ["refused"])
            self.assertIn("cancelled", window.result.text())
            self.assertTrue(window.select.isEnabled())

    @unittest.skipUnless(hasattr(os, "pidfd_open"), "requires Linux process descriptors")
    def test_exit_before_queued_delivery_suppresses_verification(self):
        client = SessionClient(WORKER, delay_ms=0)
        self.addCleanup(retire, client)
        events = []
        exited = []
        client.status.connect(events.append)

        def finish_worker():
            if client._phase == "complete":
                # Observe EOF exit without dispatching Qt events or reaping Qt's child.
                fd = os.pidfd_open(client._child.processId())
                try:
                    client._child.closeWriteChannel()
                    exited.append(bool(select.select([fd], [], [], 1)[0]))
                finally:
                    os.close(fd)

        client._child.readyReadStandardOutput.connect(finish_worker)
        client.request("select")
        spin_until(lambda: events)
        client.request("compare")
        spin_until(lambda: "failed" in events)
        self.assertEqual(exited, [True])
        self.assertEqual(events, ["selected", "pending", "failed"])
        self.assertFalse(client.request("select"))

    def test_cancel_is_responsive_and_requires_reselection(self):
        window = self.window(delay=1500)
        window.select.click()
        spin_until(window.compare.isEnabled)
        window.compare.click()
        spin_until(lambda: window._state == "pending")
        # A queued GUI action must run while the worker holds its inspection.
        QTimer.singleShot(0, window.cancel.click)
        spin_until(window.select.isEnabled)
        self.assertIn("cancelled", window.result.text())
        self.assertFalse(window.refresh.isEnabled())
        window.select.click()
        spin_until(window.compare.isEnabled)
        window.compare.click()
        spin_until(lambda: window._state == "pending")
        window.close()

    def test_measurement_cancels_pending_checks_and_reaps_worker(self):
        client = SessionClient(WORKER, delay_ms=1500)
        self.addCleanup(retire, client)
        events = []
        client.status.connect(events.append)
        with patch("measure_cancel.SessionClient", return_value=client):
            self.assertEqual(len(measure(WORKER, count=2)), 2)
        self.assertEqual(events, ["selected", "pending", "refused"] * 2)
        self.assertIsNone(client._child)

    def test_measurement_timeout_reaps_worker_before_raising(self):
        client = SessionClient(WORKER)
        self.addCleanup(retire, client)
        with patch("measure_cancel.SessionClient", return_value=client):
            with self.assertRaises(RuntimeError):
                measure(WORKER, timeout_ms=0)
        self.assertIsNone(client._child)

    def test_missing_worker_leaves_no_enabled_action(self):
        window = self.window(CRATE / "absent-worker")
        window.select.click()
        spin_until(lambda: "stopped" in window.result.text())
        for action in ("select", "compare", "refresh", "cancel", "remove", "replace"):
            self.assertFalse(getattr(window, action).isEnabled())
