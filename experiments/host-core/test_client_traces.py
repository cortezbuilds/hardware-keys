# SPDX-License-Identifier: GPL-3.0-only
"""Replay identical synthetic traces against the CLI pipe and the real Qt window."""

import json
import os
import subprocess
import unittest

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtWidgets import QApplication

from demo import SessionWindow
from qt_session import SessionClient
from test_demo import CRATE, WORKER, retire
from test_qt_session import spin_until


def traces():
    for name in ("cases.json", "client-sessions.json"):
        path = CRATE.parents[1] / "contracts" / "host" / name
        cases = json.loads(path.read_text(encoding="utf-8"))
        if cases["version"] != 1 or not cases["sessions"]:
            raise ValueError("Missing or incompatible session traces")
        for trace in cases["sessions"]:
            yield trace["id"], list(zip(trace["events"], trace["outcomes"], strict=True))


class ScenarioClient(SessionClient):
    """Inject a simulated fault on the next button press, leaving replies untouched."""

    fault = None

    def request(self, verb):
        event, self.fault = self.fault or verb, None
        return super().request(event)


def trigger(window, client, event):
    if event not in {"select", "compare", "refresh", "remove", "replace"}:
        client.fault = event
        event = {"idle": "select", "selected": "compare", "verified": "refresh"}[window._state]
    button = getattr(window, event)
    if button.isEnabled():
        button.click()
    else:
        # Exercise the backend even when the UI correctly disabled an action.
        window._start(event)


class ClientTraces(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_worker_commands(self):
        for name, steps in traces():
            with self.subTest(trace=name):
                requests, replies = [], []
                for number, (event, outcome) in enumerate(steps, start=1):
                    prefix = f"v1 {number} "
                    requests.append(prefix + event + "\n")
                    if outcome == "verified":
                        replies.append(prefix + "pending\n")
                        requests.append(prefix + "complete\n")
                    replies.append(prefix + outcome + "\n")
                result = subprocess.run(
                    [WORKER], input="".join(requests).encode("ascii"),
                    capture_output=True, timeout=5, env={},
                )
                self.assertEqual(result.returncode, 0)
                self.assertFalse(result.stderr)
                self.assertTrue(result.stdout == "".join(replies).encode("ascii"))

    def test_windows(self):
        for name, steps in traces():
            for compact in (False, True):
                with self.subTest(trace=name, compact=compact):
                    self.exercise_window(steps, compact)

    def exercise_window(self, steps, compact):
        client = ScenarioClient(WORKER, delay_ms=0)
        window = SessionWindow(client, compact=compact)
        if compact:
            window.resize(360, 640)
        replies = []
        client.status.connect(replies.append)
        window.show()
        try:
            for action in ("select", "compare", "refresh", "cancel", "remove", "replace"):
                button = getattr(window, action)
                self.assertTrue(button.accessibleName().startswith(button.text() + " "))
            for event, expected in steps:
                replies.clear()
                trigger(window, client, event)
                spin_until(lambda: replies and replies[-1] != "pending")
                statuses = ["pending", "verified"] if expected == "verified" else [expected]
                self.assertEqual(replies, statuses, event)
                self.assertEqual(window.select.isEnabled(), expected == "refused")
                self.assertEqual(window.compare.isEnabled(), expected == "selected")
                self.assertEqual(window.refresh.isEnabled(), expected == "verified")
                self.assertEqual("Simulated match" in window.result.text(), expected == "verified")
                if compact:
                    self.assertLessEqual(window.result.heightForWidth(window.result.width()),
                                         window.result.height())
        finally:
            window.close()
            retire(client)
