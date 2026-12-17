# SPDX-License-Identifier: GPL-3.0-only
"""Compact Linux simulation with the same offscreen Qt and release worker."""

import os
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QPoint, QRect, QSize, Qt
from PySide6.QtGui import QAccessible
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton

from demo import MESSAGES, SessionWindow, main
from qt_session import SessionClient
from test_demo import WORKER, retire
from test_qt_session import spin_until


class CompactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def window(self, delay=20):
        client = SessionClient(WORKER, delay_ms=delay)
        self.addCleanup(retire, client)
        window = SessionWindow(client, compact=True)
        self.addCleanup(window.close)
        window.show()
        self.app.processEvents()
        return window

    def test_compact_is_explicit_and_accepts_no_other_arguments(self):
        with (
            patch("demo.QApplication") as app,
            patch("demo.SessionClient") as client,
            patch("demo.SessionWindow") as window,
        ):
            for args in (["--unknown"], ["--compact", "extra"], ["--compact"] * 2):
                with patch("sys.argv", ["demo.py", *args]):
                    self.assertEqual(main(), 2)
            app.assert_not_called()
            client.assert_not_called()
            for args in ([], ["--compact"]):
                with patch("sys.argv", ["demo.py", *args]):
                    main()
                window.assert_called_with(client.return_value, compact=bool(args))

    def assert_fits(self, window):
        occupied = []
        for item in window.findChildren(QLabel) + window.findChildren(QPushButton):
            self.assertTrue(item.isVisible())
            bounds = QRect(item.mapTo(window, QPoint()), item.size())
            self.assertTrue(window.rect().contains(bounds))
            self.assertTrue(item.parentWidget().rect().contains(item.geometry()))
            self.assertFalse(any(bounds.intersects(other) for other in occupied))
            occupied.append(bounds)
            if isinstance(item, QLabel) and item.wordWrap():
                self.assertGreaterEqual(item.width(), item.minimumSizeHint().width())
                self.assertGreaterEqual(item.height(), item.heightForWidth(item.width()))
            else:
                self.assertGreaterEqual(item.width(), item.sizeHint().width())
                self.assertGreaterEqual(item.height(), item.sizeHint().height())

    def test_all_states_fit_without_moving_controls(self):
        window = self.window()
        self.assertEqual(window.minimumSize(), QSize(360, 640))
        self.assertEqual(window.findChild(QLabel, "mode").text(), "SIMULATION")
        buttons = window.findChildren(QPushButton)
        for size in (QSize(360, 640), QSize(390, 844)):
            window.resize(size)
            self.app.processEvents()
            positions = [b.mapTo(window, QPoint()) for b in buttons]
            for button in buttons:
                self.assertGreaterEqual(min(button.width(), button.height()), 44)
                self.assertTrue(button.accessibleName().startswith(button.text() + " "))
            for state, message in MESSAGES.items():
                with self.subTest(size=size, state=state):
                    window._show(state)
                    self.app.processEvents()
                    self.assertEqual(window.size(), size)
                    self.assert_fits(window)
                    self.assertEqual([b.mapTo(window, QPoint()) for b in buttons], positions)
                    result = QAccessible.queryAccessibleInterface(window.result)
                    self.assertEqual(result.text(QAccessible.Name), message)

    def test_long_status_wraps_without_clipping(self):
        window = self.window()
        message = "Check cancelled. Select the simulated key again to compare its firmware."
        window._show("idle", message)
        for size in (QSize(360, 640), QSize(390, 844)):
            window.resize(size)
            self.app.processEvents()
            self.assertEqual(window.result.text(), message)
            self.assertEqual(window.size(), size)
            self.assert_fits(window)

    def test_keyboard_order_and_explicit_reselection(self):
        window = self.window()
        for change in (window.remove, window.replace):
            self.assertIs(window.focusWidget(), window.select)
            QTest.keyClick(window.select, Qt.Key_Space)
            spin_until(window.compare.isEnabled)
            self.assertIs(window.focusWidget(), window.compare)
            for button in (window.remove, window.replace, window.compare):
                QTest.keyClick(window.focusWidget(), Qt.Key_Tab)
                self.assertIs(window.focusWidget(), button)
            QTest.keyClick(window.compare, Qt.Key_Space)
            spin_until(window.refresh.isEnabled)
            self.assertIs(window.focusWidget(), window.refresh)
            window.refresh.click()
            spin_until(window.refresh.isEnabled)
            self.assertEqual(window.result.text(), MESSAGES["verified"])
            change.click()
            self.assertNotIn("match", window.result.text())
            spin_until(window.select.isEnabled)
            self.assertFalse(window.compare.isEnabled())
            self.assertFalse(window.refresh.isEnabled())

    def test_pending_cancel_then_close_reaps_worker(self):
        window = self.window(delay=1500)
        window.resize(360, 640)
        client = window._client
        events = []
        client.status.connect(events.append)

        def start_check():
            window.select.click()
            spin_until(window.compare.isEnabled)
            window.compare.click()
            spin_until(lambda: window._state == "pending")
            self.assertIs(window.focusWidget(), window.cancel)
            self.assertFalse(window.remove.isEnabled())
            self.assertFalse(window.replace.isEnabled())

        start_check()
        QTest.keyClick(window.cancel, Qt.Key_Space)
        spin_until(window.select.isEnabled)
        self.assertIn("cancelled", window.result.text())
        self.assert_fits(window)

        start_check()
        window.close()
        spin_until(lambda: client._child is None)
        self.assertFalse(client.request("select"))
        self.assertEqual(events, ["selected", "pending", "refused", "selected", "pending"])
