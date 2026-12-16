# SPDX-License-Identifier: GPL-3.0-only
"""Offscreen combined mode with disposable, synthetic results only."""

import os
from threading import Event, get_ident
import unittest

os.environ["QT_QPA_PLATFORM"] = "offscreen"
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel

from key_overview.combined import CombinedOverview


REPORT = dict(pgp_count=12, user_tries=3, admin_tries=3, piv_tries=3, fido_tries=8,
              touch=(False, False, False))


class Session:
    def __init__(self):
        self.present = self.selectable = True
        self.selected = self.verified = False
        self.reports = []
        self.report = REPORT
        self.polls = 0
        self.started, self.release = Event(), Event()
        self.release.set()
        self.cancelled = False

    def available(self):
        self.polls += 1
        return self.present

    def select(self):
        self.selected = self.present and self.selectable
        return self.selected

    def inspect(self, cancelled):
        self.reports.append((self.verified, get_ident()))
        self.started.set()
        self.release.wait(3)
        self.cancelled = cancelled()
        if self.report is None:
            raise RuntimeError("private diagnostic")
        # A late success must be discarded even if the worker has finished.
        self.verified = True
        return self.report

    def bound(self):
        return self.verified

    def invalidate(self):
        self.selected = self.verified = False


class CombinedViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["desktop-test"])

    def setUp(self):
        self.session = Session()
        self.window = CombinedOverview(self.session)
        self.addCleanup(self.cleanup)
        self.window.show()
        QTest.qWait(15)

    def cleanup(self):
        self.session.release.set()
        self.window.close()
        self.wait()
        self.window.deleteLater()

    def wait(self):
        self.assertTrue(self.window.worker.wait(3000))
        QTest.qWait(15)
        self.assertFalse(self.window.busy)

    def verify(self):
        self.window.choice.click()
        self.assertTrue(self.window.verify.isEnabled())
        self.window.verify.click()
        self.wait()

    def cleared(self):
        w = self.window
        self.assertFalse(w.verified or w.button.isEnabled() or w.verify.isEnabled())
        self.assertFalse(w.choice.isChecked())
        for fields in (w.applets, w.slots, w.counts):
            self.assertTrue(all(v.text() == "—" for v in fields.values()))
        self.assertNotIn("Last checked", w.last.text())

    def test_idle_actions_cannot_verify_or_autoselect(self):
        w = self.window
        self.cleared()
        self.assertIn("restarts", w.hint.text())
        w.verify.click()
        w.refresh()
        QTest.keyClick(w, Qt.Key_R, Qt.ControlModifier)
        w.detect_change()
        self.assertFalse(self.session.selected)
        w.choice.click()
        self.assertTrue(self.session.selected and w.verify.isEnabled())
        w.choice.click()
        self.cleared()
        self.assertFalse(self.session.selected or self.session.reports)
        self.session.selectable = False
        w.choice.click()
        self.cleared()

    def test_verify_then_refresh_only_and_keyboard_shortcut(self):
        self.verify()
        w = self.window
        self.assertTrue(w.verified and w.button.isEnabled())
        self.assertEqual([x.text() for x in w.applets.values()],
                         ["12 signatures", "9C populated", "PIN set  ·  1 free slot", "Empty"])
        self.assertEqual([x.text() for x in w.counts.values()], ["3", "3", "3", "8"])
        self.assertTrue(all(x.text() == "Off" for x in w.slots.values()))
        self.session.report = REPORT | dict(pgp_count=1, touch=(True, False, True), user_tries=1)
        w.button.click()
        self.wait()
        self.assertEqual(w.applets["pgp"].text(), "1 signature")
        self.assertEqual(w.counts["user"].text(), "1")
        self.assertEqual([x.text() for x in w.slots.values()], ["Required", "Off", "Required"])
        QTest.keyClick(w, Qt.Key_R, Qt.ControlModifier)
        QTest.qWait(170)
        self.wait()
        self.assertEqual([bound for bound, _ in self.session.reports], [False, True, True])
        self.assertTrue(all(thread != get_ident() for _, thread in self.session.reports))

    def test_disconnect_before_verify_or_after_success_requires_new_selection(self):
        w = self.window
        w.choice.click()
        self.session.present = False
        w.verify.click()
        self.cleared()
        self.assertFalse(self.session.reports or w.choice.isEnabled())
        self.session.present = True
        w.detect_change()
        self.verify()
        self.session.present = False
        w.detect_change()
        self.cleared()
        self.session.present = True
        w.detect_change()
        w.refresh()
        self.assertEqual(len(self.session.reports), 1)
        self.cleared()

    def test_expired_binding_cannot_turn_refresh_into_restart(self):
        self.verify()
        self.session.verified = False
        self.window.button.click()
        self.cleared()
        self.assertEqual(len(self.session.reports), 1)

    def test_failure_and_malformed_results_cannot_expose_values(self):
        for report in (None, {}, REPORT | dict(identifier="private"), REPORT | dict(pgp_count=True),
                       REPORT | dict(pgp_count=1 << 24), REPORT | dict(fido_tries=9),
                       REPORT | dict(admin_tries=-1), REPORT | dict(touch=(1, 0, 0))):
            with self.subTest(report=report):
                self.session.report = report
                self.verify()
                self.cleared()
                self.assertFalse(self.session.bound())
                for field in self.window.findChildren(QLabel):
                    self.assertNotIn("private", field.text())
                    self.assertEqual(field.textFormat(), Qt.PlainText)

    def test_idle_polling_pauses_and_cancel_waits_for_cleanup(self):
        self.verify()
        w = self.window
        self.session.started.clear()
        self.session.release.clear()
        w.refresh()
        self.assertTrue(self.session.started.wait(1))
        self.assertTrue(w.busy and w.cancel.isEnabled())
        self.assertFalse(w.timer.isActive())
        self.assertEqual(w.applets["pgp"].text(), "—")
        count = self.session.polls
        w.refresh()
        w.detect_change()
        w.verify.click()
        w.cancel.click()
        self.assertFalse(w.cancel.isEnabled())
        self.assertEqual(self.session.polls, count)
        self.session.release.set()
        self.wait()
        self.assertTrue(w.timer.isActive() and self.session.cancelled)
        self.cleared()
        self.assertFalse(self.session.bound())
        self.assertEqual(len(self.session.reports), 2)
        self.verify()
        self.assertFalse(self.session.reports[-1][0])

    def test_cancellation_or_lost_binding_after_worker_completion(self):
        w = self.window
        for outcome in ("cancel", "removed", "unbound"):
            self.session.present = True
            w.detect_change()
            w.choice.click()
            w.verify.click()
            self.assertTrue(w.worker.wait(3000))
            self.assertTrue(w.busy and self.session.bound())
            if outcome == "cancel":
                w.cancel.click()
            elif outcome == "removed":
                self.session.present = False
            else:
                self.session.verified = False
            self.wait()
            self.cleared()

    def test_close_cancels_then_waits_before_destroying_thread(self):
        w = self.window
        self.session.release.clear()
        w.choice.click()
        w.verify.click()
        self.assertTrue(self.session.started.wait(1))
        self.assertFalse(w.close())
        self.assertTrue(w.isVisible())
        self.session.release.set()
        self.wait()
        self.assertTrue(self.session.cancelled)
        self.assertFalse(w.isVisible() or w.timer.isActive() or self.session.bound())

    def test_layout_at_minimum_size_and_maximum_counter(self):
        w = self.window
        self.session.report = REPORT | dict(pgp_count=0xffffff, touch=(True, True, True))
        w.resize(w.minimumSizeHint())
        self.verify()
        self.assertEqual(w.applets["pgp"].text(), "16,777,215 signatures")
        self.assertFalse(w.grab().isNull())
        for field in w.findChildren(QLabel):
            if field.isVisible() and field.text():
                self.assertGreaterEqual(field.width(), field.minimumSizeHint().width(), field.text())
                self.assertGreaterEqual(field.height(), field.minimumSizeHint().height(), field.text())
