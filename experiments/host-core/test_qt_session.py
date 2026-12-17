# SPDX-License-Identifier: GPL-3.0-only
"""Headless pipe tests with a scripted synthetic child."""

import os
import select
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication

from qt_session import SessionClient


_CHILD = """import os, sys, time
assert len(sys.argv) == 1

def expect(line):
    assert sys.stdin.buffer.readline() == line

def reply(line):
    os.write(1, line)

"""
_SELECT = r"""
expect(b'v1 1 select\n')
reply(b'v1 1 selected\n')
"""
_PENDING = _SELECT + r"""
expect(b'v1 2 compare\n')
reply(b'v1 2 pending\n')
"""


def spin_until(done):
    loop = QEventLoop()
    tick = QTimer()
    tick.timeout.connect(lambda: loop.quit() if done() else None)
    tick.start(5)
    QTimer.singleShot(2000, loop, loop.quit)
    if not done():
        loop.exec()
    if not done():
        raise AssertionError("Qt signal deadline exceeded")


class SessionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def start(self, script, *, delay=10, timeout=500):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        worker = Path(directory.name).absolute() / "fake worker"
        if script is not None:
            worker.write_text(
                f"#!{sys.executable} -I\n" + _CHILD + script + "\nsys.stdin.buffer.read()\n",
                encoding="utf-8",
            )
            worker.chmod(0o700)
        self.client = SessionClient(worker, delay_ms=delay, timeout_ms=timeout)
        self.events = []
        self.client.status.connect(self.events.append)
        reaped = []
        self.client.when_stopped(lambda: reaped.append(True))
        self.addCleanup(spin_until, lambda: reaped)
        self.addCleanup(self.client.close)

    def expect(self, *events):
        spin_until(lambda: len(self.events) >= len(events))
        self.assertEqual(self.events, list(events))
        self.events.clear()

    def select(self):
        self.assertTrue(self.client.request("select"))
        self.expect("selected")

    def test_strict_requests_and_persistent_session(self):
        with self.assertRaises(ValueError):
            SessionClient(Path("worker"))
        self.start(_SELECT + r"""
expect(b'v1 2 compare\n')
reply(b'v1 2 pen')
time.sleep(.02)
reply(b'ding\n')
expect(b'v1 2 complete\n')
reply(b'v1 2 verified\n')
expect(b'v1 3 refresh\n')
reply(b'v1 3 pending\n')
expect(b'v1 3 complete\n')
reply(b'v1 3 refused\n')
expect(b'v1 4 compare\n')
reply(b'v1 4 refused\n')
expect(b'v1 5 cancel\n')
reply(b'v1 5 refused\n')
""")
        for verb in ("select\n", " select", "complete", "abort", "SELECT", None, []):
            self.assertFalse(self.client.request(verb))
        self.select()
        self.assertTrue(self.client.request("compare"))
        self.assertFalse(self.client.request("remove"))
        self.expect("pending", "verified")
        self.assertTrue(self.client.request("refresh"))
        self.expect("pending", "refused")
        for verb in ("compare", "cancel"):
            self.assertTrue(self.client.request(verb))
            self.expect("refused")

    def test_early_and_pending_cancellation(self):
        for early in (True, False):
            with self.subTest(early=early):
                self.start(_PENDING + r"""
expect(b'v1 2 abort\n')
reply(b'v1 2 refused\n')
expect(b'v1 3 select\n')
reply(b'v1 3 selected\n')
""", delay=1500)
                self.select()
                self.client.request("compare")
                if not early:
                    self.expect("pending")
                    self.assertFalse(self.client.request("select"))
                self.client.cancel()
                self.client.cancel()
                self.expect("refused")
                self.select()
                self.client.close()

    def test_cancel_after_complete_suppresses_late_success(self):
        self.start(_PENDING + r"""
expect(b'v1 2 complete\n')
reply(b'v1 2 verified\n')
expect(b'v1 3 cancel\n')
reply(b'v1 3 refused\n')
expect(b'v1 4 select\n')
reply(b'v1 4 selected\n')
""", delay=0)

        def cancel_queued_reply():
            if self.client._phase == "complete":
                self.client.cancel()

        self.client._child.readyReadStandardOutput.connect(cancel_queued_reply)
        self.select()
        self.client.request("compare")
        self.expect("pending", "refused")
        self.select()

    def test_extra_output_before_queued_delivery_is_terminal(self):
        for stream in (1, 2):
            with self.subTest(stream=stream):
                reader, writer = os.pipe()
                self.addCleanup(os.close, reader)
                self.addCleanup(os.close, writer)
                os.set_inheritable(writer, True)
                self.start(_SELECT + f"""
import signal
sys.stdin.buffer.read()
os.write({stream}, b'x')
os.write({writer}, b'x')
signal.pause()
""", timeout=2000)
                ready = []

                def release_extra_output():
                    # EOF releases the child. Wait for its acknowledgement outside Qt.
                    if ready:
                        return
                    self.client._child.closeWriteChannel()
                    ready.append(bool(select.select([reader], [], [], 1)[0]))

                self.client._child.readyReadStandardOutput.connect(release_extra_output)
                self.client.request("select")
                self.expect("failed")
                self.assertEqual(ready, [True])
                self.assertFalse(self.client.request("select"))
                self.doCleanups()

    def test_first_reply_errors_are_terminal(self):
        for line in (b"v2 1 selected\n", b"v1 01 selected\n", b"v1 2 selected\n",
                     b"v1  1 selected\n", b"v1 1 selected\r\n", b"v1 1 selected \n",
                     b"v1 1 verified\n", b"v1 1 pending\n", b"v1 1 \xff\n",
                     b"v1 1 selected\nextra", b"x" * 65):
            with self.subTest(size=len(line)):
                self.start(f"expect(b'v1 1 select\\n')\nreply({line!r})")
                self.assertTrue(self.client.request("select"))
                self.expect("failed")
                self.assertFalse(self.client.request("select"))

    def test_start_exit_stderr_and_timeout(self):
        for script in (None, "sys.exit(0)", "sys.exit(2)", "os.kill(os.getpid(), 9)",
                       "os.write(2, b'x')", "reply(b'v1 1 sel')\nsys.exit(0)", "time.sleep(3)"):
            with self.subTest(script=script):
                self.start(script, timeout=150)
                self.client.request("select")
                self.expect("failed")
                self.assertFalse(self.client.request("select"))

    def test_illegal_phase_and_replay(self):
        self.start(r"""
expect(b'v1 1 compare\n')
reply(b'v1 1 pending\n')
""")
        self.client.request("compare")
        self.expect("failed")
        for line in (b"v1 2 pending\n", b"v1 1 selected\n"):
            self.start(_SELECT + f"expect(b'v1 2 refresh\\n')\nreply({line!r})")
            self.select()
            self.client.request("refresh")
            self.expect("failed")

    def test_unsolicited_output(self):
        self.start(_SELECT + "time.sleep(.05)\nreply(b'v1 1 selected\\n')")
        self.select()
        self.expect("failed")
        self.start(_PENDING + "time.sleep(.03)\nreply(b'v1 2 verified\\n')", delay=300)
        self.select()
        self.client.request("compare")
        self.expect("pending", "failed")

    def test_completion_has_its_own_deadline(self):
        self.start(_PENDING + r"""
expect(b'v1 2 complete\n')
reply(b'v1 2 verified\n')
expect(b'v1 3 refresh\n')
reply(b'v1 3 pending\n')
expect(b'v1 3 complete\n')
""", delay=200, timeout=150)
        self.select()
        self.client.request("compare")
        self.expect("pending", "verified")
        self.client.request("refresh")
        self.expect("pending", "failed")

    def test_abort_rejects_success_and_has_deadline(self):
        for tail in ("reply(b'v1 2 verified\\n')", "time.sleep(3)"):
            self.start(_PENDING + "expect(b'v1 2 abort\\n')\n" + tail, delay=500, timeout=150)
            self.select()
            self.client.request("compare")
            self.expect("pending")
            self.client.cancel()
            self.expect("failed")

    def test_close_while_starting_or_pending(self):
        for script, starting in ((None, True), (_PENDING, True), (_PENDING, False)):
            self.start(script, delay=100)
            if starting:
                self.client.request("select")
            else:
                self.select()
                self.client.request("compare")
                self.expect("pending")
            self.client.close()
            self.client.cancel()
            self.assertFalse(self.client.request("select"))
            self.doCleanups()
            self.assertEqual(self.events, [])
