# SPDX-License-Identifier: GPL-3.0-only
"""One synthetic session per window. Requires a running Qt event loop."""

from pathlib import Path

from PySide6.QtCore import (
    QCoreApplication, QObject, QProcess, QProcessEnvironment, Qt, QTimer, Signal,
)


_VERBS = {
    "select", "compare", "refresh", "cancel", "remove", "replace",
    "invalid-image", "stale", "changed-peer",
    "ambiguous", "wrong-board", "wrong-revision", "wrong-module", "wrong-image",
    "swap-profile", "missing-interface", "unsupported",
}
_MAX_ID = 2_147_483_647


class SessionClient(QObject):
    """Submit one idle verb with request(). Observe status for the outcome.

    cancel() interrupts an inspection. Use request("cancel") for an idle event.
    close() and failure are terminal. Construct and use on the GUI thread.
    """

    status = Signal(str)

    def __init__(self, worker: Path, parent=None, *, delay_ms=800, timeout_ms=2000):
        super().__init__(parent)
        if not worker.is_absolute() or "\0" in str(worker):
            raise ValueError("An absolute worker path is required")
        if not (0 <= delay_ms <= _MAX_ID and 0 < timeout_ms <= _MAX_ID):
            raise ValueError("Invalid session timing")
        self._delay = delay_ms
        self._timeout = timeout_ms
        self._id = 0
        self._phase = "idle"
        self._next = "select"
        self._cancelled = False
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self._expired)

        # Let Qt reap the killed child asynchronously even if the window goes away.
        app = QCoreApplication.instance()
        child = self._child = QProcess(app)
        child.setProgram(str(worker))
        child.setProcessEnvironment(QProcessEnvironment())
        child.readyReadStandardOutput.connect(self._read)
        child.readyReadStandardError.connect(self._fail)
        child.errorOccurred.connect(self._process_error)
        child.finished.connect(self._fail)
        child.finished.connect(child.deleteLater)
        child.destroyed.connect(self._reaped)
        self.destroyed.connect(child.kill)
        app.aboutToQuit.connect(self.close)

    def _reaped(self):
        self._child = None

    def when_stopped(self, callback):
        """Allow the GUI to exit only once Qt has retired this child."""
        if self._child is None:
            callback()
        else:
            self._child.destroyed.connect(callback)

    def request(self, verb: str) -> bool:
        if self._phase != "idle" or type(verb) is not str or verb not in _VERBS:
            return False
        if self._id == _MAX_ID:
            self._fail()
            return False
        self._id += 1
        self._cancelled = False
        self._send(verb, start=self._id == 1)
        return True

    def cancel(self):
        if self._phase == "delay":
            self._send("abort")
        elif self._phase in ("compare", "refresh", "complete", "select"):
            self._cancelled = True

    def close(self):
        if self._phase == "closed":
            return
        self._phase = "closed"
        self._timer.stop()
        if self._child.state() == QProcess.ProcessState.NotRunning:
            self._child.deleteLater()
        else:
            self._child.kill()

    def _fail(self):
        if self._phase != "closed":
            self.close()
            self.status.emit("failed")

    def _process_error(self, error):
        # A failed start never emits finished, even if close already requested a kill.
        if error == QProcess.ProcessError.FailedToStart:
            self._child.deleteLater()
        self._fail()

    def _expired(self):
        if self._phase == "delay":
            self._send("complete")
        else:
            self._fail()

    def _send(self, verb, *, start=False):
        self._phase = verb
        self._timer.start(self._timeout)
        prefix = f"v1 {self._id} "
        allowed = ["refused"]
        if verb == "complete":
            allowed.append("verified")
        elif verb == self._next:
            allowed.append("selected" if verb == "select" else "pending")
        self._replies = {f"{prefix}{s}\n".encode("ascii"): s for s in allowed}
        self._buffer = b""
        if start:
            self._child.start()
        if self._child.state() == QProcess.ProcessState.NotRunning:
            self._fail()
            return
        # QProcess buffers stdin during startup under the same reply deadline.
        line = f"{prefix}{verb}\n".encode("ascii")
        if self._child.write(line) != len(line):
            self._fail()

    def _read(self):
        if self._phase == "closed":
            return
        room = 64 - len(self._buffer)
        if self._phase in ("idle", "delay") or self._child.bytesAvailable() > room:
            self._fail()
            return
        self._buffer += bytes(self._child.read(room))
        # Every legal line is shorter than 64 bytes. Never decode child data.
        if self._buffer in self._replies:
            QTimer.singleShot(0, self, self._deliver)
        elif not any(line.startswith(self._buffer) for line in self._replies):
            self._fail()

    def _deliver(self):
        if self._phase == "closed":
            return
        # Drain ready output and exit signals before publishing this reply.
        # A zero-time poll can time out normally. Only our timer owns the deadline.
        self._child.waitForFinished(0)
        if self._phase == "closed":
            return
        if self._timer.remainingTime() <= 0 or self._child.state() != QProcess.ProcessState.Running:
            self._fail()
            return
        self._timer.stop()
        result = self._replies[self._buffer]
        if result == "pending":
            if self._cancelled:
                self._send("abort")
                return
            self._phase = "delay"
            self._timer.start(self._delay)
        else:
            self._phase = "idle"
            self._next = {"selected": "compare", "verified": "refresh"}.get(result, "select")
            if self._cancelled and result != "refused":
                # Completion already went out. Retire its result with a fresh id.
                self.request("cancel")
                return
        self.status.emit(result)
