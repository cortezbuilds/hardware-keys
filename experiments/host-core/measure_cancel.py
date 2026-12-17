# SPDX-License-Identifier: GPL-3.0-only
"""Time pending Cancel clicks until the offscreen window offers selection again."""

import os
from pathlib import Path
from statistics import median
from time import perf_counter_ns

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QEventLoop, Qt, QTimer
from PySide6.QtWidgets import QApplication

from demo import SessionWindow
from qt_session import SessionClient


def measure(worker, count=30, *, timeout_ms=10_000):
    app = QApplication.instance() or QApplication([])
    client = SessionClient(worker, delay_ms=1500)
    window = SessionWindow(client)
    window.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    window.show()
    samples = []
    loop = QEventLoop()
    start = None

    def advance(status):
        nonlocal start
        if status == "selected":
            window.compare.click()
        elif status == "pending" and window.cancel.isEnabled():
            # The window has handled pending and completion is still on its timer.
            start = perf_counter_ns()
            window.cancel.click()
        elif status == "refused" and start is not None and window.select.isEnabled():
            samples.append((perf_counter_ns() - start) / 1_000_000)
            start = None
            if len(samples) < count:
                window.select.click()
            else:
                window.close()
        else:
            window.close()

    client.status.connect(advance)
    client.when_stopped(loop.quit)
    # Even on timeout, leave the event loop running until Qt reaps the child.
    QTimer.singleShot(timeout_ms, window, window.close)
    window.select.click()
    loop.exec()
    client.status.disconnect(advance)
    if len(samples) != count:
        raise RuntimeError("The simulation did not finish every cancellation")
    return samples


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    target = Path(os.environ.get("CARGO_TARGET_DIR") or root / "target").resolve()
    times = measure(target / "release" / "host-session")
    print(f"{len(times)} cancellations, median {median(times):.3f} ms, max {max(times):.3f} ms")
