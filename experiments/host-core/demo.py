# SPDX-License-Identifier: GPL-3.0-only
"""Standalone Hardware Keys simulation with one session per window."""

import sys
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QApplication, QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget,
)

from qt_session import SessionClient


STYLE = """
QWidget#demo { background: #10151b; }
QLabel { color: #edf2f5; background: transparent; font-size: 15px; }
QLabel#brand { font-size: 19px; font-weight: 650; }
QLabel#mode { color: #70e5bb; background: #193531; border-radius: 6px;
              font-size: 12px; font-weight: 700; padding: 5px 10px; }
QLabel#title { font-size: 30px; font-weight: 700; }
QLabel#caption { color: #b6c4d2; font-size: 14px; }
QLabel#section { font-size: 16px; font-weight: 600; }
QFrame#card { background: #192129; border: 1px solid #344451; border-radius: 14px; }
QLabel#result { font-size: 20px; font-weight: 600; }
QPushButton { color: #0b1518; background: #70e5bb; border: 2px solid transparent;
              padding: 10px 15px; border-radius: 8px; font-size: 14px; font-weight: 600; }
QPushButton:hover { background: #93f4d2; }
QPushButton#secondary:enabled { color: #edf2f5; border-color: #536978; background: #202a35; }
QPushButton#secondary:hover:enabled { background: #324658; }
QPushButton:disabled { color: #94a4b4; background: #242f3a; }
QPushButton:focus, QPushButton#secondary:focus { border-color: white; }
QPushButton:pressed, QPushButton#secondary:pressed { border-color: #70e5bb; }
"""

COMPACT_STYLE = """
QLabel#title { font-size: 24px; }
/* Reserve two lines so wrapped results don't move the controls. */
QLabel#result { font-size: 18px; min-height: 54px; }
QPushButton { padding: 10px 6px; }
"""

MESSAGES = {
    "idle": "Select a key to begin.",
    "select": "Selecting key…",
    "selected": "Key selected. Compare firmware.",
    "compare": "Starting comparison…",
    "refresh": "Starting refresh…",
    "pending": "Checking firmware…",
    "verified": "Simulated match. Refresh to recheck.",
    "cancel": "Cancelling check…",
    "remove": "Removing key…",
    "replace": "Replacing key…",
    "failed": "Session stopped. Reopen the demo.",
}


def _label(text, name):
    label = QLabel(text)
    label.setObjectName(name)
    label.setTextFormat(Qt.PlainText)
    return label


def _key_art():
    """Draw a small USB key at double resolution."""
    image = QPixmap(192, 96)
    image.fill(Qt.transparent)
    image.setDevicePixelRatio(2)
    with QPainter(image) as pen:
        pen.setRenderHint(QPainter.Antialiasing)
        pen.setPen(QPen(QColor("#91aabf"), 2))
        pen.drawRoundedRect(60, 11, 33, 26, 3, 3)
        for y in (16, 26):
            pen.fillRect(79, y, 7, 6, QColor("#91aabf"))
        pen.setPen(QPen(QColor("#70e5bb"), 2))
        pen.setBrush(QColor("#193531"))
        pen.drawRoundedRect(3, 3, 66, 42, 12, 12)
        pen.drawEllipse(13, 19, 10, 10)
        pen.drawEllipse(36, 12, 24, 24)
        pen.setBrush(QColor("#70e5bb"))
        pen.drawEllipse(44, 20, 8, 8)
    label = QLabel()
    label.setPixmap(image)
    return label


class SessionWindow(QWidget):
    def __init__(self, client, *, compact=False):
        super().__init__()
        self._client = client
        self._compact = compact
        self.setWindowTitle("Hardware Keys — Simulation")
        self.setObjectName("demo")
        page = QVBoxLayout(self)
        if compact:
            self.setStyleSheet(STYLE + COMPACT_STYLE)
            self.setMinimumSize(360, 640)
            self.resize(390, 844)
            page.setContentsMargins(18, 18, 18, 18)
        else:
            self.setStyleSheet(STYLE)
            self.setMinimumWidth(600)
            self.resize(640, 480)
            page.setContentsMargins(32, 26, 32, 28)
        page.setSpacing(10)
        self._heading(page)
        if compact:
            page.addStretch(1)
        self._check_panel(page)
        page.addSpacing(10)
        if compact:
            page.addStretch(1)
        self._events(page)
        page.addStretch(2)
        self._show("idle")
        client.status.connect(self._receive)

    def _heading(self, page):
        header = QHBoxLayout()
        header.addWidget(_label("Hardware Keys", "brand"))
        header.addStretch()
        header.addWidget(_label("SIMULATION", "mode"))
        page.addLayout(header)
        page.addSpacing(12)
        title = _label("Firmware check", "title")
        if self._compact:
            heading = QHBoxLayout()
            heading.addWidget(title, 1)
            heading.addWidget(_key_art())
            page.addLayout(heading)
            intro = _label("Compare a simulated key’s firmware.\n"
                           "No device or firmware file is read.", "intro")
            intro.setWordWrap(True)
        else:
            page.addWidget(title)
            intro = _label("Select a simulated key and compare its firmware.\n"
                           "This exercise reads no devices or firmware files.", "intro")
        page.addWidget(intro)
        page.addSpacing(10)

    def _check_panel(self, page):
        card = QFrame()
        card.setObjectName("card")
        panel = QVBoxLayout(card)
        self.result = _label("", "result")
        if self._compact:
            panel.setContentsMargins(16, 16, 16, 16)
            panel.setSpacing(10)
            self.result.setWordWrap(True)
            panel.addWidget(self.result)
        else:
            panel.setContentsMargins(22, 20, 22, 20)
            panel.setSpacing(16)
            status = QHBoxLayout()
            status.addWidget(self.result, 1)
            status.addWidget(_key_art())
            panel.addLayout(status)
        actions = QHBoxLayout()
        self.select = self._button(actions, "select", "Select simulated key")
        self.compare = self._button(actions, "compare", "Compare firmware")
        if self._compact:
            panel.addLayout(actions)
            actions = QHBoxLayout()
        self.refresh = self._button(actions, "refresh", "Refresh firmware check")
        self.cancel = self._button(actions, "cancel", "Cancel firmware check", secondary=True)
        panel.addLayout(actions)
        hint = ("Cancel clears the selection." if self._compact else
                "Cancel during a check, then select the key again.")
        caption = _label(hint, "caption")
        caption.setWordWrap(self._compact)
        panel.addWidget(caption)
        page.addWidget(card)

    def _events(self, page):
        events = QHBoxLayout()
        info = QVBoxLayout()
        info.setSpacing(3)
        info.addWidget(_label("Simulate a change", "section"))
        info.addWidget(_label("Either event clears the selection.", "caption"))
        if self._compact:
            page.addLayout(info)
        else:
            events.addLayout(info, 3)
        self.remove = self._button(events, "remove", "Remove simulated key", secondary=True)
        self.replace = self._button(events, "replace", "Replace simulated key", secondary=True)
        page.addLayout(events)

    def _button(self, row, verb, name, secondary=False):
        button = QPushButton(verb.capitalize())
        button.setAccessibleName(name)
        if self._compact:
            button.setMinimumSize(44, 48)
        if secondary:
            button.setObjectName("secondary")
        button.clicked.connect(lambda: self._start(verb))
        row.addWidget(button, 1)
        return button

    def _show(self, state, message=None):
        self._state = state
        self.result.setText(message or MESSAGES[state])
        color = "#ffca7b" if message or state == "failed" else "#70e5bb"
        self.result.setStyleSheet(f"color: {color}")
        self.select.setEnabled(state == "idle")
        self.compare.setEnabled(state == "selected")
        self.refresh.setEnabled(state == "verified")
        self.cancel.setEnabled(state in ("compare", "refresh", "pending"))
        self.remove.setEnabled(state in ("selected", "verified"))
        self.replace.setEnabled(self.remove.isEnabled())
        if self._compact and self.focusWidget() is None:
            self.focusNextChild()

    def _start(self, verb):
        self._show(verb)
        if verb == "cancel":
            self._client.cancel()
        elif not self._client.request(verb):
            self._fail()

    def _receive(self, status):
        state = self._state
        if state in ("closed", "failed"):
            return
        if status == "refused" and state in (
            "select", "compare", "refresh", "pending", "cancel", "remove", "replace"
        ):
            reason = {"remove": "Key removed", "replace": "Key replaced",
                      "cancel": "Check cancelled"}.get(state, "Request refused")
            self._show("idle", f"{reason}. Select again.")
        elif (state, status) in {
            ("select", "selected"), ("compare", "pending"),
            ("refresh", "pending"), ("pending", "verified"),
        }:
            self._show(status)
        else:
            self._fail()

    def _fail(self):
        self._show("failed")
        self._client.close()

    def closeEvent(self, event):
        self._state = "closed"
        self._client.close()
        super().closeEvent(event)


def main():
    compact = sys.argv[1:] == ["--compact"]
    if sys.argv[1:] and not compact:
        return 2
    app = QApplication(["Hardware Keys"])
    app.setQuitOnLastWindowClosed(False)
    worker = Path(__file__).resolve().with_name("host-session")
    client = SessionClient(worker, delay_ms=1500)
    window = SessionWindow(client, compact=compact)
    app.lastWindowClosed.connect(lambda: client.when_stopped(app.quit))
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
