# SPDX-License-Identifier: GPL-3.0-only
"""Read-only combined lab mode. Every device operation requires an explicit action."""

from datetime import datetime
from threading import Event

from PySide6.QtCore import QSize, Qt, QThread, QTimer
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from .art import AMBER, INK, MINT, MUTED, Board, icon
from .window import SLOTS, STYLE, glyph, label, panel, row, rule


APPLETS = {
    "pgp": ("sign", "OpenPGP", "P-256 keys  ·  CCID"),
    "piv": ("shield", "PIV", "Signing certificate  ·  CCID"),
    "fido": ("authenticate", "FIDO2", "Passkeys  ·  HID"),
    "oath": ("clock", "OATH", "HOTP and TOTP  ·  CCID"),
}
PINS = {"user": "PGP user", "admin": "PGP admin", "piv": "PIV", "fido": "FIDO2"}
WARNING = ("Verify restarts the board to read and compare firmware. "
           "Keep both cables connected and leave BOOT released.")
MISSING = "Connect both board cables and remove other security keys."


def _validated(data):
    limits = {"pgp_count": 0xffffff, "user_tries": 3, "admin_tries": 3,
              "piv_tries": 3, "fido_tries": 8}
    if type(data) is not dict or data.keys() != limits.keys() | {"touch"}:
        return None
    if any(type(data[k]) is not int or not 0 <= data[k] <= limit for k, limit in limits.items()):
        return None
    touch = data["touch"]
    if type(touch) is not tuple or len(touch) != 3 or any(type(t) is not bool for t in touch):
        return None
    return data.copy()


class _Inspection(QThread):
    def __init__(self, session):
        super().__init__()
        self.session = session
        self.cancelled = Event()
        self.result = None

    def run(self):
        try:
            if not self.cancelled.is_set():
                self.result = _validated(self.session.inspect(self.cancelled.is_set))
        except Exception:
            self.result = None  # Never display a driver exception or a partial report.


class CombinedOverview(QWidget):
    def __init__(self, session):
        super().__init__(objectName="overview")
        self.setWindowTitle("Hardware Keys — Combined lab")
        self.setWindowIcon(icon("key"))
        self.setStyleSheet(STYLE + """
            #title { font-size: 31px; }
            #role { font-size: 15px; font-weight: 600; }
            #choice { padding: 8px 13px; }
        """)
        self.resize(900, 640)
        self.session = session
        self.verified = self.busy = self.closing = self._selected = False
        self._available = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 18, 26, 16)
        layout.setSpacing(16)
        header = row(layout)
        header.addWidget(glyph("key", size=28))
        header.addWidget(label("Hardware Keys", "brand"))
        header.addStretch()
        header.addWidget(glyph("shield", MUTED, 17))
        header.addWidget(label("Read only", "secondary"))

        hero = QFrame(objectName="hero")
        banner = QHBoxLayout(hero)
        banner.setContentsMargins(24, 17, 14, 17)
        intro = QVBoxLayout()
        intro.setSpacing(5)
        self.state = label()
        self.hint = label(name="hint")
        self.hint.setWordWrap(True)
        self.hint.setMinimumSize(410, 40)
        intro.addWidget(self.state)
        intro.addWidget(label("ESP32-S3 combined lab", "title"))
        intro.addWidget(self.hint)
        intro.addSpacing(9)
        actions = row(intro)
        self.choice = QPushButton(" Select this board", objectName="choice", checkable=True)
        self.choice.setAccessibleName("Select ESP32-S3 combined lab")
        self.choice.clicked.connect(self._select)
        self.verify = QPushButton(icon("shield", INK), " Verify")
        self.verify.setToolTip(WARNING)
        self.verify.clicked.connect(self._verify)
        self.button = QPushButton(icon("refresh", INK), " Refresh")
        self.button.setShortcut("Ctrl+R")
        self.button.setToolTip("Refresh the four applets without restarting the board (Ctrl+R)")
        self.button.clicked.connect(self.refresh)
        self.cancel = QPushButton("Cancel", objectName="quiet")
        self.cancel.setMinimumHeight(38)
        self.cancel.clicked.connect(self._cancel)
        for action in (self.choice, self.verify, self.button, self.cancel):
            action.setIconSize(QSize(18, 18))
            actions.addWidget(action)
        actions.addStretch()
        banner.addLayout(intro, 1)
        self.board = Board()
        banner.addWidget(self.board)
        layout.addWidget(hero)

        content = row(layout, spacing=16, stretch=1)
        left = panel(content)
        title = row(left)
        title.addWidget(label("Applets", "section"))
        title.addStretch()
        self.summary = label(name="secondary")
        title.addWidget(self.summary)
        self.applets = {}
        for role, (image, name, detail) in APPLETS.items():
            if self.applets:
                rule(left)
            line = row(left, spacing=12, stretch=1)
            line.addWidget(glyph(image, "#9cbfbf", 22))
            group = QVBoxLayout()
            group.setSpacing(0)
            group.addWidget(label(name, "role"))
            group.addWidget(label(detail, "secondary"))
            line.addLayout(group)
            line.addStretch()
            self.applets[role] = label(name="value")
            line.addWidget(self.applets[role])

        right = panel(content)
        right.addWidget(label("OpenPGP touch", "section"))
        right.addSpacing(3)
        self.slots = {}
        for key, name in SLOTS.items():
            line = row(right, stretch=1)
            line.addWidget(glyph(key, "#9cbfbf"))
            line.addWidget(label(name))
            line.addStretch()
            self.slots[key] = label(name="value")
            line.addWidget(self.slots[key])
        right.addSpacing(7)
        rule(right)
        right.addSpacing(6)
        right.addWidget(label("PIN tries remaining", "section"))
        counters = row(right, spacing=6, stretch=1)
        self.counts = {}
        for key, name in PINS.items():
            if self.counts:
                rule(counters, vertical=True)
            column = QVBoxLayout()
            column.setSpacing(0)
            counters.addLayout(column, 1)
            self.counts[key] = label(name="count")
            column.addWidget(self.counts[key], alignment=Qt.AlignCenter)
            column.addWidget(label(name, "secondary"), alignment=Qt.AlignCenter)

        footer = row(layout, spacing=7)
        footer.addWidget(glyph("clock", MUTED, 16))
        self.last = label(name="secondary")
        footer.addWidget(self.last)
        footer.addStretch()
        footer.addWidget(label("Cortez Builds", "secondary"))

        self.worker = _Inspection(session)
        self.worker.finished.connect(self._finished)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.detect_change)
        self.timer.start(1000)
        self._results(None)
        self.detect_change()

    def _render(self, status, hint, color):
        self.state.setText("●  " + status)
        self.state.setStyleSheet(f"font-weight: 600; color: {color};")
        self.hint.setText(hint)
        self.board.setEnabled(bool(self._available))
        picking = not self.busy and not self.verified
        self.choice.setVisible(picking)
        self.choice.setEnabled(picking and bool(self._available))
        self.choice.setChecked(self._selected)
        self.choice.setText(" Board selected" if self._selected else " Select this board")
        self.choice.setIcon(icon("pass" if self._selected else "skipped", MINT if self._selected else MUTED))
        self.verify.setVisible(picking)
        self.verify.setEnabled(picking and self._selected)
        self.button.setVisible(self.verified)
        self.button.setEnabled(self.verified and not self.busy)
        self.cancel.setVisible(self.busy)
        self.cancel.setEnabled(self.busy and not self.worker.cancelled.is_set())

    def _results(self, data):
        values = {}
        if data:
            n = data["pgp_count"]
            values = {"pgp": f"{n:,} signature" + ("" if n == 1 else "s"),
                      "piv": "9C populated", "fido": "PIN set  ·  1 free slot", "oath": "Empty"}
        self.summary.setText("4 of 4 checked" if data else "Unchecked")
        for key, field in self.applets.items():
            field.setText(values.get(key, "—"))
            field.setStyleSheet(f"color: {MINT};" if data else "")
        for i, field in enumerate(self.slots.values()):
            field.setText(("Required" if data["touch"][i] else "Off") if data else "—")
        for key, field in self.counts.items():
            n = data[key + "_tries"] if data else None
            field.setText(str(n) if data else "—")
            field.setStyleSheet(f"color: {AMBER};" if n in (0, 1) else "")
        self.last.setText(datetime.now().strftime("Last checked at %H:%M:%S") if data else "No current reading")

    def _reset(self, status, hint, *, available=False):
        self.verified = self._selected = False
        self._results(None)
        self._available = available
        try:
            self.session.invalidate()
            if available is None:
                self._available = self.session.available() is True
        except Exception:
            self.timer.stop()
            self._available = False
            status, hint = "Session ended", "Close the window and start a new session."
        self._render(status, hint, AMBER)

    def detect_change(self):
        if self.busy or self.closing or not self.timer.isActive():
            return
        try:
            present = self.session.available() is True
            if present and self._selected and self.session.bound() is not self.verified:
                present = False
        except Exception:
            present = False
        if not present and self._available is not False:
            self._reset("Board unavailable", MISSING)
        elif present and not self._available:
            self._available = True
            self._render("Awaiting selection", WARNING, MINT)

    def _select(self, checked):
        if self.busy or self.closing or not self.choice.isEnabled():
            return
        if not checked:
            self._reset("Awaiting selection", WARNING, available=True)
            return
        try:
            self._selected = self.session.select() is True
        except Exception:
            self._selected = False
        if not self._selected:
            self._reset("Board unavailable", MISSING)
            return
        self.detect_change()
        if self._selected:
            self._render("Ready to verify", WARNING, MINT)

    def _verify(self):
        if self.verify.isEnabled() and not self.verified:
            self._start(False)

    def refresh(self):
        if self.button.isEnabled() and self.verified:
            self._start(True)

    def _start(self, refresh):
        self.detect_change()
        if self.busy or self.closing or not self._selected or self.verified != refresh:
            return
        self.timer.stop()
        self.busy = True
        self.verified = False
        self._results(None)
        self.worker.cancelled.clear()
        self.worker.result = None
        self._render("Refreshing applets…" if refresh else "Verifying board…",
                     "Keep both cables connected while the check finishes.", MINT)
        self.worker.start()

    def _cancel(self):
        if self.busy:
            self.worker.cancelled.set()
            self._render("Cancelling…", "Keep both cables connected until cleanup finishes.", AMBER)

    def _finished(self):
        self.worker.wait()
        self.busy = False
        data, self.worker.result = self.worker.result, None
        if self.closing:
            self.close()
            return
        self.timer.start()
        try:
            valid = self.session.available() is True and self.session.bound() is True
        except Exception:
            valid = False
        if self.worker.cancelled.is_set():
            self._reset("Cancelled", "Select the board again to start a new check.", available=None)
        elif data is None or not valid:
            self._reset("Verification required", "Check both connections and select the board again.",
                        available=None)
        else:
            self.verified = True
            self._results(data)
            self._render("Verified", "Firmware matched. Refresh reads all four applets without restarting the board.", MINT)

    def closeEvent(self, event):
        self.closing = True
        self.timer.stop()
        if self.busy:
            self._cancel()
            event.ignore()
        else:
            self._reset("Session ended", "")
            super().closeEvent(event)
