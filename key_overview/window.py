"""Keep guided operations and the read-only health check mutually exclusive."""

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QSize, Qt, QThread, QTimer
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout,
                               QWidget)

from device_health import report
from device_profiles import OPENPGP, valid_devnum, valid_port
from .art import AMBER, INK, MINT, MUTED, Board, icon

SLOTS = {"sign": "Signing", "decrypt": "Decryption", "authenticate": "Authentication"}
PINS = {"user": "User PIN", "admin": "Admin PIN", "reset": "Reset code"}
LAYERS = {"usb": "USB device", "ccid": "CCID interfaces", "pcsc": "PC/SC reader",
          "applet": "OpenPGP applet", "agent": "GnuPG agent"}
HINTS = {
    "usb": "Check the native USB cable and device permissions.",
    "ccid": "Check the CCID layout and firmware revision.",
    "pcsc": "Check the PC/SC service and reader, then refresh.",
    "applet": "Check the OpenPGP application and device identity.",
    "agent": "Check GnuPG and scdaemon, then refresh.",
}
STATES = {
    "missing_target": ("Disconnected", "Connect the board to its native USB port."),
    "multiple_targets": ("Multiple devices", "Connect only the designated board."),
    "multiple_readers": ("Multiple readers", "Leave only the designated PC/SC reader connected."),
    "wrong_usb_port": ("Wrong port", "Reconnect the board to the selected USB port."),
    "missing_dependency": ("Setup required", "Check the diagnostic dependencies."),
}
STATUS = {"pass": ("Passed", MINT), "fail": ("Failed", AMBER),
          "skipped": ("Skipped", MUTED), "pending": ("Waiting", MUTED)}

STYLE = """
#overview, #guide { background: #10151b; }
QLabel { color: #ecf1f5; font: 14px "Noto Sans"; background: transparent; }
#brand { font-size: 18px; font-weight: 650; }
#secondary { color: #a3b1bf; font-size: 13px; }
#rule { background: #2b353e; }
#panel { background: #181f27; border: 1px solid #2b353e; border-radius: 14px; }
#hero { border: 1px solid #2a4947; border-radius: 14px;
        background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #17262b,stop:1 #143532); }
#title { font-size: 35px; font-weight: 700; }
#hint { color: #c3d0d5; }
#section { font-size: 17px; font-weight: 600; }
#count { font-size: 22px; font-weight: 600; }
#value { color: #bbcad5; font-size: 13px; font-weight: 500; }
QPushButton { background: #70e5bb; color: #0b1518; padding: 8px 15px;
              border-radius: 8px; border: 2px solid transparent;
              font: 600 14px "Noto Sans"; }
QPushButton:hover { background: #93f4d2; }
QPushButton:focus { border-color: white; }
QPushButton:pressed { background: #54caa1; }
QPushButton:disabled { background: #334641; color: #acbfb9; }
QPushButton#quiet { color: #e2edf0; background: #202a35; border: 1px solid #364553; }
QPushButton#quiet:hover, QPushButton#quiet:focus { border-color: #70e5bb; }
QPushButton#quiet:disabled { color: #82909c; background: #181f27; border-color: #26313c; }
QPushButton#choice { text-align: left; background: #202a35; color: #ecf1f5;
                     border: 1px solid #364553; }
QPushButton#choice:hover, QPushButton#choice:focus { border-color: #70e5bb; }
QPushButton#choice:checked { background: #1b3a36; border-color: #70e5bb; color: #8bf3ce; }
QPushButton#choice:disabled { color: #8098a4; }
#eyebrow { font-size: 13px; font-weight: 600; color: #70e5bb; }
#digest { color: #bfced9; font: 13px monospace; }
QCheckBox { color: #ecf1f5; font: 14px "Noto Sans"; spacing: 9px; }
QCheckBox:focus { color: #70e5bb; }
#heading { font-size: 24px; font-weight: 650; }
"""


def label(text="", name=""):
    widget = QLabel()
    widget.setTextFormat(Qt.PlainText)
    widget.setObjectName(name)
    widget.setText(text)
    return widget


def glyph(name, color=MINT, size=20):
    image = label()
    image.setPixmap(icon(name, color).pixmap(size, size))
    return image


def row(parent, spacing=10, stretch=0):
    layout = QHBoxLayout()
    layout.setSpacing(spacing)
    parent.addLayout(layout, stretch)
    return layout


def panel(parent):
    box = QFrame(objectName="panel")
    layout = QVBoxLayout(box)
    layout.setContentsMargins(22, 18, 22, 18)
    layout.setSpacing(6)
    parent.addWidget(box, 1)
    return layout


def rule(parent, vertical=False):
    line = QFrame(objectName="rule")
    if vertical:
        line.setFixedSize(1, 38)
    else:
        line.setFixedHeight(1)
    parent.addWidget(line, 0, Qt.AlignCenter if vertical else Qt.Alignment())


def topology():
    """Watch Linux USB enumeration only. Avoid polling PC/SC or authenticating."""
    root = Path("/sys/bus/usb/devices")
    found = []
    for path in root.glob("[0-9]*-*"):
        if ":" in path.name:
            continue
        try:
            identity = tuple((path / field).read_text().strip()
                             for field in ("idVendor", "idProduct"))
            if identity == OPENPGP.adapter.usb.sysfs:
                number = (path / "devnum").read_text().strip()
                if not valid_port(path.name) or not valid_devnum(number):
                    return []
                found.append((path.name, number))
        except (OSError, UnicodeError):
            return []  # A partial scan cannot establish uniqueness.
    return sorted(found)


class Check(QThread):
    def __init__(self, port):
        super().__init__()
        self.port = port

    def run(self):
        self.result = report(self.port, details=True)


class Overview(QWidget):
    def __init__(self, port, serial=None):
        super().__init__(objectName="overview")
        self.setWindowTitle("Hardware Keys — Cortez Builds")
        self.setWindowIcon(icon("key"))
        self.setStyleSheet(STYLE)
        self.resize(880, 632)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 18, 26, 16)
        layout.setSpacing(16)
        header = row(layout)
        header.addWidget(glyph("key", size=28))
        header.addWidget(label("Hardware Keys", "brand"))
        header.addStretch()
        self.serial = serial
        self.guide = None
        self.provision = QPushButton(icon("authenticate"), " Set up touch", objectName="quiet")
        self.firmware = QPushButton(icon("shield"), " Firmware", objectName="quiet")
        self.provision.clicked.connect(lambda: self.open_guide(False))
        self.firmware.clicked.connect(lambda: self.open_guide(True))
        header.addWidget(self.provision)
        header.addWidget(self.firmware)
        self.button = QPushButton(icon("refresh", INK), " Refresh")
        self.button.setShortcut("Ctrl+R")
        self.button.setToolTip("Refresh device status (Ctrl+R)")
        self.button.setIconSize(QSize(18, 18))
        self.button.clicked.connect(self.refresh)
        header.addWidget(self.button)

        hero = QFrame(objectName="hero")
        banner = QHBoxLayout(hero)
        banner.setContentsMargins(24, 0, 14, 0)
        intro = QVBoxLayout()
        intro.setSpacing(5)
        self.state = label()
        self.hint = label(name="hint")
        self.hint.setWordWrap(True)
        self.hint.setMinimumWidth(310)
        intro.addStretch()
        intro.addWidget(self.state)
        intro.addWidget(label(OPENPGP.board.chip, "title"))
        intro.addWidget(self.hint)
        intro.addStretch()
        banner.addLayout(intro, 1)
        self.board = Board()
        banner.addWidget(self.board)
        layout.addWidget(hero)

        content = row(layout, spacing=16, stretch=1)
        left = panel(content)
        left.addWidget(label("Key slots", "section"))
        left.addSpacing(3)
        self.slots = {}
        for role, name in SLOTS.items():
            line = row(left, stretch=1)
            line.addWidget(glyph(role, "#9cbfbf"))
            line.addWidget(label(name))
            line.addStretch()
            self.slots[role] = label(name="value")
            line.addWidget(self.slots[role])
        left.addSpacing(7)
        rule(left)
        left.addSpacing(6)
        left.addWidget(label("Retries remaining", "section"))
        counters = row(left, stretch=1)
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

        right = panel(content)
        heading = row(right)
        heading.addWidget(label("Diagnostics", "section"))
        heading.addStretch()
        self.summary = label(name="secondary")
        heading.addWidget(self.summary)
        right.addSpacing(4)
        self.checks = {}
        for key, name in LAYERS.items():
            if self.checks:
                rule(right)
            line = row(right, spacing=7, stretch=1)
            line.addWidget(label(name))
            line.addStretch()
            image, text = label(), label()
            self.checks[key] = image, text
            line.addWidget(image)
            line.addWidget(text)
        footer = row(layout, spacing=7)
        footer.addWidget(glyph("clock", MUTED, 16))
        self.last = label(name="secondary")
        footer.addWidget(self.last)
        footer.addStretch()
        footer.addWidget(label("Cortez Builds", "secondary"))

        self.worker = Check(port)
        self.worker.finished.connect(self.finished)
        self.closing = False
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.detect_change)
        self.timer.start(1500)
        self.refresh()

    def open_guide(self, firmware):
        from .guide import Guide

        action = self.firmware if firmware else self.provision
        if (self.guide or not action.isEnabled() or not self.button.isEnabled()
                or topology() != self.attached):
            self.detect_change()
            return
        self.button.setEnabled(False)
        self.guide = Guide(self, self.attached[0], firmware)
        self.guide.finished.connect(self.resume)
        self.guide.open()

    def resume(self):
        self.guide.deleteLater()
        self.guide = None
        self.button.setEnabled(True)
        self.refresh()

    def detect_change(self):
        if self.button.isEnabled() and topology() != self.attached:
            self.refresh()

    def refresh(self):
        if not self.button.isEnabled():
            return
        self.button.setEnabled(False)
        self.attached = topology()
        self.render_result(None)
        self.worker.start()

    def finished(self):
        if self.closing:
            self.worker.wait()
            self.close()
            return
        self.button.setEnabled(True)
        if topology() != self.attached:
            self.refresh()
            return
        self.render_result(self.worker.result)

    def closeEvent(self, event):
        if self.guide:
            event.ignore()
            return
        self.closing = True
        self.timer.stop()
        if self.worker.isRunning():
            self.last.setText("Finishing check before closing…")
            event.ignore()
        else:
            super().closeEvent(event)

    def render_result(self, result):
        data = result or {}
        layers = data.get("evidence", {})
        verified = data.get("status") == "pass" and all(layers.get(k) == "pass" for k in LAYERS)
        card = data.get("card") if verified else None
        ready = bool(card and len(self.attached) == 1 and self.attached[0][0] == self.worker.port)
        self.provision.setEnabled(ready and OPENPGP.supports("touch"))
        self.firmware.setEnabled(ready and OPENPGP.supports("firmware-compare"))
        passed = sum(value == "pass" for value in layers.values())
        if not result:
            title, hint, color = "Checking…", "Reading device status…", MUTED
        elif card:
            empty = not any(card["slots"].values())
            title, color = "Connected", MINT
            hint = "OpenPGP card   ·   " + ("No keys detected" if empty else "Native USB")
        else:
            default = ("Needs attention", HINTS.get(data.get("failed_layer"), HINTS["usb"]))
            title, hint = STATES.get(data.get("reason"), default)
            color = AMBER
        self.state.setText("●  " + title)
        self.state.setStyleSheet(f"font-weight: 600; color: {color};")
        self.hint.setText(hint)
        self.board.setEnabled(layers.get("usb") == "pass")
        for role, field in self.slots.items():
            field.setText((card["slots"][role] or "Empty") if card else "—")
        for key, field in self.counts.items():
            n = card["retries"][key] if card else None
            field.setText(str(n) if card else "—")
            field.setStyleSheet(f"color: {AMBER};" if key != "reset" and n in (0, 1) else "")
        self.summary.setText(f"{passed} of 5 passed" if result else "")
        for key, (image, field) in self.checks.items():
            status = layers.get(key, "skipped" if result else "pending")
            text, tone = STATUS[status]
            image.setPixmap(icon("skipped" if status == "pending" else status, tone).pixmap(17, 17))
            field.setText(text)
            field.setStyleSheet(f"font-size: 13px; font-weight: 500; color: {tone};")
        self.last.setText(datetime.now().strftime("Last checked at %H:%M:%S") if result
                          else "Checking device…")
