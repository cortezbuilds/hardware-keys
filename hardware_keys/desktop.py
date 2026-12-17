# SPDX-License-Identifier: GPL-3.0-only
"""Local first-run exercise with no hardware, filesystem or network actions."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (QApplication, QFrame, QHBoxLayout, QLabel,
                               QPushButton, QVBoxLayout, QWidget)

from . import __version__, verification


STYLE = """
QWidget#preview { background: #10151b; }
QLabel { color: #edf2f5; font: 15px "Noto Sans"; background: transparent; }
QLabel#brand { font-size: 19px; font-weight: 650; }
QLabel#mode { color: #70e5bb; font-size: 12px; font-weight: 700; }
QLabel#heading { font-size: 30px; font-weight: 700; }
QFrame#card { background: #192129; border: 1px solid #344451; border-radius: 12px; }
QLabel#message { font-size: 23px; font-weight: 600; }
QLabel#caption { color: #b6c4d2; font-size: 13px; }
QPushButton { color: #0b1518; background: #70e5bb; border: 2px solid transparent;
              padding: 9px 16px; border-radius: 7px; font: 600 14px "Noto Sans"; }
QPushButton:hover { background: #93f4d2; }
QPushButton#edit { color: #edf2f5; border-color: #536978; background: #202a35; }
QPushButton#edit:hover { background: #324658; }
QPushButton:focus, QPushButton#edit:focus { border-color: white; }
"""


def label(text, name, wrap=False):
    widget = QLabel(text)
    widget.setTextFormat(Qt.PlainText)
    widget.setObjectName(name)
    widget.setWordWrap(wrap)
    return widget


class Preview(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Hardware Keys — Offline preview")
        self.setObjectName("preview")
        self.setStyleSheet(STYLE)
        self.setMinimumWidth(480)
        self.resize(600, 470)
        column = QVBoxLayout(self)
        column.setContentsMargins(32, 26, 32, 24)
        column.setSpacing(13)
        header = QHBoxLayout()
        header.addWidget(label("Hardware Keys", "brand"))
        header.addStretch()
        header.addWidget(label("OFFLINE PREVIEW", "mode"))
        column.addLayout(header)
        column.addSpacing(8)
        column.addWidget(label("Did the message change?", "heading"))
        column.addWidget(label("Check the original signature. Then change the time and "
                               "check the same signature again.", "intro", True))
        card = QFrame()
        card.setObjectName("card")
        group = QVBoxLayout(card)
        group.setContentsMargins(22, 18, 22, 20)
        group.setSpacing(12)
        group.addWidget(label("SAMPLE MESSAGE     /     ED25519", "caption"))
        self.message = label(verification.ORIGINAL, "message")
        group.addWidget(self.message)
        row = QHBoxLayout()
        self.verify = QPushButton("Verify signature")
        self.verify.clicked.connect(self.check)
        self.edit = QPushButton("Change time")
        self.edit.setObjectName("edit")
        self.edit.clicked.connect(self.toggle)
        row.addWidget(self.verify)
        row.addWidget(self.edit)
        row.addStretch()
        group.addLayout(row)
        column.addWidget(card)
        self.result = label("Ready to verify the original message.", "result", True)
        self.result.setMinimumHeight(48)
        column.addWidget(self.result)
        column.addStretch()
        column.addWidget(label(f"Version {__version__}    ·    Disposable software example. "
                               "No device access.", "caption", True))

    def toggle(self):
        edited = self.message.text() == verification.ORIGINAL
        self.message.setText(verification.EDITED if edited else verification.ORIGINAL)
        self.edit.setText("Restore original" if edited else "Change time")
        self.result.setStyleSheet("")
        self.result.setText("Message changed. Verify again." if edited else
                            "Original restored. Verify again.")

    def check(self):
        self.result.setText("Checking signature…")
        valid = verification.matches_sample(self.message.text())
        self.result.setStyleSheet("color: #70e5bb;" if valid else "color: #ffca7b;")
        self.result.setText("Signature matches. This is the exact message the sample key signed."
                            if valid else "Signature mismatch. The signed message had a different time.")


def launch():
    app = QApplication(["Hardware Keys"])
    app.setDesktopFileName("hardware-keys")
    app.setWindowIcon(QIcon.fromTheme("hardware-keys"))
    window = Preview()
    window.show()
    return app.exec()
