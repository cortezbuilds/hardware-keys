"""Two supervised flows. Opening or dismissing a guide never changes a card."""

from functools import partial
from pathlib import Path

from PySide6.QtCore import QThread, QTimer, Qt
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QDialog, QFileDialog, QPushButton,
                               QVBoxLayout)

from device_profiles import OPENPGP

from . import firmware as fw, provision, readback, window
from .art import AMBER, MINT, icon
from .window import SLOTS, glyph, label, panel, row

REASONS = {
    "changed": "The card or its settings changed. Close and select the target again.",
    "target": "Target unavailable or incompatible. Check the lab board and reader.",
    "unsupported": "This card’s keys or touch policy do not support guided setup.",
    "retries": "Administrator retries are below three. Stop and inspect the card.",
    "cancelled": "PIN entry cancelled. No change was sent to the card.",
    "pinentry": "Protected PIN entry failed. No change was sent to the card.",
    "auth": "Administrator verification failed. Check retries before continuing.",
    "file": "Select a regular local file without symbolic links or hard links.",
    "size": "File size differs from the reviewed build.",
    "header": "Incompatible ESP32-S3 image header or flash settings.",
    "digest": "Digest mismatch. Discard this image and check its source.",
    "layout": "Flash layout or boot images differ from the lab profile.",
    "bridge": "Check the selected WCH serial bridge and its access permissions.",
    "installed": "The installed application differs from the reviewed image.",
    "restart": "Could not confirm the same card after reset. Check both USB cables.",
    "serial": "Serial comparison stopped. Confirm the board restarted before use.",
    "dependency": "Live comparison requires esptool 5.7.0 in this environment.",
}


def rehearse(target, path):
    if target.profile != OPENPGP or not target.profile.supports("firmware-compare"):
        raise fw.FirmwareError("target")
    image = fw.verify(path, target.chip)
    fw.simulate(image, target.chip)


class Operation(QThread):
    """Report only fixed reasons. Never send an exception to Qt or a log."""

    def __init__(self, work):
        super().__init__()
        self.work = work
        self.error = "unknown"
        self.value = None

    def run(self):
        try:
            self.value = self.work()
            self.error = None
        except (provision.ProvisionError, fw.FirmwareError) as error:
            self.error = error.code
        except Exception:
            pass


def button(text, style="quiet"):
    control = QPushButton(text, objectName=style)
    control.setAutoDefault(False)
    control.setDefault(False)
    return control


class Guide(QDialog):
    def __init__(self, owner, identity, firmware):
        super().__init__(owner, objectName="guide")
        self.identity = identity
        self.firmware = firmware
        self.serial = owner.serial
        self.job = self.target = self.path = None
        self.setWindowTitle("Hardware Keys — " + ("Firmware" if firmware else "Touch policy"))
        self.setFixedWidth(600)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 22, 26, 22)
        layout.setSpacing(14)
        top = row(layout)
        top.addWidget(glyph("shield" if firmware else "authenticate", size=26))
        top.addWidget(label("Verify firmware" if firmware else "Set up OpenPGP touch", "heading"))
        top.addStretch()
        self.step = label("1  /  3", "eyebrow")
        top.addWidget(self.step)
        self.select = button(f"Select {fw.TARGET}    ·    Native USB {identity[0]}", "choice")
        self.select.clicked.connect(self.choose)
        layout.addWidget(self.select)
        details = panel(layout)
        details.setSpacing(10)
        if firmware:
            details.addWidget(label(f"Reviewed application   ·   {fw.TARGET}", "section"))
            source = label(fw.SOURCE, "hint")
            source.setWordWrap(True)
            details.addWidget(source)
            details.addWidget(label(f"SHA-256    /    {fw.SIZE:,} bytes    /    0x{fw.OFFSET:X}", "eyebrow"))
            digest = label(fw.DIGEST, "digest")
            digest.setTextInteractionFlags(Qt.TextSelectableByMouse)
            details.addWidget(digest)
            self.pick = button("Choose .bin file…")
            self.pick.clicked.connect(self.browse)
            self.pick.setEnabled(False)
            details.addWidget(self.pick)
        else:
            details.addWidget(label("Choose one role to change", "section"))
            self.roles = QButtonGroup(self)
            for i, (role, title) in enumerate(SLOTS.items()):
                item = button("  " + title, "choice")
                item.setIcon(icon(role))
                item.setCheckable(True)
                self.roles.addButton(item, i)
                details.addWidget(item)
            self.roles.idClicked.connect(self.preview)
            self.enable_options(False)
        self.note = label(name="hint")
        self.note.setMinimumHeight(66)
        self.note.setWordWrap(True)
        self.note.setText("Select the lab board to check its identity and current settings. "
                          "You can cancel before confirming an operation.")
        layout.addWidget(self.note)
        self.confirm = QCheckBox("Both cables belong to the selected board. I’m ready to restart it.")
        self.confirm.hide()
        layout.addWidget(self.confirm)
        bar = row(layout)
        self.cancel = button("Cancel")
        self.cancel.clicked.connect(self.reject)
        bar.addWidget(self.cancel)
        bar.addStretch()
        self.primary = button("Verify and simulate" if firmware else "Apply change", "primary")
        self.primary.setEnabled(False)
        self.primary.clicked.connect(self.advance)
        bar.addWidget(self.primary)
        self.confirm.toggled.connect(self.primary.setEnabled)
        self.watch = QTimer(self)
        self.watch.timeout.connect(self.check)
        self.watch.start(750)

    def enable_options(self, enabled):
        if self.firmware:
            self.pick.setEnabled(enabled)
        else:
            for item in self.roles.buttons():
                item.setEnabled(enabled)

    def check(self):
        if self.job or not self.watch.isActive():
            return False
        if window.topology() != [self.identity]:
            self.finish(REASONS["changed"], False)
            return False
        return True

    def choose(self):
        self.start("select", "Checking the selected card…",
                   partial(provision.inspect_target, *self.identity))

    def preview(self, index):
        enabled = not self.target.touch[index]
        role = list(SLOTS.values())[index]
        effect = ("Off → On. Press BOOT to approve each request." if enabled else
                  "On → Off. Requests can proceed without pressing BOOT.")
        self.note.setText(f"{role} touch   ·   {effect}\n"
                          "Reversible with the administrator PIN. Other roles, keys and PINs "
                          "stay unchanged. A wrong PIN can cost a retry.")
        self.primary.setText("Enable touch" if enabled else "Disable touch")
        self.primary.setEnabled(True)
        self.step.setText("3  /  3")

    def browse(self):
        filename, _ = QFileDialog.getOpenFileName(
            self, "Choose an ESP32-S3 application", "", "Application (*.bin)",
            options=QFileDialog.DontUseNativeDialog | QFileDialog.DontResolveSymlinks)
        if not self.check():
            return
        self.path = Path(filename) if filename else None
        self.primary.setEnabled(bool(self.path))
        self.pick.setText("Choose another image…" if self.path else "Choose .bin file…")
        self.note.setText("Check the image against the reviewed build and simulate installation "
                          "in memory. This step does not access flash." if self.path else
                          "Choose an application image for the selected ESP32-S3.")

    def advance(self):
        if not self.firmware:
            index = self.roles.checkedId()
            if index >= 0:
                enabled = not self.target.touch[index]
                self.start("apply", "Use the protected administrator PIN dialog to continue. "
                           "Cancel there to leave the card unchanged.",
                           partial(provision.apply, self.target, index, enabled))
        elif self.pick.isEnabled():
            self.start("simulate", "Verifying and simulating in memory…",
                       partial(rehearse, self.target, self.path))
        elif self.confirm.isVisible() and self.confirm.isChecked():
            self.start("compare", "Reading the installed images. Keep both cables connected "
                       "until the board restarts. This can take a few minutes.",
                       partial(readback.compare, self.target, self.path, self.serial))

    def start(self, stage, message, work):
        if not self.check():
            return
        self.stage = stage
        self.select.setEnabled(False)
        self.enable_options(False)
        self.primary.setEnabled(False)
        self.cancel.setEnabled(False)
        self.confirm.hide()
        self.note.setText(message)
        self.job = Operation(work)
        self.job.finished.connect(self.completed)
        self.job.start()

    def completed(self):
        job, self.job = self.job, None
        self.cancel.setEnabled(True)
        if job.error:
            fallback = ("Change unconfirmed. Recheck the card before any further operation."
                        if self.stage == "apply" else "Check failed. Close and inspect the target.")
            self.finish(REASONS.get(job.error, fallback), False)
        elif self.stage == "compare":
            self.finish("Installed firmware matches. Bootloader, partition table and application "
                        "verified. The same card returned after reset. No flash writes.", True)
        elif not self.check():
            return
        elif self.stage == "select":
            self.target = job.value
            self.select.setText(f"Selected    ·    {self.target.chip}    /    Native USB {self.identity[0]}")
            self.step.setText("2  /  3")
            self.enable_options(True)
            if self.firmware:
                self.note.setText("Choose the combined application image for this lab board. "
                                  "The reference digest comes from the reviewed build.")
            else:
                for i, title in enumerate(SLOTS.values()):
                    state = "On" if self.target.touch[i] else "Off"
                    self.roles.button(i).setText(f"  {title}    ·    Touch {state}")
                self.note.setText("Select a role to preview the effect of switching its touch "
                                  "requirement. Applying the change opens protected PIN entry.")
        elif self.stage == "simulate":
            self.step.setText("3  /  3")
            if self.target.profile.board.valid_bridge_node(self.serial):
                self.note.setText(f"Compatible image. Simulation passed. Comparing via {self.serial} "
                                  "will restart the board and interrupt card sessions. "
                                  "No flash writes.")
                self.primary.setText("Restart and compare")
                self.confirm.show()
            else:
                self.finish("Compatible image. Simulation passed. Start with --serial and the "
                            "confirmed bridge to compare the installed application.", True)
        else:
            index = self.roles.checkedId()
            state = "off" if self.target.touch[index] else "on"
            role = list(SLOTS.values())[index]
            self.roles.button(index).setText(f"  {role}    ·    Touch {state.title()}")
            self.finish(f"{role} touch is {state}. Readback confirmed all three role settings "
                        "and the original keys.", True)

    def finish(self, message, passed):
        self.watch.stop()
        self.step.setText("Verified" if passed else "Stopped")
        tone = MINT if passed else AMBER
        self.step.setStyleSheet(f"color: {tone};")
        self.note.setStyleSheet(f"color: {tone};")
        self.note.setText(message)
        self.select.setEnabled(False)
        self.enable_options(False)
        self.confirm.hide()
        self.primary.hide()
        self.cancel.setText("Done" if passed else "Close")
        self.cancel.setFocus()

    def reject(self):
        if self.job is None:
            self.watch.stop()
            super().reject()

    def closeEvent(self, event):
        if self.job:
            event.ignore()
        else:
            super().closeEvent(event)
