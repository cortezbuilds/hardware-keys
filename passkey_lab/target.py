"""Linux USB/HID identity gate for the selected Pico FIDO lab build."""

from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import stat


BUS = Path("/sys/bus/usb/devices")
HIDRAW = Path("/sys/class/hidraw")
# TinyUSB TUD_HID_REPORT_DESC_FIDO_U2F(64), without a report ID.
REPORT = bytes.fromhex("06d0f10901a1010920150026ff007508954081020921150026ff00750895409102c0")


class TargetError(Exception):
    """Report only a fixed reason, never paths or identifiers."""


def _require(ok, reason):
    if not ok:
        raise TargetError(reason)


def _node(path):
    info = path.lstat()
    _require(stat.S_ISCHR(info.st_mode) and os.access(path, os.R_OK | os.W_OK), "node-access")
    return info


def _snapshot(port, path):
    _require(re.fullmatch(r"[1-9][0-9]*-[1-9][0-9]*(?:\.[1-9][0-9]*)*", port)
             and re.fullmatch(r"/dev/hidraw(?:0|[1-9][0-9]*)", path), "selection")
    candidates = []
    for usb in BUS.iterdir():
        if ":" in usb.name:  # Interface rather than device
            continue
        vendor = (usb / "idVendor").read_text().strip().lower()
        _require(vendor != "1050", "remove-signing-token")
        if vendor == "2e8a" and (usb / "idProduct").read_text().strip().lower() == "10fe":
            candidates.append(usb.name)
    _require(candidates == [port], "usb-selection")
    board = (BUS / port).resolve(strict=True)
    serial = (board / "serial").read_text().strip()
    number = (board / "devnum").read_text().strip()
    _require(re.fullmatch("[0-9a-fA-F]{16}", serial) and int(serial, 16)
             and number.isdecimal() and 1 <= int(number) <= 127, "usb-identity")

    node = Path(path)
    found = False
    for raw in HIDRAW.iterdir():
        device = (raw / "device").resolve(strict=True)
        descriptor = (device / "report_descriptor").read_bytes()
        if raw.name != node.name:
            # Also catch the four-byte Usage form with an embedded FIDO page.
            _require(b"\xd0\xf1" not in descriptor, "another-fido-device")
            continue
        _require(device.parent.parent == board and descriptor == REPORT, "hid-interface")
        info = _node(node)
        expected = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        _require((raw / "dev").read_text().strip() == expected, "node-mismatch")
        found = True
    _require(found, "missing-hid")
    return sha256(f"{serial}/{number}/{info.st_ino}/{expected}".encode()).digest()


@dataclass(frozen=True, repr=False)
class Target:
    """Hold only a digest of the serial, USB enumeration and character node."""

    port: str
    path: str
    _binding: bytes

    @classmethod
    def select(cls, port: str, path: str) -> "Target":
        try:
            return cls(port, path, _snapshot(port, path))
        except (OSError, ValueError, TypeError, RuntimeError):
            pass
        raise TargetError("unavailable")

    def guard(self, path: str) -> None:
        _require(path == self.path and self.select(self.port, path) == self, "target-changed")
