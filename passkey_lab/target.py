"""Linux USB/HID identity gate for the selected Pico FIDO lab build."""

from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import stat

from device_profiles import FIDO, Profile, valid_devnum, valid_port


BUS = Path("/sys/bus/usb/devices")
HIDRAW = Path("/sys/class/hidraw")
REPORT = FIDO.adapter.report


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
    _require(valid_port(port)
             and re.fullmatch(r"/dev/hidraw(?:0|[1-9][0-9]*)", path), "selection")
    candidates = []
    for usb in BUS.iterdir():
        if ":" in usb.name:  # Interface rather than device
            continue
        vendor = (usb / "idVendor").read_text().strip().lower()
        _require(vendor != "1050", "remove-signing-token")
        product = (usb / "idProduct").read_text().strip().lower()
        if (vendor, product) == FIDO.adapter.usb.sysfs:
            candidates.append(usb.name)
    _require(candidates == [port], "usb-selection")
    board = (BUS / port).resolve(strict=True)
    serial = (board / "serial").read_text().strip()
    number = (board / "devnum").read_text().strip()
    _require(FIDO.adapter.valid_serial(serial) and valid_devnum(number), "usb-identity")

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
    profile: Profile = FIDO

    @classmethod
    def select(cls, port: str, path: str, *, profile=FIDO) -> "Target":
        _require(profile == FIDO and profile.supports("fido2"), "unsupported-profile")
        try:
            return cls(port, path, _snapshot(port, path), profile)
        except (OSError, ValueError, TypeError, RuntimeError):
            pass
        raise TargetError("unavailable")

    def guard(self, path: str) -> None:
        _require(path == self.path and self.select(self.port, path, profile=self.profile) == self,
                 "target-changed")
