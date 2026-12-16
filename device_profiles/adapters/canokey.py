# SPDX-License-Identifier: GPL-3.0-only
"""Linux identity checks for the disposable OATH fixture board. No device opens."""

from dataclasses import dataclass
from functools import wraps
import os
from pathlib import Path
import re
import stat

from .. import OATH_LAB, UsbId, valid_devnum, valid_port


BUS = Path("/sys/bus/usb/devices")
USBFS = Path("/dev/bus/usb")


class OathLab:
    usb = UsbId(0xCAFE, 0x4031)
    capabilities = frozenset({"oath-fixtures"})

    # firmware/oath/main/usb.c. Device and sole configuration as exported by
    # sysfs, including the complete CCID 1.10 functional descriptor.
    descriptors = bytes.fromhex(
        "12 01 0002 00 00 00 40 feca 3140 0001 01 02 03 01 "
        "09 02 5600 01 01 00 80 32 "
        "09 04 00 00 02 0b 00 00 00 "
        "36 21 1001 00 07 02000000 a00f0000 a00f0000 01 "
        "002a0000 002a0000 01 fe000000 00000000 00000000 "
        "7a040200 0f010000 00 00 0000 00 01 "
        "07 05 01 02 4000 00 07 05 81 02 4000 00"
    )

    @staticmethod
    def valid_serial(value):
        # The firmware renders a nonzero, unicast MAC, in wire order.
        return (type(value) is str and bool(re.fullmatch(r"[0-9A-F]{12}", value))
                and int(value, 16) != 0 and (int(value[:2], 16) & 1) == 0)


class TargetError(Exception):
    """Fixed reasons only. Never include a path, device string or serial."""


def identity(path):
    """Private SHA-256 of the ROM-verified MAC rendered as twelve uppercase hex digits."""
    # Inspect the inode without activating a device or blocking on a FIFO.
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise TargetError("unsafe identity file")
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            if not os.path.samestat(info, os.fstat(stream.fileno())):
                raise TargetError("changed identity file")
            data = stream.read(66)
    finally:
        os.close(fd)
    if not re.fullmatch(rb"[0-9a-f]{64}\n?", data):
        raise TargetError("missing identity")
    return data.strip().decode("ascii")


def _require(ok, reason):
    if not ok:
        raise TargetError(reason)


def _redact(operation):
    @wraps(operation)
    def checked(*args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except (OSError, ValueError):
            pass
        # Avoid chaining OS paths and invalid device strings into diagnostics.
        raise TargetError("usb-unavailable")
    return checked


def _field(path, name):
    # USB strings can contain whitespace. Drop just the one sysfs line ending.
    return (path / name).read_bytes().decode("ascii").removesuffix("\n")


def _inventory(port, uart):
    _require(all(type(p) is str and valid_port(p) for p in (port, uart))
             and port != uart, "invalid-topology")
    devices = {}
    for path in BUS.iterdir():
        if ":" in path.name:  # Skip interfaces.
            continue
        vendor, product = (_field(path, name) for name in ("idVendor", "idProduct"))
        _require(all(re.fullmatch("[0-9a-f]{4}", value) for value in (vendor, product)),
                 "invalid-usb-id")
        _require(vendor != "1050" and (vendor, product) != ("2e8a", "10fe"),
                 "remove-other-token")
        devices[path.name] = (vendor, product)
    return devices


@_redact
def absent(port, uart) -> bool:
    """Require both paths gone, with no lab device reappearing on another port."""
    devices = _inventory(port, uart)
    return port not in devices and uart not in devices and OathLab.usb.sysfs not in devices.values()


@dataclass(frozen=True, repr=False)
class _Node:
    path: Path
    inode: int
    filesystem: int


def _node(path):
    bus, topology = path.name.split("-", 1)
    number = _field(path, "devnum")
    _require(_field(path, "busnum") == bus and _field(path, "devpath") == topology
             and _field(path, "authorized") == "1"
             and int(bus) <= 255 and valid_devnum(number), "invalid-enumeration")
    # Linux usbfs allocates 128 minors per bus, with one-based bus and address.
    minor = (int(bus) - 1) * 128 + int(number) - 1
    node = USBFS / f"{int(bus):03d}" / f"{int(number):03d}"
    info = node.lstat()
    _require(stat.S_ISCHR(info.st_mode) and info.st_rdev == os.makedev(189, minor)
             and _field(path, "dev") == f"189:{minor}", "usb-node-mismatch")
    return _Node(node, info.st_ino, info.st_dev)


@dataclass(frozen=True, repr=False)
class Binding:
    """Bind the native device and the selected UART for one enumeration."""

    port: str
    uart: str
    serial: str
    _native: _Node
    _bridge: _Node

    @property
    def node(self) -> Path:
        return self._native.path

    @classmethod
    @_redact
    def capture(cls, port, uart, *, profile=OATH_LAB):
        _require(profile == OATH_LAB and OATH_LAB.supports("oath-fixtures"), "unsupported-profile")
        devices = _inventory(port, uart)
        targets = [name for name, ids in devices.items() if ids == OathLab.usb.sysfs]
        _require(targets == [port], "unique-oath-target")
        # Another board may use an identical bridge at a different port.
        _require(devices.get(uart) == OATH_LAB.board.bridge.sysfs, "wrong-uart")
        board = BUS / port
        native = _node(board)
        bridge = _node(BUS / uart)
        _require(native.path != bridge.path, "ambiguous-nodes")
        serial = _field(board, "serial")
        _require(OathLab.valid_serial(serial)
                 and _field(board, "manufacturer") == "Cortez Builds"
                 and _field(board, "product") == "OATH Lab"
                 and _field(board, "speed") == "12"
                 and _field(board, "bConfigurationValue") == "1"
                 and (board / "descriptors").read_bytes() == OathLab.descriptors,
                 "wrong-oath-device")
        return cls(port, uart, serial, native, bridge)

    def check(self) -> None:
        _require(self.capture(self.port, self.uart) == self, "target-changed")

    def reconnect(self) -> "Binding":
        """Call only after observing absent() and confirming loss of all power."""
        current = self.capture(self.port, self.uart)
        previous = {self.node, self._bridge.path}
        _require(current.serial == self.serial
                 and previous.isdisjoint((current.node, current._bridge.path)), "wrong-reconnection")
        current.check()
        return current
