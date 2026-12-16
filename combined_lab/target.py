# SPDX-License-Identifier: GPL-3.0-only
"""Read Linux metadata only. The caller must independently verify ROM and image."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat

from device_profiles import ESP32S3, FIDO, OATH_LAB, OPENPGP, valid_devnum, valid_port


BUS = Path("/sys/bus/usb/devices")
HID_BUS = Path("/sys/bus/hid/devices")
HIDRAW = Path("/sys/class/hidraw")
USBFS = Path("/dev/bus/usb")
DEVICE = Path("/dev")
_SHARED = ("1209", "0001")  # Non-unique, private tests only.
_REFERENCE = {profile.adapter.usb.sysfs for profile in (OPENPGP, FIDO, OATH_LAB)}

# Exact device, configuration, interfaces and endpoint layout from composite/usb.c.
DESCRIPTORS = bytes.fromhex(
    "12 01 0002 00 00 00 40 0912 0100 0000 01 02 00 01 "
    "09 02 7600 02 01 00 80 32 "
    "09 04 00 00 02 0b 00 00 00 "
    "36 21 1001 00 07 02000000 a00f0000 a00f0000 01 "
    "002a0000 002a0000 01 fe000000 00000000 00000000 "
    "7a040200 0f010000 00 00 0000 00 01 "
    "07 05 01 02 4000 00 07 05 81 02 4000 00 "
    "09 04 01 00 02 03 00 00 00 "
    "09 21 1101 00 01 22 2200 "
    "07 05 02 03 4000 05 07 05 82 03 4000 05"
)
REPORT = bytes.fromhex("06d0f10901a1010920150026ff007508954081020921150026ff00750895409102c0")


class TargetError(Exception):
    """Fixed reasons only. Do not expose paths, serials or device messages."""


def _require(ok, reason):
    if not ok:
        raise TargetError(reason)


def _field(directory, key):
    return (directory / key).read_bytes().decode("ascii").removesuffix("\n")


def _inventory(native_port, serial_port):
    _require(all(type(p) is str and valid_port(p) for p in (native_port, serial_port))
             and native_port != serial_port, "invalid-topology")
    targets = []
    bridge = False
    for usb in BUS.iterdir():
        if ":" in usb.name:
            continue
        pair = _field(usb, "idVendor"), _field(usb, "idProduct")
        _require(all(re.fullmatch("[0-9a-f]{4}", s) for s in pair), "invalid-usb-id")
        _require(pair[0] != "1050" and pair not in _REFERENCE, "remove-other-token")
        if pair == _SHARED:
            targets.append(usb.name)
        if usb.name == serial_port:
            bridge = pair == ESP32S3.bridge.sysfs
    _require(targets == [native_port] and bridge, "wrong-board-pair")


@dataclass(frozen=True, repr=False)
class _Node:
    path: Path
    filesystem: int
    inode: int
    device: int


def _node(path, directory):
    st = path.lstat()
    _require(stat.S_ISCHR(st.st_mode)
             and _field(directory, "dev") == f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}",
             "wrong-device-node")
    return _Node(path, st.st_dev, st.st_ino, st.st_rdev)


def _usb_node(usb):
    bus, location = usb.name.split("-", 1)
    number = _field(usb, "devnum")
    _require(int(bus) <= 255 and valid_devnum(number) and _field(usb, "busnum") == bus
             and _field(usb, "devpath") == location and _field(usb, "authorized") == "1",
             "invalid-enumeration")
    node = _node(USBFS / f"{int(bus):03d}" / f"{int(number):03d}", usb)
    minor = (int(bus) - 1) * 128 + int(number) - 1
    _require(node.device == os.makedev(189, minor), "wrong-usb-address")
    return node


def _interfaces(board):
    try:
        (board / "serial").lstat()
    except FileNotFoundError:
        pass
    else:
        raise TargetError("unexpected-serial")
    _require(_field(board, "manufacturer") == "Cortez Builds"
             and _field(board, "product") == "Composite Lab"
             and _field(board, "bcdDevice") == "0000"
             and _field(board, "speed") == "12"
             and _field(board, "bConfigurationValue") == "1"
             and (board / "descriptors").read_bytes() == DESCRIPTORS, "wrong-profile")
    active = {entry.name for entry in board.iterdir() if entry.name.startswith(board.name + ":")}
    _require(active == {board.name + ":1.0", board.name + ":1.1"}, "unexpected-interface")
    for number, code in enumerate(("0b", "03")):
        interface = board / f"{board.name}:1.{number}"
        _require(_field(interface, "bInterfaceNumber") == f"{number:02x}"
                 and _field(interface, "bInterfaceClass") == code
                 and _field(interface, "bAlternateSetting") in (" 0", "0")
                 and _field(interface, "authorized") == "1", "wrong-interface")


def _hid_node(board):
    interface = board / f"{board.name}:1.1"
    selected = None
    # Include devices without an accessible hidraw node. The usage page can
    # appear in a four-byte embedded usage as well as a Usage Page item.
    for entry in HID_BUS.iterdir():
        hid = entry.resolve(strict=True)
        report = (hid / "report_descriptor").read_bytes()
        if hid.parent == interface:
            _require(selected is None and report == REPORT, "wrong-hid-interface")
            selected = hid
        else:
            _require(board not in hid.parents and b"\xd0\xf1" not in report, "another-fido-device")
    _require(selected is not None, "missing-hid-interface")
    nodes = []
    for raw in HIDRAW.iterdir():
        if (raw / "device").resolve(strict=True) == selected:
            _require(re.fullmatch("hidraw(0|[1-9][0-9]*)", raw.name), "invalid-hid-node")
            nodes.append(_node(DEVICE / raw.name, raw))
    _require(len(nodes) == 1, "ambiguous-hid-node")
    return nodes[0]


@dataclass(frozen=True, repr=False)
class Binding:
    """One exact enumeration after the supervisor has paired and checked both ports."""

    native_port: str
    serial_port: str
    _native: _Node
    _bridge: _Node
    _hid: _Node

    @property
    def node(self) -> Path:
        return self._native.path

    @classmethod
    def capture(cls, native_port: str, serial_port: str):
        try:
            _inventory(native_port, serial_port)
            board = (BUS / native_port).resolve(strict=True)
            bridge = (BUS / serial_port).resolve(strict=True)
            _require(board.name == native_port and bridge.name == serial_port, "unexpected-routing")
            native = _usb_node(board)
            uart = _usb_node(bridge)
            _require(native.device != uart.device, "ambiguous-usb-nodes")
            _interfaces(board)
            hid = _hid_node(board)
            _require(native == _usb_node(board) and uart == _usb_node(bridge), "enumeration-changed")
            return cls(native_port, serial_port, native, uart, hid)
        except (OSError, ValueError, RuntimeError):
            pass
        raise TargetError("unavailable")

    def check(self) -> None:
        _require(self.capture(self.native_port, self.serial_port) == self, "target-changed")

    def guard(self) -> Path:
        self.check()
        return self._hid.path
