# SPDX-License-Identifier: GPL-3.0-only
"""Gate whole-device usbfs passthrough on the existing Pico FIDO selection."""

from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import re
import stat

from device_profiles import FIDO, valid_devnum, valid_port
from passkey_lab import target as hid
from passkey_lab.target import TargetError


USBFS = Path("/dev/bus/usb")

# docs/recovery-fido.md, SDK 7c5f4d9b95d5 usb_desc_setup(), default interfaces.
# QEMU gets the entire configuration, including the second HID (keyboard).
_DESCRIPTORS = bytes.fromhex(
    "12 01 1002 00 00 00 40 8a2e fe10 0009 01 02 03 01 "
    "09 02 4200 02 01 04 a0 01 "
    "09 04 00 00 02 03 00 00 06 09 21 1101 00 01 22 2200 "
    "07 05 01 03 4000 0a 07 05 81 03 4000 0a "
    "09 04 01 00 01 03 00 00 07 09 21 1101 00 01 22 5300 "
    "07 05 82 03 1000 05"
)
_KEYBOARD = bytes.fromhex(
    "05010906a101050619002aff00150026ff0095087508b102050719e029e71500"
    "2501950875018102950175088101050819012905950575019102950175039101"
    "050719002aff00150026ff00950675088100c0"
)


def _identity(info):
    if not stat.S_ISCHR(info.st_mode):
        raise TargetError("usb-node-type")
    return info.st_dev, info.st_ino, info.st_rdev


def _inventory(port):
    """The isolated QEMU process gets no host HID or USB directory."""
    if not valid_port(port):
        raise TargetError("selection")
    candidates = []
    for device in hid.BUS.iterdir():
        if ":" in device.name:
            continue
        ids = tuple((device / key).read_text().strip().lower() for key in ("idVendor", "idProduct"))
        if not all(re.fullmatch("[0-9a-f]{4}", value) for value in ids):
            raise TargetError("invalid-usb-id")
        if ids == FIDO.adapter.usb.sysfs:
            candidates.append(device.name)
    if candidates != [port]:
        raise TargetError("selection")


def _snapshot(port, path):
    _inventory(port)
    if not re.fullmatch(r"/dev/hidraw(?:0|[1-9][0-9]*)", path):
        raise TargetError("hid-path")
    board = (hid.BUS / port).resolve(strict=True)

    def field(name):
        return (board / name).read_bytes().decode("ascii").removesuffix("\n")

    bus, topology = port.split("-", 1)
    number = field("devnum")
    if not (int(bus) <= 255 and field("busnum") == bus and field("devpath") == topology
            and valid_devnum(number) and field("authorized") == "1"
            and FIDO.adapter.valid_serial(field("serial"))):
        raise TargetError("usb-enumeration")

    raw = hid.HIDRAW / Path(path).name
    device = (raw / "device").resolve(strict=True)
    interface = device.parent
    info = hid._node(Path(path))
    expected = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
    if (raw / "dev").read_text().strip() != expected or (device / "report_descriptor").read_bytes() != hid.REPORT:
        raise TargetError("hid-mismatch")
    binding = (field("serial"), info.st_ino, expected)
    keyboard, = (board / f"{port}:1.1").glob("0003:*/report_descriptor")
    if not (field("speed") == "12" and field("bConfigurationValue") == "1"
            and interface == board / f"{port}:1.0"
            and (board / "descriptors").read_bytes() == _DESCRIPTORS
            and keyboard.read_bytes() == _KEYBOARD):
        raise TargetError("usb-descriptors")

    # Linux usbfs reserves 128 minors per bus. Both numbers are one-based.
    minor = (int(bus) - 1) * 128 + int(number) - 1
    node = USBFS / f"{int(bus):03d}" / f"{int(number):03d}"
    info = node.lstat()
    if not (field("dev") == f"189:{minor}" and info.st_rdev == os.makedev(189, minor)
            and node.resolve(strict=True) == node):
        raise TargetError("usb-node-mismatch")
    return node, _identity(info), binding


def _close(fd):
    try:
        os.close(fd)
        return
    except OSError:
        pass
    raise TargetError("usb-close")


@contextmanager
def usb_fd(port: str, path: str):
    """Yield one checked usbfs FD for pass_fds. Never retry or select by VID alone."""
    with ExitStack() as cleanup:
        try:
            node, identity, binding = _snapshot(port, path)
            fd = os.open(node, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY)
            cleanup.callback(_close, fd)
            if (fd < 3 or _identity(os.fstat(fd)) != identity
                    or _snapshot(port, path) != (node, identity, binding)):
                raise TargetError("usb-node-changed")
        except (OSError, ValueError, RuntimeError, OverflowError):
            pass
        else:
            yield fd
            return
        # Do not chain an OS exception containing a device path or descriptor.
        raise TargetError("usb-unavailable")


def absent(port: str) -> bool:
    """Require the original port empty and no remaining Pico FIDO board."""
    if type(port) is not str or not valid_port(port):
        raise TargetError("selection")
    try:
        for device in hid.BUS.iterdir():
            if device.name == port or device.name.startswith(port + ":"):
                return False
            if ":" in device.name:
                continue
            ids = tuple((device / key).read_bytes().decode("ascii").removesuffix("\n").lower()
                        for key in ("idVendor", "idProduct"))
            if not all(re.fullmatch("[0-9a-f]{4}", value) for value in ids):
                raise TargetError("invalid-usb-id")
            if ids == FIDO.adapter.usb.sysfs:
                return False
        for raw in hid.HIDRAW.iterdir():
            device = (raw / "device").resolve(strict=True)
            # Other authenticators can have the same generic FIDO report.
            # Only a stale reference-board HID or the original port matters.
            if device.parent.parent.name == port or device.name.upper().startswith("0003:2E8A:10FE."):
                return False
        return True
    except (OSError, ValueError, RuntimeError):
        pass
    raise TargetError("inventory-unavailable")
