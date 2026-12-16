# SPDX-License-Identifier: GPL-3.0-only
"""Explicit combined lab selection. This adapter never opens a device."""

from dataclasses import dataclass
import os
from pathlib import Path
import stat

from .. import COMBINED_LAB, UsbId, valid_port
from .canokey import TargetError, identity


class CombinedLab:
    # Private test pair shared with unrelated experiments. Never auto-select.
    usb = UsbId(0x1209, 0x0001)
    capabilities = frozenset({"combined-overview", "combined-compare"})


def _require(ok):
    if not ok:
        raise TargetError("unsupported combined selection")


def _unique_bridge(path):
    # Other reference boards may be powered over serial. Refuse a second
    # accessible matching bridge before touching modem control lines.
    for entry in Path("/sys/class/tty").glob("ttyACM[0-9]*"):
        other = Path("/dev") / entry.name
        if other != path and os.access(other, os.R_OK | os.W_OK):
            usb = (entry / "device").resolve(strict=True).parent
            pair = tuple((usb / name).read_text().strip() for name in ("idVendor", "idProduct"))
            _require(pair != COMBINED_LAB.board.bridge.sysfs)


@dataclass(frozen=True, repr=False)
class Target:
    port: str
    uart: str
    serial: str
    rom_digest: bytes

    @classmethod
    def load(cls, port, uart, serial, path, *, profile=COMBINED_LAB):
        """Use the operator's previous private ROM binding. No learning mode."""
        try:
            _require(profile is COMBINED_LAB and profile.adapter is CombinedLab)
            _require(all(type(s) is str and valid_port(s) for s in (port, uart)) and port != uart)
            _require(type(serial) is str and profile.board.valid_bridge_node(serial))
            _require(Path(path).is_absolute())
            digest = bytes.fromhex(identity(path))
            _require(len(digest) == 32 and any(digest))
            return cls(port, uart, serial, digest)
        except Exception:
            pass
        raise TargetError("invalid combined selection")

    def capture(self):
        """Match both USB nodes, serial node and HID even on a USB address reuse."""
        from combined_lab import target
        from oath_lab import transport

        _require(COMBINED_LAB.adapter is CombinedLab and CombinedLab.usb.sysfs == target._SHARED
                 and COMBINED_LAB.supports("combined-overview")
                 and COMBINED_LAB.board.valid_bridge_node(self.serial)
                 and type(self.rom_digest) is bytes and len(self.rom_digest) == 32
                 and any(self.rom_digest))
        _require(os.geteuid() and transport._SOCKET not in os.environ and transport._host_is_idle())
        board = target.Binding.capture(self.port, self.uart)
        path = Path(self.serial)
        tty = Path("/sys/class/tty") / path.name
        bridge = (target.BUS / self.uart).resolve(strict=True)
        _require((tty / "device").resolve(strict=True).parent == bridge)
        _unique_bridge(path)
        node = target._node(path, tty)
        _require(all(os.access(p, os.R_OK | os.W_OK) for p in (board.node, board.guard(), path)))
        _require(stat.S_ISCHR(path.lstat().st_mode) and node == target._node(path, tty))
        return board, node
