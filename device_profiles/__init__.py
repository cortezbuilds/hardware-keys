# SPDX-License-Identifier: GPL-3.0-only
"""Physical lab boards and explicit firmware choices. Importing this opens no devices."""

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class UsbId:
    vendor: int
    product: int

    @property
    def sysfs(self):
        return f"{self.vendor:04x}", f"{self.product:04x}"


@dataclass(frozen=True)
class Board:
    family: str
    chip: str
    rom_id: int
    physical_flash: str
    bridge: UsbId
    serial_node: str

    def valid_bridge_node(self, path):
        return bool(path and re.fullmatch(self.serial_node, path))


# The lab board's physical flash is larger than the reviewed application's layout.
ESP32S3 = Board("esp32s3", "ESP32-S3", 9, "16MB", UsbId(0x1A86, 0x55D3), r"/dev/ttyACM[0-9]+")


@dataclass(frozen=True)
class Profile:
    board: Board
    firmware: str

    @property
    def adapter(self):
        """Only reviewed pairs have adapters. Build-only paths never import one."""
        if self == OPENPGP:
            from .adapters.pico import OpenPGP
            return OpenPGP
        if self == FIDO:
            from .adapters.pico import Fido
            return Fido
        if self == COMBINED_LAB:
            from .adapters.combined import CombinedLab
            return CombinedLab
        if self == OATH_LAB:
            from .adapters.canokey import OathLab
            return OathLab
        return None

    def supports(self, operation):
        adapter = self.adapter
        return adapter is not None and operation in adapter.capabilities


OPENPGP = Profile(ESP32S3, "pico-openpgp")
FIDO = Profile(ESP32S3, "pico-fido")
CANOKEY_CORE = Profile(ESP32S3, "canokey-core")
OATH_LAB = Profile(ESP32S3, "canokey-oath-lab")
COMBINED_LAB = Profile(ESP32S3, "canokey-combined-lab")


def valid_port(port):
    return bool(re.fullmatch(r"[1-9][0-9]*-[1-9][0-9]*(?:\.[1-9][0-9]*)*", port))


def valid_devnum(value):
    return bool(re.fullmatch(r"[1-9][0-9]{0,2}", value) and int(value) <= 127)
