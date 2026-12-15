"""Offline checks for the combined N05–N08 application in piv_lab/build.md."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import stat


# Trust these reviewed pins, never a checksum or manifest beside the selected file.
SOURCE = ("Pico OpenPGP 9b232765dc32 · SDK c9a722795cc8 · ESP-IDF v5.5 · "
          "software AES + button and OpenSC patches (hardware-keys f66c79a)")
DIGEST = "13d12b4ac7e033859f34149a58465db0a7cba910654035eff86372eed978becc"
SIZE = 571_360
TARGET = "ESP32-S3"

# M01's 4 MiB layout. Only the occupied factory application sectors are erased.
OFFSET = 0x20000
FACTORY_END = 0x120000
STORAGE = 0x200000
FLASH_SIZE = 0x400000
SECTOR = 0x1000
ERASE_END = (OFFSET + SIZE + SECTOR - 1) // SECTOR * SECTOR


class FirmwareError(Exception):
    """Fixed UI reason without user-provided filenames or file contents."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _read(path: Path) -> bytes:
    # Linux O_PATH lets us reject even device nodes and FIFOs without opening
    # them for I/O. Walk relative to pinned directories so no link is followed.
    with ExitStack() as stack:
        fd = None
        for part in path.parts:
            fd = os.open(part, os.O_PATH | os.O_NOFOLLOW, dir_fd=fd)
            stack.callback(os.close, fd)
        if fd is None:
            raise FirmwareError("file")
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise FirmwareError("file")
        if info.st_size != SIZE:
            raise FirmwareError("size")
        # Reopen the checked inode, never the possibly replaced selection.
        with open(f"/proc/self/fd/{fd}", "rb") as image:
            return image.read(SIZE + 1)


def _check(data: bytes, target: str) -> None:
    if target != TARGET:
        raise FirmwareError("target")
    if type(data) is not bytes or len(data) != SIZE:
        raise FirmwareError("size")
    if not (OFFSET == 0x20000 and OFFSET % SECTOR == 0 and ERASE_END % SECTOR == 0
            and 0 <= ERASE_END - OFFSET - len(data) < SECTOR
            and ERASE_END <= FACTORY_END <= STORAGE < FLASH_SIZE):
        raise FirmwareError("layout")
    # ESP image magic, DIO / 4 MiB / 80 MHz, S3 chip ID, appended hash flag.
    if (data[0] != 0xE9 or data[2:4] != b"\x02\x2f"
            or data[12:14] != b"\x09\x00" or data[23] != 1):
        raise FirmwareError("header")
    if sha256(data).hexdigest() != DIGEST or sha256(data[:-32]).digest() != data[-32:]:
        raise FirmwareError("digest")


def verify(path: Path, target: str) -> bytes:
    """Return an immutable image snapshot, suitable for an offline rehearsal."""
    if target != TARGET:
        raise FirmwareError("target")
    try:
        data = _read(path)
    except (OSError, ValueError):
        raise FirmwareError("file") from None
    _check(data, target)
    return data


def _program(flash: bytearray, data: bytes) -> None:
    flash[OFFSET:ERASE_END] = b"\xff" * (ERASE_END - OFFSET)
    flash[OFFSET:OFFSET + len(data)] = data


def simulate(data: bytes, target: str) -> None:
    """Revalidate, install into synthetic flash and check the entire result."""
    _check(data, target)
    original = bytes(range(256)) * (FLASH_SIZE // 256)
    flash = bytearray(original)
    _program(flash, data)
    end = OFFSET + len(data)
    if (flash[:OFFSET] != original[:OFFSET] or flash[OFFSET:end] != data
            or flash[end:ERASE_END] != b"\xff" * (ERASE_END - end)
            or flash[ERASE_END:] != original[ERASE_END:]):
        raise FirmwareError("readback")
