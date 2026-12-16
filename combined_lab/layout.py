# SPDX-License-Identifier: GPL-3.0-only
"""Read-only checks for reusing a lab board with the separate OATH store."""

from hashlib import sha256
import json
from pathlib import Path

FIRMWARE = Path(__file__).resolve().parents[1] / "firmware"
SECTOR = 4096
MIB = 1 << 20
PRESERVED = 2 * MIB
COMBINED = 3 * MIB
# Sector boundaries include the full larger image and no unrelated bytes.
SLOTS = ((0, 0x6000), (0x8000, 0x9000), (0x20000, 0x6E000))
NAMES = ("bootloader/bootloader.bin", "partition_table/partition-table.bin")


def _require(condition):
    if not condition:
        raise ValueError("unexpected lab flash layout or contents")


def images(previous, candidate):
    """Compare with the two manifests after independent build audits."""
    old = json.loads((FIRMWARE / "oath/expected.json").read_text())
    new = json.loads((FIRMWARE / "bringup/expected.json").read_text())

    def checked(directory, manifest, app):
        data = []
        for name in (*NAMES, app + ".bin", app + ".elf"):
            image = (directory / name).read_bytes()
            _require(manifest[name] == {"bytes": len(image), "sha256": sha256(image).hexdigest()})
            data.append(image)
        return data[:3]

    original = checked(previous, old, "ck_oath_lab")
    current = checked(candidate, new["files"], "ck_platform")
    marker = b"cortezbuilds/combined/lab/v1".ljust(32, b"\0") + current[2][0xb0:0xd0]
    _require(len(marker) == 64 and sha256(marker).hexdigest() == new["marker"])
    for (lo, hi), before, after in zip(SLOTS, original, current, strict=True):
        _require(0 < len(before) <= hi - lo and hi - lo - SECTOR < len(after) <= hi - lo
                 and not (lo % SECTOR or hi % SECTOR) and hi <= PRESERVED)
    return tuple(original), tuple(current), marker


def verify_images(read, expected):
    """Read through the last sector, including any previously unused tail."""
    for (lo, hi), image in zip(SLOTS, expected, strict=True):
        _require(0 < len(image) <= hi - lo and read(lo, hi - lo) == image.ljust(hi - lo, b"\xff"))


def verify_space(read, marker=b""):
    """Pre-install or unbooted marker readback only. Never accept used space."""
    _require(len(marker) in (0, 64) and read(COMBINED, MIB) == marker.ljust(MIB, b"\xff"))


def preserved_digest(read):
    data = read(PRESERVED, MIB)
    _require(len(data) == MIB and data != b"\xff" * MIB)
    return sha256(data).digest()
