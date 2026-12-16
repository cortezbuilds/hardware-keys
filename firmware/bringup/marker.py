# SPDX-License-Identifier: MPL-2.0
"""Derive the installation marker from an already verified ESP32-S3 build."""
import hashlib


def marker(app: bytes, elf: bytes) -> bytes:
    """Bind the lab store to the ELF digest in its ESP-IDF app descriptor."""
    digest = hashlib.sha256(elf).digest()
    if (len(app) < 0xd0 or app[0] != 0xe9 or app[12:14] != b"\x09\x00"
            or app[0x20:0x24] != b"\x32\x54\xcd\xab" or not elf.startswith(b"\x7fELF")
            or app[0xb0:0xd0] != digest):
        raise ValueError("ESP32-S3 application and ELF mismatch")
    return b"cortezbuilds/combined/lab/v1".ljust(32, b"\0") + digest
