# SPDX-License-Identifier: GPL-3.0-only
"""Short APDUs for the disposable CanoKey OATH lab build.

The caller owns one exclusive connection to a verified board. Every command
requires a complete success response. Never replay a command after failure.
"""

from collections.abc import Callable
from types import MappingProxyType

from .vectors import FACTORS, seed


TYPES = MappingProxyType({
    b"LAB-HOTP": 0x11,
    b"LAB-TOTP-1": 0x21,
    b"LAB-TOTP-256": 0x22,
    b"LAB-TOTP-512": 0x23,
})
_ALGORITHMS = {1: "sha1", 2: "sha256", 3: "sha512"}
_SELECT = bytes.fromhex("00 a4 04 00 07 a0000005272101 00")
_VERSION = bytes.fromhex("79 03 00 01 00 71 08")
_LIST = bytes.fromhex("00 a1 00 00 00")


class AppletError(RuntimeError):
    """Stop the run. A command may have changed state even if its reply was lost."""


def valid_handle(handle: object) -> bool:
    """Mirror the store's rejection of blank and erased handles."""
    return type(handle) is bytes and len(handle) == 8 and handle not in (bytes(8), b"\xff" * 8)


def _profile(name: bytes) -> tuple[int, int]:
    if type(name) is not bytes or name not in TYPES:
        raise AppletError("Unknown lab fixture")
    kind = TYPES[name]
    return kind, 6 if kind == 0x11 else 8


def _field(tag: int, data: bytes) -> bytes:
    return bytes([tag, len(data)]) + data


class Applet:
    def __init__(self, exchange: Callable[[bytes], tuple[bytes, int]]):
        self._exchange = exchange
        self._handle = None
        self._expected = None
        self._stopped = False

    def _check(self, condition: bool, message: str) -> None:
        if not condition:
            self._stopped = True
            raise AppletError(message)

    def _send(self, command: bytes) -> bytes:
        self._check(not self._stopped, "OATH session stopped")
        if command == _SELECT:
            self._check(self._handle is None, "OATH already selected")
        else:
            self._check(self._handle is not None, "Select OATH first")
        self._stopped = True
        try:
            reply = self._exchange(command)
        except Exception:
            # Transport errors may contain private data. Raise outside the handler.
            reply = None
        self._check(type(reply) is tuple and len(reply) == 2 and type(reply[0]) is bytes
                    and type(reply[1]) is int and reply[1] == 0x9000,
                    "Invalid or unsuccessful OATH reply")
        self._stopped = False
        return reply[0]

    def select(self) -> None:
        data = self._send(_SELECT)
        # A protected store also returns a challenge and algorithm. Stop on either.
        handle = data[len(_VERSION):]
        self._check(data.startswith(_VERSION) and valid_handle(handle),
                    "Protected or unexpected OATH applet")
        self._handle = handle

    @property
    def handle(self) -> bytes:
        """Opaque store continuity check. The caller verifies the board separately."""
        self._check(not self._stopped and self._handle is not None, "OATH handle unavailable")
        return self._handle

    def inventory(self) -> dict[bytes, int]:
        data = self._send(_LIST)
        entries = {}
        while data:
            self._check(len(data) >= 3 and data[0] == 0x72 and 1 < data[1] <= len(data) - 2,
                        "Malformed OATH inventory")
            end = 2 + data[1]
            kind, name = data[2], data[3:end]
            self._check(TYPES.get(name) == kind and name not in entries,
                        "Unexpected or duplicate OATH entry")
            entries[name] = kind
            data = data[end:]
        self._check(self._expected is None or entries == self._expected,
                    "OATH inventory changed unexpectedly")
        self._expected = entries.copy()
        return entries

    def _mutate(self, instruction: int, body: bytes, expected: dict[bytes, int]) -> None:
        data = self._send(bytes([0, instruction, 0, 0, len(body)]) + body)
        self._check(data == b"", "Unexpected OATH write reply")
        self._expected = expected
        self.inventory()

    def put(self, name: bytes, algorithm: str, *, counter: int | None = None) -> None:
        kind, digits = _profile(name)
        if type(algorithm) is not str or algorithm != _ALGORITHMS[kind & 0x0F]:
            raise AppletError("Algorithm does not match fixture")
        hotp = kind == 0x11
        if (hotp and (type(counter) is not int or counter != 0)) or (not hotp and counter is not None):
            raise AppletError("Only HOTP uses an initial counter of zero")
        body = _field(0x71, name) + _field(0x73, bytes([kind, digits]) + seed(algorithm))
        if hotp:
            body += _field(0x7A, bytes(4))
        entries = self.inventory()
        self._check(name not in entries, "Refusing to overwrite an OATH entry")
        entries[name] = kind
        self._mutate(0x01, body, entries)

    def calculate(self, name: bytes, factor: int | None) -> str:
        kind, digits = _profile(name)
        if kind == 0x11:
            if factor is not None:
                raise AppletError("HOTP advances the stored counter")
            # The lab protocol uses a zero challenge for the device-managed counter.
            factor = 0
        elif type(factor) is not int or factor not in FACTORS:
            raise AppletError("Expected a lab time step")
        self._check(name in self.inventory(), "Missing OATH fixture")
        body = _field(0x71, name) + _field(0x74, factor.to_bytes(8, "big"))
        data = self._send(bytes([0, 0xA2, 0, 1, len(body)]) + body + b"\x00")
        self._check(len(data) == 7 and data[:3] == bytes([0x76, 5, digits]) and data[3] < 128,
                    "Invalid truncated OATH reply")
        return str(int.from_bytes(data[3:], "big") % (10 ** digits)).zfill(digits)

    def delete(self, name: bytes) -> None:
        _profile(name)
        entries = self.inventory()
        self._check(name in entries, "Missing OATH fixture")
        del entries[name]
        self._mutate(0x02, _field(0x71, name), entries)
