"""One reversible OpenPGP touch change on the selected ESP32-S3 lab board."""

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from functools import wraps
from hashlib import sha256
import os
import subprocess

from device_profiles import OPENPGP, Profile
from usb_checks import ATR, SELECT, middleware
from usb_checks.__main__ import target as usb_target


@dataclass(frozen=True)
class Target:
    port: str = field(repr=False)
    devnum: str = field(repr=False)
    touch: tuple[bool, bool, bool]  # signing, decryption, authentication
    _binding: bytes = field(repr=False)
    profile: Profile = OPENPGP

    @property
    def chip(self):
        return self.profile.board.chip  # selected board, no silicon attestation

    def same_card(self, other: "Target") -> bool:
        """For an expected board restart only. Writes require exact equality."""
        return isinstance(other, Target) and replace(self, devnum=other.devnum) == other


class ProvisionError(Exception):
    """Fixed UI reason. Never return reader, APDU or prompt diagnostics."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _require(condition, code):
    if not condition:
        raise ProvisionError(code)


def _guard(default):
    """Keep driver exception chains and sensitive stack frames inside this worker."""
    def decorate(function):
        @wraps(function)
        def run(*args, **kwargs):
            try:
                return function(*args, **kwargs)
            except ProvisionError as exc:
                code = exc.code
            except Exception:
                code = default
            raise ProvisionError(code)
        return run
    return decorate


@_guard("pinentry")
def _ask_pin() -> bytearray:
    # Private Assuan pipes, no external cache opt-in, no shell or askpass.
    env = {k: os.environ[k] for k in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
                                     "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY") if k in os.environ}
    _require(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"), "pinentry")
    env.update(PATH="/usr/bin:/bin", LC_ALL="C.UTF-8")
    request = (b"SETTITLE Hardware Keys\n"
               b"SETDESC ESP32-S3 lab board - change OpenPGP touch policy\n"
               b"SETPROMPT Administrator PIN:\nGETPIN\nBYE\n")
    proc = subprocess.run(["/usr/bin/pinentry-qt"], input=request, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
    lines = [line for line in proc.stdout.splitlines()
             if not line.startswith(b"S PINENTRY_LAUNCHED ")]
    for line in lines:
        if line.startswith(b"ERR "):
            if (int(line.split()[1]) & 0xFFFF) in (99, 198):
                raise ProvisionError("cancelled")
            raise ProvisionError("pinentry")
    _require(proc.returncode == 0 and len(lines) == 7 and lines[0].startswith(b"OK")
             and lines[1:4] == [b"OK"] * 3 and lines[4].startswith(b"D ")
             and lines[5] == b"OK" and lines[6].startswith(b"OK"), "pinentry")
    return bytearray(lines[4][2:])


def _usb(port, devnum):
    with usb_target(port) as device:
        _require(str(device.address) == devnum, "changed")
        return device.serial_number


def _send(card, command, reason="target"):
    try:
        data, hi, lo = card.transmit(command)
    except Exception:
        raise ProvisionError(reason) from None
    _require((hi, lo) == (0x90, 0), reason)
    return bytes(data)


def _connect(card):
    from smartcard.scard import SCARD_SHARE_EXCLUSIVE

    card.connect(mode=SCARD_SHARE_EXCLUSIVE)


@contextmanager
def _session(port, devnum):
    serial = _usb(port, devnum)
    reader = middleware.only_reader(middleware.readers())
    card = reader.createConnection()
    try:
        _connect(card)
        _require(bytes(card.getATR()) == ATR, "target")
        _send(card, list(SELECT))
        yield card, serial, str(reader)
    finally:
        card.release()


def _read(port, devnum, card, serial, reader):
    def get(tag):
        return _send(card, [0, 0xCA, 0, tag, 0])

    _require(get(0x4F) == OPENPGP.adapter.aid(serial), "target")
    keys = get(0xC5)
    slots = {keys[i:i+20] for i in range(0, 60, 20)}
    _require(len(keys) == 60 and len(slots) == 3 and bytes(20) not in slots, "unsupported")
    status = get(0xC4)
    _require(len(status) == 7 and status[6] == 3, "retries")
    _require(status[3] == 127 and get(0xF9) == b"\x81\x01\x00", "unsupported")
    flags = [get(tag) for tag in (0xD6, 0xD7, 0xD8)]
    _require(all(f in (b"\x00\x20", b"\x01\x20") for f in flags), "unsupported")
    _require(_usb(port, devnum) == serial and middleware.reader_name() == reader, "changed")
    binding = sha256(serial.encode("ascii") + reader.encode("ascii") + keys + status).digest()
    return Target(port, devnum, tuple(bool(f[0]) for f in flags), binding)


@_guard("target")
def inspect_target(port: str, devnum: str) -> Target:
    with _session(port, devnum) as session:
        return _read(port, devnum, *session)


def recheck(target: Target) -> None:
    _require(target.profile == OPENPGP, "unsupported")
    _require(inspect_target(target.port, target.devnum) == target, "changed")


@_guard("target")
def apply(target: Target, role: int, enabled: bool) -> None:
    """One explicit operation, never automatically retry or roll back a write."""
    _require(target.profile == OPENPGP and target.profile.supports("touch"), "unsupported")
    _require(type(role) is int and 0 <= role < 3 and type(enabled) is bool
             and target.touch[role] != enabled, "unsupported")
    flags = list(target.touch)
    flags[role] = enabled
    expected = replace(target, touch=tuple(flags))
    recheck(target)
    attempted = failed = False
    pin = _ask_pin()
    try:
        _require(pin.isdigit() and 8 <= len(pin) <= 127, "pinentry")
        with _session(target.port, target.devnum) as session:
            card = session[0]
            _require(_read(target.port, target.devnum, *session) == target, "changed")
            verify = [0, 0x20, 0, 0x83, len(pin), *pin]
            try:
                _send(card, verify, "auth")
                _require(_read(target.port, target.devnum, *session) == target, "changed")
                attempted = True
                _send(card, [0, 0xDA, 0, 0xD6 + role, 2, int(enabled), 0x20], "readback")
            finally:
                verify[:] = [0] * len(verify)
                # Reset PW3 verification status even when a write fails.
                _send(card, [0, 0x20, 0xFF, 0x83, 0], "readback")
    except Exception:
        if not attempted:
            raise
        failed = True
    finally:
        pin[:] = bytes(len(pin))
    # Even a failed PUT or logout may have left a changed card. Inspect it
    # once on a fresh connection, but never turn an ambiguous write into success.
    try:
        current = inspect_target(target.port, target.devnum)
    except ProvisionError:
        raise ProvisionError("readback") from None
    _require(current == expected and not failed, "readback")
