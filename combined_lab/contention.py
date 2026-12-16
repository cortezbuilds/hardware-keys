# SPDX-License-Identifier: GPL-3.0-only
"""One CCID slot on the verified composite lab. No discovery, detach or reset."""

from contextlib import contextmanager
import ctypes as c
import os
import resource
import stat
from time import monotonic

from acceptance.isolation import Stop, require
from oath_lab import applet
from . import cards, service

# Linux x86-64, linux/usbdevice_fs.h. Only interface zero is claimed.
_BULK, _CLAIM, _RELEASE = 0xC0185502, 0x8004550F, 0x80045510
_OUT, _IN = 0x01, 0x81
_POWER, _OFF, _STATUS, _XFR = 0x62, 0x63, 0x65, 0x6F
_ACTIVE, _INACTIVE, _BUSY, _EXTEND = b"\0\0\0", b"\1\0\0", b"\x40\xe0\0", b"\x80\1\0"


class _Bulk(c.Structure):
    _fields_ = [("ep", c.c_uint), ("length", c.c_uint),
                ("timeout", c.c_uint), ("data", c.c_void_p)]


def _ioctl(fd, request, arg):
    # fcntl.ioctl can automatically retry EINTR in Python 3.14. A lost
    # completion must never cause us to send a second command.
    operation = c.CDLL(None).ioctl
    operation.argtypes = (c.c_int, c.c_ulong)
    operation.restype = c.c_int
    return operation(fd, request, c.byref(arg))


def _check(board, fd=None):
    service._check(board)
    require(service.pc._host_is_idle(), "ccid-client-active")
    if fd is not None:
        st = os.fstat(fd)
        node = board._native
        require(stat.S_ISCHR(st.st_mode) and (st.st_dev, st.st_ino, st.st_rdev)
                == (node.filesystem, node.inode, node.device), "ccid-node-changed")


def _bulk(board, fd, deadline, data=None):
    # One URB per frame. Read more than the 268-byte maximum, so a response
    # of exactly 64, 128, 192 or 256 bytes consumes its terminating ZLP.
    reading = data is None
    n = 5 * 64 if reading else len(data)
    buf = (c.c_ubyte * n)()
    try:
        if not reading:
            c.memmove(buf, data, n)
        _check(board, fd)
        timeout = min(3000, int(1000 * (deadline - monotonic())))
        require(timeout > 0, "ccid-timeout")
        transfer = _Bulk(_IN if reading else _OUT, n, timeout, c.addressof(buf))
        size = _ioctl(fd, _BULK, transfer)
        _check(board, fd)
        require(monotonic() <= deadline, "ccid-timeout")
        if reading:
            require(10 <= size <= 268, "ccid-read-failed")
            return bytes(buf[:size])
        require(size == n, "ccid-write-failed")
    finally:
        c.memset(buf, 0, n)


def _allowed(cmd, on_extend):
    # Only the readback and temporary signing-touch sequence in repeat_cards.
    if type(cmd) is not bytes or not 5 <= len(cmd) <= 261:
        return False
    if on_extend is not None:
        return (callable(on_extend) and len(cmd) == 38 and
                cmd[:5] == b"\0\x2a\x9e\x9a\x20" and not cmd[-1])
    if cmd[:4] == b"\0\xc0\0\0":
        return len(cmd) == 5
    if cmd[-1]:
        return False
    if cmd in (applet._SELECT, applet._LIST):
        return True
    if len(cmd) == 5:
        return ((cmd[:3] == b"\0\xca\0" and cmd[3] in (0x4F, 0x6E, 0x7A)) or
                (cmd[:3] == b"\0\xf7\0" and cmd[3] in (0x80, 0x81, 0x9B, 0x9C)))
    value = cmd[5:-1]
    if cmd[4] != len(value):
        return False
    if cmd[:4] == b"\0\xa4\4\0":
        return value in (cards.PGP, cards.PIV)
    if cmd[:4] == b"\0\xcb\x3f\xff":
        return value in (cards.TAG_9C, bytes.fromhex("5c035fc102"))
    if cmd[:4] == b"\0\x47\x81\0":
        return len(value) == 2 and value[0] in cards.ROLES and not value[1]
    if cmd[:4] == b"\0\xda\0\xd6":
        return value in (b"\1\x20", b"\0\x20")
    return (cmd[:3] == b"\0\x20\0" and value.isdigit() and
            len(value) == {0x81: 6, 0x83: 8}.get(cmd[3]))


class _Card:
    def __init__(self, board, fd):
        self.board = board
        self.fd = fd
        self.sequence = 0
        self.ready = True
        self.seconds = None

    def _exchange(self, opcode, data=b"", *, on_extend=None, competing=False):
        require(self.ready and self.sequence < 256, "ccid-session-stopped")
        self.ready = False
        sequence = self.sequence
        self.sequence += 1
        if opcode == _XFR:
            require(_allowed(data, on_extend), "ccid-unsupported-command")
        header = bytes([opcode]) + len(data).to_bytes(4, "little") + bytes([0, sequence, 0, 0, 0])
        deadline = monotonic() + (1 if competing else 45 if on_extend else 5)
        _bulk(self.board, self.fd, deadline, header + data)
        kind = 0x80 if opcode in (_XFR, _POWER) else 0x81
        for index in range(185):  # Firmware sends one extension every 250 ms, up to 45 s.
            frame = _bulk(self.board, self.fd, deadline)
            require(frame[0] == kind and int.from_bytes(frame[1:5], "little") == len(frame) - 10
                    and frame[5:7] == bytes([0, sequence]), "ccid-frame-mismatch")
            status, body = frame[7:10], frame[10:]
            if status != _EXTEND:
                break
            require(opcode == _XFR and not body, "ccid-unexpected-extension")
            if index == 0 and on_extend is not None:
                require(on_extend() is True, "ccid-probe-failed")
        else:
            raise Stop("ccid-excess-extensions")
        if opcode == _XFR:
            require(status == _ACTIVE and len(body) >= 2 and (on_extend is None or index > 0),
                    "ccid-transfer-failed")
        elif opcode == _POWER:
            require(status == _ACTIVE and body == service.pc._ATR, "ccid-atr-mismatch")
        else:
            expected = _BUSY if competing else _INACTIVE if opcode == _OFF else _ACTIVE
            require(status == expected and not body, "ccid-slot-mismatch")
        self.ready = True
        return body

    def send(self, command, *, on_extend=None):
        data = self._exchange(_XFR, command, on_extend=on_extend)
        return data[:-2], int.from_bytes(data[-2:], "big")

    def probe(self):
        """One competing GetSlotStatus while CTAP reports UPNEEDED."""
        require(self.seconds is None, "ccid-probe-reused")
        start = monotonic()
        self._exchange(_STATUS, competing=True)
        elapsed = monotonic() - start
        require(0 < elapsed < 1, "late-ccid-busy")
        self.seconds = elapsed
        return True


@contextmanager
def card(board):
    """Use a single supervised client, with PC/SC off and other tokens absent."""
    system = os.uname()
    require(system.sysname == "Linux" and system.machine == "x86_64" and
            c.sizeof(_Bulk) == 24 and _Bulk.data.offset == 16 and os.geteuid() and
            resource.getrlimit(resource.RLIMIT_CORE)[0] == 0, "unsupported-ccid-host")
    _check(board)
    try:
        fd = os.open(board.node, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        raise Stop("ccid-open-failed") from None
    try:
        _check(board, fd)
        require(_ioctl(fd, _CLAIM, c.c_uint(0)) == 0, "ccid-claim-failed")
        reader = _Card(board, fd)
        try:
            reader._exchange(_POWER)
            reader._exchange(_STATUS)
            yield reader
            # A fresh sequence must return active, with no pending reply.
            # Do not send further commands after an unconfirmed operation.
            reader._exchange(_STATUS)
            reader._exchange(_OFF)
        finally:
            reader.ready = False
            released = _ioctl(fd, _RELEASE, c.c_uint(0))
        require(released == 0, "ccid-release-failed")
    finally:
        os.close(fd)
