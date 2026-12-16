# SPDX-License-Identifier: GPL-3.0-only
"""A private PC/SC socket with one combined lab device at a time."""

from contextlib import contextmanager
import os
from pathlib import Path
import sys
import tempfile

from oath_lab import transport as pc
from .target import Binding, _SHARED

NAME = "Cortez Builds Composite Lab"


def _check(binding):
    pc._require(type(binding) is Binding and pc._host_is_idle(during_private_session=True), "unexpected card environment")
    binding.check()


def _reader(scard, binding):
    _check(binding)
    rc, ctx = scard.SCardEstablishContext(scard.SCARD_SCOPE_SYSTEM)
    pc._require(rc == 0, "private context failed")
    try:
        name = pc._reader(scard, ctx, NAME)
        _check(binding)
        return name
    finally:
        pc._require(scard.SCardReleaseContext(ctx) == 0, "context release failed")


def _guarded(binding, socket, exchange):
    def check():
        _check(binding)
        pc._require(os.environ.get(pc._SOCKET) == socket, "private socket changed")

    def send(command):
        check()
        result = exchange(command)
        check()
        return result

    return send


@contextmanager
def private_service(*, parent="/tmp"):
    """Fresh unprivileged process. Reuse the same private pathname after power loss."""
    pc._require(os.geteuid() and pc._SOCKET not in os.environ and "smartcard.scard" not in sys.modules
                and b"libpcsclite" not in Path("/proc/self/maps").read_bytes() and pc._host_is_idle(),
                "unexpected host client or daemon")
    with tempfile.TemporaryDirectory(prefix="combined-", dir=parent) as directory:
        root = Path(directory)
        pc._driver(root, _SHARED, NAME)
        socket = str(root / "socket/pcscd.comm")
        os.environ[pc._SOCKET] = socket
        try:
            from smartcard import scard

            @contextmanager
            def connect(binding):
                _check(binding)
                pc._require(os.environ.get(pc._SOCKET) == socket)
                pc._require(pc._host_is_idle(), "host PC/SC active")
                with pc._daemon(root, binding):
                    def guard():
                        pc._require(os.environ.get(pc._SOCKET) == socket)
                        return _reader(scard, binding)

                    @contextmanager
                    def raw():
                        guard()
                        with pc._card(scard, binding, NAME) as exchange:
                            yield _guarded(binding, socket, exchange)

                    guard()
                    yield raw, guard
                    guard()
                pc._require(pc._host_is_idle(), "host PC/SC active")

            yield connect
        finally:
            os.environ.pop(pc._SOCKET, None)
