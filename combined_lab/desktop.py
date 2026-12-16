# SPDX-License-Identifier: GPL-3.0-only
"""Supervised Qt backend for one combined board. No credential operations."""

from dataclasses import astuple
from hashlib import sha256
import json
import multiprocessing
import os
import re
import resource
import tempfile
from threading import Lock
from time import monotonic

from device_profiles import COMBINED_LAB
from device_profiles.adapters.combined import Target
from .target import Binding


class Unavailable(Exception):
    """Fixed diagnostic. Never propagate driver messages to Qt."""


def _check(ok):
    if not ok:
        raise Unavailable("combined check stopped")


def _stamp(board):
    # All fields are fixed Linux paths or primitive numbers. The digest stays
    # inside this process family and never serves as a firmware signature.
    return sha256(repr(astuple(board)).encode()).hexdigest()


def _inspect(target, selected, compare, cancelled, *, directory="/tmp"):
    from . import overview

    _check(type(target) is Target and type(compare) is bool and cancelled() is False)
    _check(target.capture() == selected)
    board, tty = selected
    if compare:
        from .compare import verify
        _check(COMBINED_LAB.supports("combined-compare") and cancelled() is False)
        after = verify(board, target.serial, target.rom_digest, cancelled)
        _check(type(after) is Binding and board._bridge == after._bridge
               and board._native != after._native and board._hid != after._hid)
        board = after
    _check(cancelled() is False and target.capture() == (board, tty))
    result = overview.observe(board, cancelled, parent=directory)
    _check(cancelled() is False and target.capture() == (board, tty))
    return _stamp(board), result


def _worker(pipe, target, selected, compare, directory):
    # Each job owns a fresh process. PC/SC can cache its socket at first use.
    # No subprocess output, crash dump, APDUs or raw device errors go to Qt.
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        with open(os.devnull, "r+b") as null:
            for fd in (0, 1, 2):
                os.dup2(null.fileno(), fd)
        result = _inspect(target, selected, compare, pipe.poll, directory=directory)
        pipe.send_bytes(json.dumps(result, allow_nan=False).encode("ascii"))
    except Exception:
        pass
    finally:
        pipe.close()


def _run(target, selected, compare, cancelled):
    # Keep cleanup in the supervisor even if a blocked driver times out.
    with tempfile.TemporaryDirectory(prefix="hk-", dir="/tmp") as directory:
        return _supervise(target, selected, compare, cancelled, directory)


def _supervise(target, selected, compare, cancelled, directory):
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    worker = context.Process(target=_worker, args=(child, target, selected, compare, directory))
    # Cancellation is cooperative. Never kill a healthy ROM cleanup midway.
    with parent, child:
        worker.start()
        child.close()
        deadline = monotonic() + (240 if compare else 60)
        stopping = False
        try:
            while worker.is_alive():
                if not stopping and cancelled() is not False:
                    stopping = True
                    parent.send_bytes(b"cancel")
                _check(monotonic() < deadline)
                worker.join(.05)
            _check(not stopping and worker.exitcode == 0 and cancelled() is False)
            return json.loads(parent.recv_bytes(1024))
        finally:
            if worker.is_alive():
                worker.kill()
                worker.join()
            worker.close()


def _summary(values):
    # Accept only the reviewed, fully provisioned lab state. No driver string
    # is ever a display label. Do not infer the health of missing applets.
    expected = {"user_tries": 3, "admin_tries": 3, "piv_tries": 3, "fido_tries": 8}
    _check(type(values) is dict and values.keys() == expected.keys() | {"pgp_count", "touch", "peer_digest"})
    _check(all(type(values[k]) is int and values[k] == v for k, v in expected.items()))
    count = values["pgp_count"]
    _check(type(count) is int and 7 <= count <= 0xffffff)
    flags = values["touch"]
    _check(type(flags) is list and len(flags) == 3 and all(f is False for f in flags))
    digest = values["peer_digest"]
    _check(type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest) and int(digest, 16))
    return digest, dict(expected, pgp_count=count, touch=tuple(flags))


class Session:
    """Explicit selection, then one comparison and guarded refreshes.

    The GUI owns one Session. An outage always retires the selection.
    Keep the first peer reference for the lifetime of the window, including
    through cancellation and physical reconnection.
    """

    def __init__(self, target):
        _check(type(target) is Target)
        self._target = target
        self._lock = Lock()
        self._reference = None
        self.invalidate()

    def invalidate(self):
        self._selected = None
        self._verified = self._lost = False

    def _capture(self):
        current = self._target.capture()
        _check(not self._lost and (self._selected is None or self._selected == current))
        return current

    def available(self):
        try:
            self._capture()
            return True
        except Exception:
            self._lost = self._selected is not None
            self._verified = False
            return False

    def select(self):
        if self._selected is not None:
            return False
        try:
            self._selected = self._capture()
            return True
        except Exception:
            return False

    def bound(self):
        return self._verified and self.available()

    def inspect(self, cancelled):
        _check(self._lock.acquire(blocking=False))
        try:
            _check(self._selected is not None and not self._lost and cancelled() is False)
            selected = self._selected
            _check(self._capture() == selected)
            compare = not self._verified
            stamp, values = _run(self._target, selected, compare, cancelled)
            _check(self._selected is selected and not self._lost and cancelled() is False)
            board, tty = after = self._target.capture()
            before = selected[0]
            _check(tty == selected[1] and _stamp(board) == stamp and board._bridge == before._bridge)
            if compare:
                _check(board._native != before._native and board._hid != before._hid)
            else:
                _check(after == selected)
            reference = _summary(values)
            _check(self._reference is None or self._reference == reference)
            _check(cancelled() is False)
            self._reference = reference
            self._selected, self._verified = after, True
            return reference[1].copy()
        except Exception:
            self.invalidate()
        finally:
            self._lock.release()
        raise Unavailable("combined check stopped")
