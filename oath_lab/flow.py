# SPDX-License-Identifier: GPL-3.0-only
"""Two phases in one supervised run. No retry, reset or disk-based resume."""

from . import vectors
from .applet import TYPES, valid_handle


_HOTP = b"LAB-HOTP"
_TOTP = ((b"LAB-TOTP-1", "sha1"), (b"LAB-TOTP-256", "sha256"), (b"LAB-TOTP-512", "sha512"))


class FlowError(ValueError):
    """Fixed diagnostic only, never an applet reply or current code."""


def _call(reason, operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except Exception:
        pass
    raise FlowError(reason)


def _check_handle(handle):
    if not valid_handle(handle):
        raise FlowError("invalid store handle")


def _select(applet):
    vectors.validate()
    _call("select failed", applet.select)
    handle = _call("store handle unavailable", getattr, applet, "handle")
    _check_handle(handle)
    return handle


def _inventory(applet, expected):
    items = _call("inventory unavailable", applet.inventory)
    if type(items) is not dict or items != expected:
        raise FlowError("unexpected inventory")


def _calculate(applet, name, factor, expected):
    result = _call("calculation unconfirmed", applet.calculate, name, factor)
    if type(result) is not str or result != expected:
        raise FlowError("HOTP mismatch" if factor is None else "TOTP mismatch")


def _time_checks(applet):
    for seconds, *answers in vectors.TOTP:
        factor = vectors.moving_factor(seconds)
        for (name, _), expected in zip(_TOTP, answers, strict=True):
            _calculate(applet, name, factor, expected)
    for seconds in vectors.BOUNDARY_SECONDS:
        factor = vectors.moving_factor(seconds)
        for name, algorithm in _TOTP:
            _calculate(applet, name, factor, vectors.hotp(algorithm, factor, 8))


def start(applet, *, expected_handle=None) -> None:
    """On the exclusive, empty lab applet, leave HOTP ready for counter 5."""
    if expected_handle is not None:
        _check_handle(expected_handle)
    handle = _select(applet)
    if expected_handle is not None and handle != expected_handle:
        raise FlowError("OATH store changed")
    _inventory(applet, {})
    _call("put unconfirmed", applet.put, _HOTP, "sha1", counter=0)
    for name, algorithm in _TOTP:
        _call("put unconfirmed", applet.put, name, algorithm)
    _inventory(applet, TYPES)
    _time_checks(applet)
    for expected in vectors.HOTP[:5]:
        _calculate(applet, _HOTP, None, expected)
    _inventory(applet, TYPES)


def finish(applet, expected_handle: bytes) -> None:
    """Only after the caller confirms power loss and rebinds the same board."""
    _check_handle(expected_handle)
    if _select(applet) != expected_handle:
        raise FlowError("OATH store changed")
    _inventory(applet, TYPES)
    for expected in vectors.HOTP[5:]:
        _calculate(applet, _HOTP, None, expected)
    _time_checks(applet)
    remaining = TYPES.copy()
    _inventory(applet, remaining)
    for name in TYPES:
        _call("delete unconfirmed", applet.delete, name)
        del remaining[name]
        _inventory(applet, remaining)
