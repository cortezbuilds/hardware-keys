# SPDX-License-Identifier: GPL-3.0-only
"""Supervised RFC checks on one disposable, separately verified OATH lab build."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import time

from device_profiles.adapters.canokey import Binding, TargetError, absent
from . import flow
from .applet import Applet, AppletError
from .transport import TransportError, private_service


def _empty(connect, binding, expected=None):
    with connect(binding) as send:
        card = Applet(send)
        card.select()
        if expected is not None and card.handle != expected:
            raise flow.FlowError("store changed")
        if card.inventory() != {}:
            raise flow.FlowError("store not empty")
        return card.handle


def identity(path):
    """Private SHA-256 of the ROM-verified MAC rendered as twelve uppercase hex digits."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise TargetError("unsafe identity file")
        data = stream.read(66)
    if not re.fullmatch(rb"[0-9a-f]{64}\n?", data):
        raise TargetError("missing identity")
    return data.strip().decode("ascii")


def run(port, uart, disposable, expected, confirm=input):
    first = Binding.capture(port, uart)
    if hashlib.sha256(first.serial.encode("ascii")).hexdigest() != expected:
        raise TargetError("unrecognized board")
    with private_service() as connect:
        handle = _empty(connect, first)
        print("Exclusive PC/SC, T=1, ATR, applet and empty inventory confirmed.", flush=True)
        if not disposable:
            return
        with connect(first) as send:
            card = Applet(send)
            flow.start(card, expected_handle=handle)
        print("Four public fixtures, 42 TOTP checks and HOTP 0 through 4 passed.", flush=True)
        if confirm("Remove both cables and all power. Enter OFF once the board is dark: ") != "OFF":
            raise TargetError("power loss unconfirmed")
        for _ in range(21):
            if not absent(port, uart):
                raise TargetError("disconnect unconfirmed")
            time.sleep(.1)
        if confirm("Reconnect both cables to the same ports. Enter READY after boot: ") != "READY":
            raise TargetError("reconnection unconfirmed")
        second = first.reconnect()
        with connect(second) as send:
            flow.finish(Applet(send), handle)
        _empty(connect, second, handle)
        print("Same store, HOTP 5 through 9 and 42 TOTP checks passed. Inventory empty after reopen.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--port", required=True, help="native USB topology")
    parser.add_argument("--uart", required=True, help="serial bridge USB topology")
    parser.add_argument("--identity-file", type=Path, required=True,
                        help="private board identity digest recorded during ROM verification")
    parser.add_argument("--disposable", action="store_true",
                        help="authorize four public records, calculations and targeted deletion")
    args = parser.parse_args()
    try:
        run(args.port, args.uart, args.disposable, identity(args.identity_file))
    except (Exception, KeyboardInterrupt) as error:
        # Never interpolate device responses, command data or exception strings.
        reason = "environment"
        if isinstance(error, (TargetError, TransportError)):
            reason = "device or transport"
        elif isinstance(error, (flow.FlowError, AppletError)):
            reason = "applet or inventory"
        elif isinstance(error, (EOFError, KeyboardInterrupt)):
            reason = "interrupted"
        parser.exit(1, f"Stopped ({reason}). State may have changed. Do not retry.\n")


if __name__ == "__main__":
    main()
