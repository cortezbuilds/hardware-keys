# SPDX-License-Identifier: GPL-3.0-only
"""Supervised overlap and recovery on the disposable combined target only."""

from contextlib import ExitStack
import os
import select
import stat
from time import monotonic, sleep

from acceptance.isolation import require
from oath_lab import applet, flow
from . import repeat_cards, target


def _missing(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def _gone(board, cold):
    native = target.BUS / board.native_port
    bridge = target.BUS / board.serial_port
    require(_missing(native) and _missing(board.node) and _missing(board._hid.path),
            "native-still-present")
    if cold:
        require(_missing(bridge) and _missing(board._bridge.path), "serial-still-present")
    else:
        require(target._usb_node(bridge.resolve(strict=True)) == board._bridge, "lost-serial-power")
    for item in target.BUS.iterdir():
        if ":" not in item.name:
            pair = target._field(item, "idVendor"), target._field(item, "idProduct")
            require(pair[0] != "1050" and pair not in target._REFERENCE and pair != target._SHARED,
                    "competing-device")
    try:
        board.check()
    except target.TargetError:
        return
    raise ValueError("stale-guard")


class _Disconnected(Exception):
    """Retire the old client without calling an ordinary success guard."""


def _interrupt(board, cue):
    """Remove native USB during non-mutating Selection. Never interrupt a write."""
    from fido2.ctap import STATUS
    from fido2.ctap2 import Ctap2
    from fido2.hid import CTAPHID
    from . import fido
    from .concurrent_fido import _Channel

    require(callable(cue), "missing-removal-guide")
    try:
        with fido._open(fido._binding(board.guard), board.check, True, 0) as ctap:
            channel = _Channel(ctap)
            channel.quiet()
            waiter = select.poll()
            fd = channel.link.handle
            waiter.register(fd, select.POLLIN)
            waiting = channel.frame(CTAPHID.KEEPALIVE, bytes([STATUS.UPNEEDED]))
            processing = channel.frame(CTAPHID.KEEPALIVE, bytes([STATUS.PROCESSING]))
            start = channel.send(CTAPHID.CBOR, bytes([Ctap2.CMD.SELECTION]))
            signalled = False
            while monotonic() - start < 25:
                events = waiter.poll(1500)
                require(len(events) == 1 and events[0][0] == fd, "missing-presence-keepalive")
                mask = events[0][1]
                if (signalled and mask & select.POLLHUP and
                        not mask & (select.POLLNVAL | select.POLLIN)):
                    # Fail closed unless usbfs also retires and sysfs confirms loss.
                    raise _Disconnected
                require(mask == select.POLLIN, "unexpected-hid-event")
                frame = os.read(fd, 65)
                if frame == processing and not signalled:
                    continue
                require(frame == waiting, "unexpected-selection-result")
                if not signalled:
                    board.check()
                    cue()
                    signalled = True
            raise ValueError("missed-removal")
    except _Disconnected:
        sleep(1)  # allow asynchronous Linux device-node removal to settle
        return True


def loss(board, cold, removed):
    """Watch both interfaces. Never send a credential request during removal.

    removed(False) supplies a supervised guide context yielding a cue.
    removed(True) must return True only with both cables out and no power.
    Release all descriptors before asking for a reconnect.
    """
    require(type(board) is target.Binding and type(cold) is bool, "invalid-removal")
    board.check()
    with ExitStack() as stack:
        poll = select.poll()
        descriptors = set()
        # On native loss _interrupt owns and monitors the HID descriptor.
        nodes = (board._native, board._hid) if cold else (board._native,)
        for node in nodes:
            fd = os.open(node.path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            require(stat.S_ISCHR(st.st_mode) and
                    (st.st_dev, st.st_ino, st.st_rdev) == (node.filesystem, node.inode, node.device),
                    "wrong-descriptor")
            descriptors.add(fd)
            poll.register(fd, select.POLLIN)
        board.check()
        require(not poll.poll(0), "unexpected-input")
        if cold:
            require(removed(True) is True, "unconfirmed-power-loss")
        else:
            with removed(False) as cue:
                require(_interrupt(board, cue) is True, "removal-unconfirmed")
        start = monotonic()
        while True:
            _gone(board, cold)
            signals = dict(poll.poll(0))
            require(set(signals) == descriptors and all(
                mask & (select.POLLERR | select.POLLHUP) and not mask & (select.POLLIN | select.POLLNVAL)
                for mask in signals.values()), "stale-client")
            if monotonic() - start >= 6:
                return
            sleep(0.2)


def _new(before, after, cold):
    require(type(before) is type(after) is target.Binding and
            before.native_port == after.native_port and before.serial_port == after.serial_port and
            before._native != after._native and before._hid != after._hid and
            (before._bridge != after._bridge) == cold, "unexpected-reconnection")
    after.check()


def recover(connect, board, peers, pin, module, ceremony, browser, removed, rebind, confirm_cleanup):
    """After enrollment and contention, repeat operations through two outages.

    Rebind verifies recovery independently. Keep the same process, public
    peers and loopback RP throughout. No disk resume and no credential retry.
    Callers must authorize creation and removal of the four OATH fixtures.
    """
    def check(current, count, stage):
        with connect(current) as (raw, _), raw() as send:
            def observe(full):
                repeat_cards.observe(send, peers, count, full=full)
            observe(stage != "start")
            otp = applet.Applet(send)
            if stage == "start":
                flow.start(otp, expected_handle=peers.handle)
            elif stage == "finish":
                flow.finish(otp, peers.handle)
            else:
                otp.select()
                require(otp.handle == peers.handle and otp.inventory() == flow.TYPES, "oath-changed")
                flow._time_checks(otp)
            observe(stage != "finish")

    results = []
    with ceremony.browser() as origin:
        browser(origin, "register", board)
        require(ceremony.registered and not ceremony.logins, "browser-enrollment")
        browser(origin, "login", board)
        require(ceremony.logins == 1, "first-login")
        ceremony.before_native_loss()
        check(board, 7, "start")
        current = board
        for cold, count, login in ((False, 7, 2), (True, 10, 3)):
            loss(current, cold, removed)
            before = current
            current = rebind(cold)
            _new(before, current, cold)
            require(current._native != board._native and current._hid != board._hid, "reused-binding")
            check(current, count, "persisted")
            if cold:
                ceremony.reconnect(current.guard)
            else:
                ceremony.reconnect_native(current.guard)
            results.append(repeat_cards.repeat(connect, current, peers, pin, module, count))
            browser(origin, "login", current)
            require(ceremony.logins == login, "recovery-login")
            if not cold:
                ceremony.before_power_loss()
        require(confirm_cleanup() is True, "cleanup-cancelled")
        check(current, 13, "finish")
        ceremony.delete()
        with connect(current) as (raw, _), raw() as send:
            repeat_cards.observe(send, peers, 13)
        return current, results
