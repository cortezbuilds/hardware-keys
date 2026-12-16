# SPDX-License-Identifier: GPL-3.0-only
"""Supervised sequential lab only. No flasher, default device or automatic prompts."""

from dataclasses import dataclass
from time import monotonic

from acceptance.isolation import require
from oath_lab import applet, flow
from . import cards
from .target import Binding


@dataclass(frozen=True, repr=False)
class Peers:
    cards: cards.Cards
    handle: bytes


def empty(send):
    otp = applet.Applet(send)
    otp.select()
    require(not otp.inventory() and flow.valid_handle(otp.handle), "unexpected-oath-state")
    return otp.handle


def enroll(send, pin, admin):
    """Call only after readback and separate checks of all four initial states."""
    handle = empty(send)
    state = cards.enroll(send, pin, admin)
    require(empty(send) == handle, "oath-changed")
    return Peers(state, handle)


def _unchanged(send, peers):
    cards.observe(send, peers.cards)
    require(empty(send) == peers.handle, "oath-changed")


def exercise(connect, board, peers, pin, admin, module, ready):
    with connect(board) as (raw, guard):
        with raw() as send:
            results = cards.exercise(send, peers.cards, pin, admin, ready)
            _unchanged(send, peers)
        start = monotonic()
        results.update(cards.pkcs11(guard, peers.cards, pin, module))
        results["pkcs11_seconds"] = round(monotonic() - start, 3)
        with raw() as send:
            _unchanged(send, peers)
    return results


def _rebound(before, after):
    require(type(before) is Binding and type(after) is Binding
            and before.native_port == after.native_port and before.serial_port == after.serial_port
            and before._native != after._native and before._bridge != after._bridge, "missing-power-cycle")
    after.check()


def resident(connect, board, peers, ceremony, browser, power_cycle, confirm_passkey_deletion):
    """The supervisor verifies both paths absent and the ROM and image after boot.

    browser(origin, action) must wait for one transaction in a new disposable
    profile and close it. No browser process may remain at the power cut.
    The public OATH test always removes its own fixtures upon completion.
    The final callback covers only the verified browser credential.
    """
    with ceremony.browser() as origin:
        browser(origin, "register")
        require(ceremony.registered and not ceremony.logins, "browser-enrollment")
        browser(origin, "login")
        require(ceremony.logins == 1, "first-login")
        ceremony.before_power_loss()
        with connect(board) as (raw, _):
            with raw() as send:
                _unchanged(send, peers)
                flow.start(applet.Applet(send), expected_handle=peers.handle)
                cards.observe(send, peers.cards)
        after = power_cycle()
        _rebound(board, after)
        with connect(after) as (raw, _):
            with raw() as send:
                cards.observe(send, peers.cards)
                otp = applet.Applet(send)
                otp.select()
                require(otp.handle == peers.handle and otp.inventory() == flow.TYPES, "missing-oath-peers")
        ceremony.reconnect(after.guard)
        browser(origin, "login")
        require(ceremony.logins == 2, "second-login")
        with connect(after) as (raw, _):
            with raw() as send:
                cards.observe(send, peers.cards)
                flow.finish(applet.Applet(send), peers.handle)
                _unchanged(send, peers)
        require(confirm_passkey_deletion() is True, "cleanup-cancelled")
        ceremony.delete()
        with connect(after) as (raw, _):
            with raw() as send:
                _unchanged(send, peers)
        return after
