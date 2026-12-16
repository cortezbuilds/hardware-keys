# SPDX-License-Identifier: GPL-3.0-only
"""Repeat verified lab operations without enrollment, reset or counter discovery."""

import secrets
from time import monotonic, time

from acceptance.isolation import require
from oath_lab import applet
from . import cards, packets


def observe(send, peers, count, *, touch=False, full=False):
    """Match the supervisor's original public peers and exact expected counter.

    SELECT and LIST cannot read the HOTP moving factor. Never consume a code
    here. The subsequent OATH continuation must prove it resumes at five.
    """
    require(type(count) is int and 7 <= count <= 0xFFFFFF and
            type(touch) is bool and type(full) is bool, "unexpected-card-stage")
    require(0 <= time() - peers.cards.timestamp < 86400, "expired-lab-certificate")
    otp = applet.Applet(send)
    otp.select()
    require(otp.handle == peers.handle and otp.inventory() == (applet.TYPES if full else {}),
            "oath-peers-changed")
    cards.check_piv(send, peers.cards)
    cards.check_pgp(send, peers.cards, count, touch)
    return {"card_peers": True, "pgp_signatures": count, "pgp_piv_retries_full": True}


def repeat(connect, board, peers, pin, module, count, *, full=True):
    """Run after independent ROM, image and connection checks. Never retry."""
    cards.check_pin(0x81, pin)
    require(type(count) is int and count <= 0xFFFFFF - 3, "signature-counter-exhausted")
    state = peers.cards
    with connect(board) as (raw, guard):
        with raw() as send:
            observe(send, peers, count, full=full)

            def decipher(point):
                cards.verify_pin(send, 0x82, pin)
                return cards.send(send, 0x2A, 0x80, 0x86, b"\xa6\x46\x7f\x49\x43\x86\x41" + point)

            def authenticate(digest):
                cards.verify_pin(send, 0x82, pin)
                return cards.send(send, 0x88, 0, 0, digest)

            start = monotonic()
            packets.check(state.points, state.timestamp, state.cert, cards.signer(send, pin, count),
                          decipher, authenticate)
            pgp_seconds = monotonic() - start
            observe(send, peers, count + 3, full=full)
        # Release exclusive PC/SC before OpenSC opens its own guarded session.
        start = monotonic()
        result = cards.pkcs11(guard, state, pin, module)
        piv_seconds = monotonic() - start
        with raw() as send:
            checked = observe(send, peers, count + 3, full=full)
    return {**checked, **result, "pgp_seconds": round(pgp_seconds, 3),
            "pkcs11_seconds": round(piv_seconds, 3), "signature_tamper_rejected": True,
            "decrypted_bytes": 320, "ssh_verified": True, "git_commit_and_tag_verified": True}


def busy(send, peers, pin, admin, count, get_info):
    """CCID owns an untouched presence wait. Probe its first time extension.

    Use a guarded raw CCID connection and an already-open guarded HID channel.
    send(command, on_extend=probe) must invoke probe() synchronously once upon
    the first validated time extension for this exact CCID slot and sequence.
    get_info() must issue one read-only GetInfo and return True exclusively on
    CHANNEL_BUSY. Any uncertain result stops the run, possibly with touch on.
    """
    cards.check_pin(0x81, pin)
    cards.check_pin(0x83, admin)
    require(callable(get_info), "missing-busy-probe")
    observe(send, peers, count)
    cards.verify_pin(send, 0x83, admin)
    cards.put(send, 0xD6, b"\1\x20")
    observe(send, peers, count, touch=True)
    cards.verify_pin(send, 0x81, pin)
    calls = 0
    latency = None

    def probe():
        nonlocal calls, latency
        calls += 1
        require(active and calls == 1, "unexpected-busy-probe")
        begin = monotonic()
        require(get_info() is True, "missing-channel-busy")
        latency = monotonic() - begin
        return True

    active = True
    start = monotonic()
    try:
        cards.send(lambda command: send(command, on_extend=probe),
                   0x2A, 0x9E, 0x9A, secrets.token_bytes(32), expected=0x6600)
    finally:
        active = False
    elapsed = monotonic() - start
    require(calls == 1 and latency is not None, "missing-busy-probe")
    require(29 <= elapsed <= 45, "unexpected-presence-timeout")
    observe(send, peers, count, touch=True)
    cards.verify_pin(send, 0x83, admin)
    cards.put(send, 0xD6, b"\0\x20")
    checked = observe(send, peers, count)
    return {**checked, "presence_refusal_seconds": round(elapsed, 2), "channel_busy": True,
            "probe_and_quiet_seconds": round(latency, 3)}
