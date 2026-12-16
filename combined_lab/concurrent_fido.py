# SPDX-License-Identifier: GPL-3.0-only
"""Controlled overlap on the verified combined lab, before configuring FIDO."""

from contextlib import contextmanager
import secrets
from select import select
from threading import Lock
from time import monotonic

from fido2.ctap import CtapError, STATUS
from fido2.ctap2 import Ctap2
from fido2.hid import CTAPHID

from . import fido
from passkey_lab.rp import require


class _Channel:
    """Reuse the pinned one-shot driver's INIT. Never allocate while CCID owns the worker."""

    def __init__(self, ctap):
        self.ctap = ctap
        self.link = ctap.device._connection
        cid = ctap.device._channel_id
        require(0 < cid < 0xffffffff)
        self.cid = cid.to_bytes(4, "big")

    def frame(self, command, payload=b""):
        require(len(payload) <= 57)
        return (self.cid + bytes([0x80 | command, 0, len(payload)]) + payload).ljust(64, b"\0")

    def quiet(self, duration=0):
        self.link.guard()
        require(not select([self.link.handle], [], [], duration)[0])
        self.link.guard()

    def send(self, command, payload=b""):
        self.link.guard()
        start = monotonic()
        self.link.write_packet(self.frame(command, payload))
        return start

    def read(self, deadline):
        self.link.deadline = deadline
        packet = self.link.read_packet()
        self.link.guard()
        require(monotonic() <= deadline)
        return packet

    def fresh(self):
        # Wait for the worker's revocation barrier. Reject any extra report
        # rather than draining it or treating it as the next response.
        self.quiet(0.35)
        nonce = secrets.token_bytes(32)
        start = self.send(CTAPHID.PING, nonce)
        require(self.read(start + 3) == self.frame(CTAPHID.PING, nonce))
        self.quiet()
        fido._info(self.ctap, False, 1)
        self.quiet(0.15)


class _Busy:
    """One competing GetInfo, called from the owner's first time extension."""

    def __init__(self, channel):
        self._channel = channel
        self._once = Lock()
        self.seconds = None

    def __call__(self):
        if not self._once.acquire(blocking=False):
            raise fido.FidoError("probe-reused")
        try:
            channel = self._channel
            channel.quiet()
            start = channel.send(CTAPHID.CBOR, bytes([Ctap2.CMD.GET_INFO]))
            reply = channel.read(start + 1)
            elapsed = monotonic() - start
            require(0 < elapsed < 1)
            require(reply == channel.frame(CTAPHID.ERROR, bytes([CtapError.ERR.CHANNEL_BUSY])))
            channel.quiet(0.15)
            self.seconds = elapsed
            return True
        except Exception:
            pass
        raise fido.FidoError("probe")


@contextmanager
def busy_probe(guard):
    """Keep the CCID owner's entire operation inside the context, including its response."""
    try:
        node = fido._binding(guard)

        def check():
            require(fido._binding(guard) == node)

        with fido._open(node, check, False, 1) as ctap:
            channel = _Channel(ctap)
            probe = _Busy(channel)
            try:
                yield probe
            finally:
                probe._channel = None
            require(probe.seconds is not None)
            channel.fresh()
        return
    except Exception:
        pass
    raise fido.FidoError("busy-probe")


def _selection(channel, ccid_probe=None):
    """Cancel once after a competing CCID refusal, or await a complete no-press refusal."""
    channel.quiet()
    start = channel.send(CTAPHID.CBOR, bytes([Ctap2.CMD.SELECTION]))
    requested = channel.frame(CTAPHID.KEEPALIVE, bytes([STATUS.UPNEEDED]))
    processing = channel.frame(CTAPHID.KEEPALIVE, bytes([STATUS.PROCESSING]))
    waiting = False
    cancel = None
    deadline = start + (5 if ccid_probe is not None else 46)
    while True:
        reply = channel.read(deadline)
        # A timeout can clear presence_waiting before the worker returns
        # its refusal. A processing keepalive never establishes presence.
        if reply == processing and (not waiting or ccid_probe is None):
            continue
        if reply != requested:
            break
        if ccid_probe is not None and cancel is None:
            if not waiting:
                require(ccid_probe() is True)
            else:
                # The owner must still be waiting after the busy response.
                # An in-flight keepalive may precede the terminal status.
                require(monotonic() < deadline)
                cancel = channel.send(CTAPHID.CANCEL)
                deadline = cancel + 3
        waiting = True

    elapsed = monotonic() - start
    require(waiting)
    if ccid_probe is not None:
        require(cancel is not None)
        status = CtapError.ERR.KEEPALIVE_CANCEL
    else:
        require(29 <= elapsed <= 46)
        status = CtapError.ERR.USER_ACTION_TIMEOUT
    require(reply == channel.frame(CTAPHID.CBOR, bytes([status])))
    channel.fresh()
    return elapsed


class Ceremony(fido.Ceremony):
    """One passkey, with a separate login after each supervised removal."""

    @fido._stage("fresh", "denied")
    def deny(self, ccid_probe):
        require(callable(ccid_probe))
        self._node = fido._binding(self._guard)
        self._retired = set()
        with fido._open(self._node, self._check, False, 1) as ctap:
            channel = _Channel(ctap)
            self.cancel_seconds = _selection(channel, ccid_probe)
            elapsed = fido._make(ctap, False)
            channel.fresh()
            return elapsed

    @fido._stage("denied", "attested")
    def attest(self, cue):
        require(callable(cue))
        with fido._open(self._node, self._check, False, 1) as ctap:
            fido._make(ctap, True, cue)
            # Same channel and session, no reset or second gesture.
            return _selection(_Channel(ctap))

    def _checkpoint(self, logins, *, reconnect=None, delete=False):
        with self._lab.lock:
            require(self._lab.allowed == "pause" and self._lab.pending is None)
            require(self.logins == self._lab.logins == logins and self._lab.counter == 2 + logins)
            if reconnect is not None:
                self._retired.add(self._node[1:3])
                node = fido._binding(reconnect)
                require(node[1:3] not in self._retired)
                self._guard, self._node = reconnect, node
            if delete:
                self._lab.allowed = None
            with fido._open(self._node, self._check, True, 0) as ctap:
                fido._store(ctap, self._ask, self._check, self._lab, delete=delete)
                if delete:
                    fido._absent(ctap, self._ask, self._lab)
            if reconnect is not None:
                self._lab.allowed = "login"

    @fido._stage("browser", "waiting-native")
    def before_native_loss(self):
        self._checkpoint(1)

    @fido._stage("waiting-native", "native-returned")
    def reconnect_native(self, new_guard):
        require(callable(new_guard))
        self._checkpoint(1, reconnect=new_guard)

    @fido._stage("native-returned", "waiting-cold")
    def before_power_loss(self):
        self._checkpoint(2)

    @fido._stage("waiting-cold", "cold-returned")
    def reconnect(self, new_guard):
        require(callable(new_guard))
        self._checkpoint(2, reconnect=new_guard)

    @fido._stage("cold-returned", "deleted")
    def delete(self):
        self._checkpoint(3, delete=True)
