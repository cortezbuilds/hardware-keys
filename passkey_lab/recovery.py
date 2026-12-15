"""N11. Single-account, in-memory recovery rehearsal with two public keys.

The lead verifies the PIV slot and physical loss separately. The service holds
no device handles. A signer receives only its fresh 32-byte challenge.
"""

from base64 import urlsafe_b64encode
from functools import wraps
from hashlib import sha256
import json
import re
from secrets import token_bytes
from threading import Lock
from time import monotonic

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


class RecoveryError(Exception):
    """Fixed reason safe to report outside the lab."""


def _require(ok, reason):
    if not ok:
        raise RecoveryError(reason)


def _operation(method):
    @wraps(method)
    def run(self, *args, **kwargs):
        _require(self._lock.acquire(blocking=False), "operation-pending")
        try:
            return method(self, *args, **kwargs)
        finally:
            self._lock.release()
    return run


def _p256(key):
    return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)


def _unique(items):
    result = dict(items)
    _require(len(result) == len(items), "duplicate-field")
    return result


def _assertion(origin, challenge, reply, previous):
    """This lab requests one localhost ES256 credential without extensions."""
    data, client, signature = reply
    _require(isinstance(data, bytes) and len(data) == 37 and isinstance(client, bytes)
             and len(client) <= 4096, "assertion-format")
    # python-fido2 wraps both raw byte strings in bytes subclasses.
    data, client = bytes(data), bytes(client)
    fields = json.loads(client.decode("utf-8"), object_pairs_hook=_unique)
    _require(fields["type"] == "webauthn.get" and fields["origin"] == origin
             and fields["challenge"] == urlsafe_b64encode(challenge).rstrip(b"=").decode()
             and fields.get("crossOrigin", False) is False and "topOrigin" not in fields,
             "client-data")
    # Require UP and UV, reject backup-eligible, attested or extended data.
    _require(data[:32] == sha256(b"localhost").digest() and data[32] == 5, "rp-or-presence")
    counter = int.from_bytes(data[33:], "big")
    _require(counter > previous or counter == previous == 0, "counter-regression")
    return data + sha256(client).digest(), signature, counter


class Recovery:
    """One trusted PIV primary, one distinct FIDO backup, one loss event."""

    def __init__(self, primary_key, origin="http://localhost:8000"):
        match = re.fullmatch(r"http://localhost(?::([1-9][0-9]{0,4}))?", origin)
        _require(match and int(match.group(1) or "80") <= 65535, "invalid-origin")
        _require(_p256(primary_key), "invalid-primary")
        self._lock = Lock()
        self._origin = origin
        self._primary = primary_key
        self._backup = None
        self._counter = 0
        self._grant = None
        self._state = "new"

    @property
    def revoked(self):
        return self._state == "revoked"

    def _proof(self, key, answer, *, fido=False):
        challenge = token_bytes(32)
        deadline = monotonic() + 120
        try:
            reply = answer(challenge)
            if fido:
                message, signature, count = _assertion(
                    self._origin, challenge, reply, self._counter)
            else:
                message, signature, count = challenge, reply, None
            _require(type(signature) is bytes and 0 < len(signature) <= 72, "signature-format")
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        except Exception:
            # Never propagate a driver error, response data or its traceback.
            pass
        else:
            _require(monotonic() < deadline, "expired-proof")
            return count
        raise RecoveryError("invalid-proof")

    @_operation
    def enroll_primary(self, sign):
        """Prove possession of the externally pinned PIV 9C signing key."""
        _require(self._state == "new", "already-enrolled")
        self._proof(self._primary, sign)
        self._state = "primary"

    @_operation
    def login_primary(self, sign):
        self._grant = None
        _require(not self.revoked, "primary-revoked")
        _require(self._state != "lost", "primary-absent")
        _require(self._state in ("primary", "paired"), "not-enrolled")
        self._proof(self._primary, sign)
        if self._state == "primary":
            self._grant = monotonic() + 300

    @_operation
    def enroll_backup(self, public_key, prove):
        """Require one recent primary login and a signed FIDO assertion."""
        grant, self._grant = self._grant, None
        _require(self._state == "primary" and grant and monotonic() < grant, "login-required")
        _require(_p256(public_key) and public_key != self._primary, "invalid-backup")
        count = self._proof(public_key, prove, fido=True)
        _require(monotonic() < grant, "login-expired")
        self._backup = public_key
        self._counter = count
        self._state = "paired"

    @_operation
    def mark_lost(self):
        """Called by the lead only after observing primary removal."""
        _require(self._state == "paired", "backup-required")
        self._state = "lost"

    @_operation
    def recover(self, prove):
        _require(self._state == "lost", "loss-required")
        self._counter = self._proof(self._backup, prove, fido=True)
        self._state = "revoked"

    @_operation
    def login_backup(self, prove):
        _require(self._state in ("paired", "revoked"), "backup-unavailable")
        self._counter = self._proof(self._backup, prove, fido=True)
