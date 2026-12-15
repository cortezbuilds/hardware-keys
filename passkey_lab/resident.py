"""Inspect the disposable localhost credential on an authenticated lab token."""

from hashlib import sha256
import logging

from fido2.ctap import CtapError
from fido2.ctap2 import CredentialManagement
from fido2.webauthn import PublicKeyCredentialDescriptor

from .rp import Lab, require


R = CredentialManagement.RESULT
RP_HASH = sha256(b"localhost").digest()


class ResidentError(ValueError):
    """Fixed diagnostic. Never propagate identifiers or driver output."""


def _count(value, expected):
    require(type(value) is int and value == expected)


def _empty(cm):
    _count(cm.get_metadata()[R.EXISTING_CRED_COUNT], 0)
    # This firmware reports NO_CREDENTIALS for an empty enumeration.
    for begin, args in ((cm.enumerate_rps_begin, ()), (cm.enumerate_creds_begin, (RP_HASH,))):
        try:
            begin(*args)
        except CtapError as exc:
            require(exc.code == CtapError.ERR.NO_CREDENTIALS)
        else:
            raise ValueError("unexpected entry")
    return 0


def _match(cm, lab):
    require(isinstance(lab, Lab) and lab.resident is True and lab.rp.rp.id == "localhost")
    credential = lab.credential
    require(credential and 0 < len(credential.credential_id) <= 1023)
    _count(cm.get_metadata()[R.EXISTING_CRED_COUNT], 1)
    # Read at most one RP and one credential, regardless of advertised totals.
    rp = cm.enumerate_rps_begin()
    _count(rp[R.TOTAL_RPS], 1)
    require(rp[R.RP]["id"] == "localhost" and rp[R.RP_ID_HASH] == RP_HASH)
    item = cm.enumerate_creds_begin(RP_HASH)
    _count(item[R.TOTAL_CREDENTIALS], 1)
    require(item[R.USER]["id"] == lab.user.id)
    descriptor = item[R.CREDENTIAL_ID]
    require(descriptor["type"] == "public-key" and descriptor["id"] == credential.credential_id)
    key = item[R.PUBLIC_KEY]
    require(key[1] == 2 and key[3] == -7 and type(key[-1]) is int and key[-1] == 1)
    for axis in (-2, -3):
        require(type(key[axis]) is bytes and len(key[axis]) == 32)
    require(key == credential.public_key)
    return PublicKeyCredentialDescriptor(type="public-key", id=credential.credential_id)


def check_store(cm, lab=None, *, delete=False, guard=None):
    """Return 0 for an empty store or 1 for the single verified lab credential.

    Deletion requires a successful username-free login and a fresh target
    guard. An uncertain result requires inspection, never an automatic retry.
    """
    reason = "store-unverified"
    try:
        # The library logs credential descriptors and HID traffic at debug levels.
        for logger in ("fido2.ctap2.credman", "fido2.hid"):
            require(not logging.getLogger(logger).isEnabledFor(logging.DEBUG))
        require(type(delete) is bool)
        if lab is None:
            require(not delete)
            return _empty(cm)
        descriptor = _match(cm, lab)
        if not delete:
            return 1
        require(type(lab.logins) is int and lab.logins > 0 and lab.pending is None)
        require(guard is not None and guard() is None)
        reason = "deletion-unconfirmed"
        cm.delete_cred(descriptor)
        return _empty(cm)
    except Exception:
        pass
    raise ResidentError(reason)
