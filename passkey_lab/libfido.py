"""N12. Localhost WebAuthn client for the selected CTAP2 lab board.

Linux libfido2 1.17, python-fido2 2.3. Request an ES256 non-discoverable
credential, client PIN verification and presence. Both calls consume and
wipe the supplied bytearray. Only the RP can accept a response.
"""

from contextlib import contextmanager
import ctypes as c
from functools import wraps
from hashlib import sha256
import os
import re

from device_profiles import FIDO


ES256 = -7
DISABLE_U2F_FALLBACK = 2
OPT_FALSE, OPT_TRUE = 1, 2
RP = b"localhost"


class LabError(Exception):
    """Fixed stage and, where available, a numeric libfido2 error code."""


def _require(ok, reason="options"):
    if not ok:
        raise LabError(reason)


def _ok(code, stage="configure"):
    if code != 0:
        raise LabError(f"{stage}:{code}")


def _library():
    """Declare the small subset of fido.h used here, including pointer widths."""
    # libfido2 honors FIDO_DEBUG even if no debug flags were requested.
    _require("FIDO_DEBUG" not in os.environ, "debug-enabled")
    api = c.CDLL("libfido2.so.1")
    obj, size, string, number = c.c_void_p, c.c_size_t, c.c_char_p, c.c_int

    def bind(name, result, *args):
        fn = getattr(api, "fido_" + name)
        fn.restype = result
        fn.argtypes = args

    bind("init", None, number)
    for kind in ("dev", "cred", "assert"):
        bind(kind + "_new", obj)
        bind(kind + "_free", None, c.POINTER(obj))
    bind("dev_set_timeout", number, obj, number)
    bind("dev_open", number, obj, string)
    bind("dev_close", number, obj)
    bind("dev_is_fido2", c.c_bool, obj)
    bind("dev_has_pin", c.c_bool, obj)
    bind("dev_get_retry_count", number, obj, c.POINTER(number))
    bind("dev_make_cred", number, obj, obj, string)
    bind("dev_get_assert", number, obj, obj, string)
    bind("cred_set_type", number, obj, number)
    bind("cred_set_rp", number, obj, string, string)
    bind("cred_set_user", number, obj, string, size, string, string, string)
    bind("cred_set_rk", number, obj, number)
    bind("cred_fmt", string, obj)
    bind("cred_x5c_len", size, obj)
    bind("cred_verify", number, obj)
    bind("cred_verify_self", number, obj)
    bind("assert_set_rp", number, obj, string)
    bind("assert_set_up", number, obj, number)
    bind("assert_allow_cred", number, obj, string, size)
    bind("assert_count", size, obj)
    for kind in ("cred", "assert"):
        bind(kind + "_set_clientdata", number, obj, string, size)
    for kind, args, fields in (("cred", (obj,), ("authdata_raw", "id", "attstmt")),
                               ("assert", (obj, size), ("authdata_raw", "id", "sig", "user_id"))):
        for field in fields:
            bind(f"{kind}_{field}_len", size, *args)
            bind(f"{kind}_{field}_ptr", obj, *args)
    api.fido_init(DISABLE_U2F_FALLBACK)
    return api


@contextmanager
def _handle(api, kind):
    obj = c.c_void_p(getattr(api, f"fido_{kind}_new")())
    _require(obj.value, "allocation")
    try:
        yield obj
    finally:
        getattr(api, f"fido_{kind}_free")(c.byref(obj))


def _blob(api, field, *args, limit=16384, optional=False):
    """Copy before releasing the owning object. Binary data may contain NULs."""
    length = getattr(api, f"fido_{field}_len")(*args)
    if not length and optional:
        return None
    _require(0 < length <= limit, "output-length")
    ptr = getattr(api, f"fido_{field}_ptr")(*args)
    _require(ptr, "output-pointer")
    return c.string_at(ptr, length)


def _retries(api, dev):
    retries = c.c_int()
    _ok(api.fido_dev_get_retry_count(dev, c.byref(retries)), "retry-check")
    _require(retries.value == FIDO.adapter.pin_retries, "retries")


def _exchange(api, path, guard, operation, request, pin):
    # A caller-supplied identity guard must succeed before opening the exact
    # selected node, again before the only operation, and after the operation.
    def check():
        try:
            _require(guard(path) is None, "target")
        except Exception:
            raise LabError("target") from None

    with _handle(api, "dev") as dev:
        _ok(api.fido_dev_set_timeout(dev, 45000))
        check()
        _ok(api.fido_dev_open(dev, path.encode()), "open")
        try:
            check()
            _require(api.fido_dev_is_fido2(dev) and api.fido_dev_has_pin(dev), "profile")
            _retries(api, dev)
            check()
            # Supply a NUL-terminated PIN directly to the synchronous call.
            # Leave CTAP's built-in UV option omitted for this clientPIN board.
            buf = c.create_string_buffer(len(pin) + 1)
            try:
                c.memmove(buf, (c.c_char * len(pin)).from_buffer(pin), len(pin))
                status = operation(dev, request, buf)
            finally:
                c.memset(buf, 0, len(buf))
            check()
            _retries(api, dev)
            _ok(status, "ctap")
        finally:
            _ok(api.fido_dev_close(dev), "close")


def _decode(value, limit):
    from fido2.utils import websafe_decode, websafe_encode

    _require(isinstance(value, str) and len(value) <= 2 * limit)
    raw = websafe_decode(value)
    _require(0 < len(raw) <= limit and websafe_encode(raw) == value)
    return raw


def _client_data(path, origin, request, action):
    from fido2.webauthn import CollectedClientData

    _require(re.fullmatch(r"/dev/hidraw[0-9]+", path), "path")
    match = re.fullmatch(r"http://localhost:([1-9][0-9]{0,4})", origin)
    _require(match and int(match.group(1)) <= 65535, "origin")
    challenge = _decode(request["challenge"], 64)
    _require(len(challenge) >= 16 and not request.get("extensions"))
    return CollectedClientData.create("webauthn." + action, challenge, origin)


def _auth_data(raw):
    from fido2.webauthn import AuthenticatorData

    data = AuthenticatorData(raw)
    _require(data.rp_id_hash == sha256(RP).digest() and data.is_user_present(), "rp-or-presence")
    _require(data.is_user_verified(), "verification")
    return data


def _redact(fn):
    @wraps(fn)
    def run(path, origin, options, guard, pin):
        try:
            _require(type(pin) is bytearray and 6 <= len(pin) <= 63 and pin.isdigit(), "pin-format")
            return fn(path, origin, options, guard, pin)
        except LabError as exc:
            reason = str(exc)
        except (ImportError, OSError):
            reason = "dependency"
        except Exception:
            reason = "invalid-data"
        finally:
            if type(pin) is bytearray:
                pin[:] = bytes(len(pin))
        raise LabError(reason)
    return run


@_redact
def register(path, origin, options, guard, pin):
    """Convert one Fido2Server creation request into a registration response."""
    from fido2 import cbor, webauthn as wa

    request = dict(options)["publicKey"]
    client = _client_data(path, origin, request, "create")
    policy = request.get("authenticatorSelection", {})
    _require(request["rp"]["id"] == "localhost" and not request.get("excludeCredentials")
             and policy.get("residentKey", "discouraged") == "discouraged"
             and not policy.get("requireResidentKey")
             and policy.get("userVerification") == "required"
             and policy.get("authenticatorAttachment", "cross-platform") == "cross-platform"
             and any(p["type"] == "public-key" and p["alg"] == ES256
                     for p in request["pubKeyCredParams"]))
    uid = _decode(request["user"]["id"], 64)
    api = _library()
    with _handle(api, "cred") as cred:
        _ok(api.fido_cred_set_type(cred, ES256))
        _ok(api.fido_cred_set_clientdata(cred, bytes(client), len(client)))
        _ok(api.fido_cred_set_rp(cred, RP, b"Local recovery lab"))
        _ok(api.fido_cred_set_user(cred, uid, len(uid), b"lab", b"Lab user", None))
        _ok(api.fido_cred_set_rk(cred, OPT_FALSE))
        _exchange(api, path, guard, api.fido_dev_make_cred, cred, pin)
        auth = _auth_data(_blob(api, "cred_authdata_raw", cred))
        cid = _blob(api, "cred_id", cred, limit=1023)
        _require(auth.credential_data and auth.credential_data.credential_id == cid
                 and auth.credential_data.public_key[3] == ES256
                 and api.fido_cred_fmt(cred) == b"packed", "credential")
        # Validate the attestation signature, without claiming chain trust.
        verify = api.fido_cred_verify if api.fido_cred_x5c_len(cred) else api.fido_cred_verify_self
        _ok(verify(cred), "attestation")
        statement = cbor.decode(_blob(api, "cred_attstmt", cred))
        attested = wa.AttestationObject.create("packed", auth, statement)
        response = wa.AuthenticatorAttestationResponse(client_data=client, attestation_object=attested)
        return dict(wa.RegistrationResponse(raw_id=cid, response=response))


@_redact
def authenticate(path, origin, options, guard, pin):
    """Return one signed assertion for independent verification by the RP."""
    from fido2 import webauthn as wa

    request = dict(options)["publicKey"]
    client = _client_data(path, origin, request, "get")
    allowed = request["allowCredentials"]
    _require(request["rpId"] == "localhost" and len(allowed) == 1
             and allowed[0]["type"] == "public-key"
             and request.get("userVerification") == "required")
    cid = _decode(allowed[0]["id"], 1023)
    api = _library()
    with _handle(api, "assert") as assertion:
        _ok(api.fido_assert_set_rp(assertion, RP))
        _ok(api.fido_assert_set_clientdata(assertion, bytes(client), len(client)))
        _ok(api.fido_assert_allow_cred(assertion, cid, len(cid)))
        _ok(api.fido_assert_set_up(assertion, OPT_TRUE))
        _exchange(api, path, guard, api.fido_dev_get_assert, assertion, pin)
        _require(api.fido_assert_count(assertion) == 1, "assertion-count")
        # CTAP may omit the ID when allowCredentials contains exactly one key.
        returned = _blob(api, "assert_id", assertion, 0, limit=1023, optional=True)
        _require(returned is None or returned == cid, "credential")
        auth = _auth_data(_blob(api, "assert_authdata_raw", assertion, 0))
        signature = _blob(api, "assert_sig", assertion, 0, limit=72)
        user = _blob(api, "assert_user_id", assertion, 0, limit=64, optional=True)
        response = wa.AuthenticatorAssertionResponse(
            client_data=client, authenticator_data=auth, signature=signature, user_handle=user)
        return dict(wa.AuthenticationResponse(raw_id=cid, response=response))
