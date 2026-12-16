# SPDX-License-Identifier: GPL-3.0-only
"""One-shot CTAP and localhost WebAuthn checks for a newly installed combined lab."""

from contextlib import contextmanager, closing
from functools import wraps
from hashlib import sha256
import logging
import os
from pathlib import Path
import re
import resource
import secrets
from select import select
import stat
from threading import Event, Lock, Thread
from time import monotonic, sleep

from cryptography.exceptions import InvalidSignature
from fido2 import cbor
from fido2.ctap import CtapError, STATUS
from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
from fido2.hid import CtapHidDevice, linux

from passkey_lab.resident import check_store
from passkey_lab.rp import Lab, LocalServer, require


class FidoError(Exception):
    """Fixed stage name only. The driver may include sensitive CBOR in exceptions."""


def _stage(start, end):
    def decorate(fn):
        @wraps(fn)
        def once(self, *args, **kwargs):
            if self.phase != start:
                raise FidoError("out-of-sequence")
            self.phase = "stopped"
            try:
                result = fn(self, *args, **kwargs)
            except Exception:
                pass
            else:
                self.phase = end
                return result
            raise FidoError(fn.__name__)
        return once
    return decorate


def _binding(guard):
    # The caller first checks the approved board, buses and sole HID interface.
    node = guard()
    require(isinstance(node, Path) and re.fullmatch(r"/dev/hidraw(0|[1-9][0-9]*)", str(node)))
    st = node.lstat()
    require(stat.S_ISCHR(st.st_mode))
    return node, st.st_dev, st.st_ino, st.st_rdev, st.st_ctime_ns


class _Link(linux.LinuxCtapHidConnection):
    """Bound even if the device stops replying or sends endless keepalives."""

    def read_packet(self):
        remaining = self.deadline - monotonic()
        require(remaining > 0 and select([self.handle], [], [], min(5, remaining))[0])
        frame = super().read_packet()
        require(len(frame) == 64)
        return frame


class _Once(CtapHidDevice):
    # python-fido2 2.3.0 normally resends on CHANNEL_BUSY. Use one exchange
    # only, even when a write did not appear to complete.
    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        self._connection.guard()
        self._connection.deadline = monotonic() + 46
        reply = self._do_call(cmd, data, event or Event(), on_keepalive)
        self._connection.guard()
        return reply


_PARAMS = [{"alg": -7, "type": "public-key"}]


def _expected_info(configured, remaining):
    return {
        1: ["FIDO_2_0", "FIDO_2_1"], 2: ["credProtect"], 3: bytes(16),
        4: {"rk": True, "alwaysUv": False, "credMgmt": True, "clientPin": configured,
            "pinUvAuthToken": True, "makeCredUvNotRqd": True},
        5: 1308, 6: [1, 2], 7: 16, 8: 70, 9: ["usb"], 10: _PARAMS,
        13: 4, 14: 0, 20: remaining, 22: ["packed"], 29: 63,
    }


def _info(ctap, configured, remaining):
    # Compare the canonical encoding to distinguish booleans from integers,
    # including fields for which python-fido2 supplies defaults when omitted.
    expected = _expected_info(configured, remaining)
    require(cbor.encode(ctap.send_cbor(Ctap2.CMD.GET_INFO)) == cbor.encode(expected))
    require(ClientPin(ctap).get_pin_retries() == (8, None))


@contextmanager
def _open(binding, guard, configured, remaining):
    require(resource.getrlimit(resource.RLIMIT_CORE)[0] == 0 and "FIDO_DEBUG" not in os.environ)
    for name in ("fido2", "fido2.hid", "fido2.ctap2.base", "fido2.ctap2.pin", "fido2.ctap2.credman"):
        require(not logging.getLogger(name).isEnabledFor(logging.DEBUG))
    guard()
    descriptor = linux.get_descriptor(str(binding[0]))
    require((descriptor.vid, descriptor.pid) == (0x1209, 0x0001) and not descriptor.serial_number)
    require(descriptor.report_size_in == descriptor.report_size_out == 64)
    guard()
    with closing(_Link(descriptor)) as link:
        st = os.fstat(link.handle)
        require(binding[1:] == (st.st_dev, st.st_ino, st.st_rdev, st.st_ctime_ns))
        link.guard = guard
        device = _Once(descriptor, link)
        require(device.capabilities == 0x0C and device.version == 2 and device.device_version == (0, 0, 0))
        # A new broadcast INIT revokes the previous channel asynchronously.
        sleep(0.35)
        ctap = Ctap2(device)
        _info(ctap, configured, remaining)
        yield ctap
    guard()


def _verify_packed(response, digest):
    data = response.auth_data
    stmt = response.att_stmt
    require(response.fmt == "packed" and set(stmt) == {"alg", "sig"} and stmt["alg"] == -7)
    require(data.rp_id_hash == sha256(b"lab.invalid").digest() and data.flags == 0x41)
    key = data.credential_data
    require(key and key.aaguid == bytes(16) and len(key.credential_id) == 70 and data.counter == 1)
    require(key.public_key[1] == 2 and key.public_key[3] == -7 and key.public_key[-1] == 1)
    key.public_key.verify(data + digest, stmt["sig"])
    try:
        key.public_key.verify(data + digest + b"!", stmt["sig"])
    except InvalidSignature:
        return
    raise ValueError("altered challenge accepted")


def _make(ctap, press, cue=None):
    digest = secrets.token_bytes(32)
    require(cue is None or (press and callable(cue)))
    requested = False

    def keepalive(status):
        nonlocal requested
        if status == STATUS.UPNEEDED and not requested:
            requested = True
            if cue is not None:
                cue()

    started = monotonic()
    try:
        result = ctap.make_credential(digest, {"id": "lab.invalid"}, {"id": bytes([1])}, _PARAMS,
                                      on_keepalive=keepalive)
    except CtapError as exc:
        elapsed = monotonic() - started
        require(not press and exc.code == CtapError.ERR.OPERATION_DENIED)
        require(requested and 29 <= elapsed <= 46)
        return elapsed
    require(press and (cue is None or requested))
    _verify_packed(result, digest)


@contextmanager
def _pin(client, ask):
    require(client.get_pin_retries() == (8, None))
    value = ask()
    require(isinstance(value, bytearray))
    try:
        require(value.isdigit() and 6 <= len(value) <= 63)
        yield value.decode("ascii")
    finally:
        value[:] = bytes(len(value))


def _store(ctap, ask, guard, lab=None, *, delete=False):
    client = ClientPin(ctap)
    with _pin(client, ask) as pin:
        token = client.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    cm = CredentialManagement(ctap, client.protocol, token)
    expected = 0 if delete or lab is None else 1
    require(check_store(cm, lab, delete=delete, guard=guard) == expected)
    _info(ctap, True, 1 - expected)


def _absent(ctap, ask, lab):
    credential = {"type": "public-key", "id": lab.credential.credential_id}
    for allow in (None, [credential]):
        _no_assertion(ctap, ask, allow)


def _no_assertion(ctap, ask, allow):
    # A discoverable assertion with verified PIN must find no account.
    # An unverified lookup might simply hide a protected credential.
    client = ClientPin(ctap)
    with _pin(client, ask) as pin:
        token = client.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, "localhost")
    digest = secrets.token_bytes(32)
    try:
        ctap.get_assertion("localhost", digest, allow_list=allow, pin_uv_protocol=client.protocol.VERSION,
                           pin_uv_param=client.protocol.authenticate(token, digest))
    except CtapError as exc:
        require(exc.code == CtapError.ERR.NO_CREDENTIALS)
    else:
        raise ValueError("credential remained")
    _info(ctap, True, 1)


class _BrowserLab(Lab):
    """Accept exactly one creation and only the assertions released by the supervisor."""

    def __init__(self, origin, guard):
        # The library logs credential IDs at INFO on registration and login.
        def quiet_guard():
            require(not logging.getLogger("fido2.server").isEnabledFor(logging.INFO))
            guard()

        super().__init__(origin, guard=quiet_guard)
        self.verified_count = 0
        self.lock = Lock()
        self.allowed = "register"

    def begin(self, operation, *, challenge=None):
        with self.lock:
            require(operation == self.allowed and self.pending is None)
            self.allowed = None
            return super().begin(operation, challenge=challenge)

    def finish(self, operation, response):
        with self.lock:
            reply = super().finish(operation, response)
            require(reply == {"verified": True, "up": True, "uv": True})
            require(self.counter == 2 + self.logins and len(self.credential.credential_id) == 70)
            self.allowed = "login" if operation == "register" else "pause"
            self.verified_count += 1
            return reply


class Ceremony:
    """Hold only a public browser registration in memory across the power cut.

    guard() must verify the combined target, approved image and absence of
    other authenticators on each call, then return its exact hidraw Path.
    pin() returns a fresh disposable bytearray for each operation.
    """

    def __init__(self, guard, pin):
        self._guard = guard
        self._ask = pin
        self._node = None
        self.phase = "fresh"
        self._lab = None

    def _check(self):
        require(_binding(self._guard) == self._node)

    @_stage("fresh", "denied")
    def deny(self):
        self._node = _binding(self._guard)
        with _open(self._node, self._check, False, 1) as ctap:
            elapsed = _make(ctap, False)
            _info(ctap, False, 1)
            return elapsed

    @_stage("denied", "attested")
    def attest(self):
        with _open(self._node, self._check, False, 1) as ctap:
            _make(ctap, True)
            _info(ctap, False, 1)

    @_stage("attested", "configured")
    def set_pin(self):
        with _open(self._node, self._check, False, 1) as ctap:
            client = ClientPin(ctap)
            with _pin(client, self._ask) as pin:
                client.set_pin(pin)
            _info(ctap, True, 1)
            _store(ctap, self._ask, self._check)

    @property
    def registered(self):
        return self._lab is not None and self._lab.verified_count >= 1

    @property
    def logins(self):
        return max(0, self._lab.verified_count - 1) if self._lab is not None else 0

    @contextmanager
    def browser(self):
        require(self.phase == "configured")
        self.phase = "stopped"
        self._check()
        with LocalServer() as server:
            self._lab = server.lab = _BrowserLab(server.lab.origin, self._check)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.phase = "browser"
            try:
                yield server.lab.origin
                require(self.phase == "deleted")
            finally:
                server.shutdown()
                thread.join()
                self._lab = None
                if self.phase != "deleted":
                    self.phase = "stopped"

    @_stage("browser", "waiting")
    def before_power_loss(self):
        with self._lab.lock:
            require(self._lab.allowed == "pause" and self.logins == 1 and self._lab.pending is None)
            with _open(self._node, self._check, True, 0) as ctap:
                _store(ctap, self._ask, self._check, self._lab)

    @_stage("waiting", "reconnected")
    def reconnect(self, new_guard):
        with self._lab.lock:
            require(self._lab.allowed == "pause" and self.logins == 1)
            self._guard = new_guard
            node = _binding(new_guard)
            require(node[1:3] != self._node[1:3])  # A chmod alone is not a new enumeration.
            self._node = node
            with _open(node, self._check, True, 0) as ctap:
                _store(ctap, self._ask, self._check, self._lab)
            self._lab.allowed = "login"

    @_stage("reconnected", "deleted")
    def delete(self):
        with self._lab.lock:
            require(self._lab.allowed == "pause" and self.logins == 2 and self._lab.pending is None)
            self._lab.allowed = None
            with _open(self._node, self._check, True, 0) as ctap:
                _store(ctap, self._ask, self._check, self._lab, delete=True)
                _absent(ctap, self._ask, self._lab)
