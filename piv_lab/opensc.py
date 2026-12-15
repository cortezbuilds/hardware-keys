"""N08. A single isolated, read-only OpenSC PKCS#11 session on the lab PIV key."""

import ctypes as c
import hashlib
from pathlib import Path
import secrets

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from acceptance.isolation import Stop, require

# Linux Cryptoki ABI. Only C_GetFunctionList needs to be exported by the module.
U, P = c.c_ulong, c.c_void_p
CKF_SERIAL_SESSION, CKU_USER, CKU_CONTEXT_SPECIFIC = 4, 1, 2
CKO_CERTIFICATE, CKO_PRIVATE_KEY, CKK_EC = 1, 3, 3
CKA_CLASS, CKA_VALUE, CKA_ID = 0, 0x11, 0x102
CKA_KEY_TYPE, CKA_SIGN, CKA_ALWAYS_AUTHENTICATE = 0x100, 0x108, 0x202
CKM_ECDSA = 0x1041
# Device removed, session closed/invalid, token not present. No PIN or generic errors.
REMOVED = (0x32, 0xB0, 0xB3, 0xE0)


class Attribute(c.Structure):
    _fields_ = [("kind", U), ("value", P), ("size", U)]


class Mechanism(c.Structure):
    _fields_ = [("kind", U), ("parameter", P), ("size", U)]


class Functions(c.Structure):
    # CK_FUNCTION_LIST v2 prefix. Reserved entries preserve the standard offsets.
    _fields_ = [
        ("version", c.c_ubyte * 2),
        ("Initialize", c.CFUNCTYPE(U, P)),
        ("Finalize", c.CFUNCTYPE(U, P)),
        ("info", P * 2),
        ("GetSlotList", c.CFUNCTYPE(U, c.c_ubyte, P, P)),
        ("slot", P * 7),
        ("OpenSession", c.CFUNCTYPE(U, U, U, P, P, P)),
        ("CloseSession", c.CFUNCTYPE(U, U)),
        ("state", P * 4),
        ("Login", c.CFUNCTYPE(U, U, U, P, U)),
        ("objects", P * 5),
        ("GetAttributeValue", c.CFUNCTYPE(U, U, U, P, U)),
        ("set", P),
        ("FindObjectsInit", c.CFUNCTYPE(U, U, P, U)),
        ("FindObjects", c.CFUNCTYPE(U, U, P, U, P)),
        ("FindObjectsFinal", c.CFUNCTYPE(U, U)),
        ("cipher", P * 13),
        ("SignInit", c.CFUNCTYPE(U, U, P, U)),
        ("Sign", c.CFUNCTYPE(U, U, P, U, P, P)),
    ]


def _load(path):
    path = Path(path)
    require(path.is_absolute() and path.name == "opensc-pkcs11.so" and path.is_file()
            and not path.stat().st_mode & 0o022, "invalid-opensc-module")
    try:
        library = c.CDLL(str(path))
        get = library.C_GetFunctionList
        table = c.POINTER(Functions)()
        get.argtypes, get.restype = [c.POINTER(type(table))], U
        require(get(c.byref(table)) == 0 and table, "pkcs11-function-list")
        return library, table.contents
    except (OSError, AttributeError):
        raise Stop("opensc-unavailable") from None


class Session:
    """Supply the validated slot certificate and a callback for the lab PIN in memory."""

    def __init__(self, module_path, leaf_der, pin_callback):
        self.module_path, self.leaf, self.pin = module_path, leaf_der, pin_callback
        self.session = None
        self.signed = self.removed = False

    def _slots(self):
        # Cryptoki providers may cache the slot list until a NULL-list query.
        # Refresh after removal too. A failed query never proves absence.
        count = U()
        require(self.api.GetSlotList(True, None, c.byref(count)) == 0, "pkcs11-slot-query")
        require(count.value <= 1, "pkcs11-ambiguous-slots")
        if not count.value:
            return []
        slots = (U * 1)()
        require(self.api.GetSlotList(True, slots, c.byref(count)) == 0
                and count.value == 1, "pkcs11-slot-change")
        return slots[:]

    def _object(self, kind):
        # OpenSC's PIV Digital Signature certificate and private key share CKA_ID.
        object_class, identifier = U(kind), c.c_ubyte(2)
        template = (Attribute * 2)(Attribute(CKA_CLASS, c.addressof(object_class), c.sizeof(U)),
                                   Attribute(CKA_ID, c.addressof(identifier), 1))
        require(self.api.FindObjectsInit(self.session, template, 2) == 0, "pkcs11-find-init")
        try:
            handles, n = (U * 2)(), U()
            require(self.api.FindObjects(self.session, handles, 2, c.byref(n)) == 0
                    and n.value == 1, "pkcs11-object-count")
            handle = handles[0]
            require(self.api.FindObjects(self.session, handles, 2, c.byref(n)) == 0
                    and n.value == 0, "pkcs11-ambiguous-object")
        finally:
            done = self.api.FindObjectsFinal(self.session)
        require(done == 0, "pkcs11-find-final")
        return handle

    def _attribute(self, obj, kind, size):
        data = c.create_string_buffer(size)
        attr = Attribute(kind, c.addressof(data), size)
        require(self.api.GetAttributeValue(self.session, obj, c.byref(attr), 1) == 0
                and attr.size == size, "pkcs11-attribute")
        return data.raw

    def __enter__(self):
        try:
            public = x509.load_der_x509_certificate(self.leaf).public_key()
        except ValueError:
            raise Stop("pkcs11-invalid-certificate") from None
        require(isinstance(public, ec.EllipticCurvePublicKey)
                and isinstance(public.curve, ec.SECP256R1), "pkcs11-p256-required")
        self.public = public
        self.library, self.api = _load(self.module_path)
        require(self.api.Initialize(None) == 0, "pkcs11-initialize")
        try:
            slots = self._slots()
            require(len(slots) == 1, "pkcs11-token-missing")
            session = U()
            require(self.api.OpenSession(slots[0], CKF_SERIAL_SESSION, None, None,
                                         c.byref(session)) == 0, "pkcs11-open")
            self.session = session.value
            cert = self._object(CKO_CERTIFICATE)
            require(self._attribute(cert, CKA_VALUE, len(self.leaf)) == self.leaf,
                    "pkcs11-certificate-mismatch")
            return self
        except BaseException:
            self._close()
            raise

    def sign(self):
        require(self.session is not None and self.pin is not None, "pkcs11-sign-once")
        callback, self.pin = self.pin, None
        challenge = secrets.token_bytes(32)
        digest = hashlib.sha256(challenge).digest()
        pin = bytearray(callback())
        try:
            require(6 <= len(pin) <= 8 and pin.isdigit(), "pkcs11-pin-format")
            buf = (c.c_ubyte * len(pin)).from_buffer(pin)
            login = self.api.Login
            require(login(self.session, CKU_USER, buf, len(pin)) == 0, "pkcs11-login")
            self.key = self._object(CKO_PRIVATE_KEY)
            require(self._attribute(self.key, CKA_KEY_TYPE, c.sizeof(U)) == bytes(U(CKK_EC))
                    and self._attribute(self.key, CKA_SIGN, 1) == b"\x01", "pkcs11-key-type")
            always = self._attribute(self.key, CKA_ALWAYS_AUTHENTICATE, 1)
            require(always in (b"\x00", b"\x01"), "pkcs11-auth-policy")
            require(self.api.SignInit(self.session, c.byref(Mechanism(CKM_ECDSA)), self.key) == 0,
                    "pkcs11-sign-init")
            if always == b"\x01":
                require(login(self.session, CKU_CONTEXT_SPECIFIC, buf, len(pin)) == 0,
                        "pkcs11-context-login")
        finally:
            pin[:] = bytes(len(pin))

        raw, size = c.create_string_buffer(64), U(64)
        require(self.api.Sign(self.session, digest, len(digest), raw, c.byref(size)) == 0
                and size.value == 64, "pkcs11-sign")
        signature = utils.encode_dss_signature(int.from_bytes(raw.raw[:32], "big"),
                                               int.from_bytes(raw.raw[32:], "big"))
        try:
            self.public.verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise Stop("pkcs11-bad-signature") from None
        self.signed = True
        return challenge, signature

    def check_removed(self):
        """Call only after independently observing physical native USB removal."""
        require(self.signed and not self.removed and self.session is not None,
                "pkcs11-removal-order")
        require(not self._slots(), "pkcs11-token-present")
        rc = self.api.SignInit(self.session, c.byref(Mechanism(CKM_ECDSA)), self.key)
        require(rc in REMOVED, "pkcs11-removal-inconclusive")
        self.removed = True

    def _close(self):
        rc = 0
        if self.session is not None:
            rc = self.api.CloseSession(self.session)
            self.session = None
        finalized = self.api.Finalize(None)
        return finalized == 0 and (rc == 0 or (self.removed and rc in REMOVED))

    def __exit__(self, kind, value, trace):
        if not self._close() and kind is None:
            raise Stop("pkcs11-cleanup")
