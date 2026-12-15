"""Exercise libfido2's real encoders in memory, replacing the device boundary."""

import ctypes as c
from hashlib import sha256
import json
import os
import unittest
from unittest.mock import Mock, patch

from passkey_lab import libfido

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from fido2 import webauthn as wa
    from fido2.cose import ES256
    from fido2.server import Fido2Server, reject_cross_origin
except ImportError:
    Fido2Server = None


ORIGIN = "http://localhost:49152"
PATH = "/dev/hidraw99"
KEY_ID = b"synthetic\x00credential"
USER = {"id": b"synthetic\x00user", "name": "local"}
RP_HASH = sha256(b"localhost").digest()


class LoggingTests(unittest.TestCase):
    def test_native_trace_refused_before_loading_library(self):
        with patch.dict(os.environ, {"FIDO_DEBUG": "1"}), patch.object(c, "CDLL") as loader:
            with self.assertRaisesRegex(libfido.LabError, "debug-enabled"):
                libfido._library()
            loader.assert_not_called()


@unittest.skipIf(Fido2Server is None, "requires python-fido2 2.3 and cryptography")
class NativeClientTests(unittest.TestCase):
    def setUp(self):
        self.retry_counts = [8]
        self.verified = True
        try:
            self.api = libfido._library()
        except (OSError, AttributeError):
            self.skipTest("requires libfido2 1.17")
        # No path, even a synthetic one, reaches native device I/O.
        for name, result in (("dev_open", 0), ("dev_close", 0), ("dev_is_fido2", True),
                             ("dev_has_pin", True), ("dev_get_retry_count", self.retries),
                             ("dev_make_cred", self.make),
                             ("dev_get_assert", self.assertion)):
            setattr(self.api, "fido_" + name,
                    Mock(side_effect=result) if callable(result) else Mock(return_value=result))
        self.enterContext(patch.object(libfido, "_library", return_value=self.api))
        self.guard = Mock(return_value=None)
        self.rp = Fido2Server(wa.PublicKeyCredentialRpEntity(id="localhost", name="Lab"),
                             verify_origin=lambda origin: origin == ORIGIN,
                             verify_top_origin=reject_cross_origin)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.present = True
        self.tampered = False
        self.returned_id = KEY_ID

    def retries(self, dev, out):
        value = self.retry_counts.pop(0) if len(self.retry_counts) > 1 else self.retry_counts[0]
        c.cast(out, c.POINTER(c.c_int))[0] = value
        return 0

    @staticmethod
    def dummy():
        return bytearray(b"9" * 8)

    def flags(self):
        return int(self.present) | (4 if self.verified else 0)

    def sign(self, auth, obj, kind):
        # The client data hash is retrieved from the real opaque C object.
        ptr = getattr(self.api, f"fido_{kind}_clientdata_hash_ptr")
        ptr.argtypes, ptr.restype = [c.c_void_p], c.c_void_p
        digest = c.string_at(ptr(obj), 32)
        data = bytes(auth) + digest + (b"tamper" if self.tampered else b"")
        return self.key.sign(data, ec.ECDSA(hashes.SHA256()))

    def make(self, device, cred, pin):
        self.assertTrue(c.string_at(pin) == self.dummy())
        key = ES256.from_cryptography_key(self.key.public_key())
        data = wa.AttestedCredentialData.create(bytes(16), KEY_ID, key)
        auth = wa.AuthenticatorData.create(RP_HASH, 0x40 | self.flags(), 1, data)
        obj = wa.AttestationObject.create(
            "packed", auth, {"alg": -7, "sig": self.sign(auth, cred, "cred")})
        setter = self.api.fido_cred_set_attobj
        setter.argtypes = [c.c_void_p, c.c_char_p, c.c_size_t]
        return setter(cred, bytes(obj), len(obj))

    def assertion(self, device, request, pin):
        self.assertTrue(c.string_at(pin) == self.dummy())
        count = self.api.fido_assert_set_count
        count.argtypes = [c.c_void_p, c.c_size_t]
        self.assertEqual(count(request, 1), 0)
        auth = wa.AuthenticatorData.create(RP_HASH, self.flags(), 2)
        signature = self.sign(auth, request, "assert")
        for field, value in (("authdata_raw", auth), ("sig", signature)):
            if value:
                setter = getattr(self.api, f"fido_assert_set_{field}")
                setter.argtypes = [c.c_void_p, c.c_size_t, c.c_char_p, c.c_size_t]
                self.assertEqual(setter(request, 0, bytes(value), len(value)), 0)
        # No public fido_assert_set_id() exists. Simulate just this field.
        if self.returned_id:
            buf = c.create_string_buffer(self.returned_id)
            self.api.fido_assert_id_len = Mock(return_value=len(self.returned_id))
            self.api.fido_assert_id_ptr = Mock(return_value=buf)
        return 0

    def start(self):
        return self.rp.register_begin(USER, user_verification="required",
                                      resident_key_requirement="discouraged")

    def create(self):
        options, state = self.start()
        result = libfido.register(PATH, ORIGIN, options, self.guard, self.dummy())
        auth = self.rp.register_complete(state, json.loads(json.dumps(result)))
        self.assertEqual(auth.flags, 0x45)
        self.assertEqual(auth.credential_data.credential_id, KEY_ID)
        return auth.credential_data

    def request(self, cred):
        options, state = self.rp.authenticate_begin([cred], user_verification="required")
        result = libfido.authenticate(PATH, ORIGIN, dict(options), self.guard, self.dummy())
        self.assertEqual(wa.AuthenticationResponse.from_dict(result).response.authenticator_data.flags, 5)
        return self.rp.authenticate_complete(state, [cred], json.loads(json.dumps(result)))

    def test_round_trip_with_native_objects_and_server(self):
        cred = self.create()
        self.assertEqual(self.request(cred), cred)
        self.api.fido_dev_open.assert_called_with(unittest.mock.ANY, PATH.encode())
        self.assertEqual(self.api.fido_dev_close.call_count, 2)
        self.assertGreaterEqual(self.guard.call_count, 6)

    def test_single_allow_list_permits_omitted_credential_id(self):
        self.returned_id = None
        cred = self.create()
        self.assertEqual(self.request(cred), cred)

    def test_refuses_missing_presence_and_wrong_id(self):
        cred = self.create()
        self.present = False
        with self.assertRaises(libfido.LabError):
            self.create()
        with self.assertRaises(libfido.LabError):
            self.request(cred)
        self.present = True
        self.verified = False
        with self.assertRaises(libfido.LabError):
            self.create()
        with self.assertRaises(libfido.LabError):
            self.request(cred)
        self.verified = True
        self.returned_id = b"different"
        with self.assertRaises(libfido.LabError):
            self.request(cred)

    def test_bad_attestation_and_assertion_signatures(self):
        cred = self.create()
        self.tampered = True
        with self.assertRaises(libfido.LabError):
            self.create()
        with self.assertRaises(ValueError):
            self.request(cred)

    def test_bad_options_paths_and_origins_rejected_before_io(self):
        options, _ = self.start()
        for path, origin in ((PATH, "http://localhost:99/"), (PATH, "https://example.org"),
                             ("other", ORIGIN), (PATH, "http://localhost:99999")):
            with self.assertRaises(libfido.LabError):
                libfido.register(path, origin, options, self.guard, self.dummy())
        for key, value in (("rp", {"id": "other"}), ("pubKeyCredParams", []),
                           ("challenge", "short"), ("excludeCredentials", [{}]),
                           ("authenticatorSelection", {"userVerification": "discouraged"}),
                           ("authenticatorSelection", {"residentKey": "required"})):
            bad = dict(options)
            bad["publicKey"][key] = value
            with self.assertRaises(libfido.LabError):
                libfido.register(PATH, ORIGIN, bad, self.guard, self.dummy())
        self.api.fido_dev_open.assert_not_called()

    def test_bad_assertion_options_stop_before_io(self):
        options, _ = self.rp.authenticate_begin(
            [{"type": "public-key", "id": KEY_ID}], user_verification="required")
        allowed = dict(options)["publicKey"]["allowCredentials"]
        for key, value in (("allowCredentials", []), ("allowCredentials", allowed * 2),
                           ("rpId", "other"), ("userVerification", "discouraged")):
            bad = dict(options)
            bad["publicKey"][key] = value
            with self.assertRaises(libfido.LabError):
                libfido.authenticate(PATH, ORIGIN, bad, self.guard, self.dummy())
        self.api.fido_dev_open.assert_not_called()

    def test_missing_pin_or_u2f_fails_closed(self):
        for name, value in (("has_pin", False), ("is_fido2", False)):
            with patch.object(self.api, "fido_dev_" + name, return_value=value):
                with self.assertRaises(libfido.LabError):
                    self.create()
        self.api.fido_dev_make_cred.assert_not_called()
        self.assertEqual(self.api.fido_dev_close.call_count, 2)

    def test_changed_device_aborts_before_creation(self):
        self.guard.side_effect = [None, RuntimeError("private device detail")]
        with self.assertRaises(libfido.LabError) as stopped:
            self.create()
        self.assertNotIn("private", str(stopped.exception))
        self.api.fido_dev_make_cred.assert_not_called()
        self.api.fido_dev_close.assert_called_once()

    def test_consume_and_wipe_once_for_success_or_failure(self):
        options, _ = self.start()
        pin = self.dummy()
        libfido.register(PATH, ORIGIN, options, self.guard, pin)
        self.assertEqual(pin, bytes(len(pin)))
        self.assertEqual(self.api.fido_dev_get_retry_count.call_count, 2)
        for pin in (None, b"immutable", bytearray(), bytearray(b"1" * 5), bytearray(b"2" * 64),
                    bytearray(b"3" * 6 + b"\x00"), bytearray(b"notdigits")):
            with self.assertRaises(libfido.LabError):
                libfido.register(PATH, ORIGIN, options, self.guard, pin)
            if isinstance(pin, bytearray):
                self.assertEqual(pin, bytes(len(pin)))
        self.api.fido_dev_make_cred.assert_called_once()

    def test_pin_retry_check_before_and_after(self):
        options, _ = self.start()
        for sequence in ([7], [8, 7]):
            self.retry_counts = sequence
            pin = self.dummy()
            with self.assertRaisesRegex(libfido.LabError, "retries"):
                libfido.register(PATH, ORIGIN, options, self.guard, pin)
            self.assertEqual(pin, bytes(len(pin)))
        self.api.fido_dev_make_cred.assert_called_once()

    def test_device_timeout_no_automatic_retry(self):
        self.api.fido_dev_make_cred.side_effect = None
        self.api.fido_dev_make_cred.return_value = 0x2F
        with self.assertRaises(libfido.LabError):
            self.create()
        self.api.fido_dev_make_cred.assert_called_once()
        self.api.fido_dev_close.assert_called_once()
