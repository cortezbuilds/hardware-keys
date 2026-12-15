"""Synthetic keys only. No token, PIN, sockets or files are used."""

from base64 import urlsafe_b64encode
from hashlib import sha256
import json
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from passkey_lab.recovery import Recovery, RecoveryError


ORIGIN = "http://localhost:17580"


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.piv = ec.generate_private_key(ec.SECP256R1())
        self.fido = ec.generate_private_key(ec.SECP256R1())
        self.public = self.fido.public_key()
        self.service = Recovery(self.piv.public_key(), ORIGIN)
        self.clock = self.enterContext(patch("passkey_lab.recovery.monotonic", return_value=0))

    def sign(self, challenge):
        return self.piv.sign(challenge, ec.ECDSA(hashes.SHA256()))

    def prove(self, challenge, *, key=None, rp="localhost", flags=5, count=0,
              update=None, extra=b"", client=None):
        data = sha256(rp.encode()).digest() + bytes([flags]) + count.to_bytes(4, "big") + extra
        if client is None:
            fields = {"type": "webauthn.get", "origin": ORIGIN,
                      "challenge": urlsafe_b64encode(challenge).rstrip(b"=").decode()}
            fields.update(update or {})
            client = json.dumps(fields).encode()
        message = data + sha256(client).digest()
        sig = (key or self.fido).sign(message, ec.ECDSA(hashes.SHA256()))
        return data, client, sig

    def authorize(self):
        self.service.enroll_primary(self.sign)
        self.service.login_primary(self.sign)

    def enroll(self, count=0):
        self.authorize()
        self.service.enroll_backup(self.public, lambda c: self.prove(c, count=count))

    def test_loss_then_recovery_with_zero_counters(self):
        self.enroll()
        with self.assertRaises(RecoveryError):
            self.service.recover(self.prove)
        self.service.mark_lost()
        signer = Mock()
        with self.assertRaisesRegex(RecoveryError, "^primary-absent$"):
            self.service.login_primary(signer)
        self.assertFalse(self.service.revoked)
        self.service.recover(self.prove)
        self.assertTrue(self.service.revoked)
        with self.assertRaisesRegex(RecoveryError, "^primary-revoked$"):
            self.service.login_primary(signer)
        signer.assert_not_called()
        self.service.login_backup(lambda c: self.prove(c, flags=5, update={"crossOrigin": False}))
        for invalid in (lambda: self.service.enroll_primary(self.sign),
                        lambda: self.service.recover(self.prove),
                        lambda: self.service.enroll_backup(self.public, self.prove)):
            with self.assertRaises(RecoveryError):
                invalid()

    def test_primary_enrollment_and_login_need_fresh_signatures(self):
        def wrong(challenge):
            return self.fido.sign(challenge, ec.ECDSA(hashes.SHA256()))

        with self.assertRaises(RecoveryError):
            self.service.enroll_primary(wrong)
        recorded = []

        def capture(challenge):
            recorded.append(self.sign(challenge))
            return recorded[0]

        self.service.enroll_primary(capture)
        for invalid in (capture, wrong, lambda _: b""):
            with self.assertRaises(RecoveryError):
                self.service.login_primary(invalid)
            with self.assertRaises(RecoveryError):
                self.service.enroll_backup(self.public, self.prove)
        self.service.login_primary(self.sign)
        with self.assertRaises(RecoveryError):
            self.service.login_primary(wrong)
        with self.assertRaises(RecoveryError):
            self.service.enroll_backup(self.public, self.prove)

    def test_backup_requires_distinct_key_and_one_use_grant(self):
        self.authorize()
        with self.assertRaises(RecoveryError):
            self.service.enroll_backup(self.piv.public_key(), lambda c: self.prove(c, key=self.piv))
        with self.assertRaises(RecoveryError):
            self.service.enroll_backup(self.public, self.prove)
        self.service.login_primary(self.sign)
        with self.assertRaises(RecoveryError):
            self.service.enroll_backup(self.public, lambda c: self.prove(c, key=self.piv))
        with self.assertRaises(RecoveryError):
            self.service.mark_lost()

    def test_counter_replay_and_reset(self):
        self.enroll(3)
        self.service.mark_lost()
        for value in (0, 2, 3):
            with self.assertRaises(RecoveryError):
                self.service.recover(lambda c: self.prove(c, count=value))
            self.assertFalse(self.service.revoked)
        self.service.recover(lambda c: self.prove(c, count=4))
        with self.assertRaises(RecoveryError):
            self.service.login_backup(lambda c: self.prove(c, count=4))
        self.service.login_backup(lambda c: self.prove(c, count=5))

    def test_bad_assertions_do_not_revoke(self):
        self.enroll()
        self.service.mark_lost()
        old = self.prove(b"old")
        for invalid in (lambda c: old, lambda c: self.prove(c, key=self.piv),
                        lambda c: self.prove(c, rp="elsewhere"),
                        lambda c: self.prove(c, flags=0),
                        lambda c: self.prove(c, flags=1),
                        lambda c: self.prove(c, flags=0x41),
                        lambda c: self.prove(c, extra=b"x"),
                        lambda c: self.prove(c, update={"type": "webauthn.create"}),
                        lambda c: self.prove(c, update={"origin": "http://localhost:8000"}),
                        lambda c: self.prove(c, update={"crossOrigin": True}),
                        lambda c: self.prove(c, update={"topOrigin": "https://example.test"}),
                        lambda c: self.prove(c, client=b"bad"), lambda c: None):
            with self.assertRaises(RecoveryError):
                self.service.recover(invalid)
            self.assertFalse(self.service.revoked)
        self.service.recover(self.prove)

    def test_deadlines(self):
        self.authorize()
        self.clock.return_value = 301
        with self.assertRaises(RecoveryError):
            self.service.enroll_backup(self.public, self.prove)
        self.service.login_primary(self.sign)

        def late(challenge):
            self.clock.return_value += 121
            return self.prove(challenge)

        with self.assertRaises(RecoveryError):
            self.service.enroll_backup(self.public, late)
        with self.assertRaises(RecoveryError):
            self.service.mark_lost()

    def test_only_local_origins_and_p256(self):
        for origin in ("http://localhost.evil", "http://localhost:70000", "http://localhost/",
                       "http://localhost:5000#frag", "http://other@localhost"):
            with self.assertRaises(RecoveryError):
                Recovery(self.piv.public_key(), origin)
        with self.assertRaises(RecoveryError):
            Recovery(ec.generate_private_key(ec.SECP384R1()).public_key(), ORIGIN)

    def test_sensitive_callback_failure_is_redacted(self):
        def fail(_):
            raise ValueError("private diagnostic")

        with self.assertRaises(RecoveryError) as caught:
            self.service.enroll_primary(fail)
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn("private", str(caught.exception))

    def test_consumed_assertion_cannot_recover(self):
        saved = []

        def capture(challenge):
            saved.append(self.prove(challenge))
            return saved[0]

        self.authorize()
        self.service.enroll_backup(self.public, capture)
        self.service.mark_lost()
        with self.assertRaises(RecoveryError):
            self.service.recover(capture)
        self.assertFalse(self.service.revoked)
        self.service.recover(self.prove)

    def test_wrapped_bytes_and_duplicate_json_fields(self):
        class Wrapped(bytes):
            pass

        def duplicate(challenge):
            _, raw, _ = self.prove(challenge)
            return self.prove(challenge, client=b'{"crossOrigin":true,"crossOrigin":false,' + raw[1:])

        def wrapped(challenge):
            data, client, signature = self.prove(challenge)
            return Wrapped(data), Wrapped(client), signature

        self.enroll()
        self.service.mark_lost()
        with self.assertRaises(RecoveryError):
            self.service.recover(duplicate)
        self.service.recover(wrapped)

    def test_grant_can_expire_during_backup_assertion(self):
        def slow(challenge):
            self.clock.return_value += 20
            return self.prove(challenge)

        self.authorize()
        self.clock.return_value = 290
        with self.assertRaisesRegex(RecoveryError, "^login-expired$"):
            self.service.enroll_backup(self.public, slow)
        with self.assertRaises(RecoveryError):
            self.service.mark_lost()

    def test_reentrant_request_cannot_replace_pending_proof(self):
        def nested(challenge):
            with self.assertRaisesRegex(RecoveryError, "^operation-pending$"):
                self.service.enroll_primary(self.sign)
            return self.sign(challenge)

        self.service.enroll_primary(nested)
        self.service.login_primary(self.sign)
