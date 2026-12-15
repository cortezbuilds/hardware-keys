"""An in-process fake Cryptoki provider. No library, card, PIN prompt or service."""

import ctypes as c
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from acceptance.isolation import Stop
from piv_lab import opensc as p11
from piv_lab.certificates import generate


class Provider:
    """Expose just enough of a synthetic PIV slot to run the real ctypes call sites."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        _, self.leaf = generate(self.key.public_key())
        self.tokens = 1
        self.cached = None
        self.on_fetch = None
        self.query_error = 0
        self.login_error = 0
        self.removal_error = 0xB3
        self.always = 1
        self.logins = []
        self.closed = self.finalized = False
        self.table = p11.Functions()
        for name, prototype in p11.Functions._fields_:
            if hasattr(self, name):
                setattr(self.table, name, prototype(getattr(self, name)))

    def Initialize(self, _):
        return 0

    def Finalize(self, _):
        self.finalized = True
        return 0

    def GetSlotList(self, present, slots, count):
        if not present:
            return 7
        size = p11.U.from_address(count)
        if slots is None:
            self.cached = self.tokens
            size.value = self.cached
            return self.query_error
        if self.cached is None:
            return 7
        capacity = size.value
        size.value = self.cached if self.on_fetch is None else self.on_fetch
        if capacity < size.value:
            return 0x150  # CKR_BUFFER_TOO_SMALL
        if size.value == 1:
            p11.U.from_address(slots).value = 7
        return 0

    def OpenSession(self, slot, flags, app, notify, handle):
        p11.U.from_address(handle).value = 33
        return 0 if slot == 7 and flags == 4 else 7

    def CloseSession(self, session):
        self.closed = True
        return 0 if self.tokens else self.removal_error

    def Login(self, session, user, pin, size):
        self.logins.append(user)
        return self.login_error if size == 6 else 7

    def FindObjectsInit(self, session, template, size):
        attrs = (p11.Attribute * 2).from_address(template)
        if size != 2 or attrs[1].kind != 0x102 or c.string_at(attrs[1].value, 1) != b"\x02":
            return 7
        self.obj = p11.U.from_address(attrs[0].value).value
        return 0

    def FindObjects(self, session, handles, limit, count):
        p11.U.from_address(count).value = int(bool(self.obj))
        p11.U.from_address(handles).value = self.obj
        self.obj = 0
        return 0

    def FindObjectsFinal(self, session):
        return 0

    def GetAttributeValue(self, session, obj, template, size):
        attr = p11.Attribute.from_address(template)
        values = {(1, 0x11): self.leaf, (3, 0x100): bytes(p11.U(3)), (3, 0x108): b"\x01",
                  (3, 0x202): bytes([self.always])}
        data = values.get((obj, attr.kind))
        if not data or len(data) != attr.size:
            return 7
        c.memmove(attr.value, data, len(data))
        return 0

    def SignInit(self, session, mechanism, key):
        if (session, p11.Mechanism.from_address(mechanism).kind, key) != (33, 0x1041, 3):
            return 7
        return 0 if self.tokens else self.removal_error

    def Sign(self, session, data, length, output, size):
        digest = c.string_at(data, length)
        signature = self.key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(signature)
        c.memmove(output, r.to_bytes(32, "big") + s.to_bytes(32, "big"), 64)
        return 0


class Signing(unittest.TestCase):
    def setUp(self):
        self.provider = Provider()
        self.pin = Mock(return_value=b"9" * 6)
        self.session = p11.Session("/fixture/opensc-pkcs11.so", self.provider.leaf, self.pin)
        self.enterContext(patch.object(p11, "_load", return_value=(None, self.provider.table)))

    def test_sign_verify_and_prove_removal(self):
        with self.session as active:
            challenge, signature = active.sign()
            self.provider.key.public_key().verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
            self.assertEqual(self.provider.logins, [1, 2])
            self.provider.tokens = 0
            active.check_removed()
        self.assertTrue(self.provider.closed and self.provider.finalized)

    def test_no_context_login_unless_required(self):
        self.provider.always = 0
        with self.session as active:
            active.sign()
            self.assertEqual(self.provider.logins, [1])
            with self.assertRaisesRegex(Stop, "token-present"):
                active.check_removed()

    def test_empty_or_multiple_tokens_never_login(self):
        for self.provider.tokens in (0, 2):
            with self.assertRaises(Stop), self.session:
                self.fail("unexpected token")
            self.assertTrue(self.provider.finalized)
        self.pin.assert_not_called()

    def test_slot_count_changes_before_fetch_never_login(self):
        for self.provider.on_fetch in (0, 2):
            with self.assertRaisesRegex(Stop, "slot-change"), self.session:
                self.fail("unexpected token")
            self.assertTrue(self.provider.finalized)
        self.pin.assert_not_called()

    def test_failed_refresh_does_not_prove_removal(self):
        with self.session as active:
            active.sign()
            self.provider.tokens = 0
            self.provider.query_error = 5
            with self.assertRaisesRegex(Stop, "slot-query"):
                active.check_removed()
            self.assertFalse(active.removed)
            self.provider.tokens = 1

    def test_unmatched_certificate_rejected_before_login(self):
        self.provider.leaf = bytes(len(self.provider.leaf))
        with self.assertRaisesRegex(Stop, "certificate-mismatch"), self.session:
            self.fail("unexpected certificate")
        self.pin.assert_not_called()
        self.assertTrue(self.provider.closed and self.provider.finalized)

    def test_login_failure_has_no_retry(self):
        self.provider.login_error = 0xA0
        with self.session as active:
            for reason in ("pkcs11-login", "pkcs11-sign-once"):
                with self.assertRaisesRegex(Stop, reason):
                    active.sign()
        self.assertEqual(self.provider.logins, [1])

    def test_wrong_signer_and_inconclusive_removal(self):
        self.provider.key = ec.generate_private_key(ec.SECP256R1())
        with self.session as active:
            with self.assertRaisesRegex(Stop, "bad-signature"):
                active.sign()
            with self.assertRaisesRegex(Stop, "removal-order"):
                active.check_removed()

    def test_unrelated_error_not_accepted_as_removal(self):
        with self.assertRaisesRegex(Stop, "inconclusive"), self.session as active:
            active.sign()
            self.provider.tokens = 0
            self.provider.removal_error = 0x101  # user not logged in
            active.check_removed()
        self.assertTrue(self.provider.finalized)
