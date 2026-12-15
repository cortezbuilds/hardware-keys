"""In-memory CTAP credential management fixtures. No transport or PIN."""

from hashlib import sha256
import logging
import unittest
from unittest.mock import Mock, call, patch

from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.ctap import CtapError
from fido2.ctap2 import CredentialManagement
from fido2.webauthn import AttestedCredentialData, PublicKeyCredentialDescriptor

from passkey_lab.resident import ResidentError, check_store
from passkey_lab.rp import Lab


R = CredentialManagement.RESULT
HASH = sha256(b"localhost").digest()


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.cm = Mock(spec=CredentialManagement)
        self.guard = Mock(return_value=None)
        self.lab = Lab("http://localhost:8000")
        public = ec.generate_private_key(ec.SECP256R1()).public_key()
        key = ES256.from_cryptography_key(public)
        self.lab.credential = AttestedCredentialData.create(bytes(16), b"resident", key)
        self.lab.logins = 1
        self.rp = {R.RP: {"id": "localhost"}, R.RP_ID_HASH: HASH, R.TOTAL_RPS: 1}
        self.entry = {R.TOTAL_CREDENTIALS: 1, R.USER: {"id": self.lab.user.id},
                      R.CREDENTIAL_ID: {"id": b"resident", "type": "public-key"},
                      R.PUBLIC_KEY: dict(key)}
        self.cm.get_metadata.return_value = {R.EXISTING_CRED_COUNT: 1}
        self.cm.enumerate_rps_begin.return_value = self.rp
        self.cm.enumerate_creds_begin.return_value = self.entry

    def empty(self):
        self.cm.get_metadata.return_value = {R.EXISTING_CRED_COUNT: 0}
        self.cm.enumerate_rps_begin.side_effect = CtapError(CtapError.ERR.NO_CREDENTIALS)
        self.cm.enumerate_creds_begin.side_effect = CtapError(CtapError.ERR.NO_CREDENTIALS)

    def rejected(self):
        with self.assertRaisesRegex(ResidentError, "^store-unverified$"):
            check_store(self.cm, self.lab, delete=True, guard=self.guard)
        self.cm.delete_cred.assert_not_called()

    def test_preflight_requires_empty_store_and_cannot_delete(self):
        with self.assertRaises(ResidentError):
            check_store(self.cm)
        self.empty()
        self.assertEqual(check_store(self.cm), 0)
        self.cm.enumerate_creds_begin.assert_called_once_with(HASH)
        with self.assertRaises(ResidentError):
            check_store(self.cm, delete=True, guard=self.guard)
        self.guard.assert_not_called()
        self.cm.delete_cred.assert_not_called()

    def test_one_matching_credential_only_after_login_for_deletion(self):
        self.lab.logins = 0
        self.assertEqual(check_store(self.cm, self.lab), 1)
        self.rejected()
        self.lab.logins = 1
        self.lab.begin("login")
        self.rejected()
        self.guard.assert_not_called()

    def test_only_match_is_deleted_then_checked(self):
        calls = Mock()
        calls.attach_mock(self.cm, "cm")
        calls.attach_mock(self.guard, "guard")
        self.cm.delete_cred.side_effect = lambda _: self.empty()
        self.assertEqual(check_store(self.cm, self.lab, delete=True, guard=self.guard), 0)
        descriptor = PublicKeyCredentialDescriptor(type="public-key", id=b"resident")
        self.assertIsInstance(self.cm.delete_cred.call_args.args[0], PublicKeyCredentialDescriptor)
        self.assertEqual(calls.mock_calls, [
            call.cm.get_metadata(), call.cm.enumerate_rps_begin(),
            call.cm.enumerate_creds_begin(HASH), call.guard(), call.cm.delete_cred(descriptor),
            call.cm.get_metadata(), call.cm.enumerate_rps_begin(),
            call.cm.enumerate_creds_begin(HASH)])

    def test_rejects_other_party_handle_id_or_public_key(self):
        for mapping, name, wrong in (
            (self.rp, R.RP, {"id": "elsewhere"}), (self.rp, R.RP_ID_HASH, bytes(32)),
            (self.entry[R.USER], "id", b"different"),
            (self.entry[R.CREDENTIAL_ID], "id", b"unrelated"),
            (self.entry[R.CREDENTIAL_ID], "type", "other"),
            (self.entry[R.PUBLIC_KEY], 1, 3), (self.entry[R.PUBLIC_KEY], 3, -35),
            (self.entry[R.PUBLIC_KEY], -1, 2), (self.entry[R.PUBLIC_KEY], -2, bytes(32)),
            (self.entry[R.PUBLIC_KEY], -3, bytes(32))):
            with self.subTest(field=name), patch.dict(mapping, {name: wrong}):
                self.rejected()
        self.guard.assert_not_called()

    def test_no_bulk_enumeration_or_ambiguous_stores(self):
        for mapping, name in ((self.cm.get_metadata.return_value, R.EXISTING_CRED_COUNT),
                              (self.rp, R.TOTAL_RPS), (self.entry, R.TOTAL_CREDENTIALS)):
            for bad in (True, 0, 2, 1 << 60):
                with self.subTest(field=name), patch.dict(mapping, {name: bad}):
                    self.rejected()
        self.cm.enumerate_creds_next.assert_not_called()
        self.cm.enumerate_rps_next.assert_not_called()
        self.guard.assert_not_called()

    def test_missing_stale_or_nonresident_lab(self):
        with patch.object(self.lab, "resident", False):
            self.rejected()
        with patch.object(self.lab, "credential", None):
            self.rejected()
        with self.assertRaises(ResidentError):
            check_store(self.cm, self.lab, delete=True)
        self.guard.return_value = False
        self.rejected()
        self.guard.side_effect = RuntimeError("sensitive details")
        self.rejected()

    def test_never_retry_uncertain_result(self):
        def stale(_):
            self.empty()
            self.cm.enumerate_creds_begin.side_effect = None

        for action in (None, OSError("sensitive details"), stale):
            self.cm.delete_cred.reset_mock()
            self.cm.delete_cred.side_effect = action
            with self.assertRaisesRegex(ResidentError, "^deletion-unconfirmed$") as caught:
                check_store(self.cm, self.lab, delete=True, guard=self.guard)
            self.assertIsNone(caught.exception.__context__)
            self.cm.delete_cred.assert_called_once()

    def test_unavailable_store_is_not_empty(self):
        self.empty()
        self.cm.enumerate_creds_begin.side_effect = CtapError(CtapError.ERR.PIN_AUTH_INVALID)
        with self.assertRaises(ResidentError):
            check_store(self.cm)
        self.cm.delete_cred.assert_not_called()

    def test_debug_logging_blocks_access(self):
        with self.assertNoLogs("fido2.ctap2.credman", logging.DEBUG):
            self.rejected()
        self.cm.get_metadata.assert_not_called()
