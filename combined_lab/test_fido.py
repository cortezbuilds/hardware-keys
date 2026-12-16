# SPDX-License-Identifier: GPL-3.0-only
"""In-process FIDO tests. No USB, HTTP, hardware PINs or browser."""

from hashlib import sha256
import logging
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.ctap import CtapError, STATUS
from fido2.ctap2 import AttestationResponse
from fido2.webauthn import AttestedCredentialData, AuthenticatorData

from combined_lab import fido


class CombinedFido(unittest.TestCase):
    def setUp(self):
        self.guard = Mock()
        self.ask = Mock()
        self.stage = fido.Ceremony(self.guard, self.ask)

    def test_strict_discovery(self):
        fields = {
            1: ["FIDO_2_0", "FIDO_2_1"], 2: ["credProtect"], 3: bytes(16),
            4: dict(rk=True, alwaysUv=False, credMgmt=True, clientPin=False,
                    pinUvAuthToken=True, makeCredUvNotRqd=True),
            5: 1308, 6: [1, 2], 7: 16, 8: 70, 9: ["usb"], 10: [{"type": "public-key", "alg": -7}],
            13: 4, 14: 0, 20: 1, 22: ["packed"], 29: 63,
        }
        ctap = Mock()
        ctap.send_cbor.return_value = fields
        with patch.object(fido, "ClientPin") as client:
            client.return_value.get_pin_retries.return_value = (8, None)
            fido._info(ctap, False, 1)
            for key, value in ((1, ["U2F_V2"]), (3, b"y" * 16), (4, fields[4] | {"clientPin": 0}),
                               (5, 2048), (9, ["usb", "nfc"]), (20, 0), (22, []), (31, [])):
                with self.subTest(key=key), patch.dict(fields, {key: value}), self.assertRaises(ValueError):
                    fido._info(ctap, False, 1)
            client.return_value.get_pin_retries.return_value = (7, None)
            with self.assertRaises(ValueError):
                fido._info(ctap, False, 1)

    def test_only_the_expected_timeout_is_a_denial(self):
        def deny(*args, on_keepalive):
            on_keepalive(STATUS.UPNEEDED)
            raise CtapError(CtapError.ERR.OPERATION_DENIED)

        ctap = Mock()
        ctap.make_credential.side_effect = deny
        with patch.object(fido, "monotonic", side_effect=[1, 31]):
            self.assertEqual(fido._make(ctap, False), 30)
        with self.assertRaises(ValueError):
            fido._make(ctap, False)
        for error in (CtapError.ERR.OPERATION_DENIED, CtapError.ERR.KEEPALIVE_CANCEL):
            ctap.make_credential.side_effect = CtapError(error)
            with patch.object(fido, "monotonic", side_effect=[1, 31]), self.assertRaises(ValueError):
                fido._make(ctap, False)

    def test_cue_requires_first_presence_keepalive(self):
        ctap, cue = Mock(), Mock()

        def request(*args, on_keepalive):
            on_keepalive(STATUS.PROCESSING)
            cue.assert_not_called()
            on_keepalive(STATUS.UPNEEDED)
            on_keepalive(STATUS.UPNEEDED)

        ctap.make_credential.side_effect = request
        with patch.object(fido, "_verify_packed"):
            fido._make(ctap, True, cue)
            cue.assert_called_once_with()
            ctap.make_credential.side_effect = None
            with self.assertRaises(ValueError):
                fido._make(ctap, True, cue)
            with self.assertRaises(ValueError):
                fido._make(ctap, False, cue)
            cue.assert_called_once_with()

    def test_packed_signature_and_no_issuer(self):
        private = ec.generate_private_key(ec.SECP256R1())
        key = ES256.from_cryptography_key(private.public_key())
        cred = AttestedCredentialData.create(bytes(16), bytes(70), key)
        data = AuthenticatorData.create(sha256(b"lab.invalid").digest(), 0x41, 1, cred)
        challenge = bytes(32)
        stmt = {"alg": -7, "sig": private.sign(data + challenge, ec.ECDSA(hashes.SHA256()))}
        response = AttestationResponse("packed", data, stmt)
        fido._verify_packed(response, challenge)
        with self.assertRaises(fido.InvalidSignature):
            fido._verify_packed(response, bytes([1]) * 32)
        with self.assertRaises(ValueError):
            fido._verify_packed(AttestationResponse("packed", data, stmt | {"x5c": [b"issuer"]}), challenge)

    def test_reduced_retries_never_request_pin(self):
        client = Mock()
        client.get_pin_retries.return_value = (7, None)
        with self.assertRaises(ValueError), fido._pin(client, self.ask):
            self.fail()
        self.ask.assert_not_called()
        value = bytearray(b"invalid")
        self.ask.return_value = value
        client.get_pin_retries.return_value = (8, None)
        with self.assertRaises(ValueError), fido._pin(client, self.ask):
            self.fail()
        self.assertEqual(value, bytes(len(value)))

    def test_unexpected_error_is_redacted_and_stops_replay(self):
        self.guard.side_effect = RuntimeError("private diagnostic")
        with self.assertRaisesRegex(fido.FidoError, "^deny$") as caught:
            self.stage.deny()
        self.assertIsNone(caught.exception.__context__)
        for action in (self.stage.deny, self.stage.attest, self.stage.set_pin, self.stage.delete):
            with self.assertRaisesRegex(fido.FidoError, "out-of-sequence"):
                action()
        self.guard.assert_called_once()
        self.ask.assert_not_called()

    def test_no_retry_of_a_busy_command(self):
        dev = SimpleNamespace(_connection=Mock(), _do_call=Mock(
            side_effect=CtapError(CtapError.ERR.CHANNEL_BUSY)))
        with self.assertRaises(CtapError):
            fido._Once.call(dev, 1)
        dev._do_call.assert_called_once()

    def test_registration_gate_and_logging(self):
        lab = fido._BrowserLab("http://localhost:9000", self.guard)
        with self.assertRaises(ValueError):
            lab.begin("login")
        with patch.object(logging.getLogger("fido2.server"), "isEnabledFor", return_value=True):
            with self.assertRaises(ValueError):
                lab.begin("register")
        self.guard.assert_not_called()

    def test_must_reconnect_before_second_login_and_cleanup(self):
        session = self.stage
        lab = session._lab = fido._BrowserLab("http://localhost:9000", self.guard)
        lab.allowed = "pause"
        lab.verified_count = 2
        session.phase = "browser"
        session._node = (Path("/dev/hidraw7"), 4, 5, 6, 7)
        with patch.object(fido, "_open"), patch.object(fido, "_store") as store, \
                patch.object(fido, "_absent") as absent:
            session.before_power_loss()
            with self.assertRaises(ValueError):
                lab.begin("login")
            with self.assertRaises(fido.FidoError):
                session.delete()
            self.assertEqual(store.call_count, 1)
            with patch.object(fido, "_binding", return_value=(*session._node[:2], 8, 6, 9)):
                session.reconnect(self.guard)
            self.assertEqual(lab.allowed, "login")
            lab.allowed = "pause"
            lab.verified_count = 3
            session.delete()
            with self.assertRaises(fido.FidoError):
                session.delete()
            self.assertTrue(store.call_args.kwargs["delete"])
            self.assertEqual(store.call_count, 3)
            absent.assert_called_once()

    def test_chmod_alone_does_not_confirm_reconnect(self):
        self.stage._node = (Path("/dev/hidraw7"), 4, 5, 6, 7)
        self.stage.phase = "waiting"
        lab = self.stage._lab = fido._BrowserLab("http://localhost:9000", self.guard)
        lab.allowed = "pause"
        lab.verified_count = 2
        with patch.object(fido, "_binding", return_value=(*self.stage._node[:-1], 9)), \
                patch.object(fido, "_open") as opener, self.assertRaises(fido.FidoError):
            self.stage.reconnect(self.guard)
        opener.assert_not_called()
        self.assertEqual(lab.allowed, "pause")
