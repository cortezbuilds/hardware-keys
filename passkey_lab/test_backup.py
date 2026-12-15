"""Exercise the local recovery CLI with two ephemeral keys and no device I/O."""

from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.utils import websafe_encode
from fido2.webauthn import (AttestationObject, AttestedCredentialData, AuthenticatorData,
                            CollectedClientData)

from passkey_lab import __main__ as cli, libfido
from passkey_lab.backup import Backup
from passkey_lab.recovery import Recovery, RecoveryError


ORIGIN = "http://localhost:8000"
RP_HASH = sha256(b"localhost").digest()
FLAGS = AuthenticatorData.FLAG
PIN = b"8" * 7


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.piv = ec.generate_private_key(ec.SECP256R1())
        self.fido = ec.generate_private_key(ec.SECP256R1())
        self.credential = AttestedCredentialData.create(
            bytes(16), b"backup", ES256.from_cryptography_key(self.fido.public_key()))
        self.identifier = websafe_encode(self.credential.credential_id)
        self.flags = FLAGS.UP | FLAGS.UV
        self.target = Mock(path="/dev/hidraw99")
        self.target.guard.return_value = None
        self.enterContext(patch.object(libfido, "register", self.create))
        self.authenticate = self.enterContext(patch.object(libfido, "authenticate",
                                                           side_effect=self.assertion))
        self.buffers = []
        self.backup = Backup(self.target, ORIGIN, self.ask)

    def ask(self, label=None):
        value = bytearray(PIN)
        self.buffers.append(value)
        return value

    def tearDown(self):
        for value in self.buffers:
            self.assertEqual(value, bytes(len(PIN)))

    def request(self, path, origin, options, guard, pin):
        self.assertEqual((path, origin, guard), (self.target.path, ORIGIN, self.target.guard))
        self.target.guard.assert_called_with(path)
        self.assertEqual(pin, PIN)
        return options["publicKey"]

    def response(self, fields):
        return {"type": "public-key", "id": self.identifier, "rawId": self.identifier,
                "response": fields}

    def create(self, *args):
        options = self.request(*args)
        selection = options["authenticatorSelection"]
        self.assertEqual(selection["residentKey"], "discouraged")
        self.assertEqual(selection["userVerification"], "required")
        client = CollectedClientData.create("webauthn.create", options["challenge"], ORIGIN)
        auth = AuthenticatorData.create(RP_HASH, self.flags | FLAGS.AT, 0, self.credential)
        attestation = AttestationObject.create("none", auth, {})
        return self.response({"clientDataJSON": websafe_encode(client),
                              "attestationObject": websafe_encode(attestation)})

    def assertion(self, *args):
        options = self.request(*args)
        self.assertEqual(options["userVerification"], "required")
        self.assertEqual([item["id"] for item in options["allowCredentials"]], [self.identifier])
        client = CollectedClientData.create("webauthn.get", options["challenge"], ORIGIN)
        auth = AuthenticatorData.create(RP_HASH, self.flags, 0)
        sig = self.fido.sign(auth + client.hash, ec.ECDSA(hashes.SHA256()))
        self.last = self.response({"clientDataJSON": websafe_encode(client),
                                   "authenticatorData": websafe_encode(auth),
                                   "signature": websafe_encode(sig)})
        return self.last

    def paired(self):
        def sign(challenge):
            return self.piv.sign(challenge, ec.ECDSA(hashes.SHA256()))

        service = Recovery(self.piv.public_key(), ORIGIN)
        service.enroll_primary(sign)
        key = self.backup.enroll()
        self.assertEqual(key, self.fido.public_key())
        service.login_primary(sign)
        service.enroll_backup(key, self.backup.prove)
        return service

    def test_backup_cannot_replay_its_enrollment_proof(self):
        service = self.paired()
        service.mark_lost()
        cli.check_denied(service, "primary-absent")
        self.authenticate.side_effect = None
        self.authenticate.return_value = self.last
        with self.assertRaises(RecoveryError):
            service.recover(self.backup.prove)
        self.assertFalse(service.revoked)
        self.assertIsNone(self.backup.lab.pending)
        self.authenticate.side_effect = self.assertion
        service.recover(self.backup.prove)
        cli.check_denied(service, "primary-revoked")
        service.login_backup(self.backup.prove)
        self.assertEqual(self.backup.lab.logins, 3)

    def test_recovery_requires_presence_and_verification(self):
        service = self.paired()
        service.mark_lost()
        for flags in (FLAGS.UP, FLAGS.UV):
            self.flags = flags
            with self.assertRaises(RecoveryError):
                service.recover(self.backup.prove)
            self.assertFalse(service.revoked)
            self.assertEqual(self.backup.lab.logins, 1)

    def test_registration_requires_presence_and_verification(self):
        for flags in (FLAGS.UP, FLAGS.UV):
            self.flags = flags
            with self.assertRaises(ValueError):
                self.backup.enroll()
            self.assertIsNone(self.backup.lab.credential)

    def test_guard_before_pin_and_cleanup_after_driver_failure(self):
        self.target.guard.side_effect = RuntimeError()
        with self.assertRaises(RuntimeError):
            self.backup.enroll()
        self.assertFalse(self.buffers)
        self.target.guard.side_effect = None
        with patch.object(libfido, "register", side_effect=RuntimeError()):
            with self.assertRaises(RuntimeError):
                self.backup.enroll()
        self.assertEqual(len(self.buffers), 1)
        self.assertIsNone(self.backup.lab.credential)

    def prepare_cli(self):
        argv = ["passkey_lab", "--primary-port", "1-9", "--certificate", "test.asc",
                "--piv-directory", "piv", "--backup-port", "1-8", "--hid", self.target.path]
        self.enterContext(patch.object(sys, "argv", argv))
        for name in ("os", "resource", "tempfile", "private", "sandbox"):
            self.enterContext(patch.object(cli, name))
        cli.tempfile.TemporaryDirectory.return_value = nullcontext("fixture")
        self.enterContext(patch.object(cli, "sys", Mock()))
        self.enterContext(patch.object(cli, "pin", side_effect=self.ask))
        self.enterContext(patch.object(cli, "input", return_value="", create=True))
        self.output = self.enterContext(patch.object(cli, "print", create=True))
        self.enterContext(patch.object(cli.Target, "select", return_value=self.target))
        self.enterContext(patch.object(Path, "read_bytes", return_value=b"synthetic"))
        self.enterContext(patch.object(cli, "public_keys", return_value=(["public"], None)))
        self.card = Mock()
        self.enterContext(patch.object(cli, "board", return_value=nullcontext(self.card)))
        self.enterContext(patch.object(cli, "inspect", return_value=(self.piv.public_key(), None, None)))
        self.enterContext(patch.object(cli, "pin_ready"))
        self.enterContext(patch.object(Path, "exists", return_value=False))
        self.devices = self.enterContext(patch("usb_checks.__main__.devices", return_value=[]))

        def sign(slot, kind, message, algorithm):
            self.assertEqual((slot, kind), (cli.SLOT_ID, cli.KEY_TYPE.ECCP256))
            self.assertIsInstance(algorithm, hashes.SHA256)
            return self.piv.sign(message, ec.ECDSA(algorithm))

        self.card.sign.side_effect = sign

    def test_full_cli_rehearsal(self):
        self.prepare_cli()
        with patch.object(cli, "check_denied", wraps=cli.check_denied) as denied:
            cli.main()
        self.assertEqual([c.args[1] for c in denied.call_args_list],
                         ["primary-absent", "primary-revoked"])
        self.assertTrue(denied.call_args.args[0].revoked)
        self.assertEqual(self.card.sign.call_count, 2)
        self.assertEqual(self.card.verify_pin.call_count, 2)
        self.assertEqual(self.authenticate.call_count, 3)
        self.assertGreaterEqual(self.devices.call_count, 2)
        self.assertNotIn(PIN.decode(), str(self.output.call_args_list))

    def test_cli_stops_if_primary_remains_attached(self):
        self.prepare_cli()
        self.devices.return_value = [object()]
        with self.assertRaises(ValueError):
            cli.main()
        self.assertEqual(self.authenticate.call_count, 1)

    def test_changed_primary_rejected_before_pin(self):
        self.prepare_cli()
        cli.inspect.side_effect = [(self.piv.public_key(), None, None),
                                   (self.fido.public_key(), None, None)]
        with self.assertRaises(RecoveryError):
            cli.main()
        self.assertFalse(self.buffers)
        self.card.verify_pin.assert_not_called()
        self.card.sign.assert_not_called()
        self.authenticate.assert_not_called()
