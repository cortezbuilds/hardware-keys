"""Synthetic N06/N07 board, one-shot setup and challenge fixtures."""

from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from yubikit.core import Tlv
from yubikit.core.smartcard import ApduError, SW
from yubikit.piv import (KEY_TYPE, MANAGEMENT_KEY_TYPE, PIN_POLICY, TOUCH_POLICY,
                         ManagementKeyMetadata, PinMetadata, PivSession, SlotMetadata)

from acceptance.isolation import Stop
from piv_lab import board, flow
from usb_checks.test_usb import AID, READER, SERIAL


def absent(status):
    return ApduError(b"", status)


class Flow(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.addCleanup(os.umask, os.umask(0o077))
        self.enterContext(patch.object(flow, "DEFAULT_MANAGEMENT_KEY", b"fixture"))
        self.signer = ec.generate_private_key(ec.SECP256R1())
        self.key = self.signer.public_key()
        self.meta = SlotMetadata(KEY_TYPE.ECCP256, PIN_POLICY.ALWAYS, TOUCH_POLICY.NEVER, True,
                                 Tlv(0x86, self.key.public_bytes(Encoding.X962,
                                                                 PublicFormat.UncompressedPoint)))
        self.placeholder = x509.load_der_x509_certificate(flow.generate(self.key)[1])
        self.full = PinMetadata(True, 3, 3)
        self.piv = Mock(spec=PivSession)
        self.piv.get_pin_metadata.return_value = self.full
        self.piv.get_management_key_metadata.return_value = ManagementKeyMetadata(
            MANAGEMENT_KEY_TYPE.AES192, True, TOUCH_POLICY.NEVER)
        self.piv.generate_key.return_value = self.key
        self.empty()

    def empty(self):
        self.piv.get_slot_metadata.side_effect = absent(SW.REFERENCE_DATA_NOT_FOUND)
        self.piv.get_certificate.side_effect = absent(SW.FILE_NOT_FOUND)

    def generated(self, metadata, cert):
        self.piv.get_slot_metadata.side_effect = [absent(SW.REFERENCE_DATA_NOT_FOUND)] * 2 + metadata
        self.piv.get_certificate.side_effect = [absent(SW.FILE_NOT_FOUND)] * 2 + cert

    def test_board_identity_before_piv_and_release(self):
        reader = Mock()
        reader.__str__ = Mock(return_value=READER)
        card = reader.createConnection.return_value
        card.getATR.return_value = board.ATR
        refs = ["A"*40, "B"*40, "C"*40]
        with patch.object(board, "target") as usb, \
                patch.object(board.middleware, "readers", return_value=[reader]), \
                patch.object(board, "PivSession") as session:
            usb.return_value.__enter__.return_value.serial_number = SERIAL
            for aid, keys, reason in ((b"wrong", b"", "wrong-device"),
                                      (bytes.fromhex(AID.decode()), bytes(60), "wrong-openpgp-keys")):
                card.transmit.side_effect = [(b"", 144, 0), (aid, 144, 0), (keys, 144, 0)]
                with self.assertRaisesRegex(Stop, reason), board.board("fixture", refs):
                    self.fail("selected unexpected card")
            session.assert_not_called()
            self.assertEqual(card.release.call_count, 2)

    def test_only_specific_absent_statuses_establish_empty_slot(self):
        board.check_free(self.piv)
        for getter in (self.piv.get_slot_metadata, self.piv.get_certificate):
            self.empty()
            getter.side_effect = absent(0x6982)
            with self.assertRaisesRegex(Stop, "indeterminate-slot"):
                board.check_free(self.piv)
            getter.side_effect = None
            with self.assertRaisesRegex(Stop, "occupied-slot"):
                board.check_free(self.piv)

    def test_refuse_nondefault_management_key_and_auth_failure(self):
        admin = self.piv.get_management_key_metadata
        saved = admin.return_value
        admin.return_value = replace(saved, default_value=False)
        with self.assertRaisesRegex(Stop, "unexpected-management-key"):
            flow.provision(self.piv, self.home)
        self.piv.authenticate.assert_not_called()
        admin.return_value = saved
        self.piv.authenticate.side_effect = absent(0x6982)
        with self.assertRaises(ApduError):
            flow.provision(self.piv, self.home)
        with self.assertRaises(FileExistsError):
            flow.provision(self.piv, self.home)
        self.piv.authenticate.assert_called_once()
        self.piv.generate_key.assert_not_called()

    def test_recheck_free_after_authentication(self):
        self.piv.get_slot_metadata.side_effect = [absent(SW.REFERENCE_DATA_NOT_FOUND), self.meta]
        with self.assertRaisesRegex(Stop, "occupied-slot"):
            flow.provision(self.piv, self.home)
        self.piv.generate_key.assert_not_called()

    def test_refuse_unexpected_policy_placeholder_or_change_before_write(self):
        wrong = Mock()
        wrong.public_key.return_value = ec.generate_private_key(ec.SECP256R1()).public_key()
        for meta, cert, error in (([replace(self.meta, generated=False)], [], "unexpected-slot-policy"),
                                  ([self.meta], [wrong], "generated-key-mismatch"),
                                  ([self.meta]*2, [self.placeholder, wrong], "slot-changed")):
            self.generated(meta, cert)
            with tempfile.TemporaryDirectory() as work, self.assertRaisesRegex(Stop, error):
                flow.provision(self.piv, Path(work))
        self.piv.put_certificate.assert_not_called()

    def test_write_once_and_read_back_from_new_session(self):
        self.generated([self.meta]*2, [self.placeholder]*2)
        flow.provision(self.piv, self.home)
        self.piv.generate_key.assert_called_once_with(board.SLOT_ID, KEY_TYPE.ECCP256, PIN_POLICY.ALWAYS)
        self.piv.put_certificate.assert_called_once()
        slot, issued = self.piv.put_certificate.call_args.args
        self.assertEqual(slot, board.SLOT_ID)
        fresh = Mock(spec=PivSession)
        fresh.get_pin_metadata.return_value = self.full
        fresh.get_slot_metadata.return_value = self.meta
        fresh.get_certificate.return_value = issued
        self.assertEqual(flow.inspect(fresh, self.home),
                         (self.key, issued.public_bytes(Encoding.DER), issued.not_valid_after_utc.isoformat()))
        fresh.get_certificate.return_value = self.placeholder
        with self.assertRaisesRegex(Stop, "certificate-readback"):
            flow.inspect(fresh, self.home)
        fresh.put_certificate.assert_not_called()

    def test_challenge_and_retry_guards(self):
        self.piv.sign.side_effect = lambda slot, kind, data, alg: self.signer.sign(data, ec.ECDSA(alg))
        pin = Mock(return_value=b"fixture")
        for state in (PinMetadata(True, 3, 2), PinMetadata(False, 3, 3), PinMetadata(True, 4, 4)):
            self.piv.get_pin_metadata.return_value = state
            with self.assertRaisesRegex(Stop, "unexpected-piv-credential-state"):
                flow.challenge(self.piv, self.key, pin)
        pin.assert_not_called()
        self.piv.get_pin_metadata.return_value = self.full
        flow.challenge(self.piv, self.key, pin)
        self.piv.verify_pin.assert_called_once_with("fixture")
        self.piv.get_pin_metadata.side_effect = [self.full, PinMetadata(True, 3, 2)]
        with self.assertRaisesRegex(Stop, "unexpected-piv-credential-state"):
            flow.challenge(self.piv, self.key, pin)
        self.piv.get_pin_metadata.side_effect = None
        with self.assertRaises(InvalidSignature):
            flow.challenge(self.piv, ec.generate_private_key(ec.SECP256R1()).public_key(), pin)
