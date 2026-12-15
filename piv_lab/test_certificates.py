"""Synthetic certificate fixtures only. No reader, agent or device is used."""

from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from acceptance.isolation import Stop
from piv_lab.certificates import generate, validate


class Certificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1()).public_key()
        cls.ca, cls.leaf = generate(cls.key)

    def test_p256_and_rsa_public_round_trip(self):
        for key in (self.key, rsa.generate_private_key(65537, 2048).public_key()):
            ca, der = generate(key)
            expiry = datetime.fromisoformat(validate(ca, der, key))
            cert = x509.load_der_x509_certificate(der)
            self.assertEqual(expiry, cert.not_valid_after_utc)
            self.assertEqual(expiry.utcoffset(), timedelta())
            self.assertTrue(datetime.now(timezone.utc) < expiry <=
                            datetime.now(timezone.utc) + timedelta(days=1))
            self.assertEqual(cert.public_key(), key)
            self.assertLess(len(der), 1024)

    def test_reject_different_slot_key(self):
        other = ec.generate_private_key(ec.SECP256R1()).public_key()
        with self.assertRaisesRegex(Stop, "^certificate-key-mismatch$"):
            validate(self.ca, self.leaf, other)

    def test_reject_wrong_authority_corruption_and_wrong_role(self):
        other, _ = generate(self.key)
        corrupted = self.leaf[:-1] + bytes([self.leaf[-1] ^ 1])
        for ca, leaf in ((other, self.leaf), (self.ca, corrupted), (self.ca, self.ca),
                         (self.leaf, self.ca), (self.ca, b"private-example")):
            with self.assertRaises(Stop) as caught:
                validate(ca, leaf, self.key)
            self.assertNotIn("private-example", str(caught.exception))

    def test_validity_boundaries(self):
        leaf = x509.load_der_x509_certificate(self.leaf)
        for when in (leaf.not_valid_before_utc - timedelta(seconds=1), leaf.not_valid_after_utc):
            with patch("piv_lab.certificates.datetime") as clock:
                clock.now.return_value = when
                with self.assertRaisesRegex(Stop, "^certificate-validity$"):
                    validate(self.ca, self.leaf, self.key)

    def test_reject_private_or_unsupported_key_input(self):
        for key in (ec.generate_private_key(ec.SECP256R1()),
                    ec.generate_private_key(ec.SECP384R1()).public_key()):
            with self.assertRaisesRegex(Stop, "^unsupported-slot-key$"):
                generate(key)
