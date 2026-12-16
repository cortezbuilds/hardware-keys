# SPDX-License-Identifier: GPL-3.0-only
"""Isolated test objects and fake card calls only. No reader or keyring access."""

from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from acceptance.isolation import Stop
from combined_lab import cards, packets
from piv_lab import certificates


def sign(key, digest):
    der = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return b"".join(k.to_bytes(32, "big") for k in utils.decode_dss_signature(der))


def point(key):
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


class Packets(unittest.TestCase):
    def setUp(self):
        self.keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(3)]
        self.points = tuple(map(point, self.keys))
        self.now = int(time.time())

    def test_isolated_public_verifiers(self):
        sg, dec, auth = self.keys
        signer = Mock(side_effect=lambda digest: sign(sg, digest))
        decipher = Mock(side_effect=lambda data: dec.exchange(ec.ECDH(), packets.public(data)))
        authenticate = Mock(side_effect=lambda digest: sign(auth, digest))
        keys = packets.key_packets(self.points, self.now)
        cert = packets.certificate(self.points, keys, signer)
        self.assertEqual(signer.call_count, 3)
        packets.check(self.points, self.now, cert, signer, decipher, authenticate)
        self.assertEqual(signer.call_count, 6)
        self.assertEqual((decipher.call_count, authenticate.call_count), (1, 1))

    def test_incorrect_key_is_rejected(self):
        with self.assertRaises(InvalidSignature):
            packets.ecdsa(self.points[0], os.urandom(32), lambda d: sign(self.keys[1], d))
        with self.assertRaises(Stop):
            packets.key_packets(self.points[:1] * 3, self.now)

    def test_unexpected_ciphertext_never_reaches_card(self):
        decipher = Mock()
        for bad in (b"", b"\x84" + bytes(200)):
            with self.assertRaises(Stop):
                packets.unwrap(bad, bytes(20), decipher)
        decipher.assert_not_called()


EMPTY = (cards.HEADER + bytes(60) + b"\xc6\x3c" + bytes(60) + b"\xcd\x0c" + bytes(12)
         + bytes.fromhex("de06010002000300d6020020d7020020d8020020"))


class CardChecks(unittest.TestCase):
    def test_refusal_never_replays(self):
        exchange = Mock(return_value=(b"", 0x63C2))
        with self.assertRaises(Stop):
            cards.verify_pin(exchange, 0x81, b"0" * 6)
        self.assertEqual(exchange.call_count, 1)

    def test_unexpected_profile_stops_before_verification(self):
        for state in (EMPTY[:-1], EMPTY + bytes(1), EMPTY.replace(b"\xc4\7\0", b"\xc4\7\1"),
                      EMPTY.replace(b"\x03\0\3\xc5", b"\x02\0\3\xc5"),
                      EMPTY.replace(b"\xde\6\1\0", b"\xde\6\1\1")):
            exchange = Mock(side_effect=[(b"", cards.OK), (cards.PGP + b"\3\4" + bytes(8), cards.OK),
                                         (state, cards.OK)])
            with self.assertRaises(Stop):
                cards.enroll(exchange, b"0" * 6, b"0" * 8)
            self.assertEqual([a.args[0][1] for a in exchange.call_args_list], [0xA4, 0xCA, 0xCA])

    def test_occupied_and_indeterminate_slots_stop(self):
        for sw in (0x9000, 0x6A82, 0x6A86):
            with self.assertRaises(Stop):
                cards.vacant(Mock(return_value=(b"", sw)))
        with self.assertRaises(Stop):
            cards.vacant(Mock(side_effect=[(b"", 0x6A88), (b"present", cards.OK)]))

    def test_only_bounded_continuations(self):
        exchange = Mock(side_effect=[(EMPTY[:256], 0x6101), (EMPTY[256:], cards.OK)])
        cards.profile(exchange)
        self.assertEqual(exchange.call_args_list[-1].args[0], bytes.fromhex("00C0000001"))
        loop = Mock(return_value=(b"x", 0x6101))
        with self.assertRaises(Stop):
            cards.profile(loop)
        self.assertLessEqual(loop.call_count, 5)

    def test_counter_drift_blocks_signing(self):
        exchange = Mock(return_value=(bytes.fromhex("7a059303000002"), cards.OK))
        with self.assertRaises(Stop):
            cards.signer(exchange, b"0" * 6, 3)(bytes(32))
        self.assertEqual(exchange.call_count, 1)


class Piv(unittest.TestCase):
    def test_opensc_conf_is_temporary(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as name:
            module = Path(name) / "opensc-pkcs11.so"
            module.write_bytes(b"fixture")
            pins = {module.name: hashlib.sha256(module.read_bytes()).hexdigest()}
            with patch.dict(os.environ, {"LD_LIBRARY_PATH": name}, clear=True):
                with self.assertRaises(Stop):
                    with cards.isolated(module):
                        self.fail()
                with patch.object(cards, "LIBRARIES", pins):
                    with self.assertRaises(RuntimeError):
                        with cards.isolated(module):
                            conf = Path(os.environ["OPENSC_CONF"])
                            self.assertIn("card_drivers = PIV-II;", conf.read_text())
                            self.assertIn("use_pin_caching = false;", conf.read_text())
                            raise RuntimeError
                    self.assertFalse(conf.exists())
                    self.assertEqual(dict(os.environ), {"LD_LIBRARY_PATH": name})

    def test_reader_change_before_login(self):
        key = ec.generate_private_key(ec.SECP256R1())
        ca, leaf = certificates.generate(key.public_key())
        card = cards.Cards((), 0, b"", ca, leaf, b"")
        guard = Mock(side_effect=["Cortez Builds Composite Lab 00 00", "unrelated reader"])
        with patch.object(cards, "isolated", return_value=nullcontext()), \
                patch.object(cards.opensc, "Session") as session:
            def attempt():
                session.call_args.args[2]()
                self.fail()

            session.return_value.__enter__.return_value.sign.side_effect = attempt
            with self.assertRaisesRegex(Stop, "reader-changed"):
                cards.pkcs11(guard, card, b"0" * 6, "/not-used")
