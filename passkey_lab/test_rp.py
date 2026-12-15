"""Exercise the local RP with fresh software keys and in-memory HTTP requests."""

from hashlib import sha256
from io import BytesIO
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.utils import websafe_encode
from fido2.webauthn import (AttestationObject, AttestedCredentialData, AuthenticatorData,
                            CollectedClientData)

from passkey_lab.rp import Handler, Lab


HOST = "localhost:17421"
ORIGIN = "http://" + HOST
RP_HASH = sha256(b"localhost").digest()
FLAGS = AuthenticatorData.FLAG
VERIFIED = FLAGS.UP | FLAGS.UV


class CeremonyTests(unittest.TestCase):
    def setUp(self):
        self.lab = Lab(ORIGIN)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential = AttestedCredentialData.create(
            bytes(16), b"fixture", ES256.from_cryptography_key(self.key.public_key()))

    def response(self, fields):
        identifier = websafe_encode(self.credential.credential_id)
        return {"id": identifier, "rawId": identifier, "type": "public-key",
                "authenticatorAttachment": "cross-platform", "response": fields}

    def registration(self, flags=VERIFIED, origin=ORIGIN, resident=True):
        options = self.lab.begin("register")["publicKey"]
        if self.lab.resident:
            policy = options["authenticatorSelection"]
            self.assertEqual(policy["residentKey"], "required")
            self.assertEqual(policy["userVerification"], "required")
            self.assertEqual(policy["authenticatorAttachment"], "cross-platform")
            self.assertTrue(options["extensions"]["credProps"])
        client = CollectedClientData.create("webauthn.create", options["challenge"], origin)
        data = AuthenticatorData.create(RP_HASH, flags | FLAGS.AT, 0, self.credential)
        attestation = AttestationObject.create("none", data, {})
        reply = self.response({"clientDataJSON": websafe_encode(client),
                               "attestationObject": websafe_encode(attestation)})
        reply["clientExtensionResults"] = {"credProps": {"rk": resident}}
        return reply

    def assertion(self, *, flags=VERIFIED, origin=ORIGIN, counter=1, key=None,
                  cross_origin=False, rp_hash=RP_HASH):
        options = self.lab.begin("login")["publicKey"]
        if self.lab.resident:
            self.assertNotIn("allowCredentials", options)
            self.assertNotIn("user", options)
            self.assertEqual(options["userVerification"], "required")
        else:
            self.assertEqual(options["allowCredentials"][0]["id"],
                             websafe_encode(self.credential.credential_id))
        client = CollectedClientData.create("webauthn.get", options["challenge"], origin,
                                            cross_origin=cross_origin)
        data = AuthenticatorData.create(rp_hash, flags, counter)
        signature = (key or self.key).sign(data + client.hash, ec.ECDSA(hashes.SHA256()))
        return self.response({"clientDataJSON": websafe_encode(client),
                              "authenticatorData": websafe_encode(data),
                              "signature": websafe_encode(signature),
                              "userHandle": websafe_encode(self.lab.user.id)})

    def test_browser_registration_and_username_free_assertion(self):
        expected = {"verified": True, "up": True, "uv": True}
        self.assertEqual(self.lab.finish("register", self.registration()), expected)
        with self.assertRaises(ValueError):
            self.lab.begin("register")
        self.assertEqual(self.lab.finish("login", self.assertion()), expected)
        self.assertEqual(self.lab.logins, 1)

    def test_nonresident_client_requires_presence_and_allows_missing_handle(self):
        self.lab = Lab(ORIGIN, resident=False)
        with self.assertRaises(ValueError):
            self.lab.finish("register", self.registration(flags=FLAGS.UP, resident=False))
        self.lab.finish("register", self.registration(resident=False))
        with self.assertRaises(ValueError):
            self.lab.finish("login", self.assertion(flags=FLAGS.UV))
        reply = self.assertion()
        del reply["response"]["userHandle"]
        self.assertEqual(self.lab.finish("login", reply),
                         {"verified": True, "up": True, "uv": True})

    def test_registration_policy(self):
        for changes in ({"flags": FLAGS.UP}, {"flags": FLAGS.UV}, {"resident": False},
                        {"origin": "http://localhost:17422"}, {"flags": VERIFIED | FLAGS.BE}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.lab.finish("register", self.registration(**changes))
        reply = self.registration()
        reply["authenticatorAttachment"] = "platform"
        with self.assertRaises(ValueError):
            self.lab.finish("register", reply)
        self.assertIsNone(self.lab.credential)

    def test_wrong_or_missing_user_handle(self):
        self.lab.finish("register", self.registration())
        for handle in (None, "", websafe_encode(b"other")):
            reply = self.assertion()
            reply["response"]["userHandle"] = handle
            with self.subTest(handle=handle), self.assertRaises(ValueError):
                self.lab.finish("login", reply)
        self.assertEqual(self.lab.logins, 0)

    def test_invalid_assertions_consume_challenges(self):
        self.lab.finish("register", self.registration())
        for changes in ({"flags": FLAGS.UP}, {"flags": FLAGS.UV}, {"flags": VERIFIED | FLAGS.BE},
                        {"origin": "http://localhost:17422"}, {"cross_origin": True},
                        {"rp_hash": bytes(32)}, {"key": ec.generate_private_key(ec.SECP256R1())}):
            with self.subTest(change=next(iter(changes))), self.assertRaises(ValueError):
                self.lab.finish("login", self.assertion(**changes))
            self.assertIsNone(self.lab.pending)
        self.assertEqual((self.lab.logins, self.lab.counter), (0, 0))

    def test_replay_and_counter_rollback(self):
        self.lab.finish("register", self.registration())
        reply = self.assertion(counter=2)
        self.lab.finish("login", reply)
        with self.assertRaises(ValueError):
            self.lab.finish("login", reply)
        self.lab.begin("login")
        with self.assertRaises(ValueError):
            self.lab.finish("login", reply)
        for count in (0, 1, 2):
            with self.assertRaises(ValueError):
                self.lab.finish("login", self.assertion(counter=count))
        self.assertEqual((self.lab.logins, self.lab.counter), (1, 2))

    def test_credential_ids_must_match_the_enrolled_key(self):
        self.lab.finish("register", self.registration())
        for fields in (("id",), ("id", "rawId")):
            reply = self.assertion()
            for field in fields:
                reply[field] = websafe_encode(b"other")
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.lab.finish("login", reply)
        self.assertEqual(self.lab.logins, 0)

    def test_expired_challenge(self):
        with patch("passkey_lab.rp.monotonic", return_value=0) as clock:
            reply = self.registration()
            clock.return_value = 120
            with self.assertRaises(ValueError):
                self.lab.finish("register", reply)
            self.assertIsNone(self.lab.pending)


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.server = SimpleNamespace(lab=Lab(ORIGIN))

    def request(self, *, host=HOST, origin=ORIGIN, extra="", path="/register/begin", body=b"{}"):
        headers = (f"POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n"
                   f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n{extra}\r\n")
        response = BytesIO()
        connection = SimpleNamespace(makefile=lambda *_: BytesIO(headers.encode() + body),
                                     sendall=response.write)
        Handler(connection, ("127.0.0.1", 1), self.server)
        header, data = response.getvalue().split(b"\r\n\r\n", 1)
        self.assertIn(b"Cache-Control: no-store", header)
        return int(header.split()[1]), json.loads(data)

    def test_valid_local_json_request(self):
        status, reply = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(reply["publicKey"]["rp"]["id"], "localhost")

    def test_host_origin_and_ambiguous_framing(self):
        for changes in ({"host": "other.invalid"}, {"origin": "null"},
                        {"origin": "http://localhost:17422"}, {"extra": f"Host: {HOST}\r\n"},
                        {"extra": f"Origin: {ORIGIN}\r\n"}, {"extra": "Content-Length: 2\r\n"},
                        {"extra": "Transfer-Encoding: chunked\r\n"}, {"body": b"not-json"},
                        {"body": b'{"user":"hidden"}'}, {"path": "/register/begin?extra"}):
            with self.subTest(changes=changes):
                self.assertEqual(self.request(**changes), (400, {"verified": False}))
                self.assertIsNone(self.server.lab.pending)
