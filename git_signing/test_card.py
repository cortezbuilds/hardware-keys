"""Synthetic N01 certificate, signature counter and sandbox tests."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from acceptance.isolation import Stop
from git_signing.card import certificate, count, sandbox

SIGN, ENCRYPT, AUTH = ("A" * 40, "B" * 40, "C" * 40)


def key(kind, roles, fingerprint, validity="u", expiry=200):
    return (f"{kind}:{validity}:::::{expiry}:::::{roles}:\n"
            f"fpr:::::::::{fingerprint}:\n").encode()


PRIMARY = key("pub", "scSEA", SIGN)
ENC = key("sub", "e", ENCRYPT)
AUT = key("sub", "a", AUTH)


class CardChecks(unittest.TestCase):
    @patch("git_signing.card.time.time", return_value=100)
    def test_roles_determine_slot_order(self, _):
        for subkeys in (ENC + AUT, AUT + ENC):
            self.assertEqual(certificate(PRIMARY + subkeys), (SIGN, ENCRYPT, AUTH))

    @patch("git_signing.card.time.time", return_value=100)
    def test_rejects_invalid_or_ambiguous_certificate(self, _):
        for raw in (key("pub", "s", SIGN, expiry=99) + ENC + AUT,
                    PRIMARY + ENC + key("sub", "a", AUTH, expiry=100),
                    PRIMARY + key("sub", "e", ENCRYPT, validity="r") + AUT,
                    PRIMARY + ENC + AUT + key("sub", "a", "D" * 40),
                    PRIMARY + ENC + key("sub", "a", ENCRYPT),
                    PRIMARY + key("sub", "ea", ENCRYPT) + AUT,
                    PRIMARY + ENC + AUT + b"sec:\n",
                    PRIMARY + ENC + AUT + b"ssb:\n"):
            with self.subTest(raw=raw), self.assertRaises(Stop):
                certificate(raw)

    def test_signature_count_requires_one_well_formed_record(self):
        self.assertEqual(count(b"sigcount:0:::"), 0)
        self.assertEqual(count(b"other:\nsigcount:42:::\n"), 42)
        for raw in (b"", b"sigcount:-1:::", b"sigcount:7::", b"sigcount:7:x::",
                    b"sigcount:1:::\nsigcount:2:::"):
            with self.subTest(raw=raw), self.assertRaises(Stop):
                count(raw)

    def test_isolated_git_and_gpg_environment(self):
        inherited = dict.fromkeys(("GIT_DIR", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS",
                                   "SSH_AUTH_SOCK", "GPG_AGENT_INFO", "GIT_ASKPASS"), "fixture")
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, inherited):
            for public in (True, False):
                home = Path(root) / ("verify" if public else "sign")
                env = sandbox(home, public_only=public)
                self.assertTrue(inherited.keys().isdisjoint(env))
                self.assertEqual(env["HOME"], root)
                self.assertEqual(env["GNUPGHOME"], str(home))
                self.assertEqual(env["GIT_CONFIG_GLOBAL"], "/dev/null")
                self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
                self.assertEqual(env["GIT_NO_REPLACE_OBJECTS"], "1")
                self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
                options = (home / "gpg.conf").read_text().splitlines()
                self.assertIn("no-auto-key-retrieve", options)
                self.assertEqual("pinentry-mode error" in options, public)
                self.assertEqual("no-autostart" in options, public)
                if public:
                    self.assertIn("disable-scdaemon", (home / "gpg-agent.conf").read_text())
