"""Synthetic N01 verification fixtures. No key, device or external tool is used."""

from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

from acceptance.isolation import Stop
from git_signing.verify import BEGIN, END, split_object, valid, verify

HEAD = b"a" * 40
TAG = b"b" * 40
SIGNER = "C" * 40
SIG = BEGIN + b"\n\nfixture\n" + END + b"\n"
HEADER = b"gpgsig " + SIG.rstrip(b"\n").replace(b"\n", b"\n ")
MESSAGE = b"\n\nlab  \n\nanother line\n"
COMMIT = b"tree fixture\n" + HEADER + MESSAGE
TAG_DATA = b"object " + HEAD + b"\ntype commit\ntag lab-v1\ntagger test" + MESSAGE
GOOD = b"[GNUPG:] GOODSIG fixture\n[GNUPG:] VALIDSIG " + SIGNER.encode() + b" date\n"
BAD = b"[GNUPG:] BADSIG fixture\n"


def result(out=b"", err=b"", code=0):
    return sp.CompletedProcess([], code, out, err)


class Verification(unittest.TestCase):
    def test_extracts_exact_bytes(self):
        self.assertEqual(split_object(COMMIT, HEAD, False), (b"tree fixture" + MESSAGE, SIG))
        self.assertEqual(split_object(TAG_DATA + SIG, HEAD, True), (TAG_DATA, SIG))

    def test_rejects_malformed_or_ambiguous_objects(self):
        for raw, tag in ((HEADER + b"\n" + COMMIT, False), (b"tree fixture" + MESSAGE, False),
                         (TAG_DATA + SIG + SIG, True), (TAG_DATA.replace(HEAD, TAG) + SIG, True),
                         (TAG_DATA.replace(b"type commit", b"type tag") + SIG, True)):
            with self.assertRaises(Stop):
                split_object(raw, HEAD, tag)

    def test_requires_exactly_one_valid_expected_signer(self):
        for raw in (b"", GOOD + GOOD, GOOD + BAD, GOOD.replace(b"C", b"D"),
                    GOOD + b"[GNUPG:] EXPKEYSIG fixture\n"):
            with self.assertRaises(Stop):
                valid(raw, SIGNER)

    def test_independent_verification_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as folder, patch("git_signing.verify.sp.run") as run:
            repo = Path(folder)
            ring = repo / "fixture.gpg"
            ring.touch()
            env = {"GNUPGHOME": folder}
            for tag in (False, True):
                payload = TAG_DATA if tag else b"tree fixture" + MESSAGE
                raw = TAG_DATA + SIG if tag else COMMIT
                lookups = [result(HEAD), result(TAG)] if tag else [result(HEAD)]
                for tampered in (result(BAD, code=1), result(GOOD), result(code=2)):
                    run.reset_mock()
                    run.side_effect = lookups + [result(err=GOOD), result(raw), result(GOOD), tampered]
                    if tampered.stdout == BAD:
                        verify(repo, env, ring, SIGNER, tag=tag)
                    else:
                        with self.assertRaisesRegex(Stop, "tamper-check-failed"):
                            verify(repo, env, ring, SIGNER, tag=tag)
                    git, _, positive, negative = run.call_args_list[-4:]
                    self.assertEqual(git.args[0][1], "verify-tag" if tag else "verify-commit")
                    self.assertEqual(positive.args[0][0], "gpgv")
                    self.assertIn(str(ring), positive.args[0])
                    self.assertEqual(positive.kwargs["input"], payload)
                    self.assertEqual(negative.kwargs["input"], payload + b"x")
