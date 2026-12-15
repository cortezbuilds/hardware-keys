"""CLI boundary tests with temporary files and synthetic keys only."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from acceptance.isolation import Stop
from piv_lab import __main__ as cli


class Boundaries(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_external_verifier_rejects_wrong_key(self):
        signing = ec.generate_private_key(ec.SECP256R1())
        wrong = ec.generate_private_key(ec.SECP256R1())
        data = os.urandom(32)
        signature = signing.sign(data, ec.ECDSA(hashes.SHA256()))
        cli.external(signing.public_key(), data, signature, self.work)
        with self.assertRaisesRegex(Stop, "openssl-verify"):
            cli.external(wrong.public_key(), data, signature, self.work)

    def test_credential_must_come_from_pipe(self):
        with tempfile.TemporaryFile() as file, patch.object(cli.os, "fstat",
                                                           return_value=os.fstat(file.fileno())):
            with self.assertRaisesRegex(Stop, "pin-pipe-required"):
                cli.pin()

    def test_require_physical_removal_and_no_pcsc_reader(self):
        self.enterContext(patch.dict(os.environ))
        self.enterContext(patch.object(cli.sys.stdin, "isatty", return_value=True))
        self.enterContext(patch("builtins.print"))
        self.enterContext(patch("builtins.input", return_value=""))
        self.enterContext(patch.object(cli, "external"))
        self.enterContext(patch.object(cli.middleware, "only_reader"))
        readers = self.enterContext(patch.object(cli.middleware, "readers"))
        attached = self.enterContext(patch.object(cli, "attached"))
        token = self.enterContext(patch.object(cli, "Session")).return_value.__enter__.return_value
        token.sign.return_value = (b"data", b"sig")
        start = (["device"], ["bridge"])
        for end, found in ((start, []), (([], []), []), (([], ["bridge"]), [Mock()])):
            attached.side_effect = [start, start, end]
            readers.return_value = found
            with self.assertRaisesRegex(Stop, "still-connected"):
                cli.pkcs11(None, None, None, self.work)
            token.check_removed.assert_not_called()
