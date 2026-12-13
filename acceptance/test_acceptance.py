"""Synthetic boundary tests. No real home, GnuPG, SSH agent or device is used."""

from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import Mock, patch

from acceptance import checks, isolation
from acceptance.__main__ import main
from acceptance.isolation import Stop
from acceptance.session import Session, attached

READER = "Pico Key Test"
AID = "D276000124010304FFFE" + "ABCD1234" + "0000"
DIGEST = hashlib.sha256(AID.encode()).hexdigest()
FPRS = tuple(d * 40 for d in "ABC")
GRIPS = tuple(d * 40 for d in "DEF")
DISK = {g + ".key" for g in GRIPS}


def status(fprs=checks.EMPTY):
    return (f"Reader:{READER}:AID:{AID}:openpgp-card:\npinretry:3:0:3:\n"
            f"sigcount:0:::\nfpr:{':'.join(fprs)}:\ngrp:{('0' * 40 + ':') * 3}\n").encode()


def keys():
    rows = []
    for n, cap in enumerate(("scESC", "e", "a")):
        row = ["sec" if not n else "ssb", "u", "2048", "1"] + [""] * 7
        rows.extend((":".join([*row, cap, "", "", AID, ""]),
                     "fpr:::::::::" + FPRS[n] + ":", "grp:::::::::" + GRIPS[n] + ":"))
    return "\n".join(rows).encode()


def result(code=0, out=b"", err=b""):
    return CompletedProcess([], code, out, err)


class Boundaries(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.session = object.__new__(Session)
        self.session.home = self.root
        self.session.work = self.root
        self.session.env = {}
        self.session.fprs = FPRS
        self.session.call = Mock()
        self.session.gpg_run = Mock()
        self.session.inspect = Mock(return_value=AID)

    def test_require_matched_fresh_card(self):
        self.assertEqual(checks.card(status(), READER, DIGEST), (AID, checks.EMPTY))
        self.assertEqual(checks.card(status(FPRS), READER, DIGEST), (AID, FPRS))
        for bad in (status() * 2, status().replace(b"3:0:3", b"2:0:3"),
                    status().replace(b"3:0:3", b"3:0:2"), status().replace(b"FFFE", b"0006"),
                    status().replace(b"Pico", b"Unknown"), status((FPRS[0], "", "")),
                    status((FPRS[0],) * 3), status().replace(b"sigcount:0", b"sigcount:2"),
                    status().replace(b"grp:0", b"grp:A")):
            with self.assertRaises(Stop):
                checks.card(bad, READER, DIGEST)
        with self.assertRaises(Stop):
            checks.card(status(), READER, "0" * 64)

    def test_agent_rejection_stops_at_first_change(self):
        self.session.call.return_value = result(out=b"ERR 123 private-data\n")
        with self.assertRaisesRegex(Stop, "agent-rejected"), redirect_stderr(io.StringIO()):
            self.session.pins()
        self.assertEqual(self.session.call.call_count, 1)
        self.assertEqual(self.session.call.call_args.args[1], b"SCD PASSWD 3\n")

        with self.assertRaises(FileExistsError):
            self.session.pins()
        self.assertEqual(self.session.call.call_count, 1)

    def test_only_local_agent_commands_and_fresh_verification(self):
        self.session.call.return_value = result(out=b"OK\n")
        with patch("acceptance.session.stop_agent") as stop, redirect_stderr(io.StringIO()):
            self.session.pins()
        self.assertEqual(stop.call_count, 2)
        self.assertEqual([call.args[1] for call in self.session.call.call_args_list], [
            b"SCD PASSWD 3\n", b"SCD PASSWD 1\n", f"SCD CHECKPIN {AID}\n".encode(),
            f"SCD CHECKPIN {AID}[CHV3]\n".encode()])

    def test_no_backup_replacement_or_passphrase_input(self):
        used = set()
        backup = b"[GNUPG:] GET_LINE cardedit.genkeys.backup_enc"
        self.assertEqual(checks.generation_reply(backup, used), b"n\n")
        for bad in (backup, b"[GNUPG:] GET_BOOL cardedit.genkeys.replace_keys",
                    b"[GNUPG:] GET_HIDDEN passphrase.enter", b"[GNUPG:] ERROR failed"):
            with self.assertRaises(Stop):
                checks.generation_reply(bad, used)

    def test_all_three_token_stubs_no_extra_keys(self):
        self.assertEqual(checks.key_inventory(keys(), AID, FPRS, DISK), ["RSA-2048"] * 3)
        for listing, disk in ((keys().replace(AID.encode(), b"+", 1), DISK),
                              (keys().replace(b":a:", b":s:"), DISK),
                              (keys(), DISK | {"extra.key"}), (keys(), set()),
                              (keys().replace(b"A" * 40, b"F" * 40), DISK)):
            with self.assertRaises(Stop):
                checks.key_inventory(listing, AID, FPRS, disk)

    def test_signature_requires_exact_key_and_explicit_tamper_rejection(self):
        self.session.gpg_run.return_value = result(out=b"signature")
        valid = result(out=b"[GNUPG:] VALIDSIG " + FPRS[0].encode() + b" date")
        bad = result(1, b"[GNUPG:] BADSIG fake")
        self.session.call.side_effect = [valid, bad]
        self.assertTrue(self.session.signature()["tamper_rejected"])
        self.assertEqual(self.session.call.call_args.args[0][0], "gpgv")
        for pair in ((valid, valid), (valid, result(1)), (bad, bad)):
            self.session.call.side_effect = pair
            with self.assertRaises(Stop):
                self.session.signature()

    def test_binary_decryption_checks_bytes_and_slot(self):
        for data, key, success in ((bytes(range(256)) + bytes(64), FPRS[1], True),
                                   (bytes(320), FPRS[1], False),
                                   (bytes(range(256)) + bytes(64), FPRS[2], False)):
            self.session.gpg_run.side_effect = [
                result(out=b"ciphertext"), result(0, data, b"[GNUPG:] DECRYPTION_KEY " + key.encode())]
            with patch("acceptance.session.os.urandom", side_effect=bytes):
                if success:
                    self.assertEqual(self.session.decrypt()["matched_bytes"], 320)
                else:
                    with self.assertRaises(Stop):
                        self.session.decrypt()

    def test_require_isolated_agent_and_exactly_one_pinned_public_key(self):
        self.session.ssh_key = [b"ssh-ed25519", b"public"]
        socket = Mock()
        socket.stat.return_value.st_uid = isolation.os.getuid()
        with patch("acceptance.session.agent_socket", return_value=socket):
            self.session.call.side_effect = [result(out=b"ssh-ed25519 public\nssh-rsa other")]
            with self.assertRaisesRegex(Stop, "wrong-ssh-identity"):
                self.session.challenge()
            self.session.call.side_effect = [result(out=b"ssh-ed25519 public"),
                                             result(out=b"signature"), result()]
            self.assertTrue(self.session.challenge()["local_challenge_verified"])
            self.assertIn("verify", self.session.call.call_args.args[0])
            self.session.call.side_effect = [result(1, b"no identities"), result(out=b"fallback")]
            with self.assertRaises(Stop):
                self.session.challenge(absent=True)

    def test_missing_tool_or_success_cannot_pass_removal(self):
        missing = b"[GNUPG:] FAILURE sign 112"
        checks.prove_rejection(result(2, err=missing), "SIG_CREATED")
        for attempt in (result(), result(127), result(1, err=b"invalid data"),
                        result(2, b"plaintext", missing), result(2, err=missing +
                                                                 b"\n[GNUPG:] SIG_CREATED X")):
            with self.assertRaises(Stop):
                checks.prove_rejection(attempt, "SIG_CREATED")

    def test_cold_boot_requires_both_paths_stay_absent(self):
        self.session.usb = (["device"], ["bridge"])
        with patch("acceptance.session.stop_agent"), patch("acceptance.session.time.sleep"), \
                patch("acceptance.session.wait_for") as wait, \
                patch("acceptance.session.attached", return_value=([], ["bridge"])), \
                redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(Stop, "power-restored-early"):
                self.session.cycle(cold=True)
            wait.assert_called_once_with(([], []))
        self.session.inspect.assert_not_called()

    def test_ambiguous_usb_is_not_a_removal(self):
        for n in ("1-1", "1-2"):
            path = self.root / n
            path.mkdir()
            (path / "idVendor").write_text("2e8a")
            (path / "idProduct").write_text("10ff")
            (path / "serial").write_text("synthetic")
        with self.assertRaisesRegex(Stop, "ambiguous-usb"):
            attached(self.root)

    def test_initial_and_post_run_host_isolation(self):
        root = Path("/tmp") / ("keys-m1-" + self.root.name)
        with patch("acceptance.isolation.current", side_effect=["before", "after", "before"]):
            isolation.begin(root)
            with self.assertRaisesRegex(Stop, "host-state-changed"):
                isolation.finish(root)
            self.assertTrue((root / "baseline.json").exists())
            isolation.finish(root)
        self.assertFalse(root.exists())

    def test_snapshot_detects_keyring_ssh_and_git_changes(self):
        gpg = self.root / ".gnupg"
        ssh = self.root / ".ssh"
        gpg.mkdir()
        ssh.mkdir()
        before = isolation.snapshot(self.root, gpg, b"git")
        for file in (ssh / "config", gpg / "pubring.kbx"):
            file.write_text("synthetic change")
            self.assertNotEqual(before, isolation.snapshot(self.root, gpg, b"git"))
            file.unlink()
        self.assertNotEqual(before, isolation.snapshot(self.root, gpg, b"new git"))

    def test_no_inherited_agent_or_symlink(self):
        with patch.dict("os.environ", {"SSH_AUTH_SOCK": "real", "GPG_AGENT_INFO": "real"}):
            env = isolation.environment(self.root / "gnupg")
        self.assertNotIn("SSH_AUTH_SOCK", env)
        self.assertNotIn("GPG_AGENT_INFO", env)
        link = self.root / "unsafe"
        link.symlink_to(self.root)
        with self.assertRaises(Stop):
            isolation.private(link, True)

    def test_recovery_performs_all_three_operations(self):
        self.session.usb = (["device"], ["bridge"])
        self.session.inventory = Mock()
        ops = (Mock(), Mock(), Mock())
        self.session.signature, self.session.decrypt, self.session.challenge = ops
        with patch("acceptance.session.stop_agent"), patch("acceptance.session.time.sleep"), \
                patch("acceptance.session.wait_for"), \
                patch("acceptance.session.attached", side_effect=[([], ["bridge"])] * 3 + [([], [])]), \
                redirect_stderr(io.StringIO()):
            self.session.cycle(cold=False)
            self.session.cycle(cold=True)
        for op in ops:
            self.assertEqual([call.kwargs for call in op.call_args_list], [{"absent": True}, {}, {}])

    def test_cli_redacts_errors_and_stops(self):
        stream = io.StringIO()
        with patch("acceptance.__main__.isolation.validate", return_value="before"), \
                patch("acceptance.__main__.isolation.current", return_value="before"), \
                patch("acceptance.__main__.isolation.stop_agent"), \
                patch("acceptance.__main__.Session") as factory, redirect_stdout(stream):
            factory.return_value.pins.side_effect = ValueError(AID)
            self.assertEqual(main("run", self.root), 1)
            factory.return_value.provision.assert_not_called()
        self.assertNotIn(AID, stream.getvalue())
        record = json.loads(stream.getvalue())
        self.assertEqual((record["gate"], record["status"]), ("M10", "blocked"))
