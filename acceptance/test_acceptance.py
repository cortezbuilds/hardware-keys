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
from acceptance.session import (CONFIRM, M09_AGENT, PRIVATE_AGENT, QT_AGENT, Session,
                                attached, exact_config)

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
        self.session.step = False
        self.session.pinentry_qt = False
        self.session.agent_config = M09_AGENT
        self.session.prepare_pinentry = Mock()
        self.session.fprs = FPRS
        self.session.call = Mock()
        self.session.gpg_run = Mock()
        self.session.inspect = Mock(return_value=AID)

    def test_qt_prompt_before_marker_and_exact_config(self):
        del self.session.prepare_pinentry
        self.session.pinentry_qt = True
        config = self.root / "gpg-agent.conf"
        config.write_bytes(M09_AGENT)
        self.session.call.return_value = result(1, b"ERR 99 canceled")
        with patch("acceptance.session.stop_agent") as stop, \
                patch("acceptance.session.QT") as helper, \
                patch("acceptance.session.os.access", return_value=True):
            stop.side_effect = lambda *_: self.assertEqual(config.read_bytes(), M09_AGENT)
            with self.assertRaisesRegex(Stop, "agent-canceled"):
                self.session.pins()
            helper.is_file.assert_called_once()
            stop.assert_called_once_with(self.root, self.session.env)
        self.assertEqual(config.read_bytes(), QT_AGENT)
        self.assertIn(b"no-allow-external-cache\npinentry-program /usr/bin/pinentry-qt\n", QT_AGENT)
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        self.session.call.assert_called_once_with(["gpg-connect-agent"], (CONFIRM + "\n").encode(),
                                                  check=False)
        self.assertFalse((self.root / "m10-started").exists())
        config.write_bytes(QT_AGENT + b"pinentry-program elsewhere\n")
        with self.assertRaisesRegex(Stop, "wrong-middleware-config"):
            exact_config(config, QT_AGENT)

    def test_wrong_config_missing_helper_and_previous_attempt_stop_early(self):
        del self.session.prepare_pinentry
        config = self.root / "gpg-agent.conf"
        config.write_bytes(M09_AGENT + b"debug-all\n")
        with patch("acceptance.session.stop_agent") as stop:
            with self.assertRaisesRegex(Stop, "wrong-middleware-config"):
                self.session.pins()
            config.write_bytes(M09_AGENT)
            self.session.call.return_value = result(out=str(self.root).encode())
            with self.assertRaisesRegex(Stop, "pinentry-unavailable"):
                self.session.pins()
            self.session.call.assert_called_once_with(["gpgconf", "--list-dirs", "bindir"])
            self.assertFalse((self.root / "m10-started").exists())
            (self.root / "m10-started").touch()
            with self.assertRaisesRegex(Stop, "pin-stage-already-started"):
                self.session.pins()
            self.session.call.assert_called_once()
            stop.assert_not_called()
        self.assertEqual(config.read_bytes(), M09_AGENT)

    def test_default_helper_and_confirmation_precede_changes(self):
        del self.session.prepare_pinentry
        config = self.root / "gpg-agent.conf"
        config.write_bytes(M09_AGENT)
        (self.root / "pinentry").touch(mode=0o700)
        self.session.call.side_effect = [result(out=str(self.root).encode())] + [result(out=b"OK")] * 5
        self.session.ready = Mock()
        with patch("acceptance.session.stop_agent"), redirect_stderr(io.StringIO()):
            self.session.pins()
        self.assertEqual(config.read_bytes(), PRIVATE_AGENT)
        self.assertEqual(self.session.ready.call_count, 5)
        self.assertEqual(self.session.call.call_args_list[1].args[1], (CONFIRM + "\n").encode())
        self.assertEqual(self.session.call.call_args_list[2].args[1], b"SCD PASSWD 3\n")

    def test_step_rejects_text_without_echo_and_restores_terminal(self):
        self.session.step = True
        stream = io.StringIO()
        with patch("acceptance.session.os.isatty", return_value=True), \
                patch("acceptance.session.tty.setcbreak"), patch("acceptance.session.termios") as tty, \
                patch("acceptance.session.os.read", side_effect=[b"\n", b"X"]), redirect_stderr(stream):
            self.session.ready("Ready")
            with self.assertRaisesRegex(Stop, "step-canceled"):
                self.session.ready("Ready")
            self.assertEqual(tty.tcsetattr.call_count, 2)
        self.assertNotIn("X", stream.getvalue())
        with patch("acceptance.session.os.isatty", return_value=False), \
                self.assertRaisesRegex(Stop, "step-needs-terminal"):
            self.session.ready("Ready")

    def test_cold_restart_cannot_skip_acknowledgment(self):
        self.session.usb = (["device"], ["bridge"])
        self.session.step = True
        self.session.ready = Mock(side_effect=[None, Stop("step-canceled")])
        with patch("acceptance.session.stop_agent"), patch("acceptance.session.time.sleep"), \
                patch("acceptance.session.wait_for") as wait, \
                patch("acceptance.session.attached", return_value=([], [])), \
                redirect_stderr(io.StringIO()), self.assertRaisesRegex(Stop, "step-canceled"):
            self.session.cycle(cold=True)
        wait.assert_called_once_with(([], []))
        self.assertIn("no power", self.session.ready.call_args.args[0])
        self.session.inspect.assert_not_called()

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

        with self.assertRaisesRegex(Stop, "pin-stage-already-started"):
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

    def test_card_edit_retains_admin_before_generate_with_either_parser(self):
        self.session.gpg = ["gpg"]
        with patch("acceptance.session.generate", side_effect=Stop("fixture")) as generate, \
                self.assertRaisesRegex(Stop, "fixture"):
            self.session.provision()
        generate.assert_called_once()
        argv = generate.call_args.args[0]
        self.assertNotIn("--batch", argv)
        commands = argv[argv.index("--card-edit") + 1:]
        for skip in (0, 1):
            with self.subTest(skipped_arguments=skip):
                # GnuPG 2.5.24 consumes the first argument. A retained list is read-only.
                actions = [cmd for cmd in commands[skip:] if cmd != "list"]
                self.assertEqual(actions, ["admin on", "generate", "quit"])

    def test_card_edit_needs_both_clean_exit_and_creation_status(self):
        self.session.gpg = ["gpg"]
        self.session.env = {"GNUPGHOME": str(self.root)}
        for code, output, reason in ((0, [], "missing-key-created"),
                                     (1, [b"[GNUPG:] KEY_CREATED B fixture"], "generation-failed")):
            with self.subTest(code=code), patch("acceptance.session.sp.Popen") as popen, \
                    patch("acceptance.session.signal.alarm"), self.assertRaisesRegex(Stop, reason):
                proc = popen.return_value.__enter__.return_value
                proc.stdout = output
                proc.wait.return_value = code
                self.session.provision()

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
            self.session.confirm_absence = Mock()
            self.session.call.side_effect = [result(1, b"no identities"), result(out=b"fallback")]
            with self.assertRaises(Stop):
                self.session.challenge(absent=True)

    def test_absent_signature_requires_precise_failure_and_both_checks(self):
        signer = FPRS[0]
        self.session.confirm_absence = Mock()
        tags = (f"[GNUPG:] KEY_CONSIDERED {signer} 2\n[GNUPG:] BEGIN_SIGNING H10\n"
                "[GNUPG:] FAILURE sign 67108949\n").encode()
        attempt = result(2, err=tags)
        attempt.args = ["gpg", "--pinentry-mode", "error", "--local-user",
                        signer + "!", "--detach-sign", "--output", "-"]
        self.session.gpg_run.return_value = attempt
        with self.assertRaises(Stop):
            checks.prove_rejection(attempt, "SIG_CREATED")
        self.session.signature(absent=True)
        self.assertEqual(self.session.confirm_absence.call_count, 2)
        self.session.confirm_absence.side_effect = [None, Stop("reconnected")]
        with self.assertRaisesRegex(Stop, "reconnected"):
            self.session.signature(absent=True)
        self.session.confirm_absence.side_effect = None
        for bad in (tags.replace(b"BEGIN_SIGNING", b"OTHER"), tags.replace(b" sign ", b" decrypt "),
                    tags.replace(signer.encode(), FPRS[1].encode()), tags.replace(b"949", b"950"),
                    tags + b"[GNUPG:] SIG_CREATED X\n", tags + b"[GNUPG:] ERROR other 85\n"):
            attempt.stderr = bad
            with self.assertRaises(Stop):
                self.session.signature(absent=True)
        attempt.stderr = tags
        for attempt.returncode, attempt.stdout, attempt.args[2] in (
                (1, b"", "error"), (2, b"output", "error"), (2, b"", "loopback")):
            with self.assertRaises(Stop):
                self.session.signature(absent=True)

    def test_absence_requires_matching_bridge_no_readers_and_scd_device_error(self):
        self.session.usb = (["device"], ["bridge"])
        middleware = Mock()
        middleware.readers.return_value = []
        off = ([], ["bridge"])
        with patch.dict("sys.modules", {"usb_checks.middleware": middleware}), \
                patch("acceptance.session.attached", return_value=off) as usb:
            for code in (32848, 110, 112):
                self.session.call.return_value = result(out=f"ERR {code} suppressed\n".encode())
                self.session.confirm_absence()
                self.session.call.assert_called_with(["gpg-connect-agent"], b"SCD SERIALNO\n",
                                                     check=False)
            for reply in (b"OK\n", b"ERR 85", b"ERR 112\nOK\n", b"ERR 1", b""):
                self.session.call.return_value = result(out=reply)
                with self.assertRaises(Stop):
                    self.session.confirm_absence()
            self.session.call.return_value = result(out=b"ERR 32848")
            for usb.return_value, middleware.readers.return_value in (
                    (off, ["other reader"]), (([], []), []), (self.session.usb, [])):
                with self.assertRaises(Stop):
                    self.session.confirm_absence()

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
        self.session.call.return_value = result(out=b"OK")
        ops = (Mock(), Mock(), Mock())
        self.session.signature, self.session.decrypt, self.session.challenge = ops
        with patch("acceptance.session.stop_agent"), patch("acceptance.session.time.sleep"), \
                patch("acceptance.session.wait_for"), \
                patch("acceptance.session.attached", side_effect=[([], ["bridge"])] * 3 + [([], [])] * 2), \
                redirect_stderr(io.StringIO()):
            self.session.cycle(cold=False)
            self.session.cycle(cold=True)
        for op in ops:
            self.assertEqual([call.kwargs for call in op.call_args_list], [{"absent": True}, {}, {}])

    def test_agent_shutdown_waits_for_both_sockets_without_resending_kill(self):
        agent = self.root / "S.gpg-agent"
        ssh = self.root / "S.gpg-agent.ssh"
        agent.touch()
        ssh.touch()
        pending = iter((agent, ssh))
        with patch("acceptance.isolation.agent_socket", return_value=ssh), \
                patch("acceptance.isolation.subprocess.run") as kill, \
                patch("time.sleep", side_effect=lambda delay: next(pending).unlink()):
            isolation.stop_agent(self.root, {})
        kill.assert_called_once()
        self.assertFalse(agent.exists() or ssh.exists())

    def test_agent_shutdown_has_deadline_without_deleting_socket(self):
        ssh = self.root / "S.gpg-agent.ssh"
        ssh.touch()
        with patch("acceptance.isolation.agent_socket", return_value=ssh), \
                patch("acceptance.isolation.subprocess.run") as kill, \
                patch("time.monotonic", side_effect=[0, 60]), \
                self.assertRaisesRegex(Stop, "agent-still-running"):
            isolation.stop_agent(self.root, {})
        kill.assert_called_once()
        self.assertTrue(ssh.exists())

    def test_cleanup_failure_preserves_primary_error_and_pin_phase(self):
        stream = io.StringIO()
        self.session.call.return_value = result(1, b"ERR 67108963 " + AID.encode())
        with patch("acceptance.__main__.isolation.validate", return_value="before"), \
                patch("acceptance.__main__.isolation.current", return_value="before"), \
                patch("acceptance.__main__.isolation.stop_agent",
                      side_effect=Stop("agent-still-running")), \
                patch("acceptance.__main__.Session", return_value=self.session), \
                redirect_stdout(stream), redirect_stderr(io.StringIO()):
            self.assertEqual(main("run", self.root), 1)
        self.session.call.assert_called_once()
        self.assertNotIn(AID, stream.getvalue())
        record = json.loads(stream.getvalue())
        self.assertEqual((record["gate"], record["status"]), ("M10", "fail"))
        self.assertEqual(record["evidence"], {"reason": "agent-canceled", "phase": "change-admin",
                                              "cleanup_error": "agent-still-running"})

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
