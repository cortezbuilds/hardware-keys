# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic controller checks, no VM or USB access."""
from io import BytesIO
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, call, patch

from desktop_login import __main__ as lab


class Command(unittest.TestCase):
    def command(self, fd=None):
        return lab.command(Path("/"), Path("/kernel"), Path("/initrd"), fd)

    def test_guest_has_no_disks_network_or_shared_filesystems(self):
        for fd in (None, 5):
            args = self.command(fd)
            for key in ("-nic", "-monitor", "-display"):
                self.assertEqual(args[args.index(key) + 1], "none")
            for key in ("-drive", "-blockdev", "-hda", "-netdev", "-virtfs", "-fsdev", "-qmp"):
                self.assertNotIn(key, args)
            self.assertIn("-nodefaults", args)
            self.assertIn("-no-user-config", args)
            self.assertIn("-sandbox", args)

    def test_smoke_never_attaches_a_token(self):
        args = self.command()
        self.assertNotIn("-add-fd", args)
        self.assertFalse(any("n15.live" in str(arg) or "usb-host" in str(arg) for arg in args))

    def test_one_explicit_fd_and_no_matching_by_vendor_or_port(self):
        args = self.command(7)
        self.assertIn("fd=7,set=1", args)
        self.assertIn("usb-host,id=token,hostdevice=/dev/fdset/1,guest-reset=off,msos-desc=off", args)
        for fd in (True, 0, 1, 2, -1):
            with self.assertRaises(lab.Stop):
                self.command(fd)

    def test_namespace_contains_no_host_usb_bus_or_home(self):
        args = lab.isolate(Path("/"), Path("/kernel"), Path("/initrd"), 7)
        self.assertEqual(args[0], "/usr/bin/bwrap")
        self.assertIn("--unshare-all", args)
        mounts = [str(args[i + 1]) for i, a in enumerate(args) if a in ("--ro-bind", "--dev-bind")]
        self.assertEqual(mounts, ["/usr", "/dev/kvm", "/usr", "/kernel", "/initrd"])
        self.assertNotIn("--bind", args)
        self.assertEqual(args.count("fd=7,set=1"), 1)

    def test_incomplete_selection_precedes_any_build(self):
        with patch.object(lab.image, "build") as build, patch.object(lab.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(lab.Stop, "partial"):
                lab.run(Path("/"), Path("/kernel"), port="1-1")
            build.assert_not_called()


class Protocol(unittest.TestCase):
    def setUp(self):
        self.vm = Mock(stdin=BytesIO())
        self.vm.wait.return_value = 0

    def test_secret_is_cleared_even_on_changed_target(self):
        value = bytearray(b"0" * 7)
        check = Mock(side_effect=[None, lab.Stop("changed")])
        with self.assertRaises(lab.Stop):
            lab.send_pin(self.vm, "fixture", lambda _: value, check)
        self.assertEqual(value, bytes(7))
        self.assertFalse(self.vm.stdin.getvalue())

    def test_non_numeric_data_is_never_sent(self):
        value = bytearray(b"fixture\n")
        with self.assertRaises(lab.Stop):
            lab.send_pin(self.vm, "fixture", lambda _: value, Mock())
        self.assertEqual(value, bytes(8))
        self.assertFalse(self.vm.stdin.getvalue())

    def test_wrong_stage_or_short_output_does_not_echo_guest_data(self):
        for data in (b"N15 other-private-fixture\n", b"private-fixture\n", b"X" * 1025):
            stream = BytesIO(data)
            with patch.object(lab.select, "select", return_value=([1], [], [])), \
                    patch.object(lab.os, "read", side_effect=lambda fd, n: stream.read(n)):
                with self.assertRaises(lab.Stop) as exc:
                    lab.expect(self.vm, "PASS")
                self.assertNotIn("private", str(exc.exception))

    def test_deadline_is_enforced(self):
        with patch.object(lab.select, "select", return_value=([], [], [])):
            with self.assertRaisesRegex(lab.Stop, "timeout"):
                lab.expect(self.vm, "DEVICE")

    def test_no_device_no_credential_or_removal_request(self):
        with patch.object(lab, "expect") as expect:
            ask, confirm = Mock(), Mock()
            lab.exercise(self.vm, None, Mock(), ask, confirm)
            self.assertEqual(expect.call_args_list, [call(self.vm, stage) for stage in
                                                     ("RECOVERY", "DENIED", "FALLBACK", "PASS")])
            ask.assert_not_called()
            confirm.assert_not_called()

    def test_replacement_during_removal_blocks_fallback(self):
        with patch.object(lab, "expect") as expect, patch.object(lab.time, "sleep"), \
                patch.object(lab.target, "absent", side_effect=[True, False]):
            with self.assertRaisesRegex(lab.Stop, "physical removal"):
                lab.exercise(self.vm, "1-1", Mock(), lambda _: bytearray(b"0" * 7), Mock())
            self.assertEqual(expect.call_args.args[1], "REMOVE")
            self.assertNotIn(b"removed", self.vm.stdin.getvalue())

    def test_lost_registration_is_never_replayed(self):
        with patch.object(lab, "expect", side_effect=[None, None, None, lab.Stop("lost")]):
            ask = Mock(return_value=bytearray(b"0" * 7))
            with self.assertRaisesRegex(lab.Stop, "lost"):
                lab.exercise(self.vm, "1-1", Mock(), ask, Mock())
            self.assertEqual(ask.call_count, 1)

    def test_guest_failure_invalidates_pass_markers(self):
        with patch.object(lab, "expect"):
            self.vm.wait.return_value = 1
            with self.assertRaisesRegex(lab.Stop, "shutdown"):
                lab.exercise(self.vm, None, Mock(), Mock(), Mock())

    def test_abort_asks_for_guest_poweroff_before_terminating_wrapper(self):
        self.vm.poll.return_value = None
        lab.shutdown(self.vm)
        self.assertEqual(self.vm.stdin.getvalue(), b"cancel\n")
        self.vm.wait.assert_called_once_with(timeout=8)
        self.vm.terminate.assert_not_called()
        self.vm.kill.assert_not_called()

    def test_wedged_guest_cleanup_has_deadlines(self):
        self.vm.poll.return_value = None
        timeout = subprocess.TimeoutExpired("guest", 1)
        self.vm.wait.side_effect = [timeout, timeout, 0]
        lab.shutdown(self.vm)
        self.vm.terminate.assert_called_once()
        self.vm.kill.assert_called_once()
        self.assertEqual(self.vm.wait.call_args_list, [call(timeout=8), call(timeout=5), call()])


class GuestChecks(unittest.TestCase):
    """Run only the two stdin validators with synthetic data."""

    def accepts(self, name, data):
        init = (Path(__file__).parent / "guest/init").read_text()
        body = init.split(name + "() {\n", 1)[1].split("\n}", 1)[0]
        busybox = Path("/usr/lib/initcpio/busybox")
        if busybox.is_file():
            body = body.replace("    awk ", f"    {busybox} awk ")
        return subprocess.run(["/bin/sh", "-ec", body], input=data, text=True).returncode == 0

    def test_registration_may_end_at_eof(self):
        record = "lab:YWJj," + "A" * 86 + "==,es256,+presence+pin"
        for end in ("", "\n"):
            self.assertTrue(self.accepts("mapping", record + end))
        for bad in ("", record + "\n\n", record + "\n" + record,
                    record.replace("YWJj", "*"), record.replace("lab:", "rescue:"),
                    record.replace("AA==", "=="), record[:-4], record + "+verification"):
            self.assertFalse(self.accepts("mapping", bad))

    def test_policy_requires_full_retries_and_explicit_enabled_options(self):
        info = "options: rk, clientPin, alwaysUv, nouv\npin retries: 8\n"
        self.assertTrue(self.accepts("policy", info))
        for bad in ("", info + info, info.replace("8", "7"), info + "pin retries: 7\n",
                    info.replace("clientPin", "noclientPin"), info.replace("alwaysUv", "noalwaysUv"),
                    info.replace("rk", "noalwaysUv"), info.replace("nouv", "clientPin")):
            self.assertFalse(self.accepts("policy", bad))
