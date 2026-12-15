"""Browser launcher tests. No USB, desktop, network listener or PIN prompt."""

import sys
import unittest
from unittest.mock import Mock, patch

from passkey_lab import browser
from passkey_lab.rp import Lab
from passkey_lab.target import TargetError


PATH = "/dev/hidraw99"
ORIGIN = "http://localhost:17421"
PERMISSION = browser.ClientPin.PERMISSION.CREDENTIAL_MGMT


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.target = Mock(path=PATH)
        self.target.guard.return_value = None
        for name in ("linux", "CtapHidDevice", "Ctap2", "ClientPin",
                     "CredentialManagement", "check_store"):
            self.enterContext(patch.object(browser, name))
        self.descriptor = browser.linux.get_descriptor.return_value
        self.descriptor.vid, self.descriptor.pid = 0x2E8A, 0x10FE
        browser.Ctap2.return_value.info.options = {"clientPin": True, "credMgmt": True}
        browser.ClientPin.PERMISSION.CREDENTIAL_MGMT = PERMISSION
        self.client = browser.ClientPin.return_value
        self.client.get_pin_retries.return_value = (8, False)
        browser.check_store.return_value = 0
        self.value = bytearray(b"7" * 7)
        self.ask = Mock(return_value=self.value)

    def tearDown(self):
        if self.ask.called:
            self.ask.assert_called_once()
            self.assertEqual(self.value, bytes(7))

    def test_scoped_permission_and_deletion_guard(self):
        lab = Lab(ORIGIN)
        self.assertEqual(browser.store(self.target, self.ask, lab, delete=True), 0)
        browser.linux.get_descriptor.assert_called_once_with(PATH)
        browser.linux.open_connection.assert_called_once_with(self.descriptor)
        self.client.get_pin_token.assert_called_once_with("7" * 7, PERMISSION)
        self.assertEqual(self.client.get_pin_retries.call_count, 2)
        args, kwargs = browser.check_store.call_args
        self.assertEqual(args, (browser.CredentialManagement.return_value, lab))
        self.assertIs(kwargs["delete"], True)
        self.target.guard.side_effect = TargetError("changed")
        with self.assertRaises(TargetError):
            kwargs["guard"]()
        self.target.guard.assert_called_with(PATH)

    def test_wrong_device_or_missing_credential_management(self):
        self.descriptor.pid = 0
        with self.assertRaises(ValueError):
            browser.store(self.target, self.ask)
        browser.linux.open_connection.assert_not_called()
        self.descriptor.pid = 0x10FE
        browser.Ctap2.return_value.info.options["credMgmt"] = False
        with self.assertRaises(ValueError):
            browser.store(self.target, self.ask)
        self.ask.assert_not_called()

    def test_target_changed_while_entering_pin(self):
        def replace_device():
            self.target.guard.side_effect = TargetError("changed")
            return self.value

        self.ask.side_effect = replace_device
        with self.assertRaises(TargetError):
            browser.store(self.target, self.ask)
        self.client.get_pin_token.assert_not_called()
        browser.check_store.assert_not_called()
        browser.CtapHidDevice.return_value.__exit__.assert_called_once()

    def test_failed_pin_is_wiped_without_retry(self):
        self.client.get_pin_token.side_effect = ValueError()
        with self.assertRaises(ValueError):
            browser.store(self.target, self.ask)
        self.client.get_pin_token.assert_called_once()
        browser.check_store.assert_not_called()

    def test_reduced_retries_prevent_prompt(self):
        self.client.get_pin_retries.return_value = (7, False)
        with self.assertRaises(ValueError):
            browser.store(self.target, self.ask)
        self.ask.assert_not_called()
        browser.check_store.assert_not_called()

    def test_post_check_must_still_have_full_retries(self):
        self.client.get_pin_retries.side_effect = [(8, False), (7, False)]
        with self.assertRaises(ValueError):
            browser.store(self.target, self.ask)
        browser.check_store.assert_called_once()
        self.client.get_pin_token.assert_called_once()


class GuardTests(unittest.TestCase):
    def test_check_target_before_challenge_and_consume_on_failed_finish(self):
        for action in ("register", "login"):
            with self.subTest(action=action):
                guard = Mock(side_effect=TargetError("changed"))
                lab = Lab(ORIGIN, guard=guard)
                if action == "login":
                    lab.credential = object()
                with self.assertRaises(TargetError):
                    lab.begin(action)
                self.assertIsNone(lab.pending)
                guard.side_effect = None
                lab.begin(action)
                guard.side_effect = TargetError("changed")
                with self.assertRaises(TargetError):
                    lab.finish(action, {})
                self.assertIsNone(lab.pending)
                self.assertEqual(lab.logins, 0)


class LauncherTests(unittest.TestCase):
    def setUp(self):
        argv = ["browser", "--backup-port", "1-8", "--hid", PATH]
        self.enterContext(patch.object(sys, "argv", argv))
        for name in ("sys", "os", "resource", "LocalServer", "Target", "pin", "Thread", "store"):
            self.enterContext(patch.object(browser, name))
        self.enterContext(patch.object(browser, "print", create=True))
        self.prompt = self.enterContext(patch.object(browser, "input", create=True))
        self.prompt.side_effect = ["", "DELETE", ""]
        browser.store.return_value = 0
        self.server = browser.LocalServer.return_value.__enter__.return_value
        self.server.lab = Lab(ORIGIN)
        self.server.lab.logins = 1
        self.target = browser.Target.select.return_value
        self.target.path = PATH

    def tearDown(self):
        if browser.LocalServer.called:
            self.server.shutdown.assert_called_once()
            browser.Thread.return_value.join.assert_called_once()

    def test_delete_uses_same_lab_and_target(self):
        browser.main()
        browser.Target.select.assert_called_once_with("1-8", PATH)
        self.assertEqual(browser.store.call_count, 2)
        args, kwargs = browser.store.call_args
        self.assertEqual((args[0], args[2], kwargs), (self.target, self.server.lab, {"delete": True}))
        self.assertEqual(self.prompt.call_count, 3)
        self.target.guard.side_effect = TargetError("changed")
        with self.assertRaises(TargetError):
            browser.LocalServer.call_args.kwargs["guard"]()

    def test_occupied_store_prevents_server_start(self):
        browser.store.return_value = 1
        with self.assertRaises(ValueError):
            browser.main()
        browser.LocalServer.assert_not_called()

    def test_login_required_before_deletion(self):
        self.server.lab.logins = 0
        with self.assertRaises(ValueError):
            browser.main()
        browser.store.assert_called_once()
        self.prompt.assert_called_once()

    def test_pending_login_blocks_deletion(self):
        self.server.lab.pending = object()
        with self.assertRaises(ValueError):
            browser.main()
        browser.store.assert_called_once()
        self.prompt.assert_called_once()

    def test_unconfirmed_deletion_stops_without_retry(self):
        browser.store.side_effect = [0, ValueError()]
        with self.assertRaises(ValueError):
            browser.main()
        self.assertEqual(browser.store.call_count, 2)
        self.assertEqual(self.prompt.call_count, 2)

    def test_deletion_requires_exact_confirmation(self):
        self.prompt.side_effect = ["", "delete"]
        browser.main()
        browser.store.assert_called_once()

    def test_new_login_after_deletion_is_a_failure(self):
        def answer(prompt):
            if "Try signing in again" in prompt:
                self.server.lab.logins += 1
            return "DELETE"

        self.prompt.side_effect = answer
        with self.assertRaises(ValueError):
            browser.main()
        self.assertEqual(browser.store.call_count, 2)
