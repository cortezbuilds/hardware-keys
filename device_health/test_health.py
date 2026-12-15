"""Synthetic N02 fixtures. No readers, agents or services are used."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, call, patch

import device_health as health
from device_health.__main__ import main
from usb_checks.test_usb import AID, READER, SERIAL, STATUS, device


PORT = "1-2.3"
PRIVATE = "PIN=975310 reader=private-test serial=" + SERIAL + " user=lab@example.invalid"
SELECTED = ([], 0x90, 0)
IDENTITY = (list(bytes.fromhex(AID.decode())), 0x90, 0)


class Diagnostic(unittest.TestCase):
    def setUp(self):
        self.dev = device()
        self.usb = Mock()
        self.usb.core.find.return_value = [self.dev]
        self.enterContext(patch.dict("sys.modules", {"usb": self.usb, "usb.core": self.usb.core,
                                                     "usb.util": self.usb.util}))
        self.reader = Mock()
        self.reader.__str__ = Mock(return_value=READER)
        self.readers = self.enterContext(patch.object(health.middleware, "readers",
                                                     return_value=[self.reader]))
        self.card = self.reader.createConnection.return_value
        self.card.getATR.return_value = health.ATR
        self.card.transmit.side_effect = [SELECTED, IDENTITY]
        self.gpg = self.enterContext(patch.object(subprocess, "run",
                                    return_value=Mock(stdout=STATUS + PRIVATE.encode())))
        self.stop = self.enterContext(patch.object(health.isolation, "stop_agent"))

    def invoke(self, *args, exit_code=1):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            self.assertEqual(main(["--port", PORT, *args]), exit_code)
        self.assertEqual(errors.getvalue(), "")
        line = output.getvalue()
        self.assertEqual(len(line.splitlines()), 1)
        for value in (SERIAL, READER, AID.decode(), "975310", "lab@example.invalid",
                      "private-test", PORT):
            self.assertNotIn(value, line)
        return json.loads(line)

    def failed(self, layer, *args):
        data = self.invoke(*args)
        self.assertEqual(data["failed_layer"], layer)
        index = health.LAYERS.index(layer)
        self.assertEqual(list(data["evidence"].values()),
                         ["pass"] * index + ["fail"] + ["skipped"] * (4 - index))
        return data["reason"]

    def test_stack_success_isolated_no_pin_or_raw_claim(self):
        data = self.invoke(exit_code=0)
        self.assertEqual(data["evidence"], dict.fromkeys(health.LAYERS, "pass"))
        self.usb.util.claim_interface.assert_not_called()
        self.card.transmit.assert_has_calls([call(list(health.SELECT)), call(list(health.GET_AID))])
        self.assertEqual(self.card.transmit.call_count, 2)
        self.card.release.assert_called_once()
        cmd = self.gpg.call_args.args[0]
        self.assertEqual(cmd[cmd.index("--pinentry-mode") + 1], "error")
        self.assertEqual(cmd[-1], "--card-status")
        home, env = self.stop.call_args.args
        self.assertEqual(self.gpg.call_args.kwargs["env"], env)
        self.assertEqual(env["GNUPGHOME"], str(home))
        self.assertNotIn("SSH_AUTH_SOCK", env)
        self.assertFalse(Path(home).exists())

    def test_missing_ambiguous_wrong_port_and_broken_usb(self):
        for devices in ([], [self.dev, self.dev]):
            self.usb.core.find.return_value = devices
            self.failed("usb")
        self.usb.core.find.return_value = [self.dev]
        self.dev.bus = 7
        self.assertEqual(self.failed("usb"), "wrong_usb_port")
        self.usb.core.find.side_effect = health.CheckFailed(PRIVATE)
        self.assertEqual(self.failed("usb"), "usb_access")
        self.readers.assert_not_called()

    def test_bad_ccid_layout(self):
        self.dev.get_active_configuration.return_value[0].pop()
        self.assertEqual(self.failed("ccid"), "descriptors")
        self.readers.assert_not_called()

    def test_raw_only_and_timeout_release_claims(self):
        data = self.invoke("--raw-ccid", exit_code=0)
        self.assertEqual(list(data["evidence"].values()), ["pass"] * 2 + ["skipped"] * 3)
        self.assertEqual(self.dev.read.call_count, 11)
        self.dev.read.side_effect = TimeoutError(PRIVATE)
        self.assertEqual(self.failed("ccid", "--raw-ccid"), "timeout")
        self.assertEqual(self.usb.util.dispose_resources.call_count, 2)
        self.readers.assert_not_called()

    def test_reader_selection_and_service_errors(self):
        for found in ([], [self.reader, self.reader], ["Pico Key bad\n" + PRIVATE]):
            self.readers.return_value = found
            self.assertEqual(self.failed("pcsc"), "reader_selection")
        self.readers.side_effect = RuntimeError(PRIVATE)
        self.assertEqual(self.failed("pcsc"), "reader_service")
        self.reader.createConnection.assert_not_called()

    def test_atr_mismatch_stops_before_select(self):
        self.card.getATR.return_value = PRIVATE.encode()
        self.assertEqual(self.failed("pcsc"), "unexpected_atr")
        self.card.transmit.assert_not_called()
        self.card.release.assert_called_once()

    def test_transport_loss_is_distinct_from_rejected_select(self):
        self.card.transmit.side_effect = RuntimeError(PRIVATE)
        self.assertEqual(self.failed("pcsc"), "card_transport")
        self.card.release.assert_called_once()
        self.gpg.assert_not_called()

    def test_bad_status_or_wrong_application(self):
        for responses in ([(list(PRIVATE.encode()), 0x6a, 0x82)],
                          [SELECTED, ([0] * 16, 0x90, 0)], [SELECTED, (IDENTITY[0], 0x69, 0x82)]):
            self.card.transmit.side_effect = responses
            self.failed("applet")
        self.assertEqual(self.card.release.call_count, 3)
        self.gpg.assert_not_called()

    def test_reader_change_before_agent(self):
        self.readers.side_effect = [[self.reader], []]
        self.assertEqual(self.failed("pcsc"), "reader_changed")
        self.gpg.assert_not_called()

    def test_swap_with_same_aid_or_new_enumeration_blocks_agent(self):
        for field, value in (("serial_number", SERIAL[:8] + "11111111"), ("address", 8)):
            other = device()
            setattr(other, field, value)
            self.usb.core.find.side_effect = [[self.dev], [other]]
            self.card.transmit.side_effect = [SELECTED, IDENTITY]
            self.assertEqual(self.failed("usb"), "changed_target")
        self.gpg.assert_not_called()

    def test_wrong_agent_identity_and_process_output_are_private(self):
        self.gpg.return_value.stdout = STATUS.replace(AID, b"0" * 32)
        self.failed("agent")
        self.card.transmit.side_effect = [SELECTED, IDENTITY]
        self.gpg.side_effect = subprocess.CalledProcessError(1, PRIVATE, PRIVATE, PRIVATE)
        self.failed("agent")
        self.assertEqual(self.stop.call_count, 2)

    def test_failed_agent_cleanup_blocks_success(self):
        self.stop.side_effect = RuntimeError(PRIVATE)
        self.failed("agent")

    def test_invalid_cli_never_echoes_arguments(self):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors), self.assertRaises(SystemExit) as exc:
            main(["--port", PORT, PRIVATE])
        self.assertEqual(exc.exception.code, 2)
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(json.loads(output.getvalue()),
                         {"gate": "N02", "status": "blocked", "reason": "invalid_arguments"})
