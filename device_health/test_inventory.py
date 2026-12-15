"""CLI and card parser fixtures. Never contact an agent or a device."""

from contextlib import redirect_stdout
import io
import json
import unittest
from unittest.mock import patch

from usb_checks import CheckFailed
from device_health.__main__ import main
from device_health.inventory import inventory

PRIVATE = b"example-private-label"
FPR = b"0123456789ABCDEF1234567890ABCDEF12345678"
SAMPLE = (b"name:" + PRIVATE + b":\npinretry:3:0:2:\nkeyattr:1:1:2048:\n"
          b"keyattr:2:18:cv25519:\nkeyattr:3:22:ed25519:\nfpr:" +
          FPR + b":" + b"B"*40 + b":" + b"C"*40 + b":\n")


class Inventory(unittest.TestCase):
    def test_partial_and_empty_slots_are_distinct_from_unavailable(self):
        for row, expected in ((b"fpr::::", [None] * 3),
                              (b"fpr::" + FPR + b"::", [None, "Present", None])):
            data = inventory(b"pinretry:0:0:1:\n" + row)
            self.assertEqual(list(data["slots"].values()), expected)
            self.assertEqual(data["retries"], {"user": 0, "admin": 1, "reset": 0})

    def test_rejects_malformed_or_ambiguous_values(self):
        for fixture in (b"", SAMPLE * 2, SAMPLE + b"keyattr:1:1:2048:\n",
                        SAMPLE.replace(FPR, PRIVATE), SAMPLE.replace(FPR, b"0"*40),
                        SAMPLE.replace(b"3:0:2", b"3:0:256"), SAMPLE.replace(b"3:0:2", b"3::2"),
                        SAMPLE.replace(b"3:0:2", b"3:0:-1"), SAMPLE.replace(b"fpr:", b"other:")):
            with self.assertRaises(CheckFailed):
                inventory(fixture)

    def test_cli_returns_only_safe_fields_and_uses_same_backend(self):
        with patch("device_health.Probe.check", return_value=inventory(SAMPLE)) as check, \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--port", "1-2", "--details"]), 0)
        check.assert_called_once_with("1-2", False, True)
        self.assertNotIn(FPR.decode(), out.getvalue())
        self.assertNotIn(PRIVATE.decode(), out.getvalue())
        self.assertEqual(json.loads(out.getvalue())["card"],
                         {"slots": {"sign": "RSA 2048", "decrypt": "X25519",
                                    "authenticate": "Ed25519"},
                          "retries": {"user": 3, "reset": 0, "admin": 2}})

    def test_unknown_algorithm_text_is_not_displayed(self):
        values = inventory(SAMPLE.replace(b"cv25519", PRIVATE))
        self.assertEqual(values["slots"]["decrypt"], "Present")
        self.assertNotIn(PRIVATE.decode(), repr(values))

    def test_multiple_readers_block_card_access(self):
        with patch("device_health.target"), \
                patch("device_health.middleware.readers", return_value=[object(), object()]), \
                patch("device_health.agent_status") as agent, redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--port", "1-2", "--details"]), 1)
        result = json.loads(out.getvalue())
        self.assertEqual(result["reason"], "multiple_readers")
        self.assertNotIn("card", result)
        agent.assert_not_called()
