"""Offline N04 tests with synthetic observations, no serial access."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from prep.check import Blocked
from presence.check import main, trials


def sample():
    return {"same_board": True, "reset_between": True, "openpgp_restored": True,
            "trials": [{"events": ["READY", "QUIET", "TIMEOUT", "WHITE", "DOWN", "UP", "DONE"],
                        "quiet_ms": 5010, "press_ms": 2300, "held_ms": 250,
                        "led_sequence_seen": True} for _ in range(2)]}


class Presence(unittest.TestCase):
    def test_debounce_timeout_and_pixel_encoding(self):
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "button"
            source = Path(__file__).with_name("test_button.c")
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            str(source), "-o", str(exe)], check=True)
            subprocess.run([str(exe)], check=True, timeout=5)

    def test_both_trials_required(self):
        record = sample()
        self.assertEqual(trials(record)["runs"], 2)
        for key in ("same_board", "reset_between", "openpgp_restored"):
            with self.assertRaises(Blocked):
                trials({**record, key: False})
        record["trials"].pop()
        with self.assertRaises(Blocked):
            trials(record)

    def test_both_trials_must_match(self):
        for i in range(2):
            for bad in ({"events": ["FAIL"]}, {"events": ["READY", "DOWN", "DONE"]},
                        {"quiet_ms": 300}, {"press_ms": 90001}, {"held_ms": 0},
                        {"held_ms": True}, {"led_sequence_seen": False}):
                record = sample()
                record["trials"][i].update(bad)
                with self.assertRaises(Blocked):
                    trials(record)

    def test_reject_duplicate_and_unexpected_fields_without_echo(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "sensitive"
            for extra in ('"sensitive":1', '"reset_between":false'):
                path.write_text("{" + extra + "," + json.dumps(sample())[1:])
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(main("trials", path), 1)
                self.assertNotIn("sensitive", out.getvalue())
                self.assertEqual(json.loads(out.getvalue())["status"], "blocked")
