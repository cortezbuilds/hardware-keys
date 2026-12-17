# SPDX-License-Identifier: GPL-3.0-only
"""Replay the shared host contracts with synthetic I/O only."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from combined_lab import desktop
from combined_lab.test_desktop import board, values
from device_profiles import ESP32S3, Profile
from hardware_keys import verification
from key_overview import firmware, provision
from key_overview.test_firmware import image
from key_overview.test_provision import DEVNUM, DUMMY, PORT, SERIAL, Reader


CASES = Path(__file__).resolve().parents[1] / "contracts" / "host" / "cases.json"
SCHEMA = {
    "signatures": dict(id=str, message=str, matches=bool),
    "capabilities": dict(id=str, board=str, firmware=str, operation=str, allowed=bool),
    "sessions": dict(id=str, events=list, outcomes=list),
    "writes": dict(id=str, fault=str, result=str, attempts=int, puts=int, readbacks=int),
    "images": dict(id=str, variant=str, result=str),
}
IMAGE_VARIANTS = {"valid", "wrong-target", "truncated", "header", "changed-payload"}
EVENTS = {"select", "compare", "refresh", "cancel", "remove", "replace",
          "invalid-image", "stale", "changed-peer"}
OUTCOMES = {"selected", "verified", "refused"}


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def validate_case(group, case):
    if type(case) is not dict or {k: type(v) for k, v in case.items()} != SCHEMA[group]:
        raise ValueError(f"invalid fields in {group}")
    name = case["id"]
    if not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", name):
        raise ValueError("invalid case id")
    if group == "capabilities":
        if any(not case[k].strip() for k in ("board", "firmware", "operation")):
            raise ValueError(f"empty capability field in {name}")
    elif group == "sessions":
        events, outcomes = case["events"], case["outcomes"]
        if (not events or len(events) != len(outcomes)
                or any(type(e) is not str or e not in EVENTS for e in events)
                or any(type(o) is not str or o not in OUTCOMES for o in outcomes)):
            raise ValueError(f"invalid trace in {name}")
    elif group == "writes":
        if (case["fault"] not in {"none", "auth-refused", "lost-reply", "unchanged"}
                or case["result"] not in {"success", "auth", "readback"}
                or any(case[k] not in (0, 1) for k in ("attempts", "puts", "readbacks"))):
            raise ValueError(f"invalid write case in {name}")
    elif group == "images":
        if (case["variant"] not in IMAGE_VARIANTS
                or case["result"] not in {"verified", "target", "size", "header", "digest"}):
            raise ValueError(f"invalid image case in {name}")


def load_cases():
    data = json.loads(CASES.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    if type(data) is not dict or data.keys() != SCHEMA.keys() | {"version"}:
        raise ValueError("invalid contract groups")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("invalid contract version")
    seen = set()
    for group in SCHEMA:
        if type(data[group]) is not list or not data[group]:
            raise ValueError(f"missing cases for {group}")
        for case in data[group]:
            validate_case(group, case)
            if case["id"] in seen:
                raise ValueError("duplicate case id")
            seen.add(case["id"])
    return data


class HostContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases()

    def test_signatures(self):
        for case in self.cases["signatures"]:
            with self.subTest(case=case["id"]):
                self.assertIs(verification.matches_sample(case["message"]), case["matches"])

    def test_capabilities(self):
        for case in self.cases["capabilities"]:
            with self.subTest(case=case["id"]):
                hardware = replace(ESP32S3, family=case["board"])
                profile = Profile(hardware, case["firmware"])
                self.assertIs(profile.supports(case["operation"]), case["allowed"])

    def test_sessions(self):
        cases = self.cases["sessions"]
        self.assertEqual({event for case in cases for event in case["events"]}, EVENTS)
        for case in cases:
            with self.subTest(case=case["id"]):
                self.assertEqual(self.replay(case["events"]), case["outcomes"])

    def replay(self, events):
        def worker(target, selected, compare, cancelled):
            if event == "invalid-image":
                raise desktop.Unavailable()
            if compare:
                capture.return_value = board(selected[0]._native.inode + 1)
            result = values()
            if event == "changed-peer":
                result["peer_digest"] = "cd" * 32
            if event == "stale":
                session.invalidate()
            return desktop._stamp(capture.return_value[0]), result

        outcomes = []
        with (patch.object(desktop.Target, "capture", return_value=board(1)) as capture,
              patch.object(desktop, "_run", side_effect=worker) as run):
            session = desktop.Session(desktop.Target("native", "bridge", "tty", bytes(range(32))))
            for event in events:
                capture.side_effect = None
                if event == "select":
                    capture.return_value = board(1)
                    outcomes.append("selected" if session.select() else "refused")
                    continue
                if event == "remove":
                    capture.side_effect = OSError
                elif event == "replace":
                    capture.return_value = board(20)

                previous = outcomes[-1] if outcomes else None
                outcomes.append(self.inspect_session(session, run, event, previous))
        return outcomes

    def inspect_session(self, session, run, event, previous):
        run.reset_mock()
        try:
            session.inspect(lambda: event == "cancel")
        except desktop.Unavailable:
            self.assertFalse(session.bound())
            outcome = "refused"
        else:
            self.assertTrue(session.bound())
            outcome = "verified"

        if previous in (None, "refused") or event in {"cancel", "remove", "replace"}:
            run.assert_not_called()
        else:
            run.assert_called_once()
            compare = run.call_args.args[2]
            self.assertIs(compare, previous == "selected")
            if event in {"compare", "refresh"}:
                self.assertIs(compare, event == "compare")
        return outcome

    def test_images(self):
        cases = self.cases["images"]
        self.assertCountEqual([case["variant"] for case in cases], IMAGE_VARIANTS)
        valid = image()
        # image() recomputes the appended hash for each modified body.
        files = {"valid": valid, "wrong-target": valid, "truncated": valid[:-1],
                 "header": image({0: 0}), "changed-payload": image({500: 1})}
        with (TemporaryDirectory() as root,
              patch.object(firmware, "DIGEST", sha256(valid).hexdigest())):
            path = Path(root) / "app.bin"
            for case in cases:
                with self.subTest(case=case["id"]):
                    variant = case["variant"]
                    path.write_bytes(files[variant])
                    target = "ESP32-S2" if variant == "wrong-target" else "ESP32-S3"
                    if case["result"] == "verified":
                        snapshot = firmware.verify(path, target)
                        self.assertIs(type(snapshot), bytes)
                        self.assertEqual(snapshot, valid)
                    else:
                        with self.assertRaises(firmware.FirmwareError) as caught:
                            firmware.verify(path, target)
                        self.assertEqual(caught.exception.code, case["result"])

    def test_writes(self):
        for case in self.cases["writes"]:
            with self.subTest(case=case["id"]):
                self.check_write(case)

    def check_write(self, case):
        reader = Reader()

        def lose_reply():
            # Reader has already applied the change.
            raise TimeoutError

        def ignore_change():
            reader.data[0xD6] = original
            return [], 0x90, 0

        original = reader.data[0xD6]
        if case["fault"] == "auth-refused":
            reader.after_verify = lambda: ([], 0x63, 0xC2)
        elif case["fault"] == "lost-reply":
            reader.after_put = lose_reply
        elif case["fault"] == "unchanged":
            reader.after_put = ignore_change

        inspections = []

        def inspect(port, devnum):
            inspections.append(len(reader.writes))
            return inspect_target(port, devnum)

        inspect_target = provision.inspect_target
        with (patch.object(provision, "_usb", return_value=SERIAL),
              patch.object(provision, "_connect"),
              patch.object(provision.middleware, "readers", return_value=[reader]),
              patch.object(provision, "inspect_target", inspect),
              patch.object(provision, "_ask_pin", return_value=bytearray(DUMMY)) as prompt):
            target = inspect_target(PORT, DEVNUM)
            try:
                provision.apply(target, 0, True)
            except provision.ProvisionError as error:
                result = error.code
            else:
                result = "success"
            prompt.assert_called_once_with()
        self.assertEqual(result, case["result"])
        self.assertEqual(reader.attempts, case["attempts"])
        self.assertEqual(reader.logouts, case["attempts"])
        self.assertEqual(len(reader.writes), case["puts"])
        # Preflight precedes any PUT. Each readback must follow the single PUT.
        self.assertEqual(inspections, [0] + [1] * case["readbacks"])
        self.assertEqual(reader.open, 2 + len(inspections))
        self.assertEqual(reader.closed, reader.open)
