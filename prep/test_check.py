"""Synthetic fixtures only. No USB, serial, smart card or signing operations."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check


class BuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.a, self.b = self.root / "a", self.root / "b"
        for build in (self.a, self.b):
            build.mkdir()
            (build / "project_description.json").write_text(json.dumps({
                "project_name": "pico_openpgp", "target": "esp32s3", "git_revision": "v5.5",
                "project_version": "nightly-main-dirty"
            }))
            (build / "config").mkdir()
            (build / "config/sdkconfig.json").write_text(json.dumps({
                "IDF_TARGET": "esp32s3", "APP_REPRODUCIBLE_BUILD": True,
                "ESPTOOLPY_FLASHSIZE": "4MB", "SECURE_BOOT": False,
                "SECURE_FLASH_ENC_ENABLED": False
            }))
            files = {"0x0": "bootloader/bootloader.bin",
                     "0x8000": "partition_table/partition-table.bin",
                     "0x20000": "pico_openpgp.bin"}
            (build / "flasher_args.json").write_text(json.dumps({
                "extra_esptool_args": {"chip": "esp32s3", "before": "default_reset",
                                       "after": "hard_reset", "stub": True},
                "flash_settings": {"flash_mode": "dio", "flash_size": "4MB", "flash_freq": "80m"},
                "write_flash_args": ["--flash_mode", "dio", "--flash_size", "4MB",
                                     "--flash_freq", "80m"],
                "flash_files": files,
                **{label: {"offset": offset, "file": filename, "encrypted": "false"}
                   for label, (offset, filename) in zip(
                       ("bootloader", "partition-table", "app"), files.items())}
            }))
            for filename in files.values():
                path = build / filename
                path.parent.mkdir(exist_ok=True)
                if "partition" in filename:
                    path.write_bytes(bytes.fromhex("aa5000000000020000001000") + bytes(20))
                else:
                    path.write_bytes(b"\xe9" + bytes(11) + b"\x09\x00" + bytes(10))
        pinned = Path(__file__).with_name("dependencies.lock")
        (self.root / "dependencies.lock").write_bytes(pinned.read_bytes())
        self.enterContext(patch.object(check, "pins", return_value={"source": check.SOURCE}))
        self.revision = self.enterContext(patch.object(
            check, "revision", side_effect=lambda path: {
                "mbedtls": check.MBEDTLS, "libcvc": check.LIBCVC}[path.name]))

    def compare(self):
        return check.compare(self.root, self.a, self.root, self.b)

    def test_match(self):
        evidence = self.compare()
        self.assertEqual(evidence["components"]["idf"], "5.5.0")
        self.assertEqual(evidence["images"]["pico_openpgp.bin"]["offset"], "0x20000")
        self.assertEqual(len(evidence["images"]), 3)

    def test_same_directory_or_changed_image(self):
        with self.assertRaises(check.Blocked):
            check.compare(self.root, self.a, self.root, self.a)
        with (self.b / "pico_openpgp.bin").open("ab") as out:
            out.write(b"changed")
        with self.assertRaisesRegex(check.Blocked, "builds differ"):
            self.compare()

    def test_reject_unsafe_map(self):
        path = self.b / "flasher_args.json"
        original = path.read_text()
        for old, new in (("esp32s3", "esp32s2"), ("0x20000", "0x8000"),
                         ("0x20000", "0x9000"), ("pico_openpgp.bin", "../data.bin")):
            with self.subTest(new=new), self.assertRaises(check.Blocked):
                path.write_text(original.replace(old, new))
                self.compare()

    def test_component_lock_drift_even_when_builds_agree(self):
        lock = self.root / "dependencies.lock"
        lock.write_text(lock.read_text().replace("1.7.6~2", "1.7.6~3"))
        with self.assertRaisesRegex(check.Blocked, "component lock"):
            self.compare()

    def test_project_version_drift(self):
        for build in (self.a, self.b):
            project = build / "project_description.json"
            project.write_text(project.read_text().replace("nightly-main-dirty", "nightly-main"))
        with self.assertRaisesRegex(check.Blocked, "project version"):
            self.compare()

    def test_wrong_dependency(self):
        self.revision.side_effect = lambda _: "a" * 40
        with self.assertRaisesRegex(check.Blocked, "third-party"):
            self.compare()

    def test_flash_args_and_encryption(self):
        path = self.b / "flasher_args.json"
        original = path.read_text()
        for before, after in (("default_reset", "no_reset"), ("--flash_size", "--encrypt"),
                              ("false", "true"), ("80m", "40m"), ("4MB", "detect")):
            with self.subTest(after=after), self.assertRaises(check.Blocked):
                path.write_text(original.replace(before, after))
                self.compare()

    def test_bad_image_or_unsafe_config(self):
        cfg = self.a / "config/sdkconfig.json"
        cfg.write_text(cfg.read_text().replace("false", "true"))
        with self.assertRaisesRegex(check.Blocked, "boot protection"):
            self.compare()
        (self.a / "pico_openpgp.bin").write_bytes(b"wrong chip")
        with self.assertRaises(check.Blocked):
            check.images(self.a)

    def invoke(self, command, data, expected=0):
        out = io.StringIO()
        with patch("sys.argv", ["check.py", command, str(self.root), str(self.a), str(self.b)]), \
                patch("sys.stdin", io.StringIO(json.dumps(data))), redirect_stdout(out):
            self.assertEqual(check.main(), expected)
        self.assertNotIn("PRIVATE-ID", out.getvalue())
        return list(map(json.loads, out.getvalue().splitlines()))

    def test_first_blocker_redacted(self):
        lines = self.invoke("plan", {"identity": {"chip": "PRIVATE-ID"}}, 1)
        self.assertEqual([x["gate"] for x in lines], ["M01", "M02"])
        self.assertEqual(lines[-1]["status"], "blocked")
        self.assertEqual(lines[-1]["mode"], "fixture")

    def test_dry_run_and_verification_are_distinct(self):
        images = self.compare()["images"]
        data = {
            "identity": dict(serial=[1, 1, 1], native=[1, 0, 1], chip="ESP32-S3",
                             revision="v0.2", flash_mib=16, same_ports=True, new_enumeration=True),
            "protections": {**dict.fromkeys(check.ZERO_FLAGS, 0), "WR_DIS": 0x0C001800},
            "plan": dict(approved_disposable=True, prior_erases=0, same_target=True,
                         accepted_images=images),
        }
        lines = self.invoke("plan", data)
        self.assertEqual([x["gate"] for x in lines], ["M01", "M02", "M03", "M04"])
        self.assertEqual(lines[-1]["status"], "blocked")
        self.assertTrue(lines[-1]["evidence"]["dry_run"])
        self.assertEqual(self.invoke("verify", data, 1)[-1]["status"], "blocked")
        data["outcome"] = dict(full_erases=1, same_target=True, verified_images=images,
                               serial_app_started=True, reset_loop=False)
        outcome = self.invoke("verify", data)[-1]
        self.assertEqual((outcome["mode"], outcome["status"]), ("fixture", "pass"))
        data["protections"]["WR_DIS"] = 0
        self.assertEqual(self.invoke("plan", data, 1)[-1]["gate"], "M03")


class DeviceTests(unittest.TestCase):
    def test_reset_pairing(self):
        obs = dict(serial=[1, 1, 1], native=[1, 0, 1], chip="ESP32-S3", revision="v0.2",
                   flash_mib=16, same_ports=True, new_enumeration=True)
        self.assertTrue(check.identity(obs)["reset_correlated"])
        for key, bad in (("serial", [2, 2, 2]), ("native", [1, 1, 1]), ("same_ports", False),
                         ("revision", "private"), ("chip", "ESP32-S2"), ("flash_mib", 2),
                         ("new_enumeration", 1), ("native", [True, False, True])):
            with self.subTest(key=key), self.assertRaises(check.Blocked):
                check.identity({**obs, key: bad})

    def test_protection_flags(self):
        expected = dict.fromkeys(check.ZERO_FLAGS, 0)
        expected["WR_DIS"] = 0x0C301800
        self.assertFalse(check.protections(expected)["flash_encryption"])
        for key in check.ZERO_FLAGS:
            with self.subTest(key=key), self.assertRaises(check.Blocked):
                check.protections({**expected, key: 1})
        for mask in (0, 0x0C001801, 0x04001800, 0x0C001000, False):
            with self.subTest(mask=mask), self.assertRaises(check.Blocked):
                check.protections({**expected, "WR_DIS": mask})
        del expected["SECURE_BOOT_EN"]
        with self.assertRaises(check.Blocked):
            check.protections(expected)

    def test_plan_refuses_repeated_erase_or_tampered_images(self):
        artifacts = {"app": {"sha256": "a" * 64}}
        obs = dict(approved_disposable=True, prior_erases=0, same_target=True,
                   accepted_images=artifacts)
        self.assertTrue(check.plan(obs, artifacts)["dry_run"])
        for change in (dict(prior_erases=1), dict(approved_disposable=False),
                       dict(same_target=False), dict(accepted_images={})):
            with self.assertRaises(check.Blocked):
                check.plan({**obs, **change}, artifacts)

    def test_outcome_requires_all_checks(self):
        images = {"app": {"sha256": "a" * 64}}
        obs = dict(full_erases=1, same_target=True, verified_images=images,
                   serial_app_started=True, reset_loop=False)
        self.assertEqual(check.verify(obs, images)["serial_boot"], "stable")
        for change in (dict(full_erases=2), dict(verified_images={}),
                       dict(serial_app_started=False), dict(reset_loop=True)):
            with self.assertRaises(check.Blocked):
                check.verify({**obs, **change}, images)


if __name__ == "__main__":
    unittest.main()
