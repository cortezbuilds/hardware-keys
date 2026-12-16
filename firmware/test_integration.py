# SPDX-License-Identifier: MPL-2.0
"""Offline negative controls for integration builds. No SDK, Git checkout or USB access."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent / "integration"
spec = importlib.util.spec_from_file_location("integration_audit", HERE / "audit.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class Integration(unittest.TestCase):
    def setUp(self):
        self.config = dict(APP_REPRODUCIBLE_BUILD=True, EFUSE_VIRTUAL=True, FREERTOS_HZ=1000,
                           ESP_SYSTEM_PANIC_SILENT_REBOOT=True, ESP_CONSOLE_NONE=True,
                           ESP_CONSOLE_SECONDARY_NONE=True, IDF_TARGET="esp32s3")
        self.limits = dict(app=786432, boot=28672, data=32768, bss=98304, iram=65536,
                           largest=4096, piv=8192)

    def test_exact_limit_is_inclusive_and_each_overflow_stops(self):
        audit.check_limits(**self.limits)
        for key in self.limits:
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit.check_limits(**(self.limits | {key: self.limits[key] + 1}))

    def test_old_extension_exceeds_current_frame_budget(self):
        first = json.loads((HERE.parent / "combined/expected.json").read_text())["static_frames"]
        self.assertGreater(first["dec"] + first["indcpa_enc"], 16384)
        with self.assertRaisesRegex(ValueError, "stack"):
            audit.check_limits(**(self.limits | {"largest": first["indcpa_enc"]}))

    def test_radio_sleep_debug_and_fuse_config(self):
        audit.check_config(self.config)
        for key in ("ESP_WIFI_ENABLED", "BT_ENABLED", "PM_ENABLE", "ESP_COREDUMP_ENABLE_TO_FLASH",
                    "ESP_COREDUMP_ENABLE_TO_UART", "EFUSE_VIRTUAL_KEEP_IN_FLASH", "SPIRAM",
                    "SECURE_BOOT", "SECURE_FLASH_ENC_ENABLED", "MBEDTLS_HARDWARE_AES"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit.check_config(self.config | {key: True})
        for key in self.config:
            broken = self.config.copy()
            del broken[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit.check_config(broken)

    def test_link_must_retain_strong_randomness(self):
        roots = "U start_app\nU start_app_other_cores\nU __cxx_fatal_exception\n"
        with self.assertRaisesRegex(ValueError, "strong.*random_buffer"):
            audit.symbols(roots + "42001000 20 W random_buffer", "")
        with self.assertRaisesRegex(ValueError, "roots"):
            audit.symbols(roots + "U platform_init", "")

    def test_map_rejects_host_code_and_other_providers(self):
        audit.check_link_inputs("LOAD esp-idf/mbedtls/libmbedcrypto.a\n"
                                "libtfpsacrypto.a(wrap_mldsa_native.c.obj)")
        for path in ("libmbedcrypto.a(aes.c.obj)", "/work/host/aes.c.o", "main.a(tests.c.obj)",
                     "libcanokey-crypto.a(rand.c.obj)", "/work/native.c.o", "test_worker.c.obj",
                     "test_dispatch.c.o", "/work/comparison/device.c.o"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "map input"):
                audit.check_link_inputs(path)

    def test_no_storage_fixtures_in_target(self):
        for unit in ("bank", "test_bank", "grant", "test_grant", "matrix", "ctap_lab",
                     "peers", "store", "otp"):
            for path in (f"main.a({unit}.c.obj)", f"/work/{unit}.c.o"):
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "map input"):
                    audit.check_link_inputs(path)
        for folder in ("storage", "optimized", "sanitized"):
            with self.subTest(folder=folder), self.assertRaisesRegex(ValueError, "map input"):
                audit.check_link_inputs(f"/work/{folder}/link.c.o")

    def test_composite_excludes_provisioning_and_other_classes(self):
        for name in ("sign_with_device_key", "get_cert", "ctap_install_private_key",
                     "piv_get_serial", "tud_cdc_read", "CTAPHID_Init", "tuh_init"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "implementation"):
                audit.composite_symbols(set(), {name}, "")

    def test_composite_excludes_host_fixtures_and_legacy_drivers(self):
        for unit in ("test_transport", "test_identity", "test_mux", "test_presence", "ccid", "ctaphid"):
            with self.subTest(unit=unit), self.assertRaisesRegex(ValueError, "transport fixture"):
                audit.composite_symbols(set(), set(), f"libmain.a({unit}.c.obj)")

    def test_composite_binding_needs_strong_function_and_correct_object(self):
        line = "composite_init esp-idf/main/libmain.a(usb.c.obj)"
        with self.assertRaisesRegex(ValueError, "binding for composite_init"):
            audit.composite_symbols(set(), {"composite_init"}, line)
        with self.assertRaisesRegex(ValueError, "binding for composite_init"):
            audit.composite_symbols({"composite_init"}, {"composite_init"}, line.replace("usb.", "fake."))

    def test_compiler_input_guards(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            entries = [{"file": "/work/main.c"}]
            for name in ("crypto", "idf/build", "idf/build/bootloader"):
                path = folder / name
                path.mkdir(parents=True)
                (path / "compile_commands.json").write_text(json.dumps(entries))
            for name in ("objects", "comparison"):
                path = folder / name
                path.mkdir()
                (path / "plan").write_text("-DUSE_MBEDCRYPTO -DCTAP_RESTRICT_ALGORITHMS=1 -fstack-usage")
            before = audit.plans(folder)
            self.assertEqual(len(before), 5)
            db = folder / "crypto/compile_commands.json"
            for file in ("rand.c", "rsa.c", "ml-kem-768.c", "ml-dsa-44.c", "sm2_ke.c"):
                db.write_text(json.dumps([{"file": "/work/canokey-crypto/src/" + file}]))
                with self.subTest(file=file), self.assertRaisesRegex(ValueError, "unsupported"):
                    audit.plans(folder)
            db.write_text(json.dumps([{"file": "/work/../bad.c"}]))
            with self.assertRaisesRegex(ValueError, "outside"):
                audit.plans(folder)
            db.write_text(json.dumps(entries))
            (folder / "objects/plan").write_text("-DUSE_MBEDCRYPTO -DCTAP_RESTRICT_ALGORITHMS=0")
            with self.assertRaisesRegex(ValueError, "flags"):
                audit.plans(folder)
