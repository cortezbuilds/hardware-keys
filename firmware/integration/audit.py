# SPDX-License-Identifier: MPL-2.0
"""Independent gates over the Xtensa compiler reports, map and final ELF."""
import hashlib
import json
from pathlib import Path
import re


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_config(config):
    for name in ("APP_REPRODUCIBLE_BUILD", "EFUSE_VIRTUAL", "ESP_SYSTEM_PANIC_SILENT_REBOOT",
                 "ESP_CONSOLE_NONE", "ESP_CONSOLE_SECONDARY_NONE"):
        require(config.get(name) is True, "missing " + name)
    for name in ("EFUSE_VIRTUAL_KEEP_IN_FLASH", "SECURE_BOOT", "SECURE_FLASH_ENC_ENABLED",
                 "ESP_WIFI_ENABLED", "BT_ENABLED", "PM_ENABLE", "ESP_COREDUMP_ENABLE_TO_FLASH",
                 "ESP_COREDUMP_ENABLE_TO_UART", "MBEDTLS_HARDWARE_AES", "MBEDTLS_HARDWARE_SHA",
                 "MBEDTLS_HARDWARE_GCM", "SPIRAM"):
        require(not config.get(name), "unexpected " + name)
    require(config.get("IDF_TARGET") == "esp32s3" and config.get("FREERTOS_HZ") == 1000,
            "wrong kernel configuration")


def check_link_inputs(link):
    # IDF may list an unused archive as LOAD. Reject even one extracted object.
    require(not re.search(r"lib(?:mbedcrypto|mbedtls|mbedx509|everest|p256m)\.a\(|\brand\.c\.obj"
                          r"|/(?:hostcrypto|host|comparison|storage|optimized|sanitized)/|\b(?:check_selection|test_dispatch|"
                          r"test_policy|test_worker|native|tests|bank|test_bank|grant|test_grant|"
                          r"matrix|ctap_lab|peers|store|otp)\.c\.o(?:bj)?\b", link), "unreviewed map input")


def composite_symbols(exported, code, link):
    denied = ("tud_cdc_", "tud_vendor_n_", "tud_msc_", "tud_midi_", "tuh_", "CCID_", "CTAPHID_",
              "ctap_install_private_key", "ctap_install_cert", "piv_get_serial", "ctap_apdu_matches_aid",
              "get_cert", "sign_with_device_key", "check_identity", "lab_cbor", "check_transport")
    require(not any(name.startswith(denied) for name in code), "unreviewed composite implementation")
    require(not re.search(r"(?:test_transport|test_identity|test_presence|test_mux|ctaphid|ccid)\.c\.o",
                          link), "transport fixture or legacy driver")
    origin = dict(re.findall(r"^(\w+)\s+(\S+\.a\(\S+\))$", link, re.M))
    for unit, names in {
            "usb": "composite_init composite_online composite_poll link_send tud_event_hook_cb "
                   "tud_descriptor_device_cb tud_descriptor_configuration_cb tud_descriptor_string_cb "
                   "tud_hid_set_report_cb tud_hid_report_complete_cb tud_hid_report_failed_cb "
                   "tud_hid_descriptor_report_cb tud_mount_cb tud_suspend_cb tud_resume_cb "
                   "usbd_app_driver_get_cb",
            "mux": "mux_rx mux_poll mux_abort mux_sent mux_reset mux_mount",
            "presence": "wait_for_user_presence presence_waiting presence_dispatch",
            "main": "link_pressed",
            "hid_device": "tud_hid_n_report",
            "usbd": "tud_rhport_init tud_task_ext",
            "dcd_dwc2": "dcd_init dcd_edpt_xfer dcd_disconnect dcd_connect",
    }.items():
        for name in names.split():
            require(name in exported and origin.get(name) == f"esp-idf/main/libmain.a({unit}.c.obj)",
                    "missing or wrong composite binding for " + name)


def symbols(text, link, *, composite=False, device=False):
    entries = [line.split() for line in text.splitlines() if line.strip()]
    # These three unreferenced -u roots come from IDF 5.5's generated link command.
    roots = {"__cxx_fatal_exception", "start_app", "start_app_other_cores"}
    require({row[-1] for row in entries if row[-2] == "U"} == roots, "unexpected link roots")
    exported = {row[-1] for row in entries if row[-2] == "T"}
    code = {row[-1] for row in entries if row[-2] in ("t", "T", "w", "W")}
    required = set("""app_main worker_start worker_budget worker_submit worker_collect worker_cancel
        device_usb_ready platform_config_page_read platform_config_page_write
        core_dispatch platform_init platform_ready device_get_tick platform_poll_timeout platform_now_ms
        device_spinlock_lock device_spinlock_unlock device_atomic_compare_and_swap device_delay
        device_set_timeout mbedtls_ms_time source_read source_start bootloader_random_enable
        random32 random_buffer mbedtls_rnd mbedtls_psa_external_get_random
        psa_generate_key psa_generate_random psa_crypto_init mbedtls_memory_buffer_alloc_init
        process_apdu_from ctap_process_cbor_stream_source_with_src
        openpgp_process_apdu piv_process_apdu oath_process_apdu ecc_sign ecc_generate ecdh""".split())
    if device:
        require(composite and not code.intersection({"applets_install", "admin_install", "pass_install",
                                                     "test_transaction", "nor_mark", "check_volume"}),
                "unexpected device entry point")
        required.update("volume_boot volume_begin volume_cancel volume_finish lab_ctap_valid lab_rp usb_new_phy fs_format".split())
    else:
        required.add("applets_install")
        require(not code.intersection({"volume_boot", "volume_begin", "usb_new_phy", "lab_rp"}),
                "device activation in build-only target")
    require(required <= exported, "missing strong target functions " + str(sorted(required - exported)))
    forbidden = re.compile(r"^(?:getrandom$|rand$|srand$|random$|random_uniform|mbedtls_(?:entropy|"
                           r"platform_get_entropy|ctr_drbg|hmac_drbg|rsa|psa_rsa|psa_its)|"
                           r"rsa_|sm[23]_|piv_attest|ctap_reset_data|tinyusb_|esp_wifi_|"
                           r"bank_(?:load|commit|recover)|challenge_begin|reset_applet|provision$|staging_writes|"
                           r"main$|check_selection|start_provider|scheduler_suite)|"
                           r"ml_?(?:kem|dsa)|ed25519|x25519|secp(?:384|521)|secp256k1", re.I)
    if composite:
        composite_symbols(exported, code, link)
    else:
        require(not any(name.startswith("tud_") for name in code), "USB enabled in platform probe")
    require(not any(forbidden.search(name) for name in code), "unexpected implementation")
    check_link_inputs(link)
    origin = dict(re.findall(r"^(\w+)\s+(\S+\.a\(\S+\))$", link, re.M))
    providers = {
        "esp-idf/main/libmain.a(main.c.obj)": "device_usb_ready platform_config_page_read "
            "platform_config_page_write",
        "esp-idf/main/libmain.a(platform.c.obj)": "random32 random_buffer mbedtls_rnd "
            "mbedtls_psa_external_get_random mbedtls_ms_time platform_init",
        "esp-idf/main/libmain.a(esp.c.obj)": "source_read source_start",
        "esp-idf/main/libmain.a(worker.c.obj)": "worker_start worker_budget",
        "/work/core.a(dispatch.c.o)": "core_dispatch",
        "/work/crypto/libcanokey-crypto.a(ecc.c.obj)": "ecc_sign ecc_generate ecdh",
        "esp-idf/esp_hw_support/libesp_hw_support.a(hw_random.c.obj)": "esp_fill_random",
    }
    if device:
        providers.update({
            "esp-idf/main/libmain.a(main.c.obj)": "device_usb_ready",
            "esp-idf/main/libmain.a(volume.c.obj)": "platform_config_page_read platform_config_page_write "
                "volume_boot volume_begin volume_cancel volume_finish",
            "esp-idf/main/libmain.a(resident.c.obj)": "lab_ctap_valid lab_rp",
            "esp-idf/usb/libusb.a(usb_phy.c.obj)": "usb_new_phy",
        })
    for obj, names in providers.items():
        for name in names.split():
            require(origin.get(name) == obj, "wrong origin for " + name)
    for name in exported:
        if name.startswith(("psa_", "mbedtls_")) and name not in providers[
                "esp-idf/main/libmain.a(platform.c.obj)"].split():
            require(origin.get(name, "").startswith("/work/crypto/tf-psa-crypto/core/libtfpsacrypto.a("),
                    "wrong PSA provider for " + name)
    sizes = {row[3]: int(row[1], 16) for row in entries if len(row) == 4 and row[2] == "b"}
    require(sizes["stack"] == 32768 and sizes["arena"] == 32768 and sizes["slot"] == 4128,
            "worker resources changed")
    return code


def check_limits(app, boot, data, bss, iram, largest, piv):
    require(0 < app <= 3 * 1024**2 // 4 and 0 < boot <= 0x7000, "partition reserve")
    require(0 < data + bss <= 128 * 1024 and 0 < iram <= 64 * 1024, "static RAM limit")
    require(0 < largest <= 4096 and 0 < piv <= 8192, "stack review required")


def stack(root, code, *, composite=False, device=False):
    frames, calls = {}, set()
    for folder in ("objects", "crypto", "idf/build/esp-idf/main"):
        for path in (root / folder).rglob("*.ci"):
            data = path.read_text()
            for node, size, kind in re.findall(
                    r'node: \{ title: "([^"]+)" label: "[^"]+\\n([0-9]+) bytes \(([^)]+)\)', data):
                name = node.split(":")[-1]
                if name in code:
                    require(kind == "static", "unbounded frame " + name)
                    frames[name] = max(frames.get(name, 0), int(size))
            for a, b in re.findall(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"', data):
                calls.add((a.split(":")[-1], b.split(":")[-1]))
    # One direct chain, plus the registered worker callback. Not a worst-case bound.
    path = """worker_main execute core_dispatch card process_apdu_from process_apdu_impl
              piv_process_apdu piv_general_authenticate_dispatch_classic ck_sign ecc_sign
              K__short_weierstrass_sign mbedtls_ecdsa_sign mbedtls_ecdsa_sign_restartable
              mbedtls_ecp_mul_restartable ecp_mul_restartable_internal$isra$0
              ecp_normalize_jac_many ecp_normalize_jac mbedtls_mpi_mul_mod
              mbedtls_mpi_mod_mpi mbedtls_mpi_div_mpi mbedtls_mpi_sub_mpi add_sub_mpi
              mbedtls_mpi_add_abs mbedtls_mpi_copy mbedtls_mpi_grow mbedtls_zeroize_and_free
              mbedtls_platform_zeroize""".split()
    if composite:
        path.insert(path.index("core_dispatch"), "presence_dispatch")
        startup = {b for a, b in calls if a == "app_main"}
        expected = {"platform_init", "abort", "mbedtls_memory_buffer_alloc_init",
                    "psa_crypto_init", "platform_ready", "worker_start"}
        if device:
            expected.update("""composite_init composite_poll device_init diagnostics
                gpio_config init_apdu_buffer link_pressed memset platform_now_ms usb_new_phy
                uxTaskGetStackHighWaterMark vTaskDelay volume_boot worker_budget __indirect_call
                emit field""".split())
            require({b for a, b in calls if a == "diagnostics"} ==
                    {"__indirect_call", "memset", "uart_param_config", "uart_set_pin"},
                    "unreviewed diagnostics path")
        require(startup == expected, "unreviewed startup path")
    require(("worker_main", "__indirect_call") in calls, "worker callback missing")
    for a, b in zip(path[1:], path[2:]):
        require((a, b) in calls, "missing call from " + a + " to " + b)
    require(set(path) <= frames.keys(), "missing frame " + str(set(path) - frames.keys()))
    return {"frames": len(frames), "largest": max(frames.values()),
            "piv_9c_prefix": sum(frames[f] for f in path),
            "piv_9c_frames": {f: frames[f] for f in path}}


def plans(root, *, composite=False):
    result = {}
    for folder in ("idf/build", "idf/build/bootloader", "crypto"):
        db = root / folder / "compile_commands.json"
        entries = json.loads(db.read_text())
        for unit in entries:
            require(unit["file"].startswith(("/work/", "/opt/esp/idf/"))
                    and ".." not in Path(unit["file"]).parts, "compiler input outside staging")
            if folder == "crypto":
                require(not re.search(r"/canokey-crypto/src/(rand|ml-.*|des|sm2_ke|rsa)\.c$",
                                      unit["file"]), "unsupported crypto source")
        result[folder] = [len(entries), digest(db)]
    for name in (("objects", "host", "instrumented") if composite else ("objects", "comparison")):
        path = root / name / "plan"
        lines = path.read_text().splitlines()
        require(all(("-DCTAP_RESTRICT_ALGORITHMS=1" in line and "-DUSE_MBEDCRYPTO" in line and
                     "-fstack-usage" in line and "piv-attestation.c" not in line) for line in lines),
                "Core flags changed")
        if composite:
            require(len(lines) == 24 and all(
                "-Wall -Werror " in line and "-DENABLE_IFACE_CCID=0" in line
                and "-DENABLE_IFACE_CTAPHID=0" in line and "/class/ccid/ccid.c" not in line
                and "/class/ctaphid/ctaphid.c" not in line for line in lines), "Core USB flags")
        result[name] = [len(lines), digest(path)]
    return result


def audit(root, inputs, *, composite=False, device=False):
    build = root / "idf/build"
    for folder in (build, build / "bootloader"):
        check_config(json.loads((folder / "config/sdkconfig.json").read_text()))
    require((build / "flash_args").read_text().splitlines() == [
        "--flash_mode dio --flash_freq 80m --flash_size 4MB",
        "0x0 bootloader/bootloader.bin", "0x20000 ck_platform.bin",
        "0x8000 partition_table/partition-table.bin"], "unexpected image layout")
    layout = (root / "idf/partitions.csv").read_text().splitlines()
    data = "combined,data,0x41,0x300000,1M," if device else "oath,data,0x40,0x200000,1M,"
    require([line.replace(" ", "") for line in layout if line and not line.startswith("#")] ==
            ["factory,app,factory,0x20000,1M,", data], "partition geometry")
    if device:
        config = json.loads((build / "config/sdkconfig.json").read_text())
        require(composite and config["ESP_MAIN_TASK_STACK_SIZE"] == 32768 and
                config["PARTITION_TABLE_OFFSET"] == 0x8000, "combined lab runtime configuration")
    for item in ("start_app", "start_app_other_cores", "__cxx_fatal_exception"):
        require("-u " + item in (build / "build.ninja").read_text(), "unconfirmed IDF root")
    link = build / "ck_platform.map"
    code = symbols((build / "symbols").read_text(), link.read_text(), composite=composite, device=device)
    frames = stack(root, code, composite=composite, device=device)
    files = {}
    for name in ("ck_platform.bin", "ck_platform.elf", "partition_table/partition-table.bin",
                 "bootloader/bootloader.bin", "ck_platform.map"):
        raw = (build / name).read_bytes()
        if name in ("ck_platform.bin", "bootloader/bootloader.bin"):
            require(raw[0] == 0xe9 and raw[12:14] == b"\x09\x00" and raw[23] == 1
                    and hashlib.sha256(raw[:-32]).digest() == raw[-32:], "invalid S3 image")
        files[name] = {"bytes": len(raw), "sha256": digest(build / name)}
    sections = {s: int(n) for s, n in re.findall(r"^(\.\S+)\s+(\d+)\s+\d+$",
                                                (build / "sections").read_text(), re.M)}
    # ESP-IDF maps overlapping RAM views. Padding and dummy linker sections
    # are not additional allocations. Compare only the named payloads.
    ram = {"dram_data": sections[".dram0.data"], "dram_bss": sections[".dram0.bss"],
           "iram": sum(sections[k] for k in (".iram0.text", ".iram0.text_end", ".iram0.vectors",
                                             ".iram0.data", ".iram0.bss"))}
    app, boot = files["ck_platform.bin"]["bytes"], files["bootloader/bootloader.bin"]["bytes"]
    check_limits(app, boot, ram["dram_data"], ram["dram_bss"], ram["iram"],
                 frames["largest"], frames["piv_9c_prefix"])
    if composite:
        return {"inputs": inputs, "plans": plans(root, composite=True), "files": files,
                "static_ram": ram, "stack": frames, "app_free": 1048576 - app,
                "bootloader_free": 32768 - boot}
    values = (root / "partial.size").read_text().splitlines()[1].split()
    partial = dict(zip(("text", "data", "bss"), map(int, values[:3]), strict=True))
    baseline = json.loads((Path(__file__).resolve().parents[1] / "combined/expected.json").read_text())
    require(partial["text"] < baseline["four"]["text"] and partial["bss"] <= baseline["four"]["bss"],
            "review partial link growth")
    return {"inputs": inputs, "plans": plans(root), "files": files, "static_ram": ram,
            "stack": frames, "partial": partial, "app_free": 1048576 - app,
            "bootloader_free": 32768 - boot}
