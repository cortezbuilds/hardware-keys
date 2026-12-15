# SPDX-License-Identifier: MPL-2.0
"""Build a non-deployable ESP32-S3 port probe twice in fresh offline containers."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
IMAGE = "espressif/idf@sha256:00e94c6ff8bc1f7bd22b234ff43db3f3056cb33dedac6819df9fbedbcb5c6ebb"
IDF = "8c750b088c7cd857d079c0eeb495da199b359461"
LOCAL = ("CMakeLists.txt", "sdkconfig.defaults", "main/CMakeLists.txt", "main/port.c",
         "main/probe.c")
OUTPUTS = ("bootloader/bootloader.bin", "partition_table/partition-table.bin",
           "ck_port_probe.bin", "ck_port_probe.elf")
SOURCES = {"core/src/apdu.c", "core/src/common.c", "main/port.c", "main/probe.c"}
GENERATED = {"build/x509_crt_bundle.S", "build/project_elf_src_esp32s3.c"}
SYMBOLS = {"build_capdu", "tlv_get_length_safe", "device_get_tick", "device_delay",
           "device_spinlock_lock", "device_spinlock_unlock", "device_atomic_compare_and_swap"}
CONFIG = {"IDF_TARGET": "esp32s3", "APP_REPRODUCIBLE_BUILD": True, "FREERTOS_HZ": 1000,
          "EFUSE_VIRTUAL": True, "EFUSE_VIRTUAL_KEEP_IN_FLASH": False,
          "SECURE_BOOT": False, "SECURE_FLASH_ENC_ENABLED": False}
DISABLED = ("ENABLE_APPLET_NDEF", "ENABLE_NFC", "ENABLE_IFACE_CCID", "ENABLE_IFACE_WEBUSB",
            "ENABLE_IFACE_CTAPHID", "ENABLE_IFACE_KBDHID", "ENABLE_PASS")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def git(repo, *args):
    return subprocess.check_output(["git", "--no-lazy-fetch", "--no-replace-objects",
                                    "-C", repo, *args], text=True).strip()


def revisions(core, repos):
    for directory, info in repos.items():
        revision = info["revision"]
        if directory != ".":
            link = git(core, "ls-tree", "HEAD", "--", directory)
            require(link == f"160000 commit {revision}\t{directory}", "wrong Core gitlink")
        if directory != "tinycbor":  # Pinned by Core but unused and need not be cloned.
            require(git(core / directory, "rev-parse", "HEAD") == revision, "wrong revision")


def copy_input(root, dest, name, digest=None):
    path = root / name
    require(not Path(name).is_absolute() and ".." not in Path(name).parts and
            path.resolve(strict=True) == path and path.is_file(), "invalid source path")
    data = path.read_bytes()
    if digest is not None:
        require(hashlib.sha256(data).hexdigest() == digest, "source digest mismatch")
    target = dest / name
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as out:
        out.write(data)


def stage(core, dest):
    lock = read_json(ROOT / "sources.json")
    revisions(core, lock["repositories"])
    for name in LOCAL:
        copy_input(ROOT / "esp32s3", dest, name)
    # No recursive copy, no upstream build scripts, host adapters or Git metadata.
    for name, digest in lock["sha256"].items():
        require(name.endswith(".h") or "core/" + name in SOURCES or
                name in {"LICENSE", "canokey-crypto/LICENSE", "littlefs/LICENSE.md"},
                "unexpected upstream input")
        copy_input(core, dest / "core", name, digest)


def check_config(config):
    require(all(type(config.get(k)) is type(v) and config[k] == v for k, v in CONFIG.items()),
            "unexpected sdkconfig")
    require(not any(config.get("ESP_COREDUMP_ENABLE_TO_" + sink) for sink in ("FLASH", "UART")),
            "core dumps enabled")


# The two databases are deterministic at the container's fixed /project path.
# Pin full invocations, including response-file choices and preprocessor overrides.
DATABASES = {
    "build": "b14c2a289736a2122c518f64ed262a8e0e2bd5e208845a0333a36336bd1bbece",
    "bootloader": "995a76aef09b001502ea9ebf21d6a0aa6161b0c2af301da723a0c5f7fc5294ac",
}


def check_database(folder):
    raw = (folder / "compile_commands.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == DATABASES[folder.name], "compiler plan changed")
    check_commands(json.loads(raw), folder.name == "bootloader")


def check_commands(commands, boot=False):
    expected = {"build/bootloader/project_elf_src_esp32s3.c"} if boot else SOURCES | GENERATED
    seen = set()
    for entry in commands:
        source, command = entry["file"], entry["command"]
        require(not any(word in (source + " " + command).lower()
                        for word in ("pico-keys", "picokeys", "pico_fido", "pico-fido",
                                     "pico_openpgp", "pico-openpgp", "pico_sdk", "pico-sdk")),
                "unexpected Pico dependency")
        require(".." not in Path(source).parts, "noncanonical path")
        if source.startswith("/opt/esp/idf/"):
            continue
        name = source.removeprefix("/project/")
        require(source.startswith("/project/") and name in expected and name not in seen,
                "unexpected translation unit")
        seen.add(name)
        if name in SOURCES:
            flags = command.split()
            for macro in DISABLED:
                require([f for f in flags if f.startswith(("-D" + macro, "-U" + macro))]
                        == ["-D" + macro + "=0"], "unexpected feature")
            require(not any(f.startswith(("-DTEST", "-DDEBUG_OUTPUT", "-DBYPASS_USER_PRESENCE"))
                            for f in flags), "unsafe define")
    require(seen == expected, "missing translation unit")


def inspect(build):
    for folder in (build, build / "bootloader"):
        check_config(read_json(folder / "config/sdkconfig.json"))
        check_database(folder)
    symbols = {row.split()[-1] for row in (build / "symbols").read_text().splitlines() if row}
    require(SYMBOLS <= symbols, "missing linked functions")
    require(not ({"process_apdu", "device_loop", "oath_process_apdu", "ctap_process_apdu",
                  "piv_process_apdu", "openpgp_process_apdu"} & symbols), "unexpected dispatch")
    result = {}
    for filename in OUTPUTS:
        data = (build / filename).read_bytes()
        require(data, "empty output")
        if filename in ("bootloader/bootloader.bin", "ck_port_probe.bin"):
            require(data[0] == 0xE9 and data[12:14] == b"\x09\x00" and data[23] == 1 and
                    hashlib.sha256(data[:-32]).digest() == data[-32:], "invalid S3 image")
        result[filename] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return result


def build_once(core, dest):
    stage(core, dest)
    subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none",
                    "--user", f"{os.getuid()}:{os.getgid()}", "--env", "HOME=/tmp",
                    "--env", "SOURCE_DATE_EPOCH=1787518681", "--env", "IDF_COMPONENT_MANAGER=0",
                    "--mount", f"type=bind,src={dest},dst=/project", "-w", "/project",
                    IMAGE, "bash", "-ec", f"""
git config --global --add safe.directory /opt/esp/idf
test "$(git -C "$IDF_PATH" rev-parse HEAD)" = {IDF}
idf.py -D IDF_TARGET=esp32s3 -D PROJECT_VER=m6-a reconfigure
ninja -C build -j 6
xtensa-esp32s3-elf-nm --defined-only build/ck_port_probe.elf >build/symbols
"""], check=True)
    return inspect(dest / "build")


def compare(first, second, expected):
    require(first == second, "build outputs differ")
    require(first == expected, "outputs differ from reviewed reference")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path, help="pinned local Core checkout")
    args = parser.parse_args()
    core = args.core.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="ck-build-") as tmp:
        first, second = [build_once(core, Path(tmp) / n) for n in ("one", "two")]
        print(json.dumps(first, indent=2), flush=True)
        compare(first, second, read_json(ROOT / "expected.json"))
    print("Both offline builds match the reviewed artifacts. No hardware tested.")


if __name__ == "__main__":
    main()
