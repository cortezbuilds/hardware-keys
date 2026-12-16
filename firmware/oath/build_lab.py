# SPDX-License-Identifier: MPL-2.0
"""Build a CCID-only RFC fixture. No device discovery or installation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import build as base

LOCAL = ("CMakeLists.txt", "sdkconfig.defaults", "partitions.csv", "main/CMakeLists.txt",
         "main/firmware-version.h", "main/main.c", "main/ccid.h", "main/ccid.c", "main/usb.c",
         "main/lab.h", "main/lab.c", "main/storage.c", "main/backend.c")
OUTPUTS = ("bootloader/bootloader.bin", "partition_table/partition-table.bin",
           "ck_oath_lab.bin", "ck_oath_lab.elf")
LAYOUT = ("--flash_mode dio --flash_freq 80m --flash_size 4MB",
          "0x0 bootloader/bootloader.bin", "0x8000 partition_table/partition-table.bin",
          "0x20000 ck_oath_lab.bin")


def stage_core(core, dest):
    common = base.read_json(HERE.parent / "sources.json")
    pins = base.read_json(HERE / "inputs.json")
    base.revisions(core, common["repositories"])
    for name, digest in (common["sha256"] | pins["sha256"]).items():
        base.copy_input(core, dest / "core", name, digest)
    subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error",
                    str(HERE / "counter.patch")], cwd=dest / "core", check=True)
    expected = common["sha256"] | pins["sha256"] | {
        "applets/oath/oath.c": pins["patched_oath_sha256"]}
    verify_core(dest / "core", expected)


def verify_core(root, expected):
    actual = {}
    for path in root.rglob("*"):
        base.require(not path.is_symlink(), "linked input")
        if not path.is_dir():
            base.require(path.is_file(), "invalid input")
            actual[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    base.require(actual == expected, "patched source set mismatch")


def stage_usb(components, dest):
    for name, info in base.read_json(HERE / "inputs.json")["components"].items():
        source = components / ("espressif__" + name)
        target = dest / "components" / name
        base.copy_input(source, target, "CHECKSUMS.json", info["checksums"])
        manifest = base.read_json(target / "CHECKSUMS.json")
        base.require(manifest["algorithm"] == "sha256", "component hash type")
        for entry in manifest["files"]:
            relative = entry["path"]
            if relative in ("CMakeLists.txt", "Kconfig", "LICENSE", "idf_component.yml") or (
                    name == "tinyusb" and relative.startswith(("src/", "lib/networking/"))) or (
                    name == "esp_tinyusb" and (relative.startswith(("include/", "include_private/"))
                                               or relative.endswith(".c") and "/" not in relative)):
                base.copy_input(source, target, relative, entry["hash"])


def stage(core, components, dest):
    dest.mkdir()
    stage_core(core, dest)
    stage_usb(components, dest)
    for name in LOCAL:
        base.copy_input(HERE, dest, name)
    base.copy_input(HERE.parent / "esp32s3", dest, "main/port.c")


def compile_project(dest):
    subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none",
                    "--user", f"{os.getuid()}:{os.getgid()}", "--env", "HOME=/tmp",
                    "--env", "SOURCE_DATE_EPOCH=1787518681", "--env", "IDF_COMPONENT_MANAGER=0",
                    "--mount", f"type=bind,src={dest},dst=/project", "-w", "/project",
                    base.IMAGE, "bash", "-ec", f"""
git config --global --add safe.directory /opt/esp/idf
test "$(git -C "$IDF_PATH" rev-parse HEAD)" = {base.IDF}
idf.py -D IDF_TARGET=esp32s3 -D PROJECT_VER=m6-oath-0.1 reconfigure
ninja -C build -j 6
xtensa-esp32s3-elf-nm --defined-only build/ck_oath_lab.elf >build/symbols
"""], check=True)


def inspect(build):
    args = (build / "flash_args").read_text().splitlines()
    base.require(args[0] == LAYOUT[0] and sorted(args[1:]) == sorted(LAYOUT[1:]), "image map")
    for folder in (build, build / "bootloader"):
        config = base.read_json(folder / "config/sdkconfig.json")
        base.check_config(config)
        if folder == build:
            base.require(config["TINYUSB_DEBUG_LEVEL"] == 0 and
                         config["TINYUSB_TASK_STACK_SIZE"] == 16384 and
                         not config.get("TINYUSB_HID_COUNT") and not config.get("TINYUSB_CDC_ENABLED")
                         and not config.get("TINYUSB_MSC_ENABLED"), "USB profile")
        raw = (folder / "compile_commands.json").read_bytes()
        digest = ("9297eae9e80ae5cfd1b7559e9c2cee6846d8288f99b183f561df3c0637e65ace"
                  if folder == build else base.DATABASES["bootloader"])
        base.require(hashlib.sha256(raw).hexdigest() == digest, "compiler plan changed")
        for unit in json.loads(raw):
            name = unit["file"]
            base.require(name.startswith(("/project/", "/opt/esp/idf/")) and
                         ".." not in Path(name).parts and
                         all(x not in unit["command"].lower() for x in
                             ("pico-keys", "picokeys", "pico-openpgp", "pico-fido", "pico_sdk",
                              "/core/interfaces/usb/core", "-ddebug_output", "-dbypass_user_presence")),
                         "unreviewed source")
            if name.startswith("/project/core/applets/"):
                base.require(name == "/project/core/applets/oath/oath.c", "unexpected applet")
    names = {line.split()[-1] for line in (build / "symbols").read_text().splitlines() if line}
    base.require({"lab_apdu", "build_capdu", "oath_process_apdu", "lfs_mount", "ccid_receive",
                  "lab_usb_start", "usbd_app_driver_get_cb", "mbedtls_md_hmac"} <= names,
                 "missing OATH functions")
    base.require(not ({"process_apdu", "device_loop", "ctap_process_apdu", "piv_process_apdu",
                       "openpgp_process_apdu", "oath_install", "esp_efuse_write_key"} & names),
                 "unexpected symbol")
    result = {}
    for filename in OUTPUTS:
        data = (build / filename).read_bytes()
        base.require(data, "empty output")
        if filename in (OUTPUTS[0], OUTPUTS[2]):
            base.require(data[0] == 0xE9 and data[12:14] == b"\x09\x00" and data[23] == 1 and
                         hashlib.sha256(data[:-32]).digest() == data[-32:], "invalid S3 image")
        result[filename] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("components", type=Path)
    parser.add_argument("output", type=Path, help="new directory outside the source checkout")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    results = []
    for name in ("one", "two"):
        tree = output / name
        stage(args.core.resolve(strict=True), args.components.resolve(strict=True), tree)
        compile_project(tree)
        results.append(inspect(tree / "build"))
    print(json.dumps(results[0], indent=2))
    base.compare(*results, base.read_json(HERE / "expected.json"))
    print("Both OATH builds match the reviewed artifacts. No hardware tested.")


if __name__ == "__main__":
    main()
