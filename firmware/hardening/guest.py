# SPDX-License-Identifier: MPL-2.0
"""Streamed to the pinned SDK via stdin by qemu.py. No host files mounted."""
import os
from pathlib import Path
import selectors
import subprocess as sp
import sys
import time

IDF = Path("/opt/esp/idf")
SLOT = 0xf0000
A, B = 0x20000, 0x110000
TABLE = 0x10000
FLASH = Path("sim.bin")
OTP = Path("otp.bin")

DEFAULTS = """CONFIG_APP_REPRODUCIBLE_BUILD=y
CONFIG_COMPILER_OPTIMIZATION_SIZE=y
CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
CONFIG_PARTITION_TABLE_CUSTOM=y
CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="qemu.csv"
CONFIG_PARTITION_TABLE_OFFSET=0x10000
CONFIG_ESP_SYSTEM_PANIC_SILENT_REBOOT=y
"""
SIGNED = """CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES=y
CONFIG_SECURE_BOOT_SIGNING_KEY="temporary.pem"
CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y
CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y
"""
ENCRYPTED = """CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_AES128=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y
"""
PARTITIONS = """otadata,data,ota,0x11000,0x2000,
a,app,ota_0,0x20000,0xf0000,
b,app,ota_1,0x110000,0xf0000,
dummy,data,0x41,0x300000,0x100000,encrypted
"""


def require(ok):
    if not ok:
        raise RuntimeError("unexpected emulator result")


def quiet(*args):
    sp.run(args, check=True, timeout=360, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)


def build(source, signed, encrypted):
    Path("main").mkdir()
    Path("CMakeLists.txt").write_text("""cmake_minimum_required(VERSION 3.16)
set(COMPONENTS main)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(probe)
""")
    Path("main/CMakeLists.txt").write_text(
        'idf_component_register(SRCS "main.c" PRIV_REQUIRES app_update efuse bootloader_support)\n')
    Path("main/main.c").write_text("#define HK36_QEMU 1\n"
                                   f"#define HK36_SIGNED {int(signed)}\n"
                                   f"#define HK36_ENCRYPTED {int(encrypted)}\n" + source)
    Path("qemu.csv").write_text(PARTITIONS)
    if signed:
        quiet("espsecure.py", "generate_signing_key", "--version", "2", "temporary.pem")
    apps = []
    for epoch in ((0, 1) if signed else (0,)):
        settings = DEFAULTS + (ENCRYPTED if encrypted else "")
        if signed:
            settings += SIGNED + f"CONFIG_BOOTLOADER_APP_SECURE_VERSION={epoch}\n"
        Path("sdkconfig.defaults").write_text(settings)
        Path("sdkconfig").unlink(missing_ok=True)
        quiet("idf.py", "-DIDF_TARGET=esp32s3", "reconfigure", "build")
        config = Path("sdkconfig").read_text().splitlines()
        require(set(settings.splitlines()) <= set(config))
        require(("CONFIG_SECURE_BOOT=y" in config) == signed)
        require(("CONFIG_SECURE_FLASH_ENC_ENABLED=y" in config) == encrypted)
        data = Path("build/probe.bin").read_bytes()
        require(0 < len(data) <= SLOT and (not signed or len(data) % 65536 == 4096))
        apps.append(data)
    return apps


def run(expected, *, restart=False, first_pass=False):
    # The eFuse controller name changed between the two Espressif releases.
    args = ["qemu-system-xtensa", "-M", "esp32s3", "-nographic", "-monitor", "none",
            "-serial", "stdio", "-nic", "none", "-drive", "file=sim.bin,if=mtd,format=raw",
            "-drive", "file=otp.bin,if=none,format=raw,id=efuse",
            "-global", "driver=nvram.esp32c3.efuse,property=drive,value=efuse"]
    if COMPARISON:
        args[0] = "/tmp/tools/qemu/bin/qemu-system-xtensa"
        args[-1] = "driver=nvram.esp32s3.efuse,property=drive,value=efuse"
        args.extend(["-m", "32M"])
    if first_pass:
        # Request exit at guest reset, after both provisioning completion banners.
        args.append("-no-reboot")
    with sp.Popen(args, stdout=sp.PIPE, stderr=sp.STDOUT, stdin=sp.PIPE) as proc:
        results = bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                end = time.monotonic() + 40
                while time.monotonic() < end and len(results) < 65536:
                    if not sel.select(0.3):
                        continue
                    data = os.read(proc.stdout.fileno(), 4096)
                    if not data:
                        break
                    results.extend(data)
                    if restart:
                        refusals = {21: b"ets_loader.c ", 22: b"secure boot verification failed",
                                    23: b"esp_image: Checksum failed"}
                        for status, banner in refusals.items():
                            if banner in results:
                                require(b"PROBE " not in results)
                                print(f"HK36 restart {status}", flush=True)
                                sys.exit(status)
                    marker = expected[-1]
                    if ((marker.startswith(b"PROBE ") and marker + b"\n" in results.replace(b"\r", b""))
                            or (not marker.startswith(b"PROBE ") and marker in results)):
                        require(all(item in results for item in expected))
                        if expected[0].startswith(b"PROBE "):
                            seen = [s for s in results.splitlines() if s.startswith(b"PROBE ")]
                            require(seen == expected)
                        if first_pass:
                            try:
                                require(proc.wait(timeout=6) == 0)
                            except sp.TimeoutExpired:
                                # Older QEMU can stall at reset after reporting completion.
                                require(not COMPARISON)
                                proc.terminate()
                                require(proc.wait(timeout=6) == 0)
                        return
                raise RuntimeError("no complete result")
        finally:
            proc.kill()
            proc.wait(timeout=5)


def provision(fuses, image, encrypted):
    OTP.write_bytes(fuses)
    FLASH.write_bytes(image)
    if encrypted:
        run([b"Flash encryption completed", b"Resetting with flash encryption enabled"],
            first_pass=True)
        result = FLASH.read_bytes()
        require(OTP.read_bytes() != fuses and len(result) == len(image))
        for base in (0, TABLE, A, 0x300000):
            require(result[base:base+4096] != image[base:base+4096])
        require(result[0x200000:0x300000] == image[0x200000:0x300000])


def install_emulator(archive):
    from base64 import b64decode
    from hashlib import sha256
    from io import BytesIO
    import tarfile
    data = b64decode(archive, validate=True)
    require(len(data) == 15619396 and sha256(data).hexdigest() == "0eecb2a34a5586c0e59110f77b9343b7b336e82fdb0e1a30e1dc1bab8a547e35")
    with tarfile.open(fileobj=BytesIO(data), mode='r:xz') as tf:
        tf.extractall("tools", filter="data")


def exercise(source, mode, archive):
    global COMPARISON
    COMPARISON = bool(archive)
    os.umask(0o077)
    require(sys.argv[0] == "-" and Path("/.dockerenv").exists() and os.getuid() == 1000)
    require(Path.cwd() == Path("/tmp") and os.statvfs("/").f_flag & os.ST_RDONLY)
    require(any(line.split()[1:3] == ["/tmp", "tmpfs"]
                for line in Path("/proc/mounts").read_text().splitlines()))
    require(sp.check_output(["git", "-c", "safe.directory=/opt/esp/idf", "-C", IDF,
                             "rev-parse", "HEAD"]).strip() == b"8c750b088c7cd857d079c0eeb495da199b359461")
    if COMPARISON:
        install_emulator(archive)
    sys.path.insert(0, str(IDF / "tools"))
    from idf_py_actions.qemu_ext import QEMU_TARGETS
    fuses = QEMU_TARGETS["esp32s3"].default_efuse
    require(mode in ("signed", "encrypted", "combined"))
    signed, encrypted = mode != "encrypted", mode != "signed"
    apps = build(source, signed, encrypted)
    flash = bytearray(b"\xff" * 0x400000)
    for offset, limit, data in [
            (0, TABLE, Path("build/bootloader/bootloader.bin").read_bytes()),
            (TABLE, 0x11000, Path("build/partition_table/partition-table.bin").read_bytes()),
            (A, B, apps[0]), (B, 0x200000, apps[-1] if signed else b"")]:
        require(offset + len(data) <= limit)
        flash[offset:offset+len(data)] = data
    provision(fuses, flash, encrypted)
    if not signed:
        run([b"PROBE erased-other floor=0", b"PROBE storage floor=0"], restart=True)
        require(FLASH.read_bytes()[0x300000:0x300020] != b"U" * 32)
        return
    run([b"PROBE staged floor=0"], restart=encrypted)
    state, otp = FLASH.read_bytes(), OTP.read_bytes()
    require(otp != fuses and (state[A:A+len(apps[0])] != apps[0]) == encrypted)
    run([b"PROBE trial floor=0"])
    run([b"PROBE rollback floor=0"])
    # Independent copy of the pre-trial virtual machine, never a device reset procedure.
    FLASH.write_bytes(state)
    OTP.write_bytes(otp)
    run([b"PROBE trial floor=0", b"PROBE accepted floor=1"])
    erased = b"PROBE erased-other floor=1" if encrypted else b"PROBE erased-ff floor=1"
    run([erased, b"PROBE confirmed floor=1", b"PROBE downgrade floor=1"])
    final = FLASH.read_bytes()
    require(state[A:B] != b"\xff" * SLOT and final[A:B] == b"\xff" * SLOT)
    require(final[B:B+SLOT] == state[B:B+SLOT])
    require(final[0x200000:0x300000] == b"\xff" * 0x100000)
    require((final[0x300000:0x300020] != b"U" * 32) == encrypted)
    flash[B+500] ^= 1
    provision(fuses, flash, encrypted)
    run([b"PROBE refused floor=0"])
    b = apps[1]
    Path("untagged").write_bytes(b[:-4096])
    quiet("espsecure.py", "generate_signing_key", "--version", "2", "other.pem")
    quiet("espsecure.py", "sign_data", "--version", "2", "--keyfile", "other.pem",
          "--output", "untrusted", "untagged")
    wrong = Path("untrusted").read_bytes()
    require(len(wrong) == len(b) and wrong[:-4096] == b[:-4096] and wrong != b)
    flash[B:B+len(b)] = wrong
    provision(fuses, flash, encrypted)
    run([b"PROBE refused floor=0"])
