# SPDX-License-Identifier: MPL-2.0
"""Offline Linux simulation. Requires a C11 compiler and Mbed TLS 3 headers/library."""
import argparse
from contextlib import contextmanager
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
MAIN = HERE.parent / "main"
sys.path[:0] = [str(HERE.parent), str(HERE.parents[2])]
import build_lab
from oath_lab import flow, vectors
from oath_lab.applet import Applet

HEADER = struct.Struct("<BI5B")
ERASED = b"\xff" * 0x100000


def check(ok):
    if not ok:
        raise RuntimeError("OATH simulator check failed")


def compile_simulator(source, work, sanitize):
    build_lab.stage_core(source, work)
    core = work / "core"
    includes = (HERE / "include", MAIN, core / "include", core / "littlefs",
                core / "canokey-crypto/include", core / "interfaces/USB/class/ctaphid")
    units = ("src/apdu.c", "src/common.c", "src/fs.c", "applets/oath/oath.c",
             "littlefs/lfs.c", "littlefs/lfs_util.c")
    binary = work / "simulator"
    cc = [
        os.environ.get("CC", "cc"), "-std=c11", "-O2", "-Wall", "-Werror",
        "-ffunction-sections", "-fdata-sections",
        *("-D" + name + "=0" for name in build_lab.base.DISABLED),
        "-DLFS_NO_MALLOC", "-DLFS_NO_DEBUG", "-DLFS_NO_WARN", "-DLFS_NO_ERROR",
        *(f"-I{path}" for path in includes), "-I/usr/include/mbedtls3",
    ]
    if sanitize:
        cc += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
    subprocess.run([*cc, "-c", *(core / name for name in units)], check=True, cwd=work)
    subprocess.run([
        *cc, "-Wextra", "-Wl,--gc-sections", HERE / "host/simulator.c",
        *(MAIN / (name + ".c") for name in ("lab", "ccid", "storage", "backend")),
        *(work / Path(name).with_suffix(".o").name for name in units),
        "-L/usr/lib/mbedtls3", "-lmbedcrypto", "-o", binary,
    ], check=True, cwd=work)
    return binary


@contextmanager
def boot(binary, fd, scenario):
    """Start a new process with no shared applet state or filesystem caches."""
    with subprocess.Popen([binary, str(fd), scenario], pass_fds=(fd,),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        sequence = 0

        def transfer(op, data=b""):
            nonlocal sequence
            sequence = (sequence + 1) & 255
            message = HEADER.pack(op, len(data), 0, sequence, 0, 0, 0) + data
            response = b""
            for off in range(0, len(message), 64):
                check(not response)
                packet = message[off:off + 64]
                process.stdin.write(bytes([len(packet)]) + packet)
                process.stdin.flush()
                size, = struct.unpack("<H", process.stdout.read(2))
                response = process.stdout.read(size)
                check(len(response) == size)
            body = response[HEADER.size:]
            check(HEADER.unpack_from(response) == (0x80, len(body), 0, sequence, 0, 0, 0))
            return body

        def exchange(apdu):
            reply = transfer(0x6f, apdu)
            check(len(reply) >= 2)
            return reply[:-2], int.from_bytes(reply[-2:], "big")

        try:
            check(transfer(0x62) == bytes.fromhex("3b800181"))
            yield exchange
        finally:
            process.stdin.close()
            check(process.wait(timeout=5) == 0)


def negative_cases(binary, fd, flash):
    def failed_boot(scenario):
        before = flash[:]
        run = subprocess.run([binary, str(fd), scenario], pass_fds=(fd,), input=b"",
                             stdout=subprocess.PIPE, timeout=5)
        check(run.returncode == 2 and not run.stdout)
        if scenario != "bad-handle":
            check(before == flash[:])

    flash[:] = ERASED
    failed_boot("read-error")
    flash[-1] = 0
    failed_boot("foreign")
    flash[:] = ERASED
    failed_boot("bad-handle")
    failed_boot("partial")

    select = bytes.fromhex("00 a4 04 00 07 a0000005272101 00")
    name = b"\x71\x08LAB-HOTP"
    put = (b"\x00\x01\x00\x00\x28" + name + b"\x73\x16\x11\x06" +
           vectors.seed("sha1") + b"\x7a\x04" + bytes(4))
    calc = b"\x00\xa2\x00\x01\x14" + name + b"\x74\x08" + bytes(9)
    flash[:] = ERASED

    def denied(exchange, command):
        before = flash[:]
        data, sw = exchange(command)
        check(not data and sw != 0x9000 and before == flash[:])

    with boot(binary, fd, "fresh") as exchange:
        denied(exchange, put)  # no SELECT
        for offset in range(len(put)):
            if offset == 4:  # corrupt Lc is rejected by CCID before the applet
                continue
            check(exchange(select)[1] == 0x9000)
            denied(exchange, put[:offset] + bytes([put[offset] ^ 1]) + put[offset + 1:])
        app = Applet(exchange)
        app.select()
        app.put(b"LAB-HOTP", "sha1", counter=0)
        app.put(b"LAB-TOTP-1", "sha1")
        for command in (
            put, select[:-2] + b"\x00\x00", b"\x00\x02\x00\x00\x0a" + name[:-1] + b"X",
            b"\x00\x04\xde\xad\x00", b"\x00\x03\x00\x00\x00", b"\x00\x01\x10\x00\x00",
            b"\x00\xa4\x00\x01\x00", calc[:3] + b"\x00" + calc[4:], calc[:-2] + b"\x01\x00",
            b"\x00\xa2\x00\x01\x16\x71\x0aLAB-TOTP-1\x74\x08" + bytes(7) + b"\x02\x00",
        ):
            check(exchange(select)[1] == 0x9000)
            denied(exchange, command)

    snapshot = flash[:]
    with boot(binary, fd, "torn-write") as exchange:
        check(exchange(select)[1] == 0x9000)
        check(exchange(calc) == (b"", 0x6900))
        check(exchange(select) == (b"", 0x6900))
    check(flash[:] != snapshot)
    # Restore a separate synthetic test fixture. Never retry an ambiguous write.
    flash[:] = snapshot
    with boot(binary, fd, "existing") as exchange:
        app = Applet(exchange)
        app.select()
        for expected in vectors.HOTP:
            check(app.calculate(b"LAB-HOTP", None) == expected)
        denied(exchange, calc)

    # Break just the applet record. The valid filesystem must still fail closed.
    subprocess.run([binary, str(fd), "truncate"], pass_fds=(fd,), input=b"", check=True, timeout=5)
    failed_boot("bad-record")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("--sanitize", action="store_true", help="enable address and UB sanitizers")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        binary = compile_simulator(args.core.resolve(strict=True), Path(tmp), args.sanitize)
        with os.fdopen(os.memfd_create("synthetic-oath"), "w+b") as image:
            fd = image.fileno()
            os.ftruncate(fd, len(ERASED))
            with mmap.mmap(fd, len(ERASED)) as flash:
                flash[:] = ERASED
                with boot(binary, fd, "fresh") as exchange:
                    app = Applet(exchange)
                    flow.start(app)
                    handle = app.handle
                with boot(binary, fd, "existing") as exchange:
                    flow.finish(Applet(exchange), handle)
                negative_cases(binary, fd, flash)
    print("Native OATH simulation passed both cold stages and rejection checks. No hardware tested.")


if __name__ == "__main__":
    main()
