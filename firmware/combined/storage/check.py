# SPDX-License-Identifier: MPL-2.0
"""Offline split-store experiment with the Phase B OATH simulator."""
import argparse
from contextlib import contextmanager
import mmap
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parents[1] / "oath/tests"))
import native


@contextmanager
def image(initial=native.ERASED):
    with os.fdopen(os.memfd_create("synthetic-flash"), "w+b") as stream:
        fd = stream.fileno()
        os.ftruncate(fd, len(initial))
        with mmap.mmap(fd, len(initial)) as flash:
            flash[:] = initial
            yield fd, flash


def compile_fixture(work, sanitize):
    binary = work / "fixture"
    flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"] if sanitize else []
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", *flags,
        "-DLFS_NO_MALLOC", "-DLFS_NO_DEBUG", "-DLFS_NO_WARN", "-DLFS_NO_ERROR",
        f"-I{native.HERE}/include", f"-I{native.MAIN}", "-Icore/include", "-Icore/littlefs",
        "-Icore/canokey-crypto/include", "-Icore/interfaces/USB/class/ctaphid",
        HERE / "fixture.c", "fs.o", "lfs.o", "lfs_util.o", "-o", binary,
    ], cwd=work, check=True)
    return binary


def run(binary, fd, scenario, expected=0):
    result = subprocess.run([binary, str(fd), scenario], pass_fds=(fd,), input=b"",
                            stdout=subprocess.PIPE, timeout=5)
    native.check(result.returncode == expected)
    if scenario != "usage":
        native.check(not result.stdout)
    return result.stdout


def exercise(simulator, fixture):
    with image() as (oath, flash), image() as (card, ccid), image() as (hid, fido):
        run(fixture, card, "new-card")
        run(fixture, hid, "new-hid")
        peers = ccid[:], fido[:]
        with native.boot(simulator, oath, "fresh") as exchange:
            app = native.Applet(exchange)
            app.select()
            native.check(app.inventory() == {})
            handle = app.handle
        empty = run(fixture, oath, "usage")
        with native.boot(simulator, oath, "existing") as exchange:
            native.flow.start(native.Applet(exchange), expected_handle=handle)
        full = run(fixture, oath, "usage")
        native.check(peers == (ccid[:], fido[:]))

        # Each peer sees only its own flash. Confirm changes on remount.
        before = flash[:]
        run(fixture, card, "reset-pgp")
        native.check(ccid[:] != peers[0] and fido[:] == peers[1] and flash[:] == before)
        card_after = ccid[:]
        run(fixture, hid, "reset-hid")
        native.check(ccid[:] == card_after and fido[:] != peers[1] and flash[:] == before)
        run(fixture, card, "check-card")
        run(fixture, hid, "check-hid")

        # A valid extra root entry must block Phase B startup without repair.
        with image(before) as (clone, mixed):
            run(fixture, clone, "inject")
            run(fixture, clone, "mixed")
            snapshot = mixed[:]
            native.check(snapshot != before)
            run(simulator, clone, "existing", expected=2)
            native.check(mixed[:] == snapshot)

        peers = ccid[:], fido[:]
        with native.boot(simulator, oath, "existing") as exchange:
            native.flow.finish(native.Applet(exchange), handle)
        with native.boot(simulator, oath, "existing") as exchange:
            app = native.Applet(exchange)
            app.select()
            native.check(app.handle == handle and app.inventory() == {})
        cleaned = run(fixture, oath, "usage")
        native.check(flash[:] != before and peers == (ccid[:], fido[:]))
        stages = (("empty", empty, 0), ("four fixtures", full, 564), ("deleted", cleaned, 564))
        for stage, report, expected_size in stages:
            used, payload = map(int, report.split())
            native.check(0 < used <= len(flash) and used % 4096 == 0 and payload == expected_size)
            print(f"{stage}  littlefs allocated {used} B  OATH file {payload} B")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("--sanitize", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        simulator = native.compile_simulator(args.core.resolve(strict=True), work, args.sanitize)
        exercise(simulator, compile_fixture(work, args.sanitize))
    print("Split-store simulation passed. No combined applets or hardware tested.")


if __name__ == "__main__":
    main()
