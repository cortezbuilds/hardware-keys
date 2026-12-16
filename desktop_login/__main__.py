# SPDX-License-Identifier: GPL-3.0-only
"""Run the isolated XDM and pam-u2f lab. Default is a hardware-free smoke test."""
import argparse
from contextlib import nullcontext
import getpass
import hashlib
import os
from pathlib import Path
import re
import resource
import select
import subprocess
import sys
import tempfile
import time
import warnings

from . import image, target


class Stop(Exception):
    """Fixed stage names only, never include a guest message."""


def require(condition, stage):
    if not condition:
        raise Stop(stage)


def policy_digest():
    h = hashlib.sha256()
    for path in (Path("/etc/pam.d"), Path("/usr/lib/pam.d"), Path("/etc/security"), Path("/etc/pam.conf")):
        for p in [path] + sorted(path.rglob("*")):
            h.update(os.fsencode(p))
            if not p.exists():
                h.update(b"missing")
                continue
            s = p.lstat()
            h.update(str((s.st_mode, s.st_uid, s.st_gid, s.st_ino, s.st_mtime_ns)).encode())
            if p.is_file():
                h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.digest()


def identity(port, expected):
    board = Path("/sys/bus/usb/devices") / port
    target._inventory(port)
    serial = (board / "serial").read_text().strip()
    require(hashlib.sha256(serial.encode()).hexdigest() == expected, "board identity")
    return (board.stat().st_ino, (board / "devnum").read_text())


def command(prefix, kernel, initrd, fd):
    flags = "console=ttyS0 quiet loglevel=3 panic=-1 hostname=n15"
    usb = []
    if fd is not None:
        require(type(fd) is int and fd >= 3, "descriptor")
        flags += " n15.live"
        usb = ["-add-fd", f"fd={fd},set=1", "-device",
               "usb-host,id=token,hostdevice=/dev/fdset/1,guest-reset=off,msos-desc=off"]
    return [prefix / "usr/bin/qemu-system-x86_64", "-L", prefix / "usr/share/qemu",
            "-nodefaults", "-no-user-config", "-machine", "q35,accel=kvm", "-m", "896M",
            "-cpu", "host", "-smp", "2", "-kernel", kernel, "-initrd", initrd,
            "-append", flags, "-nic", "none", "-display", "none", "-serial", "stdio",
            "-monitor", "none", "-no-reboot", "-device", "qemu-xhci,id=usb", "-sandbox",
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny", *usb]


def isolate(prefix, kernel, initrd, fd):
    # Only the already-open file description crosses into QEMU. No USB bus,
    # hidraw, host processes, desktop sockets, home or network are mounted.
    return ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--cap-drop", "ALL", "--clearenv", "--setenv", "PATH", "/usr/bin",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib", "/lib64", "--symlink", "usr/bin", "/bin",
            "--proc", "/proc", "--dev", "/dev", "--dev-bind", "/dev/kvm", "/dev/kvm",
            "--dir", "/dev/bus/usb", "--tmpfs", "/tmp", "--chdir", "/tmp",
            "--ro-bind", prefix / "usr", "/runtime/usr",
            "--ro-bind", kernel, "/kernel", "--ro-bind", initrd, "/initrd",
            "--setenv", "QEMU_MODULE_DIR", "/runtime/usr/lib/qemu",
            "--setenv", "LD_LIBRARY_PATH", "/runtime/usr/lib", "--",
            *command(Path("/runtime"), Path("/kernel"), Path("/initrd"), fd)]


def expect(vm, stage, timeout=60):
    # The serial stream is untrusted. Never echo it or persist it.
    deadline = time.monotonic() + timeout
    line = bytearray()
    for _ in range(16384):
        left = deadline - time.monotonic()
        require(left > 0 and select.select([vm.stdout], [], [], left)[0], "timeout " + stage)
        char = os.read(vm.stdout.fileno(), 1)
        require(char and len(line) < 1024, "incomplete " + stage)
        if char != b"\n":
            line.extend(char)
            continue
        if line.rstrip(b"\r") in (b"N15 STOP", b"N15 TIMEOUT"):
            # Let the guest power off and release the interfaces normally.
            vm.wait(timeout=8)
            raise Stop("guest " + stage)
        if line.startswith(b"N15 "):
            require(line.rstrip(b"\r") == b"N15 " + stage.encode(), "failed " + stage)
            print("Guest", stage, flush=True)
            return
        line.clear()
    raise Stop("excess output")


def ask_pin(stage):
    require(sys.stdin.isatty(), "interactive terminal")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return bytearray(getpass.getpass(f"{stage} — disposable board PIN, then press BOOT at the LED: "), "ascii")


def send_pin(vm, stage, ask, check):
    check()
    pin = ask(stage)
    try:
        require(pin.isdigit() and 6 <= len(pin) <= 63, "PIN format")
        check()
        pin.append(10)
        vm.stdin.write(pin)
        vm.stdin.flush()
    finally:
        pin[:] = bytes(len(pin))


def exercise(vm, port, check, ask, confirm):
    expect(vm, "RECOVERY")
    if port:
        expect(vm, "DEVICE")
        expect(vm, "REGISTER")
        send_pin(vm, "Registration", ask, check)
        expect(vm, "ENROLLED", timeout=85)
        expect(vm, "MAPPED")
        expect(vm, "LOGIN")
        send_pin(vm, "Desktop login", ask, check)
        expect(vm, "PENDING", timeout=75)
        expect(vm, "REMOVE")
        check()
        confirm()
        for _ in range(3):
            require(target.absent(port), "physical removal")
            time.sleep(0.35)
        vm.stdin.write(b"removed\n")
        vm.stdin.flush()
    for stage in ("DENIED", "FALLBACK", "PASS"):
        expect(vm, stage)
        if port:
            require(target.absent(port), "reconnected")
    require(vm.wait(timeout=12) == 0, "guest shutdown")


def confirm_removal():
    require(input("Unplug only the FIDO board's native cable, then type removed: ") == "removed",
            "removal cancelled")


def shutdown(vm):
    if vm.poll() is not None:
        return
    # Invalid at all three input gates. Let PID 1 power down and release
    # the interface before resorting to killing the namespace wrapper.
    try:
        vm.stdin.write(b"cancel\n")
        vm.stdin.flush()
    except OSError:
        pass
    try:
        vm.wait(timeout=8)
    except subprocess.TimeoutExpired:
        vm.terminate()
        try:
            vm.wait(timeout=5)
        except subprocess.TimeoutExpired:
            vm.kill()
            vm.wait()


def run(prefix, kernel, port=None, path=None, binding=None, *, ask=ask_pin, confirm=confirm_removal):
    require(os.geteuid() != 0, "run unprivileged")
    require(all((port, path, binding)) or not any((port, path, binding)), "partial selection")
    require("FIDO_DEBUG" not in os.environ, "debug enabled")
    kernel = kernel.resolve(strict=True)
    prefix = prefix.resolve(strict=True)
    env = {"PATH": "/usr/bin", "LC_ALL": "C"}
    with tempfile.TemporaryDirectory() as work:
        initrd = Path(work) / "initrd"
        image.build(prefix, initrd)
        if port:
            expected = binding.read_text().strip()
            require(re.fullmatch(r"[a-f0-9]{64}", expected) and target.valid_port(port), "binding")
            before = identity(port, expected)

        def check():
            if port:
                require(identity(port, expected) == before, "changed enumeration")

        with (target.usb_fd(port, path) if port else nullcontext()) as fd:
            check()
            args = isolate(prefix, kernel, initrd, fd)
            with subprocess.Popen(args, pass_fds=(fd,) if port else (), env=env, cwd=work,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL) as vm:
                try:
                    exercise(vm, port, check, ask, confirm)
                finally:
                    shutdown(vm)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", type=Path, default=Path("/"))
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--port")
    parser.add_argument("--hidraw")
    parser.add_argument("--serial-sha256", type=Path)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    policy = policy_digest()
    try:
        run(args.packages, args.kernel, args.port, args.hidraw, args.serial_sha256)
    finally:
        require(policy_digest() == policy, "host policy changed")
    print("Physical login test passed." if args.port else "Smoke test passed without hardware.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit(f"Stopped at {exc}. Check state before retrying.")
    except (OSError, ValueError, RuntimeError, EOFError, KeyboardInterrupt, subprocess.SubprocessError,
            target.TargetError, getpass.GetPassWarning):
        sys.exit("Stopped. Check the guest prerequisites, device and retry counters before retrying.")
