# SPDX-License-Identifier: GPL-3.0-only
"""One-shot private PC/SC service for one already-identified Linux USB node."""

from contextlib import contextmanager
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import time

from device_profiles import OATH_LAB

_DRIVER = Path("/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents")
_NAME = "Cortez Builds OATH Lab"
_ATR = bytes.fromhex("3b800181")
_SOCKET = "PCSCLITE_CSOCK_NAME"


class TransportError(RuntimeError):
    """Stop here, including on an uncertain transmit or disconnect."""


def _require(ok, reason="private PC/SC session failed"):
    if not ok:
        raise TransportError(reason)


def _driver(root, ids=OATH_LAB.adapter.usb.sysfs, name=_NAME):
    # Limit discovery to the lab VID/PID, even inside the private USB view.
    contents = root / "drivers/ifd-ccid.bundle/Contents"
    (contents / "Linux").mkdir(parents=True)
    metadata = plistlib.loads((_DRIVER / "Info.plist").read_bytes())
    _require(metadata["CFBundleExecutable"] == "libccid.so")
    vid, pid = ids
    metadata.update(ifdVendorID=["0x" + vid], ifdProductID=["0x" + pid],
                    ifdFriendlyName=[name], ifdLogLevel="0x0001")
    (contents / "Info.plist").write_bytes(plistlib.dumps(metadata))
    (contents / "Linux/libccid.so").symlink_to(_DRIVER / "Linux/libccid.so")


def _command(root, node):
    # Only the daemon sees its private /run/pcscd. No host service or udev edits.
    return ["/usr/bin/bwrap", "--die-with-parent", "--unshare-all", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
            "--ro-bind", "/sys", "/sys", "--ro-bind", "/run/udev", "/run/udev",
            "--dev", "/dev", "--dev-bind", str(node), str(node), "--proc", "/proc",
            "--bind", str(root / "socket"), "/run/pcscd",
            "--ro-bind", str(root / "drivers"), "/drivers",
            "--setenv", "PCSCLITE_HP_DROPDIR", "/drivers",
            "/usr/bin/pcscd", "-f", "-e", "-S", "-I", "--disable-polkit"]


@contextmanager
def _daemon(root, binding):
    sock = root / "socket"
    sock.mkdir()
    try:
        binding.check()
        with subprocess.Popen(_command(root, binding.node), stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                for _ in range(100):
                    _require(proc.poll() is None, "private daemon stopped")
                    if (sock / "pcscd.comm").is_socket():
                        break
                    time.sleep(.05)
                else:
                    raise TransportError("private daemon timeout")
                binding.check()
                yield
            finally:
                proc.terminate()
                try:
                    proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    finally:
        for name in ("pcscd.comm", "pcscd.pid"):
            (sock / name).unlink(missing_ok=True)
        sock.rmdir()


def _reader(pc, context, expected=_NAME):
    for _ in range(100):
        rc, names = pc.SCardListReaders(context, [])
        if rc == pc.SCARD_E_NO_READERS_AVAILABLE:
            time.sleep(.05)
            continue
        _require(rc == 0 and names == [expected + " 00 00"], "unexpected reader")
        return names[0]
    raise TransportError("private reader missing")


@contextmanager
def _card(pc, binding, expected=_NAME):
    rc, ctx = pc.SCardEstablishContext(pc.SCARD_SCOPE_SYSTEM)
    _require(rc == 0, "private context failed")
    try:
        reader = _reader(pc, ctx, expected)
        binding.check()
        rc, card, protocol = pc.SCardConnect(ctx, reader, pc.SCARD_SHARE_EXCLUSIVE, pc.SCARD_PROTOCOL_T1)
        _require(rc == 0, "exclusive T=1 connect failed")
        try:
            rc, name, _, actual, atr = pc.SCardStatus(card)
            _require(rc == 0 and name == reader and protocol == actual == pc.SCARD_PROTOCOL_T1
                     and bytes(atr) == _ATR, "unexpected card")
            binding.check()

            def send(command):
                binding.check()
                status, reply = pc.SCardTransmit(card, pc.SCARD_PCI_T1, list(command))
                binding.check()
                _require(status == 0 and 2 <= len(reply) <= 258)
                return bytes(reply[:-2]), int.from_bytes(bytes(reply[-2:]), "big")

            yield send
        finally:
            _require(pc.SCardDisconnect(card, pc.SCARD_UNPOWER_CARD) == 0, "disconnect failed")
    finally:
        _require(pc.SCardReleaseContext(ctx) == 0, "context release failed")


def _host_is_idle(*, during_private_session=False):
    # A stale filesystem socket can remain after pcscd exits. An active
    # daemon or systemd socket appears in the kernel's Unix socket table.
    table = Path("/proc/net/unix").read_bytes().decode("ascii", "replace")
    for line in table.splitlines():
        if line.endswith((" /run/pcscd/pcscd.comm", " /var/run/pcscd/pcscd.comm")):
            # Connecting to the isolated daemon can expose its accepted stream
            # under the daemon's path. Never ignore a listener, even mid-test.
            if during_private_session and line.split()[3:6] == ["00000000", "0001", "03"]:
                continue
            return False
    return True


@contextmanager
def private_service():
    """Fresh CLI process only. libpcsclite may cache the socket at first use."""
    _require(os.geteuid() != 0 and _SOCKET not in os.environ and "smartcard.scard" not in sys.modules
             and b"libpcsclite" not in Path("/proc/self/maps").read_bytes() and _host_is_idle()
             and OATH_LAB.supports("oath-fixtures"), "use a fresh unprivileged process")
    with tempfile.TemporaryDirectory(prefix="oath-", dir="/tmp") as directory:
        root = Path(directory)
        _driver(root)
        os.environ[_SOCKET] = str(root / "socket/pcscd.comm")
        try:
            from smartcard import scard

            @contextmanager
            def connect(binding):
                _require(_host_is_idle(), "host PC/SC active")
                with _daemon(root, binding), _card(scard, binding) as send:
                    yield send

            yield connect
        finally:
            del os.environ[_SOCKET]
