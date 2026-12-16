# SPDX-License-Identifier: GPL-3.0-only
"""Read the reviewed app sectors and public marker only, via the ESP32-S3 ROM.

Run in a dedicated unprivileged worker with a private approved MAC digest
and both verified USB routes. This restarts the board and invalidates all
prior sessions. No stub, secret partitions, flash mutation or enrollment.
"""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from hashlib import sha256
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
import resource
import stat
from time import monotonic, sleep

from device_profiles import ESP32S3
from . import layout, target


_TTY = Path("/sys/class/tty")
_ROM = ("303a", "1001")
_MANIFEST = "80cbd3d1887537714886de7de75b8aa549dcdf0afe3d9c4fc40acf73deb83838"


class CompareError(ValueError):
    """Fixed reasons only. Do not export device data or library output."""


class _Stop(Exception):
    """Internal diagnostics. External callback errors are always redacted."""


def _require(ok, reason="target"):
    if not ok:
        raise _Stop(reason)


def _plan():
    # The manifest cannot supply addresses or expand the approved ranges.
    data = (layout.FIRMWARE / "bringup/expected.json").read_bytes()
    _require(sha256(data).hexdigest() == _MANIFEST, "manifest")
    manifest = json.loads(data)
    plan = []
    for (lo, hi), name in zip(layout.SLOTS, (*layout.NAMES, "ck_platform.bin"), strict=True):
        image = manifest["files"][name]
        _require(hi <= layout.PRESERVED and hi - layout.SECTOR < lo + image["bytes"] <= hi,
                 "manifest")
        plan.append((lo, hi - lo, image["bytes"], image["sha256"]))
    plan.append((layout.COMBINED, 64, 64, manifest["marker"]))
    return plan


def _check_fd(fd, node):
    st = os.fstat(fd)
    _require(stat.S_ISCHR(st.st_mode) and (st.st_dev, st.st_ino, st.st_rdev)
             == (node.filesystem, node.inode, node.device), "bridge")


def _pin(stack, node):
    fd = os.open(node.path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    stack.callback(os.close, fd)
    _check_fd(fd, node)
    return fd


def _tty(before, path):
    bridge = (target.BUS / before.serial_port).resolve(strict=True)
    tty = _TTY / path.name
    _require(bridge.name == before.serial_port and
             (target._field(bridge, "idVendor"), target._field(bridge, "idProduct"))
             == ESP32S3.bridge.sysfs and target._usb_node(bridge) == before._bridge and
             (tty / "device").resolve(strict=True).parent == bridge, "bridge")
    return target._node(path, tty)


def _route(before):
    """Allow an unrelated UART only by binding exclusively to the approved one."""
    found = None
    for item in target.BUS.iterdir():
        if ":" in item.name:
            continue
        pair = target._field(item, "idVendor"), target._field(item, "idProduct")
        _require(all(re.fullmatch("[0-9a-f]{4}", s) for s in pair)
                 and pair[0] != "1050" and pair not in target._REFERENCE)
        if item.name == before.native_port:
            _require(pair in (_ROM, target._SHARED))
            found = pair
        else:
            _require(pair not in (_ROM, target._SHARED))
    return found


def _paired(before, mac):
    usb = (target.BUS / before.native_port).resolve(strict=True)
    _require(usb.name == before.native_port)
    serial = target._field(usb, "serial")
    _require(re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", serial)
             and compare_digest(serial.upper(), mac.hex(":").upper()))
    node = target._usb_node(usb)
    _require(node != before._native and node != before._bridge)
    return node


def _wait(before, bridge, mac=None):
    until = monotonic() + 15
    while monotonic() < until:
        bridge()
        pair = _route(before)
        if mac is not None and pair == _ROM:
            try:
                return _paired(before, mac)
            except FileNotFoundError:
                # The ROM USBFS node can appear after its USB descriptors.
                pass
        if mac is None and pair == target._SHARED:
            # sysfs can precede the HID interface and /dev/hidraw node.
            try:
                after = target.Binding.capture(before.native_port, before.serial_port)
            except target.TargetError:
                pass
            else:
                _require(after._bridge == before._bridge and after._native != before._native
                         and after._hid != before._hid, "restart")
                # A new HID or USBFS node can precede its seat ACL. Once a
                # candidate exists, wait only for permissions on that binding.
                while monotonic() < until:
                    bridge()
                    hid = after.guard()
                    if all(os.access(node, os.R_OK | os.W_OK) for node in (after.node, hid)):
                        after.check()
                        return after
                    sleep(0.1)
                raise _Stop("restart")
        sleep(0.1)
    raise _Stop("restart")


def _images(read, plan, guard):
    for offset, size, used, expected in plan:
        digest = sha256()
        for pos in range(0, size, layout.SECTOR):
            guard()
            length = min(layout.SECTOR, size - pos)
            block = read(offset + pos, length)
            guard()
            _require(type(block) is bytes and len(block) == length, "readback")
            count = min(used - pos, length)
            _require(block[count:] == b"\xff" * (length - count), "padding")
            digest.update(block[:count])
        _require(digest.hexdigest() == expected, "readback")


def _dependencies():
    import esptool
    from esptool.targets.esp32s3 import ESP32S3ROM
    from esptool.reset import HardReset, UnixTightReset

    _require(esptool.__version__ == "5.7.0" and not esptool.loader.cfg, "dependency")
    return esptool, ESP32S3ROM, UnixTightReset, HardReset


def _run(before, serial, rom_digest, cancelled):
    _require(type(before) is target.Binding and type(serial) is str and
             ESP32S3.valid_bridge_node(serial) and type(rom_digest) is bytes and
             len(rom_digest) == 32 and callable(cancelled))
    _require(os.geteuid() and resource.getrlimit(resource.RLIMIT_CORE)[0] == 0, "host")
    path = Path(serial)
    _require(cancelled() is False, "cancelled")
    before.check()
    tty = _tty(before, path)
    plan = _plan()
    api, loader, enter, reset = _dependencies()

    def bridge():
        _require(cancelled() is False, "cancelled")
        _require(_tty(before, path) == tty, "bridge")

    with ExitStack() as stack:
        _pin(stack, before._bridge)
        fd = _pin(stack, tty)
        port = api.serial.Serial(port=None, baudrate=115200, exclusive=True)
        port.port = f"/proc/self/fd/{fd}"
        port.dtr = port.rts = False
        _require(_route(before) == target._SHARED)
        before.check()
        bridge()
        with port:
            _check_fd(port.fileno(), tty)
            bridge()
            before.check()
            esp = loader(port)
            _require(esp.get_usb_vid_pid() == (ESP32S3.bridge.vendor, ESP32S3.bridge.product),
                     "bridge")
            bridge()
            try:
                # Call reset() directly. The retry wrapper can reopen a port.
                enter(port).reset()
                esp.connect(mode="no-reset", attempts=1, warnings=False)
                bridge()
                _require(not esp.IS_STUB and not esp.sync_stub_detected
                         and not esp.secure_download_mode and esp.get_chip_id() == ESP32S3.rom_id
                         and esp.get_chip_revision() == 2, "chip")
                info = esp.get_security_info()
                _require(info["flags"] == 0 and info["flash_crypt_cnt"] == 0 and
                         esp.get_secure_boot_enabled() == 0 and
                         esp.get_flash_encryption_enabled() is False, "protection")
                mac = bytes(esp.read_mac())
                _require(len(mac) == 6 and len(set(mac)) > 1 and compare_digest(
                    sha256(mac.hex().upper().encode("ascii")).digest(), rom_digest))
                rom = _wait(before, bridge, mac)

                def guard():
                    bridge()
                    _check_fd(port.fileno(), tty)
                    _require(_route(before) == _ROM and _paired(before, mac) == rom)

                guard()
                esp.flash_spi_attach(0)
                _require(api.detect_flash_size(esp) == ESP32S3.physical_flash, "geometry")
                # SPI_SET_PARAMS changes the ROM's volatile geometry only.
                esp.flash_set_parameters(16 * layout.MIB)
                esp.change_baud(460800)
                _images(esp.read_flash, plan, guard)
            finally:
                # Pulse EN on the original open bridge even after cancellation.
                port.dtr = False
                reset(port).reset()
        return _wait(before, bridge)


def verify(before, serial, rom_digest, cancelled):
    """Return a fresh Binding on success. Never reuse 'before', even on error."""
    try:
        with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
            return _run(before, serial, rom_digest, cancelled)
    except _Stop as error:
        reason = str(error)
    except Exception:
        reason = "comparison"
    raise CompareError(reason)
