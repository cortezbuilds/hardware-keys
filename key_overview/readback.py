"""Compare a simulated application with the designated lab board, without flashing."""

from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from device_profiles import OPENPGP, valid_devnum, valid_port

from . import firmware as fw

BUS = Path("/sys/bus/usb/devices")
TTY = Path("/sys/class/tty")
PARTS = (
    (0, 22480, "50d7ac8fdd8ebe411aa4a173736834cdb5fd97c18390d91874cca9b264a32a18"),
    (0x8000, 3072, "477e4a5053a75f3528aacbf9e6951ee61f5fec4b6fc58656c7102076192c5953"),
)
ERRORS = ("bridge", "target", "layout", "installed", "restart", "dependency", "serial",
          "file", "size", "header", "digest", "readback")


def require(ok, code="target"):
    if not ok:
        raise fw.FirmwareError(code)


def devices(vendor, product):
    return [p for p in BUS.iterdir() if (p / "idVendor").is_file()
            and (p / "idVendor").read_text().strip() == vendor
            and (p / "idProduct").read_text().strip() == product]


def bridge(serial):
    """Require an explicit local device node and the only supported USB bridge."""
    require(OPENPGP.board.valid_bridge_node(serial), "bridge")
    adapters = devices(*OPENPGP.board.bridge.sysfs)
    require(len(adapters) == 1, "bridge")
    path = Path(serial)
    node = path.lstat()
    tty = TTY / path.name
    require(stat.S_ISCHR(node.st_mode) and os.access(path, os.R_OK | os.W_OK)
            and (tty / "device").resolve(strict=True).parent == adapters[0].resolve(strict=True)
            and (tty / "dev").read_text().strip() ==
            f"{os.major(node.st_rdev)}:{os.minor(node.st_rdev)}", "bridge")
    return [adapters[0].name, (adapters[0] / "devnum").read_text().strip(), node.st_ino]


def native():
    devices_now = devices(*OPENPGP.adapter.usb.sysfs)
    if not devices_now:
        return None
    require(len(devices_now) == 1)
    device = devices_now[0]
    serial = (device / "serial").read_text().strip()
    number = (device / "devnum").read_text().strip()
    require(valid_port(device.name) and valid_devnum(number) and OPENPGP.adapter.valid_serial(serial))
    return [device.name, number, serial]


def _wait(present):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        found = native()
        if bool(found) == present:
            return found
        time.sleep(0.1)
    raise fw.FirmwareError("restart")


def _compare_rom(esp, api, serial, adapter, before):
    """Read the three public images only. No stub, key partition or write command."""
    try:
        esp.connect(attempts=1, warnings=False)
        _wait(False)
        require(bridge(serial) == adapter, "bridge")
        require(esp.get_chip_id() == OPENPGP.board.rom_id and not esp.secure_download_mode
                and not esp.sync_stub_detected and not esp.get_secure_boot_enabled()
                and not esp.get_flash_encryption_enabled())
        mac = bytes(esp.read_mac())
        require(OPENPGP.adapter.matches_mac(before[2], mac))
        api.attach_flash(esp)
        require(api.detect_flash_size(esp) == OPENPGP.board.physical_flash, "layout")
        esp.change_baud(460800)
        for offset, size, digest in (*PARTS, (fw.OFFSET, fw.SIZE, fw.DIGEST)):
            require(native() is None and bridge(serial) == adapter)
            block = api.read_flash(esp, offset, size, flash_size=OPENPGP.board.physical_flash,
                                   no_progress=True)
            require(len(block) == size and sha256(block).hexdigest() == digest,
                    "installed" if offset == fw.OFFSET else "layout")
    finally:
        # The S3 override touches chip registers even if identification failed.
        # This lab uses a WCH bridge wired for a plain RTS reset.
        api.ESPLoader.hard_reset(esp)


def _run(path, serial, adapter, before):
    require(OPENPGP.supports("firmware-compare"))
    # Reopen the selection and repeat the simulation before any serial I/O.
    fw.simulate(fw.verify(Path(path), fw.TARGET), fw.TARGET)
    import esptool
    from esptool.targets.esp32s3 import ESP32S3ROM

    require(esptool.__version__ == "5.7.0", "dependency")
    require(bridge(serial) == adapter and native() == before and before)
    with ESP32S3ROM(serial) as esp:
        _compare_rom(esp, esptool, serial, adapter, before)
    after = _wait(True)
    require(bridge(serial) == adapter and before[0] == after[0]
            and before[1] != after[1] and before[2] == after[2], "restart")


def compare(target, path, serial):
    from . import provision

    require(target.profile == OPENPGP and target.profile.supports("firmware-compare")
            and target.chip == fw.TARGET)
    provision.recheck(target)
    try:
        adapter = bridge(serial)
        before = native()
        require(before and before[:2] == [target.port, target.devnum])
    except OSError:
        raise fw.FirmwareError("bridge") from None
    # Keep esptool output and errors out of the GUI and terminal. Let the worker
    # finish its reset even on a mismatch. Only fixed exit codes cross back.
    result = subprocess.run(
        [sys.executable, "-B", "-m", "key_overview.readback"],
        input=json.dumps([str(path), serial, adapter, before]).encode(),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        index = result.returncode - 10
        raise fw.FirmwareError(ERRORS[index] if 0 <= index < len(ERRORS) else "serial")
    after = native()
    require(after and after[0] == before[0] and after[1] != before[1]
            and after[2] == before[2] and bridge(serial) == adapter, "restart")
    # PC/SC can discover a new USB enumeration slightly after sysfs.
    for _ in range(20):
        try:
            restored = provision.inspect_target(after[0], after[1])
        except provision.ProvisionError as error:
            if error.code != "target":
                raise
            time.sleep(0.25)
            continue
        require(target.same_card(restored), "restart")
        return
    raise fw.FirmwareError("restart")


if __name__ == "__main__":
    try:
        _run(*json.load(sys.stdin.buffer))
    except ImportError:
        sys.exit(10 + ERRORS.index("dependency"))
    except fw.FirmwareError as error:
        sys.exit(10 + ERRORS.index(error.code))
    except Exception:
        sys.exit(10 + ERRORS.index("serial"))
