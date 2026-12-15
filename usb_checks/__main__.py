"""Lead-only hardware CLI. Unit tests use synthetic I/O exclusively."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

from device_profiles import OPENPGP, UsbId, valid_devnum, valid_port

from . import (CheckFailed, STANDARD, WEB, check_descriptors, require,
               select_openpgp, slot_status)
from . import middleware


def devices():
    import usb.core

    identity = OPENPGP.adapter.usb
    found = list(usb.core.find(find_all=True, idVendor=identity.vendor, idProduct=identity.product))
    require(len(found) <= 1, "multiple_targets")
    return found


@contextmanager
def target(port, *, profile=OPENPGP):
    require(profile == OPENPGP and profile.supports("openpgp"), "unsupported_profile")
    require(valid_port(port), "wrong_usb_port")
    import usb.util

    found = devices()
    require(found, "missing_target")
    dev = found[0]
    try:
        require(UsbId(dev.idVendor, dev.idProduct) == profile.adapter.usb, "invalid_usb_identity")
        topology = f"{dev.bus}-" + ".".join(map(str, dev.port_numbers or ()))
        require(topology == port, "wrong_usb_port")
        check_descriptors(dev.get_active_configuration())
        require(valid_devnum(str(dev.address)) and profile.adapter.valid_serial(dev.serial_number),
                "invalid_usb_identity")
        yield dev
    finally:
        # PyUSB releases all claimed interfaces even if the second claim,
        # a transfer or a validation inside this block fails.
        usb.util.dispose_resources(dev)


def wait_for(predicate, seconds, reason):
    deadline = time.monotonic() + seconds
    while not predicate():
        require(time.monotonic() < deadline, reason)
        time.sleep(0.2)


def reconnect(pcsc=False):
    print("Unplug only the board's native USB cable. Wait for the next prompt.",
          file=sys.stderr, flush=True)
    wait_for(lambda: not devices(), 120, "unplug_timeout")
    if pcsc:
        wait_for(lambda: not middleware.readers(), 10, "pcsc_not_removed")
    print("Reconnect native USB to the same port.", file=sys.stderr, flush=True)
    wait_for(devices, 120, "reconnect_timeout")
    time.sleep(1)  # let udev finish applying device-specific permissions
    if pcsc:
        wait_for(middleware.readers, 10, "pcsc_not_discovered")


def emit(gate, status, **evidence):
    print(json.dumps({"gate": gate, "mode": "hardware", "status": status,
                      "evidence": evidence}), flush=True)


def run(phase, port, home):
    gate = "M05" if phase == "raw" else "M08"
    try:
        middleware.check_home(home)
        binding = home.parent / "m07-usb.sha256"
        with target(port) as dev:
            serial = dev.serial_number
            identity = f"{port}/{serial}".encode("ascii")
        if phase == "raw":
            import usb.util

            require(not binding.exists(), "use_fresh_run_directory")
            reconnect()
            with target(port) as dev:
                require(dev.serial_number == serial, "changed_target")
                emit(gate, "pass", reconnected=True, ccid_bulk=["01", "81"],
                     interrupt_in="82", web_bulk=["03", "83"], libusb_errors=0)
                gate = "M06"
                for itf in (STANDARD, WEB):
                    usb.util.claim_interface(dev, itf)
                emit(gate, "pass", **slot_status(dev))
                gate = "M07"
                result = select_openpgp(dev)
            middleware.save_digest(binding, identity)
            emit(gate, "pass", handles_released=True, **result)
        else:
            require(binding.is_file() and not binding.is_symlink() and
                    binding.read_text().strip() == hashlib.sha256(identity).hexdigest(),
                    "raw_binding_mismatch")
            reader = middleware.probe_card()
            reconnect(pcsc=True)
            with target(port) as dev:
                require(dev.serial_number == serial, "changed_target")
            require(reader == middleware.probe_card(), "pcsc_reader_changed")
            emit(gate, "pass", reconnected=True, same_reader=True, atr_matches=True)
            gate = "M09"
            emit(gate, "pass", **middleware.discover(home, reader, serial))
        return 0
    except CheckFailed as error:
        emit(gate, "fail", reason=str(error))
    except ImportError:
        emit(gate, "blocked", reason="missing_dependency")
    except subprocess.SubprocessError:
        emit(gate, "fail", reason="gpg_command_failed")
    except (Exception, KeyboardInterrupt) as error:
        # Never echo third-party exceptions, subprocess output or reader names.
        if type(error).__module__.startswith("usb."):
            emit(gate, "fail", reason="usb_transport", libusb_errno=getattr(error, "errno", None))
        else:
            emit(gate, "blocked", reason="host_or_middleware_error")
    return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("raw", "middleware"))
    parser.add_argument("--port", required=True, help="M02 native Linux USB topology")
    parser.add_argument("--home", required=True, type=Path, help="new private GnuPG home")
    args = parser.parse_args()
    sys.exit(run(args.phase, args.port, args.home))
