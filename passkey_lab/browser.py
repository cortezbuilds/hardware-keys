"""Supervised localhost browser run with a disposable, initially empty authenticator."""

import argparse
import os
import resource
import sys
from threading import Thread

from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
from fido2.hid import CtapHidDevice, linux

from device_profiles import FIDO, UsbId

from .__main__ import pin
from .resident import check_store
from .rp import LocalServer, require
from .target import Target


def store(target, ask, lab=None, *, delete=False):
    """Check only the bound HID interface. Never send the PIN through HTTP."""
    def guard():
        target.guard(target.path)

    guard()
    descriptor = linux.get_descriptor(target.path)
    require(UsbId(descriptor.vid, descriptor.pid) == FIDO.adapter.usb)
    guard()
    with CtapHidDevice(descriptor, linux.open_connection(descriptor)) as device:
        ctap = Ctap2(device)
        require(ctap.info.options.get("clientPin") and ctap.info.options.get("credMgmt"))
        client = ClientPin(ctap)
        require(client.get_pin_retries()[0] == FIDO.adapter.pin_retries)
        guard()
        value = ask()
        try:
            require(value.isdigit() and 6 <= len(value) <= 63)
            guard()
            token = client.get_pin_token(value.decode("ascii"), ClientPin.PERMISSION.CREDENTIAL_MGMT)
        finally:
            value[:] = bytes(len(value))
        guard()
        manager = CredentialManagement(ctap, client.protocol, token)
        result = check_store(manager, lab, delete=delete, guard=guard)
        require(client.get_pin_retries()[0] == FIDO.adapter.pin_retries)
    guard()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-port", required=True)
    parser.add_argument("--hid", required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    require(sys.stdin.isatty())
    target = Target.select(args.backup_port, args.hid)

    def ask():
        return pin("Disposable FIDO board PIN: ")

    def guard():
        target.guard(target.path)

    require(store(target, ask) == 0)
    with LocalServer(guard=guard) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            print("Empty resident store confirmed. Open in a fresh browser profile.", server.lab.origin)
            input("Register and sign in without a username, then press Enter. ")
            require(server.lab.logins and server.lab.pending is None)
            guard()
            if input("Type DELETE to remove only this verified test credential. ") != "DELETE":
                print("No deletion requested. The test credential may remain on the device.")
                return
            require(store(target, ask, server.lab, delete=True) == 0)
            print("Matching credential deleted. Resident store empty.")
            count = server.lab.logins
            input("Try signing in again in the browser, then press Enter to stop. ")
            guard()
            require(server.lab.logins == count)
            print("No additional verified login recorded.")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt):
        sys.exit("Stopped. Check the device, retries and resident store before continuing.")
