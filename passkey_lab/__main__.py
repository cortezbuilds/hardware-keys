"""Supervised two-board recovery run. No firmware, PIN changes or enrollment outside RAM."""

import argparse
from getpass import getpass
import os
from pathlib import Path
import resource
import sys
import tempfile
import warnings

from cryptography.hazmat.primitives import hashes

from acceptance.isolation import private
from git_signing.card import public_keys, sandbox
from piv_lab.board import board, pin_ready, SLOT_ID
from piv_lab.flow import inspect, KEY_TYPE
from .backup import Backup
from .recovery import Recovery, RecoveryError
from .rp import require
from .target import Target


def pin(label):
    require(sys.stdin.isatty() and "FIDO_DEBUG" not in os.environ)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        return bytearray(getpass(label), "ascii")


def primary(port, certificate, directory, ask):
    """Check the existing M1 references and N07 certificate before every signature."""
    private(certificate)
    private(directory, True)
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        expected, _ = public_keys(sandbox(Path(tmp) / "verify", public_only=True),
                                  certificate.read_bytes())
    with board(port, expected) as piv:
        public, _, _ = inspect(piv, directory)

    def sign(challenge):
        with board(port, expected) as piv:
            require(inspect(piv, directory)[0] == public)
            value = ask()
            try:
                require(value.isdigit() and 6 <= len(value) <= 8)
                piv.verify_pin(value.decode("ascii"))
            finally:
                value[:] = bytes(len(value))
            signature = piv.sign(SLOT_ID, KEY_TYPE.ECCP256, challenge, hashes.SHA256())
            pin_ready(piv)
            return signature

    return public, sign


def require_loss(port):
    """The enrollment path already verified this USB port against the card."""
    from usb_checks.__main__ import devices

    require(not (Path("/sys/bus/usb/devices") / port).exists() and not devices())


def check_denied(service, reason):
    def forbidden(_):
        raise RuntimeError()

    try:
        service.login_primary(forbidden)
    except RecoveryError as exc:
        require(str(exc) == reason)
    else:
        raise ValueError("unexpected-primary-login")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary-port", required=True)
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--piv-directory", type=Path, required=True)
    parser.add_argument("--backup-port", required=True)
    parser.add_argument("--hid", required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    require(sys.stdin.isatty() and args.primary_port != args.backup_port)
    target = Target.select(args.backup_port, args.hid)
    public, sign = primary(args.primary_port, args.certificate, args.piv_directory,
                           lambda: pin("Primary PIV PIN: "))
    origin = "http://localhost:8000"
    service = Recovery(public, origin)
    backup = Backup(target, origin, lambda: pin("Backup FIDO PIN, then press BOOT: "))
    service.enroll_primary(sign)
    key = backup.enroll()
    service.login_primary(sign)
    service.enroll_backup(key, backup.prove)
    print("Both identities proved possession.")
    input("Unplug primary native USB only, then press Enter. ")
    require_loss(args.primary_port)
    service.mark_lost()
    check_denied(service, "primary-absent")
    service.recover(backup.prove)
    require_loss(args.primary_port)
    check_denied(service, "primary-revoked")
    service.login_backup(backup.prove)
    require(service.revoked and backup.lab.logins == 3)
    print("Recovery and fresh backup login verified. Primary revoked in this session.")


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt):
        sys.exit("Stopped. Inspect device identity, retries and current state before continuing.")
