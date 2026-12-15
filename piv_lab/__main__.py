"""Lead-only, single-board PIV run. See README before running provision."""

import argparse
import os
from pathlib import Path
import resource
import stat
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from yubikit.core.smartcard import ApduError

from acceptance.isolation import Stop, private, require
from acceptance.session import attached
from git_signing.card import public_keys, sandbox
from usb_checks import middleware
from .board import board, check_free, pin_ready
from .flow import challenge, inspect, provision
from .opensc import Session


def pin():
    require(stat.S_ISFIFO(os.fstat(3).st_mode), "pin-pipe-required")
    with os.fdopen(3, "rb") as stream:
        value = stream.read(9)
    require(6 <= len(value) <= 8 and value.isdigit(), "invalid-pin-input")
    return value


def external(key, data, signature, work):
    (work / "public.pem").write_bytes(
        key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    (work / "sig").write_bytes(signature)
    for message, code in ((data, 0), (data + b"x", 1)):
        result = subprocess.run(
            ["/usr/bin/openssl", "dgst", "-sha256", "-verify", "public.pem",
             "-signature", "sig"], cwd=work, input=message, capture_output=True,
            env={"PATH": "/usr/bin"}, timeout=10)
        require(result.returncode == code and
                (b"Verified OK" if code == 0 else b"Verification failure") in result.stdout,
                "openssl-verify")


def pkcs11(module, key, leaf, work):
    native, bridge = attached()
    require(native and bridge and sys.stdin.isatty(), "need-both-cables-and-terminal")
    config = work / "opensc.conf"
    config.write_text("""app default {
    card_drivers = PIV-II;
    framework pkcs15 {
        use_file_caching = false;
        use_pin_caching = false;
    }
}
""")
    os.environ.update(HOME=str(work), OPENSC_CONF=str(config), XDG_CACHE_HOME=str(work))
    middleware.only_reader(middleware.readers())
    with Session(module, leaf, pin) as token:
        require(attached() == (native, bridge), "usb-changed")
        middleware.only_reader(middleware.readers())
        data, signature = token.sign()
        external(key, data, signature, work)
        print("OpenSC signature verified. Tamper rejected. Remove native USB only.", flush=True)
        require(input("Press Enter after removal. ") == "", "cancelled")
        require(attached() == ([], bridge) and not middleware.readers(), "still-connected")
        token.check_removed()
        require(attached() == ([], bridge) and not middleware.readers(), "unexpected-return")
    print("No token. Original signing session unavailable.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("empty", "provision", "inspect", "sign", "opensc"))
    parser.add_argument("port")
    parser.add_argument("certificate", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--module", type=Path)
    args = parser.parse_args()
    require((args.step == "opensc") == bool(args.module), "check-module-option")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    private(args.directory, True)
    private(args.certificate)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="piv-lab-") as tmp:
        work = Path(tmp)
        expected, _ = public_keys(sandbox(work / "verify", public_only=True),
                                  args.certificate.read_bytes())
        with board(args.port, expected) as piv:
            if args.step == "empty":
                pin_ready(piv)
                check_free(piv)
                print("Empty PIV signing slot.")
                return
            if args.step == "provision":
                provision(piv, args.directory)
            key, leaf, expiry = inspect(piv, args.directory)
            print("9C certificate matches. Valid until", expiry, flush=True)
            if args.step == "sign":
                challenge(piv, key, pin)
                print("PIV signature verified. Tamper rejected.")
        if args.step == "opensc":
            pkcs11(args.module, key, leaf, work)


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit(str(exc))
    except ApduError as exc:
        sys.exit(f"card-status-{exc.sw:04x}")
    except Exception as exc:
        sys.exit(f"stopped-{type(exc).__name__}")
