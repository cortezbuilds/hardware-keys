# SPDX-License-Identifier: MPL-2.0
"""Build a synthetic ESP32-S3 probe in a disposable, offline QEMU container."""
import argparse
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SDK = "espressif/idf@sha256:00e94c6ff8bc1f7bd22b234ff43db3f3056cb33dedac6819df9fbedbcb5c6ebb"
CHECKSUM = "0eecb2a34a5586c0e59110f77b9343b7b336e82fdb0e1a30e1dc1bab8a547e35"
MODES = ("signed", "encrypted", "combined")
COMMAND = (
    "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
    "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none",
    "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1280m,mode=1777", "--user", "1000:1000",
    "--pids-limit", "256", "--cpus=6", "--ulimit", "core=0", "-e", "HOME=/tmp",
    "-e", "IDF_TARGET=esp32s3", "-e", "PYTHONDONTWRITEBYTECODE=1", "-w", "/tmp",
    "-i", SDK, "timeout", "-k", "10", "1050", "python3", "-B", "-",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("--comparison", action="store_true", help="read pinned emulator on stdin")
    options = parser.parse_args()
    mode = options.mode
    archive = ""
    if options.comparison:
        raw = sys.stdin.buffer.read(15619397)
        if len(raw) != 15619396 or sha256(raw).hexdigest() != CHECKSUM:
            sys.exit("Unrecognized comparison emulator.")
        archive = b64encode(raw).decode("ascii")
    program = (HERE / "guest.py").read_text()
    source = (HERE / "probe.c").read_text()
    program += f"\nexercise({source!r}, {mode!r}, {archive!r})\nprint('HK36 finished')\n"
    try:
        proc = subprocess.run(COMMAND, input=program.encode(), capture_output=True, timeout=1100)
    except (OSError, subprocess.TimeoutExpired):
        sys.exit("Emulator invocation failed. Check the local SDK container.")
    cases = {21: "loader stop", 22: "boot verification refused", 23: "application checksum refusal"}
    marker = f"HK36 restart {proc.returncode}".encode()
    if (mode != "signed" and proc.returncode in cases
            and proc.stdout.splitlines()[-1:] == [marker]):
        print(f"UNRESOLVED. Encryption pass finished. Virtual restart reported {cases[proc.returncode]}.")
        return 2
    if proc.returncode != 0 or proc.stdout.splitlines()[-1:] != [b"HK36 finished"]:
        sys.exit("Emulator check failed. No hardware fallback.")
    if mode != "encrypted":
        print("Signed slot trial, interrupted rollback, confirmation and restart passed.")
        print("Changed image, unrelated signer and downgrade refused. Older slot erased.")
    if mode != "signed":
        print("Encrypted restart and synthetic storage checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
