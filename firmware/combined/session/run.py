# SPDX-License-Identifier: MPL-2.0
"""Offline native CCID and CTAPHID session checks with synthetic applet handlers."""

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import inputs

UNITS = (
    "src/apdu.c", "src/applets.c", "src/device.c", "src/pke.c",
    "applets/ctap/ctap-apdu.c",
    "interfaces/USB/class/ccid/ccid.c", "interfaces/USB/class/ctaphid/ctaphid.c",
)
INCLUDES = (
    HERE / "include", ".", "include", "canokey-crypto/include", "littlefs",
    "tinycbor/src", "applets/ctap", "interfaces/USB/class/ccid", "interfaces/USB/class/ctaphid",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path, help="pinned local Core checkout")
    parser.add_argument("--sanitize", action="store_true", help="enable address and UB sanitizers")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ck-session-") as tmp:
        work = Path(tmp) / "core"
        inputs.stage(args.core.resolve(strict=True), work)
        subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error",
                        HERE / "response.patch"], cwd=work, check=True)
        cc = [
            "cc", "-std=c11", "-O2", "-Wall", "-Werror",
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-DENABLE_IFACE_CCID=1", "-DENABLE_IFACE_CTAPHID=1",
            "-DENABLE_IFACE_WEBUSB=0", "-DENABLE_IFACE_KBDHID=0",
            "-DENABLE_NFC=0", "-DENABLE_APPLET_NDEF=0", "-DENABLE_PASS=0",
            *(f"-I{path}" for path in INCLUDES),
        ]
        if args.sanitize:
            cc += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
        subprocess.run([*cc, *UNITS, HERE / "test_session.c", "-o", "test_session"],
                       cwd=work, check=True)
        # Each scenario starts with fresh static state in Core and the fixture.
        for scenario in ("presence", "chains", "fragments", "disconnect"):
            subprocess.run(["./test_session", scenario], cwd=work, check=True, timeout=10)
    print("Native CCID and CTAPHID session simulation passed. Mock applets, no hardware.")


if __name__ == "__main__":
    main()
