# SPDX-License-Identifier: MPL-2.0
"""Build a Linux-only storage and administration simulation from the pinned composite tree."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "composite"))
import verify as composite

PATCHES = ("control.patch", "peers.patch", "ctap.patch")
LOCAL = ("bank.c", "bank.h", "test_bank.c", "grant.c", "grant.h", "test_grant.c",
         "store.c", "store.h", "otp.c", "otp.h", "peers.c", "peers.h", "ctap_lab.c",
         "ctap_lab.h", "link.c", "matrix.c", "build.sh")


def stage(core, deps, components, dest):
    expected = composite.base.read_json(composite.HERE / "expected.json")
    composite.base.require(composite.stage(core, deps, components, dest) == expected["inputs"],
                           "unreviewed composite inputs")
    (dest / "build.sh").unlink()
    for path in LOCAL + PATCHES:
        composite.base.copy_input(HERE, dest, path)
    for patch in PATCHES:
        subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", patch],
                       check=True, cwd=dest)
    return composite.inputs.digest(dest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("dependencies", type=Path)
    parser.add_argument("components", type=Path)
    args = parser.parse_args()
    expected = (HERE / "inputs.sha256").read_text().strip()
    with tempfile.TemporaryDirectory(prefix="storage-lab-", dir="/tmp") as name:
        dest = Path(name)
        digest = stage(args.core, args.dependencies, args.components, dest)
        composite.base.require(digest == expected, "unreviewed storage inputs")
        composite.platform.compile_project(dest)
        composite.base.require(not list(dest.rglob("*.elf")) and not (dest / "idf/build").exists(),
                               "unexpected device build")


if __name__ == "__main__":
    main()
