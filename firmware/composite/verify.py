# SPDX-License-Identifier: MPL-2.0
"""Offline full-speed composite simulation and non-enumerating S3 link probe."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "integration"))
import check as platform
from audit import audit
from check import base, inputs
sys.path.insert(0, str(HERE.parent / "oath"))
from build_lab import stage_usb

PATCHES = ("identity.patch", "presence.patch", "diagnostics.patch", "hid.patch", "binding.patch")
LOCAL = ("build.sh", "usb.c", "usb.h", "tusb_config.h", "mux.c", "mux.h", "presence.c",
         "presence.h", "test_identity.c", "test_mux.c", "test_presence.c", "test_transport.c")


def stage(core, deps, components, dest):
    previous = base.read_json(platform.HERE / "expected.json")
    base.require(platform.stage(core, deps, dest) == previous["inputs"], "changed platform inputs")
    stage_usb(components.resolve(strict=True), dest)
    (dest / "build.sh").unlink()
    for path in LOCAL + PATCHES:
        base.copy_input(HERE, dest, path)
    for patch in PATCHES:
        subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", patch],
                       check=True, cwd=dest)
    return inputs.digest(dest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("dependencies", type=Path)
    parser.add_argument("components", type=Path)
    args = parser.parse_args()
    expected = base.read_json(HERE / "expected.json")
    for run in (1, 2):
        with tempfile.TemporaryDirectory(prefix="s3-composite-", dir="/tmp") as path:
            dest = Path(path)
            digest = stage(args.core, args.dependencies, args.components, dest)
            base.require(digest == expected["inputs"], "unreviewed inputs")
            platform.compile_project(dest)
            result = audit(dest, digest, composite=True)
            base.require(result == expected, "composite measurements changed")
            print("Offline run", run, "matched inputs, compiler plans, map, images and limits.")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
