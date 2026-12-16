# SPDX-License-Identifier: MPL-2.0
"""Reproduce the combined lab twice offline. No device discovery or installation."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "composite"))
import verify as composite
from marker import marker

base = composite.base
LOCAL = ("build.sh", "volume.c", "volume.h", "resident.c", "ctap_lab.h", "rp.patch", "barrier.patch",
         "tests/nor.c", "tests/nor.h", "tests/esp_app_desc.h", "tests/esp_partition.h",
         "tests/session.c", "tests/test_volume.c")
REPLACE = ("idf/main/main.c", "idf/main/CMakeLists.txt", "idf/partitions.csv", "idf/sdkconfig.defaults")
PATCHES = ("control.patch", "peers.patch", "ctap.patch")


def stage(core, deps, usb, dest):
    previous = base.read_json(composite.HERE / "expected.json")
    base.require(composite.stage(core, deps, usb, dest) == previous["inputs"], "changed composite inputs")
    (dest / "build.sh").unlink()
    for path in LOCAL + REPLACE:
        if path in REPLACE:
            (dest / path).unlink()
        base.copy_input(HERE, dest, path)
    for patch in PATCHES:
        base.copy_input(HERE.parent / "storage", dest, patch)
    for patch in (*PATCHES, "rp.patch", "barrier.patch"):
        subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", patch],
                       check=True, cwd=dest)
    return composite.inputs.digest(dest)


def inspect(root, digest):
    data = composite.audit(root, digest, composite=True, device=True)
    build = root / "idf/build"
    permit = marker((build / "ck_platform.bin").read_bytes(), (build / "ck_platform.elf").read_bytes())
    data["marker"] = hashlib.sha256(permit).hexdigest()
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("core", "dependencies", "components", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    expected = base.read_json(HERE / "expected.json")
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    for run in ("one", "two"):
        tree = output / run
        tree.mkdir(mode=0o700)
        digest = stage(args.core, args.dependencies, args.components, tree)
        base.require(digest == expected["inputs"], "unreviewed inputs")
        composite.platform.compile_project(tree)
        base.require(inspect(tree, digest) == expected, "combined lab build differs")
        print("Verified", run, "including inputs, map, RAM, images and first-install marker.")


if __name__ == "__main__":
    main()
