# SPDX-License-Identifier: MPL-2.0
"""Build a non-enumerating S3 integration probe twice. No device operations."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "combined"))
import measure
from measure import base, inputs
from audit import audit

LOCAL = (
    "build.sh", "crypto.cmake", "minimal.h", "dispatch.c", "test_dispatch.c",
    "idf/main/CMakeLists.txt", "idf/main/main.c", "idf/CMakeLists.txt", "idf/sdkconfig.defaults",
    "worker/worker.h", "worker/worker.c", "worker/test_worker.c",
    "platform/platform.c", "platform/esp.c", "platform/backend.h", "platform/platform.h",
    "platform/psa_config.h", "platform/tests.c", "policy/test_policy.c",
    "policy/core.patch", "harness.patch", "memory.patch",
)


def stage(core, deps, dest):
    measure.stage(core.resolve(strict=True), deps.resolve(strict=True), dest)
    # Phase C supplies the verified Core, crypto, OATH counter change, native
    # fixture and wheels. Replace its measurement-only top-level files.
    for path in ("build.sh", "platform.h", "canokey-crypto/CMakeLists.txt"):
        (dest / path).unlink()
    for path in LOCAL:
        base.copy_input(HERE, dest, path)
    (dest / "crypto.cmake").rename(dest / "canokey-crypto/CMakeLists.txt")
    (dest / "policy/test_policy.c").rename(dest / "test_policy.c")
    base.copy_input(HERE.parent / "oath", dest / "idf", "partitions.csv")
    for patch in ("policy/core.patch", "harness.patch", "memory.patch"):
        subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", patch],
                       check=True, cwd=dest)
    return inputs.digest(dest)


def compile_project(dest):
    subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none",
                    "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                    "--mount", f"type=bind,src={dest},dst=/work", "-w", "/work",
                    base.IMAGE, "bash", "build.sh"], check=True, timeout=600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("dependencies", type=Path)
    args = parser.parse_args()
    expected = base.read_json(HERE / "expected.json")
    for run in (1, 2):
        with tempfile.TemporaryDirectory(prefix="s3-platform-", dir="/tmp") as path:
            dest = Path(path)
            digest = stage(args.core, args.dependencies, dest)
            base.require(digest == expected["inputs"], "unreviewed inputs")
            compile_project(dest)
            result = audit(dest, digest)
            base.require(result == expected, "integration measurements changed")
            print("Offline run", run, "matched the reviewed input, build and resource limits.")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
