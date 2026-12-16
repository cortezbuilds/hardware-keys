# SPDX-License-Identifier: MPL-2.0
"""Stage a pinned subset of Core for measurement. Exclude the top-level Core build."""
import hashlib
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import build as base

# Paths are relative to the locked checkouts in firmware/sources.json.
# Exclude the ST device stack, class bindings, optional transports and examples.
SELECT = {
    ".": ("LICENSE", "scripts/gen_ctap_get_info.py", "include/*.h", "src/*.c",
          "applets/admin/*.c", "applets/pass/*.c", "applets/oath/*.c",
          "applets/openpgp/*.[ch]", "applets/piv/*.[ch]", "applets/ctap/*.[ch]",
          "interfaces/USB/class/kbdhid/kbdhid.h",
          "interfaces/USB/class/ccid/ccid.[ch]", "interfaces/USB/class/ctaphid/ctaphid.[ch]"),
    "littlefs": ("LICENSE.md", "lfs.[ch]", "lfs_util.[ch]"),
    "tinycbor": ("LICENSE", "src/*.h", "src/cborparser.c", "src/cborencoder.c"),
    "canokey-crypto": ("LICENSE", "include/*.h", "src/*.[ch]", "src/*.inc"),
}
INPUT_DIGEST = "137d6de108a04360ac8a5d72669d3adef1684daaec01c58ab2d426c999083192"


def digest(root):
    h = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        base.require(not path.is_symlink(), "unexpected symlink")
        if not path.is_dir():
            base.require(path.is_file(), "not a regular input")
            h.update(path.relative_to(root).as_posix().encode() + b"\0")
            h.update(hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


def stage(core: Path, dest: Path):
    core = core.resolve(strict=True)
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    base.require(not any(dest.iterdir()), "need an empty directory")
    pins = base.read_json(HERE.parent / "sources.json")["repositories"]
    base.revisions(core, pins)
    for folder, globs in SELECT.items():
        repo = core / folder
        base.require(base.git(repo, "rev-parse", "HEAD") == pins[folder]["revision"], "wrong input")
        for pattern in globs:
            paths = [p for p in repo.glob(pattern) if p.is_file()]
            base.require(paths, "missing source")
            for path in paths:
                base.copy_input(repo, dest / folder, path.relative_to(repo))
    base.require(digest(dest) == INPUT_DIGEST, "unreviewed measurement inputs")
    oath = HERE.parent / "oath"
    subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error",
                    "--include=applets/oath/oath.c", str(oath / "counter.patch")], cwd=dest, check=True)
    patched = hashlib.sha256((dest / "applets/oath/oath.c").read_bytes()).hexdigest()
    base.require(patched == base.read_json(oath / "inputs.json")["patched_oath_sha256"], "OATH patch")
    (dest / "tinycbor-export.h").write_text("#define CBOR_API\n")
    (dest / "tinycbor-version.h").write_text(
        "#define TINYCBOR_VERSION_MAJOR 7\n#define TINYCBOR_VERSION_MINOR 0\n"
        "#define TINYCBOR_VERSION_PATCH 0\n")
    (dest / "firmware-version.h").write_text(
        "#pragma once\n#define FIRMWARE_VERSION 0\n#define CANOKEY_USB_BCD_DEVICE 0\n"
        + "".join(f"#define CANOKEY_{field}_VERSION_{i} {v}\n"
                  for field in ("PIV", "OATH", "CTAPHID_DEVICE")
                  for i, v in enumerate((0, int(field == "OATH"), 0))))
    (dest / "canokey-core-git-rev.h").write_text(
        '#define CANOKEY_CORE_GIT_REV "' + pins["."]["revision"][:8] + '"\n')
