# SPDX-License-Identifier: MPL-2.0
"""Offline Phase C measurements. Never produces a flashable image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
import tempfile

import inputs
from inputs import HERE, base

# (parent, gitlink, exported subtree, revision)
PINS = {
    "psa": ("crypto", "tf-psa-crypto", ".", "0ef26791ceb1445b0563c40b8e2c073000245a7d"),
    "kem": ("crypto", "third_party/mlkem-native", "mlkem", "d2cae2be522a67bfae26100fdb520576f1b2ef90"),
    "dsa": ("psa", "drivers/pqcp/mldsa-native", "mldsa", "5772b4f4a0105694b1203abb582273f78fa951b7"),
    "framework": ("psa", "framework", ".", "e79f4fdd4877e79a92e6b1e5965132ff0c5cc729"),
}
CRYPTO_DIGEST = "267f8d186decc4789ada651d6acf55b8ddcb6775517b1883080b1e48a54a75a9"


def export(repo, revision, subtree, dest):
    command = ["git", "--no-lazy-fetch", "--no-replace-objects", "-C", repo,
               "archive", "--format=tar", revision, "--", subtree]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for item in archive:
                if item.isdir():
                    continue
                path = Path(item.name)
                base.require(item.isfile() and not path.is_absolute() and ".." not in path.parts,
                             "invalid archive")
                target = dest / path
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as out:
                    out.write(archive.extractfile(item).read())
                if item.mode & 0o111:
                    target.chmod(0o700)
        proc.stdout.read()
        base.require(proc.wait() == 0, "archive failed")


def plan_digest(commands):
    plan = sorted((entry["file"], entry["directory"], shlex.split(entry["command"]))
                  for entry in commands)
    return hashlib.sha256(json.dumps(plan, separators=(",", ":")).encode()).hexdigest()


def stage(core, deps, dest):
    inputs.stage(core, dest)
    crypto = core / "canokey-crypto"
    out = dest / "canokey-crypto"
    for name in ("CMakeLists.txt", "tf-psa-crypto-ed25519.patch"):
        base.copy_input(crypto, out, name)
    for name, (parent, link, subtree, revision) in PINS.items():
        repo = crypto if parent == "crypto" else deps / parent
        target = out if parent == "crypto" else out / "tf-psa-crypto"
        base.require(base.git(repo, "ls-tree", "HEAD", "--", link) == f"160000 commit {revision}\t{link}"
                     and base.git(deps / name, "rev-parse", "HEAD") == revision, "crypto gitlink")
        export(deps / name, revision, subtree, target / link)
    base.require(inputs.digest(out) == CRYPTO_DIGEST, "unreviewed crypto inputs")

    for name in ("build.sh", "platform.h", "native.c", "exercise.py", "requirements.txt"):
        base.copy_input(HERE, dest, name)
    for name in ("usbd_ccid.h", "usbd_ctaphid.h", "usb_device.h"):
        base.copy_input(HERE / "session/include", dest / "shim", name)
    for name in ("check_selection.c", "combined_io.h"):
        base.copy_input(HERE / "session", dest, name)
    for name in ("__init__.py", "applet.py", "flow.py", "vectors.py"):
        base.copy_input(HERE.parents[1] / "oath_lab", dest / "oath_lab", name)
    stage_wheels(deps / "wheels", dest)


def stage_wheels(wheels, dest):
    hashes = {line.split("--hash=sha256:")[1] for line in
              (dest / "requirements.txt").read_text().splitlines()}
    for wheel in wheels.glob("*.whl"):
        base.require(wheel.name.isascii(), "invalid wheel name")
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        base.require(digest in hashes, "unexpected generator wheel")
        hashes.remove(digest)
        base.copy_input(wheel.parent, dest / "wheels", wheel.name, digest)
    base.require(not hashes, "missing generator wheel")


def frames(path):
    for line in path.read_text().splitlines():
        func, size, kind = line.split("\t")
        yield func.split(":")[-1], int(size), kind


def results(dest):
    commands = base.read_json(dest / "crypto/compile_commands.json")
    base.require(len(commands) == 104 and plan_digest(commands) ==
                 "80e45d901dd1327e490606b562329e76577587a9e8cae1f4035fe7f12566ecd8",
                 "unreviewed cross-compiler plan")
    report = {}
    oath = {"oath_calculate_by_offset", "oath_install", "oath_poweroff", "oath_process_apdu"}
    for mode in ("three", "four"):
        row = (dest / f"{mode}.size").read_text().splitlines()[1].split()
        report[mode] = dict(zip(("text", "data", "bss"), map(int, row[:3]), strict=True))
        nm = [line.split() for line in (dest / f"{mode}.nm").read_text().splitlines()]
        unresolved = {s[-1] for s in nm if s[-2] == "U"}
        weak = {s[-1] for s in nm if s[-2] == "W"}
        base.require(unresolved & oath == (oath if mode == "three" else set()), "OATH linkage")
        base.require({"mbedtls_platform_get_entropy", "CCID_Response_SendData", "device_set_timeout",
                      "USBD_CTAPHID_ServiceReceive"} <= unresolved, "platform requirements changed")
        base.require({"random32", "random_buffer", "platform_config_page_read",
                      "platform_config_page_write", "device_usb_service"} <= weak, "port hooks changed")
        sizes = {name: int(size, 16) for _, size, _, name in
                 (line.split() for line in (dest / f"{mode}.sizes").read_text().splitlines())}
        for name in ("pke_buffer_storage", "applet_session_scratch"):
            report[mode][name] = sizes[name]
    kem = next((dest / "crypto").rglob("ml-kem-768.c.su"))
    static = {func: size for func, size, kind in frames(kem) if kind == "static"}
    prefix = "canokey_crypto_mlkem768_"
    reloc = (dest / "four.reloc").read_text().split("Relocation section ")
    base.require(any(entry.startswith("'.rela.literal." + prefix + "dec'") and
                     re.search(r"R_XTENSA_32\s+\w+\s+\.text\." + prefix + "indcpa_enc", entry)
                     for entry in reloc), "missing nested call")
    report["static_frames"] = {
        "dec": static[prefix + "dec"],
        "indcpa_enc": static[prefix + "indcpa_enc.isra"],
        "largest_oath": max(size for _, size, _ in frames(dest / "objects/applets_oath_oath.c.su")),
    }
    report["littlefs"] = {name: int(size) for name, size in
                          (line.split() for line in (dest / "storage.txt").read_text().splitlines())}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("dependencies", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="combined-", dir="/tmp") as tmp:
        dest = Path(tmp)
        stage(args.core.resolve(strict=True), args.dependencies.resolve(strict=True), dest)
        subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none",
                        "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                        "--mount", f"type=bind,src={dest},dst=/work", "-w", "/work",
                        base.IMAGE, "bash", "build.sh"], check=True)
        measured = results(dest)
        print(json.dumps(measured, indent=2))
        base.require(measured == base.read_json(HERE / "expected.json"), "measurement mismatch")


if __name__ == "__main__":
    main()
