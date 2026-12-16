# SPDX-License-Identifier: MPL-2.0
"""Experimental Xtensa partial links. Never produce an executable or contact hardware."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "combined"))
import measure
from measure import base

PLAN = "80e45d901dd1327e490606b562329e76577587a9e8cae1f4035fe7f12566ecd8"
PLATFORM = "e638ade7fff823eb7df475a2f7c90133066a70ee617deb36079c02695b55f621"
# Selected caller and callee in standalone links.
EDGES = {
    "ecc": ("K__short_weierstrass_sign", "mbedtls_ecdsa_sign"),
    **{f"kem{n}": (f"canokey_crypto_mlkem{n}_dec", f"canokey_crypto_mlkem{n}_indcpa_enc$isra$0")
       for n in (512, 768)},
    **{f"dsa{n}": (f"canokey_crypto_mldsa{n}_polyvec_matrix_expand",
                   f"canokey_crypto_mldsa{n}_poly_uniform_4x") for n in (44, 65)},
}
STREAMS = {"stream": "ml_dsa_65_sign_seed_streaming", "piv_dsa": "ml_dsa_65_sign_seed_mu_streaming"}
# Text, data, BSS, caller frame, callee frame, extra text alongside ECC.
EXPECTED = {
    "ecc":     [47973, 4,   12,  192,    64,     0],
    "kem512":  [10700, 0,    0, 3744,  8320, 10668],
    "kem768":  [10848, 0,    0, 5024, 13200, 10816],
    "dsa44":   [14395, 0,    0,  304,  4336, 14363],
    "dsa65":   [14669, 0,    0, 1392,  4336, 14637],
    "stream":  [15638, 0, 6640, 1392,  4336, 15606],
    "piv_dsa": [15646, 0, 6640, 1392,  4336, 15614],
    "piv_kem": [10735, 0,    0, 5024, 13200, 10703],
}


def sizes(root, name):
    symbols = [line.split() for line in (root / f"{name}.nm").read_text().splitlines()]
    defined = {s[-1] for s in symbols if s[-2] != "U"}
    missing = {s[-1] for s in symbols if s[-2] == "U"}
    base.require(not defined & {"random32", "random_buffer", "mbedtls_rnd"}
                 and {"calloc", "free"} <= missing, "unexpected providers")
    if name.startswith("ec"):
        base.require({"K__short_weierstrass_" + op for op in ("generate", "sign", "ecdh")} <= defined
                     and {"mbedtls_rnd", "random_buffer"} <= missing, "ECC roots")
    pq = name.removeprefix("ec_")
    if pq in STREAMS:
        base.require({"ml_dsa_65_keygen", STREAMS[pq], "ml_dsa_65_sign_streaming_abort"} <= defined
                     and any(s[-2:] == ["b", "stream_cache"] and int(s[-3], 16) == 6640
                             for s in symbols), "missing stream cache or root")
    elif pq == "piv_kem":
        base.require({"ml_kem_768_seed_to_public", "ml_kem_768_decaps_seed"} <= defined, "seed roots")
    elif pq != "ecc":
        ops = ("keygen", "encaps", "decaps") if pq.startswith("kem") else ("keygen", "sign")
        base.require({f"ml_{pq[:3]}_{pq[3:]}_{op}" for op in ops} <= defined, "missing PQ root")
    row = (root / f"{name}.size").read_text().splitlines()[1].split()
    base.require(row[-1] == name + ".o" and sum(map(int, row[:3])) == int(row[3]), "bad size")
    return list(map(int, row[:3]))


def frame_pair(relocations, frames, caller, callee):
    sections = relocations.split("Relocation section ")
    edge = r"R_XTENSA_ASM_EXPAND\s+\w+\s+(?:\.text\.)?" + re.escape(callee) + r" \+ 0\b"
    base.require(any(s.startswith(f"'.rela.text.{caller}'") and re.search(edge, s) for s in sections),
                 "missing call relocation")
    result = []
    for symbol in (caller, callee):
        # GCC spells the Xtensa $isra$0 clone suffix as .isra in the stack report.
        matches = [(size, kind) for func, size, kind in frames
                   if func == symbol.replace("$isra$0", ".isra")]
        base.require(len(matches) == 1 and matches[0][1] == "static", "ambiguous frame")
        result.append(matches[0][0])
    return result


def report(root):
    commands = base.read_json(root / "crypto/compile_commands.json")
    base.require(len(commands) == 104 and measure.plan_digest(commands) == PLAN, "compiler plan")
    frames = [entry for path in (root / "crypto").rglob("*.su") for entry in measure.frames(path)]
    result = {}
    ecc = sizes(root, "ecc")
    for name in EXPECTED:
        alone = sizes(root, name)
        both = ecc if name == "ecc" else sizes(root, "ec_" + name)
        base.require(name == "ecc" or both[1:] == [a + b for a, b in zip(ecc[1:], alone[1:])],
                     "unexpected writable data")
        family = "dsa65" if name in STREAMS else "kem768" if name == "piv_kem" else name
        selected = frame_pair((root / f"{name}.reloc").read_text(), frames, *EDGES[family])
        result[name] = alone + selected + [both[0] - ecc[0]]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("dependencies", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="pq35-target-", dir="/tmp") as work:
        root = Path(work)
        measure.stage(args.core.resolve(strict=True), args.dependencies.resolve(strict=True), root)
        base.require(hashlib.sha256((root / "platform.h").read_bytes()).hexdigest() == PLATFORM,
                     "unreviewed platform config")
        base.copy_input(HERE, root, "xtensa.sh")
        subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none",
                        "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                        "--mount", f"type=bind,src={root},dst=/work", "-w", "/work",
                        base.IMAGE, "bash", "xtensa.sh"], check=True)
        measured = report(root)
        base.require(measured == EXPECTED, "unexpected partial link or frame")
        print("Bytes by row: text, data, bss, caller frame, callee frame, extra text alongside ECC")
        print(json.dumps(measured))


if __name__ == "__main__":
    main()
