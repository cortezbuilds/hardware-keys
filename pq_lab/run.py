# SPDX-License-Identifier: GPL-3.0-only
"""Run disposable host interop and hybrid TLS checks with the pinned crypto inputs."""
import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SOURCES = ("ml-dsa-65.c", "ml-dsa-stream-cache.c", "ml-kem-768.c")
OPERATIONS = ("kem_public", "kem_encap", "kem_decap_seed", "dsa_public", "dsa_stream",
              "dsa_mu", "dsa_verify", "evp_p256", "evp_mldsa65")


def require(ok):
    if not ok:
        raise ValueError("unexpected experimental result")


def validate(interop, tls):
    # Never relay arbitrary child output. Report only fixed labels and integral
    # aggregate measurements after both executables have passed their checks.
    for result in (interop, tls):
        require(type(result) is dict and type(result["samples"]) is int and result["samples"] == 31)
    require(interop.keys() == {"samples", "arena_refused", *OPERATIONS})
    require(type(interop["arena_refused"]) is int and interop["arena_refused"] == 1)
    for name in OPERATIONS:
        op = interop[name]
        require(type(op) is dict and op.keys() == {"median_ns", "p95_ns", "wrapper_heap_bytes"})
        require(type(op["median_ns"]) is int and type(op["p95_ns"]) is int)
        require(0 < op["median_ns"] <= op["p95_ns"])
        heap = op["wrapper_heap_bytes"]
        if name.startswith("evp_"):
            require(heap is None)
        else:
            require(type(heap) is int and heap >= 0)
    require(interop["kem_decap_seed"]["wrapper_heap_bytes"] == 2400)
    for name in ("dsa_stream", "dsa_mu"):
        require(interop[name]["wrapper_heap_bytes"] > 32768)
    keys = ("X25519", "X25519MLKEM768")
    require(tls.keys() == {"samples", "mismatch_rejections", *keys})
    require(type(tls["mismatch_rejections"]) is int and tls["mismatch_rejections"] == 2)
    for name in keys:
        op = tls[name]
        require(type(op) is dict and op.keys() == {"median_ns", "client_bytes", "server_bytes"})
        require(all(type(x) is int and x > 0 for x in op.values()))
    base, hybrid = (tls[key] for key in keys)
    require(hybrid["client_bytes"] - base["client_bytes"] == 1184)
    require(hybrid["server_bytes"] - base["server_bytes"] == 1088)


def run(core, deps, sanitize):
    sys.path.insert(0, str(HERE.parent / "firmware/combined"))
    import measure

    require("SSLKEYLOGFILE" not in os.environ)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="pq-host-", dir="/tmp") as tmp:
        root = Path(tmp)
        measure.stage(core.resolve(strict=True), deps.resolve(strict=True), root)
        env = dict(PATH="/usr/bin:/bin", HOME=tmp, TMPDIR=tmp, LC_ALL="C", OPENSSL_CONF="/dev/null")
        cc = ["cc", "-O2"]
        if sanitize:
            cc = ["clang", "-O1", "-fno-omit-frame-pointer", "-fsanitize=address,undefined",
                  "-fno-sanitize-recover=all"]
        cc += ["-std=gnu11", "-ffunction-sections", "-fdata-sections"]
        crypto = root / "canokey-crypto"
        inc = ["-DUSE_MBEDCRYPTO", "-I" + str(HERE), "-I" + str(crypto / "include"),
               "-iquote", str(crypto / "src"),
               "-I" + str(crypto / "third_party/mlkem-native/mlkem"),
               "-I" + str(crypto / "tf-psa-crypto/drivers/pqcp/mldsa-native/mldsa")]
        strict = ["-Wall", "-Wextra", "-Werror"]

        def build(*args):
            subprocess.run([*cc, *args], cwd=root, env=env, check=True, timeout=120,
                           stdin=subprocess.DEVNULL, capture_output=True)

        def execute(name):
            result = subprocess.run([root / name], cwd=root, env=env, check=True, timeout=90,
                                    stdin=subprocess.DEVNULL, capture_output=True)
            return json.loads(result.stdout)

        for name in SOURCES:
            build(*inc, "-c", crypto / "src" / name, "-o", name + ".o")
        build(*strict, *inc, HERE / "interop.c", *(name + ".o" for name in SOURCES),
              "-Wl,--gc-sections", "-lcrypto", "-o", "interop")
        build(*strict, HERE / "hybrid.c", "-lssl", "-lcrypto", "-o", "hybrid")
        interop, tls = execute("interop"), execute("hybrid")
        validate(interop, tls)
        if sanitize:
            print("Host interop and TLS passed with ASan and UBSan.")
        else:
            print(json.dumps({"interop": interop, "tls13": tls}, indent=2, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("dependencies", type=Path)
    parser.add_argument("--sanitize", action="store_true")
    args = parser.parse_args()
    try:
        run(args.core, args.dependencies, args.sanitize)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        sys.exit("Host PQ check failed. Verify pinned inputs, OpenSSL and compiler prerequisites.")
