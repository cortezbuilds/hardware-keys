#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Experimental Linux software-only OpenSSH hybrid SSHSIG. No agent, login or board."""
import base64
import os
from pathlib import Path
import resource
import subprocess
import tempfile


ALG = b"ssh-mldsa44-ed25519"
NS = "hardware-keys-pq-lab"
MSG = b"disposable SSHSIG test"


def require(ok):
    if not ok:
        raise RuntimeError("experimental SSHSIG check failed")


def fields(data):
    while data:
        size = int.from_bytes(data[:4], "big")
        require(len(data) >= 4 + size)
        yield data[4:4 + size]
        data = data[4 + size:]


def exercise(home):
    env = dict(PATH="/usr/bin:/bin", LC_ALL="C", HOME=str(home), SSH_ASKPASS_REQUIRE="never")

    def invoke(*args, data=b"", reject=False):
        result = subprocess.run(("/usr/bin/ssh-keygen", "-q", *args), cwd=home, env=env,
                                input=data, capture_output=True, timeout=15)
        if reject:
            require(result.returncode == 255 and b"incorrect signature" in result.stderr)
        else:
            require(result.returncode == 0)
        return result.stdout

    invoke("-t", "mldsa44-ed25519", "-N", "", "-C", "fixture", "-f", "key")
    pub = (home / "key.pub").read_bytes()
    require(pub.split()[0] == ALG)
    (home / "allowed").write_bytes(b"fixture " + pub)
    proof = invoke("-Y", "sign", "-n", NS, "-f", "key", data=MSG)
    (home / "proof").write_bytes(proof)
    raw = base64.b64decode(b"".join(proof.splitlines()[1:-1]), validate=True)
    require(raw[:10] == b"SSHSIG\0\0\0\1")
    key, ns, reserved, digest, sig = fields(raw[10:])
    require(key == base64.b64decode(pub.split()[1], validate=True))
    require(ns == NS.encode() and reserved == b"" and digest == b"sha512")
    key_type, key_bytes = fields(key)
    sig_type, sig_bytes = fields(sig)
    require(key_type == sig_type == ALG and (len(key_bytes), len(sig_bytes)) == (1344, 2484))
    check = ("-Y", "verify", "-I", "fixture", "-f", "allowed", "-n", NS, "-s", "proof")
    invoke(*check, data=MSG)
    invoke(*check, data=MSG + b"!", reject=True)
    invoke(*check, data=MSG)
    return len(key_bytes), len(sig_bytes), len(raw), len(proof)


if __name__ == "__main__":
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryDirectory(prefix="pq35-ssh-", dir="/tmp") as tmp:
        sizes = exercise(Path(tmp))
    print("Experimental OpenSSH ML-DSA-44 + Ed25519 verified, altered input rejected.")
    print("Bytes (key payload, signature payload, binary SSHSIG, armored SSHSIG)", *sizes)
