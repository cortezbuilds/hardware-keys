# SPDX-License-Identifier: GPL-3.0-only
"""Fixed P-256 OpenPGP and SSH test packets. No private-key or agent backend."""

import base64
import hashlib
import os
from pathlib import Path
import secrets
import subprocess as sp
import tempfile
import time

from cryptography.hazmat.primitives import hashes, keywrap
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from acceptance.isolation import require
from git_signing.verify import verify, valid

OID = bytes.fromhex("082a8648ce3d030107")
KDF = bytes.fromhex("03010807")  # SHA-256, AES-128 key wrap
USER = b"Composite Lab <lab@example.invalid>"
SSH_TYPE = b"ecdsa-sha2-nistp256"
NAMESPACE = b"hardware-keys"


def u32(n):
    return n.to_bytes(4, "big")


def sized(value):
    return u32(len(value)) + value


def short(value):
    return len(value).to_bytes(2, "big") + value


def mpi(value):
    value = value.lstrip(b"\0")
    require(value, "empty-mpi")
    return int.from_bytes(value, "big").bit_length().to_bytes(2, "big") + value


def packet(kind, value):
    require(len(value) < 192, "lab-packet-too-long")
    return bytes([192 + kind, len(value)]) + value


def public(point):
    require(len(point) == 65 and point[0] == 4, "expected-p256-point")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)


def ecdsa(point, digest, sign):
    raw = sign(digest)
    require(len(raw) == 64, "signature-length")
    r, s = raw[:32], raw[32:]
    der = utils.encode_dss_signature(int.from_bytes(r, "big"), int.from_bytes(s, "big"))
    public(point).verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return r, s


def key_packets(points, timestamp):
    require(len(set(points)) == len(points) == 3, "invalid-point-count")
    for p in points:
        public(p)
    return tuple(b"\4" + u32(timestamp) + bytes([alg]) + OID + mpi(point)
                 + (KDF if alg == 18 else b"") for point, alg in zip(points, (19, 18, 19)))


def framed(key):
    return b"\x99" + short(key)


def fingerprints(keys):
    # The v4 fingerprint format requires SHA-1. Signatures use SHA-256.
    return tuple(hashlib.sha1(framed(k)).digest() for k in keys)


def signature(points, fpr, sign, data, kind=0, flags=0):
    attrs = b"\5\2" + u32(int(time.time())) + b"\x16\x21\4" + fpr
    if flags:
        attrs += b"\2\x1b" + bytes([flags]) + b"\5\11" + u32(86400)
    header = bytes([4, kind, 19, 8]) + short(attrs)
    digest = hashlib.sha256(data + header + b"\4\xff" + u32(len(header))).digest()
    r, s = ecdsa(points[0], digest, sign)
    issuer = b"\11\x10" + fpr[-8:]
    return packet(2, header + short(issuer) + digest[:2] + mpi(r) + mpi(s))


def certificate(points, keys, sign):
    root, dec, auth = keys
    signer = fingerprints(keys)[0]
    bind = framed(root)
    result = packet(6, root) + packet(13, USER)
    result += signature(points, signer, sign, bind + b"\xb4" + sized(USER), 0x13, 3)
    for sub, flags in ((dec, 12), (auth, 32)):
        result += packet(14, sub)
        result += signature(points, signer, sign, bind + framed(sub), 0x18, flags)
    return result


def armored(value):
    data = base64.b64encode(value)
    lines = b"".join(data[i:i + 64] + b"\n" for i in range(0, len(data), 64))
    return b"-----BEGIN PGP SIGNATURE-----\n\n" + lines + b"-----END PGP SIGNATURE-----\n"


def run(root, env, *args, data=b"", rc=0, fds=()):
    r = sp.run(args, cwd=root, env=env, input=data, capture_output=True, timeout=20, pass_fds=fds)
    require(r.returncode == rc, "local-" + args[0] + "-failed")
    return r.stdout


def git_objects(root, env, ring, signer, sign):
    # Construct the signed objects directly. No external signing program,
    # key agent, remote, user configuration or existing repository is used.
    def git(*args, data=b""):
        return run(root, env, "git", *args, data=data).strip()

    git("init", "--template=", "--initial-branch=lab", "--object-format=sha1")
    tree = git("mktree")
    stamp = USER + b" " + str(int(time.time())).encode() + b" +0000"
    commit = b"tree " + tree + b"\nauthor " + stamp + b"\ncommitter " + stamp
    body = b"\n\nLab commit\n"
    armor = sign(commit + body).rstrip(b"\n").replace(b"\n", b"\n ")
    oid = git("hash-object", "-w", "-t", "commit", "--stdin", data=commit + b"\ngpgsig " + armor + body)
    git("update-ref", "refs/heads/lab", oid.decode("ascii"))
    verify(root, env, ring, signer)
    payload = b"object " + oid + b"\ntype commit\ntag lab-v1\ntagger " + stamp + b"\n\nLab tag\n"
    tag = git("hash-object", "-w", "-t", "tag", "--stdin", data=payload + sign(payload))
    git("update-ref", "refs/tags/lab-v1", tag.decode("ascii"))
    verify(root, env, ring, signer, tag=True)


def unwrap(cipher, fpr, decipher):
    # GnuPG emits a short v3 public-key encrypted session key for this
    # fixed ECDH test profile. Accept no other recipient or algorithm.
    header = b"\3" + fpr[-8:] + b"\x12\2\3"
    require(cipher[:1] == b"\x84" and cipher[2:14] == header and cipher[79:80] == b"0"
            and cipher[1] == 126 and len(cipher) > 128, "unexpected-ecdh-packet")
    point = cipher[14:79]
    public(point)
    shared = decipher(point)
    require(len(shared) == 32, "wrong-shared-key-size")
    info = OID + b"\x12" + KDF + b"Anonymous Sender    " + fpr
    kek = hashlib.sha256(u32(1) + shared + info).digest()[:16]
    session = keywrap.aes_key_unwrap(kek, cipher[80:128])
    require(len(session) == 40 and session[0] == 9 and session[-5:] == b"\5" * 5 and
            int.from_bytes(session[33:35], "big") == sum(session[1:33]), "invalid-session-key")
    return session[1:33]


def decrypt(root, env, fpr, decipher):
    fixture = bytes(range(256)) + secrets.token_bytes(64)
    cipher = run(root, env, "gpg", "--batch", "--rfc4880", "--trust-model", "always",
                 "--cipher-algo", "AES256", "--recipient", fpr.hex() + "!", "--encrypt", data=fixture)
    key = unwrap(cipher, fpr, decipher)
    # Pass only the recovered session key over a private pipe. GnuPG
    # validates the integrity-protected payload with no secret keyring.
    rd, wr = os.pipe()
    try:
        try:
            require(os.write(wr, b"9:" + key.hex().encode() + b"\n") == 67, "session-key-pipe")
        finally:
            os.close(wr)
        plain = run(root, env, "gpg", "--batch", "--override-session-key-fd", str(rd),
                    "--decrypt", data=cipher, fds=(rd,))
    finally:
        os.close(rd)
    require(plain == fixture, "decryption-mismatch")


def ssh(root, env, point, authenticate):
    challenge = secrets.token_bytes(64)
    fields = sized(NAMESPACE) + sized(b"") + sized(b"sha256")
    digest = hashlib.sha256(b"SSHSIG" + fields + sized(hashlib.sha256(challenge).digest())).digest()
    r, s = ecdsa(point, digest, authenticate)
    key = public(point).public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    allowed = root / "allowed"
    allowed.write_bytes(b"lab " + key + b"\n")

    def mpint(value):
        value = value.lstrip(b"\0")
        return sized((b"\0" if value[0] & 128 else b"") + value)

    sig = sized(SSH_TYPE) + sized(mpint(r) + mpint(s))
    content = b"SSHSIG" + u32(1) + sized(base64.b64decode(key.split()[1])) + fields + sized(sig)
    path = root / "ssh.sig"
    path.write_bytes(b"-----BEGIN SSH SIGNATURE-----\n" + base64.encodebytes(content)
                     + b"-----END SSH SIGNATURE-----\n")
    args = ("ssh-keygen", "-Y", "verify", "-I", "lab", "-n", NAMESPACE.decode(),
            "-f", str(allowed), "-s", str(path))
    run(root, env, *args, data=challenge)
    run(root, env, *args, data=challenge + b"x", rc=255)


def check(points, timestamp, cert, sign, decipher, authenticate):
    fprs = fingerprints(key_packets(points, timestamp))
    signer = fprs[0].hex().upper()
    with tempfile.TemporaryDirectory(prefix="combined-card-", dir="/tmp") as name:
        root = Path(name)
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", HOME=name, GNUPGHOME=name,
                   GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
                   GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
        (root / "common.conf").touch()
        (root / "gpg.conf").write_text("no-auto-key-retrieve\nauto-key-locate clear\n"
                                        "no-autostart\npinentry-mode error\nno-auto-check-trustdb\n")
        (root / "gpg-agent.conf").write_text("disable-scdaemon\n")
        run(root, env, "gpg", "--batch", "--import", data=cert)
        ring = root / "public.gpg"
        ring.write_bytes(cert)
        listed = run(root, env, "gpg", "--batch", "--with-colons", "--list-keys")
        require(tuple(bytes.fromhex(l.split(b":")[9].decode()) for l in listed.splitlines()
                      if l.startswith(b"fpr:")) == fprs, "unexpected-certificate")
        require(not list(root.glob("private-keys-v1.d/*")), "private-key-in-verifier")

        def detached(data):
            return armored(signature(points, fprs[0], sign, data))

        challenge = secrets.token_bytes(64)
        path = root / "challenge.asc"
        path.write_bytes(detached(challenge))
        args = ("gpgv", "--keyring", str(ring), "--status-fd", "1", str(path), "-")
        valid(run(root, env, *args, data=challenge), signer)
        bad = run(root, env, *args, data=challenge + b"x", rc=1)
        require(b"[GNUPG:] BADSIG " in bad and b"VALIDSIG" not in bad, "invalid-tamper-result")
        decrypt(root, env, fprs[1], decipher)
        ssh(root, env, points[2], authenticate)
        git_objects(root, env, ring, signer, detached)
