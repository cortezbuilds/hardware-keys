# SPDX-License-Identifier: GPL-3.0-only
"""One-shot OpenPGP and PIV checks on a freshly verified combined lab image."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import secrets
import tempfile
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from acceptance.isolation import Stop, require
from piv_lab import certificates, opensc
from . import packets

PGP = bytes.fromhex("D27600012401")
PIV = bytes.fromhex("A000000308000010000100")
SELECTED = bytes.fromhex("61114F0600001000010079074F05A000000308")
TAG_9C = bytes.fromhex("5C035FC10A")
ROLES = (0xB6, 0xB8, 0xA4)
# Pinned 6E template up through C5 length. Includes the zero test AID fields,
# P-256 algorithms and the complete unspent user, reset and admin budgets.
HEADER = bytes.fromhex(
    "6e8200fd4f10d27600012401030400000000000000005f520a0031c573c00180059000"
    "7f7403810120738200d4c00a50000100048000ff0000c109132a8648ce3d030107"
    "c209122a8648ce3d030107c309132a8648ce3d030107c40700404040030003c53c"
)
OK = 0x9000


@dataclass(frozen=True, repr=False)
class Cards:
    """Only public material. Keep local for the duration of one physical run."""

    points: tuple[bytes, ...]
    timestamp: int
    cert: bytes
    ca: bytes
    leaf: bytes
    identity: bytes


def send(exchange, ins, p1, p2, data=b"", *, expected=OK, more=False):
    """Use one guarded transfer. Only explicit GET RESPONSE may follow it."""
    require(len(data) <= 255, "command-too-long")
    cmd = bytes([0x10 if more else 0, ins, p1, p2])
    if data:
        cmd += bytes([len(data)]) + data
    response, sw = exchange(cmd + (b"" if more else b"\0"))
    for _ in range(4):
        require(isinstance(response, bytes) and len(response) <= 1024, "card-response-size")
        if sw >> 8 != 0x61:
            require(sw == expected and (sw == OK or not response), f"unexpected-card-status-{ins:02x}")
            return response
        require(not more and expected == OK and response, "unexpected-card-continuation")
        chunk, sw = exchange(bytes([0, 0xC0, 0, 0, sw & 255]))
        require(isinstance(chunk, bytes) and 0 < len(chunk) <= 256, "continuation-length")
        response += chunk
    raise Stop("excess-card-continuations")


def pgp(exchange):
    require(not send(exchange, 0xA4, 4, 0, PGP), "wrong-pgp-select")
    require(send(exchange, 0xCA, 0, 0x4F) == PGP + b"\3\4" + bytes(8), "wrong-pgp-aid")


def profile(exchange, keys=(), touch=False):
    data = send(exchange, 0xCA, 0, 0x6E)
    fprs = b"".join(packets.fingerprints(keys)) if keys else bytes(60)
    dates = b"".join(k[1:5] for k in keys) if keys else bytes(12)
    info = b"\1\1\2\1\3\1" if keys else b"\1\0\2\0\3\0"
    expected = HEADER + fprs + b"\xc6\x3c" + bytes(60) + b"\xcd\x0c" + dates + b"\xde\6" + info
    expected += b"\xd6\2" + bytes([touch]) + b"\x20\xd7\2\0\x20\xd8\2\0\x20"
    require(data == expected, "wrong-pgp-profile-or-retries")


def counter(exchange, expected):
    require(send(exchange, 0xCA, 0, 0x7A) == b"\x7a\5\x93\3" + expected.to_bytes(3, "big"),
            "unexpected-pgp-counter")


def public_point(data):
    require(len(data) == 70 and data.startswith(b"\x7f\x49\x43\x86\x41\4"), "wrong-generated-key")
    packets.public(data[5:])
    return data[5:]


def piv(exchange):
    require(send(exchange, 0xA4, 4, 0, PIV) == SELECTED, "wrong-piv-select")
    for slot in (0x80, 0x81):
        require(send(exchange, 0xF7, 0, slot) == bytes.fromhex("0101FF05010106020303"),
                "unexpected-piv-retries")
    require(send(exchange, 0xF7, 0, 0x9B) == bytes.fromhex("01010A02020001050101"),
            "wrong-management-key-profile")
    identity = send(exchange, 0xCB, 0x3F, 0xFF, bytes.fromhex("5C035FC102"))
    require(len(identity) == 61 and identity[:2] == b"\x53\x3b" and identity[29:31] == b"\x34\x10"
            and len(set(identity[31:47])) > 1, "wrong-piv-chuid")
    return hashlib.sha256(identity).digest()


def vacant(exchange):
    send(exchange, 0xF7, 0, 0x9C, expected=0x6A88)
    send(exchange, 0xCB, 0x3F, 0xFF, TAG_9C, expected=0x6A82)


def piv_auth(exchange):
    # The synthetic factory AES management fixture is public in pinned Core.
    challenge = send(exchange, 0x87, 0x0A, 0x9B, b"\x7c\2\x81\0")
    require(len(challenge) == 20 and challenge[:4] == b"\x7c\x12\x81\x10", "piv-challenge")
    cipher = Cipher(algorithms.AES(bytes(range(1, 9)) * 3), modes.ECB()).encryptor()
    proof = cipher.update(challenge[4:]) + cipher.finalize()
    require(not send(exchange, 0x87, 0x0A, 0x9B, b"\x7c\x12\x82\x10" + proof), "piv-auth")


def encoded_cert(leaf):
    require(256 <= len(leaf) <= 768, "piv-cert-size")
    body = b"\x70\x82" + packets.short(leaf) + b"\x71\1\0\xfe\0"
    return b"\x53\x82" + packets.short(body)


def signing_key(exchange):
    # P-256, PIN always, default PIV touch, generated origin, uncompressed point.
    prefix = bytes.fromhex("0101110202030103010104438641")
    meta = send(exchange, 0xF7, 0, 0x9C)
    require(meta.startswith(prefix), "wrong-piv-slot-policy")
    return packets.public(meta[len(prefix):])


def check_piv(exchange, cards):
    require(piv(exchange) == cards.identity, "piv-peer-changed")
    leaf_key = x509.load_der_x509_certificate(cards.leaf).public_key()
    certificates.validate(cards.ca, cards.leaf, leaf_key)
    require(signing_key(exchange) == leaf_key, "wrong-piv-signing-key")
    require(send(exchange, 0xCB, 0x3F, 0xFF, TAG_9C) == encoded_cert(cards.leaf),
            "wrong-piv-certificate")


def check_pin(reference, pin):
    require(isinstance(pin, bytes) and pin.isdigit() and len(pin) == (8 if reference == 0x83 else 6),
            "wrong-lab-pin-format")


def verify_pin(exchange, reference, pin):
    check_pin(reference, pin)
    require(not send(exchange, 0x20, 0, reference, pin), "unexpected-verify-reply")


def put(exchange, tag, value):
    require(not send(exchange, 0xDA, 0, tag, value), "unexpected-write-reply")


def signer(exchange, user, initial):
    count = initial

    def sign(digest):
        nonlocal count
        counter(exchange, count)
        verify_pin(exchange, 0x81, user)
        raw = send(exchange, 0x2A, 0x9E, 0x9A, digest)
        count += 1
        counter(exchange, count)
        return raw

    return sign


def check_pgp(exchange, cards, count, touch=False):
    pgp(exchange)
    profile(exchange, packets.key_packets(cards.points, cards.timestamp), touch)
    counter(exchange, count)
    for role, point in zip(ROLES, cards.points):
        read = send(exchange, 0x47, 0x81, 0, bytes([role, 0]))
        require(public_point(read) == point, "pgp-peer-changed")


def enroll(exchange, user, admin):
    """Do not repeat if any command fails, including a lost reply."""
    check_pin(0x81, user)
    check_pin(0x83, admin)
    pgp(exchange)
    profile(exchange)
    counter(exchange, 0)
    identity = piv(exchange)
    vacant(exchange)
    pgp(exchange)
    profile(exchange)
    counter(exchange, 0)
    for role in ROLES:
        send(exchange, 0x47, 0x81, 0, bytes([role, 0]), expected=0x6A88)
    verify_pin(exchange, 0x83, admin)
    points = tuple(public_point(send(exchange, 0x47, 0x80, 0, bytes([role, 0]))) for role in ROLES)
    timestamp = int(time.time())
    keys = packets.key_packets(points, timestamp)
    for i, fpr in enumerate(packets.fingerprints(keys)):
        put(exchange, 0xC7 + i, fpr)
        put(exchange, 0xCE + i, packets.u32(timestamp))
    profile(exchange, keys)
    cert = packets.certificate(points, keys, signer(exchange, user, 0))
    counter(exchange, 3)

    require(piv(exchange) == identity, "wrong-piv-peer")
    vacant(exchange)
    piv_auth(exchange)
    vacant(exchange)
    point = public_point(send(exchange, 0x47, 0, 0x9C, b"\xac\3\x80\1\x11"))
    require(point not in points, "repeated-public-key")
    leaf_key = packets.public(point)
    ca, leaf = certificates.generate(leaf_key)
    certificates.validate(ca, leaf, leaf_key)
    require(signing_key(exchange) == leaf_key, "generated-piv-key-changed")
    send(exchange, 0xCB, 0x3F, 0xFF, TAG_9C, expected=0x6A82)
    encoded = TAG_9C + encoded_cert(leaf)
    for i in range(0, len(encoded), 240):
        require(not send(exchange, 0xDB, 0x3F, 0xFF, encoded[i:i + 240],
                         more=i + 240 < len(encoded)), "unexpected-certificate-write-reply")
    cards = Cards(points, timestamp, cert, ca, leaf, identity)
    check_piv(exchange, cards)
    check_pgp(exchange, cards, 3)
    return cards


def observe(exchange, cards):
    check_piv(exchange, cards)
    check_pgp(exchange, cards, 7)
    return {"card_peers": True, "pgp_signatures": 7, "pgp_piv_retries_full": True}


def exercise(exchange, cards, user, admin, ready):
    check_pin(0x81, user)
    check_pin(0x83, admin)
    check_piv(exchange, cards)
    check_pgp(exchange, cards, 3)

    def decipher(point):
        verify_pin(exchange, 0x82, user)
        return send(exchange, 0x2A, 0x80, 0x86, b"\xa6\x46\x7f\x49\x43\x86\x41" + point)

    def authenticate(digest):
        verify_pin(exchange, 0x82, user)
        return send(exchange, 0x88, 0, 0, digest)

    packets.check(cards.points, cards.timestamp, cards.cert, signer(exchange, user, 3),
                  decipher, authenticate)
    check_pgp(exchange, cards, 6)
    verify_pin(exchange, 0x83, admin)
    put(exchange, 0xD6, b"\1\x20")
    keys = packets.key_packets(cards.points, cards.timestamp)
    profile(exchange, keys, True)
    verify_pin(exchange, 0x81, user)
    start = time.monotonic()
    send(exchange, 0x2A, 0x9E, 0x9A, secrets.token_bytes(32), expected=0x6600)
    elapsed = time.monotonic() - start
    require(29 <= elapsed <= 45, "unexpected-presence-timeout")
    counter(exchange, 6)
    require(ready() is True, "presence-test-cancelled")
    counter(exchange, 6)
    profile(exchange, keys, True)
    packets.ecdsa(cards.points[0], secrets.token_bytes(32), signer(exchange, user, 6))
    verify_pin(exchange, 0x83, admin)
    put(exchange, 0xD6, b"\0\x20")
    profile(exchange, keys)
    return {**observe(exchange, cards), "pgp_certificate": True, "signature_tamper_rejected": True,
            "decrypted_bytes": 320, "ssh_verified": True, "git_commit_and_tag_verified": True,
            "presence_refusal_seconds": round(elapsed, 2), "presence_success": True}


# Arch Linux x86-64 opensc 0.27.1-3 and openpace 1.1.4-3, privately extracted.
LIBRARIES = {
    "opensc-pkcs11.so": "6ced43353efef4d34bdecaf4e1c8e6f4bc4555a6f8562439144bcbd95fb16c8f",
    "libopensc.so.13": "53b20719ddb897a5f8aa88fb17e0e82e788fbfa303673aae874e1966366c7aa1",
    "libeac.so.3": "33edabf6f734a8b76189564e2221796cc0cd05a175e94ce9a92f33a82720d00c",
}


@contextmanager
def isolated(module):
    """Use a dedicated process, no concurrently running clients or agents."""
    module = Path(module)
    folder = module.parent
    require(module.is_absolute() and module.name == "opensc-pkcs11.so" and
            folder.resolve() == folder and os.environ.get("LD_LIBRARY_PATH") == str(folder) and
            not any(k.startswith("OPENSC_") or k in ("LD_PRELOAD", "LD_AUDIT") for k in os.environ),
            "unexpected-opensc-environment")
    for name, digest in LIBRARIES.items():
        lib = (folder / name).resolve(strict=True)
        require(lib.parent == folder and lib.is_file() and not lib.stat().st_mode & 0o022 and
                hashlib.sha256(lib.read_bytes()).hexdigest() == digest, "unexpected-opensc-library")
    with tempfile.TemporaryDirectory(prefix="combined-piv-", dir="/tmp") as name:
        config = Path(name) / "opensc.conf"
        config.write_text("""app default {
    card_drivers = PIV-II;
    reader_driver pcsc {
        enable_pinpad = false;
        enable_escape = false;
    }
    framework pkcs15 {
        use_file_caching = false;
        use_pin_caching = false;
    }
}
""")
        temporary = dict(HOME=name, OPENSC_CONF=str(config), XDG_CACHE_HOME=name)
        original = {key: os.environ.get(key) for key in temporary}
        try:
            os.environ.update(temporary)
            yield
        finally:
            for key, value in original.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


def pkcs11(guard, cards, user, module):
    """Call after closing the card connection in a PIV-only OpenSC environment."""
    check_pin(0x81, user)
    reader = guard()
    require(reader == "Cortez Builds Composite Lab 00 00", "unexpected-reader")
    key = x509.load_der_x509_certificate(cards.leaf).public_key()
    certificates.validate(cards.ca, cards.leaf, key)

    def pin():
        require(guard() == reader, "reader-changed")
        return user

    with isolated(module), opensc.Session(Path(module), cards.leaf, pin) as session:
        challenge, signature = session.sign()
        require(guard() == reader, "reader-changed")
        try:
            key.verify(signature, challenge + b"x", ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return {"pkcs11_signature_verified": True, "piv_tamper_rejected": True}
    raise Stop("invalid-piv-tamper-result")
