"""One-time N06/N07 setup and read-only revalidation of the PIV lab slot."""

import secrets

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from yubikit.piv import (DEFAULT_MANAGEMENT_KEY, KEY_TYPE, MANAGEMENT_KEY_TYPE, PIN_POLICY,
                         TOUCH_POLICY)

from acceptance.isolation import Stop, private, require
from .board import SLOT_ID, check_free, pin_ready
from .certificates import generate, validate


def key_in_slot(piv):
    info = piv.get_slot_metadata(SLOT_ID)
    require(info.generated and info.key_type == KEY_TYPE.ECCP256 and
            info.pin_policy == PIN_POLICY.ALWAYS and info.touch_policy == TOUCH_POLICY.NEVER,
            "unexpected-slot-policy")
    return info.public_key


def provision(piv, directory):
    """Only for this firmware's empty disposable 9C. Never retry a partial write."""
    private(directory, True)
    pin_ready(piv)
    check_free(piv)
    admin = piv.get_management_key_metadata()
    require(admin.default_value and admin.key_type == MANAGEMENT_KEY_TYPE.AES192,
            "unexpected-management-key")
    directory = directory / "piv-9c"
    directory.mkdir(mode=0o700)
    piv.authenticate(DEFAULT_MANAGEMENT_KEY)
    check_free(piv)
    key = piv.generate_key(SLOT_ID, KEY_TYPE.ECCP256, PIN_POLICY.ALWAYS)
    require(key_in_slot(piv) == key and piv.get_certificate(SLOT_ID).public_key() == key,
            "generated-key-mismatch")

    # Reject a valid chain for a different key before any PUT DATA.
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    try:
        validate(*generate(other), key)
    except Stop as exc:
        if str(exc) != "certificate-key-mismatch":
            raise
    else:
        raise Stop("mismatch-accepted")

    ca, leaf = generate(key)
    validate(ca, leaf, key)
    for name, der in (("ca.der", ca), ("leaf.der", leaf)):
        path = directory / name
        with path.open("xb") as stream:
            stream.write(der)
        private(path)
    # Replace only the matching certificate issued automatically by this generation.
    require(key_in_slot(piv) == key and piv.get_certificate(SLOT_ID).public_key() == key,
            "slot-changed")
    piv.put_certificate(SLOT_ID, x509.load_der_x509_certificate(leaf))


def inspect(piv, directory):
    private(directory, True)
    directory = directory / "piv-9c"
    private(directory, True)
    for name in ("ca.der", "leaf.der"):
        private(directory / name)
    pin_ready(piv)
    key = key_in_slot(piv)
    leaf = piv.get_certificate(SLOT_ID).public_bytes(Encoding.DER)
    require(leaf == (directory / "leaf.der").read_bytes(), "certificate-readback")
    expiry = validate((directory / "ca.der").read_bytes(), leaf, key)
    return key, leaf, expiry


def challenge(piv, key, pin):
    data = secrets.token_bytes(64)
    pin_ready(piv)
    piv.verify_pin(pin().decode("ascii"))
    signature = piv.sign(SLOT_ID, KEY_TYPE.ECCP256, data, hashes.SHA256())
    key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    try:
        key.verify(signature, data + b"x", ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        pin_ready(piv)
        return
    raise Stop("tamper-accepted")
