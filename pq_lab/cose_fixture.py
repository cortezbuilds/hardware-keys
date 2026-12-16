# SPDX-License-Identifier: GPL-3.0-only
"""Experimental software CTAP response fixture. No HID, browser or authenticator."""
from hashlib import sha256
import resource

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from fido2 import cbor
from fido2.cose import CoseKey
from fido2.ctap2 import AssertionResponse
from fido2.server import DEFAULT_ALLOWED_ALGORITHMS
from fido2.webauthn import AuthenticatorData


def require(ok):
    if not ok:
        raise ValueError("unexpected ML-DSA-65 fixture")


def check():
    require(-49 in DEFAULT_ALLOWED_ALGORITHMS)
    key = mldsa.MLDSA65PrivateKey.generate()
    pk = key.public_key().public_bytes_raw()
    # Match the pinned Core cbor_put_mldsa65_cose_prefix and key length.
    cose = cbor.encode({1: 7, 3: -49, -1: pk})
    require(cose == bytes.fromhex("a30107033830205907a0") + pk and len(pk) == 1952)
    public = CoseKey.parse(cbor.decode(cose))
    require(public == CoseKey.for_alg(-49).from_cryptography_key(key.public_key()))

    auth = AuthenticatorData.create(sha256(b"fixture.invalid").digest(),
                                    AuthenticatorData.FLAG.UP, 1)
    client = sha256(b"disposable client-data fixture").digest()
    signature = key.sign(auth + client)
    require(len(signature) == 3309)
    credential = {"type": "public-key", "id": bytes(70)}
    encoded = cbor.encode({1: credential, 2: bytes(auth), 3: signature})
    assertion = AssertionResponse.from_dict(cbor.decode(encoded))
    assertion.verify(client, public)
    try:
        assertion.verify(sha256(b"altered").digest(), public)
    except InvalidSignature:
        pass
    else:
        raise ValueError("altered client hash accepted")
    assertion.verify(client, public)
    # Include the single CTAP success byte before the CBOR map.
    require(len(encoded) + 1 == 3448)
    return len(cose), len(encoded) + 1


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    key_bytes, response_bytes = check()
    print("Software-only ML-DSA-65 verified, altered client hash rejected.")
    print("Bytes (COSE key, CTAP assertion including status)", key_bytes, response_bytes)
